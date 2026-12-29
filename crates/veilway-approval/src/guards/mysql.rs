//! Guarded MySQL 8.0+ read-only table/column proxy (`ADR-0034`).
//!
//! Relaxes PR #2's rigid `8.4.x` / `MySQL Community Server` / mandatory-TLS checks:
//! - Supports MySQL 8.0+ across Community, Enterprise, AWS RDS, Aurora, Percona,
//!   and Ubuntu/Debian/distro suffixes (e.g. `"8.0.36-0ubuntu0.22.04.1"`, `"8.0.35-rds"`).
//! - Honors the application's own `tls` configuration (works on non-TLS loopback/internal upstreams).
//! - Verifies `utf8mb4` session character sets and `SET SESSION TRANSACTION READ ONLY`.
//! - Rejects denied tables/columns/writes locally with `VW_RESOURCE_DENIED` (`#42000`)
//!   before sending a single byte to the upstream MySQL server.

use std::{collections::BTreeMap, time::Duration};

use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, DuplexStream},
    time::{Instant, timeout},
};
use uuid::Uuid;
use veilway_connect::ConnectionStream;

use crate::{
    GuardedOperationRequest, GuardedSessionContext,
    policy::{DeniedObject, SqlGuardPolicy},
    sql_mysql::{MysqlColumnKind, MysqlPlan, compile_mysql_sql, statement_kind},
};

const MAX_PACKET_LEN: usize = 4 * 1024 * 1024;
const MAX_CLIENT_PACKET: usize = 256 * 1024;
const INIT_TIMEOUT: Duration = Duration::from_secs(5);

/// Check whether `version` + `version_comment` belong to MySQL 8.0 or newer
/// (including cloud RDS, Aurora, Percona, and Linux distribution suffixes).
pub fn is_supported_mysql_version(version: &str, version_comment: &str) -> bool {
    let lower_ver = version.to_ascii_lowercase();
    let lower_comment = version_comment.to_ascii_lowercase();
    if lower_ver.contains("mariadb")
        || lower_comment.contains("mariadb")
        || lower_ver.starts_with("5.5.5-")
    {
        return false;
    }
    let core = version.split('-').next().unwrap_or(version);
    let mut parts = core.split('.');
    let Some(major) = parts.next().and_then(|s| s.parse::<u32>().ok()) else {
        return false;
    };
    let Some(_minor) = parts.next().and_then(|s| s.parse::<u32>().ok()) else {
        return false;
    };
    major >= 8
}

async fn read_raw_packet(
    stream: &mut (impl AsyncRead + Unpin),
    max_len: usize,
) -> Result<(u8, Vec<u8>), &'static str> {
    let mut hdr = [0u8; 4];
    match stream.read_exact(&mut hdr).await {
        Ok(_) => {}
        Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => return Err("eof"),
        Err(_) => return Err("io_error"),
    }
    let len = u32::from_le_bytes([hdr[0], hdr[1], hdr[2], 0]) as usize;
    let seq = hdr[3];
    if len == 0 || len > max_len || len == 0xff_ffff {
        return Err("packet_limit");
    }
    let mut payload = vec![0u8; len];
    stream
        .read_exact(&mut payload)
        .await
        .map_err(|_| "io_error")?;
    Ok((seq, payload))
}

async fn write_raw_packet(
    stream: &mut (impl AsyncWrite + Unpin),
    seq: u8,
    payload: &[u8],
) -> Result<(), &'static str> {
    if payload.is_empty() || payload.len() >= 0xff_ffff {
        return Err("packet_limit");
    }
    let mut hdr = (payload.len() as u32).to_le_bytes();
    hdr[3] = seq;
    stream.write_all(&hdr).await.map_err(|_| "io_error")?;
    stream.write_all(payload).await.map_err(|_| "io_error")?;
    stream.flush().await.map_err(|_| "io_error")
}

fn read_lenenc_int(buf: &mut &[u8]) -> Result<Option<usize>, &'static str> {
    let (&first, rest) = buf.split_first().ok_or("protocol_invalid")?;
    *buf = rest;
    match first {
        0xfb => Ok(None),
        n @ 0..=250 => Ok(Some(n as usize)),
        0xfc => {
            if buf.len() < 2 {
                return Err("protocol_invalid");
            }
            let val = u16::from_le_bytes([buf[0], buf[1]]) as usize;
            *buf = &buf[2..];
            Ok(Some(val))
        }
        0xfd => {
            if buf.len() < 3 {
                return Err("protocol_invalid");
            }
            let val = u32::from_le_bytes([buf[0], buf[1], buf[2], 0]) as usize;
            *buf = &buf[3..];
            Ok(Some(val))
        }
        0xfe => {
            if buf.len() < 8 {
                return Err("protocol_invalid");
            }
            let mut arr = [0u8; 8];
            arr.copy_from_slice(&buf[..8]);
            *buf = &buf[8..];
            Ok(Some(u64::from_le_bytes(arr) as usize))
        }
        _ => Err("protocol_invalid"),
    }
}

fn read_lenenc_bytes<'a>(buf: &mut &'a [u8]) -> Result<Option<&'a [u8]>, &'static str> {
    let Some(len) = read_lenenc_int(buf)? else {
        return Ok(None);
    };
    if buf.len() < len {
        return Err("protocol_invalid");
    }
    let (slice, rest) = buf.split_at(len);
    *buf = rest;
    Ok(Some(slice))
}

fn put_lenenc_bytes(out: &mut Vec<u8>, data: &[u8]) {
    let n = data.len();
    if n < 251 {
        out.push(n as u8);
    } else if n < 65_536 {
        out.push(0xfc);
        out.extend_from_slice(&(n as u16).to_le_bytes());
    } else {
        out.push(0xfd);
        out.extend_from_slice(&(n as u32).to_le_bytes()[..3]);
    }
    out.extend_from_slice(data);
}

fn make_text_col_packet(name: &str) -> Vec<u8> {
    let mut pkt = Vec::with_capacity(32 + name.len());
    put_lenenc_bytes(&mut pkt, b"def");
    pkt.push(0); // schema
    pkt.push(0); // table
    pkt.push(0); // org_table
    put_lenenc_bytes(&mut pkt, name.as_bytes());
    pkt.push(0); // org_name
    pkt.push(0x0c); // fixed fields length = 12
    pkt.extend_from_slice(&45u16.to_le_bytes()); // utf8mb4_general_ci
    pkt.extend_from_slice(&256u32.to_le_bytes());
    pkt.push(253); // MYSQL_TYPE_VAR_STRING
    pkt.extend_from_slice(&0u16.to_le_bytes());
    pkt.push(0);
    pkt.extend_from_slice(&[0, 0]);
    pkt
}

fn make_mysql_err_packet(id: Uuid, reason: &str) -> Vec<u8> {
    let code = if reason.starts_with("VW_") {
        reason.to_owned()
    } else {
        format!("VW_{reason}")
    };
    let mut pkt = b"\xff\xcb\x04#42000".to_vec();
    pkt.extend_from_slice(format!("{code} ({id})").as_bytes());
    pkt
}

fn is_classic_eof(pkt: &[u8]) -> bool {
    pkt.first() == Some(&0xfe) && pkt.len() < 9
}

struct UpstreamResultSet {
    packets: Vec<Vec<u8>>, // sequence starting at 1
    row_count: u64,
    total_bytes: usize,
}

async fn read_query_result_set(
    upstream: &mut Box<dyn ConnectionStream>,
    max_rows: usize,
    max_bytes: usize,
) -> Result<UpstreamResultSet, &'static str> {
    let mut expected_seq = 1u8;
    let (seq, first) = read_raw_packet(upstream, max_bytes).await?;
    if seq != expected_seq {
        return Err("protocol_invalid");
    }
    expected_seq = expected_seq.wrapping_add(1);
    if first[0] == 0x00 || first[0] == 0xff {
        return Ok(UpstreamResultSet {
            total_bytes: first.len() + 4,
            packets: vec![first],
            row_count: 0,
        });
    }
    let mut cursor = first.as_slice();
    let col_count = read_lenenc_int(&mut cursor)?.ok_or("protocol_invalid")?;
    if !cursor.is_empty() || col_count == 0 || col_count > 512 {
        return Err("protocol_invalid");
    }

    let mut total_bytes = first.len() + 4;
    let mut packets = vec![first];

    for _ in 0..col_count {
        let (s, col_pkt) = read_raw_packet(upstream, 65_536).await?;
        if s != expected_seq {
            return Err("protocol_invalid");
        }
        expected_seq = expected_seq.wrapping_add(1);
        total_bytes += col_pkt.len() + 4;
        if total_bytes > max_bytes {
            return Err("result_limit");
        }
        packets.push(col_pkt);
    }

    let (s, col_eof) = read_raw_packet(upstream, 1024).await?;
    if s != expected_seq || !is_classic_eof(&col_eof) {
        return Err("protocol_invalid");
    }
    expected_seq = expected_seq.wrapping_add(1);
    total_bytes += col_eof.len() + 4;
    packets.push(col_eof);

    let mut row_count = 0u64;
    loop {
        let (s, pkt) = read_raw_packet(upstream, MAX_PACKET_LEN).await?;
        if s != expected_seq {
            return Err("protocol_invalid");
        }
        expected_seq = expected_seq.wrapping_add(1);
        if is_classic_eof(&pkt) {
            total_bytes += pkt.len() + 4;
            packets.push(pkt);
            break;
        }
        if pkt[0] == 0xff {
            return Ok(UpstreamResultSet {
                total_bytes: pkt.len() + 4,
                packets: vec![pkt],
                row_count: 0,
            });
        }
        row_count += 1;
        total_bytes += pkt.len() + 4;
        if row_count as usize > max_rows || total_bytes > max_bytes {
            // Drain remaining packets on this statement or close connection cleanly to prevent desync.
            return Err("result_limit");
        }
        packets.push(pkt);
    }

    Ok(UpstreamResultSet {
        packets,
        row_count,
        total_bytes,
    })
}

async fn exec_internal_query(
    upstream: &mut Box<dyn ConnectionStream>,
    sql: &str,
) -> Result<Vec<Vec<Option<String>>>, &'static str> {
    let mut payload = Vec::with_capacity(1 + sql.len());
    payload.push(0x03);
    payload.extend_from_slice(sql.as_bytes());
    write_raw_packet(upstream, 0, &payload).await?;
    let rs = read_query_result_set(upstream, 4096, 2 * 1024 * 1024).await?;
    if rs.packets.is_empty() || rs.packets[0][0] == 0xff {
        return Err("upstream_query_failed");
    }
    if rs.packets[0][0] == 0x00 {
        return Ok(Vec::new());
    }
    let mut first_buf = rs.packets[0].as_slice();
    let col_count = read_lenenc_int(&mut first_buf)?.ok_or("protocol_invalid")?;
    // packets layout: [0] = col_count, [1..=col_count] = cols, [col_count+1] = eof, [col_count+2..len-1] = rows, [len-1] = eof
    let row_start = col_count + 2;
    let row_end = rs.packets.len().saturating_sub(1);
    let mut out = Vec::new();
    for pkt in &rs.packets[row_start..row_end] {
        let mut cur = pkt.as_slice();
        let mut cols = Vec::with_capacity(col_count);
        for _ in 0..col_count {
            let val = match read_lenenc_bytes(&mut cur)? {
                Some(bytes) => Some(
                    std::str::from_utf8(bytes)
                        .map_err(|_| "protocol_invalid")?
                        .to_owned(),
                ),
                None => None,
            };
            cols.push(val);
        }
        out.push(cols);
    }
    Ok(out)
}

fn classify_mysql_column(data_type: &str, column_type: &str) -> MysqlColumnKind {
    let dt = data_type.trim().to_ascii_lowercase();
    let ct = column_type.trim().to_ascii_lowercase();
    let unsigned = ct.contains("unsigned");
    match dt.as_str() {
        "tinyint" => MysqlColumnKind::Integer { bits: 8, unsigned },
        "smallint" => MysqlColumnKind::Integer { bits: 16, unsigned },
        "mediumint" => MysqlColumnKind::Integer { bits: 24, unsigned },
        "int" | "integer" => MysqlColumnKind::Integer { bits: 32, unsigned },
        "bigint" => MysqlColumnKind::Integer { bits: 64, unsigned },
        "decimal" | "numeric" => {
            let inner = ct
                .strip_prefix("decimal(")
                .or_else(|| ct.strip_prefix("numeric("))
                .and_then(|s| s.split(')').next());
            if let Some((p_str, s_str)) = inner.and_then(|s| s.split_once(','))
                && let (Ok(precision), Ok(scale)) =
                    (p_str.trim().parse::<u8>(), s_str.trim().parse::<u8>())
            {
                MysqlColumnKind::Decimal {
                    precision,
                    scale,
                    unsigned,
                }
            } else {
                MysqlColumnKind::Decimal {
                    precision: 10,
                    scale: 0,
                    unsigned,
                }
            }
        }
        "char" | "varchar" | "tinytext" | "text" | "mediumtext" | "longtext" | "enum" => {
            MysqlColumnKind::Text
        }
        _ => MysqlColumnKind::Other,
    }
}

struct MysqlCatalog {
    columns: BTreeMap<(String, String), (MysqlColumnKind, String)>,
}

impl MysqlCatalog {
    fn lookup(&self, table: &str, column: &str) -> Option<MysqlColumnKind> {
        self.columns
            .get(&(table.to_ascii_lowercase(), column.to_ascii_lowercase()))
            .map(|(k, _)| *k)
    }

    fn describe_type(&self, table: &str, column: &str) -> &str {
        self.columns
            .get(&(table.to_ascii_lowercase(), column.to_ascii_lowercase()))
            .map(|(_, desc)| desc.as_str())
            .unwrap_or("text")
    }
}

async fn initialize_mysql_session(
    upstream: &mut Box<dyn ConnectionStream>,
    policy: &SqlGuardPolicy,
) -> Result<MysqlCatalog, &'static str> {
    exec_internal_query(upstream, &format!("USE `{}`", policy.database)).await?;
    exec_internal_query(upstream, "SET NAMES utf8mb4").await?;
    exec_internal_query(upstream, "SET SESSION TRANSACTION READ ONLY").await?;
    let rows = exec_internal_query(
        upstream,
        "SELECT @@version, @@version_comment, DATABASE(), @@transaction_read_only, @@character_set_client, @@character_set_connection, @@character_set_results",
    )
    .await?;
    let row = rows.first().ok_or("session_check_failed")?;
    if row.len() < 7 {
        return Err("session_check_failed");
    }
    let version = row[0].as_deref().unwrap_or_default();
    let comment = row[1].as_deref().unwrap_or_default();
    let current_db = row[2].as_deref().unwrap_or_default();
    let read_only = row[3].as_deref().unwrap_or_default();
    let cs_client = row[4].as_deref().unwrap_or_default();
    let cs_conn = row[5].as_deref().unwrap_or_default();
    let cs_res = row[6].as_deref().unwrap_or_default();

    if !is_supported_mysql_version(version, comment)
        || !current_db.eq_ignore_ascii_case(&policy.database)
        || read_only != "1"
        || !cs_client.starts_with("utf8mb4")
        || !cs_conn.starts_with("utf8mb4")
        || !cs_res.starts_with("utf8mb4")
    {
        return Err("mysql_session_verification_failed");
    }

    let col_rows = exec_internal_query(
        upstream,
        "SELECT table_name, column_name, data_type, column_type FROM information_schema.columns WHERE table_schema = DATABASE()",
    )
    .await?;

    let mut columns = BTreeMap::new();
    for r in col_rows {
        if r.len() >= 4
            && let (Some(tbl), Some(col), Some(dt), Some(ct)) = (&r[0], &r[1], &r[2], &r[3])
        {
            columns.insert(
                (tbl.to_ascii_lowercase(), col.to_ascii_lowercase()),
                (classify_mysql_column(dt, ct), ct.clone()),
            );
        }
    }

    // Verify all policy-declared tables & columns exist in the upstream database.
    for tbl in &policy.tables {
        for col in &tbl.columns {
            if !columns.contains_key(&(tbl.name.to_ascii_lowercase(), col.to_ascii_lowercase())) {
                return Err("mysql_catalog_mismatch");
            }
        }
    }

    Ok(MysqlCatalog { columns })
}

pub async fn verify_mysql_guarded_upstream(
    upstream: &mut Box<dyn ConnectionStream>,
    policy: &SqlGuardPolicy,
) -> Result<(), &'static str> {
    timeout(INIT_TIMEOUT, initialize_mysql_session(upstream, policy))
        .await
        .map_err(|_| "mysql_session_timeout")??;
    Ok(())
}

pub async fn discover_mysql_catalog(
    upstream: &mut Box<dyn ConnectionStream>,
    database: &str,
) -> Result<Vec<crate::policy::SqlTableRule>, &'static str> {
    let probe_policy = SqlGuardPolicy {
        database: database.to_owned(),
        tables: Vec::new(),
        allow_catalog: true,
        limits: crate::policy::QueryLimits::default(),
    };
    let catalog = timeout(
        INIT_TIMEOUT,
        initialize_mysql_session(upstream, &probe_policy),
    )
    .await
    .map_err(|_| "mysql_session_timeout")??;
    let mut by_table: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for (tbl, col) in catalog.columns.keys() {
        by_table.entry(tbl.clone()).or_default().push(col.clone());
    }
    Ok(by_table
        .into_iter()
        .take(256)
        .map(|(name, columns)| crate::policy::SqlTableRule { name, columns })
        .collect())
}

async fn send_local_result_set(
    client: &mut DuplexStream,
    col_names: &[&str],
    rows: &[Vec<Option<&[u8]>>],
) -> Result<usize, &'static str> {
    let mut seq = 1u8;
    let mut total = 0usize;
    let first = vec![col_names.len() as u8];
    write_raw_packet(client, seq, &first).await?;
    total += first.len() + 4;
    seq = seq.wrapping_add(1);

    for name in col_names {
        let pkt = make_text_col_packet(name);
        write_raw_packet(client, seq, &pkt).await?;
        total += pkt.len() + 4;
        seq = seq.wrapping_add(1);
    }

    let eof = [0xfe, 0, 0, 2, 0];
    write_raw_packet(client, seq, &eof).await?;
    total += eof.len() + 4;
    seq = seq.wrapping_add(1);

    for row in rows {
        let mut pkt = Vec::new();
        for cell in row {
            match cell {
                Some(bytes) => put_lenenc_bytes(&mut pkt, bytes),
                None => pkt.push(0xfb),
            }
        }
        write_raw_packet(client, seq, &pkt).await?;
        total += pkt.len() + 4;
        seq = seq.wrapping_add(1);
    }

    write_raw_packet(client, seq, &eof).await?;
    total += eof.len() + 4;
    Ok(total)
}

struct PreparedStmtEntry {
    upstream_id: u32,
    table: String,
    param_count: usize,
}

pub async fn serve(
    mut client: DuplexStream,
    mut upstream: Box<dyn ConnectionStream>,
    policy: SqlGuardPolicy,
    session: GuardedSessionContext,
) -> &'static str {
    let catalog = match timeout(
        INIT_TIMEOUT,
        initialize_mysql_session(&mut upstream, &policy),
    )
    .await
    {
        Ok(Ok(cat)) => cat,
        _ => return "experimental_guard_error",
    };

    let mut prepared_stmts: BTreeMap<u32, PreparedStmtEntry> = BTreeMap::new();
    let mut next_local_stmt_id = 1u32;

    loop {
        if !session.runtime.is_enabled() {
            return "experimental_feature_disabled";
        }
        let (seq, pkt) = match read_raw_packet(&mut client, MAX_CLIENT_PACKET).await {
            Ok(p) => p,
            Err("eof") => return "client_closed",
            Err("packet_limit") => {
                let err = make_mysql_err_packet(Uuid::nil(), "REQUEST_TOO_LARGE");
                let _ = write_raw_packet(&mut client, 1, &err).await;
                return "closed";
            }
            Err(_) => return "client_closed",
        };
        if seq != 0 {
            return "closed";
        }
        let (&cmd, data) = match pkt.split_first() {
            Some(pair) => pair,
            None => return "closed",
        };

        match cmd {
            // COM_QUIT
            0x01 if data.is_empty() => return "closed",
            // COM_PING
            0x0e if data.is_empty() => {
                if write_raw_packet(&mut client, 1, &[0x00, 0, 0, 2, 0, 0, 0])
                    .await
                    .is_err()
                {
                    return "client_closed";
                }
            }
            // COM_INIT_DB
            0x02 => {
                let started = Instant::now();
                let requested_db = String::from_utf8_lossy(data).into_owned();
                let allowed = requested_db.eq_ignore_ascii_case(&policy.database);
                let eval = match session
                    .evaluate_and_record(GuardedOperationRequest {
                        protocol: "mysql",
                        operation: "init_db",
                        groups: &["catalog"],
                        statement_kind: Some("USE"),
                        summary_label: "USE database".into(),
                        raw_operation: Some(&format!("USE {requested_db}")),
                        static_denial: (!allowed).then_some("RESOURCE_DENIED"),
                        denied_object: (!allowed)
                            .then_some(DeniedObject::Database { name: requested_db }),
                        reusable_ssh_command: false,
                    })
                    .await
                {
                    Ok(e) => e,
                    Err(stop) => return stop,
                };
                if let Some(reason) = eval.denial {
                    let _ = session
                        .complete_operation(
                            eval.operation_id,
                            "not_sent",
                            0,
                            0,
                            started.elapsed(),
                            false,
                        )
                        .await;
                    let err = make_mysql_err_packet(eval.operation_id, reason);
                    if write_raw_packet(&mut client, 1, &err).await.is_err() {
                        return "client_closed";
                    }
                } else {
                    let _ = session
                        .complete_operation(eval.operation_id, "ok", 0, 7, started.elapsed(), false)
                        .await;
                    if write_raw_packet(&mut client, 1, &[0x00, 0, 0, 2, 0, 0, 0])
                        .await
                        .is_err()
                    {
                        return "client_closed";
                    }
                }
            }
            // COM_QUERY (0x03) or COM_STMT_PREPARE (0x16)
            0x03 | 0x16 => {
                let is_prepare = cmd == 0x16;
                let started = Instant::now();
                let stmt_kind = statement_kind(data);
                let raw_sql = String::from_utf8_lossy(&data[..data.len().min(512)]).into_owned();
                let compiled =
                    compile_mysql_sql(data, &policy, is_prepare, |t, c| catalog.lookup(t, c));

                let (groups, summary, static_denial, denied_object, plan_opt) = match compiled {
                    Ok(plan) => {
                        let (grps, sum): (&[&str], String) = match &plan {
                            MysqlPlan::Probe => (&["select"], "SELECT 1".into()),
                            MysqlPlan::Database => (&["catalog"], "SELECT DATABASE()".into()),
                            MysqlPlan::Tables => (&["catalog"], "SHOW TABLES".into()),
                            MysqlPlan::Describe(t) => (&["catalog"], format!("DESCRIBE {t}")),
                            MysqlPlan::Query { table, .. } if is_prepare => {
                                (&["select", "prepared"], format!("PREPARE SELECT {table}"))
                            }
                            MysqlPlan::Query { table, .. } => {
                                (&["select"], format!("SELECT {table}"))
                            }
                        };
                        (grps, sum, None, None, Some(plan))
                    }
                    Err(err) => (
                        if is_prepare {
                            &["select", "prepared"][..]
                        } else {
                            &["select"][..]
                        },
                        stmt_kind.unwrap_or("SQL").to_owned(),
                        Some(err.code),
                        err.denied_object,
                        None,
                    ),
                };

                let eval = match session
                    .evaluate_and_record(GuardedOperationRequest {
                        protocol: "mysql",
                        operation: if is_prepare { "prepare" } else { "query" },
                        groups,
                        statement_kind: stmt_kind,
                        summary_label: summary,
                        raw_operation: Some(&raw_sql),
                        static_denial,
                        denied_object,
                        reusable_ssh_command: false,
                    })
                    .await
                {
                    Ok(e) => e,
                    Err(stop) => return stop,
                };

                if let Some(reason) = eval.denial {
                    let _ = session
                        .complete_operation(
                            eval.operation_id,
                            "not_sent",
                            0,
                            0,
                            started.elapsed(),
                            false,
                        )
                        .await;
                    let err = make_mysql_err_packet(eval.operation_id, reason);
                    if write_raw_packet(&mut client, 1, &err).await.is_err() {
                        return "client_closed";
                    }
                    continue;
                }

                let Some(plan) = plan_opt else {
                    continue;
                };

                if is_prepare {
                    let MysqlPlan::Query {
                        sql, table, params, ..
                    } = plan
                    else {
                        let _ = session
                            .complete_operation(
                                eval.operation_id,
                                "not_sent",
                                0,
                                0,
                                started.elapsed(),
                                false,
                            )
                            .await;
                        let err = make_mysql_err_packet(eval.operation_id, "QUERY_UNSUPPORTED");
                        let _ = write_raw_packet(&mut client, 1, &err).await;
                        continue;
                    };
                    if prepared_stmts.len() >= 64 {
                        let _ = session
                            .complete_operation(
                                eval.operation_id,
                                "not_sent",
                                0,
                                0,
                                started.elapsed(),
                                false,
                            )
                            .await;
                        let err = make_mysql_err_packet(eval.operation_id, "QUERY_LIMIT");
                        let _ = write_raw_packet(&mut client, 1, &err).await;
                        continue;
                    }
                    let mut req = Vec::with_capacity(1 + sql.len());
                    req.push(0x16);
                    req.extend_from_slice(sql.as_bytes());
                    if write_raw_packet(&mut upstream, 0, &req).await.is_err() {
                        let _ = session
                            .complete_operation(
                                eval.operation_id,
                                "upstream_error",
                                0,
                                0,
                                started.elapsed(),
                                true,
                            )
                            .await;
                        return "relay_error";
                    }
                    let Ok((s1, mut ok_pkt)) = read_raw_packet(&mut upstream, 4096).await else {
                        let _ = session
                            .complete_operation(
                                eval.operation_id,
                                "upstream_error",
                                0,
                                0,
                                started.elapsed(),
                                true,
                            )
                            .await;
                        return "relay_error";
                    };
                    if s1 != 1 || ok_pkt[0] != 0x00 || ok_pkt.len() < 12 {
                        let _ = session
                            .complete_operation(
                                eval.operation_id,
                                "upstream_error",
                                0,
                                0,
                                started.elapsed(),
                                false,
                            )
                            .await;
                        let err = make_mysql_err_packet(eval.operation_id, "UPSTREAM_ERROR");
                        let _ = write_raw_packet(&mut client, 1, &err).await;
                        continue;
                    }
                    let upstream_id =
                        u32::from_le_bytes([ok_pkt[1], ok_pkt[2], ok_pkt[3], ok_pkt[4]]);
                    let num_cols = u16::from_le_bytes([ok_pkt[5], ok_pkt[6]]) as usize;
                    let num_params = u16::from_le_bytes([ok_pkt[7], ok_pkt[8]]) as usize;
                    let local_id = next_local_stmt_id;
                    next_local_stmt_id = next_local_stmt_id.wrapping_add(1).max(1);
                    ok_pkt[1..5].copy_from_slice(&local_id.to_le_bytes());

                    let mut relay_pkts = vec![(1u8, ok_pkt)];
                    let mut seq_cur = 2u8;
                    if num_params > 0 {
                        for _ in 0..=num_params {
                            let Ok((s, p)) = read_raw_packet(&mut upstream, 65_536).await else {
                                return "relay_error";
                            };
                            if s != seq_cur {
                                return "relay_error";
                            }
                            relay_pkts.push((seq_cur, p));
                            seq_cur = seq_cur.wrapping_add(1);
                        }
                    }
                    if num_cols > 0 {
                        for _ in 0..=num_cols {
                            let Ok((s, p)) = read_raw_packet(&mut upstream, 65_536).await else {
                                return "relay_error";
                            };
                            if s != seq_cur {
                                return "relay_error";
                            }
                            relay_pkts.push((seq_cur, p));
                            seq_cur = seq_cur.wrapping_add(1);
                        }
                    }
                    prepared_stmts.insert(
                        local_id,
                        PreparedStmtEntry {
                            upstream_id,
                            table,
                            param_count: params.len(),
                        },
                    );
                    let mut delivered_bytes = 0u64;
                    for (s, p) in relay_pkts {
                        delivered_bytes += (p.len() + 4) as u64;
                        if write_raw_packet(&mut client, s, &p).await.is_err() {
                            return "client_closed";
                        }
                    }
                    let _ = session
                        .complete_operation(
                            eval.operation_id,
                            "ok",
                            0,
                            delivered_bytes,
                            started.elapsed(),
                            false,
                        )
                        .await;
                    continue;
                }

                // Regular COM_QUERY execution
                match plan {
                    MysqlPlan::Probe => {
                        let Ok(bytes) =
                            send_local_result_set(&mut client, &["1"], &[vec![Some(b"1")]]).await
                        else {
                            return "client_closed";
                        };
                        let _ = session
                            .complete_operation(
                                eval.operation_id,
                                "ok",
                                1,
                                bytes as u64,
                                started.elapsed(),
                                false,
                            )
                            .await;
                    }
                    MysqlPlan::Database => {
                        let db_bytes = policy.database.as_bytes();
                        let Ok(bytes) = send_local_result_set(
                            &mut client,
                            &["DATABASE()"],
                            &[vec![Some(db_bytes)]],
                        )
                        .await
                        else {
                            return "client_closed";
                        };
                        let _ = session
                            .complete_operation(
                                eval.operation_id,
                                "ok",
                                1,
                                bytes as u64,
                                started.elapsed(),
                                false,
                            )
                            .await;
                    }
                    MysqlPlan::Tables => {
                        let header = format!("Tables_in_{}", policy.database);
                        let rows: Vec<Vec<Option<&[u8]>>> = policy
                            .tables
                            .iter()
                            .map(|t| vec![Some(t.name.as_bytes())])
                            .collect();
                        let Ok(bytes) = send_local_result_set(&mut client, &[&header], &rows).await
                        else {
                            return "client_closed";
                        };
                        let _ = session
                            .complete_operation(
                                eval.operation_id,
                                "ok",
                                rows.len() as u64,
                                bytes as u64,
                                started.elapsed(),
                                false,
                            )
                            .await;
                    }
                    MysqlPlan::Describe(tbl_name) => {
                        let Some(tbl) = policy
                            .tables
                            .iter()
                            .find(|t| t.name.eq_ignore_ascii_case(&tbl_name))
                        else {
                            continue;
                        };
                        let mut rows = Vec::with_capacity(tbl.columns.len());
                        for col in &tbl.columns {
                            let ty = catalog.describe_type(&tbl.name, col);
                            rows.push(vec![
                                Some(col.as_bytes()),
                                Some(ty.as_bytes()),
                                Some(b"YES".as_slice()),
                                Some(b"".as_slice()),
                                None,
                                Some(b"".as_slice()),
                            ]);
                        }
                        let Ok(bytes) = send_local_result_set(
                            &mut client,
                            &["Field", "Type", "Null", "Key", "Default", "Extra"],
                            &rows,
                        )
                        .await
                        else {
                            return "client_closed";
                        };
                        let _ = session
                            .complete_operation(
                                eval.operation_id,
                                "ok",
                                rows.len() as u64,
                                bytes as u64,
                                started.elapsed(),
                                false,
                            )
                            .await;
                    }
                    MysqlPlan::Query { sql, .. } => {
                        let mut req = Vec::with_capacity(1 + sql.len());
                        req.push(0x03);
                        req.extend_from_slice(sql.as_bytes());
                        let op_timeout = Duration::from_millis(u64::from(policy.limits.timeout_ms));
                        let max_rows = policy.limits.rows as usize;
                        let max_bytes = policy.limits.response_bytes as usize;
                        let rs = timeout(op_timeout, async {
                            write_raw_packet(&mut upstream, 0, &req).await?;
                            read_query_result_set(&mut upstream, max_rows, max_bytes).await
                        })
                        .await;
                        match rs {
                            Ok(Ok(result_set)) => {
                                for (idx, p) in result_set.packets.iter().enumerate() {
                                    if write_raw_packet(&mut client, (idx + 1) as u8, p)
                                        .await
                                        .is_err()
                                    {
                                        let _ = session
                                            .complete_operation(
                                                eval.operation_id,
                                                "interrupted",
                                                result_set.row_count,
                                                result_set.total_bytes as u64,
                                                started.elapsed(),
                                                true,
                                            )
                                            .await;
                                        return "client_closed";
                                    }
                                }
                                if let Err(stop) = session
                                    .complete_operation(
                                        eval.operation_id,
                                        "ok",
                                        result_set.row_count,
                                        result_set.total_bytes as u64,
                                        started.elapsed(),
                                        false,
                                    )
                                    .await
                                {
                                    return stop;
                                }
                            }
                            Ok(Err("result_limit")) => {
                                let err = make_mysql_err_packet(eval.operation_id, "RESULT_LIMIT");
                                let _ = write_raw_packet(&mut client, 1, &err).await;
                                let _ = session
                                    .complete_operation(
                                        eval.operation_id,
                                        "result_limit",
                                        0,
                                        0,
                                        started.elapsed(),
                                        true,
                                    )
                                    .await;
                                return "closed";
                            }
                            _ => {
                                let _ = session
                                    .complete_operation(
                                        eval.operation_id,
                                        "upstream_error",
                                        0,
                                        0,
                                        started.elapsed(),
                                        true,
                                    )
                                    .await;
                                return "relay_error";
                            }
                        }
                    }
                }
            }
            // COM_STMT_EXECUTE (0x17)
            0x17 => {
                let started = Instant::now();
                let Some(local_id) = data
                    .get(..4)
                    .map(|b| u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
                else {
                    let err = make_mysql_err_packet(Uuid::nil(), "STATEMENT_INVALID");
                    let _ = write_raw_packet(&mut client, 1, &err).await;
                    continue;
                };
                let Some(entry) = prepared_stmts.get(&local_id) else {
                    let err = make_mysql_err_packet(Uuid::nil(), "STATEMENT_INVALID");
                    let _ = write_raw_packet(&mut client, 1, &err).await;
                    continue;
                };
                let _ = entry.param_count;
                let summary = format!("EXECUTE SELECT {}", entry.table);
                let upstream_id = entry.upstream_id;

                let eval = match session
                    .evaluate_and_record(GuardedOperationRequest {
                        protocol: "mysql",
                        operation: "execute",
                        groups: &["select", "prepared"],
                        statement_kind: Some("SELECT"),
                        summary_label: summary.clone(),
                        raw_operation: Some(&summary),
                        static_denial: None,
                        denied_object: None,
                        reusable_ssh_command: false,
                    })
                    .await
                {
                    Ok(e) => e,
                    Err(stop) => return stop,
                };
                if let Some(reason) = eval.denial {
                    let _ = session
                        .complete_operation(
                            eval.operation_id,
                            "not_sent",
                            0,
                            0,
                            started.elapsed(),
                            false,
                        )
                        .await;
                    let err = make_mysql_err_packet(eval.operation_id, reason);
                    if write_raw_packet(&mut client, 1, &err).await.is_err() {
                        return "client_closed";
                    }
                    continue;
                }

                let mut rewritten = pkt.clone();
                rewritten[1..5].copy_from_slice(&upstream_id.to_le_bytes());
                let op_timeout = Duration::from_millis(u64::from(policy.limits.timeout_ms));
                let max_rows = policy.limits.rows as usize;
                let max_bytes = policy.limits.response_bytes as usize;
                let Ok(_buf_permit) = session.acquire_buffer_budget(max_bytes) else {
                    let _ = session
                        .complete_operation(
                            eval.operation_id,
                            "budget_exhausted",
                            0,
                            0,
                            started.elapsed(),
                            true,
                        )
                        .await;
                    return "connection_budget_reached";
                };
                let rs = timeout(op_timeout, async {
                    write_raw_packet(&mut upstream, 0, &rewritten).await?;
                    read_query_result_set(&mut upstream, max_rows, max_bytes).await
                })
                .await;
                match rs {
                    Ok(Ok(result_set)) => {
                        for (idx, p) in result_set.packets.iter().enumerate() {
                            if write_raw_packet(&mut client, (idx + 1) as u8, p)
                                .await
                                .is_err()
                            {
                                let _ = session
                                    .complete_operation(
                                        eval.operation_id,
                                        "interrupted",
                                        result_set.row_count,
                                        result_set.total_bytes as u64,
                                        started.elapsed(),
                                        true,
                                    )
                                    .await;
                                return "client_closed";
                            }
                        }
                        let _ = session
                            .complete_operation(
                                eval.operation_id,
                                "ok",
                                result_set.row_count,
                                result_set.total_bytes as u64,
                                started.elapsed(),
                                false,
                            )
                            .await;
                    }
                    Ok(Err("result_limit")) => {
                        let err = make_mysql_err_packet(eval.operation_id, "RESULT_LIMIT");
                        let _ = write_raw_packet(&mut client, 1, &err).await;
                        let _ = session
                            .complete_operation(
                                eval.operation_id,
                                "result_limit",
                                0,
                                0,
                                started.elapsed(),
                                true,
                            )
                            .await;
                        return "closed";
                    }
                    _ => {
                        let _ = session
                            .complete_operation(
                                eval.operation_id,
                                "upstream_error",
                                0,
                                0,
                                started.elapsed(),
                                true,
                            )
                            .await;
                        return "relay_error";
                    }
                }
            }
            // COM_STMT_CLOSE (0x19)
            0x19 if data.len() == 4 => {
                let local_id = u32::from_le_bytes([data[0], data[1], data[2], data[3]]);
                if let Some(entry) = prepared_stmts.remove(&local_id) {
                    let mut req = [0x19, 0, 0, 0, 0];
                    req[1..5].copy_from_slice(&entry.upstream_id.to_le_bytes());
                    let _ = write_raw_packet(&mut upstream, 0, &req).await;
                }
            }
            // All other MySQL commands denied locally before reaching upstream.
            _ => {
                let started = Instant::now();
                let eval = match session
                    .evaluate_and_record(GuardedOperationRequest {
                        protocol: "mysql",
                        operation: "unsupported",
                        groups: &["select"],
                        statement_kind: None,
                        summary_label: format!("COM_0x{cmd:02x}"),
                        raw_operation: None,
                        static_denial: Some("QUERY_UNSUPPORTED"),
                        denied_object: None,
                        reusable_ssh_command: false,
                    })
                    .await
                {
                    Ok(e) => e,
                    Err(stop) => return stop,
                };
                let _ = session
                    .complete_operation(
                        eval.operation_id,
                        "not_sent",
                        0,
                        0,
                        started.elapsed(),
                        false,
                    )
                    .await;
                let err = make_mysql_err_packet(
                    eval.operation_id,
                    eval.denial.unwrap_or("QUERY_UNSUPPORTED"),
                );
                if write_raw_packet(&mut client, 1, &err).await.is_err() {
                    return "client_closed";
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::is_supported_mysql_version;

    #[test]
    fn supports_mysql_8_0_plus_including_rds_percona_ubuntu_and_rejects_5_7_and_mariadb() {
        for (ver, comment) in [
            ("8.0.36-0ubuntu0.22.04.1", "(Ubuntu)"),
            ("8.0.35-rds", "Source distribution"),
            (
                "8.0.32-24",
                "Percona Server (GPL), Release 24, Revision 123",
            ),
            ("8.0.28-amzn", "MySQL Community Server - GPL"),
            ("8.4.3", "MySQL Community Server - GPL"),
            ("9.1.0", "MySQL Enterprise Server - Commercial"),
        ] {
            assert!(
                is_supported_mysql_version(ver, comment),
                "should accept {ver} / {comment}"
            );
        }
        for (ver, comment) in [
            ("5.7.44-log", "MySQL Community Server (GPL)"),
            ("5.5.5-10.11.6-MariaDB-0+deb12u1", "Debian 12"),
            ("10.11.6-MariaDB", "mariadb.org binary distribution"),
        ] {
            assert!(
                !is_supported_mysql_version(ver, comment),
                "should reject {ver} / {comment}"
            );
        }
    }
}
