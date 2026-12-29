//! Guarded PostgreSQL 13+ read-only table/column proxy (`ADR-0034`).
//!
//! Honors the application's own `tls` configuration (allowing non-TLS internal/loopback
//! upstreams), enforces `SET SESSION CHARACTERISTICS AS TRANSACTION READ ONLY`, and
//! rejects denied tables/columns/writes locally with `VW_RESOURCE_DENIED` (`42501`)
//! before any byte reaches the upstream PostgreSQL server.

use std::{collections::BTreeMap, time::Duration};

use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWriteExt, DuplexStream},
    time::{Instant, timeout},
};
use uuid::Uuid;
use veilway_connect::ConnectionStream;

use crate::{
    GuardedOperationRequest, GuardedSessionContext,
    policy::SqlGuardPolicy,
    sql_mysql::statement_kind,
    sql_pg::{PgCompiledQuery, PgPlan, PgValueSource, compile_pg_sql, pg_oid_accepts},
};

const MAX_PG_FRAME: usize = 4 * 1024 * 1024;
const MAX_CLIENT_FRAME: usize = 256 * 1024;
const INIT_TIMEOUT: Duration = Duration::from_secs(5);

pub fn is_supported_postgres_version_num(version_num: u32) -> bool {
    version_num >= 130_000
}

fn push_pg_frame(buf: &mut Vec<u8>, tag: u8, payload: &[u8]) {
    buf.push(tag);
    buf.extend_from_slice(&(4 + payload.len() as u32).to_be_bytes());
    buf.extend_from_slice(payload);
}

async fn read_pg_frame(
    stream: &mut (impl AsyncRead + Unpin),
    max_len: usize,
) -> Result<(u8, Vec<u8>), &'static str> {
    let tag = match stream.read_u8().await {
        Ok(t) => t,
        Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => return Err("eof"),
        Err(_) => return Err("io_error"),
    };
    let len = stream.read_u32().await.map_err(|_| "io_error")? as usize;
    if len < 4 || len - 4 > max_len {
        return Err("frame_limit");
    }
    let mut payload = vec![0u8; len - 4];
    stream
        .read_exact(&mut payload)
        .await
        .map_err(|_| "io_error")?;
    Ok((tag, payload))
}

fn pg_error_reply(id: Uuid, reason: &str, with_ready: bool) -> Vec<u8> {
    let code = if reason.starts_with("VW_") {
        reason.to_owned()
    } else {
        format!("VW_{reason}")
    };
    let mut out = Vec::new();
    let msg = format!("SERROR\0C42501\0M{code} ({id})\0\0");
    push_pg_frame(&mut out, b'E', msg.as_bytes());
    if with_ready {
        push_pg_frame(&mut out, b'Z', b"I");
    }
    out
}

fn build_row_description(cols: &[(String, u32)]) -> Vec<u8> {
    let mut body = Vec::new();
    body.extend_from_slice(&(cols.len() as u16).to_be_bytes());
    for (name, oid) in cols {
        body.extend_from_slice(name.as_bytes());
        body.push(0);
        body.extend_from_slice(&0u32.to_be_bytes()); // table oid
        body.extend_from_slice(&0u16.to_be_bytes()); // col attr
        body.extend_from_slice(&oid.to_be_bytes());
        let size: i16 = match oid {
            16 => 1,
            21 => 2,
            23 => 4,
            20 => 8,
            _ => -1,
        };
        body.extend_from_slice(&size.to_be_bytes());
        body.extend_from_slice(&(-1i32).to_be_bytes());
        body.extend_from_slice(&0u16.to_be_bytes()); // text format
    }
    let mut frame = Vec::new();
    push_pg_frame(&mut frame, b'T', &body);
    frame
}

fn build_local_simple_result(cols: &[(&str, u32)], rows: &[Vec<Option<&[u8]>>]) -> Vec<u8> {
    let owned_cols: Vec<(String, u32)> = cols.iter().map(|(n, o)| ((*n).to_owned(), *o)).collect();
    let mut out = build_row_description(&owned_cols);
    for row in rows {
        let mut d = Vec::new();
        d.extend_from_slice(&(row.len() as u16).to_be_bytes());
        for cell in row {
            match cell {
                Some(bytes) => {
                    d.extend_from_slice(&(bytes.len() as u32).to_be_bytes());
                    d.extend_from_slice(bytes);
                }
                None => d.extend_from_slice(&(-1i32).to_be_bytes()),
            }
        }
        push_pg_frame(&mut out, b'D', &d);
    }
    push_pg_frame(
        &mut out,
        b'C',
        format!("SELECT {}\0", rows.len()).as_bytes(),
    );
    push_pg_frame(&mut out, b'Z', b"I");
    out
}

fn decode_data_row(payload: &[u8]) -> Result<Vec<Option<String>>, &'static str> {
    if payload.len() < 2 {
        return Err("protocol_invalid");
    }
    let count = u16::from_be_bytes([payload[0], payload[1]]) as usize;
    let mut pos = 2usize;
    let mut out = Vec::with_capacity(count);
    for _ in 0..count {
        if pos + 4 > payload.len() {
            return Err("protocol_invalid");
        }
        let raw_len = i32::from_be_bytes([
            payload[pos],
            payload[pos + 1],
            payload[pos + 2],
            payload[pos + 3],
        ]);
        pos += 4;
        if raw_len < 0 {
            out.push(None);
        } else {
            let len = raw_len as usize;
            if pos + len > payload.len() {
                return Err("protocol_invalid");
            }
            let text = std::str::from_utf8(&payload[pos..pos + len])
                .map_err(|_| "protocol_invalid")?
                .to_owned();
            pos += len;
            out.push(Some(text));
        }
    }
    Ok(out)
}

async fn exec_pg_simple(
    upstream: &mut Box<dyn ConnectionStream>,
    sql: &str,
) -> Result<Vec<Vec<Option<String>>>, &'static str> {
    let mut req = Vec::with_capacity(6 + sql.len());
    push_pg_frame(&mut req, b'Q', format!("{sql}\0").as_bytes());
    upstream.write_all(&req).await.map_err(|_| "io_error")?;
    upstream.flush().await.map_err(|_| "io_error")?;

    let mut rows = Vec::new();
    let mut failed = false;
    loop {
        let (tag, payload) = read_pg_frame(upstream, MAX_PG_FRAME).await?;
        match tag {
            b'D' => rows.push(decode_data_row(&payload)?),
            b'E' => failed = true,
            b'Z' => break,
            _ => {}
        }
    }
    if failed {
        return Err("upstream_query_failed");
    }
    Ok(rows)
}

struct PgCatalog {
    columns: BTreeMap<(String, String), u32>,
}

impl PgCatalog {
    fn lookup(&self, table: &str, col: &str) -> Option<u32> {
        self.columns
            .get(&(table.to_ascii_lowercase(), col.to_ascii_lowercase()))
            .copied()
    }
}

async fn initialize_pg_session(
    upstream: &mut Box<dyn ConnectionStream>,
    policy: &SqlGuardPolicy,
) -> Result<PgCatalog, &'static str> {
    let init_sql = format!(
        "SET SESSION CHARACTERISTICS AS TRANSACTION READ ONLY; SET default_transaction_read_only = on; SET statement_timeout = {};",
        policy.limits.timeout_ms
    );
    exec_pg_simple(upstream, &init_sql).await?;
    let meta = exec_pg_simple(
        upstream,
        "SELECT current_database()::text, current_setting('transaction_read_only'), current_setting('server_version_num')",
    )
    .await?;
    let first = meta.first().ok_or("pg_session_check_failed")?;
    if first.len() < 3 {
        return Err("pg_session_check_failed");
    }
    let db = first[0].as_deref().unwrap_or_default();
    let ro = first[1].as_deref().unwrap_or_default();
    let ver: u32 = first[2]
        .as_deref()
        .and_then(|s| s.parse().ok())
        .unwrap_or(0);
    if !db.eq_ignore_ascii_case(&policy.database)
        || ro != "on"
        || !is_supported_postgres_version_num(ver)
    {
        return Err("pg_session_verification_failed");
    }

    let col_rows = exec_pg_simple(
        upstream,
        "SELECT c.relname::text, a.attname::text, a.atttypid::text \
         FROM pg_catalog.pg_class c \
         JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace \
         JOIN pg_catalog.pg_attribute a ON a.attrelid = c.oid \
         WHERE n.nspname = 'public' AND c.relkind IN ('r', 'p') AND a.attnum > 0 AND NOT a.attisdropped",
    )
    .await?;

    let mut columns = BTreeMap::new();
    for r in col_rows {
        if r.len() >= 3
            && let (Some(t), Some(c), Some(oid_str)) = (&r[0], &r[1], &r[2])
            && let Ok(oid) = oid_str.parse::<u32>()
        {
            columns.insert((t.to_ascii_lowercase(), c.to_ascii_lowercase()), oid);
        }
    }
    for tbl in &policy.tables {
        for col in &tbl.columns {
            if !columns.contains_key(&(tbl.name.to_ascii_lowercase(), col.to_ascii_lowercase())) {
                return Err("pg_catalog_mismatch");
            }
        }
    }
    Ok(PgCatalog { columns })
}

pub async fn verify_postgres_guarded_upstream(
    upstream: &mut Box<dyn ConnectionStream>,
    policy: &SqlGuardPolicy,
) -> Result<(), &'static str> {
    timeout(INIT_TIMEOUT, initialize_pg_session(upstream, policy))
        .await
        .map_err(|_| "pg_session_timeout")??;
    Ok(())
}

pub async fn discover_postgres_catalog(
    upstream: &mut Box<dyn ConnectionStream>,
    database: &str,
) -> Result<Vec<crate::policy::SqlTableRule>, &'static str> {
    let probe_policy = SqlGuardPolicy {
        database: database.to_owned(),
        tables: Vec::new(),
        allow_catalog: true,
        limits: crate::policy::QueryLimits::default(),
    };
    let catalog = timeout(INIT_TIMEOUT, initialize_pg_session(upstream, &probe_policy))
        .await
        .map_err(|_| "pg_session_timeout")??;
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

fn build_upstream_extended_query(
    q: &PgCompiledQuery,
    client_params: &[String],
) -> Result<Vec<u8>, &'static str> {
    if client_params.len() != q.client_param_oids.len() {
        return Err("PARAMETER_DENIED");
    }
    let mut parse = vec![0]; // unnamed statement
    parse.extend_from_slice(q.sql.as_bytes());
    parse.push(0);
    parse.extend_from_slice(&(q.bound_values.len() as u16).to_be_bytes());

    let mut bind = vec![0, 0, 0, 0]; // unnamed portal, unnamed statement, 0 format codes (text)
    bind.extend_from_slice(&(q.bound_values.len() as u16).to_be_bytes());
    for (oid, source) in &q.bound_values {
        parse.extend_from_slice(&oid.to_be_bytes());
        let val = match source {
            PgValueSource::Literal(s) => s.as_str(),
            PgValueSource::ClientParam(idx) => client_params
                .get(*idx)
                .map(String::as_str)
                .ok_or("PARAMETER_DENIED")?,
        };
        if !pg_oid_accepts(*oid, val) {
            return Err("PARAMETER_DENIED");
        }
        bind.extend_from_slice(&(val.len() as u32).to_be_bytes());
        bind.extend_from_slice(val.as_bytes());
    }
    bind.extend_from_slice(&[0, 0]); // all result columns text format

    let mut out = Vec::new();
    push_pg_frame(&mut out, b'P', &parse);
    push_pg_frame(&mut out, b'B', &bind);
    push_pg_frame(&mut out, b'D', b"P\0");
    push_pg_frame(&mut out, b'E', &[0; 5]);
    push_pg_frame(&mut out, b'S', &[]);
    Ok(out)
}

async fn run_upstream_extended_read(
    upstream: &mut Box<dyn ConnectionStream>,
    request_bytes: &[u8],
    columns: &[(String, u32)],
    include_row_desc: bool,
    max_rows: usize,
    max_bytes: usize,
) -> Result<(Vec<u8>, u64), &'static str> {
    upstream
        .write_all(request_bytes)
        .await
        .map_err(|_| "io_error")?;
    upstream.flush().await.map_err(|_| "io_error")?;

    let mut out = if include_row_desc {
        build_row_description(columns)
    } else {
        Vec::new()
    };
    let mut rows = 0u64;
    let mut limit_exceeded = false;
    let mut upstream_err = false;

    loop {
        let (tag, payload) = read_pg_frame(upstream, MAX_PG_FRAME).await?;
        match tag {
            b'1' | b'2' | b'T' | b'n' => {}
            b'D' => {
                rows += 1;
                if rows as usize > max_rows || out.len() + payload.len() + 5 > max_bytes {
                    limit_exceeded = true;
                } else {
                    push_pg_frame(&mut out, b'D', &payload);
                }
            }
            b'C' => {}
            b'E' => upstream_err = true,
            b'Z' => break,
            _ => {}
        }
    }

    if limit_exceeded {
        return Err("result_limit");
    }
    if upstream_err {
        return Err("upstream_error");
    }
    push_pg_frame(&mut out, b'C', format!("SELECT {rows}\0").as_bytes());
    Ok((out, rows))
}

pub async fn serve(
    mut client: DuplexStream,
    mut upstream: Box<dyn ConnectionStream>,
    policy: SqlGuardPolicy,
    session: GuardedSessionContext,
) -> &'static str {
    let catalog = match timeout(INIT_TIMEOUT, initialize_pg_session(&mut upstream, &policy)).await {
        Ok(Ok(c)) => c,
        _ => {
            let err = pg_error_reply(Uuid::nil(), "SESSION_VERIFICATION_FAILED", false);
            let _ = client.write_all(&err).await;
            let _ = client.flush().await;
            return "experimental_guard_error";
        }
    };

    let mut parsed_extended: BTreeMap<String, Result<PgPlan, crate::sql_mysql::SqlCompileError>> =
        BTreeMap::new();
    let mut bound_portals: BTreeMap<String, (String, Vec<String>)> = BTreeMap::new();
    let mut extended_error: Option<Vec<u8>> = None;

    loop {
        if !session.runtime.is_enabled() {
            return "experimental_feature_disabled";
        }
        let (tag, payload) = match read_pg_frame(&mut client, MAX_CLIENT_FRAME).await {
            Ok(f) => f,
            Err("eof") => return "client_closed",
            Err("frame_limit") => {
                let err = pg_error_reply(Uuid::nil(), "REQUEST_TOO_LARGE", true);
                let _ = client.write_all(&err).await;
                return "closed";
            }
            Err(_) => return "client_closed",
        };

        match tag {
            b'X' => return "closed",
            b'Q' => {
                let started = Instant::now();
                let Some(sql_bytes) = payload.strip_suffix(&[0]) else {
                    return "closed";
                };
                let stmt_kind = statement_kind(sql_bytes);
                let raw_sql =
                    String::from_utf8_lossy(&sql_bytes[..sql_bytes.len().min(512)]).into_owned();
                let compiled =
                    compile_pg_sql(sql_bytes, &policy, false, |t, c| catalog.lookup(t, c));

                let (groups, summary, static_denial, denied_object, plan_opt) = match compiled {
                    Ok(plan) => {
                        let (g, s): (&[&str], String) = match &plan {
                            PgPlan::Probe => (&["select"], "SELECT 1".into()),
                            PgPlan::Database => (&["catalog"], "SELECT CURRENT_DATABASE()".into()),
                            PgPlan::Tables => (&["catalog"], "SHOW TABLES".into()),
                            PgPlan::Describe(t) => (&["catalog"], format!("DESCRIBE {t}")),
                            PgPlan::Query(q) => (&["select"], format!("SELECT {}", q.table)),
                        };
                        (g, s, None, None, Some(plan))
                    }
                    Err(err) => (
                        &["select"][..],
                        stmt_kind.unwrap_or("SQL").to_owned(),
                        Some(err.code),
                        err.denied_object,
                        None,
                    ),
                };

                let eval = match session
                    .evaluate_and_record(GuardedOperationRequest {
                        protocol: "postgres",
                        operation: "query",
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
                    let reply = pg_error_reply(eval.operation_id, reason, true);
                    if client.write_all(&reply).await.is_err() || client.flush().await.is_err() {
                        return "client_closed";
                    }
                    continue;
                }

                let Some(plan) = plan_opt else {
                    continue;
                };
                match plan {
                    PgPlan::Probe => {
                        let out =
                            build_local_simple_result(&[("?column?", 23)], &[vec![Some(b"1")]]);
                        if client.write_all(&out).await.is_err() || client.flush().await.is_err() {
                            return "client_closed";
                        }
                        let _ = session
                            .complete_operation(
                                eval.operation_id,
                                "ok",
                                1,
                                out.len() as u64,
                                started.elapsed(),
                                false,
                            )
                            .await;
                    }
                    PgPlan::Database => {
                        let out = build_local_simple_result(
                            &[("current_database", 25)],
                            &[vec![Some(policy.database.as_bytes())]],
                        );
                        if client.write_all(&out).await.is_err() || client.flush().await.is_err() {
                            return "client_closed";
                        }
                        let _ = session
                            .complete_operation(
                                eval.operation_id,
                                "ok",
                                1,
                                out.len() as u64,
                                started.elapsed(),
                                false,
                            )
                            .await;
                    }
                    PgPlan::Tables => {
                        let rows: Vec<Vec<Option<&[u8]>>> = policy
                            .tables
                            .iter()
                            .map(|t| vec![Some(t.name.as_bytes())])
                            .collect();
                        let out = build_local_simple_result(&[("tablename", 25)], &rows);
                        if client.write_all(&out).await.is_err() || client.flush().await.is_err() {
                            return "client_closed";
                        }
                        let _ = session
                            .complete_operation(
                                eval.operation_id,
                                "ok",
                                rows.len() as u64,
                                out.len() as u64,
                                started.elapsed(),
                                false,
                            )
                            .await;
                    }
                    PgPlan::Describe(tbl_name) => {
                        let Some(tbl) = policy
                            .tables
                            .iter()
                            .find(|t| t.name.eq_ignore_ascii_case(&tbl_name))
                        else {
                            continue;
                        };
                        let rows: Vec<Vec<Option<&[u8]>>> = tbl
                            .columns
                            .iter()
                            .map(|c| vec![Some(c.as_bytes())])
                            .collect();
                        let out = build_local_simple_result(&[("column_name", 25)], &rows);
                        if client.write_all(&out).await.is_err() || client.flush().await.is_err() {
                            return "client_closed";
                        }
                        let _ = session
                            .complete_operation(
                                eval.operation_id,
                                "ok",
                                rows.len() as u64,
                                out.len() as u64,
                                started.elapsed(),
                                false,
                            )
                            .await;
                    }
                    PgPlan::Query(q) => {
                        let Ok(req) = build_upstream_extended_query(&q, &[]) else {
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
                            let reply = pg_error_reply(eval.operation_id, "PARAMETER_DENIED", true);
                            let _ = client.write_all(&reply).await;
                            let _ = client.flush().await;
                            continue;
                        };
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
                        match timeout(
                            op_timeout,
                            run_upstream_extended_read(
                                &mut upstream,
                                &req,
                                &q.columns,
                                true,
                                max_rows,
                                max_bytes,
                            ),
                        )
                        .await
                        {
                            Ok(Ok((mut body, rows))) => {
                                push_pg_frame(&mut body, b'Z', b"I");
                                if client.write_all(&body).await.is_err()
                                    || client.flush().await.is_err()
                                {
                                    let _ = session
                                        .complete_operation(
                                            eval.operation_id,
                                            "interrupted",
                                            rows,
                                            body.len() as u64,
                                            started.elapsed(),
                                            true,
                                        )
                                        .await;
                                    return "client_closed";
                                }
                                if let Err(stop) = session
                                    .complete_operation(
                                        eval.operation_id,
                                        "ok",
                                        rows,
                                        body.len() as u64,
                                        started.elapsed(),
                                        false,
                                    )
                                    .await
                                {
                                    return stop;
                                }
                            }
                            Ok(Err("result_limit")) => {
                                let reply = pg_error_reply(eval.operation_id, "RESULT_LIMIT", true);
                                let _ = client.write_all(&reply).await;
                                let _ = client.flush().await;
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
            // Extended Query: Parse ('P')
            b'P' => {
                if extended_error.is_some() {
                    continue;
                }
                let mut split = payload.splitn(3, |&b| b == 0);
                let (Some(stmt_bytes), Some(sql_bytes)) = (split.next(), split.next()) else {
                    return "closed";
                };
                let Ok(stmt_name) = std::str::from_utf8(stmt_bytes) else {
                    return "closed";
                };
                let compiled =
                    compile_pg_sql(sql_bytes, &policy, true, |t, c| catalog.lookup(t, c));
                match &compiled {
                    Ok(_) => {
                        parsed_extended.insert(stmt_name.to_owned(), compiled);
                        let mut ack = Vec::new();
                        push_pg_frame(&mut ack, b'1', &[]);
                        if client.write_all(&ack).await.is_err() {
                            return "client_closed";
                        }
                    }
                    Err(err) => {
                        let started = Instant::now();
                        let eval = match session
                            .evaluate_and_record(GuardedOperationRequest {
                                protocol: "postgres",
                                operation: "parse",
                                groups: &["select", "prepared"],
                                statement_kind: statement_kind(sql_bytes),
                                summary_label: "PARSE SQL".into(),
                                raw_operation: Some(&String::from_utf8_lossy(sql_bytes)),
                                static_denial: Some(err.code),
                                denied_object: err.denied_object.clone(),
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
                        extended_error = Some(pg_error_reply(
                            eval.operation_id,
                            eval.denial.unwrap_or(err.code),
                            false,
                        ));
                    }
                }
            }
            // Extended Query: Bind ('B')
            b'B' => {
                if extended_error.is_some() {
                    continue;
                }
                let Some(p_end) = payload.iter().position(|&b| b == 0) else {
                    return "closed";
                };
                let Ok(portal_name) = std::str::from_utf8(&payload[..p_end]) else {
                    return "closed";
                };
                let rest = &payload[p_end + 1..];
                let Some(s_end) = rest.iter().position(|&b| b == 0) else {
                    return "closed";
                };
                let Ok(stmt_name) = std::str::from_utf8(&rest[..s_end]) else {
                    return "closed";
                };
                let mut cur = &rest[s_end + 1..];
                if cur.len() < 2 {
                    return "closed";
                }
                let fmt_count = u16::from_be_bytes([cur[0], cur[1]]) as usize;
                cur = &cur[2..];
                if cur.len() < fmt_count * 2 + 2 {
                    return "closed";
                }
                for i in 0..fmt_count {
                    if u16::from_be_bytes([cur[i * 2], cur[i * 2 + 1]]) != 0 {
                        extended_error =
                            Some(pg_error_reply(Uuid::nil(), "QUERY_UNSUPPORTED", false));
                    }
                }
                cur = &cur[fmt_count * 2..];
                if extended_error.is_some() {
                    continue;
                }
                let param_count = u16::from_be_bytes([cur[0], cur[1]]) as usize;
                cur = &cur[2..];
                let mut params = Vec::with_capacity(param_count);
                let mut bad_param = false;
                for _ in 0..param_count {
                    if cur.len() < 4 {
                        return "closed";
                    }
                    let len = i32::from_be_bytes([cur[0], cur[1], cur[2], cur[3]]);
                    cur = &cur[4..];
                    if len < 0 || cur.len() < len as usize {
                        bad_param = true;
                        break;
                    }
                    let Ok(val) = std::str::from_utf8(&cur[..len as usize]) else {
                        bad_param = true;
                        break;
                    };
                    params.push(val.to_owned());
                    cur = &cur[len as usize..];
                }
                if bad_param {
                    extended_error = Some(pg_error_reply(Uuid::nil(), "PARAMETER_DENIED", false));
                    continue;
                }
                bound_portals.insert(portal_name.to_owned(), (stmt_name.to_owned(), params));
                let mut ack = Vec::new();
                push_pg_frame(&mut ack, b'2', &[]);
                if client.write_all(&ack).await.is_err() {
                    return "client_closed";
                }
            }
            // Extended Query: Describe ('D')
            b'D' => {
                if extended_error.is_some() || payload.len() < 2 {
                    continue;
                }
                let kind = payload[0];
                let name = std::str::from_utf8(&payload[1..payload.len() - 1]).unwrap_or_default();
                let stmt_name = if kind == b'P' {
                    bound_portals
                        .get(name)
                        .map(|(s, _)| s.as_str())
                        .unwrap_or("")
                } else {
                    name
                };
                if let Some(Ok(PgPlan::Query(q))) = parsed_extended.get(stmt_name) {
                    let mut desc = Vec::new();
                    if kind == b'S' {
                        let mut t = Vec::new();
                        t.extend_from_slice(&(q.client_param_oids.len() as u16).to_be_bytes());
                        for oid in &q.client_param_oids {
                            t.extend_from_slice(&oid.to_be_bytes());
                        }
                        push_pg_frame(&mut desc, b't', &t);
                    }
                    desc.extend_from_slice(&build_row_description(&q.columns));
                    if client.write_all(&desc).await.is_err() {
                        return "client_closed";
                    }
                }
            }
            // Extended Query: Execute ('E')
            b'E' => {
                if extended_error.is_some() {
                    continue;
                }
                let started = Instant::now();
                let Some(p_end) = payload.iter().position(|&b| b == 0) else {
                    return "closed";
                };
                let portal_name = std::str::from_utf8(&payload[..p_end]).unwrap_or_default();
                let Some((stmt_name, params)) = bound_portals.get(portal_name).cloned() else {
                    extended_error = Some(pg_error_reply(Uuid::nil(), "PROTOCOL_INVALID", false));
                    continue;
                };
                let Some(Ok(PgPlan::Query(q))) = parsed_extended.get(&stmt_name).cloned() else {
                    extended_error = Some(pg_error_reply(Uuid::nil(), "QUERY_UNSUPPORTED", false));
                    continue;
                };
                let summary = format!("EXECUTE SELECT {}", q.table);
                let eval = match session
                    .evaluate_and_record(GuardedOperationRequest {
                        protocol: "postgres",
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
                    extended_error = Some(pg_error_reply(eval.operation_id, reason, false));
                    continue;
                }
                let Ok(req) = build_upstream_extended_query(&q, &params) else {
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
                    extended_error =
                        Some(pg_error_reply(eval.operation_id, "PARAMETER_DENIED", false));
                    continue;
                };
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
                let op_timeout = Duration::from_millis(u64::from(policy.limits.timeout_ms));
                match timeout(
                    op_timeout,
                    run_upstream_extended_read(
                        &mut upstream,
                        &req,
                        &q.columns,
                        false,
                        policy.limits.rows as usize,
                        max_bytes,
                    ),
                )
                .await
                {
                    Ok(Ok((body, rows))) => {
                        if client.write_all(&body).await.is_err() {
                            let _ = session
                                .complete_operation(
                                    eval.operation_id,
                                    "interrupted",
                                    rows,
                                    body.len() as u64,
                                    started.elapsed(),
                                    true,
                                )
                                .await;
                            return "client_closed";
                        }
                        let _ = session
                            .complete_operation(
                                eval.operation_id,
                                "ok",
                                rows,
                                body.len() as u64,
                                started.elapsed(),
                                false,
                            )
                            .await;
                    }
                    Ok(Err("result_limit")) => {
                        let _ = session
                            .complete_operation(
                                eval.operation_id,
                                "result_limit",
                                0,
                                0,
                                started.elapsed(),
                                false,
                            )
                            .await;
                        extended_error =
                            Some(pg_error_reply(eval.operation_id, "RESULT_LIMIT", false));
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
            // Close ('C')
            b'C' => {
                if extended_error.is_none() && payload.len() >= 2 {
                    let name =
                        std::str::from_utf8(&payload[1..payload.len() - 1]).unwrap_or_default();
                    if payload[0] == b'P' {
                        bound_portals.remove(name);
                    } else {
                        parsed_extended.remove(name);
                    }
                    let mut ack = Vec::new();
                    push_pg_frame(&mut ack, b'3', &[]);
                    let _ = client.write_all(&ack).await;
                }
            }
            // Sync ('S') or Flush ('H')
            b'S' => {
                let mut sync_out = extended_error.take().unwrap_or_default();
                push_pg_frame(&mut sync_out, b'Z', b"I");
                if client.write_all(&sync_out).await.is_err() || client.flush().await.is_err() {
                    return "client_closed";
                }
            }
            b'H' => {
                if client.flush().await.is_err() {
                    return "client_closed";
                }
            }
            _ => {
                let reply = pg_error_reply(Uuid::nil(), "QUERY_UNSUPPORTED", true);
                if client.write_all(&reply).await.is_err() || client.flush().await.is_err() {
                    return "client_closed";
                }
            }
        }
    }
}
