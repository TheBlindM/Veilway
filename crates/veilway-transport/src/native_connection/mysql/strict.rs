//! The only sender on an enforced connection. No byte relay, no WireObserver.
//! Complete requests go through a closed compiler and a durable decision before
//! any business packet is sent. All client-visible metadata is reconstructed.
mod activity;

use std::{collections::BTreeMap, time::Duration};

use super::{
    super::{
        client_auth,
        operation_guard::Guard,
        protocol_failure,
        tcp::{Startup, Upstream},
        upstream,
    },
    Flags, LocalLogin, Stream, authenticate,
    catalog::Catalog,
    local_login,
    prepared::{Projection, Statement},
    wire::{self, Fault, Reader, Rows, local_column, put_value},
    write_packet,
};
use tokio::{
    io::{AsyncReadExt, DuplexStream},
    sync::{Semaphore, SemaphorePermit},
    time::{Instant, timeout, timeout_at},
};
use uuid::Uuid;
use veilway_domain::{DomainError, ErrorCode, MysqlReadPolicy, MysqlTable};
use veilway_policy::mysql_read::{Plan, plan_traced};

const TIMEOUT: Duration = Duration::from_millis(250);
const DELIVERY: Duration = Duration::from_secs(5);
const MIB: usize = 1024 * 1024;
static BUFFER: Semaphore = Semaphore::const_new(128 * MIB);

type Stop<T> = Result<T, &'static str>;
fn reserve(bytes: usize) -> Result<SemaphorePermit<'static>, DomainError> {
    BUFFER
        .try_acquire_many(bytes as u32)
        .map_err(|_| DomainError::new(ErrorCode::RateLimited, "MySQL query capacity reached"))
}

async fn open(
    up: Upstream<'_>,
    policy: &MysqlReadPolicy,
) -> Result<(Stream, Catalog), DomainError> {
    policy.validate()?;
    if !up.target.tls || up.target.database.as_deref() != Some(policy.database.as_str()) {
        return Err(DomainError::validation(
            "MySQL query-only access requires TLS and the policy database",
        ));
    }
    let identity = upstream::identity(up.state, up.application).await?;
    // No client flags, collation, schema name, packet size or optional login
    // attributes survive the boundary between these two protocol sessions.
    let login = LocalLogin {
        flags: Flags::CLIENT_LONG_PASSWORD
            | Flags::CLIENT_LONG_FLAG
            | Flags::CLIENT_TRANSACTIONS
            | Flags::CLIENT_PROTOCOL_41
            | Flags::CLIENT_SECURE_CONNECTION
            | Flags::CLIENT_PLUGIN_AUTH,
        database: None,
        collation: 255,
        max_packet: 8 * MIB as u32,
    };
    let mut stream = authenticate(
        up.target,
        &up.application.config,
        identity,
        Some(login),
        up.dialer,
    )
    .await
    .map_err(|e| protocol_failure(e, "MySQL handshake failed"))?
    .stream;
    let catalog = Catalog::open(&mut stream, policy).await.map_err(|fault| {
        let reason = match fault {
            Fault::Drift => {
                return DomainError::new(
                    ErrorCode::Conflict,
                    "MySQL 8.4 session or selected base tables failed verification",
                );
            }
            Fault::Limit => "MySQL catalog exceeds query-only inspection limits",
            _ => "MySQL query-only initialization or schema check failed",
        };
        DomainError::new(ErrorCode::UpstreamUnavailable, reason)
    })?;
    Ok((stream, catalog))
}

pub(in super::super) async fn catalog(
    up: Upstream<'_>,
    policy: &MysqlReadPolicy,
) -> Result<(Vec<MysqlTable>, String), DomainError> {
    let _capacity = reserve(5 * MIB)?;
    let (_, catalog) = open(up, policy).await?;
    Ok((catalog.available(), catalog.signature))
}

pub(in super::super) struct StrictMysql {
    stream: Stream,
    catalog: Catalog,
    sequence: u8,
    statements: BTreeMap<u32, Statement>,
    last_id: u32,
    _capacity: SemaphorePermit<'static>,
}

pub(in super::super) async fn strict_login(
    client: &mut DuplexStream,
    startup: Startup<'_>,
    policy: &MysqlReadPolicy,
    expected_fingerprint: &str,
) -> Result<StrictMysql, DomainError> {
    let mut sequence = 0;
    let result = async {
        let login = local_login(client, &mut sequence, startup.verifier, true)
            .await
            .map_err(|_| client_auth::rejected())?;
        if login
            .database
            .as_ref()
            .is_some_and(|db| !db.is_empty() && db != policy.database.as_bytes())
            || policy.tables.is_empty()
            || expected_fingerprint.is_empty()
        {
            return Err(DomainError::capability_denied(
                "MySQL database not authorized",
            ));
        }
        let capacity = reserve(3 * MIB)?;
        let _scratch = reserve(3 * MIB)?;
        let (stream, catalog) = open(startup.upstream, policy).await?;
        if catalog.signature != expected_fingerprint {
            return Err(DomainError::new(
                ErrorCode::Conflict,
                "MySQL catalog changed",
            ));
        }
        Ok(StrictMysql {
            stream,
            catalog,
            sequence,
            statements: BTreeMap::new(),
            last_id: 0,
            _capacity: capacity,
        })
    }
    .await;
    if result.is_err() {
        let _ = write_packet(
            client,
            &mut sequence,
            b"\xff\x15\x04#28000Veilway MySQL connection failed: policy or authentication",
        )
        .await;
    }
    result
}

/// Parameters are never interpreted as SQL. Every variant that may write to
/// MySQL owns a newly generated payload.
enum Action {
    Local(&'static str, Rows),
    Ok,
    Quit,
    Query(Vec<u8>, Projection),
    Prepare(Vec<u8>, Projection, usize),
    Execute(Vec<u8>, u32),
    Close(Vec<u8>),
}

impl Action {
    fn payload(&self) -> Option<&[u8]> {
        match self {
            Self::Query(data, _)
            | Self::Prepare(data, ..)
            | Self::Execute(data, _)
            | Self::Close(data) => Some(data),
            _ => None,
        }
    }
    fn needs_catalog(&self) -> bool {
        matches!(
            self,
            Self::Query(..) | Self::Prepare(..) | Self::Execute(..)
        )
    }
}

struct Reply {
    packets: Vec<Vec<u8>>,
    rows: u64,
    outcome: &'static str,
    stop: Option<&'static str>,
}
impl Reply {
    fn new(packets: Vec<Vec<u8>>, rows: u64, outcome: &'static str) -> Self {
        Self {
            packets,
            rows,
            outcome,
            stop: None,
        }
    }
    fn bytes(&self) -> u64 {
        self.packets.iter().map(|p| p.len() as u64 + 4).sum()
    }
    fn client_packets(&self) -> impl Iterator<Item = (u8, &[u8])> {
        self.packets
            .iter()
            .enumerate()
            .map(|(i, packet)| ((i + 1) as u8, packet.as_slice()))
    }

    // Reuse the exact sequence numbers and headers used by delivery. The
    // encrypted stream receives no handshake packets, upstream diagnostics
    // or rows that failed the catalog, result-size or framing checks.
    async fn record(&self, guard: &Guard) -> Stop<()> {
        for (seq, packet) in self.client_packets() {
            let header = wire::header(seq, packet).map_err(|_| "mysql_protocol_invalid")?;
            guard.record_content("mysql", &header).await?;
            guard.record_content("mysql", packet).await?;
        }
        Ok(())
    }

    fn error(
        id: Uuid,
        reason: &'static str,
        outcome: &'static str,
        stop: Option<&'static str>,
    ) -> Self {
        // ER_SPECIFIC_ACCESS_DENIED_ERROR (42000). No raw SQL, upstream
        // exception wording or unapproved object names leave the gateway.
        let mut err = b"\xff\xcb\x04#42000".to_vec();
        err.extend_from_slice(format!("VW_{reason} ({id})").as_bytes());
        Self {
            packets: vec![err],
            rows: 0,
            outcome,
            stop,
        }
    }
}

fn local(plan: Plan, policy: &MysqlReadPolicy, catalog: &Catalog) -> Stop<Action> {
    let single = |name: &str, items: Vec<&str>| {
        let rows = items
            .iter()
            .map(|text| {
                let mut row = vec![];
                put_value(&mut row, text.as_bytes());
                row
            })
            .collect();
        Action::Local(
            "catalog",
            Rows {
                columns: vec![local_column(name)],
                rows,
            },
        )
    };
    Ok(match plan {
        Plan::Probe => Action::Local(
            "ping",
            Rows {
                columns: vec![
                    mysql_common::packets::Column::new(
                        mysql_common::constants::ColumnType::MYSQL_TYPE_LONG,
                    )
                    .with_name(b"1")
                    .with_character_set(63)
                    .with_column_length(1),
                ],
                rows: vec![vec![1, b'1']],
            },
        ),
        Plan::Database => single("DATABASE()", vec![&policy.database]),
        Plan::Tables => single(
            &format!("Tables_in_{}", policy.database),
            policy.tables.iter().map(|t| t.name.as_str()).collect(),
        ),
        Plan::Describe(name) => {
            let table = policy
                .tables
                .iter()
                .find(|t| t.name == name)
                .ok_or("RESOURCE_DENIED")?;
            let columns = ["Field", "Type", "Null", "Key", "Default", "Extra"]
                .iter()
                .map(|name| local_column(name))
                .collect();
            let mut rows = vec![];
            for column in &table.columns {
                let mut row = vec![];
                put_value(&mut row, column.as_bytes());
                put_value(
                    &mut row,
                    catalog
                        .description(&name, column)
                        .map_err(|_| "CATALOG_CHANGED")?
                        .as_bytes(),
                );
                row.extend_from_slice(&[0, 0, 0xfb, 0]);
                rows.push(row);
            }
            Action::Local("catalog", Rows { columns, rows })
        }
        Plan::Query { .. } => return Err("QUERY_UNSUPPORTED"),
    })
}

fn operation(command: u8) -> &'static str {
    match command {
        1 => "quit",
        2 => "init_db",
        3 => "query",
        14 => "ping",
        22 => "prepare",
        23 => "execute",
        25 => "close",
        _ => "unsupported",
    }
}

fn statement_id(data: &[u8]) -> Stop<u32> {
    let id = data
        .get(..4)
        .and_then(|bytes| bytes.try_into().ok())
        .ok_or("STATEMENT_INVALID")?;
    Ok(u32::from_le_bytes(id))
}

impl StrictMysql {
    #[cfg(test)]
    fn plan(&mut self, packet: &[u8], policy: &MysqlReadPolicy) -> Stop<Action> {
        self.plan_packet(packet, policy, &Default::default())
    }

    fn plan_packet(
        &mut self,
        packet: &[u8],
        policy: &MysqlReadPolicy,
        trace: &veilway_policy::SqlTrace,
    ) -> Stop<Action> {
        let (&command, data) = packet.split_first().ok_or("PROTOCOL_INVALID")?;
        match command {
            1 if data.is_empty() => Ok(Action::Quit),
            14 if data.is_empty() => Ok(Action::Ok),
            2 if data == policy.database.as_bytes() => Ok(Action::Ok),
            2 => Err("RESOURCE_DENIED"),
            3 | 22 => {
                let prepare = command == 22;
                let (plan, kinds) = plan_traced(
                    data,
                    policy,
                    prepare,
                    |table, column| self.catalog.kind(table, column),
                    trace,
                )?;
                let Plan::Query {
                    sql,
                    table,
                    columns,
                    params,
                } = plan
                else {
                    if prepare {
                        return Err("QUERY_UNSUPPORTED");
                    }
                    return local(plan, policy, &self.catalog);
                };
                if kinds.len() != params || params > 64 || (!prepare && params != 0) {
                    return Err("QUERY_UNSUPPORTED");
                }
                let projection = Projection {
                    table,
                    columns,
                    params: kinds,
                };
                let mut bytes = vec![if prepare { 22 } else { 3 }];
                bytes.extend_from_slice(sql.as_bytes());
                if !prepare {
                    return Ok(Action::Query(bytes, projection));
                }
                let charge = bytes.len()
                    + projection.columns.len() * 1024
                    + projection.params.len() * 32
                    + 512;
                if self.last_id == u32::MAX
                    || self.statements.len() >= 64
                    || charge + self.statements.values().map(|s| s.charge).sum::<usize>() > MIB
                {
                    return Err("QUERY_LIMIT");
                }
                Ok(Action::Prepare(bytes, projection, charge))
            }
            23 => {
                let id = statement_id(data)?;
                let stmt = self.statements.get_mut(&id).ok_or("STATEMENT_INVALID")?;
                let payload = stmt.execute(&data[4..]).map_err(|_| "PROTOCOL_INVALID")?;
                Ok(Action::Execute(payload, id))
            }
            25 if data.len() == 4 => {
                let id = statement_id(data)?;
                let stmt = self.statements.remove(&id).ok_or("STATEMENT_INVALID")?;
                let mut close = vec![25];
                close.extend_from_slice(&stmt.upstream_id.to_le_bytes());
                Ok(Action::Close(close))
            }
            1 | 14 | 25 => Err("PROTOCOL_INVALID"),
            _ => Err("QUERY_UNSUPPORTED"),
        }
    }

    async fn response(&mut self, policy: &MysqlReadPolicy, action: Action) -> wire::Result<Reply> {
        let limit = policy.limits.response_bytes as usize;
        let row_limit = policy.limits.rows as usize;
        let (projection, prepared) = match action {
            Action::Ok => return Ok(Reply::new(vec![wire::OK.to_vec()], 0, "local")),
            Action::Quit => {
                return Ok(Reply {
                    stop: Some("closed"),
                    ..Reply::new(vec![], 0, "local")
                });
            }
            Action::Close(_) => return Ok(Reply::new(vec![], 0, "success")),
            Action::Local(_, result) => {
                let n = result.rows.len();
                if n > row_limit {
                    return Err(Fault::Limit);
                }
                return Ok(Reply::new(result.packets(), n as u64, "local"));
            }
            Action::Prepare(_, projection, charge) => {
                let id = self.last_id.checked_add(1).ok_or(Fault::Limit)?;
                let (stmt, packets) = Statement::prepare(
                    &mut self.stream,
                    &self.catalog,
                    &policy.database,
                    projection,
                    id,
                    limit,
                    charge,
                )
                .await?;
                if self
                    .statements
                    .values()
                    .any(|s| s.upstream_id == stmt.upstream_id)
                {
                    return Err(Fault::Invalid);
                }
                self.last_id = id;
                self.statements.insert(id, stmt);
                return Ok(Reply::new(packets, 0, "success"));
            }
            Action::Query(_, projection) => (projection, None),
            Action::Execute(_, id) => {
                let stmt = self.statements.get(&id).ok_or(Fault::Invalid)?;
                (stmt.projection.clone(), Some(stmt))
            }
        };
        let result = Reader::new(&mut self.stream, limit)
            .result(projection.columns.len(), row_limit, prepared.is_some())
            .await?;
        self.catalog.check_columns(
            &policy.database,
            &projection.table,
            &projection.columns,
            &result.columns,
        )?;
        if prepared.is_some_and(|stmt| stmt.metadata != result.columns) {
            return Err(Fault::Drift);
        }
        let rows = result.rows.len() as u64;
        Ok(Reply::new(result.packets(), rows, "success"))
    }

    async fn decide(
        &mut self,
        client: &mut DuplexStream,
        first: u8,
        guard: &mut Guard,
        policy: &MysqlReadPolicy,
    ) -> Stop<(Uuid, Reply)> {
        let deadline = Instant::now() + Duration::from_millis(policy.limits.timeout_ms.into());
        let packet = match timeout_at(deadline, wire::request(client, first)).await {
            Err(_) => {
                drop(guard.begin("protocol", None, Some("TIMEOUT")).await?);
                return Err("mysql_query_timeout");
            }
            Ok(Ok(data)) => data,
            Ok(Err(fault)) => {
                let reason = if fault == Fault::Limit {
                    "REQUEST_TOO_LARGE"
                } else {
                    "PROTOCOL_INVALID"
                };
                drop(guard.begin("protocol", None, Some(reason)).await?);
                return Err("mysql_protocol_invalid");
            }
        };
        let mut op = operation(packet[0]);
        if let Some(limit) = guard.activity_limit() {
            if let Some(payload) = self.activity(&packet, &policy.database, limit) {
                guard.set_activity(payload);
            }
            if let Some(sql) = activity::request_sql(&packet) {
                guard.record_content("sql", sql).await?;
            }
        }
        let statement = match packet[0] {
            3 | 22 => veilway_policy::mysql_read::statement_kind(&packet[1..]),
            _ => None,
        };
        let trace = veilway_policy::SqlTrace::default();
        let action = match self.plan_packet(&packet, policy, &trace) {
            Ok(action) => action,
            Err(reason) => {
                let resource = trace
                    .take()
                    .filter(|_| activity::request_sql(&packet).is_some_and(|s| s != b"[REDACTED]"));
                let denied = guard
                    .begin_with_resource(op, statement, Some(reason), resource)
                    .await?;
                let id = denied.id;
                drop(denied);
                // Commands with no reply must not insert a stray ERR packet.
                // A bad binding also invalidates the connection's type cache.
                if matches!(packet[0], 1 | 24 | 25) {
                    return Err("mysql_protocol_invalid");
                }
                let stop = (reason == "PROTOCOL_INVALID"
                    || !matches!(packet[0], 2 | 3 | 14 | 22 | 23))
                .then_some("mysql_protocol_invalid");
                return Ok((id, Reply::error(id, reason, "denied", stop)));
            }
        };
        if let Action::Local(operation, _) = &action {
            op = operation;
        }
        let started = Instant::now();
        let (groups, description): (&[&str], String) = match &action {
            Action::Query(_, p) => (
                &["select"],
                format!("SELECT {} FROM {}", p.columns.join(", "), p.table),
            ),
            Action::Prepare(_, p, _) => (
                if guard.rules.denies("select") {
                    &["select"]
                } else {
                    &["prepared"]
                },
                format!("PREPARE SELECT {} FROM {}", p.columns.join(", "), p.table),
            ),
            Action::Execute(_, id) => {
                let p = &self
                    .statements
                    .get(id)
                    .ok_or("mysql_protocol_invalid")?
                    .projection;
                (
                    &["select", "prepared"],
                    format!("EXECUTE SELECT {} FROM {}", p.columns.join(", "), p.table),
                )
            }
            Action::Local("catalog", _) => (&["catalog"], format!("CATALOG {}", policy.database)),
            _ => (&[], String::new()),
        };
        if let Some(why) = guard.review_groups(groups, description).await? {
            let id = guard.begin(op, statement, Some(why)).await?.id;
            return Ok((id, Reply::error(id, why, "denied", None)));
        }
        let deadline = deadline + started.elapsed();
        if action.needs_catalog() {
            match timeout_at(deadline, self.catalog.recheck(&mut self.stream, policy)).await {
                Ok(Ok(())) => {}
                Ok(Err(_)) => {
                    drop(guard.begin(op, statement, Some("CATALOG_CHANGED")).await?);
                    return Err("mysql_catalog_changed");
                }
                Err(_) => {
                    drop(guard.begin(op, statement, Some("TIMEOUT")).await?);
                    return Err("mysql_query_timeout");
                }
            }
        }
        if Instant::now() >= deadline {
            drop(guard.begin(op, statement, Some("TIMEOUT")).await?);
            return Err("mysql_query_timeout");
        }
        let permit = guard.begin(op, statement, None).await?;
        let id = permit.id;
        // The durable commit has its own timeout. Never cancel it midway
        // through a normal query timeout or send with an expired budget.
        if Instant::now() >= deadline {
            drop(permit);
            guard.finish(id, "not_sent", 0, 0).await?;
            return Err("mysql_query_timeout");
        }
        let sent = match action.payload() {
            Some(payload) => matches!(
                timeout_at(
                    deadline.min(Instant::now() + TIMEOUT),
                    wire::send(&mut self.stream, 0, payload)
                )
                .await,
                Ok(Ok(()))
            ),
            None => true,
        };
        drop(permit);
        if !sent {
            guard.finish(id, "interrupted", 0, 0).await?;
            return Err("mysql_write_failed");
        }
        let response = match timeout_at(deadline, self.response(policy, action)).await {
            Ok(response) => response,
            Err(_) => {
                guard.finish(id, "interrupted", 0, 0).await?;
                return Err("mysql_query_timeout");
            }
        };
        let reply = match response {
            Ok(reply) if reply.bytes() <= policy.limits.response_bytes as u64 => reply,
            Ok(_) | Err(Fault::Limit) => Reply::error(
                id,
                "RESULT_LIMIT",
                "result_limit",
                Some("mysql_result_limit"),
            ),
            Err(Fault::Server(code)) => {
                activity::server_error(guard.activity_mut(), code);
                let outcome = if matches!(code, 1044 | 1045 | 1142 | 1143 | 1227) {
                    "upstream_denied"
                } else {
                    "upstream_error"
                };
                Reply::error(id, "UPSTREAM_ERROR", outcome, None)
            }
            Err(Fault::Drift) => Reply::error(
                id,
                "CATALOG_CHANGED",
                "interrupted",
                Some("mysql_catalog_changed"),
            ),
            Err(Fault::Interrupted | Fault::Invalid) => Reply::error(
                id,
                "UPSTREAM_INTERRUPTED",
                "interrupted",
                Some("mysql_protocol_invalid"),
            ),
        };
        if reply.outcome == "success" {
            self.record_prepared(guard.activity_mut());
        }
        if guard.activity_limit().is_some() {
            reply.record(guard).await?;
        }
        guard
            .finish(id, reply.outcome, reply.rows, reply.bytes())
            .await?;
        Ok((id, reply))
    }

    pub(in super::super) async fn serve(
        mut self,
        client: &mut DuplexStream,
        guard: &mut Guard,
        policy: &MysqlReadPolicy,
    ) -> &'static str {
        let acceptance = async {
            write_packet(client, &mut self.sequence, &[1, 3]).await?;
            write_packet(client, &mut self.sequence, wire::OK).await
        };
        if !matches!(timeout(DELIVERY, acceptance).await, Ok(Ok(()))) {
            return "client_error";
        }
        while let Ok(first) = client.read_u8().await {
            let Ok(_capacity) = reserve(4 * MIB + policy.limits.response_bytes as usize) else {
                let _ = guard.begin("protocol", None, Some("QUERY_LIMIT")).await;
                return "mysql_capacity_reached";
            };
            let (id, reply) = match self.decide(client, first, guard, policy).await {
                Ok(result) => result,
                Err(reason) => return reason,
            };
            let deliver = async {
                for (seq, data) in reply.client_packets() {
                    wire::send(client, seq, data).await?;
                }
                Ok::<_, Fault>(())
            };
            if !matches!(timeout(DELIVERY, deliver).await, Ok(Ok(()))) {
                guard.interrupted(id).await;
                return "client_error";
            }
            if let Some(reason) = reply.stop {
                return reason;
            }
        }
        "closed"
    }
}

#[cfg(test)]
mod tests {
    use super::super::catalog::tests::{policy, synthetic};
    use super::super::prepared::tests::statement;
    use super::*;
    use tokio::io::duplex;
    use veilway_domain::SessionActivityPayload as Activity;

    fn fixture() -> StrictMysql {
        let (stream, _) = duplex(4096);
        StrictMysql {
            stream: Box::new(stream),
            catalog: synthetic(),
            sequence: 2,
            statements: BTreeMap::new(),
            last_id: 0,
            _capacity: reserve(1).unwrap(),
        }
    }

    #[test]
    fn sql_attachment_is_only_the_client_query_or_prepare_field() {
        let sql = format!(
            "SELECT id FROM orders WHERE status='{}'",
            "示例".repeat(4000)
        );
        for command in [3, 22] {
            let packet = [&[command][..], sql.as_bytes()].concat();
            assert_eq!(activity::request_sql(&packet), Some(sql.as_bytes()));
        }
        assert_eq!(
            activity::request_sql(b"\x03CREATE USER demo IDENTIFIED BY 'hidden'"),
            Some(b"[REDACTED]".as_slice())
        );
        for packet in [
            b"\x11change-user".as_slice(),
            b"\x17\x01\0\0\0private-bind",
            b"\x18private-data",
        ] {
            assert!(activity::request_sql(packet).is_none());
        }
    }

    #[tokio::test]
    async fn recorded_packets_are_identical_to_delivery_for_binary_rows_prepare_and_errors() {
        let row = vec![0, 0, 4, 0, 0xff, 0x80, b'x'];
        let column = local_column("bytes");
        let rows = Rows {
            columns: vec![column.clone()],
            rows: vec![row; 260],
        };
        let prepare = vec![
            vec![0, 7, 0, 0, 0, 1, 0, 1, 0, 0, 0, 0],
            wire::describe(&column, "?"),
            wire::EOF.to_vec(),
            wire::describe(&column, "bytes"),
            wire::EOF.to_vec(),
        ];
        for reply in [
            Reply::new(prepare, 0, "success"),
            Reply::new(rows.packets(), 260, "success"),
            Reply::error(Uuid::nil(), "UPSTREAM_ERROR", "upstream_error", None),
            Reply::new(vec![wire::OK.to_vec()], 0, "local"),
            Reply::new(vec![], 0, "success"),
        ] {
            let mut recorded = vec![];
            let mut sent = vec![];
            for (i, (seq, packet)) in reply.client_packets().enumerate() {
                let header = wire::header(seq, packet).unwrap();
                assert_eq!(header[3], (i + 1) as u8);
                recorded.extend_from_slice(&header);
                recorded.extend_from_slice(packet);
                wire::send(&mut sent, seq, packet).await.unwrap();
            }
            assert_eq!(recorded.len() as u64, reply.bytes());
            assert_eq!(recorded, sent);
        }
    }

    #[test]
    fn activity_uses_local_statement_and_never_materializes_bound_data() {
        let mut session = fixture();
        let mut prepare = session.activity(b"\x16SELECT id FROM orders WHERE id=?", "shop", 9);
        session.last_id = 7;
        session.statements.insert(7, statement());
        session.record_prepared(prepare.as_mut());
        assert!(matches!(
            prepare,
            Some(Activity::MysqlStmtPrepare {
                stmt_id: Some(7),
                truncated: true,
                ..
            })
        ));
        let packet = b"\x17\x07\0\0\0private-bind";
        let mut execute = session.activity(packet, "shop", 9);
        activity::server_error(execute.as_mut(), 1142);
        assert!(matches!(
            execute,
            Some(Activity::MysqlStmtExecute {
                stmt_id: 7,
                sql: Some(sql),
                truncated: true,
                error_code: Some(1142),
                error_message: None,
                ..
            }) if sql == "SELECT id"
        ));
        let close = b"\x19\x07\0\0\0";
        assert!(matches!(
            session.activity(close, "shop", 9),
            Some(Activity::MysqlStmtClose { stmt_id: 7 })
        ));
        assert!(session.plan(close, &policy()).is_ok());
        assert!(matches!(
            session.activity(packet, "shop", 9),
            Some(Activity::MysqlStmtExecute {
                sql: None,
                stmt_id: 7,
                ..
            })
        ));
    }

    #[test]
    fn denied_sql_has_activity_but_login_and_opaque_packets_do_not() {
        let mut session = fixture();
        let packet = b"\x03DELETE FROM orders";
        assert!(session.plan(packet, &policy()).is_err());
        assert!(matches!(
            session.activity(packet, "shop", 256),
            Some(Activity::MysqlQuery { sql, database: Some(database), .. })
                if sql == "DELETE FROM orders" && database == "shop"
        ));
        assert!(matches!(
            session.activity(b"\x02other", "shop", 256),
            Some(Activity::MysqlInitDb { database, .. }) if database == "other"
        ));
        assert!(matches!(
            session.activity(b"\x1f", "shop", 256),
            Some(Activity::MysqlResetConnection { .. })
        ));
        for packet in [
            b"\x11private-login".as_slice(),
            b"\x18private-data",
            b"\x17\0",
        ] {
            assert!(session.activity(packet, "shop", 256).is_none());
        }
    }

    #[test]
    fn forbidden_operations_do_not_construct_any_upstream_request() {
        let mut session = fixture();
        let policy = policy();
        for data in [
            b"\x03UPDATE orders SET id=1".as_slice(),
            b"\x16DELETE FROM orders",
            b"\x03SELECT * FROM orders WHERE secret=2",
            b"\x03SELECT * FROM mysql.user",
            b"\x03SELECT 1; SELECT 2",
            b"\x03SELECT id FROM orders FOR UPDATE",
            b"\x03SELECT id FROM orders /*!12345 FOR UPDATE */",
            b"\x16SHOW TABLES",
            b"\x16SELECT 1",
            b"\x02other",
            b"\x11root",
            b"\x17\0\0\0\0\0\x01\0\0\0",
            b"\x18data",
            b"\x1f",
        ] {
            assert!(session.plan(data, &policy).is_err());
        }
        for packet in [
            b"\x02shop".as_slice(),
            b"\x03SELECT 1",
            b"\x03SHOW TABLES",
            b"\x03DESCRIBE orders",
        ] {
            let action = session.plan(packet, &policy).unwrap();
            assert!(action.payload().is_none());
            if let Action::Local(_, rows) = action {
                assert!(
                    !rows
                        .packets()
                        .concat()
                        .windows(6)
                        .any(|part| part == b"secret")
                );
            }
        }
        let query = session.plan(b"\x03select * from orders", &policy).unwrap();
        assert_eq!(
            query.payload().unwrap(),
            b"\x03SELECT \x60id\x60 FROM \x60shop\x60.\x60orders\x60 LIMIT 11"
        );
    }
}
