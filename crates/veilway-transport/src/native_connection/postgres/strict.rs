//! Terminate both protocol sessions. Activity summaries are bounded. Optional
//! encrypted content uses only client SQL and validated client-visible replies,
//! never authentication, bound arguments or backend diagnostics.
use super::{
    super::{
        client_auth,
        operation_guard::Guard,
        protocol_failure,
        tcp::{Startup, Stream, Upstream},
        upstream as auth,
    },
    Frontend,
    catalog::Catalog,
    commands::{self, Action, Commands},
    frontend_for, verify_client,
    wire::{self, Check, DRIFT, INVALID, LIMIT, UPSTREAM, frame},
};
use std::time::Duration;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt, DuplexStream},
    sync::{Semaphore, SemaphorePermit},
    time::{Instant, timeout, timeout_at},
};
use uuid::Uuid;
use veilway_domain::{DomainError, ErrorCode, MysqlReadPolicy, MysqlTable, SessionActivityPayload};

const MIB: usize = 1024 * 1024;
static BUFFER: Semaphore = Semaphore::const_new(128 * MIB);
const DELIVERY: Duration = Duration::from_secs(5);
fn reserve(bytes: usize) -> Result<SemaphorePermit<'static>, DomainError> {
    BUFFER
        .try_acquire_many(bytes as u32)
        .map_err(|_| DomainError::new(ErrorCode::RateLimited, "PostgreSQL query capacity reached"))
}

async fn open(
    up: Upstream<'_>,
    policy: &MysqlReadPolicy,
) -> Result<(Stream, Catalog), DomainError> {
    policy.validate()?;
    if policy.kind != "postgres_query_only"
        || !up.target.tls
        || up.target.database.as_ref() != Some(&policy.database)
    {
        return Err(DomainError::validation(
            "PostgreSQL read access requires TLS and the configured database",
        ));
    }
    let identity = auth::identity(up.state, up.application).await?;
    let mut stream = super::upstream(up.target, None, identity, up.dialer)
        .await
        .map_err(|e| protocol_failure(e, "PostgreSQL handshake failed"))?
        .stream;
    let catalog = Catalog::open(&mut stream, policy).await.map_err(|why| {
        tracing::warn!(reason = why, "PostgreSQL catalog verification failed");
        if why == DRIFT {
            DomainError::new(
                ErrorCode::Conflict,
                "PostgreSQL session or authorized tables failed verification",
            )
        } else {
            DomainError::new(
                ErrorCode::UpstreamUnavailable,
                "PostgreSQL query-only initialization failed",
            )
        }
    })?;
    Ok((stream, catalog))
}

pub(in super::super) async fn catalog(
    up: Upstream<'_>,
    policy: &MysqlReadPolicy,
) -> Result<(Vec<MysqlTable>, String), DomainError> {
    let _capacity = reserve(4 * MIB)?;
    let (_, catalog) = open(up, policy).await?;
    Ok((catalog.available(), catalog.signature))
}

pub(in super::super) struct StrictPostgres {
    stream: Stream,
    commands: Commands,
    _capacity: SemaphorePermit<'static>,
}

pub(in super::super) async fn strict_login(
    client: &mut DuplexStream,
    mut startup: Startup<'_>,
    policy: &MysqlReadPolicy,
    expected: &str,
) -> Result<StrictPostgres, DomainError> {
    let result = async {
        if !matches!(
            frontend_for(client, Some(&policy.database)).await,
            Ok(Frontend::Startup(_))
        ) || !verify_client(client, startup.verifier)
            .await
            .unwrap_or(false)
            || policy.tables.is_empty()
            || expected.is_empty()
        {
            return Err(client_auth::rejected());
        }
        startup.acquire_relay()?;
        let capacity = reserve(5 * MIB)?;
        let (stream, catalog) = open(startup.upstream, policy).await?;
        if catalog.signature != expected {
            return Err(DomainError::new(
                ErrorCode::Conflict,
                "PostgreSQL catalog changed",
            ));
        }
        Ok(StrictPostgres {
            stream,
            commands: Commands::new(policy.clone(), catalog),
            _capacity: capacity,
        })
    }
    .await;
    if result.is_err() {
        let _ = super::error(
            client,
            false,
            "PostgreSQL connection failed: policy or authentication",
        )
        .await;
    }
    result
}

fn ready() -> Vec<u8> {
    let mut bytes = vec![];
    frame(&mut bytes, b'R', &[0; 4]);
    for field in [
        "server_version\x0014.0\0",
        "server_encoding\0UTF8\0",
        "client_encoding\0UTF8\0",
        "standard_conforming_strings\0on\0",
        "integer_datetimes\0on\0",
    ] {
        frame(&mut bytes, b'S', field.as_bytes());
    }
    frame(&mut bytes, b'Z', b"I");
    bytes
}

fn error(why: &str, simple: bool) -> Vec<u8> {
    let mut bytes = vec![];
    frame(
        &mut bytes,
        b'E',
        format!("SERROR\0C42501\0MVW_{why}\0\0").as_bytes(),
    );
    if simple {
        frame(&mut bytes, b'Z', b"I");
    }
    bytes
}

struct Reply {
    id: Uuid,
    bytes: Vec<u8>,
    stop: Option<&'static str>,
}

impl StrictPostgres {
    async fn response(&mut self, action: Action, simple: bool) -> Check<(Vec<u8>, u64)> {
        let limits = &self.commands.policy.limits;
        let (columns, rows) = match action {
            Action::Reply(bytes) => return Ok((bytes, 0)),
            Action::Local(columns, rows) => (columns, rows),
            Action::Read { columns, .. } => {
                let rows = wire::rows(
                    &mut self.stream,
                    &columns,
                    true,
                    limits.rows as usize,
                    limits.response_bytes as usize,
                    b'T',
                )
                .await?;
                wire::control(&mut self.stream, "ROLLBACK", &["ROLLBACK"], b'I').await?;
                (columns, rows)
            }
        };
        if rows.len() > limits.rows as usize {
            return Err(LIMIT);
        }
        let mut bytes = if simple {
            wire::row_description(&columns)
        } else {
            vec![]
        };
        for row in &rows {
            frame(&mut bytes, b'D', row);
        }
        frame(
            &mut bytes,
            b'C',
            format!("SELECT {}\0", rows.len()).as_bytes(),
        );
        if simple {
            frame(&mut bytes, b'Z', b"I");
        }
        Ok((bytes, rows.len() as u64))
    }

    async fn decide(
        &mut self,
        tag: u8,
        data: &[u8],
        guard: &mut Guard,
        deadline: Instant,
    ) -> Check<Reply> {
        let (mut operation, kind) = commands::operation(tag, data);
        let simple = tag == b'Q';
        let limit = guard.activity_limit();
        let trace = veilway_policy::SqlTrace::default();
        let (action, activity) = self.commands.action_traced(tag, data, limit, &trace);
        if let Some(payload) = activity {
            guard.set_activity(payload);
        }
        if limit.is_some()
            && let Some(sql) = commands::request_sql(tag, data)
        {
            guard.record_content("sql", sql).await?;
        }
        let action = match action {
            Ok(action) => action,
            Err(why) => {
                let resource = trace.take().filter(|_| {
                    commands::request_sql(tag, data).is_some_and(|s| s != b"[REDACTED]")
                });
                let id = guard
                    .begin_with_resource(operation, kind, Some(why), resource)
                    .await?
                    .id;
                self.commands.failed = !simple;
                let stop = (why == INVALID).then_some("postgres_protocol_invalid");
                return Ok(Reply {
                    id,
                    bytes: error(why, simple),
                    stop,
                });
            }
        };
        if matches!(action, Action::Local(..)) {
            operation = "catalog";
        }
        let started = Instant::now();
        let (groups, description): (&[&str], String) = match &action {
            Action::Read { table, columns, .. } => {
                let projection = columns
                    .iter()
                    .map(|(name, _)| name.as_str())
                    .collect::<Vec<_>>()
                    .join(", ");
                (
                    if simple {
                        &["select"]
                    } else {
                        &["select", "prepared"]
                    },
                    format!("SELECT {projection} FROM {table}"),
                )
            }
            Action::Local(columns, _)
                if columns.first().is_some_and(|(name, _)| name != "?column?") =>
            {
                (
                    &["catalog"],
                    format!("CATALOG {}", self.commands.policy.database),
                )
            }
            // Parse, Bind and Describe are local only. Reject disabled protocol
            // groups here, request human approval once at Execute.
            Action::Reply(_)
                if matches!(tag, b'P' | b'B' | b'D')
                    && (guard.rules.denies("prepared") || guard.rules.denies("select")) =>
            {
                (&["select", "prepared"], String::new())
            }
            _ => (&[], String::new()),
        };
        if let Some(why) = guard.review_groups(groups, description).await? {
            let id = guard.begin(operation, kind, Some(why)).await?.id;
            self.commands.failed = !simple;
            return Ok(Reply {
                id,
                bytes: error(why, simple),
                stop: None,
            });
        }
        let deadline = deadline + started.elapsed();
        if let Action::Read { table, .. } = &action {
            let lock = self
                .commands
                .catalog
                .lock(&mut self.stream, &self.commands.policy, table);
            match timeout_at(deadline, lock).await {
                Ok(Ok(())) => {}
                failure => {
                    let why = match failure {
                        Err(_) => "TIMEOUT",
                        Ok(Err(DRIFT)) => DRIFT,
                        _ => UPSTREAM,
                    };
                    let id = guard.begin(operation, kind, Some(why)).await?.id;
                    let stop = if why == DRIFT {
                        "postgres_catalog_changed"
                    } else {
                        "postgres_catalog_unavailable"
                    };
                    return Ok(Reply {
                        id,
                        bytes: error(why, simple),
                        stop: Some(stop),
                    });
                }
            }
        }
        let permit = guard.begin(operation, kind, None).await?;
        let id = permit.id;
        if Instant::now() >= deadline {
            drop(permit);
            guard.finish(id, "not_sent", 0, 0).await?;
            return Err("postgres_query_timeout");
        }
        if let Action::Read { request, .. } = &action
            && !matches!(
                timeout_at(
                    deadline.min(Instant::now() + Duration::from_millis(250)),
                    self.stream.write_all(request)
                )
                .await,
                Ok(Ok(()))
            )
        {
            drop(permit);
            guard.finish(id, "interrupted", 0, 0).await?;
            return Err("postgres_write_failed");
        }
        drop(permit);
        let max = self.commands.policy.limits.response_bytes as usize;
        // Execute sends DataRows without RowDescription. Keep the approved
        // schema separately so the response stream stays byte-for-byte exact.
        let description = match &action {
            Action::Read { columns, .. } if limit.is_some() && tag == b'E' => {
                Some(wire::row_description(columns))
            }
            _ => None,
        };
        let (bytes, rows, outcome, stop) =
            match timeout_at(deadline, self.response(action, simple)).await {
                Ok(Ok((bytes, rows))) if bytes.len() <= max => (bytes, rows, "success", None),
                Ok(Ok(_)) | Ok(Err(LIMIT)) => (
                    error(LIMIT, simple),
                    0,
                    "result_limit",
                    Some("postgres_result_limit"),
                ),
                Ok(Err(DRIFT)) => (
                    error(DRIFT, simple),
                    0,
                    "interrupted",
                    Some("postgres_catalog_changed"),
                ),
                Ok(Err(_)) => (
                    error(UPSTREAM, simple),
                    0,
                    "upstream_error",
                    Some("postgres_upstream_error"),
                ),
                Err(_) => (
                    error("TIMEOUT", simple),
                    0,
                    "interrupted",
                    Some("postgres_query_timeout"),
                ),
            };
        if outcome == "success"
            && let Some(
                SessionActivityPayload::PostgresQuery { command_tag, .. }
                | SessionActivityPayload::PostgresExecute { command_tag, .. },
            ) = guard.activity_mut()
        {
            *command_tag = Some(format!("SELECT {rows}"));
        }
        if limit.is_some() {
            if outcome == "success"
                && let Some(description) = &description
            {
                guard.record_content("pg_columns", description).await?;
            }
            let mut remaining = bytes.as_slice();
            while !remaining.is_empty() {
                let message = wire::next_frame(&mut remaining)?;
                guard.record_content("postgres", message).await?;
            }
        }
        guard.finish(id, outcome, rows, bytes.len() as u64).await?;
        Ok(Reply { id, bytes, stop })
    }

    pub(in super::super) async fn serve(
        mut self,
        client: &mut DuplexStream,
        guard: &mut Guard,
    ) -> &'static str {
        if !matches!(
            timeout(DELIVERY, client.write_all(&ready())).await,
            Ok(Ok(()))
        ) {
            return "client_error";
        }
        let ttl = Duration::from_millis(self.commands.policy.limits.timeout_ms.into());
        let mut discarded = 0;
        while let Ok(tag) = client.read_u8().await {
            let deadline = Instant::now() + ttl;
            let Ok(_capacity) =
                reserve(3 * MIB + 3 * self.commands.policy.limits.response_bytes as usize)
            else {
                let _ = guard.begin("protocol", None, Some("QUERY_LIMIT")).await;
                return "postgres_capacity_reached";
            };
            let data = match timeout_at(deadline, wire::payload(client, wire::MAX_REQUEST)).await {
                Ok(Ok(data)) => data,
                fault => {
                    let why = match fault {
                        Err(_) => "TIMEOUT",
                        Ok(Err(LIMIT)) => "REQUEST_TOO_LARGE",
                        _ => INVALID,
                    };
                    let _ = guard.begin("protocol", None, Some(why)).await;
                    return "postgres_protocol_invalid";
                }
            };
            // PostgreSQL discards every remaining extended message until
            // Sync after a failed Parse, without executing a queued Bind.
            // Bound the recovery window independently of command admission.
            if self.commands.failed && !matches!(tag, b'S' | b'X') {
                discarded += 1;
                if discarded > 8 {
                    let _ = guard.begin("protocol", None, Some("QUERY_LIMIT")).await;
                    return "postgres_protocol_invalid";
                }
                continue;
            }
            discarded = 0;
            let reply = match self.decide(tag, &data, guard, deadline).await {
                Ok(reply) => reply,
                Err(reason) => return reason,
            };
            if !matches!(
                timeout(DELIVERY, client.write_all(&reply.bytes)).await,
                Ok(Ok(()))
            ) {
                guard.interrupted(reply.id).await;
                return "client_error";
            }
            if let Some(stop) = reply.stop {
                return stop;
            }
            if tag == b'X' {
                return "client_closed";
            }
        }
        "client_closed"
    }
}
