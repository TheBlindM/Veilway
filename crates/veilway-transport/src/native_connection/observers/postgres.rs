//! Constant-memory passive PostgreSQL v3 wire observer.
//!
//! Tracks simple queries (`Q`), extended query `Parse` (`P`) / `Bind` (`B`) /
//! `Execute` (`E`) / `Close` (`C`), and correlates server `CommandComplete` (`C`),
//! `EmptyQueryResponse` (`I`), `ErrorResponse` (`E`), and `ReadyForQuery` (`Z`).

use std::{
    collections::{HashMap, VecDeque},
    time::Instant,
};

use veilway_domain::SessionActivityPayload;
use veilway_persistence::session_recording::ActivityEmitter;

use super::truncate_utf8_summary;
use crate::native_connection::relay::WireObserver;

const MAX_PG_FRAME_LENGTH: usize = 1024 * 1024 * 1024; // 1 GiB sanity cap
const MAX_PREPARED_ENTRIES: usize = 1024;
const MAX_PENDING_OPS: usize = 2048;

struct PgFramer {
    header: [u8; 5],
    header_len: usize,
    tag: u8,
    payload_remaining: usize,
    capture_limit: usize,
    captured: Vec<u8>,
    truncated: bool,
}

struct PgFrame {
    tag: u8,
    payload: Vec<u8>,
    truncated: bool,
}

impl PgFramer {
    fn new(capture_limit: usize) -> Self {
        Self {
            header: [0; 5],
            header_len: 0,
            tag: 0,
            payload_remaining: 0,
            capture_limit,
            captured: Vec::new(),
            truncated: false,
        }
    }

    fn feed(
        &mut self,
        mut input: &[u8],
        mut on_frame: impl FnMut(PgFrame),
    ) -> Result<(), &'static str> {
        while !input.is_empty() {
            if self.header_len < 5 {
                let need = 5 - self.header_len;
                let take = need.min(input.len());
                self.header[self.header_len..self.header_len + take]
                    .copy_from_slice(&input[..take]);
                self.header_len += take;
                input = &input[take..];
                if self.header_len < 5 {
                    break;
                }
                self.tag = self.header[0];
                let length = u32::from_be_bytes([
                    self.header[1],
                    self.header[2],
                    self.header[3],
                    self.header[4],
                ]) as usize;
                if !(4..=MAX_PG_FRAME_LENGTH).contains(&length) {
                    return Err("invalid PostgreSQL message length");
                }
                self.payload_remaining = length - 4;
                self.captured.clear();
                self.truncated = false;
                if self.payload_remaining == 0 {
                    self.header_len = 0;
                    on_frame(PgFrame {
                        tag: self.tag,
                        payload: Vec::new(),
                        truncated: false,
                    });
                    continue;
                }
            }

            let take = self.payload_remaining.min(input.len());
            let chunk = &input[..take];
            let room = self.capture_limit.saturating_sub(self.captured.len());
            if room > 0 {
                let copy_len = room.min(chunk.len());
                self.captured.extend_from_slice(&chunk[..copy_len]);
                if copy_len < chunk.len() {
                    self.truncated = true;
                }
            } else if !chunk.is_empty() {
                self.truncated = true;
            }
            self.payload_remaining -= take;
            input = &input[take..];

            if self.payload_remaining == 0 {
                self.header_len = 0;
                on_frame(PgFrame {
                    tag: self.tag,
                    payload: std::mem::take(&mut self.captured),
                    truncated: self.truncated,
                });
            }
        }
        Ok(())
    }
}

enum PendingOp {
    Query {
        sql: String,
        truncated: bool,
        started: Instant,
    },
    Execute {
        portal_name: String,
        statement_name: Option<String>,
        sql: Option<String>,
        truncated: bool,
        started: Instant,
    },
}

pub(crate) struct PostgresWireObserver {
    emitter: ActivityEmitter,
    max_summary_bytes: usize,
    client_framer: PgFramer,
    server_framer: PgFramer,
    statements: HashMap<String, (String, bool)>,
    portals: HashMap<String, String>,
    pending: VecDeque<PendingOp>,
    degraded: bool,
}

impl PostgresWireObserver {
    pub(crate) fn new(emitter: ActivityEmitter) -> Self {
        let max_summary_bytes = emitter.max_summary_bytes();
        Self {
            emitter,
            max_summary_bytes,
            client_framer: PgFramer::new(max_summary_bytes + 128),
            server_framer: PgFramer::new(512),
            statements: HashMap::new(),
            portals: HashMap::new(),
            pending: VecDeque::new(),
            degraded: false,
        }
    }

    fn degrade(&mut self, reason: &'static str) {
        if !self.degraded {
            self.degraded = true;
            self.pending.clear();
            self.emitter.mark_degraded(reason);
        }
    }

    fn handle_client_frame(&mut self, frame: PgFrame) {
        match frame.tag {
            b'Q' => {
                // Simple Query: NUL-terminated SQL
                let raw = split_cstr(&frame.payload).0;
                let (sql, truncated) =
                    truncate_utf8_summary(raw, self.max_summary_bytes, frame.truncated);
                if self.pending.len() < MAX_PENDING_OPS {
                    self.pending.push_back(PendingOp::Query {
                        sql,
                        truncated,
                        started: Instant::now(),
                    });
                }
            }
            b'P' => {
                // Parse: stmt_name\0sql\0...
                let (stmt_raw, rest) = split_cstr(&frame.payload);
                let (sql_raw, _) = split_cstr(rest);
                let statement_name = String::from_utf8_lossy(stmt_raw).into_owned();
                let (sql, truncated) =
                    truncate_utf8_summary(sql_raw, self.max_summary_bytes, frame.truncated);
                if self.statements.len() < MAX_PREPARED_ENTRIES
                    || self.statements.contains_key(&statement_name)
                {
                    self.statements
                        .insert(statement_name.clone(), (sql.clone(), truncated));
                }
                self.emitter
                    .emit_sync(SessionActivityPayload::PostgresParse {
                        statement_name,
                        sql,
                        truncated,
                    });
            }
            b'B' => {
                // Bind: portal_name\0stmt_name\0...
                let (portal_raw, rest) = split_cstr(&frame.payload);
                let (stmt_raw, _) = split_cstr(rest);
                let portal = String::from_utf8_lossy(portal_raw).into_owned();
                let stmt = String::from_utf8_lossy(stmt_raw).into_owned();
                if self.portals.len() < MAX_PREPARED_ENTRIES || self.portals.contains_key(&portal) {
                    self.portals.insert(portal, stmt);
                }
            }
            b'E' => {
                // Execute: portal_name\0max_rows(u32)
                let (portal_raw, _) = split_cstr(&frame.payload);
                let portal_name = String::from_utf8_lossy(portal_raw).into_owned();
                let statement_name = self.portals.get(&portal_name).cloned();
                let (sql, truncated) = statement_name
                    .as_ref()
                    .and_then(|name| self.statements.get(name))
                    .map(|(s, t)| (Some(s.clone()), *t))
                    .unwrap_or((None, false));
                if self.pending.len() < MAX_PENDING_OPS {
                    self.pending.push_back(PendingOp::Execute {
                        portal_name,
                        statement_name,
                        sql,
                        truncated,
                        started: Instant::now(),
                    });
                }
            }
            b'C' => {
                // Close: 'S' or 'P', name\0
                if let Some((&kind, rest)) = frame.payload.split_first() {
                    let name = String::from_utf8_lossy(split_cstr(rest).0).into_owned();
                    let target_kind = match kind {
                        b'S' => {
                            self.statements.remove(&name);
                            "statement"
                        }
                        b'P' => {
                            self.portals.remove(&name);
                            "portal"
                        }
                        _ => "unknown",
                    };
                    self.emitter
                        .emit_sync(SessionActivityPayload::PostgresClose {
                            target_kind: target_kind.into(),
                            name,
                        });
                }
            }
            _ => {}
        }
    }

    fn handle_server_frame(&mut self, frame: PgFrame) {
        match frame.tag {
            b'C' => {
                // CommandComplete
                let tag = String::from_utf8_lossy(split_cstr(&frame.payload).0).into_owned();
                self.complete_next("ok", Some(tag), None, None);
            }
            b'I' => {
                // EmptyQueryResponse
                self.complete_next("ok", Some("EMPTY".into()), None, None);
            }
            b'E' => {
                // ErrorResponse
                let (code, message) = parse_pg_error_fields(&frame.payload);
                self.complete_next("error", None, code, message);
            }
            b'Z' => {
                // ReadyForQuery: resync any abandoned pipelined ops after error recovery.
                while let Some(op) = self.pending.pop_front() {
                    self.emit_op(op, "skipped", None, None, None);
                }
            }
            _ => {}
        }
    }

    fn complete_next(
        &mut self,
        status: &str,
        command_tag: Option<String>,
        error_code: Option<String>,
        error_message: Option<String>,
    ) {
        if let Some(op) = self.pending.pop_front() {
            self.emit_op(op, status, command_tag, error_code, error_message);
        }
    }

    fn emit_op(
        &self,
        op: PendingOp,
        status: &str,
        command_tag: Option<String>,
        error_code: Option<String>,
        error_message: Option<String>,
    ) {
        match op {
            PendingOp::Query {
                sql,
                truncated,
                started,
            } => {
                self.emitter
                    .emit_sync(SessionActivityPayload::PostgresQuery {
                        sql,
                        truncated,
                        status: status.into(),
                        command_tag,
                        error_code,
                        error_message,
                        latency_ms: Some(started.elapsed().as_millis() as u64),
                    });
            }
            PendingOp::Execute {
                portal_name,
                statement_name,
                sql,
                truncated,
                started,
            } => {
                self.emitter
                    .emit_sync(SessionActivityPayload::PostgresExecute {
                        portal_name,
                        statement_name,
                        sql,
                        truncated,
                        status: status.into(),
                        command_tag,
                        error_code,
                        error_message,
                        latency_ms: Some(started.elapsed().as_millis() as u64),
                    });
            }
        }
    }
}

impl WireObserver for PostgresWireObserver {
    fn on_client_bytes(&mut self, bytes: &[u8]) {
        if self.degraded {
            return;
        }
        let mut frames = Vec::new();
        if let Err(reason) = self.client_framer.feed(bytes, |f| frames.push(f)) {
            self.degrade(reason);
            return;
        }
        for frame in frames {
            self.handle_client_frame(frame);
        }
    }

    fn on_server_bytes(&mut self, bytes: &[u8]) {
        if self.degraded {
            return;
        }
        let mut frames = Vec::new();
        if let Err(reason) = self.server_framer.feed(bytes, |f| frames.push(f)) {
            self.degrade(reason);
            return;
        }
        for frame in frames {
            self.handle_server_frame(frame);
        }
    }

    fn finish(&mut self) {
        while let Some(op) = self.pending.pop_front() {
            self.emit_op(op, "interrupted", None, None, None);
        }
    }
}

fn split_cstr(data: &[u8]) -> (&[u8], &[u8]) {
    match data.iter().position(|b| *b == 0) {
        Some(pos) => (&data[..pos], &data[pos + 1..]),
        None => (data, &[]),
    }
}

fn parse_pg_error_fields(mut data: &[u8]) -> (Option<String>, Option<String>) {
    let mut code = None;
    let mut message = None;
    while let Some((&field, rest)) = data.split_first() {
        if field == 0 {
            break;
        }
        let (val, next) = split_cstr(rest);
        match field {
            b'C' => code = Some(String::from_utf8_lossy(val).into_owned()),
            b'M' => {
                let (msg, _) = truncate_utf8_summary(val, 256, false);
                message = Some(msg);
            }
            _ => {}
        }
        data = next;
    }
    (code, message)
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;
    use veilway_domain::{
        AgentId, AuditContext, ConnectionAuditContext, ConnectionSource, ConnectorId, UserId,
        WorkspaceId,
    };
    use veilway_persistence::{
        DatabaseStore, Keyring, MasterKey, connect_and_migrate,
        connection_audit::StartConnectionSession, execution_logs::ExecutionLogPolicy,
        session_recording::SessionActivityRecorder,
    };

    fn pg_msg(tag: u8, payload: &[u8]) -> Vec<u8> {
        let len = (payload.len() + 4) as u32;
        let mut out = Vec::with_capacity(5 + payload.len());
        out.push(tag);
        out.extend_from_slice(&len.to_be_bytes());
        out.extend_from_slice(payload);
        out
    }

    #[tokio::test]
    async fn postgres_observer_correlates_parse_bind_execute_and_errors() {
        let dir = tempdir().unwrap();
        let pool = connect_and_migrate("sqlite::memory:").await.unwrap();
        let store = DatabaseStore::with_keyring(
            pool,
            Keyring::from_single(MasterKey::generate_ephemeral()),
        )
        .with_recording_dir(dir.path().join("recordings"));
        let ws = WorkspaceId::new();
        let owner = UserId::new();
        let app = ConnectorId::new();
        let sid = uuid::Uuid::new_v4();
        store
            .start_connection_session(&StartConnectionSession {
                id: sid,
                workspace_id: ws,
                user_id: Some(owner),
                resource_owner_user_id: owner,
                device_id: AgentId::new(),
                application_id: app,
                protocol: "postgres".into(),
                source_kind: "personal",
                config_version: 1,
                context: AuditContext {
                    user_id: Some(owner),
                    user_name: None,
                    device_name: None,
                    runtime_session_id: None,
                    client_type: None,
                    application_id: Some(app),
                    application_name: None,
                    application_type: None,
                    operation: None,
                    connection: Some(ConnectionAuditContext {
                        id: sid,
                        config_version: 1,
                        credential_versions: Default::default(),
                        source: ConnectionSource::Personal { workspace_id: ws },
                        resource_owner_user_id: owner,
                        close_reason: None,
                        budget_scope: None,
                        established: Some(true),
                        http_request: None,
                        jumpserver_asset: None,
                    }),
                },
                started_at: time::OffsetDateTime::now_utc(),
            })
            .await
            .unwrap();
        let rec = SessionActivityRecorder::start(
            store.clone(),
            ws,
            sid,
            "postgres",
            &ExecutionLogPolicy::default(),
        );
        let mut obs = PostgresWireObserver::new(rec.emitter());

        // Simple query
        obs.on_client_bytes(&pg_msg(b'Q', b"SELECT count(*) FROM items\0"));
        obs.on_server_bytes(&pg_msg(b'C', b"SELECT 1\0"));
        obs.on_server_bytes(&pg_msg(b'Z', b"I"));

        // Extended query: Parse + Bind + Execute (pipelined!)
        let mut parse_payload = b"s1\0SELECT * FROM items WHERE id = $1\0".to_vec();
        parse_payload.extend_from_slice(&0u16.to_be_bytes());
        let mut bind_payload = b"p1\0s1\0".to_vec();
        bind_payload.extend_from_slice(&[0, 0, 0, 0, 0, 0]);
        let mut exec_payload = b"p1\0".to_vec();
        exec_payload.extend_from_slice(&0u32.to_be_bytes());

        let mut pipelined = Vec::new();
        pipelined.extend_from_slice(&pg_msg(b'P', &parse_payload));
        pipelined.extend_from_slice(&pg_msg(b'B', &bind_payload));
        pipelined.extend_from_slice(&pg_msg(b'E', &exec_payload));
        pipelined.extend_from_slice(&pg_msg(b'S', &[]));
        // Feed in tiny 7-byte chunks to verify split frame reassembly
        for chunk in pipelined.chunks(7) {
            obs.on_client_bytes(chunk);
        }
        obs.on_server_bytes(&pg_msg(b'1', &[]));
        obs.on_server_bytes(&pg_msg(b'2', &[]));
        obs.on_server_bytes(&pg_msg(
            b'E',
            b"SERROR\0C42P01\0Mrelation \"items\" does not exist\0\0",
        ));
        obs.on_server_bytes(&pg_msg(b'Z', b"I"));

        obs.finish();
        drop(obs);
        let stats = rec.finish().await;
        assert_eq!(stats.item_count, 3);
        assert!(!stats.degraded);

        let page = store
            .read_session_activities(ws, sid, None, 0, 20)
            .await
            .unwrap();
        assert!(matches!(
            &page.events[0].payload,
            SessionActivityPayload::PostgresQuery {
                command_tag: Some(tag),
                status,
                ..
            } if tag == "SELECT 1" && status == "ok"
        ));
        assert!(matches!(
            &page.events[1].payload,
            SessionActivityPayload::PostgresParse {
                statement_name,
                ..
            } if statement_name == "s1"
        ));
        assert!(matches!(
            &page.events[2].payload,
            SessionActivityPayload::PostgresExecute {
                portal_name,
                statement_name: Some(stmt),
                sql: Some(sql),
                error_code: Some(code),
                status,
                ..
            } if portal_name == "p1" && stmt == "s1" && sql.contains("WHERE id = $1") && code == "42P01" && status == "error"
        ));
    }
}
