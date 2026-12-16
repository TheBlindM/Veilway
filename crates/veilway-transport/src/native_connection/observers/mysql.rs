//! Constant-memory passive MySQL v4.1 wire observer.
//!
//! Tracks `COM_QUERY`, `COM_INIT_DB`, `COM_STMT_PREPARE` ↔ `PREPARE_OK(stmt_id)`,
//! `COM_STMT_EXECUTE(stmt_id)`, `COM_STMT_CLOSE`, `COM_RESET_CONNECTION`, plus
//! server `OK_Packet(affected_rows)` / `ERR_Packet(code, message)` and latency.

use std::{collections::HashMap, time::Instant};

use veilway_domain::SessionActivityPayload;
use veilway_persistence::session_recording::ActivityEmitter;

use super::truncate_utf8_summary;
use crate::native_connection::relay::WireObserver;

const MAX_PREPARED_STATEMENTS: usize = 1024;
const MAX_PACKET_PAYLOAD: usize = 0x00ff_ffff;
const MAX_ERROR_MESSAGE_BYTES: usize = 256;

struct PacketFramer {
    header: [u8; 4],
    header_len: usize,
    payload_remaining: usize,
    seq_id: u8,
    is_max_packet: bool,
    capture_limit: usize,
    captured: Vec<u8>,
    truncated: bool,
    continuation: bool,
}

struct CompletedPacket {
    seq_id: u8,
    payload: Vec<u8>,
    truncated: bool,
}

impl PacketFramer {
    fn new(capture_limit: usize) -> Self {
        Self {
            header: [0; 4],
            header_len: 0,
            payload_remaining: 0,
            seq_id: 0,
            is_max_packet: false,
            capture_limit,
            captured: Vec::new(),
            truncated: false,
            continuation: false,
        }
    }

    fn feed(
        &mut self,
        mut input: &[u8],
        mut on_packet: impl FnMut(CompletedPacket),
    ) -> Result<(), &'static str> {
        while !input.is_empty() {
            if self.header_len < 4 {
                let need = 4 - self.header_len;
                let take = need.min(input.len());
                self.header[self.header_len..self.header_len + take]
                    .copy_from_slice(&input[..take]);
                self.header_len += take;
                input = &input[take..];
                if self.header_len < 4 {
                    break;
                }
                let len = u32::from_le_bytes([self.header[0], self.header[1], self.header[2], 0])
                    as usize;
                let seq = self.header[3];
                if !self.continuation {
                    self.seq_id = seq;
                    self.captured.clear();
                    self.truncated = false;
                }
                self.payload_remaining = len;
                self.is_max_packet = len == MAX_PACKET_PAYLOAD;
                if len == 0 {
                    // Zero-length continuation terminator finishes a multi-packet payload.
                    if self.continuation {
                        self.continuation = false;
                        let packet = CompletedPacket {
                            seq_id: self.seq_id,
                            payload: std::mem::take(&mut self.captured),
                            truncated: self.truncated,
                        };
                        self.header_len = 0;
                        on_packet(packet);
                        continue;
                    }
                    return Err("zero-length MySQL packet header");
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
                if self.is_max_packet {
                    self.continuation = true;
                } else {
                    self.continuation = false;
                    let packet = CompletedPacket {
                        seq_id: self.seq_id,
                        payload: std::mem::take(&mut self.captured),
                        truncated: self.truncated,
                    };
                    on_packet(packet);
                }
            }
        }
        Ok(())
    }
}

enum PendingCommand {
    Query {
        sql: String,
        truncated: bool,
        database: Option<String>,
        started: Instant,
    },
    InitDb {
        database: String,
        started: Instant,
    },
    StmtPrepare {
        sql: String,
        truncated: bool,
        started: Instant,
    },
    StmtExecute {
        stmt_id: u32,
        sql: Option<String>,
        truncated: bool,
        started: Instant,
    },
    ResetConnection {
        started: Instant,
    },
    Other,
}

pub(crate) struct MysqlWireObserver {
    emitter: ActivityEmitter,
    max_summary_bytes: usize,
    client_framer: PacketFramer,
    server_framer: PacketFramer,
    current_database: Option<String>,
    prepared: HashMap<u32, (String, bool)>,
    pending: Option<PendingCommand>,
    degraded: bool,
}

impl MysqlWireObserver {
    pub(crate) fn new(emitter: ActivityEmitter, initial_database: Option<String>) -> Self {
        let max_summary_bytes = emitter.max_summary_bytes();
        Self {
            emitter,
            max_summary_bytes,
            client_framer: PacketFramer::new(max_summary_bytes + 16),
            server_framer: PacketFramer::new(512),
            current_database: initial_database,
            prepared: HashMap::new(),
            pending: None,
            degraded: false,
        }
    }

    fn degrade(&mut self, reason: &'static str) {
        if !self.degraded {
            self.degraded = true;
            self.pending = None;
            self.emitter.mark_degraded(reason);
        }
    }

    fn handle_client_packet(&mut self, packet: CompletedPacket) {
        // Command phase requests always start at sequence id 0.
        // Packets with seq > 0 are LOCAL INFILE data or auth continuations, ignored here.
        if packet.seq_id != 0 || packet.payload.is_empty() {
            return;
        }
        let cmd = packet.payload[0];
        let body = &packet.payload[1..];
        match cmd {
            0x01 => {
                // COM_QUIT
                self.pending = None;
            }
            0x02 => {
                // COM_INIT_DB
                let (db, _) = truncate_utf8_summary(body, 256, packet.truncated);
                self.pending = Some(PendingCommand::InitDb {
                    database: db,
                    started: Instant::now(),
                });
            }
            0x03 => {
                // COM_QUERY
                let (sql, truncated) =
                    truncate_utf8_summary(body, self.max_summary_bytes, packet.truncated);
                self.pending = Some(PendingCommand::Query {
                    sql,
                    truncated,
                    database: self.current_database.clone(),
                    started: Instant::now(),
                });
            }
            0x16 => {
                // COM_STMT_PREPARE
                let (sql, truncated) =
                    truncate_utf8_summary(body, self.max_summary_bytes, packet.truncated);
                self.pending = Some(PendingCommand::StmtPrepare {
                    sql,
                    truncated,
                    started: Instant::now(),
                });
            }
            0x17 => {
                // COM_STMT_EXECUTE
                if body.len() >= 4 {
                    let stmt_id = u32::from_le_bytes([body[0], body[1], body[2], body[3]]);
                    let (sql, truncated) = match self.prepared.get(&stmt_id) {
                        Some((s, t)) => (Some(s.clone()), *t),
                        None => (None, false),
                    };
                    self.pending = Some(PendingCommand::StmtExecute {
                        stmt_id,
                        sql,
                        truncated,
                        started: Instant::now(),
                    });
                } else {
                    self.pending = Some(PendingCommand::Other);
                }
            }
            0x18 => {
                // COM_STMT_SEND_LONG_DATA expects no server response.
            }
            0x19 => {
                // COM_STMT_CLOSE expects no server response.
                if body.len() >= 4 {
                    let stmt_id = u32::from_le_bytes([body[0], body[1], body[2], body[3]]);
                    self.prepared.remove(&stmt_id);
                    self.emitter
                        .emit_sync(SessionActivityPayload::MysqlStmtClose { stmt_id });
                }
            }
            0x1f => {
                // COM_RESET_CONNECTION
                self.prepared.clear();
                self.pending = Some(PendingCommand::ResetConnection {
                    started: Instant::now(),
                });
            }
            _ => {
                self.pending = Some(PendingCommand::Other);
            }
        }
    }

    fn handle_server_packet(&mut self, packet: CompletedPacket) {
        // First response packet to a seq=0 command always has seq_id == 1.
        if packet.seq_id != 1 || packet.payload.is_empty() {
            return;
        }
        let Some(pending) = self.pending.take() else {
            return;
        };
        let payload = &packet.payload;
        let first = payload[0];

        match pending {
            PendingCommand::Query {
                sql,
                truncated,
                database,
                started,
            } => {
                let latency_ms = Some(started.elapsed().as_millis() as u64);
                match first {
                    0x00 => {
                        let affected_rows = parse_lenenc_int(&payload[1..]).map(|(v, _)| v);
                        self.emitter.emit_sync(SessionActivityPayload::MysqlQuery {
                            sql,
                            truncated,
                            database,
                            status: "ok".into(),
                            affected_rows,
                            error_code: None,
                            error_message: None,
                            latency_ms,
                        });
                    }
                    0xff => {
                        let (error_code, error_message) = parse_err_packet(payload);
                        self.emitter.emit_sync(SessionActivityPayload::MysqlQuery {
                            sql,
                            truncated,
                            database,
                            status: "error".into(),
                            affected_rows: None,
                            error_code,
                            error_message,
                            latency_ms,
                        });
                    }
                    _ => {
                        // Result set column count packet or LOCAL INFILE request.
                        self.emitter.emit_sync(SessionActivityPayload::MysqlQuery {
                            sql,
                            truncated,
                            database,
                            status: "ok".into(),
                            affected_rows: None,
                            error_code: None,
                            error_message: None,
                            latency_ms,
                        });
                    }
                }
            }
            PendingCommand::InitDb { database, started } => {
                let latency_ms = Some(started.elapsed().as_millis() as u64);
                if first == 0x00 {
                    self.current_database = Some(database.clone());
                    self.emitter.emit_sync(SessionActivityPayload::MysqlInitDb {
                        database,
                        status: "ok".into(),
                        error_code: None,
                        latency_ms,
                    });
                } else if first == 0xff {
                    let (error_code, _) = parse_err_packet(payload);
                    self.emitter.emit_sync(SessionActivityPayload::MysqlInitDb {
                        database,
                        status: "error".into(),
                        error_code,
                        latency_ms,
                    });
                }
            }
            PendingCommand::StmtPrepare {
                sql,
                truncated,
                started,
            } => {
                let latency_ms = Some(started.elapsed().as_millis() as u64);
                if first == 0x00 && payload.len() >= 12 {
                    let stmt_id =
                        u32::from_le_bytes([payload[1], payload[2], payload[3], payload[4]]);
                    if self.prepared.len() < MAX_PREPARED_STATEMENTS {
                        self.prepared.insert(stmt_id, (sql.clone(), truncated));
                    }
                    self.emitter
                        .emit_sync(SessionActivityPayload::MysqlStmtPrepare {
                            stmt_id: Some(stmt_id),
                            sql,
                            truncated,
                            status: "ok".into(),
                            error_code: None,
                            latency_ms,
                        });
                } else if first == 0xff {
                    let (error_code, _) = parse_err_packet(payload);
                    self.emitter
                        .emit_sync(SessionActivityPayload::MysqlStmtPrepare {
                            stmt_id: None,
                            sql,
                            truncated,
                            status: "error".into(),
                            error_code,
                            latency_ms,
                        });
                }
            }
            PendingCommand::StmtExecute {
                stmt_id,
                sql,
                truncated,
                started,
            } => {
                let latency_ms = Some(started.elapsed().as_millis() as u64);
                match first {
                    0x00 => {
                        let affected_rows = parse_lenenc_int(&payload[1..]).map(|(v, _)| v);
                        self.emitter
                            .emit_sync(SessionActivityPayload::MysqlStmtExecute {
                                stmt_id,
                                sql,
                                truncated,
                                status: "ok".into(),
                                affected_rows,
                                error_code: None,
                                error_message: None,
                                latency_ms,
                            });
                    }
                    0xff => {
                        let (error_code, error_message) = parse_err_packet(payload);
                        self.emitter
                            .emit_sync(SessionActivityPayload::MysqlStmtExecute {
                                stmt_id,
                                sql,
                                truncated,
                                status: "error".into(),
                                affected_rows: None,
                                error_code,
                                error_message,
                                latency_ms,
                            });
                    }
                    _ => {
                        self.emitter
                            .emit_sync(SessionActivityPayload::MysqlStmtExecute {
                                stmt_id,
                                sql,
                                truncated,
                                status: "ok".into(),
                                affected_rows: None,
                                error_code: None,
                                error_message: None,
                                latency_ms,
                            });
                    }
                }
            }
            PendingCommand::ResetConnection { started } => {
                let latency_ms = Some(started.elapsed().as_millis() as u64);
                let status = if first == 0xff { "error" } else { "ok" };
                self.emitter
                    .emit_sync(SessionActivityPayload::MysqlResetConnection {
                        status: status.into(),
                        latency_ms,
                    });
            }
            PendingCommand::Other => {}
        }
    }
}

impl WireObserver for MysqlWireObserver {
    fn on_client_bytes(&mut self, bytes: &[u8]) {
        if self.degraded {
            return;
        }
        let mut packets = Vec::new();
        if let Err(reason) = self.client_framer.feed(bytes, |pkt| packets.push(pkt)) {
            self.degrade(reason);
            return;
        }
        for pkt in packets {
            self.handle_client_packet(pkt);
        }
    }

    fn on_server_bytes(&mut self, bytes: &[u8]) {
        if self.degraded {
            return;
        }
        let mut packets = Vec::new();
        if let Err(reason) = self.server_framer.feed(bytes, |pkt| packets.push(pkt)) {
            self.degrade(reason);
            return;
        }
        for pkt in packets {
            self.handle_server_packet(pkt);
        }
    }

    fn finish(&mut self) {
        // Flush any in-flight command if the connection dropped mid-execution.
        if let Some(pending) = self.pending.take() {
            match pending {
                PendingCommand::Query {
                    sql,
                    truncated,
                    database,
                    started,
                } => self.emitter.emit_sync(SessionActivityPayload::MysqlQuery {
                    sql,
                    truncated,
                    database,
                    status: "interrupted".into(),
                    affected_rows: None,
                    error_code: None,
                    error_message: None,
                    latency_ms: Some(started.elapsed().as_millis() as u64),
                }),
                PendingCommand::StmtExecute {
                    stmt_id,
                    sql,
                    truncated,
                    started,
                } => self
                    .emitter
                    .emit_sync(SessionActivityPayload::MysqlStmtExecute {
                        stmt_id,
                        sql,
                        truncated,
                        status: "interrupted".into(),
                        affected_rows: None,
                        error_code: None,
                        error_message: None,
                        latency_ms: Some(started.elapsed().as_millis() as u64),
                    }),
                _ => {}
            }
        }
    }
}

fn parse_lenenc_int(data: &[u8]) -> Option<(u64, usize)> {
    let first = *data.first()?;
    match first {
        0..=0xfa => Some((u64::from(first), 1)),
        0xfc if data.len() >= 3 => Some((u64::from(u16::from_le_bytes([data[1], data[2]])), 3)),
        0xfd if data.len() >= 4 => Some((
            u64::from(u32::from_le_bytes([data[1], data[2], data[3], 0])),
            4,
        )),
        0xfe if data.len() >= 9 => Some((
            u64::from_le_bytes([
                data[1], data[2], data[3], data[4], data[5], data[6], data[7], data[8],
            ]),
            9,
        )),
        _ => None,
    }
}

fn parse_err_packet(payload: &[u8]) -> (Option<u16>, Option<String>) {
    if payload.len() < 3 {
        return (None, None);
    }
    let code = u16::from_le_bytes([payload[1], payload[2]]);
    let msg_bytes = if payload.len() >= 9 && payload[3] == b'#' {
        &payload[9..]
    } else {
        &payload[3..]
    };
    let (msg, _) = truncate_utf8_summary(msg_bytes, MAX_ERROR_MESSAGE_BYTES, false);
    let message = (!msg.is_empty()).then_some(msg);
    (Some(code), message)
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

    fn packet(seq: u8, payload: &[u8]) -> Vec<u8> {
        let len = payload.len() as u32;
        let mut out = vec![
            (len & 0xff) as u8,
            ((len >> 8) & 0xff) as u8,
            ((len >> 16) & 0xff) as u8,
            seq,
        ];
        out.extend_from_slice(payload);
        out
    }

    async fn setup_recorder(
        max_summary_bytes: usize,
    ) -> (
        tempfile::TempDir,
        DatabaseStore,
        WorkspaceId,
        uuid::Uuid,
        SessionActivityRecorder,
    ) {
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
                protocol: "mysql".into(),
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
                    }),
                },
                started_at: time::OffsetDateTime::now_utc(),
            })
            .await
            .unwrap();
        let policy = ExecutionLogPolicy {
            max_summary_bytes,
            ..Default::default()
        };
        let rec = SessionActivityRecorder::start(store.clone(), ws, sid, "mysql", &policy);
        (dir, store, ws, sid, rec)
    }

    #[tokio::test]
    async fn mysql_observer_tracks_query_prepared_stmt_affected_rows_and_errors() {
        let (_dir, store, ws, sid, rec) = setup_recorder(256).await;
        let mut obs = MysqlWireObserver::new(rec.emitter(), Some("shop".into()));

        // 1. Fragmented COM_QUERY -> OK with affected_rows = 3
        let mut q = vec![0x03];
        q.extend_from_slice(b"UPDATE orders SET paid = 1 WHERE batch = 9");
        let q_bytes = packet(0, &q);
        for chunk in q_bytes.chunks(5) {
            obs.on_client_bytes(chunk);
        }
        obs.on_server_bytes(&packet(1, &[0x00, 3, 0, 2, 0, 0, 0]));

        // 2. COM_STMT_PREPARE -> PREPARE_OK(stmt_id = 42) -> COM_STMT_EXECUTE(42) -> ERR(1062)
        let mut prep = vec![0x16];
        prep.extend_from_slice(b"INSERT INTO users(email) VALUES(?)");
        obs.on_client_bytes(&packet(0, &prep));
        let mut prep_ok = vec![0x00];
        prep_ok.extend_from_slice(&42u32.to_le_bytes());
        prep_ok.extend_from_slice(&[0, 0, 1, 0, 0, 0, 0]);
        obs.on_server_bytes(&packet(1, &prep_ok));

        let mut exec = vec![0x17];
        exec.extend_from_slice(&42u32.to_le_bytes());
        exec.extend_from_slice(&[0, 1, 0, 0, 0]);
        obs.on_client_bytes(&packet(0, &exec));
        let mut err = vec![0xff];
        err.extend_from_slice(&1062u16.to_le_bytes());
        err.extend_from_slice(b"#23000Duplicate entry");
        obs.on_server_bytes(&packet(1, &err));

        // 3. Oversized BLOB INSERT gets truncated cleanly in constant memory
        let mut huge = vec![0x03];
        huge.extend_from_slice(b"INSERT INTO blobs VALUES('");
        huge.extend(std::iter::repeat_n(b'A', 10_000));
        huge.extend_from_slice(b"')");
        obs.on_client_bytes(&packet(0, &huge));
        obs.on_server_bytes(&packet(1, &[0x00, 1, 0, 2, 0, 0, 0]));

        obs.finish();
        drop(obs);
        let stats = rec.finish().await;
        assert_eq!(stats.item_count, 4);
        assert!(!stats.degraded);

        let page = store
            .read_session_activities(ws, sid, None, 0, 50)
            .await
            .unwrap();
        assert_eq!(page.events.len(), 4);
        assert!(matches!(
            &page.events[0].payload,
            SessionActivityPayload::MysqlQuery {
                affected_rows: Some(3),
                status,
                ..
            } if status == "ok"
        ));
        assert!(matches!(
            &page.events[1].payload,
            SessionActivityPayload::MysqlStmtPrepare {
                stmt_id: Some(42),
                status,
                ..
            } if status == "ok"
        ));
        assert!(matches!(
            &page.events[2].payload,
            SessionActivityPayload::MysqlStmtExecute {
                stmt_id: 42,
                sql: Some(sql),
                error_code: Some(1062),
                status,
                ..
            } if sql.contains("INSERT INTO users") && status == "error"
        ));
        assert!(matches!(
            &page.events[3].payload,
            SessionActivityPayload::MysqlQuery {
                sql,
                truncated: true,
                affected_rows: Some(1),
                ..
            } if sql.len() <= 256
        ));
    }

    #[tokio::test]
    async fn mysql_observer_degrades_cleanly_on_invalid_frame() {
        let (_dir, store, ws, sid, rec) = setup_recorder(256).await;
        let mut obs = MysqlWireObserver::new(rec.emitter(), None);
        // Zero-length packet header without prior continuation triggers graceful degradation.
        obs.on_client_bytes(&[0, 0, 0, 0]);
        // Subsequent bytes must be safely ignored.
        obs.on_client_bytes(&packet(0, b"\x03SELECT 1"));
        obs.finish();
        drop(obs);
        let stats = rec.finish().await;
        assert!(stats.degraded);
        let page = store
            .read_session_activities(ws, sid, None, 0, 10)
            .await
            .unwrap();
        assert_eq!(page.events.len(), 1);
        assert!(matches!(
            &page.events[0].payload,
            SessionActivityPayload::ObserverDegraded { .. }
        ));
    }
}
