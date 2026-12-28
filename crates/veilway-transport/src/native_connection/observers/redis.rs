//! Constant-memory passive Redis RESP2/RESP3 wire observer with secret redaction.
//!
//! Captures command verbs, optional key argument, bounded previews, and response
//! ok/error status + latency while skipping large bulk payloads in O(1) memory.
//! Sensitive commands (`AUTH`, `HELLO`, `ACL`, `CONFIG`, `MIGRATE`, `RESTORE`)
//! have their arguments unconditionally redacted.

use std::{collections::VecDeque, time::Instant};

use veilway_domain::SessionActivityPayload;
use veilway_persistence::session_recording::ActivityEmitter;

use super::truncate_utf8_summary;
use crate::native_connection::relay::WireObserver;

const MAX_LINE_BYTES: usize = 512;
const MAX_PENDING_COMMANDS: usize = 4096;
const MAX_ARRAY_LEN: usize = 1_000_000;
const MAX_BULK_LEN: usize = 512 * 1024 * 1024;
const MAX_NESTING_DEPTH: usize = 64;

fn is_sensitive_command(cmd: &str) -> bool {
    matches!(
        cmd,
        "AUTH" | "HELLO" | "ACL" | "CONFIG" | "MIGRATE" | "RESTORE" | "CLIENT"
    )
}

fn is_streaming_mode_command(cmd: &str) -> bool {
    matches!(
        cmd,
        "MONITOR" | "SUBSCRIBE" | "PSUBSCRIBE" | "SSUBSCRIBE" | "SYNC" | "PSYNC"
    )
}

struct PendingRedis {
    command: String,
    key: Option<String>,
    arg_count: usize,
    preview: String,
    redacted: bool,
    truncated: bool,
    started: Instant,
}

enum ClientState {
    StartLine,
    ExpectBulkHeader,
    ReadBulk { remaining: usize },
    ReadBulkCrlf { remaining: usize },
}

struct ClientParser {
    state: ClientState,
    line: Vec<u8>,
    args_remaining: usize,
    arg_index: usize,
    total_args: usize,
    command: String,
    key: Option<String>,
    preview: String,
    redacted: bool,
    truncated: bool,
    current_arg: Vec<u8>,
    current_arg_truncated: bool,
    max_summary_bytes: usize,
}

impl ClientParser {
    fn new(max_summary_bytes: usize) -> Self {
        Self {
            state: ClientState::StartLine,
            line: Vec::new(),
            args_remaining: 0,
            arg_index: 0,
            total_args: 0,
            command: String::new(),
            key: None,
            preview: String::new(),
            redacted: false,
            truncated: false,
            current_arg: Vec::new(),
            current_arg_truncated: false,
            max_summary_bytes,
        }
    }

    fn reset_cmd(&mut self) {
        self.args_remaining = 0;
        self.arg_index = 0;
        self.total_args = 0;
        self.command.clear();
        self.key = None;
        self.preview.clear();
        self.redacted = false;
        self.truncated = false;
        self.current_arg.clear();
        self.current_arg_truncated = false;
    }

    fn finish_arg(&mut self) {
        let (text, trunc) = truncate_utf8_summary(
            &self.current_arg,
            self.max_summary_bytes,
            self.current_arg_truncated,
        );
        if self.arg_index == 0 {
            self.command = text.to_ascii_uppercase();
            self.redacted = is_sensitive_command(&self.command);
            self.preview.push_str(&self.command);
            if self.redacted && self.total_args > 1 {
                self.preview.push_str(" [REDACTED]");
            }
        } else if !self.redacted {
            if self.arg_index == 1 {
                self.key = Some(text.chars().take(256).collect());
            }
            if !self.truncated {
                let remaining = self.max_summary_bytes.saturating_sub(self.preview.len());
                if remaining > 2 {
                    self.preview.push(' ');
                    let take = (remaining - 1).min(text.len());
                    let (piece, cut) = truncate_utf8_summary(text.as_bytes(), take, trunc);
                    self.preview.push_str(&piece);
                    if cut {
                        self.truncated = true;
                    }
                } else {
                    self.truncated = true;
                }
            }
        }
        self.current_arg.clear();
        self.current_arg_truncated = false;
        self.arg_index += 1;
    }

    fn take_pending(&mut self) -> PendingRedis {
        let out = PendingRedis {
            command: std::mem::take(&mut self.command),
            key: self.key.take(),
            arg_count: self.total_args.saturating_sub(1),
            preview: std::mem::take(&mut self.preview),
            redacted: self.redacted,
            truncated: self.truncated,
            started: Instant::now(),
        };
        self.reset_cmd();
        out
    }

    fn feed(
        &mut self,
        mut input: &[u8],
        mut on_cmd: impl FnMut(PendingRedis),
    ) -> Result<(), &'static str> {
        while !input.is_empty() {
            match self.state {
                ClientState::StartLine | ClientState::ExpectBulkHeader => {
                    if let Some(pos) = input.iter().position(|b| *b == b'\n') {
                        let part = &input[..=pos];
                        if self.line.len() + part.len() > MAX_LINE_BYTES {
                            return Err("Redis command line exceeded limit");
                        }
                        self.line.extend_from_slice(part);
                        input = &input[pos + 1..];
                        let raw_line = std::mem::take(&mut self.line);
                        let trimmed = raw_line
                            .strip_suffix(b"\r\n")
                            .or_else(|| raw_line.strip_suffix(b"\n"))
                            .unwrap_or(&raw_line);
                        if matches!(self.state, ClientState::StartLine) {
                            if trimmed.is_empty() {
                                continue;
                            }
                            if let Some(count_bytes) = trimmed.strip_prefix(b"*") {
                                let count: usize = std::str::from_utf8(count_bytes)
                                    .ok()
                                    .and_then(|s| s.parse().ok())
                                    .filter(|n| *n >= 1 && *n <= MAX_ARRAY_LEN)
                                    .ok_or("invalid Redis multibulk array count")?;
                                self.reset_cmd();
                                self.args_remaining = count;
                                self.total_args = count;
                                self.state = ClientState::ExpectBulkHeader;
                            } else {
                                // Inline command (e.g. `PING\r\n`)
                                let line_str = String::from_utf8_lossy(trimmed);
                                let parts: Vec<&str> = line_str.split_whitespace().collect();
                                if parts.is_empty() {
                                    continue;
                                }
                                let verb = parts[0].to_ascii_uppercase();
                                let redacted = is_sensitive_command(&verb);
                                let key = (!redacted)
                                    .then(|| parts.get(1).map(|k| (*k).to_owned()))
                                    .flatten();
                                let preview = if redacted && parts.len() > 1 {
                                    format!("{verb} [REDACTED]")
                                } else {
                                    let (p, _) = truncate_utf8_summary(
                                        trimmed,
                                        self.max_summary_bytes,
                                        false,
                                    );
                                    p
                                };
                                on_cmd(PendingRedis {
                                    command: verb,
                                    key,
                                    arg_count: parts.len().saturating_sub(1),
                                    preview,
                                    redacted,
                                    truncated: false,
                                    started: Instant::now(),
                                });
                            }
                        } else {
                            let len_bytes = trimmed
                                .strip_prefix(b"$")
                                .ok_or("expected Redis bulk string header")?;
                            let len: usize = std::str::from_utf8(len_bytes)
                                .ok()
                                .and_then(|s| s.parse().ok())
                                .filter(|n| *n <= MAX_BULK_LEN)
                                .ok_or("invalid Redis bulk string length")?;
                            self.current_arg.clear();
                            self.current_arg_truncated = false;
                            self.state = if len == 0 {
                                ClientState::ReadBulkCrlf { remaining: 2 }
                            } else {
                                ClientState::ReadBulk { remaining: len }
                            };
                        }
                    } else {
                        if self.line.len() + input.len() > MAX_LINE_BYTES {
                            return Err("Redis command line exceeded limit");
                        }
                        self.line.extend_from_slice(input);
                        break;
                    }
                }
                ClientState::ReadBulk { remaining } => {
                    let take = remaining.min(input.len());
                    let chunk = &input[..take];
                    let cap = if self.arg_index == 0 {
                        64
                    } else if self.redacted {
                        0
                    } else {
                        self.max_summary_bytes
                    };
                    let room = cap.saturating_sub(self.current_arg.len());
                    if room > 0 {
                        let copy_len = room.min(chunk.len());
                        self.current_arg.extend_from_slice(&chunk[..copy_len]);
                        if copy_len < chunk.len() {
                            self.current_arg_truncated = true;
                        }
                    } else if !self.redacted && !chunk.is_empty() {
                        self.current_arg_truncated = true;
                    }
                    input = &input[take..];
                    let left = remaining - take;
                    self.state = if left == 0 {
                        ClientState::ReadBulkCrlf { remaining: 2 }
                    } else {
                        ClientState::ReadBulk { remaining: left }
                    };
                }
                ClientState::ReadBulkCrlf { remaining } => {
                    let take = remaining.min(input.len());
                    input = &input[take..];
                    let left = remaining - take;
                    if left == 0 {
                        self.finish_arg();
                        self.args_remaining = self.args_remaining.saturating_sub(1);
                        if self.args_remaining == 0 {
                            self.state = ClientState::StartLine;
                            let cmd = self.take_pending();
                            on_cmd(cmd);
                        } else {
                            self.state = ClientState::ExpectBulkHeader;
                        }
                    } else {
                        self.state = ClientState::ReadBulkCrlf { remaining: left };
                    }
                }
            }
        }
        Ok(())
    }
}

enum ServerState {
    Line,
    SkipBulk { remaining: usize },
}

struct ServerParser {
    state: ServerState,
    line: Vec<u8>,
    /// Stack of `(remaining_elements, is_out_of_band_push)`.
    stack: Vec<(usize, bool)>,
    top_error: Option<String>,
    top_is_push: bool,
}

impl ServerParser {
    fn new() -> Self {
        Self {
            state: ServerState::Line,
            line: Vec::new(),
            stack: Vec::new(),
            top_error: None,
            top_is_push: false,
        }
    }

    fn complete_item(&mut self, on_reply: &mut impl FnMut(Option<String>)) {
        while let Some(top) = self.stack.last_mut() {
            top.0 = top.0.saturating_sub(1);
            if top.0 == 0 {
                self.stack.pop();
            } else {
                return;
            }
        }
        let is_push = self.top_is_push;
        let err = self.top_error.take();
        self.top_is_push = false;
        if !is_push {
            on_reply(err);
        }
    }

    fn feed(
        &mut self,
        mut input: &[u8],
        mut on_reply: impl FnMut(Option<String>),
    ) -> Result<(), &'static str> {
        while !input.is_empty() {
            match self.state {
                ServerState::Line => {
                    if let Some(pos) = input.iter().position(|b| *b == b'\n') {
                        let part = &input[..=pos];
                        let room = MAX_LINE_BYTES.saturating_sub(self.line.len());
                        if room > 0 {
                            self.line.extend_from_slice(&part[..room.min(part.len())]);
                        }
                        input = &input[pos + 1..];
                        let raw_line = std::mem::take(&mut self.line);
                        let trimmed = raw_line
                            .strip_suffix(b"\r\n")
                            .or_else(|| raw_line.strip_suffix(b"\n"))
                            .unwrap_or(&raw_line);
                        let Some((&prefix, rest)) = trimmed.split_first() else {
                            return Err("empty Redis response line");
                        };
                        match prefix {
                            b'+' | b':' | b'_' | b'#' | b',' | b'(' => {
                                self.complete_item(&mut on_reply);
                            }
                            b'-' => {
                                if self.stack.is_empty() {
                                    let (msg, _) = truncate_utf8_summary(rest, 256, false);
                                    self.top_error = Some(msg);
                                }
                                self.complete_item(&mut on_reply);
                            }
                            b'$' | b'!' | b'=' => {
                                let len: i64 = std::str::from_utf8(rest)
                                    .ok()
                                    .and_then(|s| s.parse().ok())
                                    .ok_or("invalid Redis bulk response length")?;
                                if len < 0 {
                                    self.complete_item(&mut on_reply);
                                } else {
                                    let len = usize::try_from(len)
                                        .ok()
                                        .filter(|n| *n <= MAX_BULK_LEN)
                                        .ok_or("Redis bulk response too large")?;
                                    if prefix == b'!' && self.stack.is_empty() {
                                        self.top_error = Some("ERR".into());
                                    }
                                    self.state = ServerState::SkipBulk { remaining: len + 2 };
                                }
                            }
                            b'*' | b'~' | b'>' | b'%' | b'|' => {
                                let count: i64 = std::str::from_utf8(rest)
                                    .ok()
                                    .and_then(|s| s.parse().ok())
                                    .ok_or("invalid Redis aggregate count")?;
                                if count <= 0 {
                                    self.complete_item(&mut on_reply);
                                } else {
                                    if self.stack.len() >= MAX_NESTING_DEPTH {
                                        return Err("Redis response nesting too deep");
                                    }
                                    let mult = if matches!(prefix, b'%' | b'|') { 2 } else { 1 };
                                    let elems = usize::try_from(count)
                                        .ok()
                                        .and_then(|n| n.checked_mul(mult))
                                        .filter(|n| *n <= MAX_ARRAY_LEN * 2)
                                        .ok_or("Redis aggregate count too large")?;
                                    let is_push = prefix == b'>';
                                    if self.stack.is_empty() && is_push {
                                        self.top_is_push = true;
                                    }
                                    self.stack.push((elems, is_push));
                                }
                            }
                            _ => return Err("unknown Redis RESP response prefix"),
                        }
                    } else {
                        let room = MAX_LINE_BYTES.saturating_sub(self.line.len());
                        if room > 0 {
                            self.line.extend_from_slice(&input[..room.min(input.len())]);
                        }
                        break;
                    }
                }
                ServerState::SkipBulk { remaining } => {
                    let take = remaining.min(input.len());
                    input = &input[take..];
                    let left = remaining - take;
                    if left == 0 {
                        self.state = ServerState::Line;
                        self.complete_item(&mut on_reply);
                    } else {
                        self.state = ServerState::SkipBulk { remaining: left };
                    }
                }
            }
        }
        Ok(())
    }
}

pub(crate) struct RedisWireObserver {
    emitter: ActivityEmitter,
    client: ClientParser,
    server: ServerParser,
    pending: VecDeque<PendingRedis>,
    skip_initial_replies: usize,
    degraded: bool,
}

impl RedisWireObserver {
    pub(crate) fn new(emitter: ActivityEmitter, skip_initial_replies: usize) -> Self {
        let max_summary_bytes = emitter.max_summary_bytes();
        Self {
            emitter,
            client: ClientParser::new(max_summary_bytes),
            server: ServerParser::new(),
            pending: VecDeque::new(),
            skip_initial_replies,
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
}

impl WireObserver for RedisWireObserver {
    fn on_client_bytes(&mut self, bytes: &[u8]) {
        if self.degraded {
            return;
        }
        let mut cmds = Vec::new();
        if let Err(reason) = self.client.feed(bytes, |cmd| cmds.push(cmd)) {
            self.degrade(reason);
            return;
        }
        for cmd in cmds {
            let streaming = is_streaming_mode_command(&cmd.command);
            if self.pending.len() < MAX_PENDING_COMMANDS {
                self.pending.push_back(cmd);
            }
            if streaming {
                // Flush the streaming command immediately and degrade so pub/sub frames
                // never confuse request/response pairing.
                if let Some(op) = self.pending.pop_back() {
                    self.emitter
                        .emit_sync(SessionActivityPayload::RedisCommand {
                            command: op.command,
                            key: op.key,
                            arg_count: op.arg_count,
                            preview: op.preview,
                            redacted: op.redacted,
                            truncated: op.truncated,
                            status: "ok".into(),
                            error_message: None,
                            latency_ms: Some(0),
                        });
                }
                self.degrade("Redis entered streaming pub/sub or monitor mode");
                return;
            }
        }
    }

    fn on_server_bytes(&mut self, bytes: &[u8]) {
        if self.degraded {
            return;
        }
        let mut replies = Vec::new();
        if let Err(reason) = self.server.feed(bytes, |err| replies.push(err)) {
            self.degrade(reason);
            return;
        }
        for err in replies {
            if self.skip_initial_replies > 0 {
                self.skip_initial_replies -= 1;
                continue;
            }
            if let Some(op) = self.pending.pop_front() {
                let status = if err.is_some() { "error" } else { "ok" };
                self.emitter
                    .emit_sync(SessionActivityPayload::RedisCommand {
                        command: op.command,
                        key: op.key,
                        arg_count: op.arg_count,
                        preview: op.preview,
                        redacted: op.redacted,
                        truncated: op.truncated,
                        status: status.into(),
                        error_message: err,
                        latency_ms: Some(op.started.elapsed().as_millis() as u64),
                    });
            }
        }
    }

    fn finish(&mut self) {
        while let Some(op) = self.pending.pop_front() {
            self.emitter
                .emit_sync(SessionActivityPayload::RedisCommand {
                    command: op.command,
                    key: op.key,
                    arg_count: op.arg_count,
                    preview: op.preview,
                    redacted: op.redacted,
                    truncated: op.truncated,
                    status: "interrupted".into(),
                    error_message: None,
                    latency_ms: Some(op.started.elapsed().as_millis() as u64),
                });
        }
    }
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

    #[tokio::test]
    async fn redis_observer_tracks_pipeline_and_redacts_secrets() {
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
                protocol: "redis".into(),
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
            "redis",
            &ExecutionLogPolicy::default(),
        );
        let mut obs = RedisWireObserver::new(rec.emitter(), 0);

        let pipeline = b"*2\r\n$3\r\nGET\r\n$7\r\nuser:42\r\n*2\r\n$4\r\nAUTH\r\n$11\r\nsupersecret\r\n*3\r\n$3\r\nSET\r\n$3\r\nfoo\r\n$3\r\nbar\r\n";
        for chunk in pipeline.chunks(6) {
            obs.on_client_bytes(chunk);
        }
        obs.on_server_bytes(b"$5\r\nalice\r\n-ERR invalid password\r\n+OK\r\n");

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
            SessionActivityPayload::RedisCommand {
                command,
                key: Some(k),
                status,
                ..
            } if command == "GET" && k == "user:42" && status == "ok"
        ));
        assert!(matches!(
            &page.events[1].payload,
            SessionActivityPayload::RedisCommand {
                command,
                key: None,
                preview,
                redacted: true,
                status,
                ..
            } if command == "AUTH" && !preview.contains("supersecret") && status == "error"
        ));
        assert!(matches!(
            &page.events[2].payload,
            SessionActivityPayload::RedisCommand {
                command,
                key: Some(k),
                status,
                ..
            } if command == "SET" && k == "foo" && status == "ok"
        ));
    }
}
