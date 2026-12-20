//! Encrypted streaming session recording storage (`.vwrec`) and unified backpressure sinks.
//!
//! Layout on disk (under `<VEILWAY_DATA_DIR>/recordings/`):
//!   `<session_id>/<recording_id>.vwrec`
//!
//! Each line is a self-contained JSON envelope encrypted with AES-256-GCM under
//! the keyring's domain-separated recording subkey and bound to AAD:
//!   `veilway:recording:v1:<workspace_id>:<session_id>:<recording_id>:<seq>`

use std::{
    path::{Path, PathBuf},
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicU64, Ordering},
    },
    time::Duration,
};

use serde::{Deserialize, Serialize};
use sqlx::Row;
use tokio::{
    fs::OpenOptions,
    io::{AsyncBufReadExt, AsyncWriteExt, BufReader},
    sync::mpsc,
    task::JoinHandle,
};
use veilway_domain::{
    BackpressureMode, DomainError, RecordingKind, SessionActivityEvent, SessionActivityPayload,
    SessionRecordingSummary, TerminalFrame, UserId, WorkspaceId,
};

use crate::{
    DatabaseStore,
    credential_encryption::Keyring,
    execution_logs::{ExecutionLogPolicy, policy_tx, role_rank},
    live_feed::{LiveFeedHub, SessionFeedMeta, project_session_activity},
    store::fmt_time,
    workspace_members::member_role_tx,
};

const CHANNEL_CAPACITY: usize = 256;
const STRICT_WRITE_TIMEOUT: Duration = Duration::from_secs(5);
const MAX_RECORDING_FILE_BYTES: u64 = 64 * 1024 * 1024;
const ACTIVITY_FORMAT: &str = "ndjson_v1";
const TERMINAL_FORMAT: &str = "terminal_v1";

#[derive(Serialize, Deserialize)]
struct EncryptedChunkLine {
    v: u8,
    kid: String,
    seq: u64,
    n: String,
    c: String,
}

fn db(_: sqlx::Error) -> DomainError {
    DomainError::internal()
}

fn now_epoch() -> i64 {
    time::OffsetDateTime::now_utc().unix_timestamp()
}

fn now_millis() -> i64 {
    (time::OffsetDateTime::now_utc().unix_timestamp_nanos() / 1_000_000) as i64
}

fn chunk_aad(
    workspace_id: WorkspaceId,
    session_id: uuid::Uuid,
    recording_id: uuid::Uuid,
    seq: u64,
) -> String {
    format!("veilway:recording:v1:{workspace_id}:{session_id}:{recording_id}:{seq}")
}

fn validate_rel_path(rel: &str) -> Result<&Path, DomainError> {
    if rel.is_empty()
        || rel.starts_with('/')
        || rel.contains('\\')
        || rel.split('/').any(|part| matches!(part, "" | "." | ".."))
    {
        return Err(DomainError::validation("invalid recording path"));
    }
    Ok(Path::new(rel))
}

#[cfg(unix)]
async fn ensure_secure_dir(path: &Path) -> std::io::Result<()> {
    use std::os::unix::fs::PermissionsExt;
    tokio::fs::create_dir_all(path).await?;
    let _ = tokio::fs::set_permissions(path, std::fs::Permissions::from_mode(0o700)).await;
    Ok(())
}

#[cfg(not(unix))]
async fn ensure_secure_dir(path: &Path) -> std::io::Result<()> {
    tokio::fs::create_dir_all(path).await
}

#[cfg(unix)]
async fn open_secure_append_file(path: &Path) -> std::io::Result<tokio::fs::File> {
    let mut opts = OpenOptions::new();
    opts.create(true).append(true).mode(0o600);
    opts.open(path).await
}

#[cfg(not(unix))]
async fn open_secure_append_file(path: &Path) -> std::io::Result<tokio::fs::File> {
    OpenOptions::new()
        .create(true)
        .append(true)
        .open(path)
        .await
}

/// Summary produced when an activity or terminal recorder is closed and flushed.
#[derive(Debug, Clone, Default)]
pub struct RecordingFinishStats {
    pub recording_id: Option<uuid::Uuid>,
    pub item_count: u64,
    pub dropped_events: u64,
    pub size_bytes: u64,
    pub degraded: bool,
    pub expires_at: Option<i64>,
    pub write_failed: bool,
}

struct SharedSinkState {
    mode: BackpressureMode,
    max_summary_bytes: usize,
    seq: AtomicU64,
    dropped: AtomicU64,
    degraded: AtomicBool,
    failed: AtomicBool,
}

/// Cloneable non-blocking/async emitter handed to protocol observers, HTTP, and SSH handlers.
#[derive(Clone)]
pub struct ActivityEmitter {
    tx: Option<mpsc::Sender<SessionActivityEvent>>,
    protocol: Arc<str>,
    shared: Arc<SharedSinkState>,
    live_sink: Option<(Arc<LiveFeedHub>, Arc<SessionFeedMeta>)>,
}

impl ActivityEmitter {
    /// Disabled zero-overhead emitter used when workspace recording policy disables activity capture.
    pub fn disabled(protocol: impl Into<Arc<str>>) -> Self {
        Self {
            tx: None,
            protocol: protocol.into(),
            shared: Arc::new(SharedSinkState {
                mode: BackpressureMode::BestEffort,
                max_summary_bytes: veilway_domain::DEFAULT_MAX_SUMMARY_BYTES,
                seq: AtomicU64::new(0),
                dropped: AtomicU64::new(0),
                degraded: AtomicBool::new(false),
                failed: AtomicBool::new(false),
            }),
            live_sink: None,
        }
    }

    pub fn is_enabled(&self) -> bool {
        self.tx.is_some()
    }

    pub fn mode(&self) -> BackpressureMode {
        self.shared.mode
    }

    pub fn max_summary_bytes(&self) -> usize {
        self.shared.max_summary_bytes
    }

    pub fn mark_degraded(&self, reason: impl Into<String>) {
        if !self.shared.degraded.swap(true, Ordering::AcqRel) {
            self.emit_sync(SessionActivityPayload::ObserverDegraded {
                reason: reason.into(),
            });
        }
    }

    pub fn is_degraded(&self) -> bool {
        self.shared.degraded.load(Ordering::Acquire)
    }

    pub fn has_failed(&self) -> bool {
        self.shared.failed.load(Ordering::Acquire)
    }

    pub fn dropped_count(&self) -> u64 {
        self.shared.dropped.load(Ordering::Relaxed)
    }

    /// Synchronous emission for hot-path `WireObserver` hooks.
    /// When `Strict` backpressure is active, callers should pair this with `wait_strict_capacity()`.
    pub fn emit_sync(&self, payload: SessionActivityPayload) {
        let Some(tx) = &self.tx else {
            return;
        };
        let seq = self.shared.seq.fetch_add(1, Ordering::Relaxed) + 1;
        let event = SessionActivityEvent {
            seq,
            occurred_at_ms: now_millis(),
            protocol: self.protocol.as_ref().to_owned(),
            payload,
        };
        let maybe_live = self
            .live_sink
            .as_ref()
            .and_then(|(hub, meta)| project_session_activity(meta, &event).map(|item| (hub, item)));
        match tx.try_send(event) {
            Ok(()) => {
                if let Some((hub, item)) = maybe_live {
                    hub.publish(item);
                }
            }
            Err(mpsc::error::TrySendError::Full(_)) => {
                self.shared.dropped.fetch_add(1, Ordering::Relaxed);
                if self.shared.mode == BackpressureMode::Strict {
                    self.shared.failed.store(true, Ordering::Release);
                }
            }
            Err(mpsc::error::TrySendError::Closed(_)) => {
                self.shared.dropped.fetch_add(1, Ordering::Relaxed);
                self.shared.failed.store(true, Ordering::Release);
            }
        }
    }

    /// Async emission for HTTP and SSH handlers: enforces `Strict` backpressure or `BestEffort` drop.
    pub async fn emit_async(&self, payload: SessionActivityPayload) -> Result<(), &'static str> {
        let Some(tx) = &self.tx else {
            return Ok(());
        };
        if self.shared.mode == BackpressureMode::BestEffort {
            self.emit_sync(payload);
            return Ok(());
        }
        if self.shared.failed.load(Ordering::Acquire) {
            return Err("audit_write_failed");
        }
        let seq = self.shared.seq.fetch_add(1, Ordering::Relaxed) + 1;
        let event = SessionActivityEvent {
            seq,
            occurred_at_ms: now_millis(),
            protocol: self.protocol.as_ref().to_owned(),
            payload,
        };
        let maybe_live = self
            .live_sink
            .as_ref()
            .and_then(|(hub, meta)| project_session_activity(meta, &event).map(|item| (hub, item)));
        match tokio::time::timeout(STRICT_WRITE_TIMEOUT, tx.send(event)).await {
            Ok(Ok(())) => {
                if self.shared.failed.load(Ordering::Acquire) {
                    Err("audit_write_failed")
                } else {
                    if let Some((hub, item)) = maybe_live {
                        hub.publish(item);
                    }
                    Ok(())
                }
            }
            Ok(Err(_)) | Err(_) => {
                self.shared.dropped.fetch_add(1, Ordering::Relaxed);
                self.shared.failed.store(true, Ordering::Release);
                Err("audit_write_failed")
            }
        }
    }

    /// Called by `ObservedRelay` before reading the next socket chunk when `Strict` mode is active.
    /// Ensures channel capacity is available and propagates writer failures immediately.
    pub async fn wait_strict_capacity(&self) -> Result<(), &'static str> {
        if self.shared.mode != BackpressureMode::Strict {
            return Ok(());
        }
        let Some(tx) = &self.tx else {
            return Ok(());
        };
        if self.shared.failed.load(Ordering::Acquire) {
            return Err("audit_write_failed");
        }
        // Keep headroom for multi-command bursts inside a single 16 KiB TCP read.
        if tx.capacity() >= 32 {
            return Ok(());
        }
        match tokio::time::timeout(STRICT_WRITE_TIMEOUT, tx.reserve()).await {
            Ok(Ok(permit)) => {
                drop(permit);
                if self.shared.failed.load(Ordering::Acquire) {
                    Err("audit_write_failed")
                } else {
                    Ok(())
                }
            }
            Ok(Err(_)) | Err(_) => {
                self.shared.failed.store(true, Ordering::Release);
                Err("audit_write_failed")
            }
        }
    }
}

/// Owns the background encrypted `.vwrec` writer task for one session's activity timeline.
pub struct SessionActivityRecorder {
    emitter: ActivityEmitter,
    worker: Option<JoinHandle<RecordingFinishStats>>,
    shared: Arc<SharedSinkState>,
}

impl SessionActivityRecorder {
    pub fn disabled(protocol: &str) -> Self {
        let emitter = ActivityEmitter::disabled(protocol);
        let shared = emitter.shared.clone();
        Self {
            emitter,
            worker: None,
            shared,
        }
    }

    pub fn start(
        store: DatabaseStore,
        workspace_id: WorkspaceId,
        session_id: uuid::Uuid,
        protocol: &str,
        policy: &ExecutionLogPolicy,
    ) -> Self {
        if !policy.enabled || !policy.record_protocol_activity {
            return Self::disabled(protocol);
        }
        let Ok(keyring) = store.keyring().cloned() else {
            return Self::disabled(protocol);
        };
        let (tx, rx) = mpsc::channel(CHANNEL_CAPACITY);
        let shared = Arc::new(SharedSinkState {
            mode: policy.backpressure_mode,
            max_summary_bytes: policy.max_summary_bytes,
            seq: AtomicU64::new(0),
            dropped: AtomicU64::new(0),
            degraded: AtomicBool::new(false),
            failed: AtomicBool::new(false),
        });
        let meta = Arc::new(store.live_feed.session_meta(workspace_id, session_id));
        let emitter = ActivityEmitter {
            tx: Some(tx),
            protocol: Arc::from(protocol),
            shared: shared.clone(),
            live_sink: Some((store.live_feed.clone(), meta)),
        };
        let root_dir = store.resolve_recording_dir();
        let retention_days = policy.retention_days;
        let channel_label = protocol.to_owned();
        let worker_shared = shared.clone();
        let worker = tokio::spawn(async move {
            run_encrypted_writer(
                store,
                keyring,
                root_dir,
                workspace_id,
                session_id,
                RecordingKind::Activity,
                Some(channel_label),
                ACTIVITY_FORMAT,
                retention_days,
                worker_shared,
                rx,
            )
            .await
        });
        Self {
            emitter,
            worker: Some(worker),
            shared,
        }
    }

    pub fn emitter(&self) -> ActivityEmitter {
        self.emitter.clone()
    }

    pub async fn finish(mut self) -> RecordingFinishStats {
        // Drop our sender clone so the background writer drains and terminates once
        // all protocol emitters are dropped.
        self.emitter.tx = None;
        let Some(worker) = self.worker.take() else {
            return RecordingFinishStats {
                dropped_events: self.shared.dropped.load(Ordering::Relaxed),
                degraded: self.shared.degraded.load(Ordering::Acquire),
                write_failed: self.shared.failed.load(Ordering::Acquire),
                ..Default::default()
            };
        };
        match tokio::time::timeout(Duration::from_secs(3), worker).await {
            Ok(Ok(mut stats)) => {
                stats.dropped_events = self.shared.dropped.load(Ordering::Relaxed);
                stats.degraded = self.shared.degraded.load(Ordering::Acquire);
                stats.write_failed |= self.shared.failed.load(Ordering::Acquire);
                stats
            }
            _ => RecordingFinishStats {
                dropped_events: self.shared.dropped.load(Ordering::Relaxed),
                degraded: self.shared.degraded.load(Ordering::Acquire),
                write_failed: true,
                ..Default::default()
            },
        }
    }
}

/// Output-only streaming SSH interactive terminal recorder (never captures client stdin).
pub struct TerminalStreamRecorder {
    recording_id: uuid::Uuid,
    tx: Option<mpsc::Sender<TerminalFrame>>,
    worker: Option<JoinHandle<RecordingFinishStats>>,
    shared: Arc<SharedSinkState>,
    started: tokio::time::Instant,
    /// Trailing incomplete UTF-8 sequences carried across chunk boundaries (stdout=0, stderr=1).
    utf8_carry: [Vec<u8>; 2],
}

impl TerminalStreamRecorder {
    #[allow(clippy::too_many_arguments)]
    pub fn start(
        store: DatabaseStore,
        workspace_id: WorkspaceId,
        session_id: uuid::Uuid,
        channel_label: String,
        cols: u32,
        rows: u32,
        term: String,
        policy: &ExecutionLogPolicy,
    ) -> Option<Self> {
        if !policy.enabled || !policy.record_terminal_output {
            return None;
        }
        let keyring = store.keyring().cloned().ok()?;
        let recording_id = uuid::Uuid::new_v4();
        let (tx, rx) = mpsc::channel(CHANNEL_CAPACITY);
        let shared = Arc::new(SharedSinkState {
            mode: policy.backpressure_mode,
            max_summary_bytes: policy.max_summary_bytes,
            seq: AtomicU64::new(0),
            dropped: AtomicU64::new(0),
            degraded: AtomicBool::new(false),
            failed: AtomicBool::new(false),
        });
        let root_dir = store.resolve_recording_dir();
        let retention_days = policy.retention_days;
        let worker_shared = shared.clone();
        let worker = tokio::spawn(async move {
            run_encrypted_writer_with_id(
                store,
                keyring,
                root_dir,
                workspace_id,
                session_id,
                recording_id,
                RecordingKind::Terminal,
                Some(channel_label),
                TERMINAL_FORMAT,
                retention_days,
                worker_shared,
                rx,
            )
            .await
        });
        let recorder = Self {
            recording_id,
            tx: Some(tx),
            worker: Some(worker),
            shared,
            started: tokio::time::Instant::now(),
            utf8_carry: [Vec::new(), Vec::new()],
        };
        let header = TerminalFrame::Header {
            cols,
            rows,
            term,
            timestamp: now_epoch(),
        };
        let _ = recorder.tx.as_ref().unwrap().try_send(header);
        Some(recorder)
    }

    pub fn recording_id(&self) -> uuid::Uuid {
        self.recording_id
    }

    /// Record redacted server→client output bytes (`stderr == false` => stream 1, `true` => stream 2).
    pub async fn record_output(&mut self, stderr: bool, bytes: &[u8]) -> Result<(), &'static str> {
        if bytes.is_empty() {
            return Ok(());
        }
        let idx = usize::from(stderr);
        let text = decode_utf8_with_carry(&mut self.utf8_carry[idx], bytes);
        if text.is_empty() {
            return Ok(());
        }
        let frame = TerminalFrame::Output {
            t: self.started.elapsed().as_secs_f64(),
            stream: if stderr { 2 } else { 1 },
            data: text,
        };
        self.send_frame(frame).await
    }

    pub async fn record_resize(&mut self, cols: u32, rows: u32) -> Result<(), &'static str> {
        let frame = TerminalFrame::Resize {
            t: self.started.elapsed().as_secs_f64(),
            cols,
            rows,
        };
        self.send_frame(frame).await
    }

    async fn send_frame(&self, frame: TerminalFrame) -> Result<(), &'static str> {
        let Some(tx) = &self.tx else {
            return Ok(());
        };
        if self.shared.mode == BackpressureMode::BestEffort {
            if tx.try_send(frame).is_err() {
                self.shared.dropped.fetch_add(1, Ordering::Relaxed);
            }
            return Ok(());
        }
        if self.shared.failed.load(Ordering::Acquire) {
            return Err("audit_write_failed");
        }
        match tokio::time::timeout(STRICT_WRITE_TIMEOUT, tx.send(frame)).await {
            Ok(Ok(())) => {
                if self.shared.failed.load(Ordering::Acquire) {
                    Err("audit_write_failed")
                } else {
                    Ok(())
                }
            }
            Ok(Err(_)) | Err(_) => {
                self.shared.dropped.fetch_add(1, Ordering::Relaxed);
                self.shared.failed.store(true, Ordering::Release);
                Err("audit_write_failed")
            }
        }
    }

    pub async fn finish(mut self) -> RecordingFinishStats {
        for idx in 0..2 {
            if !self.utf8_carry[idx].is_empty() {
                let text = String::from_utf8_lossy(&self.utf8_carry[idx]).into_owned();
                self.utf8_carry[idx].clear();
                let frame = TerminalFrame::Output {
                    t: self.started.elapsed().as_secs_f64(),
                    stream: if idx == 1 { 2 } else { 1 },
                    data: text,
                };
                let _ = self.send_frame(frame).await;
            }
        }
        self.tx = None;
        let Some(worker) = self.worker.take() else {
            return RecordingFinishStats::default();
        };
        match tokio::time::timeout(Duration::from_secs(3), worker).await {
            Ok(Ok(mut stats)) => {
                stats.dropped_events = self.shared.dropped.load(Ordering::Relaxed);
                stats.write_failed |= self.shared.failed.load(Ordering::Acquire);
                stats
            }
            _ => RecordingFinishStats {
                recording_id: Some(self.recording_id),
                dropped_events: self.shared.dropped.load(Ordering::Relaxed),
                write_failed: true,
                ..Default::default()
            },
        }
    }
}

/// Decodes valid UTF-8 from `carry + input`, keeping any trailing incomplete multi-byte
/// UTF-8 sequence in `carry` for the next chunk while lossily replacing genuinely invalid bytes.
fn decode_utf8_with_carry(carry: &mut Vec<u8>, input: &[u8]) -> String {
    let owned;
    let mut rest: &[u8] = if carry.is_empty() {
        input
    } else {
        let mut combined = Vec::with_capacity(carry.len() + input.len());
        combined.extend_from_slice(carry);
        combined.extend_from_slice(input);
        carry.clear();
        owned = combined;
        &owned
    };
    let mut out = String::new();
    while !rest.is_empty() {
        match std::str::from_utf8(rest) {
            Ok(valid) => {
                out.push_str(valid);
                break;
            }
            Err(err) => {
                let valid_up_to = err.valid_up_to();
                if valid_up_to > 0 {
                    out.push_str(
                        std::str::from_utf8(&rest[..valid_up_to])
                            .expect("valid_up_to guarantees UTF-8"),
                    );
                }
                match err.error_len() {
                    Some(invalid_len) => {
                        out.push('\u{FFFD}');
                        rest = &rest[valid_up_to + invalid_len..];
                    }
                    None => {
                        // Incomplete multi-byte UTF-8 sequence at end of chunk: carry over.
                        carry.extend_from_slice(&rest[valid_up_to..]);
                        break;
                    }
                }
            }
        }
    }
    out
}

#[allow(clippy::too_many_arguments)]
async fn run_encrypted_writer<T: Serialize>(
    store: DatabaseStore,
    keyring: Keyring,
    root_dir: PathBuf,
    workspace_id: WorkspaceId,
    session_id: uuid::Uuid,
    kind: RecordingKind,
    channel_label: Option<String>,
    format: &'static str,
    retention_days: u32,
    shared: Arc<SharedSinkState>,
    rx: mpsc::Receiver<T>,
) -> RecordingFinishStats {
    run_encrypted_writer_with_id(
        store,
        keyring,
        root_dir,
        workspace_id,
        session_id,
        uuid::Uuid::new_v4(),
        kind,
        channel_label,
        format,
        retention_days,
        shared,
        rx,
    )
    .await
}

#[allow(clippy::too_many_arguments)]
async fn run_encrypted_writer_with_id<T: Serialize>(
    store: DatabaseStore,
    keyring: Keyring,
    root_dir: PathBuf,
    workspace_id: WorkspaceId,
    session_id: uuid::Uuid,
    recording_id: uuid::Uuid,
    kind: RecordingKind,
    channel_label: Option<String>,
    format: &'static str,
    retention_days: u32,
    shared: Arc<SharedSinkState>,
    mut rx: mpsc::Receiver<T>,
) -> RecordingFinishStats {
    let started_instant = tokio::time::Instant::now();
    let started_at = fmt_time(&time::OffsetDateTime::now_utc());
    let expires_at = now_epoch() + i64::from(retention_days) * 86400;
    let rel_path = format!("{session_id}/{recording_id}.vwrec");
    let full_path = root_dir.join(&rel_path);
    let key_fp = keyring.primary().fingerprint().to_owned();

    let mut file: Option<tokio::fs::File> = None;
    let mut seq: u64 = 0;
    let mut size_bytes: u64 = 0;
    let mut write_failed = false;

    while let Some(item) = rx.recv().await {
        if size_bytes >= MAX_RECORDING_FILE_BYTES {
            shared.dropped.fetch_add(1, Ordering::Relaxed);
            if shared.mode == BackpressureMode::Strict {
                shared.failed.store(true, Ordering::Release);
                write_failed = true;
                break;
            }
            continue;
        }
        let Ok(plain) = serde_json::to_vec(&item) else {
            shared.dropped.fetch_add(1, Ordering::Relaxed);
            continue;
        };
        if file.is_none() {
            if let Some(parent) = full_path.parent()
                && ensure_secure_dir(parent).await.is_err()
            {
                shared.failed.store(true, Ordering::Release);
                write_failed = true;
                break;
            }
            match open_secure_append_file(&full_path).await {
                Ok(opened) => {
                    if let Err(err) = insert_recording_row(
                        &store,
                        recording_id,
                        session_id,
                        workspace_id,
                        kind,
                        channel_label.as_deref(),
                        format,
                        &rel_path,
                        &key_fp,
                        &started_at,
                        expires_at,
                    )
                    .await
                    {
                        tracing::warn!(%session_id, %recording_id, error = %err.message, "Failed to insert session recording index row");
                        let _ = tokio::fs::remove_file(&full_path).await;
                        shared.failed.store(true, Ordering::Release);
                        write_failed = true;
                        break;
                    }
                    file = Some(opened);
                }
                Err(_) => {
                    shared.failed.store(true, Ordering::Release);
                    write_failed = true;
                    break;
                }
            }
        }
        seq += 1;
        let aad = chunk_aad(workspace_id, session_id, recording_id, seq);
        let Ok((kid, n, c)) = keyring.encrypt_recording_chunk(&plain, aad.as_bytes()) else {
            shared.failed.store(true, Ordering::Release);
            write_failed = true;
            break;
        };
        let Ok(mut line) = serde_json::to_vec(&EncryptedChunkLine {
            v: 1,
            kid,
            seq,
            n,
            c,
        }) else {
            shared.failed.store(true, Ordering::Release);
            write_failed = true;
            break;
        };
        line.push(b'\n');
        if let Some(opened) = file.as_mut()
            && opened.write_all(&line).await.is_err()
        {
            shared.failed.store(true, Ordering::Release);
            write_failed = true;
            break;
        }
        size_bytes += line.len() as u64;
    }

    if let Some(mut opened) = file {
        if opened.flush().await.is_err() {
            write_failed = true;
        }
        drop(opened);
        let ended_at = fmt_time(&time::OffsetDateTime::now_utc());
        let duration_ms = started_instant.elapsed().as_millis() as u64;
        let _ = update_recording_row(
            &store,
            recording_id,
            size_bytes,
            seq,
            duration_ms,
            &ended_at,
        )
        .await;
        return RecordingFinishStats {
            recording_id: Some(recording_id),
            item_count: seq,
            dropped_events: shared.dropped.load(Ordering::Relaxed),
            size_bytes,
            degraded: shared.degraded.load(Ordering::Acquire),
            expires_at: Some(expires_at),
            write_failed,
        };
    }

    RecordingFinishStats {
        recording_id: None,
        item_count: 0,
        dropped_events: shared.dropped.load(Ordering::Relaxed),
        size_bytes: 0,
        degraded: shared.degraded.load(Ordering::Acquire),
        expires_at: None,
        write_failed,
    }
}

#[allow(clippy::too_many_arguments)]
async fn insert_recording_row(
    store: &DatabaseStore,
    id: uuid::Uuid,
    session_id: uuid::Uuid,
    workspace_id: WorkspaceId,
    kind: RecordingKind,
    channel_label: Option<&str>,
    format: &str,
    storage_rel_path: &str,
    key_fingerprint: &str,
    started_at: &str,
    expires_at: i64,
) -> Result<(), DomainError> {
    sqlx::query(
        "INSERT INTO session_recordings (
            id, session_id, workspace_id, kind, channel_label, format,
            storage_rel_path, key_fingerprint, size_bytes, item_count, duration_ms,
            started_at, ended_at, expires_at
         ) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,0,0,0,$9,NULL,$10)",
    )
    .bind(id.to_string())
    .bind(session_id.to_string())
    .bind(workspace_id.to_string())
    .bind(kind.as_str())
    .bind(channel_label)
    .bind(format)
    .bind(storage_rel_path)
    .bind(key_fingerprint)
    .bind(started_at)
    .bind(expires_at)
    .execute(&store.pool)
    .await
    .map_err(db)?;
    Ok(())
}

async fn update_recording_row(
    store: &DatabaseStore,
    id: uuid::Uuid,
    size_bytes: u64,
    item_count: u64,
    duration_ms: u64,
    ended_at: &str,
) -> Result<(), DomainError> {
    sqlx::query(
        "UPDATE session_recordings
         SET size_bytes = $2, item_count = $3, duration_ms = $4, ended_at = $5
         WHERE id = $1",
    )
    .bind(id.to_string())
    .bind(size_bytes as i64)
    .bind(item_count as i64)
    .bind(duration_ms as i64)
    .bind(ended_at)
    .execute(&store.pool)
    .await
    .map_err(db)?;
    Ok(())
}

/// Paginated structured session activity response.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SessionActivitiesPage {
    pub session_id: uuid::Uuid,
    pub total: usize,
    pub offset: usize,
    pub limit: usize,
    pub expires_at: Option<i64>,
    pub events: Vec<SessionActivityEvent>,
}

/// Decrypted SSH terminal recording frames response.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TerminalRecordingPayload {
    pub recording: SessionRecordingSummary,
    pub frames: Vec<TerminalFrame>,
}

impl DatabaseStore {
    /// Enforce workspace `minimum_role` before exposing session activity or terminal recordings.
    async fn authorize_recording_read(
        &self,
        workspace_id: WorkspaceId,
        actor: Option<UserId>,
    ) -> Result<(), DomainError> {
        let mut tx = self.pool.begin().await.map_err(db)?;
        let policy = policy_tx(&mut tx, workspace_id).await?;
        if let Some(actor) = actor
            && role_rank(member_role_tx(&mut tx, workspace_id, actor).await?)
                < role_rank(policy.minimum_role)
        {
            return Err(DomainError::capability_denied(
                "Session activity and recording access is restricted by the workspace owner",
            ));
        }
        tx.commit().await.map_err(db)?;
        Ok(())
    }

    pub async fn list_session_recordings(
        &self,
        workspace_id: WorkspaceId,
        session_id: uuid::Uuid,
    ) -> Result<Vec<SessionRecordingSummary>, DomainError> {
        let rows = sqlx::query(
            "SELECT id, session_id, kind, channel_label, format, size_bytes, item_count,
                    duration_ms, started_at, ended_at, expires_at
             FROM session_recordings
             WHERE workspace_id = $1 AND session_id = $2 AND expires_at > $3
             ORDER BY started_at ASC, id ASC",
        )
        .bind(workspace_id.to_string())
        .bind(session_id.to_string())
        .bind(now_epoch())
        .fetch_all(&self.pool)
        .await
        .map_err(db)?;
        rows.into_iter().map(row_to_recording_summary).collect()
    }

    pub async fn read_session_activities(
        &self,
        workspace_id: WorkspaceId,
        session_id: uuid::Uuid,
        actor: Option<UserId>,
        offset: usize,
        limit: usize,
    ) -> Result<SessionActivitiesPage, DomainError> {
        self.authorize_recording_read(workspace_id, actor).await?;
        let exists: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM connection_sessions WHERE workspace_id = $1 AND id = $2",
        )
        .bind(workspace_id.to_string())
        .bind(session_id.to_string())
        .fetch_one(&self.pool)
        .await
        .map_err(db)?;
        if exists == 0 {
            return Err(DomainError::not_found("connection session not found"));
        }

        let rows = sqlx::query(
            "SELECT id, storage_rel_path, expires_at
             FROM session_recordings
             WHERE workspace_id = $1 AND session_id = $2 AND kind = 'activity' AND expires_at > $3
             ORDER BY started_at ASC, id ASC",
        )
        .bind(workspace_id.to_string())
        .bind(session_id.to_string())
        .bind(now_epoch())
        .fetch_all(&self.pool)
        .await
        .map_err(db)?;

        let limit = limit.clamp(1, 500);
        if rows.is_empty() {
            return Ok(SessionActivitiesPage {
                session_id,
                total: 0,
                offset,
                limit,
                expires_at: None,
                events: Vec::new(),
            });
        }

        let ring = self.keyring()?;
        let root_dir = self.resolve_recording_dir();
        let mut all_events = Vec::new();
        let mut max_expires: Option<i64> = None;

        for row in rows {
            let rec_id: uuid::Uuid = row
                .get::<String, _>("id")
                .parse()
                .map_err(|_| DomainError::internal())?;
            let rel: String = row.get("storage_rel_path");
            let expires: i64 = row.get("expires_at");
            max_expires = Some(max_expires.map_or(expires, |prev| prev.max(expires)));
            let items: Vec<SessionActivityEvent> =
                decrypt_vwrec_file(ring, &root_dir, &rel, workspace_id, session_id, rec_id).await?;
            all_events.extend(items);
        }

        let total = all_events.len();
        let events = all_events.into_iter().skip(offset).take(limit).collect();
        Ok(SessionActivitiesPage {
            session_id,
            total,
            offset,
            limit,
            expires_at: max_expires,
            events,
        })
    }

    pub async fn read_terminal_recording(
        &self,
        workspace_id: WorkspaceId,
        session_id: uuid::Uuid,
        recording_id: uuid::Uuid,
        actor: Option<UserId>,
    ) -> Result<TerminalRecordingPayload, DomainError> {
        self.authorize_recording_read(workspace_id, actor).await?;
        let row = sqlx::query(
            "SELECT id, session_id, kind, channel_label, format, storage_rel_path,
                    size_bytes, item_count, duration_ms, started_at, ended_at, expires_at
             FROM session_recordings
             WHERE workspace_id = $1 AND session_id = $2 AND id = $3 AND kind = 'terminal' AND expires_at > $4",
        )
        .bind(workspace_id.to_string())
        .bind(session_id.to_string())
        .bind(recording_id.to_string())
        .bind(now_epoch())
        .fetch_optional(&self.pool)
        .await
        .map_err(db)?
        .ok_or_else(|| DomainError::not_found("terminal recording not found"))?;

        let rel: String = row.get("storage_rel_path");
        let summary = row_to_recording_summary(row)?;
        let ring = self.keyring()?;
        let root_dir = self.resolve_recording_dir();
        let frames: Vec<TerminalFrame> = decrypt_vwrec_file(
            ring,
            &root_dir,
            &rel,
            workspace_id,
            session_id,
            recording_id,
        )
        .await?;
        Ok(TerminalRecordingPayload {
            recording: summary,
            frames,
        })
    }

    /// Export a terminal recording in standard asciicast v2 (`.cast`) NDJSON format.
    pub async fn export_terminal_asciicast(
        &self,
        workspace_id: WorkspaceId,
        session_id: uuid::Uuid,
        recording_id: uuid::Uuid,
        actor: Option<UserId>,
    ) -> Result<String, DomainError> {
        let payload = self
            .read_terminal_recording(workspace_id, session_id, recording_id, actor)
            .await?;
        let mut width = 80u32;
        let mut height = 24u32;
        let mut timestamp = now_epoch();
        let mut term = "xterm-256color".to_owned();
        for frame in &payload.frames {
            if let TerminalFrame::Header {
                cols,
                rows,
                term: header_term,
                timestamp: ts,
            } = frame
            {
                width = (*cols).max(1);
                height = (*rows).max(1);
                timestamp = *ts;
                if !header_term.is_empty() {
                    term = header_term.clone();
                }
                break;
            }
        }
        let mut out = String::new();
        let header = serde_json::json!({
            "version": 2,
            "width": width,
            "height": height,
            "timestamp": timestamp,
            "env": { "TERM": term },
        });
        out.push_str(&header.to_string());
        out.push('\n');
        for frame in payload.frames {
            match frame {
                TerminalFrame::Header { .. } => {}
                TerminalFrame::Output { t, data, .. } => {
                    let line = serde_json::json!([t, "o", data]);
                    out.push_str(&line.to_string());
                    out.push('\n');
                }
                TerminalFrame::Resize { t, cols, rows } => {
                    let line = serde_json::json!([t, "r", format!("{cols}x{rows}")]);
                    out.push_str(&line.to_string());
                    out.push('\n');
                }
            }
        }
        Ok(out)
    }

    /// Delete expired recording files from disk and prune their metadata rows.
    pub async fn purge_expired_recordings(&self, limit: u32) -> Result<u64, DomainError> {
        let rows = sqlx::query(
            "SELECT id, session_id, storage_rel_path
             FROM session_recordings
             WHERE expires_at <= $1
             ORDER BY expires_at ASC
             LIMIT $2",
        )
        .bind(now_epoch())
        .bind(i64::from(limit.clamp(1, 1000)))
        .fetch_all(&self.pool)
        .await
        .map_err(db)?;

        let root_dir = self.resolve_recording_dir();
        let mut deleted = 0u64;
        for row in rows {
            let id: String = row.get("id");
            let session_id: String = row.get("session_id");
            let rel: String = row.get("storage_rel_path");
            if let Ok(rel_path) = validate_rel_path(&rel) {
                let full_path = root_dir.join(rel_path);
                let _ = tokio::fs::remove_file(&full_path).await;
                if let Some(parent) = full_path.parent() {
                    let _ = tokio::fs::remove_dir(parent).await;
                }
            }
            let affected = sqlx::query("DELETE FROM session_recordings WHERE id = $1")
                .bind(&id)
                .execute(&self.pool)
                .await
                .map_err(db)?
                .rows_affected();
            if affected > 0 {
                deleted += affected;
                let remaining: i64 = sqlx::query_scalar(
                    "SELECT COUNT(*) FROM session_recordings WHERE session_id = $1 AND expires_at > $2",
                )
                .bind(&session_id)
                .bind(now_epoch())
                .fetch_one(&self.pool)
                .await
                .unwrap_or(0);
                if remaining == 0 {
                    let _ = sqlx::query(
                        "UPDATE connection_sessions SET has_recording = 0, recording_bytes = 0 WHERE id = $1",
                    )
                    .bind(&session_id)
                    .execute(&self.pool)
                    .await;
                }
            }
        }
        Ok(deleted)
    }
}

fn row_to_recording_summary(
    row: sqlx::any::AnyRow,
) -> Result<SessionRecordingSummary, DomainError> {
    Ok(SessionRecordingSummary {
        id: row
            .get::<String, _>("id")
            .parse()
            .map_err(|_| DomainError::internal())?,
        session_id: row
            .get::<String, _>("session_id")
            .parse()
            .map_err(|_| DomainError::internal())?,
        kind: RecordingKind::parse(row.get::<String, _>("kind").as_str())?,
        channel_label: row.get("channel_label"),
        format: row.get("format"),
        size_bytes: row.get::<i64, _>("size_bytes").max(0) as u64,
        item_count: row.get::<i64, _>("item_count").max(0) as u64,
        duration_ms: row.get::<i64, _>("duration_ms").max(0) as u64,
        started_at: row.get("started_at"),
        ended_at: row.get("ended_at"),
        expires_at: row.get("expires_at"),
    })
}

async fn decrypt_vwrec_file<T: for<'de> Deserialize<'de>>(
    ring: &Keyring,
    root_dir: &Path,
    rel_path: &str,
    workspace_id: WorkspaceId,
    session_id: uuid::Uuid,
    recording_id: uuid::Uuid,
) -> Result<Vec<T>, DomainError> {
    let valid_rel = validate_rel_path(rel_path)?;
    let full_path = root_dir.join(valid_rel);
    let file = match tokio::fs::File::open(&full_path).await {
        Ok(file) => file,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(_) => return Err(DomainError::internal()),
    };
    let mut lines = BufReader::new(file).lines();
    let mut items = Vec::new();
    let mut expected_seq = 0u64;
    while let Some(line) = lines
        .next_line()
        .await
        .map_err(|_| DomainError::internal())?
    {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let env: EncryptedChunkLine =
            serde_json::from_str(trimmed).map_err(|_| DomainError::internal())?;
        expected_seq += 1;
        if env.v != 1 || env.seq != expected_seq {
            return Err(DomainError::validation(
                "recording chunk sequence integrity check failed",
            ));
        }
        let aad = chunk_aad(workspace_id, session_id, recording_id, env.seq);
        let plain = ring.decrypt_recording_chunk(&env.kid, &env.n, &env.c, aad.as_bytes())?;
        let item: T = serde_json::from_slice(&plain).map_err(|_| DomainError::internal())?;
        items.push(item);
    }
    Ok(items)
}

pub(crate) async fn decrypt_vwrec_for_live_feed(
    store: &DatabaseStore,
    workspace_id: WorkspaceId,
    session_id: uuid::Uuid,
) -> Result<Vec<SessionActivityEvent>, DomainError> {
    let ring = store.keyring()?;
    let rows = sqlx::query(
        "SELECT id, storage_rel_path
         FROM session_recordings
         WHERE workspace_id = $1 AND session_id = $2 AND kind = 'activity' AND expires_at > $3
         ORDER BY started_at ASC, id ASC",
    )
    .bind(workspace_id.to_string())
    .bind(session_id.to_string())
    .bind(now_epoch())
    .fetch_all(&store.pool)
    .await
    .map_err(db)?;
    if rows.is_empty() {
        return Ok(Vec::new());
    }
    let root_dir = store.resolve_recording_dir();
    let mut all_events = Vec::new();
    for row in rows {
        let rec_id: uuid::Uuid = row
            .get::<String, _>("id")
            .parse()
            .map_err(|_| DomainError::internal())?;
        let rel: String = row.get("storage_rel_path");
        if let Ok(items) = decrypt_vwrec_file::<SessionActivityEvent>(
            ring,
            &root_dir,
            &rel,
            workspace_id,
            session_id,
            rec_id,
        )
        .await
        {
            all_events.extend(items);
        }
    }
    Ok(all_events)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn utf8_carry_reassembles_split_multibyte_characters() {
        let text = "你好世界🚀ok";
        let bytes = text.as_bytes();
        let mut carry = Vec::new();
        let mut out = String::new();
        for chunk in bytes.chunks(2) {
            out.push_str(&decode_utf8_with_carry(&mut carry, chunk));
        }
        assert!(carry.is_empty());
        assert_eq!(out, text);
    }

    #[test]
    fn utf8_carry_replaces_invalid_bytes_without_stalling() {
        let mut carry = Vec::new();
        let out = decode_utf8_with_carry(&mut carry, &[b'a', 0xff, b'b']);
        assert!(carry.is_empty());
        assert_eq!(out, "a\u{FFFD}b");
    }
}
