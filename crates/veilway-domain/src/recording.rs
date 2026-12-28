//! Structured protocol activity events, encrypted terminal recording frames,
//! and unified backpressure / recording policies for native connection sessions.

use serde::{Deserialize, Serialize};

use crate::error::DomainError;

pub const DEFAULT_MAX_SUMMARY_BYTES: usize = 4_096;
pub const MIN_MAX_SUMMARY_BYTES: usize = 256;
pub const MAX_MAX_SUMMARY_BYTES: usize = 16_384;

/// How a session recorder behaves when its bounded async write queue is full.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BackpressureMode {
    /// Never stall data-plane forwarding; increment dropped counter when saturated.
    #[default]
    BestEffort,
    /// Apply backpressure to the data plane and fail the session if recording fails.
    Strict,
}

impl BackpressureMode {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::BestEffort => "best_effort",
            Self::Strict => "strict",
        }
    }

    pub fn parse(raw: &str) -> Result<Self, DomainError> {
        match raw {
            "best_effort" => Ok(Self::BestEffort),
            "strict" => Ok(Self::Strict),
            _ => Err(DomainError::validation(
                "backpressure_mode must be 'best_effort' or 'strict'",
            )),
        }
    }
}

/// Kind of encrypted stream artifact associated with a connection session.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RecordingKind {
    /// Structured JSON activity timeline (SQL, Redis, HTTP, SSH exec/subsystem/forwarding).
    Activity,
    /// Encrypted binary chunks, loaded separately from timeline summaries.
    Content,
    /// Output-only SSH interactive terminal recording (never records raw client stdin).
    Terminal,
}

impl RecordingKind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Activity => "activity",
            Self::Content => "content",
            Self::Terminal => "terminal",
        }
    }

    pub fn parse(raw: &str) -> Result<Self, DomainError> {
        match raw {
            "activity" => Ok(Self::Activity),
            "content" => Ok(Self::Content),
            "terminal" => Ok(Self::Terminal),
            _ => Err(DomainError::internal()),
        }
    }
}

/// Public metadata for one encrypted recording file attached to a session.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SessionRecordingSummary {
    pub id: uuid::Uuid,
    pub session_id: uuid::Uuid,
    pub kind: RecordingKind,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub channel_label: Option<String>,
    pub format: String,
    pub size_bytes: u64,
    pub item_count: u64,
    pub duration_ms: u64,
    pub started_at: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ended_at: Option<String>,
    pub expires_at: i64,
}

/// One structured activity record emitted inside a native connection session.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SessionActivityEvent {
    pub seq: u64,
    /// Unix timestamp in milliseconds when the activity finished or was observed.
    pub occurred_at_ms: i64,
    pub protocol: String,
    /// Optional for transparent connections and recordings made before enforcement.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub audit: Option<ActivityAudit>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub content: Option<ActivityContent>,
    #[serde(flatten)]
    pub payload: SessionActivityPayload,
}

/// Expected totals make missing response chunks visible to replay clients.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ActivityContent {
    /// Last committed file boundary before this operation started.
    #[serde(default)]
    pub cursor: u64,
    pub id: uuid::Uuid,
    pub bytes: u64,
    pub chunks: u64,
}

/// Link an encrypted protocol event to its independent operation audit. Never
/// copy the protocol payload in the opposite direction.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ActivityAudit {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub denial_detail: Option<crate::denial::DenialDetail>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub review: Option<serde_json::Value>,
    pub operation_id: uuid::Uuid,
    pub operation: String,
    pub outcome: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub denial: Option<String>,
    pub rows: u64,
    pub bytes: u64,
    pub latency_ms: u64,
}

/// Protocol-specific structured payload for a session activity record.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum SessionActivityPayload {
    /// Control messages and undecodable frames without a protocol-specific event.
    ProtocolOperation {
        operation: String,
        summary: String,
        truncated: bool,
    },
    MysqlQuery {
        sql: String,
        truncated: bool,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        database: Option<String>,
        status: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        affected_rows: Option<u64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        error_code: Option<u16>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        error_message: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        latency_ms: Option<u64>,
    },
    MysqlInitDb {
        database: String,
        status: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        error_code: Option<u16>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        latency_ms: Option<u64>,
    },
    MysqlStmtPrepare {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        stmt_id: Option<u32>,
        sql: String,
        truncated: bool,
        status: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        error_code: Option<u16>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        latency_ms: Option<u64>,
    },
    MysqlStmtExecute {
        stmt_id: u32,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        sql: Option<String>,
        truncated: bool,
        status: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        affected_rows: Option<u64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        error_code: Option<u16>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        error_message: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        latency_ms: Option<u64>,
    },
    MysqlStmtClose {
        stmt_id: u32,
    },
    MysqlResetConnection {
        status: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        latency_ms: Option<u64>,
    },
    PostgresQuery {
        sql: String,
        truncated: bool,
        status: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        command_tag: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        error_code: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        error_message: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        latency_ms: Option<u64>,
    },
    PostgresParse {
        statement_name: String,
        sql: String,
        truncated: bool,
    },
    PostgresExecute {
        portal_name: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        statement_name: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        sql: Option<String>,
        truncated: bool,
        status: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        command_tag: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        error_code: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        error_message: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        latency_ms: Option<u64>,
    },
    PostgresClose {
        target_kind: String,
        name: String,
    },
    RedisCommand {
        command: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        key: Option<String>,
        arg_count: usize,
        preview: String,
        redacted: bool,
        truncated: bool,
        status: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        error_message: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        latency_ms: Option<u64>,
    },
    HttpRequest {
        method: String,
        /// Path with query parameter values redacted (keys only).
        path: String,
        route_id: String,
        authentication: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        status: Option<u16>,
        outcome: String,
        bytes_in: u64,
        bytes_out: u64,
        latency_ms: u64,
    },
    SshExec {
        channel_id: u32,
        command: String,
        truncated: bool,
        pty: bool,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        exit_status: Option<u32>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        exit_signal: Option<String>,
        bytes_out: u64,
        latency_ms: u64,
    },
    SshShell {
        channel_id: u32,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        recording_id: Option<uuid::Uuid>,
        term: String,
        cols: u32,
        rows: u32,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        exit_status: Option<u32>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        exit_signal: Option<String>,
        duration_ms: u64,
    },
    SshSubsystem {
        channel_id: u32,
        name: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        outcome: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        exit_status: Option<u32>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        exit_signal: Option<String>,
        duration_ms: u64,
    },
    SshForwarding {
        direction: String,
        destination: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        outcome: Option<String>,
    },
    ObserverDegraded {
        reason: String,
    },
}

/// Output-only SSH terminal recording frame.
/// Never contains raw client stdin bytes so non-echoed secrets (e.g. sudo passwords)
/// are never captured at the architecture boundary.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum TerminalFrame {
    Header {
        cols: u32,
        rows: u32,
        term: String,
        timestamp: i64,
    },
    /// Stream 1 = stdout, 2 = stderr. `t` is elapsed seconds from recording start.
    Output {
        t: f64,
        #[serde(default = "default_stdout_stream")]
        stream: u8,
        data: String,
    },
    Resize {
        t: f64,
        cols: u32,
        rows: u32,
    },
}

fn default_stdout_stream() -> u8 {
    1
}
