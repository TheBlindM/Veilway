//! Real-time Live Activity Feed hub, event projection, RBAC filtering, and cold-start hydration.

use std::{
    collections::{HashMap, HashSet, VecDeque},
    sync::Mutex,
};

use serde::{Deserialize, Serialize};
use sqlx::Row;
use tokio::sync::broadcast;
use veilway_domain::{
    AuditContext, AuditEvent, AuditStatus, DomainError, ErrorCode, SessionActivityEvent,
    SessionActivityPayload, UserId, WorkspaceId,
};

use crate::{
    AuditFilter, DatabaseStore,
    connection_audit::{ConnectionStatus, FinishConnectionSession, StartConnectionSession},
    execution_logs::{policy_tx, role_rank},
    session_recording::decrypt_vwrec_for_live_feed,
    store::fmt_time,
    workspace_members::member_role_tx,
};

const MAX_BUFFER_PER_WORKSPACE: usize = 128;
const MAX_SESSION_META_CACHE: usize = 2048;
const BROADCAST_CAPACITY: usize = 512;
const MAX_HYDRATE_ACTIVITY_SESSIONS: usize = 8;

/// Visual outcome semantics for the three-state capsule in the Console Live Activity Feed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LiveFeedTone {
    /// Completed normally (`● ok`, `● 200`, `● exit 0`).
    Ok,
    /// Blocked at Veilway's gateway policy or admission boundary (`✕ blocked · ...`, `✕ denied`).
    Blocked,
    /// Forwarded by Veilway, but upstream returned an error or observer degraded (`⚠ sql ...`, `⚠ http 502`, `⚠ exit 1`).
    Error,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LiveFeedSourceKind {
    ProtocolActivity,
    Connection,
    AuditEvent,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LiveFeedItem {
    pub id: String,
    pub workspace_id: WorkspaceId,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub workspace_slug: Option<String>,
    pub source_kind: LiveFeedSourceKind,
    pub occurred_at_ms: i64,
    pub protocol: String,
    pub operation_kind: String,
    pub summary: String,
    pub truncated: bool,
    pub tone: LiveFeedTone,
    pub badge_label: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub latency_ms: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bytes_total: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub device_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub device_label: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub client_type: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub user_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub user_name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub application_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub application_name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub session_id: Option<uuid::Uuid>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub activity_seq: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub recording_id: Option<uuid::Uuid>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub audit_event_id: Option<String>,
}

#[derive(Debug, Clone)]
pub struct SessionFeedMeta {
    pub workspace_id: WorkspaceId,
    pub session_id: uuid::Uuid,
    pub protocol: Option<String>,
    pub device_id: Option<String>,
    pub device_label: Option<String>,
    pub client_type: Option<String>,
    pub user_id: Option<String>,
    pub user_name: Option<String>,
    pub application_id: Option<String>,
    pub application_name: Option<String>,
}

impl SessionFeedMeta {
    pub fn minimal(workspace_id: WorkspaceId, session_id: uuid::Uuid) -> Self {
        Self {
            workspace_id,
            session_id,
            protocol: None,
            device_id: None,
            device_label: None,
            client_type: None,
            user_id: None,
            user_name: None,
            application_id: None,
            application_name: None,
        }
    }

    pub fn from_start(input: &StartConnectionSession) -> Self {
        let mut meta = Self::from_audit_context(
            input.workspace_id,
            input.id,
            Some(input.device_id.to_string()),
            Some(input.application_id.to_string()),
            &input.context,
        );
        meta.protocol = Some(input.protocol.clone());
        meta
    }

    pub fn from_audit_context(
        workspace_id: WorkspaceId,
        session_id: uuid::Uuid,
        fallback_device_id: Option<String>,
        fallback_app_id: Option<String>,
        ctx: &AuditContext,
    ) -> Self {
        Self {
            workspace_id,
            session_id,
            protocol: None,
            device_id: fallback_device_id,
            device_label: ctx.device_name.clone(),
            client_type: ctx.client_type.clone(),
            user_id: ctx.user_id.map(|id| id.to_string()),
            user_name: ctx.user_name.clone(),
            application_id: ctx
                .application_id
                .map(|id| id.to_string())
                .or(fallback_app_id),
            application_name: ctx.application_name.clone(),
        }
    }
}

/// In-process bounded broadcast hub and per-workspace ring buffer.
/// Never blocks data-plane producers when subscribers are slow or absent.
pub struct LiveFeedHub {
    tx: broadcast::Sender<LiveFeedItem>,
    buffers: Mutex<HashMap<WorkspaceId, VecDeque<LiveFeedItem>>>,
    sessions: Mutex<HashMap<uuid::Uuid, SessionFeedMeta>>,
    session_order: Mutex<VecDeque<uuid::Uuid>>,
}

impl Default for LiveFeedHub {
    fn default() -> Self {
        Self::new()
    }
}

impl LiveFeedHub {
    pub fn new() -> Self {
        let (tx, _) = broadcast::channel(BROADCAST_CAPACITY);
        Self {
            tx,
            buffers: Mutex::new(HashMap::new()),
            sessions: Mutex::new(HashMap::new()),
            session_order: Mutex::new(VecDeque::new()),
        }
    }

    pub fn subscribe(&self) -> broadcast::Receiver<LiveFeedItem> {
        self.tx.subscribe()
    }

    pub fn remember_session(&self, meta: SessionFeedMeta) {
        let sid = meta.session_id;
        if let (Ok(mut map), Ok(mut order)) = (self.sessions.lock(), self.session_order.lock()) {
            let is_new = !map.contains_key(&sid);
            map.insert(sid, meta);
            if is_new {
                order.push_back(sid);
                while order.len() > MAX_SESSION_META_CACHE {
                    if let Some(evicted) = order.pop_front() {
                        map.remove(&evicted);
                    }
                }
            }
        }
    }

    pub fn find_session_meta(&self, session_id: uuid::Uuid) -> Option<SessionFeedMeta> {
        self.sessions
            .lock()
            .ok()
            .and_then(|map| map.get(&session_id).cloned())
    }

    pub fn session_meta(
        &self,
        workspace_id: WorkspaceId,
        session_id: uuid::Uuid,
    ) -> SessionFeedMeta {
        self.find_session_meta(session_id)
            .unwrap_or_else(|| SessionFeedMeta::minimal(workspace_id, session_id))
    }

    pub fn publish(&self, item: LiveFeedItem) {
        if let Ok(mut buffers) = self.buffers.lock() {
            let queue = buffers.entry(item.workspace_id).or_default();
            if queue.len() >= MAX_BUFFER_PER_WORKSPACE {
                queue.pop_front();
            }
            queue.push_back(item.clone());
        }
        let _ = self.tx.send(item);
    }

    pub fn buffered_items(&self, workspace_id: WorkspaceId) -> Vec<LiveFeedItem> {
        self.buffers
            .lock()
            .ok()
            .and_then(|buffers| {
                buffers
                    .get(&workspace_id)
                    .map(|q| q.iter().cloned().collect())
            })
            .unwrap_or_default()
    }
}

fn is_routine_discovery_tool(tool_name: &str) -> bool {
    matches!(
        tool_name,
        "applications.list"
            | "applications_list"
            | "applications.describe"
            | "applications_describe"
    )
}

/// Convert one `SessionActivityEvent` into a high-signal `LiveFeedItem`, returning `None`
/// for low-level protocol framing/housekeeping frames.
pub fn project_session_activity(
    meta: &SessionFeedMeta,
    event: &SessionActivityEvent,
) -> Option<LiveFeedItem> {
    let (
        operation_kind,
        summary,
        truncated,
        tone,
        badge_label,
        latency_ms,
        bytes_total,
        recording_id,
    ) = match &event.payload {
        SessionActivityPayload::ProtocolOperation {
            operation,
            summary,
            truncated,
        } => (
            operation.as_str(),
            summary.clone(),
            *truncated,
            LiveFeedTone::Ok,
            "ok".into(),
            None,
            None,
            None,
        ),
        SessionActivityPayload::PostgresParse { sql, truncated, .. }
            if event.audit.as_ref().is_some_and(|a| a.denial.is_some()) =>
        {
            (
                "prepare",
                sql.clone(),
                *truncated,
                LiveFeedTone::Blocked,
                "blocked".into(),
                None,
                None,
                None,
            )
        }
        // Suppress low-level statement/portal housekeeping noise (Q4)
        SessionActivityPayload::MysqlStmtClose { .. }
        | SessionActivityPayload::PostgresParse { .. }
        | SessionActivityPayload::PostgresClose { .. } => return None,
        SessionActivityPayload::MysqlStmtPrepare {
            sql,
            truncated,
            status,
            error_code,
            latency_ms,
            ..
        } => {
            if status == "ok" {
                return None;
            }
            let badge = error_code
                .map(|c| format!("sql {c}"))
                .unwrap_or_else(|| "sql err".into());
            (
                "stmt_prepare",
                sql.clone(),
                *truncated,
                LiveFeedTone::Error,
                badge,
                *latency_ms,
                None,
                None,
            )
        }
        SessionActivityPayload::MysqlResetConnection { status, latency_ms } => {
            if status == "ok" {
                return None;
            }
            (
                "reset_connection",
                "RESET CONNECTION".into(),
                false,
                LiveFeedTone::Error,
                "sql err".into(),
                *latency_ms,
                None,
                None,
            )
        }
        SessionActivityPayload::MysqlQuery {
            sql,
            truncated,
            status,
            error_code,
            latency_ms,
            ..
        } => {
            let (tone, badge) = if status == "ok" {
                (LiveFeedTone::Ok, "ok".into())
            } else {
                (
                    LiveFeedTone::Error,
                    error_code
                        .map(|c| format!("sql {c}"))
                        .unwrap_or_else(|| "sql err".into()),
                )
            };
            (
                "query",
                sql.clone(),
                *truncated,
                tone,
                badge,
                *latency_ms,
                None,
                None,
            )
        }
        SessionActivityPayload::MysqlInitDb {
            database,
            status,
            error_code,
            latency_ms,
        } => {
            let (tone, badge) = if status == "ok" {
                (LiveFeedTone::Ok, "ok".into())
            } else {
                (
                    LiveFeedTone::Error,
                    error_code
                        .map(|c| format!("sql {c}"))
                        .unwrap_or_else(|| "sql err".into()),
                )
            };
            (
                "init_db",
                format!("USE {database}"),
                false,
                tone,
                badge,
                *latency_ms,
                None,
                None,
            )
        }
        SessionActivityPayload::MysqlStmtExecute {
            stmt_id,
            sql,
            truncated,
            status,
            error_code,
            latency_ms,
            ..
        } => {
            let (tone, badge) = if status == "ok" {
                (LiveFeedTone::Ok, "ok".into())
            } else {
                (
                    LiveFeedTone::Error,
                    error_code
                        .map(|c| format!("sql {c}"))
                        .unwrap_or_else(|| "sql err".into()),
                )
            };
            (
                "stmt_execute",
                sql.clone().unwrap_or_else(|| format!("EXECUTE #{stmt_id}")),
                *truncated,
                tone,
                badge,
                *latency_ms,
                None,
                None,
            )
        }
        SessionActivityPayload::PostgresQuery {
            sql,
            truncated,
            status,
            error_code,
            latency_ms,
            ..
        } => {
            let (tone, badge) = if status == "ok" {
                (LiveFeedTone::Ok, "ok".into())
            } else {
                (
                    LiveFeedTone::Error,
                    error_code
                        .as_ref()
                        .map(|c| format!("sql {c}"))
                        .unwrap_or_else(|| "sql err".into()),
                )
            };
            (
                "query",
                sql.clone(),
                *truncated,
                tone,
                badge,
                *latency_ms,
                None,
                None,
            )
        }
        SessionActivityPayload::PostgresExecute {
            portal_name,
            statement_name,
            sql,
            truncated,
            status,
            error_code,
            latency_ms,
            ..
        } => {
            let (tone, badge) = if status == "ok" {
                (LiveFeedTone::Ok, "ok".into())
            } else {
                (
                    LiveFeedTone::Error,
                    error_code
                        .as_ref()
                        .map(|c| format!("sql {c}"))
                        .unwrap_or_else(|| "sql err".into()),
                )
            };
            let label = sql
                .clone()
                .or_else(|| statement_name.clone().filter(|s| !s.is_empty()))
                .unwrap_or_else(|| {
                    if portal_name.is_empty() {
                        "EXECUTE".into()
                    } else {
                        format!("EXECUTE {portal_name}")
                    }
                });
            (
                "execute",
                label,
                *truncated,
                tone,
                badge,
                *latency_ms,
                None,
                None,
            )
        }
        SessionActivityPayload::RedisCommand {
            preview,
            truncated,
            status,
            latency_ms,
            ..
        } => {
            let (tone, badge) = if status == "ok" {
                (LiveFeedTone::Ok, "ok".into())
            } else {
                (LiveFeedTone::Error, "redis err".into())
            };
            (
                "command",
                preview.clone(),
                *truncated,
                tone,
                badge,
                *latency_ms,
                None,
                None,
            )
        }
        SessionActivityPayload::HttpRequest {
            method,
            path,
            status,
            outcome,
            bytes_in,
            bytes_out,
            latency_ms,
            ..
        } => {
            let (tone, badge) = classify_http_outcome(*status, outcome);
            (
                "http_request",
                format!("{method} {path}"),
                false,
                tone,
                badge,
                Some(*latency_ms),
                Some(bytes_in.saturating_add(*bytes_out)),
                None,
            )
        }
        SessionActivityPayload::SshExec {
            command,
            truncated,
            exit_status,
            exit_signal,
            bytes_out,
            latency_ms,
            ..
        } => {
            let (tone, badge) = match (*exit_status, exit_signal.as_deref()) {
                (Some(0), _) => (LiveFeedTone::Ok, "exit 0".into()),
                (Some(code), _) => (LiveFeedTone::Error, format!("exit {code}")),
                (None, Some(sig)) => (LiveFeedTone::Error, format!("SIG{sig}")),
                (None, None) => (LiveFeedTone::Ok, "ok".into()),
            };
            (
                "ssh_exec",
                command.clone(),
                *truncated,
                tone,
                badge,
                Some(*latency_ms),
                Some(*bytes_out),
                None,
            )
        }
        SessionActivityPayload::SshShell {
            recording_id,
            term,
            cols,
            rows,
            exit_status,
            exit_signal,
            duration_ms,
            ..
        } => {
            let (tone, badge) = match (*exit_status, exit_signal.as_deref()) {
                (Some(code), _) if code != 0 => (LiveFeedTone::Error, format!("exit {code}")),
                (_, Some(sig)) => (LiveFeedTone::Error, format!("SIG{sig}")),
                _ => (LiveFeedTone::Ok, "shell".into()),
            };
            (
                "ssh_shell",
                format!("shell ({term}, {cols}×{rows})"),
                false,
                tone,
                badge,
                Some(*duration_ms),
                None,
                *recording_id,
            )
        }
        SessionActivityPayload::SshSubsystem {
            name,
            outcome,
            exit_status,
            exit_signal,
            duration_ms,
            ..
        } => {
            let (tone, badge) = match outcome.as_deref() {
                Some("sftp_disabled") => (LiveFeedTone::Blocked, "blocked · sftp disabled".into()),
                Some("subsystem_disabled") => {
                    (LiveFeedTone::Blocked, "blocked · subsystem disabled".into())
                }
                Some(other) => (
                    LiveFeedTone::Blocked,
                    format!("blocked · {}", other.replace('_', " ")),
                ),
                None => match (*exit_status, exit_signal.as_deref()) {
                    (Some(code), _) if code != 0 => (LiveFeedTone::Error, format!("exit {code}")),
                    (_, Some(sig)) => (LiveFeedTone::Error, format!("SIG{sig}")),
                    _ => (LiveFeedTone::Ok, "ok".into()),
                },
            };
            (
                "ssh_subsystem",
                name.clone(),
                false,
                tone,
                badge,
                Some(*duration_ms),
                None,
                None,
            )
        }
        SessionActivityPayload::SshForwarding {
            direction,
            destination,
            outcome,
        } => {
            let (tone, badge) = match outcome.as_deref() {
                Some("forwarding_disabled") => (
                    LiveFeedTone::Blocked,
                    "blocked · forwarding disabled".into(),
                ),
                Some(other) => (
                    LiveFeedTone::Blocked,
                    format!("blocked · {}", other.replace('_', " ")),
                ),
                None => (LiveFeedTone::Ok, "forwarded".into()),
            };
            (
                "ssh_forwarding",
                format!("forward {direction} -> {destination}"),
                false,
                tone,
                badge,
                None,
                None,
                None,
            )
        }
        SessionActivityPayload::ObserverDegraded { reason } => (
            "observer_degraded",
            reason.clone(),
            false,
            LiveFeedTone::Error,
            "observer degraded".into(),
            None,
            None,
            None,
        ),
    };

    // A refused channel never has a remote exit code, and a local HTTP
    // rejection must not be presented as a failure from the target service.
    let (tone, badge_label) = match &event.audit {
        Some(a) if a.denial.is_some() => (LiveFeedTone::Blocked, "blocked".into()),
        Some(a) if !matches!(a.outcome.as_str(), "success" | "local" | "dispatched") => {
            (LiveFeedTone::Error, a.outcome.clone())
        }
        _ => (tone, badge_label),
    };
    Some(LiveFeedItem {
        id: format!("act:{}:{}", meta.session_id, event.seq),
        workspace_id: meta.workspace_id,
        workspace_slug: None,
        source_kind: LiveFeedSourceKind::ProtocolActivity,
        occurred_at_ms: event.occurred_at_ms,
        protocol: event.protocol.clone(),
        operation_kind: operation_kind.into(),
        summary,
        truncated,
        tone,
        badge_label,
        latency_ms: latency_ms.or_else(|| event.audit.as_ref().map(|a| a.latency_ms)),
        bytes_total: bytes_total.or_else(|| event.audit.as_ref().map(|a| a.bytes)),
        device_id: meta.device_id.clone(),
        device_label: meta.device_label.clone(),
        client_type: meta.client_type.clone(),
        user_id: meta.user_id.clone(),
        user_name: meta.user_name.clone(),
        application_id: meta.application_id.clone(),
        application_name: meta.application_name.clone(),
        session_id: Some(meta.session_id),
        activity_seq: Some(event.seq),
        recording_id,
        audit_event_id: None,
    })
}

fn classify_http_outcome(status: Option<u16>, outcome: &str) -> (LiveFeedTone, String) {
    match outcome {
        "method_blocked" => (LiveFeedTone::Blocked, "blocked · method policy".into()),
        "path_blocked" => (LiveFeedTone::Blocked, "blocked · path policy".into()),
        "header_blocked" => (LiveFeedTone::Blocked, "blocked · header policy".into()),
        "credential_echo_blocked" => (LiveFeedTone::Blocked, "blocked · secret echo".into()),
        "policy_blocked" => (LiveFeedTone::Blocked, "blocked · policy".into()),
        "rate_limited" => (LiveFeedTone::Blocked, "blocked · rate limit".into()),
        "access_revoked" => (LiveFeedTone::Blocked, "blocked · access revoked".into()),
        "client_auth_failed" => (LiveFeedTone::Blocked, "blocked · client auth".into()),
        "completed" => match status {
            Some(code) if code >= 400 => (LiveFeedTone::Error, format!("http {code}")),
            Some(code) => (LiveFeedTone::Ok, code.to_string()),
            None => (LiveFeedTone::Ok, "ok".into()),
        },
        other => match status {
            Some(code) if code >= 400 => (LiveFeedTone::Error, format!("http {code}")),
            _ => (LiveFeedTone::Error, other.replace('_', " ")),
        },
    }
}

/// Convert a control-plane or MCP `AuditEvent` into a `LiveFeedItem`, filtering out
/// routine successful discovery calls and legacy `.connection.` lifecycle duplicates.
pub fn project_audit_event(event: &AuditEvent) -> Option<LiveFeedItem> {
    // Legacy connection lifecycle events other than explicit budget rejections are
    // superseded by first-class `connection_sessions`.
    if event.tool_name.contains(".connection.") && !event.tool_name.ends_with(".rejected") {
        return None;
    }
    if event.decision_allow
        && event.status == AuditStatus::Success
        && is_routine_discovery_tool(&event.tool_name)
    {
        return None;
    }
    let (tone, badge_label) = if !event.decision_allow || event.status == AuditStatus::Denied {
        let badge = match event.error_code {
            Some(ErrorCode::RateLimited) => "blocked · rate limit".into(),
            Some(ErrorCode::ApprovalRequired) => "blocked · approval required".into(),
            _ => "denied".into(),
        };
        (LiveFeedTone::Blocked, badge)
    } else if event.status == AuditStatus::Error {
        (
            LiveFeedTone::Error,
            event
                .error_code
                .map(|c| c.as_str().to_ascii_lowercase().replace('_', " "))
                .unwrap_or_else(|| "error".into()),
        )
    } else {
        (LiveFeedTone::Ok, "ok".into())
    };

    let ctx = event.context.as_ref();
    let protocol = ctx
        .and_then(|c| c.application_type.as_deref())
        .map(|t| t.trim_end_matches("-tunnel").to_owned())
        .unwrap_or_else(|| {
            if event.tool_name.ends_with(".connection.rejected") {
                event
                    .tool_name
                    .split('.')
                    .next()
                    .unwrap_or("mcp")
                    .to_owned()
            } else {
                "mcp".into()
            }
        });
    let occurred_at_ms = (event.occurred_at.unix_timestamp_nanos() / 1_000_000) as i64;
    let bytes_total = event.bytes_in.saturating_add(event.bytes_out);

    Some(LiveFeedItem {
        id: format!("aud:{}", event.id),
        workspace_id: event.workspace_id,
        workspace_slug: None,
        source_kind: LiveFeedSourceKind::AuditEvent,
        occurred_at_ms,
        protocol,
        operation_kind: "invocation".into(),
        summary: event.tool_name.clone(),
        truncated: false,
        tone,
        badge_label,
        latency_ms: Some(event.latency_ms),
        bytes_total: (bytes_total > 0).then_some(bytes_total),
        device_id: Some(event.agent_id.to_string()),
        device_label: ctx.and_then(|c| c.device_name.clone()),
        client_type: ctx.and_then(|c| c.client_type.clone()),
        user_id: ctx.and_then(|c| c.user_id.map(|id| id.to_string())),
        user_name: ctx.and_then(|c| c.user_name.clone()),
        application_id: ctx.and_then(|c| c.application_id.map(|id| id.to_string())),
        application_name: ctx.and_then(|c| c.application_name.clone()),
        session_id: ctx.and_then(|c| c.connection.as_ref().map(|conn| conn.id)),
        activity_seq: None,
        recording_id: None,
        audit_event_id: Some(event.id.to_string()),
    })
}

fn classify_connection_close(
    status: ConnectionStatus,
    close_reason: Option<&str>,
) -> Option<(LiveFeedTone, String)> {
    match close_reason {
        Some("access_revoked") => Some((LiveFeedTone::Blocked, "blocked · access revoked".into())),
        Some("connection_budget_reached") => {
            Some((LiveFeedTone::Blocked, "blocked · budget limit".into()))
        }
        Some("ssh_sftp_disabled") => {
            Some((LiveFeedTone::Blocked, "blocked · sftp disabled".into()))
        }
        Some("ssh_subsystem_disabled") => {
            Some((LiveFeedTone::Blocked, "blocked · subsystem disabled".into()))
        }
        Some("ssh_exec_only") => Some((LiveFeedTone::Blocked, "blocked · SSH exec only".into())),
        Some("ssh_interaction_cancelled" | "ssh_interaction_required") => {
            Some((LiveFeedTone::Blocked, "blocked · SSH verification".into()))
        }
        Some("client_authentication_failed" | "ssh_authentication_failed") => {
            Some((LiveFeedTone::Blocked, "blocked · client auth".into()))
        }
        Some("audit_write_failed") => Some((LiveFeedTone::Error, "audit write failed".into())),
        _ if status == ConnectionStatus::Failed => {
            let label = close_reason
                .filter(|r| !r.is_empty())
                .map(|r| r.replace('_', " "))
                .unwrap_or_else(|| "connection failed".into());
            Some((LiveFeedTone::Error, label))
        }
        _ => None,
    }
}

pub fn project_finished_connection(
    workspace_id: WorkspaceId,
    protocol: &str,
    device_id: &str,
    input: &FinishConnectionSession,
    include_normal: bool,
) -> Option<LiveFeedItem> {
    // Avoid duplicating a session-level blocked item when an activity-level blocked item
    // was already emitted inside the session (unless normal connection fallback is requested).
    if !include_normal
        && input.activity_count > 0
        && matches!(
            input.close_reason.as_str(),
            "ssh_sftp_disabled" | "ssh_subsystem_disabled"
        )
    {
        return None;
    }

    let (tone, badge_label) =
        match classify_connection_close(input.status, Some(&input.close_reason)) {
            Some(pair) => pair,
            None if include_normal => (LiveFeedTone::Ok, "connected".into()),
            None => return None,
        };

    let occurred_at_ms = (input.ended_at.unix_timestamp_nanos() / 1_000_000) as i64;
    let bytes_total = input.bytes_in.saturating_add(input.bytes_out);
    let summary = input
        .context
        .operation
        .clone()
        .unwrap_or_else(|| format!("{protocol}.connect"));

    Some(LiveFeedItem {
        id: format!("conn:{}", input.id),
        workspace_id,
        workspace_slug: None,
        source_kind: LiveFeedSourceKind::Connection,
        occurred_at_ms,
        protocol: protocol.to_owned(),
        operation_kind: "connection".into(),
        summary,
        truncated: false,
        tone,
        badge_label,
        latency_ms: Some(input.duration_ms),
        bytes_total: (bytes_total > 0).then_some(bytes_total),
        device_id: Some(device_id.to_owned()),
        device_label: input.context.device_name.clone(),
        client_type: input.context.client_type.clone(),
        user_id: input.context.user_id.map(|id| id.to_string()),
        user_name: input.context.user_name.clone(),
        application_id: input.context.application_id.map(|id| id.to_string()),
        application_name: input.context.application_name.clone(),
        session_id: Some(input.id),
        activity_seq: None,
        recording_id: None,
        audit_event_id: None,
    })
}

#[allow(clippy::too_many_arguments)]
fn project_persisted_connection_row(
    workspace_id: WorkspaceId,
    session_id: uuid::Uuid,
    protocol: &str,
    device_id: &str,
    application_id: &str,
    started_at: &str,
    ended_at: Option<&str>,
    close_reason: Option<&str>,
    duration_ms: Option<i64>,
    bytes_in: i64,
    bytes_out: i64,
    status: ConnectionStatus,
    activity_count: u64,
    context: &AuditContext,
    include_normal: bool,
) -> Option<LiveFeedItem> {
    if !include_normal
        && activity_count > 0
        && matches!(
            close_reason,
            Some("ssh_sftp_disabled" | "ssh_subsystem_disabled")
        )
    {
        return None;
    }

    let (tone, badge_label) = match classify_connection_close(status, close_reason) {
        Some(pair) => pair,
        None if include_normal => {
            let label = match status {
                ConnectionStatus::Active => "active",
                ConnectionStatus::Closed => "connected",
                ConnectionStatus::Failed => "failed",
                ConnectionStatus::EndUnknown => "interrupted",
            };
            (LiveFeedTone::Ok, label.into())
        }
        None => return None,
    };

    let ts_str = ended_at.unwrap_or(started_at);
    let occurred_at_ms =
        time::OffsetDateTime::parse(ts_str, &time::format_description::well_known::Rfc3339)
            .map(|t| (t.unix_timestamp_nanos() / 1_000_000) as i64)
            .unwrap_or(0);
    let bytes_total = bytes_in.saturating_add(bytes_out).max(0) as u64;
    let summary = context
        .operation
        .clone()
        .unwrap_or_else(|| format!("{protocol}.connect"));

    Some(LiveFeedItem {
        id: format!("conn:{session_id}"),
        workspace_id,
        workspace_slug: None,
        source_kind: LiveFeedSourceKind::Connection,
        occurred_at_ms,
        protocol: protocol.to_owned(),
        operation_kind: "connection".into(),
        summary,
        truncated: false,
        tone,
        badge_label,
        latency_ms: duration_ms.and_then(|d| u64::try_from(d).ok()),
        bytes_total: (bytes_total > 0).then_some(bytes_total),
        device_id: Some(device_id.to_owned()),
        device_label: context.device_name.clone(),
        client_type: context.client_type.clone(),
        user_id: context.user_id.map(|id| id.to_string()),
        user_name: context.user_name.clone(),
        application_id: context
            .application_id
            .map(|id| id.to_string())
            .or_else(|| (!application_id.is_empty()).then(|| application_id.to_owned())),
        application_name: context.application_name.clone(),
        session_id: Some(session_id),
        activity_seq: None,
        recording_id: None,
        audit_event_id: None,
    })
}

impl DatabaseStore {
    pub fn live_feed_subscribe(&self) -> broadcast::Receiver<LiveFeedItem> {
        self.live_feed.subscribe()
    }

    /// Returns whether `actor` is allowed to view protocol-level `SessionActivity` payloads
    /// in `workspace_id` under `workspace_log_policies` (`enabled`, `record_protocol_activity`,
    /// and `minimum_role`).
    pub async fn can_view_protocol_activity(
        &self,
        workspace_id: WorkspaceId,
        actor: Option<UserId>,
    ) -> Result<bool, DomainError> {
        let mut tx = self
            .pool
            .begin()
            .await
            .map_err(|_| DomainError::internal())?;
        let policy = policy_tx(&mut tx, workspace_id).await?;
        if !policy.enabled || !policy.record_protocol_activity {
            let _ = tx.commit().await;
            return Ok(false);
        }
        if let Some(actor) = actor {
            let role = member_role_tx(&mut tx, workspace_id, actor).await?;
            if role_rank(role) < role_rank(policy.minimum_role) {
                let _ = tx.commit().await;
                return Ok(false);
            }
        }
        tx.commit().await.map_err(|_| DomainError::internal())?;
        Ok(true)
    }

    /// Hydrate recent high-signal Live Feed items across the caller's authorized workspaces,
    /// combining the in-memory ring buffer with persisted `.vwrec` session activities,
    /// connection rejections/failures, and control-plane `AuditEvent` records.
    pub async fn hydrate_live_feed(
        &self,
        workspaces: &[(WorkspaceId, String)],
        actor: Option<UserId>,
        since_epoch_sec: Option<i64>,
        limit: usize,
    ) -> Result<Vec<LiveFeedItem>, DomainError> {
        let limit = limit.clamp(1, 50);
        let since_ms = since_epoch_sec.map(|s| s.saturating_mul(1000));
        let since_dt =
            since_epoch_sec.and_then(|s| time::OffsetDateTime::from_unix_timestamp(s).ok());

        let mut seen = HashSet::new();
        let mut merged = Vec::new();

        for (ws_id, slug) in workspaces {
            let can_view_activity = self.can_view_protocol_activity(*ws_id, actor).await?;

            // 1. Fast in-memory buffered items
            for mut item in self.live_feed.buffered_items(*ws_id) {
                if item.source_kind == LiveFeedSourceKind::ProtocolActivity && !can_view_activity {
                    continue;
                }
                if since_ms.is_some_and(|min_ms| item.occurred_at_ms < min_ms) {
                    continue;
                }
                item.workspace_slug = Some(slug.clone());
                if seen.insert(item.id.clone()) {
                    merged.push(item);
                }
            }

            // 2. Persisted connection sessions (+ decrypted `.vwrec` activities when allowed)
            let since_iso = since_dt.as_ref().map(fmt_time);
            let conn_rows = sqlx::query(
                "SELECT id, protocol, device_id, application_id, started_at, ended_at,
                        close_reason, duration_ms, COALESCE(bytes_in, 0), COALESCE(bytes_out, 0),
                        status, context_json, activity_count
                 FROM connection_sessions
                 WHERE workspace_id = $1
                   AND (
                        CAST($2 AS TEXT) IS NULL
                        OR ended_at IS NULL
                        OR ended_at >= $2
                        OR started_at >= $2
                   )
                 ORDER BY COALESCE(ended_at, started_at) DESC, id DESC
                 LIMIT 25",
            )
            .bind(ws_id.to_string())
            .bind(since_iso)
            .fetch_all(&self.pool)
            .await
            .map_err(|_| DomainError::internal())?;

            let mut decrypted_sessions = 0_usize;
            for row in conn_rows {
                let Ok(session_id) = row.get::<String, _>(0).parse::<uuid::Uuid>() else {
                    continue;
                };
                let protocol: String = row.get(1);
                let device_id: String = row.get(2);
                let application_id: String = row.get(3);
                let started_at: String = row.get(4);
                let ended_at: Option<String> = row.get(5);
                let close_reason: Option<String> = row.get(6);
                let duration_ms: Option<i64> = row.get(7);
                let bytes_in: i64 = row.get(8);
                let bytes_out: i64 = row.get(9);
                let raw_status: String = row.get(10);
                let context_json: String = row.get(11);
                let activity_count = row.get::<i64, _>(12).max(0) as u64;
                let Ok(context) = serde_json::from_str::<AuditContext>(&context_json) else {
                    continue;
                };
                let status = match raw_status.as_str() {
                    "active" if ended_at.is_none() && self.is_session_active(session_id) => {
                        ConnectionStatus::Active
                    }
                    "active" => ConnectionStatus::EndUnknown,
                    "closed" => ConnectionStatus::Closed,
                    "failed" | "rejected" => ConnectionStatus::Failed,
                    _ => ConnectionStatus::EndUnknown,
                };

                let include_normal_conn = !can_view_activity;
                if let Some(mut conn_item) = project_persisted_connection_row(
                    *ws_id,
                    session_id,
                    &protocol,
                    &device_id,
                    &application_id,
                    &started_at,
                    ended_at.as_deref(),
                    close_reason.as_deref(),
                    duration_ms,
                    bytes_in,
                    bytes_out,
                    status,
                    activity_count,
                    &context,
                    include_normal_conn,
                ) && since_ms.is_none_or(|min_ms| conn_item.occurred_at_ms >= min_ms)
                {
                    conn_item.workspace_slug = Some(slug.clone());
                    if seen.insert(conn_item.id.clone()) {
                        merged.push(conn_item);
                    }
                }

                if can_view_activity
                    && self.keyring.is_some()
                    && decrypted_sessions < MAX_HYDRATE_ACTIVITY_SESSIONS
                    && (activity_count > 0
                        || matches!(
                            status,
                            ConnectionStatus::Active | ConnectionStatus::EndUnknown
                        ))
                    && let Ok(events) = decrypt_vwrec_for_live_feed(self, *ws_id, session_id).await
                {
                    if !events.is_empty() {
                        decrypted_sessions += 1;
                    }
                    let meta = SessionFeedMeta::from_audit_context(
                        *ws_id,
                        session_id,
                        Some(device_id),
                        Some(application_id),
                        &context,
                    );
                    for ev in &events {
                        if since_ms.is_some_and(|min_ms| ev.occurred_at_ms < min_ms) {
                            continue;
                        }
                        if let Some(mut item) = project_session_activity(&meta, ev) {
                            item.workspace_slug = Some(slug.clone());
                            if seen.insert(item.id.clone()) {
                                merged.push(item);
                            }
                        }
                    }
                }
            }

            // 3. Persisted control-plane / MCP AuditEvents
            let audit_events = self
                .list_audit_events_filtered(
                    *ws_id,
                    &AuditFilter {
                        limit: 40,
                        offset: 0,
                        since: since_dt,
                        ..Default::default()
                    },
                )
                .await?;
            for ev in &audit_events {
                if let Some(mut item) = project_audit_event(ev) {
                    if since_ms.is_some_and(|min_ms| item.occurred_at_ms < min_ms) {
                        continue;
                    }
                    item.workspace_slug = Some(slug.clone());
                    if seen.insert(item.id.clone()) {
                        merged.push(item);
                    }
                }
            }
        }

        merged.sort_by(|a, b| {
            b.occurred_at_ms
                .cmp(&a.occurred_at_ms)
                .then_with(|| b.activity_seq.cmp(&a.activity_seq))
        });
        merged.truncate(limit);
        Ok(merged)
    }
}
