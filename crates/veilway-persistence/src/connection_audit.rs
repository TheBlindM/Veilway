//! First-class `connection_sessions` lifecycle store and query API (ADR-0026).

use serde::{Deserialize, Serialize};
use sqlx::Row;
use veilway_domain::{
    AuditContext, ConnectorId, DomainError, SessionRecordingSummary, UserId, WorkspaceId,
};

use crate::{DatabaseStore, store::fmt_time};

#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ConnectionStatus {
    Active,
    Closed,
    Failed,
    EndUnknown,
}

impl ConnectionStatus {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Active => "active",
            Self::Closed => "closed",
            Self::Failed => "failed",
            Self::EndUnknown => "end_unknown",
        }
    }

    fn parse(raw: &str) -> Self {
        match raw {
            "active" => Self::Active,
            "closed" => Self::Closed,
            "failed" | "rejected" => Self::Failed,
            _ => Self::EndUnknown,
        }
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ConnectionSourceKind {
    Personal,
    Shared,
}

#[derive(Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ConnectionAuditFilter {
    pub application_id: Option<ConnectorId>,
    pub protocol: Option<String>,
    pub source: Option<ConnectionSourceKind>,
    pub status: Option<ConnectionStatus>,
    pub since: Option<i64>,
    pub offset: Option<u32>,
    pub limit: Option<u32>,
}

#[derive(Debug, Clone, Serialize)]
pub struct ConnectionAuditRecord {
    pub context: AuditContext,
    pub protocol: String,
    pub device_id: String,
    pub started_at: String,
    pub established_at: Option<String>,
    pub ended_at: Option<String>,
    pub close_reason: Option<String>,
    pub duration_ms: Option<i64>,
    pub bytes_in: Option<i64>,
    pub bytes_out: Option<i64>,
    pub status: ConnectionStatus,
    pub activity_count: u64,
    pub dropped_events: u64,
    pub observer_degraded: bool,
    pub has_recording: bool,
    pub recording_bytes: u64,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub recordings: Vec<SessionRecordingSummary>,
}

/// Input to insert a new first-class `connection_sessions` row at admission time.
pub struct StartConnectionSession {
    pub id: uuid::Uuid,
    pub workspace_id: WorkspaceId,
    pub user_id: Option<UserId>,
    pub resource_owner_user_id: UserId,
    pub device_id: veilway_domain::AgentId,
    pub application_id: ConnectorId,
    pub protocol: String,
    pub source_kind: &'static str,
    pub config_version: u64,
    pub context: AuditContext,
    pub started_at: time::OffsetDateTime,
}

/// Final completion metadata persisted when a connection session terminates.
pub struct FinishConnectionSession {
    pub id: uuid::Uuid,
    pub status: ConnectionStatus,
    pub context: AuditContext,
    pub ended_at: time::OffsetDateTime,
    pub close_reason: String,
    pub budget_scope: Option<String>,
    pub duration_ms: u64,
    pub bytes_in: u64,
    pub bytes_out: u64,
    pub activity_count: u64,
    pub dropped_events: u64,
    pub observer_degraded: bool,
    pub has_recording: bool,
    pub recording_bytes: u64,
    pub recording_expires_at: Option<i64>,
}

/// RAII guard tracking an in-process live connection session.
/// Dropping the guard removes the session from the live set so an unclosed row
/// immediately transitions to `end_unknown` if final persistence fails.
pub struct ActiveSessionGuard {
    store: DatabaseStore,
    session_id: uuid::Uuid,
}

impl Drop for ActiveSessionGuard {
    fn drop(&mut self) {
        self.store.unregister_active_session(self.session_id);
    }
}

fn db(_: sqlx::Error) -> DomainError {
    DomainError::internal()
}

impl DatabaseStore {
    /// Register a live session in-memory and return its RAII cleanup guard.
    pub fn track_active_session(&self, session_id: uuid::Uuid) -> ActiveSessionGuard {
        self.register_active_session(session_id);
        ActiveSessionGuard {
            store: self.clone(),
            session_id,
        }
    }

    /// Insert a new first-class connection session row (`status = 'active'`).
    pub async fn start_connection_session(
        &self,
        input: &StartConnectionSession,
    ) -> Result<(), DomainError> {
        let _writer = self.writer.lock().await;
        let context_json =
            serde_json::to_string(&input.context).map_err(|_| DomainError::internal())?;
        sqlx::query(
            "INSERT INTO connection_sessions (
                id, workspace_id, user_id, resource_owner_user_id, device_id,
                application_id, protocol, source_kind, config_version, status,
                context_json, started_at
             ) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,'active',$10,$11)",
        )
        .bind(input.id.to_string())
        .bind(input.workspace_id.to_string())
        .bind(input.user_id.map(|id| id.to_string()))
        .bind(input.resource_owner_user_id.to_string())
        .bind(input.device_id.to_string())
        .bind(input.application_id.to_string())
        .bind(&input.protocol)
        .bind(input.source_kind)
        .bind(input.config_version as i64)
        .bind(&context_json)
        .bind(fmt_time(&input.started_at))
        .execute(&self.pool)
        .await
        .map_err(db)?;
        self.live_feed
            .remember_session(crate::live_feed::SessionFeedMeta::from_start(input));
        Ok(())
    }

    /// Mark an active session as established after upstream auth succeeds.
    pub async fn mark_connection_session_established(
        &self,
        session_id: uuid::Uuid,
        established_at: time::OffsetDateTime,
    ) -> Result<(), DomainError> {
        let _writer = self.writer.lock().await;
        let updated = sqlx::query(
            "UPDATE connection_sessions SET established_at = $2 WHERE id = $1 AND ended_at IS NULL",
        )
        .bind(session_id.to_string())
        .bind(fmt_time(&established_at))
        .execute(&self.pool)
        .await
        .map_err(db)?
        .rows_affected();
        if updated == 0 {
            return Err(DomainError::not_found("connection session not found"));
        }
        Ok(())
    }

    /// Persist terminal state, transfer counts, and recording stats for a session.
    pub async fn finish_connection_session(
        &self,
        input: &FinishConnectionSession,
    ) -> Result<(), DomainError> {
        let _writer = self.writer.lock().await;
        let context_json =
            serde_json::to_string(&input.context).map_err(|_| DomainError::internal())?;
        sqlx::query(
            "UPDATE connection_sessions
             SET status = $2,
                 context_json = $3,
                 ended_at = $4,
                 close_reason = $5,
                 budget_scope = $6,
                 duration_ms = $7,
                 bytes_in = $8,
                 bytes_out = $9,
                 activity_count = $10,
                 dropped_events = $11,
                 observer_degraded = $12,
                 has_recording = $13,
                 recording_bytes = $14,
                 recording_expires_at = $15
             WHERE id = $1",
        )
        .bind(input.id.to_string())
        .bind(input.status.as_str())
        .bind(&context_json)
        .bind(fmt_time(&input.ended_at))
        .bind(&input.close_reason)
        .bind(&input.budget_scope)
        .bind(input.duration_ms as i64)
        .bind(input.bytes_in as i64)
        .bind(input.bytes_out as i64)
        .bind(input.activity_count as i64)
        .bind(input.dropped_events as i64)
        .bind(i64::from(input.observer_degraded))
        .bind(i64::from(input.has_recording))
        .bind(input.recording_bytes as i64)
        .bind(input.recording_expires_at)
        .execute(&self.pool)
        .await
        .map_err(db)?;
        if let Some(meta) = self.live_feed.find_session_meta(input.id)
            && let Some(item) = crate::live_feed::project_finished_connection(
                meta.workspace_id,
                meta.protocol.as_deref().unwrap_or("tcp"),
                meta.device_id.as_deref().unwrap_or(""),
                input,
                false,
            )
        {
            self.live_feed.publish(item);
        }
        Ok(())
    }

    /// Reconcile any sessions left `active` by an unclean prior gateway exit.
    pub async fn mark_interrupted_connection_sessions(&self) -> Result<u64, DomainError> {
        let result = sqlx::query(
            "UPDATE connection_sessions
             SET status = 'end_unknown',
                 close_reason = COALESCE(close_reason, 'gateway_interrupted')
             WHERE status = 'active' AND ended_at IS NULL",
        )
        .execute(&self.pool)
        .await
        .map_err(db)?;
        Ok(result.rows_affected())
    }

    pub async fn connection_audit(
        &self,
        workspace: WorkspaceId,
        filter: &ConnectionAuditFilter,
        id: Option<uuid::Uuid>,
    ) -> Result<Vec<ConnectionAuditRecord>, DomainError> {
        let since = filter
            .since
            .map(|epoch| {
                time::OffsetDateTime::from_unix_timestamp(epoch)
                    .map(|value| fmt_time(&value))
                    .map_err(|_| DomainError::validation("invalid time filter"))
            })
            .transpose()?;
        if filter.offset.is_some_and(|offset| offset > 100_000) {
            return Err(DomainError::validation("connection offset is too large"));
        }
        let protocol = filter
            .protocol
            .as_deref()
            .map(str::trim)
            .filter(|value| !value.is_empty());
        if let Some(proto) = protocol
            && !matches!(proto, "mysql" | "postgres" | "redis" | "ssh" | "http")
        {
            return Err(DomainError::validation("invalid protocol filter"));
        }

        // Fetch rows matching structural predicates first; reconcile live `active` vs `end_unknown`
        // accurately when filtering by status.
        let status_sql = match filter.status {
            Some(ConnectionStatus::Closed) => Some("closed"),
            Some(ConnectionStatus::Failed) => Some("failed"),
            Some(ConnectionStatus::Active) | Some(ConnectionStatus::EndUnknown) | None => None,
        };
        let needs_in_memory_status_filter = matches!(
            filter.status,
            Some(ConnectionStatus::Active | ConnectionStatus::EndUnknown)
        );
        let limit = filter.limit.unwrap_or(50).clamp(1, 200) as usize;
        let offset = filter.offset.unwrap_or(0) as usize;
        let fetch_limit = if needs_in_memory_status_filter {
            (offset + limit).min(5_000) as i64
        } else {
            limit as i64
        };
        let fetch_offset = if needs_in_memory_status_filter {
            0i64
        } else {
            offset as i64
        };

        let rows = sqlx::query(
            "SELECT cs.id, cs.protocol, cs.device_id, cs.started_at, cs.established_at, cs.ended_at,
                    cs.close_reason, cs.duration_ms, cs.bytes_in, cs.bytes_out, cs.status, cs.context_json,
                    MAX(cs.activity_count, COALESCE((SELECT SUM(sr.item_count) FROM session_recordings sr WHERE sr.session_id = cs.id AND sr.kind = 'activity'), 0)),
                    cs.dropped_events, cs.observer_degraded,
                    CASE WHEN cs.has_recording != 0 OR EXISTS (SELECT 1 FROM session_recordings sr WHERE sr.session_id = cs.id) THEN 1 ELSE 0 END,
                    MAX(cs.recording_bytes, COALESCE((SELECT SUM(sr.size_bytes) FROM session_recordings sr WHERE sr.session_id = cs.id), 0))
             FROM connection_sessions cs
             WHERE cs.workspace_id = $1
               AND (CAST($2 AS TEXT) IS NULL OR cs.application_id = $2)
               AND (CAST($3 AS TEXT) IS NULL OR cs.source_kind = $3)
               AND (CAST($4 AS TEXT) IS NULL OR cs.started_at >= $4)
               AND (CAST($5 AS TEXT) IS NULL OR cs.status = $5)
               AND (CAST($6 AS TEXT) IS NULL OR cs.id = $6)
               AND (CAST($7 AS TEXT) IS NULL OR cs.protocol = $7)
             ORDER BY cs.started_at DESC, cs.id DESC
             LIMIT $8 OFFSET $9",
        )
        .bind(workspace.to_string())
        .bind(filter.application_id.map(|app_id| app_id.to_string()))
        .bind(filter.source.as_ref().map(|source| match source {
            ConnectionSourceKind::Personal => "personal",
            ConnectionSourceKind::Shared => "shared",
        }))
        .bind(since)
        .bind(status_sql)
        .bind(id.map(|session_id| session_id.to_string()))
        .bind(protocol)
        .bind(fetch_limit)
        .bind(fetch_offset)
        .fetch_all(&self.pool)
        .await
        .map_err(db)?;

        let mut records = Vec::with_capacity(rows.len());
        for row in rows {
            let row_id: uuid::Uuid = row
                .try_get::<String, _>(0)
                .map_err(db)?
                .parse()
                .map_err(|_| DomainError::internal())?;
            let raw_status: String = row.try_get(10).map_err(db)?;
            let ended_at: Option<String> = row.try_get(5).map_err(db)?;
            let mut status = ConnectionStatus::parse(&raw_status);
            if status == ConnectionStatus::Active
                && ended_at.is_none()
                && !self.is_session_active(row_id)
            {
                status = ConnectionStatus::EndUnknown;
            }
            if let Some(wanted) = filter.status
                && status != wanted
            {
                continue;
            }
            let context: AuditContext =
                serde_json::from_str(&row.try_get::<String, _>(11).map_err(db)?)
                    .map_err(|_| DomainError::internal())?;
            let recordings = if id.is_some() {
                self.list_session_recordings(workspace, row_id).await?
            } else {
                Vec::new()
            };
            records.push(ConnectionAuditRecord {
                context,
                protocol: row.try_get(1).map_err(db)?,
                device_id: row.try_get(2).map_err(db)?,
                started_at: row.try_get(3).map_err(db)?,
                established_at: row.try_get(4).map_err(db)?,
                ended_at,
                close_reason: row.try_get(6).map_err(db)?,
                duration_ms: row.try_get(7).map_err(db)?,
                bytes_in: row.try_get(8).map_err(db)?,
                bytes_out: row.try_get(9).map_err(db)?,
                status,
                activity_count: row.try_get::<i64, _>(12).map_err(db)?.max(0) as u64,
                dropped_events: row.try_get::<i64, _>(13).map_err(db)?.max(0) as u64,
                observer_degraded: row.try_get::<i64, _>(14).map_err(db)? != 0,
                has_recording: row.try_get::<i64, _>(15).map_err(db)? != 0,
                recording_bytes: row.try_get::<i64, _>(16).map_err(db)?.max(0) as u64,
                recordings,
            });
        }
        if needs_in_memory_status_filter {
            records = records.into_iter().skip(offset).take(limit).collect();
        }
        Ok(records)
    }
}
