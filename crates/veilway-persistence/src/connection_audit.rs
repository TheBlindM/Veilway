use serde::{Deserialize, Serialize};
use sqlx::Row;
use veilway_domain::{AuditContext, ConnectorId, DomainError, WorkspaceId};

use crate::DatabaseStore;

#[derive(Clone, Copy, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ConnectionStatus {
    Closed,
    Failed,
    EndUnknown,
}

impl ConnectionStatus {
    fn as_str(self) -> &'static str {
        match self {
            Self::Closed => "closed",
            Self::Failed => "failed",
            Self::EndUnknown => "end_unknown",
        }
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ConnectionSourceKind {
    Personal,
    Shared,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ConnectionAuditFilter {
    pub application_id: Option<ConnectorId>,
    pub source: Option<ConnectionSourceKind>,
    pub status: Option<ConnectionStatus>,
    pub since: Option<i64>,
    pub offset: Option<u32>,
    pub limit: Option<u32>,
}

#[derive(Serialize)]
pub struct ConnectionAuditRecord {
    pub context: AuditContext,
    pub device_id: String,
    pub started_at: String,
    pub established_at: Option<String>,
    pub ended_at: Option<String>,
    pub close_reason: Option<String>,
    pub duration_ms: Option<i64>,
    pub bytes_in: Option<i64>,
    pub bytes_out: Option<i64>,
    pub status: ConnectionStatus,
}

fn db(_: sqlx::Error) -> DomainError {
    DomainError::internal()
}

impl DatabaseStore {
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
                    .map(|value| crate::store::fmt_time(&value))
                    .map_err(|_| DomainError::validation("invalid time filter"))
            })
            .transpose()?;
        if filter.offset.is_some_and(|offset| offset > 100_000) {
            return Err(DomainError::validation("connection offset is too large"));
        }
        let rows = sqlx::query(
            "SELECT started.context_json, started.agent_id, started.occurred_at, established.occurred_at,
                    ended.occurred_at, ended.context_json, ended.latency_ms, ended.bytes_in, ended.bytes_out,
                    ended.status
             FROM audit_events started
             LEFT JOIN audit_events established ON (
                 established.workspace_id = started.workspace_id
                 AND established.connection_session_id = started.connection_session_id
                 AND established.connection_phase = 'established'
             )
             LEFT JOIN audit_events ended ON (
                 ended.workspace_id = started.workspace_id
                 AND ended.connection_session_id = started.connection_session_id
                 AND ended.connection_phase = 'ended'
             )
             WHERE started.workspace_id = $1 AND started.connection_phase = 'started'
               AND (CAST($2 AS TEXT) IS NULL OR started.snapshot_application_id = $2)
               AND (CAST($3 AS TEXT) IS NULL OR started.connection_source = $3)
               AND (CAST($4 AS TEXT) IS NULL OR started.occurred_at >= $4)
               AND (CAST($5 AS TEXT) IS NULL OR
                    (CASE WHEN ended.id IS NULL THEN 'end_unknown' WHEN ended.status = 'success' THEN 'closed' ELSE 'failed' END) = $5)
               AND (CAST($6 AS TEXT) IS NULL OR started.connection_session_id = $6)
             ORDER BY started.id DESC LIMIT $7 OFFSET $8",
        )
        .bind(workspace.to_string())
        .bind(filter.application_id.map(|id| id.to_string()))
        .bind(filter.source.as_ref().map(|source| match source {
            ConnectionSourceKind::Personal => "personal",
            ConnectionSourceKind::Shared => "shared",
        }))
        .bind(since)
        .bind(filter.status.map(ConnectionStatus::as_str))
        .bind(id.map(|id| id.to_string()))
        .bind(i64::from(filter.limit.unwrap_or(50).clamp(1, 200)))
        .bind(i64::from(filter.offset.unwrap_or(0)))
        .fetch_all(&self.pool).await.map_err(db)?;
        rows.into_iter()
            .map(|row| {
                let context = serde_json::from_str(&row.try_get::<String, _>(0).map_err(db)?)
                    .map_err(|_| DomainError::internal())?;
                let established_at: Option<String> = row.try_get(3).map_err(db)?;
                let ended_at: Option<String> = row.try_get(4).map_err(db)?;
                let ended_context: Option<AuditContext> = row
                    .try_get::<Option<String>, _>(5)
                    .map_err(db)?
                    .map(|raw| serde_json::from_str(&raw).map_err(|_| DomainError::internal()))
                    .transpose()?;
                let status = match row.try_get::<Option<String>, _>(9).map_err(db)?.as_deref() {
                    None => ConnectionStatus::EndUnknown,
                    Some("success") => ConnectionStatus::Closed,
                    Some(_) => ConnectionStatus::Failed,
                };
                Ok(ConnectionAuditRecord {
                    context,
                    established_at,
                    ended_at,
                    status,
                    device_id: row.try_get(1).map_err(db)?,
                    started_at: row.try_get(2).map_err(db)?,
                    close_reason: ended_context
                        .and_then(|context| context.connection)
                        .and_then(|connection| connection.close_reason),
                    duration_ms: row.try_get(6).map_err(db)?,
                    bytes_in: row.try_get(7).map_err(db)?,
                    bytes_out: row.try_get(8).map_err(db)?,
                })
            })
            .collect()
    }
}
