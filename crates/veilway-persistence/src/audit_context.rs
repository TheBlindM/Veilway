//! Snapshot safe facts before execution; never derive history from current names.
use crate::DatabaseStore;
use sqlx::Row;
use veilway_domain::*;
fn database_error(_: sqlx::Error) -> DomainError {
    DomainError::internal()
}
impl DatabaseStore {
    pub async fn snapshot_audit_context(
        &self,
        principal: &Principal,
        resource: Option<&AuditResource>,
    ) -> Result<Option<AuditContext>, DomainError> {
        let row=sqlx::query("SELECT i.record,u.id AS user_id,u.display_name AS user_name FROM agent_installations i LEFT JOIN agent_installation_owners o ON o.installation_id=i.id LEFT JOIN local_users u ON u.id=o.user_id WHERE i.id=$1 AND i.workspace_id=$2").bind(principal.agent_id.to_string()).bind(principal.workspace_id.to_string()).fetch_optional(&self.pool).await.map_err(database_error)?;
        let Some(row) = row else { return Ok(None) };
        let record: InstallationRecord = serde_json::from_str(&row.get::<String, _>("record"))
            .map_err(|_| DomainError::internal())?;
        let runtime=sqlx::query("SELECT r.id,r.client_type FROM agent_runtime_tokens t JOIN agent_runtime_sessions r ON r.id=t.runtime_session_id WHERE t.jwt_session_id=$1 AND r.installation_id=$2 AND r.workspace_id=$3").bind(principal.session_id.to_string()).bind(principal.agent_id.to_string()).bind(principal.workspace_id.to_string()).fetch_optional(&self.pool).await.map_err(database_error)?;
        let resource = resource.filter(|r| {
            matches!(
                r.operation.as_str(),
                "ssh.exec" | "redis.exec" | "mysql.exec"
            )
        });
        let application_name = if let Some(resource) = resource {
            sqlx::query_scalar::<_,String>("SELECT name FROM ssh_targets WHERE workspace_id=$1 AND id=$2 UNION ALL SELECT name FROM redis_targets WHERE workspace_id=$1 AND id=$2 UNION ALL SELECT name FROM mysql_targets WHERE workspace_id=$1 AND id=$2").bind(principal.workspace_id.to_string()).bind(resource.application_id.to_string()).fetch_optional(&self.pool).await.map_err(database_error)?
        } else {
            None
        };
        let client = runtime
            .as_ref()
            .map(|r| r.get::<String, _>("client_type"))
            .unwrap_or(record.installation.client_name);
        let client = match client.to_ascii_lowercase().as_str() {
            "codex" => "codex",
            "workbuddy" => "workbuddy",
            "zcode" => "zcode",
            "dsh-desktop" | "dsh desktop" => "dsh-desktop",
            "claude-code" => "claude-code",
            "cursor" => "cursor",
            _ => "mcp",
        };
        Ok(Some(AuditContext {
            user_id: row
                .get::<Option<String>, _>("user_id")
                .map(|id| id.parse().map_err(|_| DomainError::internal()))
                .transpose()?,
            user_name: row.get("user_name"),
            device_name: Some(record.installation.device_name),
            runtime_session_id: runtime.as_ref().map(|r| r.get("id")),
            client_type: Some(client.into()),
            application_id: resource.map(|r| r.application_id),
            application_name,
            operation: resource.map(|r| r.operation.clone()),
        }))
    }
}

#[derive(Clone)]
pub struct AuditFilter {
    pub limit: u32,
    pub offset: u32,
    pub status: Option<AuditStatus>,
    pub user_id: Option<UserId>,
    pub application_id: Option<ConnectorId>,
    pub client_type: Option<String>,
    pub since: Option<time::OffsetDateTime>,
}
impl Default for AuditFilter {
    fn default() -> Self {
        Self {
            limit: 50,
            offset: 0,
            status: None,
            user_id: None,
            application_id: None,
            client_type: None,
            since: None,
        }
    }
}
