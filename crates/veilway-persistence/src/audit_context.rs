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
        // Any bounded operation id belongs in the audit context; the unified
        // application table is the single attribution source.
        let resource = resource.filter(|r| !r.operation.is_empty() && r.operation.len() <= 64);
        let application = if let Some(resource) = resource {
            let visible = crate::applications::DEVICE_VISIBLE_APPLICATION;
            let account = record
                .installation
                .owner_user_id
                .filter(|user| record.installation.workspace_slug == format!("ws-{user}"));
            sqlx::query(&format!(
                "SELECT a.name, a.type_id FROM applications a WHERE a.id = $3 AND {visible}"
            ))
            .bind(principal.workspace_id.to_string())
            .bind(account.map(|user| user.to_string()))
            .bind(resource.application_id.to_string())
            .fetch_optional(&self.pool)
            .await
            .map_err(database_error)?
        } else {
            None
        };
        let application_name = application.as_ref().map(|row| row.get::<String, _>("name"));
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
            application_type: application.as_ref().map(|row| row.get("type_id")),
            operation: resource.map(|r| r.operation.clone()),
            connection: None,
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
    /// Free-text match against the tool name, error code or connector ref. The
    /// repository escapes LIKE wildcards, so users search for literal text.
    pub query: Option<String>,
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
            query: None,
        }
    }
}
