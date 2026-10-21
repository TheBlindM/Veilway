//! One operation authority shared by pairing, discovery and execution admission.
use crate::{AdminMutationContext, DatabaseStore};
use sqlx::{Any, Transaction};
use veilway_domain::*;
fn database_error(_: sqlx::Error) -> DomainError {
    DomainError::internal()
}
pub(crate) async fn application_operation_tx(
    tx: &mut Transaction<'_, Any>,
    workspace: WorkspaceId,
    application: ConnectorId,
) -> Result<&'static str, DomainError> {
    let kind: Option<String> = sqlx::query_scalar(
        "SELECT 'ssh' AS kind FROM ssh_targets WHERE workspace_id=$1 AND id=$2 \
         UNION ALL SELECT 'redis' AS kind FROM redis_targets WHERE workspace_id=$1 AND id=$2 \
         UNION ALL SELECT 'mysql' AS kind FROM mysql_targets WHERE workspace_id=$1 AND id=$2",
    )
    .bind(workspace.to_string())
    .bind(application.to_string())
    .fetch_optional(&mut **tx)
    .await
    .map_err(database_error)?;
    match kind.as_deref() {
        Some("ssh") => Ok("ssh.exec"),
        Some("redis") => Ok("redis.exec"),
        Some("mysql") => Ok("mysql.exec"),
        _ => Err(DomainError::not_found("Application is unavailable")),
    }
}
pub(crate) async fn member_operations_tx(
    tx: &mut Transaction<'_, Any>,
    workspace: WorkspaceId,
    user: UserId,
    application: ConnectorId,
) -> Result<Vec<String>, DomainError> {
    let role = crate::workspace_members::member_role_tx(tx, workspace, user).await?;
    let expected = application_operation_tx(tx, workspace, application).await?;
    let raw:Option<String>=sqlx::query_scalar("SELECT operations FROM member_application_grants WHERE workspace_id=$1 AND user_id=$2 AND application_id=$3").bind(workspace.to_string()).bind(user.to_string()).bind(application.to_string()).fetch_optional(&mut **tx).await.map_err(database_error)?;
    let operations: Vec<String> = raw
        .map(|v| serde_json::from_str(&v).map_err(|_| DomainError::internal()))
        .transpose()?
        .unwrap_or_default();
    let granted = operations.iter().any(|op| op == expected);
    let viewer_blocked = role == WorkspaceRole::Viewer && expected == "ssh.exec";
    Ok(if granted && !viewer_blocked {
        vec![expected.to_string()]
    } else {
        vec![]
    })
}
pub(crate) async fn grant_tx(
    tx: &mut Transaction<'_, Any>,
    workspace: WorkspaceId,
    actor: UserId,
    user: UserId,
    application: ConnectorId,
    operations: &[String],
) -> Result<(), DomainError> {
    if crate::workspace_members::member_role_tx(tx, workspace, actor).await? != WorkspaceRole::Owner
    {
        return Err(DomainError::capability_denied(
            "Only the owner may grant operations",
        ));
    }
    let member_role = crate::workspace_members::member_role_tx(tx, workspace, user).await?;
    let expected = application_operation_tx(tx, workspace, application).await?;
    if operations.len() > 1
        || operations.iter().any(|op| {
            op != expected || (member_role == WorkspaceRole::Viewer && op.as_str() == "ssh.exec")
        })
    {
        return Err(DomainError::validation(
            "Choose an operation allowed by the application and member role",
        ));
    }
    let encoded = serde_json::to_string(operations).map_err(|_| DomainError::internal())?;
    sqlx::query("INSERT INTO member_application_grants(workspace_id,user_id,application_id,operations) VALUES($1,$2,$3,$4) ON CONFLICT(workspace_id,user_id,application_id) DO UPDATE SET operations=excluded.operations").bind(workspace.to_string()).bind(user.to_string()).bind(application.to_string()).bind(encoded).execute(&mut **tx).await.map_err(database_error)?;
    crate::workspace_members::membership_event(
        tx,
        workspace,
        actor,
        "workspace.member.operations_changed",
        time::OffsetDateTime::now_utc().unix_timestamp(),
    )
    .await
}
pub(crate) async fn installation_operations_tx(
    tx: &mut Transaction<'_, Any>,
    principal: &Principal,
    application: ConnectorId,
) -> Result<Vec<String>, DomainError> {
    let now: i64 = sqlx::query_scalar("SELECT epoch_seconds FROM agent_auth_clock")
        .fetch_one(&mut **tx)
        .await
        .map_err(database_error)?;
    crate::device_enrollments::validate_installation(tx, principal.agent_id, now).await?;
    let raw: Option<String> = sqlx::query_scalar(
        "SELECT record FROM agent_installations WHERE workspace_id=$1 AND id=$2",
    )
    .bind(principal.workspace_id.to_string())
    .bind(principal.agent_id.to_string())
    .fetch_optional(&mut **tx)
    .await
    .map_err(database_error)?;
    let Some(raw) = raw else {
        return Err(DomainError::capability_denied(
            "An enrolled device is required",
        ));
    };
    let record: InstallationRecord =
        serde_json::from_str(&raw).map_err(|_| DomainError::internal())?;
    if !record.installation.application_ids.contains(&application) {
        return Ok(vec![]);
    };
    let count: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM local_users")
        .fetch_one(&mut **tx)
        .await
        .map_err(database_error)?;
    if count == 0 {
        return Ok(vec![
            application_operation_tx(tx, principal.workspace_id, application)
                .await?
                .into(),
        ]);
    }
    let owner:Option<String>=sqlx::query_scalar("SELECT user_id FROM agent_installation_owners WHERE installation_id=$1 AND revoked_at IS NULL").bind(principal.agent_id.to_string()).fetch_optional(&mut **tx).await.map_err(database_error)?;
    let user = owner
        .ok_or_else(|| DomainError::capability_denied("Device ownership must be confirmed"))?
        .parse()
        .map_err(|_| DomainError::internal())?;
    member_operations_tx(tx, principal.workspace_id, user, application).await
}
pub(crate) async fn pairing_applications_tx(
    tx: &mut Transaction<'_, Any>,
    workspace: WorkspaceId,
    actor: &AdminMutationContext,
    applications: &[ConnectorId],
) -> Result<(), DomainError> {
    if let Some((user, role)) =
        crate::workspace_members::actor_role_tx(tx, workspace, actor).await?
    {
        for application in applications {
            if role == WorkspaceRole::Owner {
                let operation = application_operation_tx(tx, workspace, *application).await?;
                grant_tx(tx, workspace, user, user, *application, &[operation.into()]).await?;
            } else if member_operations_tx(tx, workspace, user, *application)
                .await?
                .is_empty()
            {
                return Err(DomainError::capability_denied(
                    "The workspace owner has not granted this application operation",
                ));
            }
        }
    }
    Ok(())
}
impl DatabaseStore {
    pub async fn grant_member_application_operations(
        &self,
        workspace: WorkspaceId,
        actor: UserId,
        user: UserId,
        application: ConnectorId,
        operations: &[String],
    ) -> Result<(), DomainError> {
        let mut tx = self.pool.begin().await.map_err(database_error)?;
        crate::agent_identity::lock_guard(&mut tx).await?;
        grant_tx(&mut tx, workspace, actor, user, application, operations).await?;
        tx.commit().await.map_err(database_error)
    }
    pub async fn member_application_operations(
        &self,
        workspace: WorkspaceId,
        user: UserId,
        application: ConnectorId,
    ) -> Result<Vec<String>, DomainError> {
        let mut tx = self.pool.begin().await.map_err(database_error)?;
        member_operations_tx(&mut tx, workspace, user, application).await
    }
    pub async fn device_application_operations(
        &self,
        principal: &Principal,
        application: ConnectorId,
    ) -> Result<Vec<String>, DomainError> {
        let mut tx = self.pool.begin().await.map_err(database_error)?;
        installation_operations_tx(&mut tx, principal, application).await
    }
}
