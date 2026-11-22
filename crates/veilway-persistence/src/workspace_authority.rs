use crate::DatabaseStore;
use veilway_domain::*;

fn database_error(_: sqlx::Error) -> DomainError {
    DomainError::internal()
}

impl DatabaseStore {
    /// An active member can use every operation of an application visible in the space.
    pub async fn member_application_operations(
        &self,
        workspace: WorkspaceId,
        user: UserId,
        application: ConnectorId,
    ) -> Result<Vec<String>, DomainError> {
        let mut tx = self.pool.begin().await.map_err(database_error)?;
        let application = crate::applications::get_application_tx(&mut tx, workspace, application)
            .await?
            .ok_or_else(|| DomainError::not_found("Application is unavailable"))?;
        crate::workspace_members::member_role_tx(&mut tx, workspace, user).await?;
        Ok(application.operations)
    }
}
