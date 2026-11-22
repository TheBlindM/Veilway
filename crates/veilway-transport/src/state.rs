//! Shared application state handed to every route.

use std::sync::Arc;
use veilway_credential::CredentialProvider;
use veilway_domain::AuditSink;
use veilway_mcp::McpGateway;
use veilway_persistence::DatabaseStore;
use veilway_policy::Authorize;

#[derive(Clone)]
pub struct AppState {
    /// Fixed JWT issuer, resource identity, request target and DPoP admission policy.
    pub agent_auth: crate::agent_auth::AgentAuth,
    pub store: Arc<DatabaseStore>,
    pub gateway: Arc<McpGateway>,
    pub authorizer: Arc<dyn Authorize>,
    pub audit: Arc<dyn AuditSink>,
    pub proxy_credential: Arc<dyn CredentialProvider>,
    /// Control-plane identity verification, separate from Agent Sessions.
    pub admin_auth: crate::admin_auth::AdminAuth,
}

impl AppState {
    pub async fn check_device_approver(
        &self,
        id: veilway_domain::AgentId,
    ) -> Result<(), veilway_domain::DomainError> {
        if matches!(self.admin_auth, crate::admin_auth::AdminAuth::Local(_))
            && !self.store.local_initialized().await?
        {
            return Err(veilway_domain::DomainError::auth_required(
                "Complete account setup before connecting Agents",
            ));
        }
        match self.store.get_installation(id).await {
            Ok(record)
                if !self
                    .admin_auth
                    .allows_device_approver(&record.installation.approved_by) =>
            {
                Err(veilway_domain::DomainError::auth_required(
                    "Device approver is no longer authorized",
                ))
            }
            Ok(_) => Ok(()),
            Err(e) if e.code == veilway_domain::ErrorCode::ResourceNotFound => Ok(()),
            Err(e) => Err(e),
        }
    }
}
