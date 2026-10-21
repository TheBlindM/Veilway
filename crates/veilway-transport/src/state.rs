//! Shared application state handed to every route.

use std::sync::Arc;
use veilway_credential::CredentialProvider;
use veilway_domain::AuditSink;
use veilway_mcp::McpGateway;
use veilway_persistence::DatabaseStore;
use veilway_plugin::{PluginCatalogSource, PluginPackageSource, PluginRegistry};
use veilway_policy::Authorize;
use veilway_proxy::ProxyService;

#[derive(Clone)]
pub struct AppState {
    /// Fixed JWT issuer, resource identity, request target and DPoP admission policy.
    pub agent_auth: crate::agent_auth::AgentAuth,
    pub store: Arc<DatabaseStore>,
    pub gateway: Arc<McpGateway>,
    pub authorizer: Arc<dyn Authorize>,
    pub audit: Arc<dyn AuditSink>,
    pub proxy: Arc<ProxyService>,
    pub proxy_credential: Arc<dyn CredentialProvider>,
    /// Application-plugin lifecycle and workspace bindings.  The registry is
    /// shared with the MCP catalog/executor so admin changes take effect on
    /// discovery and call-time resolution immediately.
    pub plugins: Arc<PluginRegistry>,
    /// Optional trusted package source. When absent, manifests may be
    /// registered for review but cannot be promoted to verified packages via
    /// the admin API.
    pub plugin_packages: Option<Arc<dyn PluginPackageSource>>,
    /// Read-only application catalog used by the admin UI. Catalog metadata
    /// does not grant access and is never treated as package verification.
    pub plugin_catalog: Option<Arc<dyn PluginCatalogSource>>,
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
