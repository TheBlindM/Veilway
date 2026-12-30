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
    /// Per-principal `(issuer, subject)` SSH interactive challenge registry (`ADR-0032`).
    pub ssh_challenges: Arc<crate::ssh_challenges::SshChallengeRegistry>,
    /// Bulkhead-isolated experimental operation guard & online approval runtime (`ADR-0034`).
    pub approval: Arc<crate::experimental_approval::ApprovalRuntime>,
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

    pub fn secret_backends(
        &self,
    ) -> Result<Arc<veilway_credential::SecretBackendRegistry>, veilway_domain::DomainError> {
        let store: Arc<dyn veilway_credential::SecretBackendStore> = self.store.clone();
        self.store.get_or_init_secret_backends(|| {
            Ok(Arc::new(veilway_credential::SecretBackendRegistry::new(
                Some(store),
            )?))
        })
    }

    pub(crate) fn token_exchange(
        &self,
    ) -> Arc<crate::native_connection::token_exchange::TokenExchangeBroker> {
        self.store.get_or_init_token_exchange_cache(|| {
            Arc::new(crate::native_connection::token_exchange::TokenExchangeBroker::default())
        })
    }

    /// Resolve application credentials from SQLite and expand any `secret://` Vault references.
    pub async fn resolved_application_secrets(
        &self,
        app: &veilway_domain::Application,
    ) -> Result<
        std::collections::BTreeMap<String, veilway_domain::CredentialData>,
        veilway_domain::DomainError,
    > {
        let raw = self.store.application_secret_material(app).await?;
        let registry = self.secret_backends()?;
        let mut resolved = std::collections::BTreeMap::new();
        for (alias, data) in raw {
            resolved.insert(alias, registry.resolve_credential_fields(data).await?);
        }
        Ok(resolved)
    }
}
