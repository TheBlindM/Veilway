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
            // Even a malformed persisted tunnel binding must not expand a
            // JumpServer signing secret through the general connector path.
            if matches!(data, veilway_domain::CredentialData::AccessKey { .. }) {
                return Err(veilway_domain::DomainError::capability_denied(
                    "Access keys are reserved for JumpServer asset synchronization",
                ));
            }
            if matches!(data, veilway_domain::CredentialData::Totp { .. }) {
                return Err(veilway_domain::DomainError::capability_denied(
                    "TOTP credentials cannot be exported",
                ));
            }
            resolved.insert(alias, registry.resolve_credential_fields(data).await?);
        }
        Ok(resolved)
    }
}
