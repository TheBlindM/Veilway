//! Credential Broker seam (docs/03-architecture-design.md §4.3).
//!
//! The ONLY interface the rest of the system sees is
//! `execute_with_credential(credential_ref, request, context) -> response`.
//! HTTP providers inject credentials internally. Trusted protocol adapters can
//! resolve a secret inside the gateway. The raw response stays out of MCP and audit.

#[cfg(feature = "http")]
pub mod http_provider;
#[cfg(feature = "http")]
pub mod infisical_provider;
#[cfg(feature = "http")]
pub mod secret_backend;
#[cfg(feature = "http")]
pub mod vault_provider;

#[cfg(feature = "http")]
pub use http_provider::EnvCredentialProvider;
#[cfg(feature = "http")]
pub use infisical_provider::InfisicalCredentialProvider;
#[cfg(feature = "http")]
pub use secret_backend::{
    IssuedSshCertificate, SSH_CERTIFICATE_TTL, SecretBackendRegistry, VaultBackendClient,
    build_ssh_key_id, verify_issued_ssh_certificate,
};
#[cfg(feature = "http")]
pub use vault_provider::VaultCredentialProvider;

use async_trait::async_trait;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::sync::Arc;
use veilway_domain::{DomainError, ErrorCode};

/// Resolver for local workspace vault credentials stored in database.
#[async_trait]
pub trait VaultCredentialResolver: Send + Sync {
    async fn resolve_vault_credential(
        &self,
        workspace_id: veilway_domain::WorkspaceId,
        id: &str,
    ) -> Result<Option<veilway_domain::CredentialData>, DomainError>;
}

/// Repository seam for resolving configured Vault / OpenBao secret backends by name.
#[async_trait]
pub trait SecretBackendStore: Send + Sync {
    async fn resolve_secret_backend_by_name(
        &self,
        name: &str,
    ) -> Result<Option<veilway_domain::SecretBackend>, DomainError>;
}

/// Opaque reference to a controlled credential source. Contains no secret
/// material — just the identity of which credential to use.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct CredentialRef(pub String);

impl CredentialRef {
    pub fn new(name: impl Into<String>) -> Self {
        Self(name.into())
    }
}

impl std::fmt::Display for CredentialRef {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

/// A fully-specified outbound operation to execute under a credential.
/// The connector builds this from an *authorized* intent; agents can never
/// construct it directly.
#[derive(Debug, Clone)]
pub struct OutboundRequest {
    /// Trusted workspace context; mandatory when resolving local vault references.
    pub workspace_id: Option<veilway_domain::WorkspaceId>,
    /// HTTP method-ish verb for the mock provider; real providers may carry
    /// protocol-specific operations.
    pub operation: String,
    /// Target understood by the connector (e.g. upstream-relative path).
    pub target: String,
    /// Operation parameters — already constrained by the tool contract.
    pub params: BTreeMap<String, String>,
}

/// Outcome of an outbound operation. Public execution responses must be
/// sanitized. `resolve_secret` is an explicit Core-only exception: callers
/// consume it locally and must keep it out of MCP and audit.
#[derive(Debug, Clone)]
pub struct OutboundResponse {
    pub status: u16,
    pub body: serde_json::Value,
}

/// The broker seam. Real implementations (Vault, Infisical, cloud STS)
/// plug in here without any caller change.
#[async_trait]
pub trait CredentialProvider: Send + Sync {
    /// Execute `request` using the credential identified by `cred_ref`.
    /// Implementations inject credentials internally except for the privileged
    /// Core-only `resolve_secret` operation used by protocol executors.
    async fn execute_with_credential(
        &self,
        cred_ref: &CredentialRef,
        request: OutboundRequest,
    ) -> Result<OutboundResponse, DomainError>;
}

/// Core-side workspace binding for adapters that resolve route or TLS materials.
pub struct WorkspaceCredentialProvider {
    provider: Arc<dyn CredentialProvider>,
    workspace_id: veilway_domain::WorkspaceId,
}
impl WorkspaceCredentialProvider {
    pub fn new(
        provider: Arc<dyn CredentialProvider>,
        workspace_id: veilway_domain::WorkspaceId,
    ) -> Self {
        Self {
            provider,
            workspace_id,
        }
    }
}
#[async_trait]
impl CredentialProvider for WorkspaceCredentialProvider {
    async fn execute_with_credential(
        &self,
        reference: &CredentialRef,
        mut request: OutboundRequest,
    ) -> Result<OutboundResponse, DomainError> {
        request.workspace_id = Some(self.workspace_id);
        self.provider
            .execute_with_credential(reference, request)
            .await
    }
}

/// Mock provider for the tracer bullet and tests. Simulates a tiny upstream
/// CRM API: `read_customer_summary` over an in-memory dataset. The "secret"
/// it holds is never exposed — only used internally to prove the seam holds.
pub struct MockCredentialProvider {
    /// Simulated upstream secret. Held privately; there is no accessor.
    upstream_api_key: String,
}

impl Default for MockCredentialProvider {
    fn default() -> Self {
        Self::new()
    }
}

impl MockCredentialProvider {
    pub fn new() -> Self {
        Self {
            upstream_api_key: "mock-upstream-key-not-returnable".to_string(),
        }
    }

    /// Simulated upstream dataset (a real connector would call the upstream
    /// with `self.upstream_api_key` attached).
    fn dataset(&self) -> Vec<serde_json::Value> {
        // Prove the secret stays inside: it only influences a derived field
        // that is itself redacted by the projector.
        let _ = &self.upstream_api_key;
        vec![
            serde_json::json!({
                "customer_id": "cust_001",
                "display_name": "Ada Lovelace",
                "status": "active",
                "tier": "enterprise",
                "email": "ada@example.com",
                "internal_note": "api_key=sk-should-never-leak-12345",
            }),
            serde_json::json!({
                "customer_id": "cust_002",
                "display_name": "Grace Hopper",
                "status": "inactive",
                "tier": "standard",
                "email": "grace@example.com",
                "internal_note": "password=hunter2",
            }),
        ]
    }
}

#[async_trait]
impl CredentialProvider for MockCredentialProvider {
    async fn execute_with_credential(
        &self,
        cred_ref: &CredentialRef,
        request: OutboundRequest,
    ) -> Result<OutboundResponse, DomainError> {
        tracing::debug!(
            credential_ref = %cred_ref,
            operation = %request.operation,
            "mock credential provider executing outbound request"
        );
        match (request.operation.as_str(), cred_ref.0.as_str()) {
            ("resolve_secret", _) => Ok(OutboundResponse {
                status: 200,
                body: serde_json::json!({ "secret": "mock-secret-for-tests" }),
            }),
            ("read_customer_summary", "mock-customer-read") => {
                let customer_id = request
                    .params
                    .get("customer_id")
                    .cloned()
                    .unwrap_or_default();
                match self
                    .dataset()
                    .into_iter()
                    .find(|c| c["customer_id"].as_str() == Some(customer_id.as_str()))
                {
                    Some(row) => Ok(OutboundResponse {
                        status: 200,
                        body: row,
                    }),
                    None => Err(DomainError::new(
                        ErrorCode::ResourceNotFound,
                        "customer not found",
                    )),
                }
            }
            _ => Err(DomainError::new(
                ErrorCode::UpstreamUnavailable,
                "unsupported mock operation",
            )),
        }
    }
}

/// Routes operations to the right backing provider. Used by the server to
/// keep the mock CRM action working while real secrets come from one
/// operator-selected backend. Remote failures never fall back to local secrets.
pub struct CompositeCredentialProvider {
    mock: MockCredentialProvider,
    #[cfg(feature = "http")]
    env: EnvCredentialProvider,
    #[cfg(feature = "http")]
    vault: Option<VaultCredentialProvider>,
    #[cfg(feature = "http")]
    infisical: Option<InfisicalCredentialProvider>,
    #[cfg(feature = "http")]
    secret_backends: Option<Arc<SecretBackendRegistry>>,
    vault_resolver: Option<Arc<dyn VaultCredentialResolver>>,
}

impl CompositeCredentialProvider {
    pub fn new() -> Self {
        Self {
            mock: MockCredentialProvider::new(),
            #[cfg(feature = "http")]
            env: EnvCredentialProvider::new(),
            #[cfg(feature = "http")]
            vault: None,
            #[cfg(feature = "http")]
            infisical: None,
            #[cfg(feature = "http")]
            secret_backends: None,
            vault_resolver: None,
        }
    }

    pub fn with_vault_resolver(mut self, resolver: Arc<dyn VaultCredentialResolver>) -> Self {
        self.vault_resolver = Some(resolver);
        self
    }

    #[cfg(feature = "http")]
    pub fn with_secret_backends(mut self, registry: Arc<SecretBackendRegistry>) -> Self {
        self.secret_backends = Some(registry);
        self
    }

    /// Build the provider selected by server environment. Vault and Infisical
    /// are mutually exclusive. With neither configured, the development
    /// environment provider preserves existing local deployments. Partial
    /// remote configuration fails closed.
    #[cfg(feature = "http")]
    pub fn try_from_env() -> Result<Self, DomainError> {
        let vault = VaultCredentialProvider::from_env()?;
        let infisical = InfisicalCredentialProvider::from_env()?;
        if vault.is_some() && infisical.is_some() {
            return Err(DomainError::validation(
                "Vault and Infisical credential backends are mutually exclusive",
            ));
        }
        Ok(Self {
            mock: MockCredentialProvider::new(),
            env: EnvCredentialProvider::from_config_env()?,
            vault,
            infisical,
            secret_backends: None,
            vault_resolver: None,
        })
    }
}

impl Default for CompositeCredentialProvider {
    fn default() -> Self {
        Self::new()
    }
}

#[async_trait]
impl CredentialProvider for CompositeCredentialProvider {
    async fn execute_with_credential(
        &self,
        cred_ref: &CredentialRef,
        request: OutboundRequest,
    ) -> Result<OutboundResponse, DomainError> {
        if cred_ref.0.starts_with("cred_") {
            if !matches!(request.operation.as_str(), "resolve_secret" | "http") {
                return Err(DomainError::capability_denied(
                    "unsupported local credential operation",
                ));
            }
            let workspace_id = request.workspace_id.ok_or_else(|| {
                DomainError::capability_denied("local credentials require a workspace")
            })?;
            let id = cred_ref
                .0
                .strip_prefix("cred_")
                .ok_or_else(DomainError::internal)?;
            if let Some(resolver) = &self.vault_resolver {
                let cred_data = resolver.resolve_vault_credential(workspace_id, id).await?;
                if let Some(raw_data) = cred_data {
                    #[cfg(feature = "http")]
                    let data = if let Some(registry) = &self.secret_backends {
                        registry.resolve_credential_fields(raw_data).await?
                    } else {
                        raw_data
                    };
                    #[cfg(not(feature = "http"))]
                    let data = raw_data;

                    let secret = match &data {
                        veilway_domain::CredentialData::Password { username, password } => {
                            match username {
                                Some(_)
                                    if request
                                        .params
                                        .get("credential_format")
                                        .is_some_and(|s| s == "ssh") =>
                                {
                                    password.clone()
                                }
                                Some(u) if !u.is_empty() => format!("{u}:{password}"),
                                _ => password.clone(),
                            }
                        }
                        veilway_domain::CredentialData::Keypair {
                            private_key,
                            passphrase,
                            ..
                        } => {
                            if passphrase.as_ref().is_some_and(|s| !s.is_empty()) {
                                serde_json::json!({ "private_key_pem": private_key, "passphrase": passphrase }).to_string()
                            } else {
                                private_key.clone()
                            }
                        }
                        veilway_domain::CredentialData::Token { secret } => secret.clone(),
                        veilway_domain::CredentialData::Certificate {
                            client_cert,
                            private_key,
                            ca_cert,
                        } => {
                            if request
                                .params
                                .get("credential_format")
                                .is_some_and(|s| s == "tls_ca")
                            {
                                ca_cert.clone().ok_or_else(|| {
                                    DomainError::validation("credential has no CA certificate")
                                })?
                            } else {
                                serde_json::json!({ "certificate_chain_pem": client_cert, "private_key_pem": private_key }).to_string()
                            }
                        }
                        veilway_domain::CredentialData::SshCa {
                            backend,
                            mount,
                            role,
                            ca_key_sha256,
                        } => {
                            #[cfg(feature = "http")]
                            {
                                let registry = self.secret_backends.as_ref().ok_or_else(|| {
                                    DomainError::new(
                                        ErrorCode::UpstreamUnavailable,
                                        "secret backend registry is not configured",
                                    )
                                })?;
                                let principal = request
                                    .params
                                    .get("ssh_principal")
                                    .map(String::as_str)
                                    .filter(|s| !s.is_empty())
                                    .ok_or_else(|| {
                                        DomainError::validation(
                                            "SSH CA certificate signing requires a target SSH username",
                                        )
                                    })?;
                                let actor = request
                                    .params
                                    .get("ssh_actor")
                                    .map(String::as_str)
                                    .or(Some("workspace"));
                                let session_label = request
                                    .params
                                    .get("ssh_session")
                                    .cloned()
                                    .unwrap_or_else(|| uuid::Uuid::now_v7().to_string());
                                registry
                                    .issue_ssh_ca_bundle(
                                        backend,
                                        mount,
                                        role,
                                        ca_key_sha256.as_deref(),
                                        principal,
                                        actor,
                                        &session_label,
                                    )
                                    .await?
                                    .as_str()
                                    .to_owned()
                            }
                            #[cfg(not(feature = "http"))]
                            {
                                let _ = (backend, mount, role, ca_key_sha256);
                                return Err(DomainError::capability_denied(
                                    "Vault SSH CA requires HTTP support",
                                ));
                            }
                        }
                    };
                    let (username, password, private_key) = match &data {
                        veilway_domain::CredentialData::Password { username, password } => {
                            (username.clone(), Some(password.clone()), None)
                        }
                        veilway_domain::CredentialData::Keypair { private_key, .. } => {
                            (None, None, Some(private_key.clone()))
                        }
                        _ => (None, None, None),
                    };
                    if request.operation == "http" {
                        if !matches!(
                            data,
                            veilway_domain::CredentialData::Password { .. }
                                | veilway_domain::CredentialData::Token { .. }
                        ) {
                            return Err(DomainError::validation(
                                "HTTP injection requires a password or token credential",
                            ));
                        }
                        #[cfg(feature = "http")]
                        return self.env.execute_with_secret(&secret, request).await;
                        #[cfg(not(feature = "http"))]
                        return Err(DomainError::capability_denied(
                            "HTTP credential operations are unavailable",
                        ));
                    }
                    return Ok(OutboundResponse {
                        status: 200,
                        body: serde_json::json!({
                            "secret": secret,
                            "type": data.kind().to_string(),
                            "username": username,
                            "password": password,
                            "private_key": private_key,
                        }),
                    });
                } else {
                    return Err(DomainError::not_found("vault credential not found"));
                }
            } else {
                return Err(DomainError::new(
                    ErrorCode::UpstreamUnavailable,
                    "vault credential resolver is not configured",
                ));
            }
        }

        #[cfg(feature = "http")]
        if veilway_domain::SecretRef::is_scheme_candidate(&cred_ref.0) {
            if !matches!(request.operation.as_str(), "resolve_secret" | "http") {
                return Err(DomainError::capability_denied(
                    "unsupported secret reference operation",
                ));
            }
            let registry = self.secret_backends.as_ref().ok_or_else(|| {
                DomainError::new(
                    ErrorCode::UpstreamUnavailable,
                    "secret backend registry is not configured",
                )
            })?;
            let parsed = veilway_domain::SecretRef::parse(cred_ref.0.trim())?;
            let secret = registry.resolve_reference(&parsed).await?;
            if request.operation == "http" {
                return self.env.execute_with_secret(&secret, request).await;
            }
            return Ok(OutboundResponse {
                status: 200,
                body: serde_json::json!({ "secret": secret.as_str() }),
            });
        }

        #[cfg(feature = "http")]
        {
            match request.operation.as_str() {
                // Protocol adapters may resolve a secret inside the gateway
                // trust domain.
                "resolve_secret" | "http" => {
                    if let Some(infisical) = &self.infisical {
                        infisical.execute_with_credential(cred_ref, request).await
                    } else if let Some(vault) = &self.vault {
                        vault.execute_with_credential(cred_ref, request).await
                    } else {
                        self.env.execute_with_credential(cred_ref, request).await
                    }
                }
                _ => self.mock.execute_with_credential(cred_ref, request).await,
            }
        }
        #[cfg(not(feature = "http"))]
        {
            self.mock.execute_with_credential(cred_ref, request).await
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn mock_provider_returns_customer_without_secret() {
        let provider = MockCredentialProvider::new();
        let mut params = BTreeMap::new();
        params.insert("customer_id".to_string(), "cust_001".to_string());
        let resp = provider
            .execute_with_credential(
                &CredentialRef::new("mock-customer-read"),
                OutboundRequest {
                    workspace_id: None,
                    operation: "read_customer_summary".into(),
                    target: "customers/cust_001".into(),
                    params,
                },
            )
            .await
            .unwrap();
        assert_eq!(resp.status, 200);
        assert_eq!(resp.body["customer_id"], "cust_001");
        // The upstream api key is present in the struct but must not appear
        // in the serialized response surface.
        let serialized = serde_json::to_string(&resp.body).unwrap();
        assert!(!serialized.contains(&provider.upstream_api_key));
    }
}
