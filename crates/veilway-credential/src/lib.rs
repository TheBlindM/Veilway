//! Credential Broker seam.
//!
//! Upstream credential material is resolved inside the gateway trust domain from
//! encrypted workspace credentials (`cred_<id>`) and configured HashiCorp Vault
//! or OpenBao secret backends (`secret://` references and ephemeral `ssh_ca`
//! certificate issuance). Raw secrets never enter MCP responses or audit events.

#[cfg(feature = "http")]
pub mod secret_backend;

#[cfg(feature = "http")]
pub use secret_backend::{
    IssuedSshCertificate, SSH_CERTIFICATE_TTL, SecretBackendRegistry, VaultBackendClient,
    build_ssh_key_id, verify_issued_ssh_certificate,
};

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
    /// Privileged Core-side operation verb (e.g. `resolve_secret`).
    pub operation: String,
    /// Target understood by the connector (e.g. upstream-relative path).
    pub target: String,
    /// Operation parameters — already constrained by the protocol adapter.
    pub params: BTreeMap<String, String>,
}

/// Outcome of an outbound operation. `resolve_secret` is a Core-only operation:
/// callers consume it inside the gateway trust domain and keep it out of MCP and audit.
#[derive(Debug, Clone)]
pub struct OutboundResponse {
    pub status: u16,
    pub body: serde_json::Value,
}

/// The broker seam used by Core protocol and routing adapters (`ConnectionDialer`).
#[async_trait]
pub trait CredentialProvider: Send + Sync {
    /// Execute `request` using the credential identified by `cred_ref`.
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

/// Resolves encrypted workspace credentials (`cred_<id>`) and external
/// Vault / OpenBao secret references (`secret://` and dynamic `ssh_ca`).
#[derive(Default)]
pub struct CompositeCredentialProvider {
    #[cfg(feature = "http")]
    secret_backends: Option<Arc<SecretBackendRegistry>>,
    vault_resolver: Option<Arc<dyn VaultCredentialResolver>>,
}

impl CompositeCredentialProvider {
    pub fn new() -> Self {
        Self::default()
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
}

#[async_trait]
impl CredentialProvider for CompositeCredentialProvider {
    async fn execute_with_credential(
        &self,
        cred_ref: &CredentialRef,
        request: OutboundRequest,
    ) -> Result<OutboundResponse, DomainError> {
        if cred_ref.0.starts_with("cred_") {
            if request.operation != "resolve_secret" {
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
            let Some(resolver) = &self.vault_resolver else {
                return Err(DomainError::new(
                    ErrorCode::UpstreamUnavailable,
                    "vault credential resolver is not configured",
                ));
            };
            let Some(raw_data) = resolver.resolve_vault_credential(workspace_id, id).await? else {
                return Err(DomainError::not_found("vault credential not found"));
            };

            #[cfg(feature = "http")]
            let data = if let Some(registry) = &self.secret_backends
                && !matches!(
                    raw_data,
                    veilway_domain::CredentialData::AccessKey { .. }
                        | veilway_domain::CredentialData::Totp { .. }
                ) {
                registry.resolve_credential_fields(raw_data).await?
            } else {
                raw_data
            };
            #[cfg(not(feature = "http"))]
            let data = raw_data;

            let secret = match &data {
                veilway_domain::CredentialData::Password { username, password } => match username {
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
                },
                veilway_domain::CredentialData::Keypair {
                    private_key,
                    passphrase,
                    ..
                } => {
                    if passphrase.as_ref().is_some_and(|s| !s.is_empty()) {
                        serde_json::json!({ "private_key_pem": private_key, "passphrase": passphrase })
                            .to_string()
                    } else {
                        private_key.clone()
                    }
                }
                veilway_domain::CredentialData::Token { secret } => secret.clone(),
                veilway_domain::CredentialData::AccessKey { .. } => {
                    return Err(DomainError::capability_denied(
                        "Access keys are reserved for JumpServer asset synchronization",
                    ));
                }
                veilway_domain::CredentialData::Totp { .. } => {
                    return Err(DomainError::capability_denied(
                        "TOTP credentials cannot be exported",
                    ));
                }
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
                        serde_json::json!({
                            "certificate_chain_pem": client_cert,
                            "private_key_pem": private_key
                        })
                        .to_string()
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
        }

        if veilway_domain::SecretRef::is_scheme_candidate(&cred_ref.0) {
            if request.operation != "resolve_secret" {
                return Err(DomainError::capability_denied(
                    "unsupported secret reference operation",
                ));
            }
            #[cfg(feature = "http")]
            {
                let registry = self.secret_backends.as_ref().ok_or_else(|| {
                    DomainError::new(
                        ErrorCode::UpstreamUnavailable,
                        "secret backend registry is not configured",
                    )
                })?;
                let parsed = veilway_domain::SecretRef::parse(cred_ref.0.trim())?;
                let secret = registry.resolve_reference(&parsed).await?;
                return Ok(OutboundResponse {
                    status: 200,
                    body: serde_json::json!({ "secret": secret.as_str() }),
                });
            }
            #[cfg(not(feature = "http"))]
            {
                return Err(DomainError::capability_denied(
                    "external secret references require HTTP support",
                ));
            }
        }

        Err(DomainError::validation(
            "unsupported credential reference; expected cred_<id> or secret:// reference",
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use veilway_domain::{CredentialData, WorkspaceId};

    struct InMemoryResolver {
        workspace_id: WorkspaceId,
        id: String,
        data: CredentialData,
    }

    #[async_trait]
    impl VaultCredentialResolver for InMemoryResolver {
        async fn resolve_vault_credential(
            &self,
            workspace_id: WorkspaceId,
            id: &str,
        ) -> Result<Option<CredentialData>, DomainError> {
            if workspace_id == self.workspace_id && id == self.id {
                Ok(Some(self.data.clone()))
            } else {
                Ok(None)
            }
        }
    }

    #[tokio::test]
    async fn general_route_broker_cannot_export_access_keys_or_totp_seeds() {
        let workspace_id = WorkspaceId::new();
        for data in [
            CredentialData::AccessKey {
                id: "41d1938c-52fc-4eb6-a940-1fb71103545a".into(),
                secret: "jms-secret-canary".into(),
            },
            CredentialData::Totp {
                secret: "JBSWY3DPEHPK3PXP".into(),
                algorithm: "SHA1".into(),
                digits: 6,
                period: 30,
            },
        ] {
            let provider = CompositeCredentialProvider::new().with_vault_resolver(Arc::new(
                InMemoryResolver {
                    workspace_id,
                    id: "jms".into(),
                    data,
                },
            ));
            let error = provider
                .execute_with_credential(
                    &CredentialRef::new("cred_jms"),
                    OutboundRequest {
                        workspace_id: Some(workspace_id),
                        operation: "resolve_secret".into(),
                        target: String::new(),
                        params: BTreeMap::new(),
                    },
                )
                .await
                .unwrap_err();
            assert_eq!(error.code, ErrorCode::CapabilityDenied);
            assert!(!error.message.contains("jms-secret-canary"));
            assert!(!error.message.contains("JBSWY3DPEHPK3PXP"));
        }
    }

    #[tokio::test]
    async fn composite_provider_enforces_workspace_scope_and_rejects_bare_references() {
        let ws_id = WorkspaceId::new();
        let other_ws = WorkspaceId::new();
        let provider = Arc::new(
            CompositeCredentialProvider::new().with_vault_resolver(Arc::new(InMemoryResolver {
                workspace_id: ws_id,
                id: "01900000-0000-7000-8000-000000000099".into(),
                data: CredentialData::Token {
                    secret: "scoped-token-canary".into(),
                },
            })),
        );
        let cred_ref = CredentialRef::new("cred_01900000-0000-7000-8000-000000000099");
        let resolve_req = || OutboundRequest {
            workspace_id: None,
            operation: "resolve_secret".into(),
            target: String::new(),
            params: BTreeMap::new(),
        };

        assert_eq!(
            provider
                .execute_with_credential(&cred_ref, resolve_req())
                .await
                .unwrap_err()
                .code,
            ErrorCode::CapabilityDenied
        );

        let wrong_scoped = WorkspaceCredentialProvider::new(provider.clone(), other_ws);
        assert_eq!(
            wrong_scoped
                .execute_with_credential(&cred_ref, resolve_req())
                .await
                .unwrap_err()
                .code,
            ErrorCode::ResourceNotFound
        );

        let scoped = WorkspaceCredentialProvider::new(provider.clone(), ws_id);
        let resolved = scoped
            .execute_with_credential(&cred_ref, resolve_req())
            .await
            .unwrap();
        assert_eq!(resolved.status, 200);
        assert_eq!(resolved.body["secret"], "scoped-token-canary");

        let bare_err = scoped
            .execute_with_credential(&CredentialRef::new("bare-reference"), resolve_req())
            .await
            .unwrap_err();
        assert_eq!(bare_err.code, ErrorCode::ValidationFailed);
    }
}
