//! HashiCorp Vault-backed credential provider.
//!
//! Vault is contacted only from the gateway trust domain. A credential
//! reference maps to a bounded KV-v2 path and the fetched value is used
//! directly for one operation; there is no secret cache and no public
//! `get_secret()` API. The provider intentionally accepts only a `value`
//! string from the KV record so an accidental metadata/object response cannot
//! become a generic secret exfiltration primitive.

use crate::http_provider::execute_http_with_secret;
use crate::{CredentialProvider, CredentialRef, OutboundRequest, OutboundResponse};
use async_trait::async_trait;
use serde_json::Value;
use veilway_domain::{DomainError, ErrorCode};

const MAX_VAULT_RESPONSE_BYTES: usize = 256 * 1024;
const MAX_REFERENCE_BYTES: usize = 128;

pub struct VaultCredentialProvider {
    http: reqwest::Client,
    endpoint: String,
    token: String,
    mount: String,
    path_prefix: String,
}

impl std::fmt::Debug for VaultCredentialProvider {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("VaultCredentialProvider")
            .field("endpoint", &self.endpoint)
            .field("mount", &self.mount)
            .field("path_prefix", &self.path_prefix)
            .field("token", &"[redacted]")
            .finish()
    }
}

impl VaultCredentialProvider {
    /// Construct a provider for a Vault KV-v2 mount. `endpoint` must be
    /// HTTPS in production; tests or an isolated local Vault may explicitly
    /// opt in to HTTP through `allow_insecure_http`.
    pub fn new(
        endpoint: impl Into<String>,
        token: impl Into<String>,
        mount: impl Into<String>,
        path_prefix: impl Into<String>,
    ) -> Result<Self, DomainError> {
        Self::new_with_options(endpoint, token, mount, path_prefix, false)
    }

    pub fn new_with_options(
        endpoint: impl Into<String>,
        token: impl Into<String>,
        mount: impl Into<String>,
        path_prefix: impl Into<String>,
        allow_insecure_http: bool,
    ) -> Result<Self, DomainError> {
        let endpoint = normalize_endpoint(endpoint.into(), allow_insecure_http)?;
        let token = token.into();
        if token.trim().is_empty() || token.chars().any(char::is_control) {
            return Err(DomainError::validation("Vault token is invalid"));
        }
        let mount = normalize_segment("Vault mount", mount.into())?;
        let path_prefix = normalize_path("Vault path prefix", path_prefix.into(), true)?;
        let http = reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .connect_timeout(std::time::Duration::from_secs(5))
            .build()
            .map_err(|_| DomainError::internal())?;
        Ok(Self {
            http,
            endpoint,
            token,
            mount,
            path_prefix,
        })
    }

    /// Read configuration without putting the Vault token in server config
    /// structs or API state. A completely unset Vault address means the
    /// caller should use another provider; partial configuration is an error.
    pub fn from_env() -> Result<Option<Self>, DomainError> {
        let endpoint = std::env::var("VEILWAY_VAULT_ADDR").ok();
        let token = std::env::var("VEILWAY_VAULT_TOKEN").ok();
        match (endpoint, token) {
            (None, None) => Ok(None),
            (Some(endpoint), Some(token)) => {
                let mount =
                    std::env::var("VEILWAY_VAULT_MOUNT").unwrap_or_else(|_| "secret".into());
                let path_prefix =
                    std::env::var("VEILWAY_VAULT_PATH_PREFIX").unwrap_or_else(|_| "veilway".into());
                let allow_insecure = std::env::var("VEILWAY_VAULT_ALLOW_INSECURE_HTTP")
                    .ok()
                    .is_some_and(|value| matches!(value.as_str(), "1" | "true" | "TRUE" | "yes"));
                Self::new_with_options(endpoint, token, mount, path_prefix, allow_insecure)
                    .map(Some)
            }
            _ => Err(DomainError::validation(
                "VEILWAY_VAULT_ADDR and VEILWAY_VAULT_TOKEN must be configured together",
            )),
        }
    }

    fn secret_url(&self, cred_ref: &CredentialRef) -> Result<String, DomainError> {
        let reference = normalize_path("credential reference", cred_ref.0.clone(), false)?;
        Ok(format!(
            "{}/v1/{}/data/{}/{}",
            self.endpoint, self.mount, self.path_prefix, reference
        ))
    }

    async fn fetch_secret(&self, cred_ref: &CredentialRef) -> Result<String, DomainError> {
        let url = self.secret_url(cred_ref)?;
        let response = self
            .http
            .get(url)
            .header("X-Vault-Token", &self.token)
            .send()
            .await
            .map_err(|_| {
                DomainError::new(
                    ErrorCode::UpstreamUnavailable,
                    "credential backend unavailable",
                )
            })?;
        if response.status() == reqwest::StatusCode::NOT_FOUND {
            return Err(DomainError::new(
                ErrorCode::UpstreamUnavailable,
                "credential is not available",
            ));
        }
        if !response.status().is_success() {
            tracing::warn!(
                status = response.status().as_u16(),
                "Vault credential lookup failed"
            );
            return Err(DomainError::new(
                ErrorCode::UpstreamUnavailable,
                "credential backend rejected the lookup",
            ));
        }
        let bytes =
            crate::http_provider::read_bounded_body(response, MAX_VAULT_RESPONSE_BYTES).await?;
        let envelope: Value = serde_json::from_slice(&bytes).map_err(|_| {
            DomainError::new(
                ErrorCode::UpstreamUnavailable,
                "credential backend returned an invalid response",
            )
        })?;
        envelope
            .get("data")
            .and_then(|data| data.get("data"))
            .and_then(|data| data.get("value"))
            .and_then(Value::as_str)
            .filter(|value| !value.is_empty())
            .map(ToOwned::to_owned)
            .ok_or_else(|| {
                DomainError::new(
                    ErrorCode::UpstreamUnavailable,
                    "credential backend returned no usable credential",
                )
            })
    }
}

#[async_trait]
impl CredentialProvider for VaultCredentialProvider {
    async fn execute_with_credential(
        &self,
        cred_ref: &CredentialRef,
        request: OutboundRequest,
    ) -> Result<OutboundResponse, DomainError> {
        let secret = self.fetch_secret(cred_ref).await?;
        match request.operation.as_str() {
            // This operation is used only by Core-side protocol adapters such
            // as SSH/deploy. Plugin broker validation allows `http` only, so
            // an application plugin cannot turn this into a secret read API.
            "resolve_secret" => Ok(OutboundResponse {
                status: 200,
                body: serde_json::json!({ "secret": secret }),
            }),
            "http" => execute_http_with_secret(&self.http, &secret, request).await,
            _ => Err(DomainError::new(
                ErrorCode::UpstreamUnavailable,
                "Vault provider does not support this operation",
            )),
        }
    }
}

fn normalize_endpoint(value: String, allow_insecure_http: bool) -> Result<String, DomainError> {
    let parsed = reqwest::Url::parse(value.trim_end_matches('/'))
        .map_err(|_| DomainError::validation("Vault endpoint is invalid"))?;
    let scheme_ok =
        parsed.scheme() == "https" || (allow_insecure_http && parsed.scheme() == "http");
    if !scheme_ok
        || parsed.host_str().is_none()
        || !parsed.username().is_empty()
        || parsed.password().is_some()
        || parsed.query().is_some()
        || parsed.fragment().is_some()
        || (parsed.path() != "" && parsed.path() != "/")
    {
        return Err(DomainError::validation("Vault endpoint is invalid"));
    }
    Ok(value.trim_end_matches('/').to_owned())
}

fn normalize_segment(label: &str, value: String) -> Result<String, DomainError> {
    if value.is_empty()
        || value.len() > MAX_REFERENCE_BYTES
        || value.chars().any(char::is_control)
        || !value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.'))
    {
        return Err(DomainError::validation(format!("{label} is invalid")));
    }
    Ok(value)
}

fn normalize_path(label: &str, value: String, allow_empty: bool) -> Result<String, DomainError> {
    if value.is_empty() && allow_empty {
        return Ok(String::new());
    }
    if value.is_empty()
        || value.len() > MAX_REFERENCE_BYTES
        || value.starts_with('/')
        || value.ends_with('/')
        || value.contains("//")
        || value.split('/').any(|part| part == ".." || part.is_empty())
        || value.chars().any(char::is_control)
        || !value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.' | b'/'))
    {
        return Err(DomainError::validation(format!("{label} is invalid")));
    }
    Ok(value)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn each_operation_rereads_vault_and_deleted_credentials_fail_closed() {
        use std::collections::BTreeMap;
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let endpoint = format!("http://{}", listener.local_addr().unwrap());
        let backend = tokio::spawn(async move {
            for (status, body) in [
                ("200 OK", r#"{"data":{"data":{"value":"first-secret"}}}"#),
                ("200 OK", r#"{"data":{"data":{"value":"rotated-secret"}}}"#),
                ("404 Not Found", r#"{"errors":[]}"#),
            ] {
                let (mut stream, _) = listener.accept().await.unwrap();
                let mut request = Vec::new();
                loop {
                    let mut chunk = [0; 1024];
                    let count = stream.read(&mut chunk).await.unwrap();
                    assert_ne!(count, 0, "request ended before HTTP headers");
                    request.extend_from_slice(&chunk[..count]);
                    assert!(request.len() <= 8192, "fixture request exceeded limit");
                    if request.windows(4).any(|bytes| bytes == b"\r\n\r\n") {
                        break;
                    }
                }
                let request = String::from_utf8(request).unwrap();
                assert!(request.starts_with("GET /v1/secret/data/veilway/github HTTP/1.1\r\n"));
                assert!(
                    request
                        .to_ascii_lowercase()
                        .contains("x-vault-token: fixture-token\r\n")
                );
                stream.write_all(format!(
                    "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                ).as_bytes()).await.unwrap();
            }
        });
        let provider = VaultCredentialProvider::new_with_options(
            endpoint,
            "fixture-token",
            "secret",
            "veilway",
            true,
        )
        .unwrap();
        let reference = CredentialRef::new("github");
        let resolve = || OutboundRequest {
            workspace_id: None,
            operation: "resolve_secret".into(),
            target: "".into(),
            params: BTreeMap::new(),
        };

        tokio::time::timeout(std::time::Duration::from_secs(5), async {
            for expected in ["first-secret", "rotated-secret"] {
                let response = provider
                    .execute_with_credential(&reference, resolve())
                    .await
                    .unwrap();
                assert_eq!(response.body["secret"], expected);
            }
            let error = provider
                .execute_with_credential(&reference, resolve())
                .await
                .unwrap_err();
            assert_eq!(error.code, ErrorCode::UpstreamUnavailable);
            assert!(!error.to_string().contains("rotated-secret"));
            backend.await.unwrap();
        })
        .await
        .expect("Vault fixture should receive one lookup per operation");
    }

    #[test]
    fn rejects_insecure_endpoint_by_default() {
        assert!(
            VaultCredentialProvider::new("http://vault.local", "token", "secret", "veilway")
                .is_err()
        );
    }

    #[test]
    fn accepts_only_safe_references() {
        let provider = VaultCredentialProvider::new_with_options(
            "http://vault.local",
            "token",
            "secret",
            "veilway",
            true,
        )
        .unwrap();
        assert_eq!(
            provider.secret_url(&CredentialRef::new("github")).unwrap(),
            "http://vault.local/v1/secret/data/veilway/github"
        );
        assert!(
            provider
                .secret_url(&CredentialRef::new("../github"))
                .is_err()
        );
        assert!(
            provider
                .secret_url(&CredentialRef::new("github?raw=1"))
                .is_err()
        );
    }
}
