//! `EnvCredentialProvider`: a credential backend reading secrets from the
//! process environment (`VEILWAY_SECRET__<NAME>`) and executing HTTP
//! operations with them.
//!
//! By default, every operation reads the secret from the process environment.
//! An explicitly configured in-memory lease may retain it for up to 300 seconds;
//! once expired, a missing credential fails closed instead of reusing stale
//! bytes. Updating the launching shell does not change a running process's
//! environment. Secrets remain inside the gateway trust domain for outbound
//! injection or trusted Core-side protocol execution, with no `get_secret()`
//! accessor. The Vault provider implements the same execution seam.

use crate::{CredentialProvider, CredentialRef, OutboundRequest, OutboundResponse};
use async_trait::async_trait;
use std::collections::HashMap;
use std::sync::RwLock;
use veilway_domain::{DomainError, ErrorCode};

pub(crate) const MAX_HTTP_RESPONSE_BYTES: usize = 8 * 1024 * 1024;
const MAX_HTTP_REQUEST_BYTES: usize = 8 * 1024 * 1024;
const MAX_HTTP_TIMEOUT_MS: u64 = 60_000;
const MAX_ENV_CACHE_TTL: std::time::Duration = std::time::Duration::from_secs(300);

/// Environment prefix for provider secrets: `VEILWAY_SECRET__GITHUB` →
/// credential ref `github`.
pub const ENV_PREFIX: &str = "VEILWAY_SECRET__";

pub struct EnvCredentialProvider {
    http: reqwest::Client,
    /// credential ref → secret bytes. Never leaves this struct.
    cache: RwLock<HashMap<String, CachedSecret>>,
    cache_ttl: std::time::Duration,
}

struct CachedSecret {
    value: String,
    expires_at: std::time::Instant,
}

impl Default for EnvCredentialProvider {
    fn default() -> Self {
        Self::new()
    }
}

impl EnvCredentialProvider {
    pub fn new() -> Self {
        Self::with_cache_ttl(std::time::Duration::ZERO)
            .expect("zero environment credential lease is valid")
    }

    /// Build a provider with an optional bounded in-memory lease. A zero TTL
    /// disables caching, which is the safest default and makes credential
    /// rotation visible on the next operation.
    pub fn with_cache_ttl(ttl: std::time::Duration) -> Result<Self, DomainError> {
        if ttl > MAX_ENV_CACHE_TTL {
            return Err(DomainError::validation(
                "environment credential lease must not exceed 300 seconds",
            ));
        }
        let http = reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .connect_timeout(std::time::Duration::from_secs(5))
            .build()
            .expect("reqwest client builds");
        Ok(Self {
            http,
            cache: RwLock::new(HashMap::new()),
            cache_ttl: ttl,
        })
    }

    /// Production configuration uses a short lease only when explicitly
    /// requested. Invalid or excessively long TTLs fail closed.
    pub fn from_config_env() -> Result<Self, DomainError> {
        let configured = std::env::var("VEILWAY_SECRET_CACHE_TTL_SECONDS")
            .ok()
            .filter(|value| !value.trim().is_empty());
        let ttl = match configured {
            None => std::time::Duration::ZERO,
            Some(value) => std::time::Duration::from_secs(value.parse::<u64>().map_err(|_| {
                DomainError::validation(
                    "VEILWAY_SECRET_CACHE_TTL_SECONDS must be between 0 and 300",
                )
            })?),
        };
        Self::with_cache_ttl(ttl)
    }

    pub(crate) async fn execute_with_secret(
        &self,
        secret: &str,
        request: OutboundRequest,
    ) -> Result<OutboundResponse, DomainError> {
        execute_http_with_secret(&self.http, secret, request).await
    }

    /// Look up the secret for a credential ref. Returns a clone held only
    /// inside this provider's call stack.
    fn secret_for(&self, cred_ref: &CredentialRef) -> Result<String, DomainError> {
        let key = cred_ref.0.to_ascii_uppercase().replace('-', "_");
        if self.cache_ttl > std::time::Duration::ZERO
            && let Some(cached) = self.cache.read().unwrap().get(&key)
            && cached.expires_at > std::time::Instant::now()
        {
            return Ok(cached.value.clone());
        }
        let env_name = format!("{ENV_PREFIX}{key}");
        let secret = std::env::var(&env_name).map_err(|_| {
            tracing::warn!(credential_ref = %cred_ref, "credential not configured");
            DomainError::new(
                ErrorCode::UpstreamUnavailable,
                "credential is not configured on the gateway",
            )
        })?;
        if self.cache_ttl > std::time::Duration::ZERO {
            self.cache.write().unwrap().insert(
                key,
                CachedSecret {
                    value: secret.clone(),
                    expires_at: std::time::Instant::now() + self.cache_ttl,
                },
            );
        }
        Ok(secret)
    }
}

/// Execute a bounded HTTP operation with a secret that is already inside the
/// credential trust domain. The returned envelope contains only the upstream
/// status, content type and bounded body; the credential is never serialized.
pub(crate) async fn execute_http_with_secret(
    http: &reqwest::Client,
    secret: &str,
    request: OutboundRequest,
) -> Result<OutboundResponse, DomainError> {
    let method = request
        .params
        .get("method")
        .cloned()
        .unwrap_or_else(|| "GET".into());
    let timeout_ms: u64 = request
        .params
        .get("timeout_ms")
        .and_then(|value| value.parse().ok())
        .unwrap_or(10_000);
    if timeout_ms == 0 || timeout_ms > MAX_HTTP_TIMEOUT_MS {
        return Err(DomainError::validation(
            "http timeout exceeds the provider limit",
        ));
    }
    let max_bytes: usize = request
        .params
        .get("max_response_bytes")
        .and_then(|value| value.parse().ok())
        .unwrap_or(1_000_000);
    if max_bytes == 0 || max_bytes > MAX_HTTP_RESPONSE_BYTES {
        return Err(DomainError::validation(
            "http response size exceeds the provider limit",
        ));
    }
    let injection_mode = request
        .params
        .get("injection_mode")
        .cloned()
        .unwrap_or_else(|| "bearer".into());
    let injection_name = request.params.get("injection_name").cloned();

    let headers: Vec<(String, String)> = request
        .params
        .get("headers")
        .and_then(|headers| serde_json::from_str(headers).ok())
        .unwrap_or_default();
    let body: Vec<u8> = request
        .params
        .get("body_b64")
        .and_then(|encoded| {
            base64::Engine::decode(&base64::engine::general_purpose::STANDARD, encoded).ok()
        })
        .unwrap_or_default();
    if body.len() > MAX_HTTP_REQUEST_BYTES {
        return Err(DomainError::validation(
            "http request body exceeds the provider limit",
        ));
    }

    let method = reqwest::Method::from_bytes(method.as_bytes())
        .map_err(|_| DomainError::validation("unsupported http method"))?;
    let mut builder = http
        .request(method, &request.target)
        .timeout(std::time::Duration::from_millis(timeout_ms))
        .body(body);
    for (name, value) in headers {
        builder = builder.header(name, value);
    }

    builder = match injection_mode.as_str() {
        "bearer" => builder.bearer_auth(secret),
        "header" => {
            let name = injection_name.as_deref().unwrap_or("x-api-key");
            builder.header(name, secret)
        }
        "query_param" => {
            let name = injection_name.as_deref().unwrap_or("api_key");
            builder.query(&[(name, secret)])
        }
        _ => return Err(DomainError::internal()),
    };

    let response = builder.send().await.map_err(|_error| {
        // Do not log the reqwest error: query-param injection can make a
        // credential part of an internal URL rendered by that error.
        tracing::warn!("upstream request failed");
        DomainError::new(ErrorCode::UpstreamUnavailable, "upstream request failed")
    })?;
    let status = response.status().as_u16();
    let content_type = response
        .headers()
        .get(reqwest::header::CONTENT_TYPE)
        .and_then(|value| value.to_str().ok())
        .map(String::from);
    let bytes = read_bounded_body(response, max_bytes).await?;
    // Base64 is transport encoding, not redaction. Refuse known credential
    // material before a response can leave the Core credential boundary.
    let sensitive_values = std::iter::once(secret).chain(
        (injection_mode == "basic")
            .then(|| secret.split_once(':').map(|(_, password)| password))
            .flatten(),
    );
    if sensitive_values
        .filter(|value| !value.is_empty())
        .any(|value| {
            memchr::memmem::find(&bytes, value.as_bytes()).is_some()
                || content_type
                    .as_deref()
                    .is_some_and(|header| header.contains(value))
                || json_strings_contain_credential(&bytes, value)
        })
    {
        return Err(DomainError::new(
            ErrorCode::UpstreamUnavailable,
            "upstream response contained credential material",
        ));
    }

    Ok(OutboundResponse {
        status,
        body: serde_json::json!({
            "content_type": content_type,
            "body_b64": base64::Engine::encode(
                &base64::engine::general_purpose::STANDARD,
                &bytes,
            ),
        }),
    })
}

fn json_strings_contain_credential(bytes: &[u8], secret: &str) -> bool {
    // Inspect each quoted JSON string independently. Building a Value would
    // discard earlier values under duplicate keys, although those bytes would
    // still be sent to the caller. This also avoids recursion on deep bodies.
    let mut offset = 0;
    while let Some(relative) = memchr::memchr(b'"', &bytes[offset..]) {
        let start = offset + relative;
        offset = start + 1;
        while offset < bytes.len() {
            match bytes[offset] {
                b'\\' => offset = (offset + 2).min(bytes.len()),
                b'"' => {
                    offset += 1;
                    if serde_json::from_slice::<String>(&bytes[start..offset])
                        .is_ok_and(|value| value.contains(secret))
                    {
                        return true;
                    }
                    break;
                }
                _ => offset += 1,
            }
        }
    }
    false
}

/// Read a response incrementally. Calling `Response::bytes()` first would let
/// an untrusted upstream allocate an arbitrary amount of memory before the
/// configured response limit is checked.
pub(crate) async fn read_bounded_body(
    mut response: reqwest::Response,
    max_bytes: usize,
) -> Result<Vec<u8>, DomainError> {
    if response
        .content_length()
        .is_some_and(|length| length > max_bytes as u64)
    {
        return Err(DomainError::new(
            ErrorCode::ValidationFailed,
            "upstream response exceeds the allowed size",
        ));
    }
    let mut bytes = Vec::with_capacity(
        response
            .content_length()
            .map(|length| length as usize)
            .unwrap_or(0)
            .min(max_bytes),
    );
    while let Some(chunk) = response.chunk().await.map_err(|_| {
        DomainError::new(
            ErrorCode::UpstreamUnavailable,
            "failed to read upstream body",
        )
    })? {
        if bytes.len().saturating_add(chunk.len()) > max_bytes {
            return Err(DomainError::new(
                ErrorCode::ValidationFailed,
                "upstream response exceeds the allowed size",
            ));
        }
        bytes.extend_from_slice(&chunk);
    }
    Ok(bytes)
}

#[async_trait]
impl CredentialProvider for EnvCredentialProvider {
    async fn execute_with_credential(
        &self,
        cred_ref: &CredentialRef,
        request: OutboundRequest,
    ) -> Result<OutboundResponse, DomainError> {
        if request.operation == "resolve_secret" {
            // Trust-domain executors (SSH, deploy) may request the raw
            // secret for injection into non-HTTP channels. The secret
            // travels only inside the gateway process — it is never part of
            // an MCP result, audit event or HTTP response to an agent.
            let secret = self.secret_for(cred_ref)?;
            return Ok(OutboundResponse {
                status: 200,
                body: serde_json::json!({ "secret": secret }),
            });
        }

        if request.operation != "http" {
            return Err(DomainError::new(
                ErrorCode::UpstreamUnavailable,
                "env provider only executes http operations",
            ));
        }

        let secret = self.secret_for(cred_ref)?;

        execute_http_with_secret(&self.http, &secret, request).await
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{CredentialProvider, OutboundRequest};
    use std::collections::BTreeMap;
    use std::ffi::OsString;
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::time::Duration;

    struct TestEnv {
        name: String,
        previous: Option<OsString>,
    }

    impl TestEnv {
        fn new(name: String) -> Self {
            let previous = std::env::var_os(&name);
            Self { name, previous }
        }

        fn secret() -> Self {
            static NEXT_ID: AtomicU64 = AtomicU64::new(0);
            Self::new(format!(
                "{ENV_PREFIX}LEASE_TEST_{}_{}",
                std::process::id(),
                NEXT_ID.fetch_add(1, Ordering::Relaxed)
            ))
        }

        fn reference(&self) -> CredentialRef {
            CredentialRef::new(
                self.name
                    .strip_prefix(ENV_PREFIX)
                    .unwrap()
                    .to_ascii_lowercase(),
            )
        }

        fn set(&self, value: Option<&str>) {
            // Each secret has a unique key. Only the single configuration test
            // below changes the shared TTL key. These mutations simulate an
            // in-process environment change, not a parent-shell update.
            unsafe {
                match value {
                    Some(value) => std::env::set_var(&self.name, value),
                    None => std::env::remove_var(&self.name),
                }
            }
        }
    }

    impl Drop for TestEnv {
        fn drop(&mut self) {
            unsafe {
                match &self.previous {
                    Some(value) => std::env::set_var(&self.name, value),
                    None => std::env::remove_var(&self.name),
                }
            }
        }
    }

    async fn resolve(
        provider: &EnvCredentialProvider,
        reference: &CredentialRef,
    ) -> Result<OutboundResponse, DomainError> {
        provider
            .execute_with_credential(
                reference,
                OutboundRequest {
                    workspace_id: None,
                    operation: "resolve_secret".into(),
                    target: "".into(),
                    params: BTreeMap::new(),
                },
            )
            .await
    }

    #[tokio::test]
    async fn default_provider_rereads_process_environment_for_every_operation() {
        let secret = TestEnv::secret();
        let reference = secret.reference();
        let provider = EnvCredentialProvider::default();
        secret.set(Some("first-secret"));
        assert_eq!(
            resolve(&provider, &reference).await.unwrap().body["secret"],
            "first-secret"
        );

        secret.set(Some("rotated-secret"));
        assert_eq!(
            resolve(&provider, &reference).await.unwrap().body["secret"],
            "rotated-secret"
        );

        secret.set(None);
        assert_eq!(
            resolve(&provider, &reference).await.unwrap_err().code,
            ErrorCode::UpstreamUnavailable
        );
    }

    #[tokio::test]
    async fn credential_lease_keeps_previous_value_until_expiration() {
        let secret = TestEnv::secret();
        let reference = secret.reference();
        let provider = EnvCredentialProvider::with_cache_ttl(Duration::from_secs(300)).unwrap();
        secret.set(Some("first-secret"));
        assert_eq!(
            resolve(&provider, &reference).await.unwrap().body["secret"],
            "first-secret"
        );

        secret.set(Some("rotated-secret"));
        assert_eq!(
            resolve(&provider, &reference).await.unwrap().body["secret"],
            "first-secret"
        );
    }

    #[tokio::test]
    async fn expired_credential_lease_rereads_process_environment() {
        let secret = TestEnv::secret();
        let reference = secret.reference();
        let provider = EnvCredentialProvider::with_cache_ttl(Duration::from_millis(1)).unwrap();
        secret.set(Some("first-secret"));
        assert_eq!(
            resolve(&provider, &reference).await.unwrap().body["secret"],
            "first-secret"
        );

        secret.set(Some("rotated-secret"));
        tokio::time::sleep(Duration::from_millis(5)).await;
        assert_eq!(
            resolve(&provider, &reference).await.unwrap().body["secret"],
            "rotated-secret"
        );
    }

    #[tokio::test]
    async fn expired_credential_lease_fails_closed_when_secret_is_removed() {
        let secret = TestEnv::secret();
        let reference = secret.reference();
        let provider = EnvCredentialProvider::with_cache_ttl(Duration::from_millis(1)).unwrap();
        secret.set(Some("first-secret"));
        assert_eq!(
            resolve(&provider, &reference).await.unwrap().body["secret"],
            "first-secret"
        );

        secret.set(None);
        tokio::time::sleep(Duration::from_millis(5)).await;
        let error = resolve(&provider, &reference).await.unwrap_err();
        assert_eq!(error.code, ErrorCode::UpstreamUnavailable);
        assert!(!error.to_string().contains("first-secret"));

        secret.set(Some("restored-secret"));
        assert_eq!(
            resolve(&provider, &reference).await.unwrap().body["secret"],
            "restored-secret"
        );
    }

    #[tokio::test]
    async fn configured_secret_lease_defaults_to_zero_and_enforces_bounds() {
        let ttl = TestEnv::new("VEILWAY_SECRET_CACHE_TTL_SECONDS".into());
        let secret = TestEnv::secret();
        let reference = secret.reference();

        for value in [None, Some(""), Some(" "), Some("0"), Some("300")] {
            ttl.set(value);
            let provider = EnvCredentialProvider::from_config_env().unwrap();
            secret.set(Some("first-secret"));
            assert_eq!(
                resolve(&provider, &reference).await.unwrap().body["secret"],
                "first-secret"
            );
            secret.set(Some("rotated-secret"));
            let expected = if value == Some("300") {
                "first-secret"
            } else {
                "rotated-secret"
            };
            assert_eq!(
                resolve(&provider, &reference).await.unwrap().body["secret"],
                expected,
                "TTL config: {value:?}"
            );
        }

        for value in ["invalid", "-1", "301", "18446744073709551616"] {
            ttl.set(Some(value));
            let error = EnvCredentialProvider::from_config_env()
                .err()
                .expect("invalid TTL must be rejected");
            assert_eq!(
                error.code,
                ErrorCode::ValidationFailed,
                "TTL config: {value}"
            );
        }
    }
}
