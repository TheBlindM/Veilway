//! Infisical Machine Identity credential provider. Only the short-lived
//! Universal Auth token is cached; each Core operation rereads its secret.
//! Secret values and authentication material stay inside the gateway.

use crate::http_provider::{execute_http_with_secret, read_bounded_body};
use crate::{CredentialProvider, CredentialRef, OutboundRequest, OutboundResponse};
use async_trait::async_trait;
use serde::Deserialize;
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::Mutex;
use tokio::time::Instant;
use veilway_domain::{DomainError, ErrorCode};

const MAX_RESPONSE_BYTES: usize = 256 * 1024;
const MAX_AUTH_LEASE: Duration = Duration::from_secs(300);
const BACKEND_DEADLINE: Duration = Duration::from_secs(10);

pub struct InfisicalCredentialProvider {
    http: reqwest::Client,
    endpoint: String,
    client_id: String,
    client_secret: String,
    project_id: String,
    environment: String,
    secret_path: String,
    token: Mutex<Option<Arc<AuthToken>>>,
}

struct AuthToken {
    value: String,
    expires_at: Instant,
}

impl std::fmt::Debug for InfisicalCredentialProvider {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("InfisicalCredentialProvider([redacted])")
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct LoginResponse {
    access_token: String,
    expires_in: u64,
    token_type: String,
    // Zero is valid for periodic identities: it means no cumulative lifetime
    // cap. This provider never renews, and limits each lease using expiresIn.
    #[serde(rename = "accessTokenMaxTTL")]
    _access_token_max_ttl: u64,
}

#[derive(Deserialize)]
struct SecretResponse {
    secret: SecretRecord,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct SecretRecord {
    workspace: String,
    environment: String,
    #[serde(rename = "type")]
    secret_type: String,
    secret_key: String,
    secret_path: String,
    secret_value: String,
    secret_value_hidden: bool,
}

impl InfisicalCredentialProvider {
    /// HTTPS-only constructor for a fixed project, environment and folder.
    pub fn new(
        endpoint: impl Into<String>,
        client_id: impl Into<String>,
        client_secret: impl Into<String>,
        project_id: impl Into<String>,
        environment: impl Into<String>,
        secret_path: impl Into<String>,
    ) -> Result<Self, DomainError> {
        Self::new_with_options(
            endpoint,
            client_id,
            client_secret,
            project_id,
            environment,
            secret_path,
            false,
        )
    }

    /// HTTP requires an explicit development opt-in. A credential reference
    /// can only select a secret name inside this configured scope.
    pub fn new_with_options(
        endpoint: impl Into<String>,
        client_id: impl Into<String>,
        client_secret: impl Into<String>,
        project_id: impl Into<String>,
        environment: impl Into<String>,
        secret_path: impl Into<String>,
        allow_insecure_http: bool,
    ) -> Result<Self, DomainError> {
        let endpoint = validate_endpoint(endpoint.into(), allow_insecure_http)?;
        let client_id = validate_segment(client_id.into(), "Infisical client ID is invalid")?;
        let client_secret = client_secret.into();
        if client_secret.trim().is_empty()
            || client_secret.len() > 16 * 1024
            || client_secret.chars().any(char::is_control)
        {
            return Err(DomainError::validation(
                "Infisical client secret is invalid",
            ));
        }
        let project_id = validate_segment(project_id.into(), "Infisical project ID is invalid")?;
        let environment = validate_segment(environment.into(), "Infisical environment is invalid")?;
        let secret_path = secret_path.into();
        if secret_path != "/"
            && (secret_path.len() > 1024
                || !secret_path.starts_with('/')
                || secret_path[1..].split('/').any(|part| {
                    validate_segment(part.to_owned(), "Infisical secret path is invalid").is_err()
                }))
        {
            return Err(DomainError::validation("Infisical secret path is invalid"));
        }
        let http = reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .connect_timeout(Duration::from_secs(5))
            .build()
            .map_err(|_| DomainError::internal())?;
        Ok(Self {
            http,
            endpoint,
            client_id,
            client_secret,
            project_id,
            environment,
            secret_path,
            token: Mutex::new(None),
        })
    }

    /// All five identity/scope fields are required if any Infisical setting
    /// is present. Invalid Unicode and malformed optional settings fail closed.
    pub fn from_env() -> Result<Option<Self>, DomainError> {
        let names = [
            "VEILWAY_INFISICAL_ADDR",
            "VEILWAY_INFISICAL_CLIENT_ID",
            "VEILWAY_INFISICAL_CLIENT_SECRET",
            "VEILWAY_INFISICAL_PROJECT_ID",
            "VEILWAY_INFISICAL_ENVIRONMENT",
            "VEILWAY_INFISICAL_SECRET_PATH",
            "VEILWAY_INFISICAL_ALLOW_INSECURE_HTTP",
        ];
        let values = names.map(|name| match std::env::var(name) {
            Ok(value) => Ok(Some(value)),
            Err(std::env::VarError::NotPresent) => Ok(None),
            Err(std::env::VarError::NotUnicode(_)) => Err(DomainError::validation(
                "Infisical configuration must be valid Unicode",
            )),
        });
        let mut values = values.into_iter().collect::<Result<Vec<_>, _>>()?;
        if values.iter().all(Option::is_none) {
            return Ok(None);
        }
        let allow_insecure_http = match values.pop().flatten().as_deref() {
            None | Some("false" | "FALSE" | "0") => false,
            Some("true" | "TRUE" | "1") => true,
            _ => {
                return Err(DomainError::validation(
                    "VEILWAY_INFISICAL_ALLOW_INSECURE_HTTP must be true or false",
                ));
            }
        };
        let secret_path = values.pop().flatten().unwrap_or_else(|| "/".to_owned());
        let mut required = values.into_iter().map(|value| value.ok_or_else(|| DomainError::validation("Infisical address, client ID, client secret, project ID and environment must be configured together")));
        // The fixed array above guarantees exactly five required values.
        Self::new_with_options(
            required.next().unwrap()?,
            required.next().unwrap()?,
            required.next().unwrap()?,
            required.next().unwrap()?,
            required.next().unwrap()?,
            secret_path,
            allow_insecure_http,
        )
        .map(Some)
    }

    async fn access_token(&self) -> Result<Arc<AuthToken>, DomainError> {
        let mut cached = self.token.lock().await;
        if let Some(token) = cached
            .as_ref()
            .filter(|token| token.expires_at > Instant::now())
        {
            return Ok(token.clone());
        }
        *cached = None;
        // Start the lease before authentication so network time never extends
        // the backend's advertised token lifetime.
        let started = Instant::now();
        let response = self.http
            .post(format!("{}/api/v1/auth/universal-auth/login", self.endpoint))
            .json(&serde_json::json!({"clientId": self.client_id, "clientSecret": self.client_secret}))
            .send().await.map_err(|_| backend_error())?;
        if !response.status().is_success() {
            return Err(backend_error());
        }
        let body = read_bounded_body(response, MAX_RESPONSE_BYTES)
            .await
            .map_err(|_| backend_error())?;
        let login: LoginResponse = serde_json::from_slice(&body).map_err(|_| backend_error())?;
        if login.token_type != "Bearer"
            || login.expires_in == 0
            || login.access_token.is_empty()
            || login.access_token.len() > 16 * 1024
            || !login
                .access_token
                .bytes()
                .all(|byte| (33..=126).contains(&byte))
        {
            return Err(backend_error());
        }
        let lease = Duration::from_secs(login.expires_in).min(MAX_AUTH_LEASE);
        let expires_at = started + lease - Duration::from_secs(1).min(lease / 10);
        if expires_at <= Instant::now() {
            return Err(backend_error());
        }
        let token = Arc::new(AuthToken {
            value: login.access_token,
            expires_at,
        });
        *cached = Some(token.clone());
        Ok(token)
    }

    async fn fetch_secret(&self, cred_ref: &CredentialRef) -> Result<String, DomainError> {
        let token = self.access_token().await?;
        let response = self
            .http
            .get(format!("{}/api/v4/secrets/{}", self.endpoint, cred_ref.0))
            .bearer_auth(&token.value)
            .query(&[
                ("projectId", self.project_id.as_str()),
                ("environment", self.environment.as_str()),
                ("secretPath", self.secret_path.as_str()),
                ("type", "shared"),
                ("viewSecretValue", "true"),
                ("expandSecretReferences", "false"),
                ("includeImports", "false"),
            ])
            .send()
            .await
            .map_err(|_| backend_error())?;
        if response.status() == reqwest::StatusCode::UNAUTHORIZED {
            let mut cached = self.token.lock().await;
            // A delayed 401 from an earlier lookup must not evict a token
            // obtained by a concurrent operation after the first revocation.
            if cached
                .as_ref()
                .is_some_and(|current| Arc::ptr_eq(current, &token))
            {
                *cached = None;
            }
        }
        if !response.status().is_success() {
            return Err(backend_error());
        }
        let body = read_bounded_body(response, MAX_RESPONSE_BYTES)
            .await
            .map_err(|_| backend_error())?;
        let envelope: SecretResponse =
            serde_json::from_slice(&body).map_err(|_| backend_error())?;
        let secret = &envelope.secret;
        if secret.workspace != self.project_id
            || secret.environment != self.environment
            || secret.secret_path != self.secret_path
            || secret.secret_key != cred_ref.0
            || secret.secret_type != "shared"
            || secret.secret_value_hidden
            || secret.secret_value.is_empty()
            || secret.secret_value.len() > 64 * 1024
        {
            return Err(backend_error());
        }
        Ok(envelope.secret.secret_value)
    }
}

#[async_trait]
impl CredentialProvider for InfisicalCredentialProvider {
    async fn execute_with_credential(
        &self,
        cred_ref: &CredentialRef,
        request: OutboundRequest,
    ) -> Result<OutboundResponse, DomainError> {
        if !matches!(request.operation.as_str(), "resolve_secret" | "http") {
            return Err(backend_error());
        }
        validate_segment(cred_ref.0.clone(), "credential reference is invalid")?;
        // Includes waiting for another login, authentication, response bodies
        // and the secret lookup. Cancellation drops the login Mutex guard.
        let secret = tokio::time::timeout(BACKEND_DEADLINE, self.fetch_secret(cred_ref))
            .await
            .map_err(|_| backend_error())??;
        match request.operation.as_str() {
            // This is a privileged Core adapter operation. The plugin broker
            // denies it before reaching any credential provider.
            "resolve_secret" => Ok(OutboundResponse {
                status: 200,
                body: serde_json::json!({"secret": secret}),
            }),
            "http" => execute_http_with_secret(&self.http, &secret, request).await,
            _ => Err(backend_error()),
        }
    }
}

fn backend_error() -> DomainError {
    DomainError::new(
        ErrorCode::UpstreamUnavailable,
        "credential backend unavailable",
    )
}

fn validate_segment(value: String, message: &str) -> Result<String, DomainError> {
    if value.is_empty()
        || value.len() > 128
        || matches!(value.as_str(), "." | "..")
        || !value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-' | b'.'))
    {
        return Err(DomainError::validation(message));
    }
    Ok(value)
}

fn validate_endpoint(value: String, allow_insecure_http: bool) -> Result<String, DomainError> {
    let invalid = || DomainError::validation("Infisical endpoint is invalid");
    let url = reqwest::Url::parse(&value).map_err(|_| invalid())?;
    // Check the original suffix as URL parsing normalizes dot segments and
    // backslashes. Only an origin, optionally followed by one slash, is valid.
    let suffix = value.split_once("://").map(|(_, rest)| {
        rest.find(['/', '?', '#'])
            .map(|index| &rest[index..])
            .unwrap_or("")
    });
    if !(url.scheme() == "https" || (allow_insecure_http && url.scheme() == "http"))
        || url.host_str().is_none()
        || !url.username().is_empty()
        || url.password().is_some()
        || url.query().is_some()
        || url.fragment().is_some()
        || !matches!(suffix, Some("" | "/"))
        || value.contains('@')
        || value
            .chars()
            .any(|c| c.is_whitespace() || c.is_control() || c == '\\')
    {
        return Err(invalid());
    }
    Ok(url.origin().ascii_serialization())
}
