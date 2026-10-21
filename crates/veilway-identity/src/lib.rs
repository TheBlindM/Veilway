//! Bounded OIDC authorization-code identity verification.
//!
//! The caller owns browser-bound state, nonce and PKCE generation, one-time
//! transaction consumption, local authorization and local session issuance.
//! This module returns identity claims only; upstream tokens never leave it.

pub mod agent;

use std::{
    collections::{HashMap, HashSet},
    fmt,
    net::IpAddr,
    sync::Arc,
    time::Duration,
};

use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use jsonwebtoken::{Algorithm, DecodingKey, Validation, decode, decode_header};
use reqwest::{Client, Url};
use serde::{Deserialize, de::DeserializeOwned};
use subtle::ConstantTimeEq;
use tokio::{sync::Mutex, time::Instant};
use veilway_domain::{DomainError, ErrorCode};

const OPERATION_TIMEOUT: Duration = Duration::from_secs(30);
const CACHE_TTL: Duration = Duration::from_secs(300);
const DOCUMENT_LIMIT: usize = 64 * 1024;
const TOKEN_LIMIT: usize = 128 * 1024;
const JWT_LIMIT: usize = 32 * 1024;
const JWKS_LIMIT: usize = 128 * 1024;
const UNKNOWN_KID_REFRESH_INTERVAL: Duration = Duration::from_secs(30);
const FAILURE_CACHE_TTL: Duration = Duration::from_secs(5);

/// Explicit provider configuration. Debug deliberately omits all fields.
#[derive(Clone)]
pub struct OidcConfig {
    pub issuer: String,
    pub client_id: String,
    pub client_secret: Option<String>,
    pub redirect_uri: String,
    /// Development exception for HTTP URLs with literal loopback IP hosts only.
    pub allow_insecure_loopback: bool,
}

impl fmt::Debug for OidcConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OidcConfig").finish_non_exhaustive()
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OidcIdentity {
    pub issuer: String,
    pub subject: String,
    pub display_name: Option<String>,
}

/// Clones share a bounded, cancellation-safe single-flight metadata cache.
#[derive(Clone)]
pub struct OidcProvider {
    inner: Arc<ProviderInner>,
}

impl fmt::Debug for OidcProvider {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OidcProvider").finish_non_exhaustive()
    }
}

struct ProviderInner {
    config: OidcConfig,
    client: Client,
    discovery_url: Url,
    metadata: Mutex<MetadataCache>,
    keys: Mutex<KeyCache>,
}

#[derive(Default)]
struct KeyCache {
    current: Option<Cached<HashMap<String, DecodingKey>>>,
    source: Option<String>,
    last_unknown_refresh: Option<Instant>,
    failure: Option<Cached<DomainError>>,
}

#[derive(Default)]
struct MetadataCache {
    current: Option<Cached<Metadata>>,
    failure: Option<Cached<DomainError>>,
}

struct Cached<T> {
    value: T,
    fetched_at: Instant,
}

#[derive(Clone, Deserialize)]
struct Metadata {
    issuer: String,
    authorization_endpoint: String,
    token_endpoint: String,
    jwks_uri: String,
    response_types_supported: Vec<String>,
    subject_types_supported: Vec<String>,
    id_token_signing_alg_values_supported: Vec<String>,
    code_challenge_methods_supported: Vec<String>,
    grant_types_supported: Option<Vec<String>>,
    token_endpoint_auth_methods_supported: Option<Vec<String>>,
    response_modes_supported: Option<Vec<String>>,
    scopes_supported: Option<Vec<String>>,
}

#[derive(Deserialize)]
struct TokenResponse {
    id_token: String,
    access_token: String,
    token_type: String,
}

#[derive(Deserialize)]
struct Jwks {
    keys: Vec<Jwk>,
}

#[derive(Deserialize)]
struct Jwk {
    kty: String,
    kid: Option<String>,
    alg: Option<String>,
    #[serde(rename = "use")]
    usage: Option<String>,
    key_ops: Option<Vec<String>>,
    n: Option<String>,
    e: Option<String>,
}

#[derive(Deserialize)]
#[serde(untagged)]
enum Audience {
    One(String),
    Many(Vec<String>),
}

#[derive(Deserialize)]
struct Claims {
    iss: String,
    sub: String,
    aud: Audience,
    exp: u64,
    iat: u64,
    nonce: String,
    azp: Option<String>,
    name: Option<String>,
}

impl OidcProvider {
    /// Performs local configuration validation only; no network request occurs.
    pub fn new(config: OidcConfig) -> Result<Self, DomainError> {
        let issuer = checked_url(&config.issuer, config.allow_insecure_loopback)?;
        let redirect = checked_url(&config.redirect_uri, config.allow_insecure_loopback)?;
        if issuer.query().is_some()
            || conflicting_query(
                &redirect,
                &[
                    "code",
                    "state",
                    "error",
                    "error_description",
                    "error_uri",
                    "iss",
                ],
            )
        {
            return Err(configuration_error());
        }
        if !safe_text(&config.client_id, 1, 1024)
            || config
                .client_secret
                .as_deref()
                .is_some_and(|secret| !safe_text(secret, 1, 4096))
        {
            return Err(configuration_error());
        }
        let discovery_url = checked_url(
            &format!(
                "{}/.well-known/openid-configuration",
                config.issuer.trim_end_matches('/')
            ),
            config.allow_insecure_loopback,
        )?;
        let client = Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .connect_timeout(Duration::from_secs(5))
            .timeout(OPERATION_TIMEOUT)
            .no_proxy()
            .build()
            .map_err(|_| configuration_error())?;
        Ok(Self {
            inner: Arc::new(ProviderInner {
                config,
                client,
                discovery_url,
                metadata: Mutex::new(MetadataCache::default()),
                keys: Mutex::new(KeyCache::default()),
            }),
        })
    }

    /// The fixed, validated issuer identifier. Identity tokens must match exactly.
    pub fn issuer(&self) -> &str {
        &self.inner.config.issuer
    }

    pub async fn authorization_url(
        &self,
        state: &str,
        nonce: &str,
        pkce_challenge: &str,
    ) -> Result<String, DomainError> {
        if !unreserved(state, 32, 256)
            || !unreserved(nonce, 32, 256)
            || pkce_challenge.len() != 43
            || !pkce_challenge
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
        {
            return Err(DomainError::validation(
                "invalid OIDC transaction parameters",
            ));
        }
        tokio::time::timeout(OPERATION_TIMEOUT, async {
            let metadata = self.metadata().await?;
            let mut url = checked_url(
                &metadata.authorization_endpoint,
                self.inner.config.allow_insecure_loopback,
            )?;
            url.query_pairs_mut().extend_pairs([
                ("client_id", self.inner.config.client_id.as_str()),
                ("redirect_uri", self.inner.config.redirect_uri.as_str()),
                ("response_type", "code"),
                ("response_mode", "query"),
                ("scope", "openid profile"),
                ("state", state),
                ("nonce", nonce),
                ("code_challenge", pkce_challenge),
                ("code_challenge_method", "S256"),
            ]);
            Ok(url.into())
        })
        .await
        .map_err(|_| unavailable())?
    }

    pub async fn exchange_code(
        &self,
        code: &str,
        code_verifier: &str,
        nonce: &str,
    ) -> Result<OidcIdentity, DomainError> {
        if !safe_text(code, 1, 8192)
            || !unreserved(code_verifier, 43, 128)
            || !unreserved(nonce, 32, 256)
        {
            return Err(authentication_failed());
        }
        tokio::time::timeout(OPERATION_TIMEOUT, async {
            let metadata = self.metadata().await?;
            let config = &self.inner.config;
            let mut request = self.inner.client.post(&metadata.token_endpoint).form(&[
                ("grant_type", "authorization_code"),
                ("client_id", config.client_id.as_str()),
                ("code", code),
                ("code_verifier", code_verifier),
                ("redirect_uri", config.redirect_uri.as_str()),
            ]);
            if let Some(secret) = &config.client_secret {
                // RFC 6749 §2.3.1: percent-encode each credential before Basic.
                request = request.basic_auth(
                    form_component(&config.client_id),
                    Some(form_component(secret)),
                );
            }
            let response = request.send().await.map_err(|_| unavailable())?;
            if response.status().is_client_error() {
                // Do not decode or surface an upstream error_description.
                return Err(authentication_failed());
            }
            let token: TokenResponse = bounded_json(response, TOKEN_LIMIT).await?;
            if token.access_token.is_empty()
                || !token.token_type.eq_ignore_ascii_case("Bearer")
                || token.id_token.len() > JWT_LIMIT
            {
                return Err(authentication_failed());
            }
            let header = decode_header(&token.id_token).map_err(|_| authentication_failed())?;
            if header.alg != Algorithm::RS256
                || header.crit.is_some()
                || header.jku.is_some()
                || header.jwk.is_some()
                || header.x5u.is_some()
                || header.enc.is_some()
                || header.zip.is_some()
                || header.cty.is_some()
                || header.extras.inner().contains_key("b64")
                || header
                    .typ
                    .as_deref()
                    .is_some_and(|typ| !typ.eq_ignore_ascii_case("JWT"))
            {
                return Err(authentication_failed());
            }
            let kid = header
                .kid
                .as_deref()
                .filter(|kid| safe_text(kid, 1, 256))
                .ok_or_else(authentication_failed)?;
            let key = self.key_for(&metadata.jwks_uri, kid).await?;
            let mut validation = Validation::new(Algorithm::RS256);
            validation.leeway = 0;
            validation.validate_nbf = true;
            validation.set_issuer(&[&config.issuer]);
            validation.set_audience(&[&config.client_id]);
            validation.set_required_spec_claims(&["iss", "sub", "aud", "exp"]);
            let claims = decode::<Claims>(&token.id_token, &key, &validation)
                .map_err(|_| authentication_failed())?
                .claims;
            let now = jsonwebtoken::get_current_timestamp();
            let audience_matches = match &claims.aud {
                Audience::One(aud) => aud == &config.client_id,
                // No additional audiences are trusted by this provider configuration.
                Audience::Many(aud) => aud.len() == 1 && aud[0] == config.client_id,
            };
            if claims.iss != config.issuer
                || !audience_matches
                || claims
                    .azp
                    .as_deref()
                    .is_some_and(|azp| azp != config.client_id)
                || !safe_text(&claims.sub, 1, 255)
                || claims.exp <= now
                || claims.exp <= claims.iat
                || claims.iat > now.saturating_add(60)
                || now.saturating_sub(claims.iat) > 600
                || !bool::from(claims.nonce.as_bytes().ct_eq(nonce.as_bytes()))
            {
                return Err(authentication_failed());
            }
            let display_name = claims.name.filter(|name| {
                !name.is_empty() && name.len() <= 1024 && !name.chars().any(char::is_control)
            });
            Ok(OidcIdentity {
                issuer: claims.iss,
                subject: claims.sub,
                display_name,
            })
        })
        .await
        .map_err(|_| unavailable())?
    }

    async fn key_for(&self, source: &str, kid: &str) -> Result<DecodingKey, DomainError> {
        let mut cache = self.inner.keys.lock().await;
        if let Some(failure) = cache
            .failure
            .as_ref()
            .filter(|cached| cached.fetched_at.elapsed() < FAILURE_CACHE_TTL)
        {
            return Err(failure.value.clone());
        }
        let fresh = cache.source.as_deref() == Some(source)
            && cache
                .current
                .as_ref()
                .is_some_and(|value| value.fetched_at.elapsed() < CACHE_TTL);
        if fresh {
            if let Some(key) = cache
                .current
                .as_ref()
                .and_then(|value| value.value.get(kid))
            {
                return Ok(key.clone());
            }
            if cache
                .last_unknown_refresh
                .is_some_and(|at| at.elapsed() < UNKNOWN_KID_REFRESH_INTERVAL)
            {
                return Err(authentication_failed());
            }
            cache.last_unknown_refresh = Some(Instant::now());
        }
        // Clearing before awaiting also prevents cancellation from restoring stale keys.
        cache.current = None;
        cache.source = Some(source.to_owned());
        let fetched = async {
            let response = self
                .inner
                .client
                .get(source)
                .send()
                .await
                .map_err(|_| unavailable())?;
            let jwks: Jwks = bounded_json(response, JWKS_LIMIT).await?;
            usable_keys(jwks)
        }
        .await;
        let keys = match fetched {
            Ok(keys) => {
                cache.failure = None;
                keys
            }
            Err(error) => {
                cache.failure = Some(Cached {
                    value: error.clone(),
                    fetched_at: Instant::now(),
                });
                return Err(error);
            }
        };
        let key = keys.get(kid).cloned();
        if key.is_none() {
            cache.last_unknown_refresh = Some(Instant::now());
        }
        cache.current = Some(Cached {
            value: keys,
            fetched_at: Instant::now(),
        });
        key.ok_or_else(authentication_failed)
    }

    async fn metadata(&self) -> Result<Metadata, DomainError> {
        let mut slot = self.inner.metadata.lock().await;
        if let Some(cached) = slot
            .current
            .as_ref()
            .filter(|cached| cached.fetched_at.elapsed() < CACHE_TTL)
        {
            return Ok(cached.value.clone());
        }
        if let Some(failure) = slot
            .failure
            .as_ref()
            .filter(|cached| cached.fetched_at.elapsed() < FAILURE_CACHE_TTL)
        {
            return Err(failure.value.clone());
        }
        // Never fall back to stale metadata after a failed refresh.
        slot.current = None;
        let fetched: Result<Metadata, DomainError> = async {
            let response = self
                .inner
                .client
                .get(self.inner.discovery_url.clone())
                .send()
                .await
                .map_err(|_| unavailable())?;
            let metadata: Metadata = bounded_json(response, DOCUMENT_LIMIT).await?;
            self.validate_metadata(&metadata)?;
            Ok(metadata)
        }
        .await;
        let metadata = match fetched {
            Ok(metadata) => {
                slot.failure = None;
                metadata
            }
            Err(error) => {
                slot.failure = Some(Cached {
                    value: error.clone(),
                    fetched_at: Instant::now(),
                });
                return Err(error);
            }
        };
        slot.current = Some(Cached {
            value: metadata.clone(),
            fetched_at: Instant::now(),
        });
        Ok(metadata)
    }

    fn validate_metadata(&self, metadata: &Metadata) -> Result<(), DomainError> {
        let has = |values: &[String], expected: &str| values.iter().any(|value| value == expected);
        let auth_method = if self.inner.config.client_secret.is_some() {
            "client_secret_basic"
        } else {
            "none"
        };
        if metadata.issuer != self.inner.config.issuer
            || !has(&metadata.response_types_supported, "code")
            || !metadata
                .subject_types_supported
                .iter()
                .any(|value| matches!(value.as_str(), "public" | "pairwise"))
            || !has(&metadata.id_token_signing_alg_values_supported, "RS256")
            || !has(&metadata.code_challenge_methods_supported, "S256")
            || metadata
                .grant_types_supported
                .as_ref()
                .is_some_and(|values| !has(values, "authorization_code"))
            || metadata
                .response_modes_supported
                .as_ref()
                .is_some_and(|values| !has(values, "query"))
            || metadata
                .scopes_supported
                .as_ref()
                .is_some_and(|values| !has(values, "openid") || !has(values, "profile"))
            || !metadata
                .token_endpoint_auth_methods_supported
                .as_ref()
                .map_or(auth_method == "client_secret_basic", |values| {
                    has(values, auth_method)
                })
        {
            return Err(DomainError::validation(
                "OIDC provider metadata is incompatible",
            ));
        }
        for endpoint in [
            &metadata.authorization_endpoint,
            &metadata.token_endpoint,
            &metadata.jwks_uri,
        ] {
            checked_url(endpoint, self.inner.config.allow_insecure_loopback)?;
        }
        let authorization = checked_url(
            &metadata.authorization_endpoint,
            self.inner.config.allow_insecure_loopback,
        )?;
        let token = checked_url(
            &metadata.token_endpoint,
            self.inner.config.allow_insecure_loopback,
        )?;
        if conflicting_query(
            &authorization,
            &[
                "client_id",
                "redirect_uri",
                "response_type",
                "response_mode",
                "scope",
                "state",
                "nonce",
                "code_challenge",
                "code_challenge_method",
            ],
        ) || conflicting_query(
            &token,
            &[
                "client_id",
                "client_secret",
                "code",
                "code_verifier",
                "redirect_uri",
                "grant_type",
            ],
        ) {
            return Err(DomainError::validation(
                "OIDC endpoint query conflicts with protocol parameters",
            ));
        }
        Ok(())
    }
}

fn usable_keys(jwks: Jwks) -> Result<HashMap<String, DecodingKey>, DomainError> {
    if jwks.keys.is_empty() || jwks.keys.len() > 32 {
        return Err(authentication_failed());
    }
    let mut keys = HashMap::new();
    let mut seen = HashSet::new();
    for jwk in jwks.keys {
        let Some(kid) = jwk.kid else { continue };
        if !safe_text(&kid, 1, 256) || !seen.insert(kid.clone()) {
            return Err(authentication_failed());
        }
        if jwk.kty != "RSA"
            || jwk.alg.as_deref().is_some_and(|alg| alg != "RS256")
            || jwk.usage.as_deref().is_some_and(|usage| usage != "sig")
            || jwk
                .key_ops
                .as_ref()
                .is_some_and(|ops| ops.len() != 1 || ops[0] != "verify")
        {
            continue;
        }
        let n = URL_SAFE_NO_PAD
            .decode(jwk.n.ok_or_else(authentication_failed)?)
            .map_err(|_| authentication_failed())?;
        let e = URL_SAFE_NO_PAD
            .decode(jwk.e.ok_or_else(authentication_failed)?)
            .map_err(|_| authentication_failed())?;
        if !(256..=1024).contains(&n.len())
            || n[0] == 0
            || (n.len() == 256 && n[0] & 0x80 == 0)
            || e.is_empty()
            || e.len() > 4
            || e[0] == 0
        {
            return Err(authentication_failed());
        }
        let exponent = e
            .iter()
            .fold(0_u64, |value, byte| (value << 8) | u64::from(*byte));
        if exponent < 3 || exponent % 2 == 0 {
            return Err(authentication_failed());
        }
        keys.insert(kid, DecodingKey::from_rsa_raw_components(&n, &e));
    }
    if keys.is_empty() {
        return Err(authentication_failed());
    }
    Ok(keys)
}

fn form_component(value: &str) -> String {
    url::form_urlencoded::byte_serialize(value.as_bytes()).collect()
}

async fn bounded_json<T: DeserializeOwned>(
    mut response: reqwest::Response,
    limit: usize,
) -> Result<T, DomainError> {
    if !response.status().is_success()
        || response
            .content_length()
            .is_some_and(|len| len > limit as u64)
    {
        return Err(unavailable());
    }
    let mut bytes = Vec::new();
    while let Some(chunk) = response.chunk().await.map_err(|_| unavailable())? {
        if chunk.len() > limit.saturating_sub(bytes.len()) {
            return Err(unavailable());
        }
        bytes.extend_from_slice(&chunk);
    }
    serde_json::from_slice(&bytes).map_err(|_| unavailable())
}

fn checked_url(raw: &str, allow_insecure_loopback: bool) -> Result<Url, DomainError> {
    if raw.len() > 4096 || !safe_text(raw, 1, 4096) {
        return Err(configuration_error());
    }
    let url = Url::parse(raw).map_err(|_| configuration_error())?;
    if url.host().is_none()
        || !url.username().is_empty()
        || url.password().is_some()
        || url.fragment().is_some()
        || !(url.scheme() == "https"
            || (url.scheme() == "http" && allow_insecure_loopback && literal_loopback(raw)))
    {
        return Err(configuration_error());
    }
    Ok(url)
}

fn conflicting_query(url: &Url, names: &[&str]) -> bool {
    url.query_pairs()
        .any(|(name, _)| names.contains(&name.as_ref()))
}

fn literal_loopback(raw: &str) -> bool {
    let Some((_, remainder)) = raw.split_once("://") else {
        return false;
    };
    let authority = remainder.split(['/', '?', '#']).next().unwrap_or("");
    let host = if authority.starts_with('[') {
        authority
            .strip_prefix('[')
            .and_then(|rest| rest.split_once(']'))
            .map(|(host, _)| host)
    } else {
        Some(authority.split(':').next().unwrap_or(""))
    };
    host.and_then(|host| host.parse::<IpAddr>().ok())
        .is_some_and(|ip| ip.is_loopback())
}

fn safe_text(value: &str, min: usize, max: usize) -> bool {
    (min..=max).contains(&value.len()) && value.bytes().all(|byte| (0x21..=0x7e).contains(&byte))
}

fn unreserved(value: &str, min: usize, max: usize) -> bool {
    (min..=max).contains(&value.len())
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'.' | b'_' | b'~'))
}

fn configuration_error() -> DomainError {
    DomainError::validation("invalid OIDC provider configuration")
}

fn unavailable() -> DomainError {
    DomainError::new(
        ErrorCode::UpstreamUnavailable,
        "OIDC provider is unavailable",
    )
}

fn authentication_failed() -> DomainError {
    DomainError::auth_required("OIDC authentication failed")
}
