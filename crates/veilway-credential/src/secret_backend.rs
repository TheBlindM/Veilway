//! Warpgate-inspired Vault / OpenBao secret backend client, registry, `secret://`
//! field resolver, and per-connection 5-minute SSH user certificate issuer.
//!
//! Security properties ported from Warpgate (`warpgate-secrets-vault` &
//! `warpgate-protocol-ssh/src/client/certificate.rs`):
//! - Bounded 15s request deadlines, no HTTP redirects, bounded 256 KiB response reads.
//! - Token, AppRole, and Kubernetes auth with lease caching and 30s bounded re-auth on 403.
//! - Whole-segment `allowed_paths` enforcement for both KV-v2 reads (`mount/path`)
//!   and SSH CA signing (`mount/sign/role`).
//! - Ephemeral in-memory `Ed25519` keypair per SSH connection (`ttl = "5m"`),
//!   attributable percent-encoded `key_id` (`veilway:<actor>:<session>`),
//!   comma-principal rejection, and untrusted-issuer `mismatch()` certificate checks
//!   (key ID, User cert type, public key match, exact single principal, finite <=24h
//!   expiry, no `force-command`, and optional pinned CA fingerprint verification).

use crate::SecretBackendStore;
use russh::keys::{
    Algorithm, Certificate, HashAlg, PrivateKey, PublicKey,
    ssh_key::{certificate::CertType, rand_core::UnwrapErr},
};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::{
    collections::HashMap,
    sync::Arc,
    time::{Duration, Instant, SystemTime},
};
use tokio::sync::{Mutex, RwLock};
use veilway_domain::{
    CredentialData, DomainError, ErrorCode, SecretBackend, SecretBackendId, SecretBackendType,
    SecretRef, VaultAuthConfig, validate_ssh_ca_segment,
};
use zeroize::Zeroizing;

const MAX_VAULT_RESPONSE_BYTES: usize = 256 * 1024;
const REQUEST_TIMEOUT: Duration = Duration::from_secs(15);
const REAUTH_MIN_INTERVAL: Duration = Duration::from_secs(30);
const DEFAULT_KUBERNETES_JWT_PATH: &str = "/var/run/secrets/kubernetes.io/serviceaccount/token";
pub const SSH_CERTIFICATE_TTL: &str = "5m";
pub const MAX_SSH_KEY_ID: usize = 256;
pub const MAX_CERTIFICATE_LIFETIME: Duration = Duration::from_secs(24 * 3600);

struct CachedLease {
    token: Zeroizing<String>,
    renew_after: Option<Instant>,
    expires_at: Option<Instant>,
}

impl CachedLease {
    fn is_expired(&self) -> bool {
        self.expires_at.is_some_and(|at| Instant::now() >= at)
    }

    fn should_renew(&self) -> bool {
        self.renew_after.is_some_and(|at| Instant::now() >= at)
    }
}

pub struct IssuedSshCertificate {
    pub private_key_openssh: Zeroizing<String>,
    pub certificate_openssh: String,
    pub ca_key_sha256: String,
}

impl IssuedSshCertificate {
    /// Serialize into the ephemeral JSON bundle consumed by `veilway_connect::SshConnection`.
    pub fn to_connect_bundle_json(&self) -> Zeroizing<String> {
        Zeroizing::new(
            json!({
                "private_key_pem": self.private_key_openssh.as_str(),
                "certificate_openssh": self.certificate_openssh,
                "ca_key_sha256": self.ca_key_sha256,
            })
            .to_string(),
        )
    }
}

/// Build an attributable `sshd` certificate key ID (`veilway:<who>:<session>`).
/// Colons and percent signs in fields are percent-encoded so distinct names cannot collide.
pub fn build_ssh_key_id(actor: Option<&str>, session: &str) -> String {
    let who = actor
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map_or_else(|| "unattributed".to_owned(), encode_key_id_field);
    let session = encode_key_id_field(session.trim());
    let mut formatted = format!("veilway:{who}:{session}");
    if formatted.len() > MAX_SSH_KEY_ID {
        formatted.truncate(MAX_SSH_KEY_ID);
        while formatted.ends_with('%')
            || formatted
                .as_bytes()
                .get(formatted.len().saturating_sub(2))
                .is_some_and(|b| *b == b'%')
        {
            formatted.pop();
        }
    }
    formatted
}

fn encode_key_id_field(value: &str) -> String {
    let sanitized: String = value.chars().filter(|c| !c.is_control()).collect();
    sanitized.replace('%', "%25").replace(':', "%3A")
}

/// Verify every security invariant on a certificate returned by an external SSH CA
/// before offering it to an upstream SSH target.
pub fn verify_issued_ssh_certificate(
    certificate: &Certificate,
    expected_public_key: &PublicKey,
    expected_principal: &str,
    expected_key_id: &str,
    pinned_ca_sha256: Option<&str>,
) -> Result<String, String> {
    if certificate.key_id() != expected_key_id {
        return Err("the certificate carries a key ID other than the one requested".into());
    }
    if certificate.cert_type() != CertType::User {
        return Err("the issuer returned a host certificate rather than a user certificate".into());
    }
    if certificate.public_key() != expected_public_key.key_data() {
        return Err("the issuer signed a key other than the one generated for this session".into());
    }
    let principals = certificate.valid_principals();
    if principals.len() != 1
        || principals
            .first()
            .is_none_or(|only| only != expected_principal)
    {
        return Err(format!(
            "the certificate names {principals:?} rather than only the target account {expected_principal:?}"
        ));
    }
    if certificate.valid_before() == u64::MAX {
        return Err("the certificate never expires, which is not a session credential".into());
    }
    match certificate
        .valid_before_time()
        .map(|at| at.duration_since(SystemTime::now()))
    {
        None => return Err("the certificate has an unrepresentable expiry time".into()),
        Some(Err(_)) => {
            return Err("the certificate has already expired; check the clock on this host".into());
        }
        Some(Ok(lifetime)) if lifetime > MAX_CERTIFICATE_LIFETIME => {
            return Err(format!(
                "the certificate is valid for {} hours, exceeding the 24-hour session ceiling",
                lifetime.as_secs() / 3600
            ));
        }
        Some(Ok(_)) => {}
    }
    if certificate.critical_options().contains_key("force-command") {
        return Err(
            "the certificate carries a force-command, which is refused for proxied sessions".into(),
        );
    }

    let issuer_fp = certificate
        .signature_key()
        .fingerprint(HashAlg::Sha256)
        .to_string();
    let expected_authority = match pinned_ca_sha256.map(str::trim).filter(|s| !s.is_empty()) {
        Some(pin) => pin
            .parse()
            .map_err(|_| "configured SSH CA fingerprint pin is invalid".to_owned())?,
        None => certificate.signature_key().fingerprint(HashAlg::Sha256),
    };
    certificate
        .validate([&expected_authority])
        .map_err(|_| "SSH certificate signature or pinned CA authority check failed".to_owned())?;

    Ok(issuer_fp)
}

pub struct VaultBackendClient {
    config: SecretBackend,
    config_digest: String,
    http: reqwest::Client,
    lease: RwLock<Option<CachedLease>>,
    login_lock: Mutex<()>,
    last_reauth: Mutex<Option<Instant>>,
}

impl std::fmt::Debug for VaultBackendClient {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("VaultBackendClient")
            .field("name", &self.config.name)
            .field("address", &self.config.address)
            .finish_non_exhaustive()
    }
}

impl VaultBackendClient {
    pub fn new(config: SecretBackend) -> Result<Self, DomainError> {
        if !config.address.starts_with("https://") {
            tracing::warn!(
                backend = %config.name,
                "Vault/OpenBao backend uses plain HTTP; authentication tokens travel unencrypted"
            );
        }
        let mut builder = reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .connect_timeout(Duration::from_secs(5))
            .timeout(REQUEST_TIMEOUT);
        if let Some(ca_pem) = config
            .ca_cert_pem
            .as_deref()
            .filter(|s| !s.trim().is_empty())
        {
            let cert = reqwest::Certificate::from_pem(ca_pem.as_bytes()).map_err(|_| {
                DomainError::validation("Secret backend CA certificate is not valid PEM")
            })?;
            builder = builder.add_root_certificate(cert);
        }
        if config.tls_skip_verify {
            builder = builder.danger_accept_invalid_certs(true);
        }
        let http = builder.build().map_err(|_| DomainError::internal())?;
        let config_digest = backend_config_digest(&config);
        Ok(Self {
            config,
            config_digest,
            http,
            lease: RwLock::new(None),
            login_lock: Mutex::new(()),
            last_reauth: Mutex::new(None),
        })
    }

    fn apply_headers(
        &self,
        builder: reqwest::RequestBuilder,
        token: &str,
    ) -> reqwest::RequestBuilder {
        let builder = builder.header("X-Vault-Token", token);
        match self.config.namespace.as_deref().filter(|s| !s.is_empty()) {
            Some(ns) => builder.header("X-Vault-Namespace", ns),
            None => builder,
        }
    }

    async fn current_token(&self) -> Result<Zeroizing<String>, DomainError> {
        if let VaultAuthConfig::Token { token } = &self.config.auth {
            let raw = token
                .as_deref()
                .filter(|s| !s.is_empty())
                .ok_or_else(|| DomainError::validation("Vault token is not configured"))?;
            return Ok(Zeroizing::new(raw.to_owned()));
        }

        {
            let guard = self.lease.read().await;
            if let Some(cached) = guard.as_ref()
                && !cached.is_expired()
                && !cached.should_renew()
            {
                return Ok(cached.token.clone());
            }
        }

        let _guard = self.login_lock.lock().await;
        {
            let guard = self.lease.read().await;
            if let Some(cached) = guard.as_ref()
                && !cached.is_expired()
                && !cached.should_renew()
            {
                return Ok(cached.token.clone());
            }
            if let Some(cached) = guard.as_ref()
                && !cached.is_expired()
                && cached.should_renew()
            {
                let token_copy = cached.token.clone();
                drop(guard);
                if let Ok(renewed) = self.try_renew_token(&token_copy).await {
                    let token = renewed.token.clone();
                    *self.lease.write().await = Some(renewed);
                    return Ok(token);
                }
            }
        }

        let fresh = self.authenticate_dynamic().await?;
        let token = fresh.token.clone();
        *self.lease.write().await = Some(fresh);
        Ok(token)
    }

    async fn try_renew_token(&self, token: &str) -> Result<CachedLease, DomainError> {
        let url = format!("{}/v1/auth/token/renew-self", self.config.address);
        let resp = self
            .apply_headers(self.http.post(url), token)
            .json(&json!({}))
            .send()
            .await
            .map_err(|_| unavailable("secret backend token renewal failed"))?;
        if !resp.status().is_success() {
            return Err(unavailable("secret backend rejected token renewal"));
        }
        let body = read_bounded_body(resp, MAX_VAULT_RESPONSE_BYTES).await?;
        parse_auth_lease(&body)
    }

    async fn authenticate_dynamic(&self) -> Result<CachedLease, DomainError> {
        let (url, payload) = match &self.config.auth {
            VaultAuthConfig::Token { .. } => return Err(DomainError::internal()),
            VaultAuthConfig::Approle {
                role_id,
                secret_id,
                mount,
            } => {
                let mount = mount.as_deref().unwrap_or("approle");
                let secret_id = secret_id
                    .as_deref()
                    .filter(|s| !s.is_empty())
                    .ok_or_else(|| DomainError::validation("AppRole secret_id is missing"))?;
                (
                    format!("{}/v1/auth/{mount}/login", self.config.address),
                    json!({ "role_id": role_id, "secret_id": secret_id }),
                )
            }
            VaultAuthConfig::Kubernetes { role, mount } => {
                let mount = mount.as_deref().unwrap_or("kubernetes");
                let jwt_path = std::env::var("VEILWAY_KUBERNETES_JWT_PATH")
                    .unwrap_or_else(|_| DEFAULT_KUBERNETES_JWT_PATH.to_owned());
                let raw = tokio::fs::read(&jwt_path)
                    .await
                    .map_err(|_| unavailable("Kubernetes service account token is not readable"))?;
                if raw.is_empty() || raw.len() > 16 * 1024 {
                    return Err(unavailable("Kubernetes service account token is invalid"));
                }
                let jwt = Zeroizing::new(
                    String::from_utf8(raw)
                        .map_err(|_| unavailable("Kubernetes service account token is invalid"))?,
                );
                (
                    format!("{}/v1/auth/{mount}/login", self.config.address),
                    json!({ "role": role, "jwt": jwt.trim() }),
                )
            }
        };

        let mut req = self.http.post(url).json(&payload);
        if let Some(ns) = self.config.namespace.as_deref().filter(|s| !s.is_empty()) {
            req = req.header("X-Vault-Namespace", ns);
        }
        let resp = req
            .send()
            .await
            .map_err(|_| unavailable("secret backend authentication failed"))?;
        if !resp.status().is_success() {
            return Err(unavailable("secret backend rejected authentication"));
        }
        let body = read_bounded_body(resp, MAX_VAULT_RESPONSE_BYTES).await?;
        parse_auth_lease(&body)
    }

    /// Re-authenticate after a 403 denial at most once per 30s (`REAUTH_MIN_INTERVAL`).
    async fn reauthenticate_on_denial(&self) -> Result<bool, DomainError> {
        if matches!(self.config.auth, VaultAuthConfig::Token { .. }) {
            return Ok(false);
        }
        {
            let mut last = self.last_reauth.lock().await;
            if last.is_some_and(|at| at.elapsed() < REAUTH_MIN_INTERVAL) {
                return Ok(false);
            }
            *last = Some(Instant::now());
        }
        let _guard = self.login_lock.lock().await;
        let fresh = self.authenticate_dynamic().await?;
        *self.lease.write().await = Some(fresh);
        Ok(true)
    }

    /// Verify reachability, unsealed state, and valid authentication via `auth/token/lookup-self`.
    pub async fn check_health(&self) -> Result<(), DomainError> {
        let token = self.current_token().await?;
        let url = format!("{}/v1/auth/token/lookup-self", self.config.address);
        let resp = self
            .apply_headers(self.http.get(&url), &token)
            .send()
            .await
            .map_err(|_| unavailable("secret backend is unreachable"))?;
        if resp.status() == reqwest::StatusCode::FORBIDDEN
            && self.reauthenticate_on_denial().await?
        {
            let token = self.current_token().await?;
            let retry = self
                .apply_headers(self.http.get(&url), &token)
                .send()
                .await
                .map_err(|_| unavailable("secret backend is unreachable"))?;
            if retry.status().is_success() {
                return Ok(());
            }
        }
        if !resp.status().is_success() {
            return Err(unavailable(
                "secret backend rejected token verification check",
            ));
        }
        Ok(())
    }

    /// Resolve one field from a KV-v2 record (`secret://backend/mount/path#field`).
    pub async fn resolve_secret_ref(
        &self,
        reference: &SecretRef,
    ) -> Result<Zeroizing<String>, DomainError> {
        if !self.config.path_allowed(&reference.kv_path()) {
            return Err(DomainError::capability_denied(
                "the secret backend is not allowed to access this path",
            ));
        }
        let url = format!(
            "{}/v1/{}/data/{}",
            self.config.address, reference.mount, reference.path
        );
        let response = self.get_with_reauth(&url).await?;
        if response.status() == reqwest::StatusCode::NOT_FOUND {
            return Err(unavailable("referenced secret path was not found in Vault"));
        }
        if !response.status().is_success() {
            return Err(unavailable("secret backend rejected the secret lookup"));
        }
        let bytes = Zeroizing::new(read_bounded_body(response, MAX_VAULT_RESPONSE_BYTES).await?);
        let envelope: Value = serde_json::from_slice(&bytes)
            .map_err(|_| unavailable("secret backend returned invalid JSON"))?;
        let field_val = envelope
            .get("data")
            .and_then(|d| d.get("data"))
            .and_then(|d| d.get(&reference.field))
            .ok_or_else(|| unavailable("referenced secret field is missing in Vault record"))?;
        let extracted = json_field_to_string(field_val)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| unavailable("referenced secret field is empty or unsupported"))?;
        Ok(Zeroizing::new(extracted))
    }

    async fn get_with_reauth(&self, url: &str) -> Result<reqwest::Response, DomainError> {
        let token = self.current_token().await?;
        let resp = self
            .apply_headers(self.http.get(url), &token)
            .send()
            .await
            .map_err(|_| unavailable("secret backend unavailable"))?;
        if resp.status() == reqwest::StatusCode::FORBIDDEN
            && self.reauthenticate_on_denial().await?
        {
            let token = self.current_token().await?;
            return self
                .apply_headers(self.http.get(url), &token)
                .send()
                .await
                .map_err(|_| unavailable("secret backend unavailable"));
        }
        Ok(resp)
    }

    /// Generate a fresh throwaway Ed25519 keypair, ask Vault's SSH CA to sign a
    /// 5-minute user certificate, and verify every field locally before returning.
    pub async fn issue_ssh_certificate(
        &self,
        mount: &str,
        role: &str,
        principal: &str,
        key_id: &str,
        pinned_ca_sha256: Option<&str>,
    ) -> Result<IssuedSshCertificate, DomainError> {
        validate_ssh_ca_segment("SSH CA mount", mount)?;
        validate_ssh_ca_segment("SSH CA role", role)?;
        let sign_path = format!("{mount}/sign/{role}");
        if !self.config.path_allowed(&sign_path) {
            return Err(DomainError::capability_denied(
                "the secret backend is not allowed to sign with this SSH CA role",
            ));
        }
        // Vault parses valid_principals as comma-separated; refuse commas so a target
        // username can never widen the issued certificate to additional accounts.
        if principal.is_empty()
            || principal.len() > veilway_domain::SSH_USER_MAX_BYTES
            || principal.contains(',')
            || principal.chars().any(char::is_control)
        {
            return Err(DomainError::validation(
                "SSH certificate principal is invalid",
            ));
        }
        if key_id.is_empty()
            || key_id.len() > MAX_SSH_KEY_ID
            || key_id.chars().any(char::is_control)
        {
            return Err(DomainError::validation("SSH certificate key ID is invalid"));
        }

        let ephemeral_key =
            PrivateKey::random(&mut UnwrapErr(getrandom::SysRng), Algorithm::Ed25519)
                .map_err(|_| DomainError::internal())?;
        let public_key_openssh = ephemeral_key
            .public_key()
            .to_openssh()
            .map_err(|_| DomainError::internal())?;
        let private_key_openssh = Zeroizing::new(
            ephemeral_key
                .to_openssh(Default::default())
                .map_err(|_| DomainError::internal())?
                .to_string(),
        );

        let url = format!("{}/v1/{sign_path}", self.config.address);
        let body = json!({
            "cert_type": "user",
            "public_key": public_key_openssh,
            "valid_principals": principal,
            "key_id": key_id,
            "ttl": SSH_CERTIFICATE_TTL,
        });

        let token = self.current_token().await?;
        let mut resp = self
            .apply_headers(self.http.post(&url), &token)
            .json(&body)
            .send()
            .await
            .map_err(|_| unavailable("Vault SSH CA unavailable"))?;
        if resp.status() == reqwest::StatusCode::FORBIDDEN
            && self.reauthenticate_on_denial().await?
        {
            let token = self.current_token().await?;
            resp = self
                .apply_headers(self.http.post(&url), &token)
                .json(&body)
                .send()
                .await
                .map_err(|_| unavailable("Vault SSH CA unavailable"))?;
        }
        if !resp.status().is_success() {
            return Err(unavailable(
                "Vault SSH CA refused the certificate signing request",
            ));
        }
        let raw = read_bounded_body(resp, MAX_VAULT_RESPONSE_BYTES).await?;
        let envelope: Value = serde_json::from_slice(&raw)
            .map_err(|_| unavailable("Vault SSH CA returned invalid JSON"))?;
        let signed_key = envelope
            .get("data")
            .and_then(|d| d.get("signed_key"))
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| unavailable("Vault SSH CA returned no signed certificate"))?
            .to_owned();

        let certificate = Certificate::from_openssh(&signed_key)
            .map_err(|_| unavailable("Vault SSH CA returned a malformed OpenSSH certificate"))?;
        let ca_fp = verify_issued_ssh_certificate(
            &certificate,
            ephemeral_key.public_key(),
            principal,
            key_id,
            pinned_ca_sha256,
        )
        .map_err(|reason| {
            tracing::warn!(key_id, reason = %reason, "refused SSH certificate returned by secret backend");
            DomainError::capability_denied(format!("Refused issued SSH certificate: {reason}"))
        })?;

        Ok(IssuedSshCertificate {
            private_key_openssh,
            certificate_openssh: signed_key,
            ca_key_sha256: pinned_ca_sha256
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_owned)
                .unwrap_or(ca_fp),
        })
    }
}

fn json_field_to_string(v: &Value) -> Option<String> {
    match v {
        Value::String(s) => Some(s.clone()),
        Value::Number(n) => Some(n.to_string()),
        Value::Bool(b) => Some(b.to_string()),
        _ => None,
    }
}

fn parse_auth_lease(bytes: &[u8]) -> Result<CachedLease, DomainError> {
    let envelope: Value = serde_json::from_slice(bytes)
        .map_err(|_| unavailable("secret backend returned invalid authentication JSON"))?;
    let auth = envelope
        .get("auth")
        .ok_or_else(|| unavailable("secret backend returned no auth block"))?;
    let token = auth
        .get("client_token")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| unavailable("secret backend returned no client token"))?;
    let lease_secs = auth
        .get("lease_duration")
        .and_then(Value::as_u64)
        .unwrap_or(0);
    let now = Instant::now();
    let (renew_after, expires_at) = if lease_secs == 0 {
        (None, None)
    } else {
        let ttl = Duration::from_secs(lease_secs);
        let renew = Duration::from_secs((lease_secs * 3 / 4).max(1));
        (
            Some(now + renew),
            Some(now + ttl.saturating_sub(Duration::from_secs(2))),
        )
    };
    Ok(CachedLease {
        token: Zeroizing::new(token.to_owned()),
        renew_after,
        expires_at,
    })
}

fn backend_config_digest(config: &SecretBackend) -> String {
    let mut hasher = Sha256::new();
    hasher.update(config.name.as_bytes());
    hasher.update([0]);
    hasher.update(config.address.as_bytes());
    hasher.update([0]);
    hasher.update(config.namespace.as_deref().unwrap_or("").as_bytes());
    hasher.update([0]);
    hasher.update(config.auth.method_name().as_bytes());
    hasher.update([0]);
    hasher.update(config.auth.secret_material().unwrap_or("").as_bytes());
    if let VaultAuthConfig::Approle { role_id, mount, .. } = &config.auth {
        hasher.update(role_id.as_bytes());
        hasher.update(mount.as_deref().unwrap_or("").as_bytes());
    } else if let VaultAuthConfig::Kubernetes { role, mount } = &config.auth {
        hasher.update(role.as_bytes());
        hasher.update(mount.as_deref().unwrap_or("").as_bytes());
    }
    hasher.update([u8::from(config.tls_skip_verify)]);
    hasher.update(config.ca_cert_pem.as_deref().unwrap_or("").as_bytes());
    for p in &config.allowed_paths {
        hasher.update([0]);
        hasher.update(p.as_bytes());
    }
    hasher
        .finalize()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

fn unavailable(message: &'static str) -> DomainError {
    DomainError::new(ErrorCode::UpstreamUnavailable, message)
}

/// Read a response incrementally. Calling `Response::bytes()` first would let
/// an untrusted upstream allocate an arbitrary amount of memory before the
/// configured response limit is checked.
async fn read_bounded_body(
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

/// Resolves `secret://` references and dynamic `ssh_ca` certificates across
/// database-configured backends and optional environment-configured `VEILWAY_VAULT_*`.
#[derive(Default)]
pub struct SecretBackendRegistry {
    store: Option<Arc<dyn SecretBackendStore>>,
    env_backend: Option<SecretBackend>,
    clients: RwLock<HashMap<String, Arc<VaultBackendClient>>>,
}

impl SecretBackendRegistry {
    pub fn new(store: Option<Arc<dyn SecretBackendStore>>) -> Result<Self, DomainError> {
        let env_backend = env_secret_backend()?;
        Ok(Self {
            store,
            env_backend,
            clients: RwLock::new(HashMap::new()),
        })
    }

    pub fn has_env_backend(&self) -> Option<veilway_domain::SecretBackendSummary> {
        self.env_backend.as_ref().map(SecretBackend::summary)
    }

    pub async fn client_for_config(
        &self,
        backend: SecretBackend,
    ) -> Result<Arc<VaultBackendClient>, DomainError> {
        let digest = backend_config_digest(&backend);
        {
            let guard = self.clients.read().await;
            if let Some(existing) = guard.get(&backend.name)
                && existing.config_digest == digest
            {
                return Ok(existing.clone());
            }
        }
        let client = Arc::new(VaultBackendClient::new(backend.clone())?);
        self.clients
            .write()
            .await
            .insert(backend.name, client.clone());
        Ok(client)
    }

    pub async fn get_client(&self, name: &str) -> Result<Arc<VaultBackendClient>, DomainError> {
        let backend = if let Some(store) = &self.store
            && let Some(found) = store.resolve_secret_backend_by_name(name).await?
        {
            found
        } else if let Some(env_b) = &self.env_backend
            && (name == env_b.name || name == "env")
        {
            env_b.clone()
        } else {
            return Err(DomainError::not_found(format!(
                "secret backend '{name}' is not configured"
            )));
        };
        self.client_for_config(backend).await
    }

    pub async fn invalidate(&self, name: &str) {
        self.clients.write().await.remove(name);
    }

    pub async fn resolve_reference(
        &self,
        reference: &SecretRef,
    ) -> Result<Zeroizing<String>, DomainError> {
        let client = self.get_client(&reference.backend).await?;
        client.resolve_secret_ref(reference).await
    }

    async fn resolve_maybe_ref(&self, raw: String) -> Result<String, DomainError> {
        if SecretRef::is_scheme_candidate(&raw) {
            let parsed = SecretRef::parse(raw.trim())?;
            let resolved = self.resolve_reference(&parsed).await?;
            Ok(resolved.as_str().to_owned())
        } else {
            Ok(raw)
        }
    }

    /// Resolve any `secret://...` fields inside a `CredentialData` right before upstream use.
    pub async fn resolve_credential_fields(
        &self,
        data: CredentialData,
    ) -> Result<CredentialData, DomainError> {
        match data {
            CredentialData::Password { username, password } => Ok(CredentialData::Password {
                username,
                password: self.resolve_maybe_ref(password).await?,
            }),
            CredentialData::Keypair {
                private_key,
                passphrase,
                public_key,
            } => {
                let private_key = self.resolve_maybe_ref(private_key).await?;
                let passphrase = match passphrase {
                    Some(p) => Some(self.resolve_maybe_ref(p).await?),
                    None => None,
                };
                Ok(CredentialData::Keypair {
                    private_key,
                    passphrase,
                    public_key,
                })
            }
            CredentialData::Token { secret } => Ok(CredentialData::Token {
                secret: self.resolve_maybe_ref(secret).await?,
            }),
            CredentialData::Certificate {
                client_cert,
                private_key,
                ca_cert,
            } => {
                let client_cert = self.resolve_maybe_ref(client_cert).await?;
                let private_key = self.resolve_maybe_ref(private_key).await?;
                let ca_cert = match ca_cert {
                    Some(ca) => Some(self.resolve_maybe_ref(ca).await?),
                    None => None,
                };
                Ok(CredentialData::Certificate {
                    client_cert,
                    private_key,
                    ca_cert,
                })
            }
            CredentialData::AccessKey {
                access_key_id,
                secret_access_key,
                session_token,
            } => {
                let access_key_id = self.resolve_maybe_ref(access_key_id).await?;
                let secret_access_key = self.resolve_maybe_ref(secret_access_key).await?;
                let session_token = match session_token {
                    Some(token) => Some(self.resolve_maybe_ref(token).await?),
                    None => None,
                };
                Ok(CredentialData::AccessKey {
                    access_key_id,
                    secret_access_key,
                    session_token,
                })
            }
            other @ (CredentialData::SshCa { .. } | CredentialData::Totp { .. }) => Ok(other),
        }
    }

    /// Mint a fresh 5-minute OpenSSH certificate bundle for a `CredentialData::SshCa`.
    #[allow(clippy::too_many_arguments)]
    pub async fn issue_ssh_ca_bundle(
        &self,
        backend: &str,
        mount: &str,
        role: &str,
        ca_key_sha256: Option<&str>,
        principal: &str,
        actor: Option<&str>,
        session_id: &str,
    ) -> Result<Zeroizing<String>, DomainError> {
        let client = self.get_client(backend).await?;
        let key_id = build_ssh_key_id(actor, session_id);
        let issued = client
            .issue_ssh_certificate(mount, role, principal, &key_id, ca_key_sha256)
            .await?;
        Ok(issued.to_connect_bundle_json())
    }
}

fn read_vault_env(name: &str) -> Result<Option<String>, DomainError> {
    match std::env::var(name) {
        Ok(value) => {
            if value.trim().is_empty() {
                Ok(None)
            } else {
                Ok(Some(value))
            }
        }
        Err(std::env::VarError::NotPresent) => Ok(None),
        Err(std::env::VarError::NotUnicode(_)) => Err(DomainError::validation(
            "Vault environment configuration must be valid UTF-8",
        )),
    }
}

fn env_secret_backend() -> Result<Option<SecretBackend>, DomainError> {
    let allow_insecure = match read_vault_env("VEILWAY_VAULT_ALLOW_INSECURE_HTTP")? {
        None => false,
        Some(value) => match value.trim().to_ascii_lowercase().as_str() {
            "1" | "true" | "yes" => true,
            "0" | "false" | "no" => false,
            _ => {
                return Err(DomainError::validation(
                    "VEILWAY_VAULT_ALLOW_INSECURE_HTTP must be true or false",
                ));
            }
        },
    };
    let endpoint = read_vault_env("VEILWAY_VAULT_ADDR")?;
    let token = read_vault_env("VEILWAY_VAULT_TOKEN")?;
    let role_id = read_vault_env("VEILWAY_VAULT_ROLE_ID")?;
    let secret_id = read_vault_env("VEILWAY_VAULT_SECRET_ID")?;
    let auth_mount = read_vault_env("VEILWAY_VAULT_AUTH_MOUNT")?;
    let namespace = read_vault_env("VEILWAY_VAULT_NAMESPACE")?;

    if endpoint.is_none()
        && token.is_none()
        && role_id.is_none()
        && secret_id.is_none()
        && auth_mount.is_none()
        && namespace.is_none()
    {
        return Ok(None);
    }

    let incomplete = || {
        DomainError::validation(
            "Vault address and authentication (VEILWAY_VAULT_TOKEN or VEILWAY_VAULT_ROLE_ID and VEILWAY_VAULT_SECRET_ID) must be configured together",
        )
    };
    let Some(endpoint) = endpoint else {
        return Err(incomplete());
    };
    let address = veilway_domain::validate_backend_address(&endpoint, allow_insecure)?;
    let auth = match (token, role_id, secret_id) {
        (Some(token), None, None) => {
            if auth_mount.is_some() {
                return Err(DomainError::validation(
                    "VEILWAY_VAULT_AUTH_MOUNT requires AppRole authentication",
                ));
            }
            VaultAuthConfig::Token { token: Some(token) }
        }
        (None, Some(role_id), Some(secret_id)) => VaultAuthConfig::Approle {
            role_id,
            secret_id: Some(secret_id),
            mount: auth_mount,
        },
        _ => return Err(incomplete()),
    };
    auth.validate(true)?;
    let now = time::OffsetDateTime::UNIX_EPOCH;
    Ok(Some(SecretBackend {
        id: SecretBackendId::from_uuid(uuid::Uuid::nil()),
        name: "vault".into(),
        backend_type: SecretBackendType::Vault,
        address,
        namespace,
        auth,
        ca_cert_pem: None,
        tls_skip_verify: false,
        allowed_paths: Vec::new(),
        created_at: now,
        updated_at: now,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;
    use russh::keys::ssh_key::certificate::Builder;
    use std::time::UNIX_EPOCH;

    fn now_secs() -> u64 {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs()
    }

    fn make_cert(
        ca: &PrivateKey,
        subject: &PublicKey,
        principal: &str,
        key_id: &str,
        valid_after: u64,
        valid_before: u64,
        critical: &[(&str, &str)],
    ) -> Certificate {
        let mut builder = Builder::new_with_random_nonce(
            &mut UnwrapErr(getrandom::SysRng),
            subject,
            valid_after,
            valid_before,
        )
        .unwrap();
        builder.cert_type(CertType::User).unwrap();
        builder.key_id(key_id).unwrap();
        if !principal.is_empty() {
            builder.valid_principal(principal).unwrap();
        }
        for (k, v) in critical {
            builder.critical_option(*k, *v).unwrap();
        }
        builder.sign(ca).unwrap()
    }

    #[test]
    fn ssh_key_id_encodes_colons_and_percents_without_collision() {
        let a = build_ssh_key_id(Some("root:admin"), "sess-1");
        let b = build_ssh_key_id(Some("root%3Aadmin"), "sess-1");
        assert_eq!(a, "veilway:root%3Aadmin:sess-1");
        assert_ne!(a, b);
    }

    #[test]
    fn ssh_certificate_verifier_enforces_all_warpgate_invariants() {
        let ca = PrivateKey::random(&mut UnwrapErr(getrandom::SysRng), Algorithm::Ed25519).unwrap();
        let other_ca =
            PrivateKey::random(&mut UnwrapErr(getrandom::SysRng), Algorithm::Ed25519).unwrap();
        let subject =
            PrivateKey::random(&mut UnwrapErr(getrandom::SysRng), Algorithm::Ed25519).unwrap();
        let other_subject =
            PrivateKey::random(&mut UnwrapErr(getrandom::SysRng), Algorithm::Ed25519).unwrap();
        let now = now_secs();
        let key_id = "veilway:alice:0195";

        let valid = make_cert(
            &ca,
            subject.public_key(),
            "deploy",
            key_id,
            now - 30,
            now + 300,
            &[],
        );
        let ca_fp = ca.public_key().fingerprint(HashAlg::Sha256).to_string();
        assert_eq!(
            verify_issued_ssh_certificate(
                &valid,
                subject.public_key(),
                "deploy",
                key_id,
                Some(&ca_fp)
            )
            .unwrap(),
            ca_fp
        );

        // Wrong pinned CA fails.
        let wrong_pin = other_ca
            .public_key()
            .fingerprint(HashAlg::Sha256)
            .to_string();
        assert!(
            verify_issued_ssh_certificate(
                &valid,
                subject.public_key(),
                "deploy",
                key_id,
                Some(&wrong_pin)
            )
            .is_err()
        );

        // Wrong key ID, wrong subject key, wrong principal.
        assert!(
            verify_issued_ssh_certificate(&valid, subject.public_key(), "deploy", "other", None)
                .unwrap_err()
                .contains("key ID")
        );
        assert!(
            verify_issued_ssh_certificate(
                &valid,
                other_subject.public_key(),
                "deploy",
                key_id,
                None
            )
            .unwrap_err()
            .contains("signed a key other")
        );
        assert!(
            verify_issued_ssh_certificate(&valid, subject.public_key(), "root", key_id, None)
                .unwrap_err()
                .contains("target account")
        );

        // Never-expiring sentinel, expired, >24h lifetime, and force-command are all rejected.
        let forever = make_cert(
            &ca,
            subject.public_key(),
            "deploy",
            key_id,
            now - 30,
            u64::MAX,
            &[],
        );
        assert!(
            verify_issued_ssh_certificate(&forever, subject.public_key(), "deploy", key_id, None)
                .unwrap_err()
                .contains("never expires")
        );

        let expired = make_cert(
            &ca,
            subject.public_key(),
            "deploy",
            key_id,
            now - 600,
            now - 60,
            &[],
        );
        assert!(
            verify_issued_ssh_certificate(&expired, subject.public_key(), "deploy", key_id, None)
                .unwrap_err()
                .contains("already expired")
        );

        let too_long = make_cert(
            &ca,
            subject.public_key(),
            "deploy",
            key_id,
            now - 30,
            now + 26 * 3600,
            &[],
        );
        assert!(
            verify_issued_ssh_certificate(&too_long, subject.public_key(), "deploy", key_id, None)
                .unwrap_err()
                .contains("24-hour")
        );

        let forced = make_cert(
            &ca,
            subject.public_key(),
            "deploy",
            key_id,
            now - 30,
            now + 300,
            &[("force-command", "/bin/sh")],
        );
        assert!(
            verify_issued_ssh_certificate(&forced, subject.public_key(), "deploy", key_id, None)
                .unwrap_err()
                .contains("force-command")
        );
    }
}
