//! External secret backend (Vault / OpenBao) domain models and `secret://` references.
//!
//! Adapted from Warpgate's `SecretBackend`, `SecretRef`, and whole-segment `allowed_paths`
//! boundaries so Veilway can resolve secrets on demand and request short-lived SSH user
//! certificates without storing upstream passwords or private keys in SQLite.

use crate::{DomainError, ids::SecretBackendId};
use serde::{Deserialize, Serialize};
use std::{fmt, str::FromStr};
use time::OffsetDateTime;

pub const SECRET_REFERENCE_SCHEME: &str = "secret://";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SecretBackendType {
    Vault,
    #[serde(rename = "openbao", alias = "open_bao")]
    OpenBao,
}

impl SecretBackendType {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Vault => "vault",
            Self::OpenBao => "openbao",
        }
    }
}

impl fmt::Display for SecretBackendType {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for SecretBackendType {
    type Err = DomainError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "vault" => Ok(Self::Vault),
            "openbao" => Ok(Self::OpenBao),
            _ => Err(DomainError::validation(
                "secret backend type must be vault or openbao",
            )),
        }
    }
}

/// Authentication configuration for a Vault / OpenBao backend.
/// Secret fields (`token`, `secret_id`) are omitted in API responses and optional on update
/// so operators can edit allowed paths or URLs without re-entering stored tokens.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "method", rename_all = "snake_case", deny_unknown_fields)]
pub enum VaultAuthConfig {
    Token {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        token: Option<String>,
    },
    Approle {
        role_id: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        secret_id: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        mount: Option<String>,
    },
    Kubernetes {
        role: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        mount: Option<String>,
    },
}

impl fmt::Debug for VaultAuthConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Token { .. } => f
                .debug_struct("VaultAuthConfig::Token")
                .field("token", &"[REDACTED]")
                .finish(),
            Self::Approle { role_id, mount, .. } => f
                .debug_struct("VaultAuthConfig::Approle")
                .field("role_id", role_id)
                .field("mount", mount)
                .field("secret_id", &"[REDACTED]")
                .finish(),
            Self::Kubernetes { role, mount } => f
                .debug_struct("VaultAuthConfig::Kubernetes")
                .field("role", role)
                .field("mount", mount)
                .finish(),
        }
    }
}

impl VaultAuthConfig {
    pub fn method_name(&self) -> &'static str {
        match self {
            Self::Token { .. } => "token",
            Self::Approle { .. } => "approle",
            Self::Kubernetes { .. } => "kubernetes",
        }
    }

    pub fn redacted(&self) -> Self {
        match self {
            Self::Token { .. } => Self::Token { token: None },
            Self::Approle { role_id, mount, .. } => Self::Approle {
                role_id: role_id.clone(),
                secret_id: None,
                mount: mount.clone(),
            },
            Self::Kubernetes { role, mount } => Self::Kubernetes {
                role: role.clone(),
                mount: mount.clone(),
            },
        }
    }

    pub fn secret_material(&self) -> Option<&str> {
        match self {
            Self::Token { token } => token.as_deref().filter(|s| !s.is_empty()),
            Self::Approle { secret_id, .. } => secret_id.as_deref().filter(|s| !s.is_empty()),
            Self::Kubernetes { .. } => None,
        }
    }

    pub fn with_secret_material(&self, secret: Option<String>) -> Self {
        match self {
            Self::Token { .. } => Self::Token { token: secret },
            Self::Approle { role_id, mount, .. } => Self::Approle {
                role_id: role_id.clone(),
                secret_id: secret,
                mount: mount.clone(),
            },
            Self::Kubernetes { role, mount } => Self::Kubernetes {
                role: role.clone(),
                mount: mount.clone(),
            },
        }
    }

    pub fn validate(&self, require_secret: bool) -> Result<(), DomainError> {
        match self {
            Self::Token { token } => {
                let value = token.as_deref().filter(|s| !s.trim().is_empty());
                if require_secret && value.is_none() {
                    return Err(DomainError::validation("Vault token is required"));
                }
                if let Some(t) = value
                    && (t.len() > 4096 || t.chars().any(char::is_control))
                {
                    return Err(DomainError::validation("Vault token is invalid"));
                }
            }
            Self::Approle {
                role_id,
                secret_id,
                mount,
            } => {
                if role_id.trim().is_empty()
                    || role_id.len() > 255
                    || role_id.chars().any(char::is_control)
                {
                    return Err(DomainError::validation("AppRole role_id is invalid"));
                }
                let value = secret_id.as_deref().filter(|s| !s.trim().is_empty());
                if require_secret && value.is_none() {
                    return Err(DomainError::validation("AppRole secret_id is required"));
                }
                if let Some(s) = value
                    && (s.len() > 4096 || s.chars().any(char::is_control))
                {
                    return Err(DomainError::validation("AppRole secret_id is invalid"));
                }
                if let Some(m) = mount {
                    validate_ssh_ca_segment("AppRole mount", m)?;
                }
            }
            Self::Kubernetes { role, mount } => {
                validate_ssh_ca_segment("Kubernetes role", role)?;
                if let Some(m) = mount {
                    validate_ssh_ca_segment("Kubernetes mount", m)?;
                }
            }
        }
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SecretBackend {
    pub id: SecretBackendId,
    pub name: String,
    pub backend_type: SecretBackendType,
    pub address: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub namespace: Option<String>,
    pub auth: VaultAuthConfig,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ca_cert_pem: Option<String>,
    #[serde(default)]
    pub tls_skip_verify: bool,
    #[serde(default)]
    pub allowed_paths: Vec<String>,
    #[serde(with = "time::serde::rfc3339")]
    pub created_at: OffsetDateTime,
    #[serde(with = "time::serde::rfc3339")]
    pub updated_at: OffsetDateTime,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SecretBackendSummary {
    pub id: SecretBackendId,
    pub name: String,
    pub backend_type: SecretBackendType,
}

impl SecretBackend {
    pub fn summary(&self) -> SecretBackendSummary {
        SecretBackendSummary {
            id: self.id,
            name: self.name.clone(),
            backend_type: self.backend_type,
        }
    }

    pub fn redacted(&self) -> Self {
        let mut copy = self.clone();
        copy.auth = self.auth.redacted();
        copy
    }

    pub fn validate(
        &self,
        require_secret: bool,
        allow_insecure_http: bool,
    ) -> Result<(), DomainError> {
        validate_secret_backend_name(&self.name)?;
        validate_backend_address(&self.address, allow_insecure_http || self.tls_skip_verify)?;
        if let Some(ns) = &self.namespace
            && (ns.trim().is_empty()
                || ns.len() > 255
                || ns.chars().any(char::is_control)
                || ns.starts_with('/')
                || ns.ends_with('/'))
        {
            return Err(DomainError::validation("Vault namespace is invalid"));
        }
        if let Some(ca) = &self.ca_cert_pem
            && (ca.trim().is_empty() || ca.len() > 16_384)
        {
            return Err(DomainError::validation(
                "Secret backend CA certificate must be 1..16384 bytes",
            ));
        }
        if self.allowed_paths.len() > 256 {
            return Err(DomainError::validation(
                "allowed_paths may contain at most 256 prefixes",
            ));
        }
        for prefix in &self.allowed_paths {
            validate_allowed_path_prefix(prefix)?;
        }
        self.auth.validate(require_secret)?;
        Ok(())
    }

    pub fn path_allowed(&self, path: &str) -> bool {
        path_allowed(&self.allowed_paths, path)
    }
}

/// Whole-segment prefix check: `secret/app` covers `secret/app` and `secret/app/db`,
/// never `secret/apple`. Empty `allowed` permits any path on that backend.
pub fn path_allowed(allowed: &[String], path: &str) -> bool {
    let normalized = path.trim_matches('/');
    allowed.is_empty()
        || allowed.iter().any(|prefix| {
            let prefix = prefix.trim_matches('/');
            normalized == prefix
                || normalized
                    .strip_prefix(prefix)
                    .is_some_and(|rest| rest.starts_with('/'))
        })
}

pub fn validate_secret_backend_name(name: &str) -> Result<(), DomainError> {
    if !name.is_empty()
        && name.len() <= 64
        && !name.starts_with('.')
        && !name.contains("..")
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
    {
        Ok(())
    } else {
        Err(DomainError::validation(
            "secret backend name must be 1..64 characters of [A-Za-z0-9._-]",
        ))
    }
}

pub fn validate_ssh_ca_segment(label: &str, value: &str) -> Result<(), DomainError> {
    if !value.is_empty()
        && value.len() <= 128
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'))
    {
        Ok(())
    } else {
        Err(DomainError::validation(format!(
            "{label} must be 1..128 characters of [A-Za-z0-9_-]"
        )))
    }
}

pub fn validate_allowed_path_prefix(prefix: &str) -> Result<(), DomainError> {
    let trimmed = prefix.trim_matches('/');
    if trimmed.is_empty()
        || prefix.len() > 512
        || prefix.starts_with('/')
        || prefix.contains("//")
        || trimmed.split('/').any(|seg| !is_valid_kv_segment(seg))
    {
        return Err(DomainError::validation(
            "allowed_paths entries must be relative whole-segment paths such as secret/prod or ssh/sign/deploy",
        ));
    }
    Ok(())
}

pub fn validate_backend_address(address: &str, allow_http: bool) -> Result<String, DomainError> {
    let trimmed = address.trim().trim_end_matches('/');
    if trimmed.is_empty() || trimmed.len() > 2048 || trimmed.contains('\\') {
        return Err(DomainError::validation("secret backend address is invalid"));
    }
    let parsed = url::Url::parse(trimmed)
        .map_err(|_| DomainError::validation("secret backend address is invalid"))?;
    let scheme_ok = parsed.scheme() == "https" || (allow_http && parsed.scheme() == "http");
    if !scheme_ok
        || parsed.host_str().is_none()
        || !parsed.username().is_empty()
        || parsed.password().is_some()
        || parsed.query().is_some()
        || parsed.fragment().is_some()
        || (parsed.path() != "" && parsed.path() != "/")
    {
        return Err(DomainError::validation(
            "secret backend address must be an HTTPS origin URL without path, query or credentials",
        ));
    }
    Ok(trimmed.to_owned())
}

fn is_valid_kv_segment(seg: &str) -> bool {
    !seg.is_empty()
        && seg.len() <= 128
        && seg != "."
        && seg != ".."
        && !seg
            .chars()
            .any(|c| c.is_control() || matches!(c, '\\' | '?' | '%' | '#'))
}

/// `secret://backend/mount/path#field`: points to one field of a KV-v2 record in a SecretBackend.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct SecretRef {
    pub backend: String,
    pub mount: String,
    pub path: String,
    pub field: String,
}

impl SecretRef {
    pub fn is_scheme_candidate(value: &str) -> bool {
        value.trim_start().starts_with(SECRET_REFERENCE_SCHEME)
    }

    pub fn parse(value: &str) -> Result<Self, DomainError> {
        value.parse()
    }

    pub fn kv_path(&self) -> String {
        format!("{}/{}", self.mount, self.path)
    }
}

impl fmt::Display for SecretRef {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{SECRET_REFERENCE_SCHEME}{}/{}/{}#{}",
            self.backend, self.mount, self.path, self.field
        )
    }
}

impl FromStr for SecretRef {
    type Err = DomainError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let invalid = || {
            DomainError::validation(
                "invalid secret reference: expected secret://backend/mount/path#field",
            )
        };
        if s.len() > 1024 {
            return Err(invalid());
        }
        let rest = s
            .strip_prefix(SECRET_REFERENCE_SCHEME)
            .ok_or_else(invalid)?;
        let (backend, rest) = rest.split_once('/').ok_or_else(invalid)?;
        validate_secret_backend_name(backend).map_err(|_| invalid())?;

        let (kv_path, field) = rest.split_once('#').ok_or_else(invalid)?;
        let (mount, path) = kv_path.split_once('/').ok_or_else(invalid)?;
        if !is_valid_kv_segment(mount)
            || path.is_empty()
            || !path.split('/').all(is_valid_kv_segment)
            || field.is_empty()
            || field.len() > 128
            || field.chars().any(char::is_control)
        {
            return Err(invalid());
        }

        Ok(Self {
            backend: backend.to_owned(),
            mount: mount.to_owned(),
            path: path.to_owned(),
            field: field.to_owned(),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn secret_ref_parses_and_rejects_traversal_or_ambiguous_syntax() {
        let parsed = SecretRef::parse("secret://prod-vault/kv/orders/mysql#password").unwrap();
        assert_eq!(parsed.backend, "prod-vault");
        assert_eq!(parsed.mount, "kv");
        assert_eq!(parsed.path, "orders/mysql");
        assert_eq!(parsed.field, "password");
        assert_eq!(parsed.kv_path(), "kv/orders/mysql");
        assert_eq!(
            parsed.to_string(),
            "secret://prod-vault/kv/orders/mysql#password"
        );

        for bad in [
            "secret://prod-vault/kv/../etc#password",
            "secret://prod-vault/kv/orders",
            "secret://prod-vault/kv/#password",
            "secret://prod-vault/kv#p",
            "secret://prod..vault/kv/a#p",
            "secret://prod-vault/kv/a?raw=1#password",
            "secret://prod-vault/kv/a%2f..#password",
        ] {
            assert!(SecretRef::parse(bad).is_err(), "expected {bad} to fail");
        }
    }

    #[test]
    fn whole_segment_path_allowlist_blocks_prefix_siblings() {
        let allowed = vec!["secret/app".to_owned(), "ssh/sign/deploy".to_owned()];
        assert!(path_allowed(&allowed, "secret/app"));
        assert!(path_allowed(&allowed, "secret/app/mysql"));
        assert!(!path_allowed(&allowed, "secret/apple"));
        assert!(path_allowed(&allowed, "ssh/sign/deploy"));
        assert!(!path_allowed(&allowed, "ssh/sign/deploy-admin"));
    }
}
