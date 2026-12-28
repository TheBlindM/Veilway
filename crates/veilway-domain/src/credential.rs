//! Credential domain models and validation rules.
//!
//! Credentials represent reusable identity materials (passwords, keypairs, tokens, certificates)
//! scoped to a workspace. Secret materials in memory are held in `CredentialData`, while
//! persisted records and public representations use `Credential` and `CredentialSummary`.

use crate::{
    DomainError,
    ids::{CredentialId, WorkspaceId},
};
use serde::{Deserialize, Serialize};
use time::OffsetDateTime;
use zeroize::Zeroizing;

/// The protocol-agnostic kind of a credential.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CredentialKind {
    Password,
    Keypair,
    Token,
    AccessKey,
    Totp,
    Certificate,
    SshCa,
}

impl std::fmt::Display for CredentialKind {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Password => write!(f, "password"),
            Self::Keypair => write!(f, "keypair"),
            Self::Token => write!(f, "token"),
            Self::AccessKey => write!(f, "access_key"),
            Self::Totp => write!(f, "totp"),
            Self::Certificate => write!(f, "certificate"),
            Self::SshCa => write!(f, "ssh_ca"),
        }
    }
}

fn default_ssh_ca_mount() -> String {
    "ssh".into()
}

fn default_totp_algorithm() -> String {
    "SHA1".into()
}

fn default_totp_digits() -> u32 {
    6
}

fn default_totp_period() -> u32 {
    30
}

/// In-memory cleartext data for a credential when creating, updating, or revealing.
/// Never serialized to plain logs or returned to untrusted callers.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case", deny_unknown_fields)]
pub enum CredentialData {
    Password {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        username: Option<String>,
        password: String,
    },
    Keypair {
        private_key: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        passphrase: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        public_key: Option<String>,
    },
    Token {
        secret: String,
    },
    /// JumpServer API signature material. Keep both fields in the encrypted payload.
    AccessKey {
        id: String,
        secret: String,
    },
    /// An upstream authenticator. Never used to verify Veilway sign-ins.
    Totp {
        secret: String,
        #[serde(default = "default_totp_algorithm")]
        algorithm: String,
        #[serde(default = "default_totp_digits")]
        digits: u32,
        #[serde(default = "default_totp_period")]
        period: u32,
    },
    Certificate {
        client_cert: String,
        private_key: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        ca_cert: Option<String>,
    },
    SshCa {
        backend: String,
        #[serde(default = "default_ssh_ca_mount")]
        mount: String,
        role: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        ca_key_sha256: Option<String>,
    },
}

impl std::fmt::Debug for CredentialData {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CredentialData")
            .field("kind", &self.kind())
            .field("data", &"[REDACTED]")
            .finish()
    }
}

impl CredentialData {
    pub fn kind(&self) -> CredentialKind {
        match self {
            Self::Password { .. } => CredentialKind::Password,
            Self::Keypair { .. } => CredentialKind::Keypair,
            Self::Token { .. } => CredentialKind::Token,
            Self::AccessKey { .. } => CredentialKind::AccessKey,
            Self::Totp { .. } => CredentialKind::Totp,
            Self::Certificate { .. } => CredentialKind::Certificate,
            Self::SshCa { .. } => CredentialKind::SshCa,
        }
    }

    /// Names of `SecretBackend` instances referenced either via `SshCa` or `secret://` fields.
    pub fn referenced_secret_backends(&self) -> Vec<String> {
        let mut backends = Vec::new();
        let mut push_ref = |value: &str| {
            if crate::SecretRef::is_scheme_candidate(value)
                && let Ok(parsed) = crate::SecretRef::parse(value.trim())
                && !backends.contains(&parsed.backend)
            {
                backends.push(parsed.backend);
            }
        };
        match self {
            Self::Password { password, .. } => push_ref(password),
            Self::Keypair {
                private_key,
                passphrase,
                ..
            } => {
                push_ref(private_key);
                if let Some(p) = passphrase {
                    push_ref(p);
                }
            }
            Self::Token { secret } | Self::AccessKey { secret, .. } => push_ref(secret),
            Self::Totp { .. } => {}
            Self::Certificate {
                client_cert,
                private_key,
                ca_cert,
            } => {
                push_ref(client_cert);
                push_ref(private_key);
                if let Some(ca) = ca_cert {
                    push_ref(ca);
                }
            }
            Self::SshCa { backend, .. } => {
                if !backends.contains(backend) {
                    backends.push(backend.clone());
                }
            }
        }
        backends
    }

    pub fn validate(&self) -> Result<(), DomainError> {
        if serde_json::to_vec(self)
            .map_err(|_| DomainError::internal())?
            .len()
            > 128 * 1024
        {
            return Err(DomainError::validation(
                "credential material exceeds 128 KiB",
            ));
        }
        let check_ref_syntax = |value: &str| -> Result<(), DomainError> {
            if crate::SecretRef::is_scheme_candidate(value) {
                crate::SecretRef::parse(value.trim())?;
            }
            Ok(())
        };
        match self {
            Self::Password { username, password } => {
                if password.is_empty() {
                    return Err(DomainError::validation("password must not be empty"));
                }
                check_ref_syntax(password)?;
                if let Some(user) = username
                    && user.len() > 128
                {
                    return Err(DomainError::validation(
                        "credential username must not exceed 128 characters",
                    ));
                }
            }
            Self::Keypair {
                private_key,
                passphrase,
                public_key,
            } => {
                if private_key.trim().is_empty() {
                    return Err(DomainError::validation("private key must not be empty"));
                }
                check_ref_syntax(private_key)?;
                if looks_like_openssh_public_key(private_key) {
                    return Err(DomainError::validation(
                        "SSH public key was provided instead of a private key",
                    ));
                }
                if let Some(p) = passphrase {
                    if p.len() > 512 {
                        return Err(DomainError::validation(
                            "passphrase must not exceed 512 characters",
                        ));
                    }
                    check_ref_syntax(p)?;
                }
                if let Some(pub_k) = public_key
                    && pub_k.len() > 8192
                {
                    return Err(DomainError::validation(
                        "public key must not exceed 8192 characters",
                    ));
                }
            }
            Self::Token { secret } => {
                if secret.trim().is_empty() {
                    return Err(DomainError::validation("token secret must not be empty"));
                }
                check_ref_syntax(secret)?;
            }
            Self::AccessKey { id, secret } => {
                if crate::SecretRef::is_scheme_candidate(secret) {
                    validate_access_key_id(id)?;
                    crate::SecretRef::parse(secret)?;
                } else {
                    validate_access_key(id, secret)?;
                }
            }
            Self::Totp {
                secret,
                algorithm,
                digits,
                period,
            } => {
                decode_totp_credential(secret, algorithm, *digits, *period)?;
            }
            Self::Certificate {
                client_cert,
                private_key,
                ca_cert,
            } => {
                if client_cert.trim().is_empty() {
                    return Err(DomainError::validation(
                        "client certificate must not be empty",
                    ));
                }
                check_ref_syntax(client_cert)?;
                if private_key.trim().is_empty() {
                    return Err(DomainError::validation(
                        "certificate private key must not be empty",
                    ));
                }
                check_ref_syntax(private_key)?;
                if let Some(ca) = ca_cert {
                    if ca.trim().is_empty() {
                        return Err(DomainError::validation(
                            "CA certificate if provided must not be empty",
                        ));
                    }
                    check_ref_syntax(ca)?;
                }
            }
            Self::SshCa {
                backend,
                mount,
                role,
                ca_key_sha256,
            } => {
                crate::validate_secret_backend_name(backend)?;
                crate::validate_ssh_ca_segment("SSH CA mount", mount)?;
                crate::validate_ssh_ca_segment("SSH CA role", role)?;
                if let Some(pin) = ca_key_sha256.as_deref().filter(|s| !s.trim().is_empty()) {
                    crate::validate_host_key_pin(pin)?;
                }
            }
        }
        Ok(())
    }
}

/// Accept grouped or padded Base32. Reject ambiguous characters, truncated
/// keys and nonzero trailing bits before saving or using the authenticator.
pub fn decode_totp_credential(
    secret: &str,
    algorithm: &str,
    digits: u32,
    period: u32,
) -> Result<Zeroizing<Vec<u8>>, DomainError> {
    if !matches!(algorithm, "SHA1" | "SHA256" | "SHA512")
        || !matches!(digits, 6 | 8)
        || !(15..=120).contains(&period)
    {
        return Err(DomainError::validation("Invalid TOTP parameters"));
    }
    let invalid = || DomainError::validation("Invalid TOTP secret");
    if secret.len() > 512 {
        return Err(invalid());
    }
    let input = Zeroizing::new(
        secret
            .bytes()
            .filter(|b| !b.is_ascii_whitespace())
            .map(|b| b.to_ascii_uppercase())
            .collect::<Vec<_>>(),
    );
    let encoding = if input.ends_with(b"=") {
        data_encoding::BASE32
    } else {
        data_encoding::BASE32_NOPAD
    };
    let key = Zeroizing::new(encoding.decode(&input).map_err(|_| invalid())?);
    if !(10..=128).contains(&key.len()) {
        return Err(invalid());
    }
    Ok(key)
}

fn validate_access_key_id(id: &str) -> Result<(), DomainError> {
    // JumpServer v4.10.16 apps/authentication/models/access_key.py uses a UUID.
    if id.len() != 36 || !uuid::Uuid::parse_str(id).is_ok_and(|key| !key.is_nil()) {
        return Err(DomainError::validation("Invalid JumpServer access key ID"));
    }
    Ok(())
}

/// Validate the actual signing material, after resolving any Vault reference.
pub fn validate_access_key(id: &str, secret: &str) -> Result<(), DomainError> {
    validate_access_key_id(id)?;
    if secret.is_empty()
        || secret.len() > 4096
        || !secret.bytes().all(|b| b.is_ascii_graphic())
        || crate::SecretRef::is_scheme_candidate(secret)
    {
        return Err(DomainError::validation(
            "Invalid JumpServer access key secret",
        ));
    }
    Ok(())
}

/// Recognize a single OpenSSH public key line without parsing private material.
pub fn looks_like_openssh_public_key(material: &str) -> bool {
    let material = material.trim();
    if material.contains(['\n', '\r']) {
        return false;
    }
    let Some((algorithm, _)) = material.split_once(char::is_whitespace) else {
        return false;
    };
    matches!(algorithm, "ssh-ed25519" | "ssh-rsa")
        || ["ecdsa-sha2-", "sk-ssh-", "sk-ecdsa-"]
            .iter()
            .any(|prefix| algorithm.starts_with(prefix))
}

/// A workspace-scoped credential entity.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Credential {
    pub id: CredentialId,
    pub workspace_id: WorkspaceId,
    pub name: String,
    pub kind: CredentialKind,
    /// Disabled credentials stay bound to their applications but may not be
    /// used for a new authentication. They are never silently deleted.
    #[serde(default = "default_enabled")]
    pub enabled: bool,
    pub description: Option<String>,
    pub created_by: String,
    pub created_at: OffsetDateTime,
    pub updated_at: OffsetDateTime,
}

fn default_enabled() -> bool {
    true
}

impl Credential {
    pub fn validate(&self) -> Result<(), DomainError> {
        validate_credential_name(&self.name)?;
        if let Some(desc) = &self.description
            && desc.len() > 256
        {
            return Err(DomainError::validation(
                "credential description must not exceed 256 characters",
            ));
        }
        Ok(())
    }
}

/// Validates that a credential name is non-empty, bounded, and contains no control characters.
pub fn validate_credential_name(name: &str) -> Result<(), DomainError> {
    let trimmed = name.trim();
    if trimmed.is_empty() || name.len() > 80 {
        return Err(DomainError::validation(
            "credential name must be between 1 and 80 characters",
        ));
    }
    if name.chars().any(|c| c.is_control()) {
        return Err(DomainError::validation(
            "credential name must not contain control characters",
        ));
    }
    Ok(())
}

/// Public safe summary of a credential without secret materials.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CredentialSummary {
    pub material_owner_id: Option<crate::UserId>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bound_application_id: Option<crate::ConnectorId>,
    pub id: CredentialId,
    pub workspace_id: WorkspaceId,
    pub name: String,
    pub kind: CredentialKind,
    pub description: Option<String>,
    /// New authentication attempts with a disabled credential are rejected;
    /// existing bindings and references are retained.
    pub enabled: bool,
    pub referenced_count: usize,
    pub created_by: String,
    pub created_at: OffsetDateTime,
    pub updated_at: OffsetDateTime,
}

/// One application that currently binds a credential. Only safe metadata is
/// included; it never contains configuration or secret material.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CredentialUsage {
    pub applications: Vec<CredentialUsageApplication>,
    /// References that are not application bindings (deploy credentials,
    /// or proxy rules). They keep the credential in use even
    /// when no application is listed.
    pub other_reference_count: usize,
    pub total_references: usize,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CredentialUsageApplication {
    pub id: crate::ConnectorId,
    pub name: String,
    pub type_id: String,
    /// Shared spaces this application is currently shared into. Empty for an
    /// application that is only used personally.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub shared_spaces: Vec<String>,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn totp_defaults_padding_normalization_and_redaction() {
        let secret = "jbsw y3dp ehpk 3pxp";
        let data: CredentialData = serde_json::from_value(serde_json::json!({
            "type": "totp", "secret": secret
        }))
        .unwrap();
        assert_eq!(data.kind().to_string(), "totp");
        assert_eq!(
            data,
            CredentialData::Totp {
                secret: secret.into(),
                algorithm: "SHA1".into(),
                digits: 6,
                period: 30
            }
        );
        data.validate().unwrap();
        assert!(!format!("{data:?}").contains(secret));
        assert_eq!(
            decode_totp_credential(secret, "SHA1", 6, 30).unwrap(),
            decode_totp_credential("JBSWY3DPEHPK3PXP", "SHA1", 6, 30).unwrap()
        );
        assert_eq!(
            decode_totp_credential("JBSWY3DPEHPK3PXPAA======", "SHA256", 8, 60).unwrap(),
            decode_totp_credential("JBSWY3DPEHPK3PXPAA", "SHA256", 8, 60).unwrap()
        );
        for invalid in [
            "123456",
            "secret://vault/path#seed",
            "JBSWY3DPEHPK3PX!",
            "JBSWY3DPEHPK3PXP=",
            "JBSWY3DPEHPK3PXPAB",
            &"A".repeat(206),
        ] {
            let error = decode_totp_credential(invalid, "SHA1", 6, 30).unwrap_err();
            assert!(!error.message.contains(invalid));
        }
        for (algorithm, digits, period) in [
            ("MD5", 6, 30),
            ("SHA1", 7, 30),
            ("SHA1", 6, 0),
            ("SHA1", 6, 121),
        ] {
            assert!(decode_totp_credential(secret, algorithm, digits, period).is_err());
        }
    }

    #[test]
    fn access_keys_are_typed_redacted_and_validate_vault_references_separately() {
        const ID: &str = "41d1938c-52fc-4eb6-a940-1fb71103545a";
        const SECRET: &str = "access-key-secret-canary";
        const REFERENCE: &str = "secret://team/kv/jms#signing-key";
        let key = |id: &str, secret: &str| CredentialData::AccessKey {
            id: id.into(),
            secret: secret.into(),
        };
        let data = key(ID, SECRET);
        assert_eq!(data.kind(), CredentialKind::AccessKey);
        assert_eq!(data.kind().to_string(), "access_key");
        data.validate().unwrap();
        let encoded = serde_json::to_value(&data).unwrap();
        assert_eq!(encoded["type"], "access_key");
        assert_eq!(
            serde_json::from_value::<CredentialData>(encoded).unwrap(),
            data
        );
        for text in [ID, SECRET] {
            assert!(!format!("{data:?}").contains(text));
        }
        for id in [
            "",
            "invalid",
            "00000000-0000-0000-0000-000000000000",
            "41d1938c52fc4eb6a9401fb71103545a",
        ] {
            assert!(key(id, SECRET).validate().is_err());
        }
        for secret in [
            "",
            " ",
            "secret with spaces",
            "foo\n",
            "secret://bad",
            &"x".repeat(4097),
        ] {
            assert!(key(ID, secret).validate().is_err());
        }
        let dynamic = key(ID, REFERENCE);
        dynamic.validate().unwrap();
        assert_eq!(dynamic.referenced_secret_backends(), ["team"]);
        assert!(validate_access_key(ID, REFERENCE).is_err());
        assert!(validate_access_key(ID, SECRET).is_ok());
    }

    #[test]
    fn credential_name_validation() {
        assert!(validate_credential_name("valid-name_123").is_ok());
        assert!(validate_credential_name("   ").is_err());
        assert!(validate_credential_name(&"a".repeat(81)).is_err());
        assert!(validate_credential_name("has\nnewline").is_err());
    }

    #[test]
    fn credential_data_validation() {
        let pass = CredentialData::Password {
            username: Some("admin".into()),
            password: "secret".into(),
        };
        assert_eq!(pass.kind(), CredentialKind::Password);
        assert!(pass.validate().is_ok());

        let empty_pass = CredentialData::Password {
            username: None,
            password: "".into(),
        };
        assert!(empty_pass.validate().is_err());

        let keypair = CredentialData::Keypair {
            private_key: "-----BEGIN OPENSSH PRIVATE KEY-----\n...".into(),
            passphrase: None,
            public_key: Some("ssh-ed25519 AAAAC3...".into()),
        };
        assert_eq!(keypair.kind(), CredentialKind::Keypair);
        assert!(keypair.validate().is_ok());

        let empty_key = CredentialData::Keypair {
            private_key: "   ".into(),
            passphrase: None,
            public_key: None,
        };
        assert!(empty_key.validate().is_err());

        let token = CredentialData::Token {
            secret: "api-token-xyz".into(),
        };
        assert_eq!(token.kind(), CredentialKind::Token);
        assert!(token.validate().is_ok());

        let cert = CredentialData::Certificate {
            client_cert: "-----BEGIN CERTIFICATE-----\n...".into(),
            private_key: "-----BEGIN PRIVATE KEY-----\n...".into(),
            ca_cert: None,
        };
        assert_eq!(cert.kind(), CredentialKind::Certificate);
        assert!(cert.validate().is_ok());
    }

    #[test]
    fn keypair_rejects_a_public_key_in_the_private_key_field() {
        let keypair = CredentialData::Keypair {
            private_key: "  ssh-ed25519 AAAAC3... fixture".into(),
            passphrase: None,
            public_key: None,
        };
        assert_eq!(
            keypair.validate().unwrap_err().message,
            "SSH public key was provided instead of a private key"
        );
        let key_with_public_prefix = CredentialData::Keypair {
            private_key: "ssh-ed25519 AAAAC3... fixture\n-----BEGIN OPENSSH PRIVATE KEY-----\n..."
                .into(),
            passphrase: None,
            public_key: None,
        };
        assert!(key_with_public_prefix.validate().is_ok());
    }

    #[test]
    fn credential_data_serde_roundtrip() {
        let pass = CredentialData::Password {
            username: Some("user".into()),
            password: "pwd".into(),
        };
        let json = serde_json::to_string(&pass).unwrap();
        let decoded: CredentialData = serde_json::from_str(&json).unwrap();
        assert_eq!(pass, decoded);
    }
}
