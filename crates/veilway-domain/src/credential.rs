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

/// The protocol-agnostic kind of a credential.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CredentialKind {
    Password,
    Keypair,
    Token,
    Totp,
    Certificate,
    SshCa,
    AccessKey,
}

impl std::fmt::Display for CredentialKind {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Password => write!(f, "password"),
            Self::Keypair => write!(f, "keypair"),
            Self::Token => write!(f, "token"),
            Self::Totp => write!(f, "totp"),
            Self::Certificate => write!(f, "certificate"),
            Self::SshCa => write!(f, "ssh_ca"),
            Self::AccessKey => write!(f, "access_key"),
        }
    }
}

impl std::str::FromStr for CredentialKind {
    type Err = DomainError;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        match value {
            "password" => Ok(Self::Password),
            "keypair" => Ok(Self::Keypair),
            "token" => Ok(Self::Token),
            "totp" => Ok(Self::Totp),
            "certificate" => Ok(Self::Certificate),
            "ssh_ca" => Ok(Self::SshCa),
            "access_key" => Ok(Self::AccessKey),
            _ => Err(DomainError::validation("unsupported credential kind")),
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
    #[serde(rename = "access_key")]
    AccessKey {
        access_key_id: String,
        secret_access_key: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        session_token: Option<String>,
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
            Self::Totp { .. } => CredentialKind::Totp,
            Self::Certificate { .. } => CredentialKind::Certificate,
            Self::SshCa { .. } => CredentialKind::SshCa,
            Self::AccessKey { .. } => CredentialKind::AccessKey,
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
            Self::Token { secret } => push_ref(secret),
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
            Self::AccessKey {
                access_key_id,
                secret_access_key,
                session_token,
            } => {
                push_ref(access_key_id);
                push_ref(secret_access_key);
                if let Some(token) = session_token {
                    push_ref(token);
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
            Self::AccessKey {
                access_key_id,
                secret_access_key,
                session_token,
            } => {
                let trimmed_id = access_key_id.trim();
                if trimmed_id.is_empty()
                    || trimmed_id.chars().count() > 256
                    || access_key_id.chars().any(char::is_control)
                {
                    return Err(DomainError::validation(
                        "access_key_id must be between 1 and 256 characters without control characters",
                    ));
                }
                check_ref_syntax(access_key_id)?;
                let trimmed_secret = secret_access_key.trim();
                if trimmed_secret.is_empty()
                    || trimmed_secret.chars().count() > 4096
                    || secret_access_key.chars().any(char::is_control)
                {
                    return Err(DomainError::validation(
                        "secret_access_key must be between 1 and 4096 characters without control characters",
                    ));
                }
                check_ref_syntax(secret_access_key)?;
                if let Some(token) = session_token {
                    let trimmed_token = token.trim();
                    if trimmed_token.is_empty()
                        || trimmed_token.chars().count() > 16384
                        || token.chars().any(char::is_control)
                    {
                        return Err(DomainError::validation(
                            "session_token must be between 1 and 16384 characters without control characters",
                        ));
                    }
                    check_ref_syntax(token)?;
                }
            }
        }
        Ok(())
    }
}

/// Validate and Base32-decode a TOTP setup key and RFC 6238 parameters (`ADR-0032`).
pub fn decode_totp_credential(
    secret: &str,
    algorithm: &str,
    digits: u32,
    period: u32,
) -> Result<Vec<u8>, DomainError> {
    if !matches!(algorithm, "SHA1" | "SHA256" | "SHA512") {
        return Err(DomainError::validation(
            "TOTP algorithm must be SHA1, SHA256, or SHA512",
        ));
    }
    if !(6..=8).contains(&digits) {
        return Err(DomainError::validation("TOTP digits must be 6, 7, or 8"));
    }
    if !(15..=120).contains(&period) {
        return Err(DomainError::validation(
            "TOTP period must be between 15 and 120 seconds",
        ));
    }
    if secret.len() > 512
        || secret.bytes().any(|b| {
            !matches!(
                b,
                b'A'..=b'Z' | b'a'..=b'z' | b'2'..=b'7' | b'=' | b' ' | b'\t' | b'\r' | b'\n'
            )
        })
    {
        return Err(DomainError::validation("TOTP secret must be valid Base32"));
    }
    let normalized: Vec<u8> = secret
        .bytes()
        .filter(|b| !b.is_ascii_whitespace() && *b != b'-')
        .map(|b| b.to_ascii_uppercase())
        .collect();
    let unpadded_len = normalized
        .iter()
        .rposition(|&b| b != b'=')
        .map_or(0, |idx| idx + 1);
    let unpadded = &normalized[..unpadded_len];
    if !(16..=205).contains(&unpadded.len()) || unpadded.contains(&b'=') {
        return Err(DomainError::validation(
            "TOTP secret must contain between 16 and 205 Base32 characters",
        ));
    }
    if normalized.len() != unpadded.len() && normalized.len() != unpadded.len().div_ceil(8) * 8 {
        return Err(DomainError::validation(
            "TOTP secret has invalid Base32 padding",
        ));
    }
    let map_sym = |b: u8| -> Result<u8, DomainError> {
        match b {
            b'A'..=b'Z' => Ok(b - b'A'),
            b'2'..=b'7' => Ok(b - b'2' + 26),
            _ => Err(DomainError::validation("TOTP secret must be valid Base32")),
        }
    };
    let unused = (unpadded.len() * 5) % 8;
    let last_val = map_sym(*unpadded.last().expect("len >= 16"))?;
    if unused > 4 || (unused > 0 && (last_val & ((1 << unused) - 1)) != 0) {
        return Err(DomainError::validation(
            "TOTP secret has invalid trailing Base32 bits",
        ));
    }
    let mut out = Vec::with_capacity(unpadded.len() * 5 / 8);
    let mut buffer = 0u16;
    let mut bits = 0u32;
    for &sym in unpadded {
        let val = map_sym(sym)?;
        buffer = (buffer << 5) | u16::from(val);
        bits += 5;
        if bits >= 8 {
            bits -= 8;
            out.push(((buffer >> bits) & 0xff) as u8);
        }
    }
    Ok(out)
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

        let ak = CredentialData::AccessKey {
            access_key_id: "81ffe42f-3485-433b-a799-ad66133b0a20".into(),
            secret_access_key: "secret://vault/kv/jms#secret".into(),
            session_token: None,
        };
        assert_eq!(ak.kind(), CredentialKind::AccessKey);
        assert_eq!(ak.kind().to_string(), "access_key");
        assert_eq!(
            "access_key".parse::<CredentialKind>().unwrap(),
            CredentialKind::AccessKey
        );
        assert!(ak.validate().is_ok());
        assert_eq!(ak.referenced_secret_backends(), vec!["vault".to_string()]);
        let ak_json = serde_json::to_string(&ak).unwrap();
        assert!(ak_json.contains(r#""type":"access_key""#));
        assert!(!ak_json.contains("session_token"));
        let ak_decoded: CredentialData = serde_json::from_str(&ak_json).unwrap();
        assert_eq!(ak, ak_decoded);

        // Legacy access_key JSON without session_token continues to deserialize cleanly.
        let legacy_ak: CredentialData = serde_json::from_str(
            r#"{"type":"access_key","access_key_id":"AKID","secret_access_key":"SK"}"#,
        )
        .unwrap();
        assert!(matches!(
            legacy_ak,
            CredentialData::AccessKey {
                session_token: None,
                ..
            }
        ));

        let sts_ak = CredentialData::AccessKey {
            access_key_id: "ASIA123456".into(),
            secret_access_key: "secret://vault/kv/aws#sk".into(),
            session_token: Some("secret://vault-sts/kv/aws#session_token".into()),
        };
        assert!(sts_ak.validate().is_ok());
        assert_eq!(
            sts_ak.referenced_secret_backends(),
            vec!["vault".to_string(), "vault-sts".to_string()]
        );

        let max_sts_ak = CredentialData::AccessKey {
            access_key_id: "ASIA123456".into(),
            secret_access_key: "secret".into(),
            session_token: Some("t".repeat(16_384)),
        };
        assert!(max_sts_ak.validate().is_ok());

        for invalid in [
            CredentialData::AccessKey {
                access_key_id: "   ".into(),
                secret_access_key: "secret".into(),
                session_token: None,
            },
            CredentialData::AccessKey {
                access_key_id: "a".repeat(257),
                secret_access_key: "secret".into(),
                session_token: None,
            },
            CredentialData::AccessKey {
                access_key_id: "has\nnewline".into(),
                secret_access_key: "secret".into(),
                session_token: None,
            },
            CredentialData::AccessKey {
                access_key_id: "valid-id".into(),
                secret_access_key: "   ".into(),
                session_token: None,
            },
            CredentialData::AccessKey {
                access_key_id: "valid-id".into(),
                secret_access_key: "s".repeat(4097),
                session_token: None,
            },
            CredentialData::AccessKey {
                access_key_id: "valid-id".into(),
                secret_access_key: "secret".into(),
                session_token: Some("   ".into()),
            },
            CredentialData::AccessKey {
                access_key_id: "valid-id".into(),
                secret_access_key: "secret".into(),
                session_token: Some("has\rcontrol".into()),
            },
            CredentialData::AccessKey {
                access_key_id: "valid-id".into(),
                secret_access_key: "secret".into(),
                session_token: Some("t".repeat(16_385)),
            },
        ] {
            assert!(invalid.validate().is_err());
        }
    }
}
