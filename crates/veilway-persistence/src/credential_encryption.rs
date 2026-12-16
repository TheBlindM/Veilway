//! Authenticated encryption at rest using AES-256-GCM with an in-memory keyring.
//!
//! Master keys come strictly from operator environment configuration (`VEILWAY_MASTER_KEY`
//! and optional comma-separated `VEILWAY_MASTER_KEY_OLD` for zero-downtime key rotation)
//! and are never persisted to `master.key` files on disk. Ciphertexts carry an 8-character
//! SHA-256 key fingerprint envelope and bind record-level AAD.

use aes_gcm::{
    Aes256Gcm,
    aead::{Aead, KeyInit, Payload, generic_array::GenericArray},
};
use base64::{Engine, engine::general_purpose::STANDARD};
use rand::RngCore;
use sha2::{Digest, Sha256};
use veilway_domain::{CredentialData, CredentialId, DomainError, WorkspaceId};
use zeroize::Zeroizing;

pub const MASTER_KEY_ENV: &str = "VEILWAY_MASTER_KEY";
pub const MASTER_KEY_OLD_ENV: &str = "VEILWAY_MASTER_KEY_OLD";
const TEXT_PREFIX: &str = "vwenc:v1:";
const BLOB_PREFIX: &[u8] = b"vwenc1:";
const KEY_LEN: usize = 32;
const NONCE_LEN: usize = 12;
const TAG_LEN: usize = 16;
/// Hex characters of the SHA-256 key digest carried in ciphertext envelopes.
pub const FINGERPRINT_LEN: usize = 8;

/// 32-byte master encryption key held in zeroizing memory with its short public fingerprint.
#[derive(Clone)]
pub struct MasterKey {
    key: Zeroizing<[u8; KEY_LEN]>,
    fingerprint: String,
}

impl std::fmt::Debug for MasterKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "<master key {}>", self.fingerprint)
    }
}

impl MasterKey {
    pub fn from_bytes(bytes: [u8; KEY_LEN]) -> Self {
        let digest = Sha256::digest(bytes);
        let mut fingerprint = String::with_capacity(FINGERPRINT_LEN);
        for byte in &digest[..FINGERPRINT_LEN / 2] {
            use std::fmt::Write;
            let _ = write!(fingerprint, "{byte:02x}");
        }
        Self {
            key: Zeroizing::new(bytes),
            fingerprint,
        }
    }

    pub fn generate_ephemeral() -> Self {
        let mut bytes = Zeroizing::new([0u8; KEY_LEN]);
        rand::thread_rng().fill_bytes(&mut *bytes);
        Self::from_bytes(*bytes)
    }

    pub fn from_slice(slice: &[u8]) -> Result<Self, DomainError> {
        if slice.len() != KEY_LEN {
            return Err(DomainError::validation(
                "master key must be exactly 32 bytes",
            ));
        }
        let mut bytes = Zeroizing::new([0u8; KEY_LEN]);
        bytes.copy_from_slice(slice);
        Ok(Self::from_bytes(*bytes))
    }

    pub fn from_hex_or_base64(input: &str) -> Result<Self, DomainError> {
        let trimmed = input.trim();
        if trimmed.len() == 64
            && trimmed.is_ascii()
            && let Ok(bytes) = (0..trimmed.len())
                .step_by(2)
                .map(|i| u8::from_str_radix(&trimmed[i..i + 2], 16))
                .collect::<Result<Vec<u8>, _>>()
        {
            let bytes = Zeroizing::new(bytes);
            return Self::from_slice(&bytes);
        }
        if let Ok(bytes) = STANDARD.decode(trimmed) {
            let bytes = Zeroizing::new(bytes);
            if bytes.len() == KEY_LEN {
                return Self::from_slice(&bytes);
            }
        }
        if let Ok(bytes) = base64::engine::general_purpose::URL_SAFE_NO_PAD.decode(trimmed) {
            let bytes = Zeroizing::new(bytes);
            if bytes.len() == KEY_LEN {
                return Self::from_slice(&bytes);
            }
        }
        Err(DomainError::validation(
            "master key must be 32 bytes encoded in 64 hex characters or base64",
        ))
    }

    pub fn fingerprint(&self) -> &str {
        &self.fingerprint
    }

    pub fn as_bytes(&self) -> &[u8; KEY_LEN] {
        &self.key
    }

    fn cipher(&self) -> Aes256Gcm {
        Aes256Gcm::new(GenericArray::from_slice(self.as_bytes()))
    }

    fn execution_log_cipher(&self) -> Aes256Gcm {
        let mut hasher = Sha256::new();
        hasher.update(b"veilway:execution-log:v1:");
        hasher.update(self.as_bytes());
        let derived: Zeroizing<[u8; KEY_LEN]> = Zeroizing::new(hasher.finalize().into());
        Aes256Gcm::new(GenericArray::from_slice(&*derived))
    }

    fn recording_cipher(&self) -> Aes256Gcm {
        let mut hasher = Sha256::new();
        hasher.update(b"veilway:session-recording:v1:");
        hasher.update(self.as_bytes());
        let derived: Zeroizing<[u8; KEY_LEN]> = Zeroizing::new(hasher.finalize().into());
        Aes256Gcm::new(GenericArray::from_slice(&*derived))
    }
}

/// Active primary encryption key plus optional retired keys for zero-downtime rotation.
#[derive(Clone)]
pub struct Keyring {
    primary: MasterKey,
    retired: Vec<MasterKey>,
}

impl std::fmt::Debug for Keyring {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let fps = self
            .keys()
            .map(MasterKey::fingerprint)
            .collect::<Vec<_>>()
            .join(", ");
        write!(f, "<keyring {fps}>")
    }
}

impl Keyring {
    pub fn new(primary: MasterKey, retired_candidates: Vec<MasterKey>) -> Self {
        let mut retired: Vec<MasterKey> = Vec::new();
        for key in retired_candidates {
            if key.fingerprint() != primary.fingerprint()
                && !retired
                    .iter()
                    .any(|existing| existing.fingerprint() == key.fingerprint())
            {
                retired.push(key);
            }
        }
        Self { primary, retired }
    }

    pub fn from_single(primary: MasterKey) -> Self {
        Self {
            primary,
            retired: Vec::new(),
        }
    }

    pub fn parse_env_values(primary_raw: &str, old_raw: Option<&str>) -> Result<Self, DomainError> {
        let primary = MasterKey::from_hex_or_base64(primary_raw)?;
        let mut retired = Vec::new();
        for item in old_raw.unwrap_or_default().split(',') {
            let item = item.trim();
            if item.is_empty() {
                continue;
            }
            let key = MasterKey::from_hex_or_base64(item).map_err(|_| {
                DomainError::validation(
                    "VEILWAY_MASTER_KEY_OLD entries must be 32-byte hex or base64 master keys",
                )
            })?;
            retired.push(key);
        }
        Ok(Self::new(primary, retired))
    }

    /// Build the process keyring strictly from environment variables.
    ///
    /// Returns `(keyring, ephemeral_dev_key)`. Master keys are never read from or
    /// written to disk. An ephemeral in-memory key is permitted only in explicit
    /// loopback development mode when the database holds no encrypted records.
    pub fn from_env(
        dev_mode: bool,
        has_existing_encrypted_material: bool,
    ) -> Result<(Self, bool), DomainError> {
        let old = match std::env::var(MASTER_KEY_OLD_ENV) {
            Ok(value) => Some(Zeroizing::new(value)),
            Err(std::env::VarError::NotPresent) => None,
            Err(_) => {
                return Err(DomainError::validation(
                    "VEILWAY_MASTER_KEY_OLD must be valid UTF-8 text",
                ));
            }
        };

        match std::env::var(MASTER_KEY_ENV) {
            Ok(primary) => {
                let primary = Zeroizing::new(primary);
                let ring = Self::parse_env_values(&primary, old.as_deref().map(String::as_str))?;
                Ok((ring, false))
            }
            Err(std::env::VarError::NotPresent) => {
                if old.as_ref().is_some_and(|v| !v.trim().is_empty()) {
                    return Err(DomainError::validation(
                        "VEILWAY_MASTER_KEY is required when VEILWAY_MASTER_KEY_OLD is set",
                    ));
                }
                if !dev_mode {
                    return Err(DomainError::validation(
                        "VEILWAY_MASTER_KEY is required outside development mode",
                    ));
                }
                if has_existing_encrypted_material {
                    return Err(DomainError::validation(
                        "VEILWAY_MASTER_KEY is required to decrypt existing encrypted data",
                    ));
                }
                Ok((Self::from_single(MasterKey::generate_ephemeral()), true))
            }
            Err(_) => Err(DomainError::validation(
                "VEILWAY_MASTER_KEY must be valid UTF-8 text",
            )),
        }
    }

    pub fn primary(&self) -> &MasterKey {
        &self.primary
    }

    pub fn has_retired(&self) -> bool {
        !self.retired.is_empty()
    }

    pub fn keys(&self) -> impl Iterator<Item = &MasterKey> {
        std::iter::once(&self.primary).chain(self.retired.iter())
    }

    /// Encrypt arbitrary bytes into a versioned base64 text envelope with separate base64 nonce.
    pub fn encrypt_text_envelope(
        &self,
        plaintext: &[u8],
        aad: &[u8],
    ) -> Result<(String, String), DomainError> {
        let mut nonce = [0u8; NONCE_LEN];
        rand::thread_rng().fill_bytes(&mut nonce);
        let ciphertext = self
            .primary
            .cipher()
            .encrypt(
                GenericArray::from_slice(&nonce),
                Payload {
                    msg: plaintext,
                    aad,
                },
            )
            .map_err(|_| DomainError::internal())?;
        let envelope = format!(
            "{TEXT_PREFIX}{}:{}",
            self.primary.fingerprint(),
            STANDARD.encode(&ciphertext)
        );
        Ok((envelope, STANDARD.encode(nonce)))
    }

    /// Decrypt a versioned text envelope (or legacy raw base64 ciphertext without AAD).
    /// Returns `(plaintext, needs_reencrypt)`.
    pub fn decrypt_text_envelope(
        &self,
        stored_payload: &str,
        nonce_b64: &str,
        aad: &[u8],
    ) -> Result<(Zeroizing<Vec<u8>>, bool), DomainError> {
        let nonce = STANDARD
            .decode(nonce_b64)
            .map_err(|_| DomainError::internal())?;
        if nonce.len() != NONCE_LEN {
            return Err(DomainError::validation("invalid encryption nonce length"));
        }

        if let Some((fingerprint, ciphertext)) = parse_text_envelope(stored_payload) {
            for key in self.keys().filter(|k| k.fingerprint() == fingerprint) {
                if let Ok(plain) = key.cipher().decrypt(
                    GenericArray::from_slice(&nonce),
                    Payload {
                        msg: &ciphertext,
                        aad,
                    },
                ) {
                    let needs_reencrypt = fingerprint != self.primary.fingerprint();
                    return Ok((Zeroizing::new(plain), needs_reencrypt));
                }
            }
            return Err(DomainError::auth_required(
                "invalid or corrupted credential secret",
            ));
        }

        // Legacy pre-envelope format: plain base64 ciphertext with empty AAD.
        let ciphertext = STANDARD
            .decode(stored_payload)
            .map_err(|_| DomainError::auth_required("invalid or corrupted credential secret"))?;
        if ciphertext.len() < TAG_LEN {
            return Err(DomainError::auth_required(
                "invalid or corrupted credential secret",
            ));
        }
        for key in self.keys() {
            if let Ok(plain) = key
                .cipher()
                .decrypt(GenericArray::from_slice(&nonce), ciphertext.as_slice())
            {
                return Ok((Zeroizing::new(plain), true));
            }
        }
        Err(DomainError::auth_required(
            "invalid or corrupted credential secret",
        ))
    }

    /// Seal binary secret material (e.g. TOTP seed) with AAD into a versioned blob.
    pub fn seal_blob(
        &self,
        plaintext: &[u8],
        aad: &[u8],
    ) -> Result<(Vec<u8>, Vec<u8>), DomainError> {
        if plaintext.is_empty() || plaintext.len() > 4096 {
            return Err(DomainError::validation("invalid secret length"));
        }
        let mut nonce = [0u8; NONCE_LEN];
        rand::thread_rng().fill_bytes(&mut nonce);
        let ciphertext = self
            .primary
            .cipher()
            .encrypt(
                GenericArray::from_slice(&nonce),
                Payload {
                    msg: plaintext,
                    aad,
                },
            )
            .map_err(|_| DomainError::internal())?;
        let mut blob = Vec::with_capacity(BLOB_PREFIX.len() + FINGERPRINT_LEN + ciphertext.len());
        blob.extend_from_slice(BLOB_PREFIX);
        blob.extend_from_slice(self.primary.fingerprint().as_bytes());
        blob.extend_from_slice(&ciphertext);
        Ok((blob, nonce.to_vec()))
    }

    /// Open binary secret material sealed by [`Self::seal_blob`] or legacy `seal_secret`.
    /// Returns `(plaintext, needs_reencrypt)`.
    pub fn open_blob(
        &self,
        stored_blob: &[u8],
        nonce: &[u8],
        aad: &[u8],
    ) -> Result<(Zeroizing<Vec<u8>>, bool), DomainError> {
        if nonce.len() != NONCE_LEN || stored_blob.len() > 8192 {
            return Err(DomainError::internal());
        }
        if let Some((fingerprint, ciphertext)) = parse_blob_envelope(stored_blob) {
            for key in self.keys().filter(|k| k.fingerprint() == fingerprint) {
                if let Ok(plain) = key.cipher().decrypt(
                    GenericArray::from_slice(nonce),
                    Payload {
                        msg: ciphertext,
                        aad,
                    },
                ) {
                    let needs_reencrypt = fingerprint != self.primary.fingerprint();
                    return Ok((Zeroizing::new(plain), needs_reencrypt));
                }
            }
            return Err(DomainError::internal());
        }

        if stored_blob.len() < TAG_LEN {
            return Err(DomainError::internal());
        }
        for key in self.keys() {
            if let Ok(plain) = key
                .cipher()
                .decrypt(GenericArray::from_slice(nonce), stored_blob)
            {
                return Ok((Zeroizing::new(plain), true));
            }
        }
        Err(DomainError::internal())
    }

    /// Encrypt an execution-log body using the domain-separated execution-log subkey + AAD.
    pub fn encrypt_execution_log(
        &self,
        plaintext: &[u8],
        aad: &[u8],
    ) -> Result<(String, String), DomainError> {
        let mut nonce = [0u8; NONCE_LEN];
        rand::thread_rng().fill_bytes(&mut nonce);
        let ciphertext = self
            .primary
            .execution_log_cipher()
            .encrypt(
                GenericArray::from_slice(&nonce),
                Payload {
                    msg: plaintext,
                    aad,
                },
            )
            .map_err(|_| DomainError::internal())?;
        let envelope = format!(
            "{TEXT_PREFIX}{}:{}",
            self.primary.fingerprint(),
            STANDARD.encode(&ciphertext)
        );
        Ok((envelope, STANDARD.encode(nonce)))
    }

    /// Decrypt an execution-log row (versioned envelope or legacy base64 ciphertext with AAD).
    pub fn decrypt_execution_log(
        &self,
        stored_ciphertext: &str,
        nonce_b64: &str,
        aad: &[u8],
    ) -> Result<(Zeroizing<Vec<u8>>, bool), DomainError> {
        let nonce = STANDARD
            .decode(nonce_b64)
            .map_err(|_| DomainError::internal())?;
        if nonce.len() != NONCE_LEN {
            return Err(DomainError::internal());
        }
        if let Some((fingerprint, ciphertext)) = parse_text_envelope(stored_ciphertext) {
            for key in self.keys().filter(|k| k.fingerprint() == fingerprint) {
                if let Ok(plain) = key.execution_log_cipher().decrypt(
                    GenericArray::from_slice(&nonce),
                    Payload {
                        msg: &ciphertext,
                        aad,
                    },
                ) {
                    let needs_reencrypt = fingerprint != self.primary.fingerprint();
                    return Ok((Zeroizing::new(plain), needs_reencrypt));
                }
            }
            return Err(DomainError::internal());
        }

        let ciphertext = STANDARD
            .decode(stored_ciphertext)
            .map_err(|_| DomainError::internal())?;
        if ciphertext.len() < TAG_LEN {
            return Err(DomainError::internal());
        }
        for key in self.keys() {
            if let Ok(plain) = key.execution_log_cipher().decrypt(
                GenericArray::from_slice(&nonce),
                Payload {
                    msg: &ciphertext,
                    aad,
                },
            ) {
                return Ok((Zeroizing::new(plain), true));
            }
        }
        Err(DomainError::internal())
    }

    /// Encrypt one streaming recording chunk using the domain-separated recording subkey + AAD.
    /// Returns `(key_fingerprint, nonce_b64, ciphertext_b64)`.
    pub fn encrypt_recording_chunk(
        &self,
        plaintext: &[u8],
        aad: &[u8],
    ) -> Result<(String, String, String), DomainError> {
        let mut nonce = [0u8; NONCE_LEN];
        rand::thread_rng().fill_bytes(&mut nonce);
        let ciphertext = self
            .primary
            .recording_cipher()
            .encrypt(
                GenericArray::from_slice(&nonce),
                Payload {
                    msg: plaintext,
                    aad,
                },
            )
            .map_err(|_| DomainError::internal())?;
        Ok((
            self.primary.fingerprint().to_owned(),
            STANDARD.encode(nonce),
            STANDARD.encode(&ciphertext),
        ))
    }

    /// Decrypt one streaming recording chunk, matching the key fingerprint across the active keyring.
    pub fn decrypt_recording_chunk(
        &self,
        fingerprint: &str,
        nonce_b64: &str,
        ciphertext_b64: &str,
        aad: &[u8],
    ) -> Result<Zeroizing<Vec<u8>>, DomainError> {
        let nonce = STANDARD
            .decode(nonce_b64)
            .map_err(|_| DomainError::internal())?;
        if nonce.len() != NONCE_LEN {
            return Err(DomainError::internal());
        }
        let ciphertext = STANDARD
            .decode(ciphertext_b64)
            .map_err(|_| DomainError::internal())?;
        if ciphertext.len() < TAG_LEN {
            return Err(DomainError::internal());
        }
        for key in self.keys().filter(|k| k.fingerprint() == fingerprint) {
            if let Ok(plain) = key.recording_cipher().decrypt(
                GenericArray::from_slice(&nonce),
                Payload {
                    msg: &ciphertext,
                    aad,
                },
            ) {
                return Ok(Zeroizing::new(plain));
            }
        }
        Err(DomainError::auth_required(
            "invalid or unavailable master key for session recording",
        ))
    }
}

pub fn is_text_envelope_for(value: &str, fingerprint: &str) -> bool {
    parse_text_envelope(value).is_some_and(|(fp, _)| fp == fingerprint)
}

pub fn is_blob_envelope_for(value: &[u8], fingerprint: &str) -> bool {
    parse_blob_envelope(value).is_some_and(|(fp, _)| fp == fingerprint)
}

fn parse_text_envelope(value: &str) -> Option<(&str, Vec<u8>)> {
    let (fingerprint, payload) = value.strip_prefix(TEXT_PREFIX)?.split_once(':')?;
    if fingerprint.len() != FINGERPRINT_LEN
        || !fingerprint
            .bytes()
            .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
    {
        return None;
    }
    let decoded = STANDARD.decode(payload).ok()?;
    if decoded.len() < TAG_LEN {
        return None;
    }
    Some((fingerprint, decoded))
}

fn parse_blob_envelope(value: &[u8]) -> Option<(&str, &[u8])> {
    let rest = value.strip_prefix(BLOB_PREFIX)?;
    if rest.len() < FINGERPRINT_LEN + TAG_LEN {
        return None;
    }
    let (fp_bytes, ciphertext) = rest.split_at(FINGERPRINT_LEN);
    if !fp_bytes
        .iter()
        .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
    {
        return None;
    }
    let fp = std::str::from_utf8(fp_bytes).ok()?;
    Some((fp, ciphertext))
}

pub fn credential_aad(workspace_id: WorkspaceId, credential_id: CredentialId) -> String {
    format!("veilway:credential:v1:{workspace_id}:{credential_id}")
}

pub fn totp_aad(user_id: veilway_domain::UserId) -> String {
    format!("veilway:totp:v1:{user_id}")
}

pub fn secret_backend_aad(backend_id: uuid::Uuid) -> String {
    format!("veilway:secret-backend:v1:{backend_id}")
}

pub fn encrypt_credential_envelope(
    keyring: &Keyring,
    workspace_id: WorkspaceId,
    credential_id: CredentialId,
    data: &CredentialData,
) -> Result<(String, String), DomainError> {
    let plaintext = Zeroizing::new(serde_json::to_vec(data).map_err(|_| DomainError::internal())?);
    let aad = credential_aad(workspace_id, credential_id);
    keyring.encrypt_text_envelope(&plaintext, aad.as_bytes())
}

pub fn decrypt_credential_envelope(
    keyring: &Keyring,
    workspace_id: WorkspaceId,
    credential_id: CredentialId,
    stored_payload: &str,
    nonce_b64: &str,
) -> Result<(CredentialData, bool), DomainError> {
    let aad = credential_aad(workspace_id, credential_id);
    let (plaintext, needs_reencrypt) =
        keyring.decrypt_text_envelope(stored_payload, nonce_b64, aad.as_bytes())?;
    let data: CredentialData =
        serde_json::from_slice(&plaintext).map_err(|_| DomainError::internal())?;
    Ok((data, needs_reencrypt))
}

/// Low-level single-key helper retained for isolated cryptographic unit tests.
pub fn encrypt_credential(
    master_key: &MasterKey,
    data: &CredentialData,
) -> Result<(Vec<u8>, Vec<u8>), DomainError> {
    let plaintext = Zeroizing::new(serde_json::to_vec(data).map_err(|_| DomainError::internal())?);
    let cipher = master_key.cipher();
    let mut nonce = [0u8; NONCE_LEN];
    rand::thread_rng().fill_bytes(&mut nonce);
    let ciphertext = cipher
        .encrypt(GenericArray::from_slice(&nonce), plaintext.as_ref())
        .map_err(|_| DomainError::internal())?;
    Ok((ciphertext, nonce.to_vec()))
}

/// Low-level single-key helper retained for isolated cryptographic unit tests.
pub fn decrypt_credential(
    master_key: &MasterKey,
    ciphertext: &[u8],
    nonce: &[u8],
) -> Result<CredentialData, DomainError> {
    if nonce.len() != NONCE_LEN {
        return Err(DomainError::validation("invalid encryption nonce length"));
    }
    let cipher = master_key.cipher();
    let plaintext = Zeroizing::new(
        cipher
            .decrypt(GenericArray::from_slice(nonce), ciphertext)
            .map_err(|_| DomainError::auth_required("invalid or corrupted credential secret"))?,
    );
    serde_json::from_slice(&plaintext).map_err(|_| DomainError::internal())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn master_key_debug_never_prints_bytes() {
        let key = MasterKey::from_bytes([7u8; 32]);
        let debug = format!("{key:?}");
        assert!(debug.starts_with("<master key "));
        assert_eq!(key.fingerprint().len(), 8);
        assert!(!debug.contains("7, 7"));
    }

    #[test]
    fn keyring_deduplicates_retired_keys_and_rotates_with_aad() {
        let k1 = MasterKey::from_bytes([1u8; 32]);
        let k2 = MasterKey::from_bytes([2u8; 32]);
        let ws_a = WorkspaceId::new();
        let ws_b = WorkspaceId::new();
        let cred_id = CredentialId::new();
        let data = CredentialData::Token {
            secret: "hunter2".into(),
        };

        let old_ring = Keyring::from_single(k1.clone());
        let (envelope, nonce) =
            encrypt_credential_envelope(&old_ring, ws_a, cred_id, &data).unwrap();
        assert!(envelope.starts_with(&format!("vwenc:v1:{}:", k1.fingerprint())));

        // Swapping ciphertext across workspaces fails AAD verification.
        assert!(decrypt_credential_envelope(&old_ring, ws_b, cred_id, &envelope, &nonce).is_err());

        // Rotating to k2 with k1 retired still decrypts and flags needs_reencrypt = true.
        let rotated_ring = Keyring::new(k2.clone(), vec![k1.clone(), k2.clone(), k1]);
        let (decrypted, needs_reencrypt) =
            decrypt_credential_envelope(&rotated_ring, ws_a, cred_id, &envelope, &nonce).unwrap();
        assert_eq!(decrypted, data);
        assert!(needs_reencrypt);

        // Re-encrypting under primary k2 clears needs_reencrypt.
        let (reencrypted, new_nonce) =
            encrypt_credential_envelope(&rotated_ring, ws_a, cred_id, &decrypted).unwrap();
        let (decrypted2, needs_reencrypt2) =
            decrypt_credential_envelope(&rotated_ring, ws_a, cred_id, &reencrypted, &new_nonce)
                .unwrap();
        assert_eq!(decrypted2, data);
        assert!(!needs_reencrypt2);
    }

    #[test]
    fn legacy_unfingerprinted_ciphertext_decrypts_and_flags_reencryption() {
        let k1 = MasterKey::from_bytes([9u8; 32]);
        let k2 = MasterKey::from_bytes([10u8; 32]);
        let ws = WorkspaceId::new();
        let id = CredentialId::new();
        let data = CredentialData::Password {
            username: Some("root".into()),
            password: "legacy-secret".into(),
        };
        let (raw_ct, raw_nonce) = encrypt_credential(&k1, &data).unwrap();
        let ring = Keyring::new(k2, vec![k1]);
        let (opened, needs_reencrypt) = decrypt_credential_envelope(
            &ring,
            ws,
            id,
            &STANDARD.encode(raw_ct),
            &STANDARD.encode(raw_nonce),
        )
        .unwrap();
        assert_eq!(opened, data);
        assert!(needs_reencrypt);
    }
}
