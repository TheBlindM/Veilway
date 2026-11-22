//! Authenticated encryption for credential secret materials using AES-256-GCM.
//!
//! Plaintext secrets are strictly held in `CredentialData` in memory and are encrypted
//! at rest before insertion into SQLite.

use aes_gcm::{
    Aes256Gcm,
    aead::{Aead, KeyInit, generic_array::GenericArray},
};
use rand::RngCore;
use std::path::Path;
use veilway_domain::{CredentialData, DomainError};

/// 32-byte master encryption key used for AES-256-GCM.
#[derive(Clone)]
pub struct MasterKey([u8; 32]);

impl MasterKey {
    pub fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }

    pub fn from_slice(slice: &[u8]) -> Result<Self, DomainError> {
        if slice.len() != 32 {
            return Err(DomainError::validation(
                "master key must be exactly 32 bytes",
            ));
        }
        let mut bytes = [0u8; 32];
        bytes.copy_from_slice(slice);
        Ok(Self(bytes))
    }

    pub fn from_hex_or_base64(input: &str) -> Result<Self, DomainError> {
        let trimmed = input.trim();
        // Try hex (64 chars)
        if trimmed.len() == 64
            && trimmed.is_ascii()
            && let Ok(bytes) = (0..trimmed.len())
                .step_by(2)
                .map(|i| u8::from_str_radix(&trimmed[i..i + 2], 16))
                .collect::<Result<Vec<u8>, _>>()
        {
            return Self::from_slice(&bytes);
        }
        // Try standard base64 (or URL-safe)
        use base64::Engine;
        if let Ok(bytes) = base64::engine::general_purpose::STANDARD.decode(trimmed)
            && bytes.len() == 32
        {
            return Self::from_slice(&bytes);
        }
        if let Ok(bytes) = base64::engine::general_purpose::URL_SAFE_NO_PAD.decode(trimmed)
            && bytes.len() == 32
        {
            return Self::from_slice(&bytes);
        }
        Err(DomainError::validation(
            "master key must be 32 bytes encoded in 64 hex characters or base64",
        ))
    }

    /// Load from `VEILWAY_MASTER_KEY` environment variable, or load/generate a `.master.key` file.
    pub fn load_or_derive(data_dir: Option<&Path>) -> Result<Self, DomainError> {
        match std::env::var("VEILWAY_MASTER_KEY") {
            Ok(value) => return Self::from_hex_or_base64(&value),
            Err(std::env::VarError::NotPresent) => {}
            Err(_) => {
                return Err(DomainError::validation(
                    "VEILWAY_MASTER_KEY must be valid text",
                ));
            }
        }

        Self::load_or_create_file(data_dir.unwrap_or_else(|| Path::new(".veilway")))
    }

    /// Existing encrypted data must never cause an absent development key to be replaced.
    pub fn load_existing_file(data_dir: &Path) -> Result<Self, DomainError> {
        Self::read_file(&data_dir.join("master.key")).map_err(|_| {
            DomainError::validation("existing credentials require their original master key file")
        })
    }

    /// Load or atomically create the development key in a private data directory.
    pub fn load_or_create_file(data_dir: &Path) -> Result<Self, DomainError> {
        let dir = data_dir.to_path_buf();

        std::fs::create_dir_all(&dir).map_err(|_| DomainError::internal())?;
        let key_path = dir.join("master.key");
        match Self::read_file(&key_path) {
            Ok(key) => return Ok(key),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(_) => {
                return Err(DomainError::validation(
                    "credential master key file is invalid or insecure",
                ));
            }
        }

        // Publish a fully written key without replacing a concurrent process's key.
        // A private create_new temporary file plus an atomic hard link avoids partial reads.
        use std::io::Write;
        let mut bytes = [0u8; 32];
        rand::thread_rng().fill_bytes(&mut bytes);
        let temporary = dir.join(format!(".master-{}.tmp", uuid::Uuid::new_v4()));
        let mut options = std::fs::OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options
                .mode(0o600)
                .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC);
        }
        let result = (|| {
            let mut file = options.open(&temporary)?;
            file.write_all(&bytes)?;
            file.sync_all()?;
            match std::fs::hard_link(&temporary, &key_path) {
                Ok(()) => {
                    #[cfg(unix)]
                    std::fs::File::open(&dir)?.sync_all()?;
                }
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {}
                Err(e) => return Err(e),
            }
            Self::read_file(&key_path)
        })();
        let _ = std::fs::remove_file(&temporary);
        result.map_err(|_| {
            DomainError::validation("credential master key file is invalid or insecure")
        })
    }

    fn read_file(path: &Path) -> std::io::Result<Self> {
        use std::io::Read;
        let mut options = std::fs::OpenOptions::new();
        options.read(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC);
        }
        let mut file = options.open(path)?;
        let metadata = file.metadata()?;
        if !metadata.is_file() || metadata.len() > 128 {
            return Err(std::io::Error::other("invalid key file"));
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            if metadata.mode() & 0o777 != 0o600
                || metadata.uid() != unsafe { libc::geteuid() }
                || metadata.nlink() > 2
            {
                return Err(std::io::Error::other("insecure key file"));
            }
        }
        let mut raw = Vec::new();
        file.by_ref().take(129).read_to_end(&mut raw)?;
        let key = if raw.len() == 32 {
            Self::from_slice(&raw).map_err(|_| std::io::Error::other("invalid key file"))
        } else {
            std::str::from_utf8(&raw)
                .map_err(|_| std::io::Error::other("invalid key file"))
                .and_then(|s| {
                    Self::from_hex_or_base64(s)
                        .map_err(|_| std::io::Error::other("invalid key file"))
                })
        };
        key.map_err(|_| std::io::Error::other("invalid key file"))
    }

    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }
}

/// Encrypts `data` using AES-256-GCM. Returns `(ciphertext, nonce_12_bytes)`.
pub fn encrypt_credential(
    master_key: &MasterKey,
    data: &CredentialData,
) -> Result<(Vec<u8>, Vec<u8>), DomainError> {
    let plaintext = serde_json::to_vec(data).map_err(|_| DomainError::internal())?;

    let cipher = Aes256Gcm::new(GenericArray::from_slice(master_key.as_bytes()));
    let mut nonce = [0u8; 12];
    rand::thread_rng().fill_bytes(&mut nonce);

    let ciphertext = cipher
        .encrypt(GenericArray::from_slice(&nonce), plaintext.as_ref())
        .map_err(|_| DomainError::internal())?;

    Ok((ciphertext, nonce.to_vec()))
}

/// Decrypts ciphertext with the given 12-byte nonce using AES-256-GCM.
pub fn decrypt_credential(
    master_key: &MasterKey,
    ciphertext: &[u8],
    nonce: &[u8],
) -> Result<CredentialData, DomainError> {
    if nonce.len() != 12 {
        return Err(DomainError::validation("invalid encryption nonce length"));
    }

    let cipher = Aes256Gcm::new(GenericArray::from_slice(master_key.as_bytes()));

    let plaintext = cipher
        .decrypt(GenericArray::from_slice(nonce), ciphertext)
        .map_err(|_| DomainError::auth_required("invalid or corrupted credential secret"))?;

    let data: CredentialData =
        serde_json::from_slice(&plaintext).map_err(|_| DomainError::internal())?;
    Ok(data)
}

/// Seal an opaque secret (for example a TOTP seed) with the store master key.
///
/// Nonces are fresh for every call. The caller must persist both the
/// ciphertext and the nonce; neither value is logged or returned by the API.
pub fn seal_secret(
    master_key: &MasterKey,
    plaintext: &[u8],
) -> Result<(Vec<u8>, Vec<u8>), DomainError> {
    if plaintext.is_empty() || plaintext.len() > 4096 {
        return Err(DomainError::validation("invalid secret length"));
    }
    let cipher = Aes256Gcm::new(GenericArray::from_slice(master_key.as_bytes()));
    let mut nonce = [0u8; 12];
    rand::thread_rng().fill_bytes(&mut nonce);
    let ciphertext = cipher
        .encrypt(GenericArray::from_slice(&nonce), plaintext)
        .map_err(|_| DomainError::internal())?;
    Ok((ciphertext, nonce.to_vec()))
}

/// Open a secret sealed by [`seal_secret`]. A wrong key or tampered ciphertext
/// fails closed without exposing which condition failed.
pub fn open_secret(
    master_key: &MasterKey,
    ciphertext: &[u8],
    nonce: &[u8],
) -> Result<Vec<u8>, DomainError> {
    if nonce.len() != 12 || ciphertext.len() > 8192 {
        return Err(DomainError::internal());
    }
    let cipher = Aes256Gcm::new(GenericArray::from_slice(master_key.as_bytes()));
    cipher
        .decrypt(GenericArray::from_slice(nonce), ciphertext)
        .map_err(|_| DomainError::internal())
}
