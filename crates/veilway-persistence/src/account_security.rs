//! Per-account login security for local human accounts.
//!
//! TOTP seeds are sealed with the credential master key before they reach the
//! database. Recovery codes are stored as one-way hashes and consumed once.
//! Passkey rows retain only the public key, credential id and signature
//! counter; no private key or browser-authentication challenge is persisted.

use crate::DatabaseStore;
use crate::credential_encryption::{is_blob_envelope_for, totp_aad};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use sqlx::{Any, Row, Transaction};
use veilway_domain::{DomainError, UserId};

const CHALLENGE_TTL_SECONDS: i64 = 300;
const CHALLENGE_SWEEP_SECONDS: i64 = 600;

/// Public metadata only. Never carries the passkey public key or TOTP seed.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize)]
pub struct PasskeySummary {
    pub id: String,
    pub name: String,
    pub created_at: i64,
    pub last_used_at: Option<i64>,
}

/// Internal passkey record used to verify an assertion.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PasskeyRecord {
    pub id: String,
    pub user_id: UserId,
    pub credential_id: String,
    pub public_key: String,
    pub sign_count: u32,
    pub transports: String,
    pub name: String,
    pub created_at: i64,
    pub last_used_at: Option<i64>,
}

#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize)]
pub struct AccountSecurity {
    pub totp_enabled: bool,
    pub totp_confirmed_at: Option<i64>,
    pub recovery_codes_remaining: i64,
    pub passkeys: Vec<PasskeySummary>,
}

/// Sealed TOTP material. The caller must never serialize this value.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TotpRecord {
    pub user_id: UserId,
    pub ciphertext: Vec<u8>,
    pub nonce: Vec<u8>,
    pub enabled: bool,
    pub last_used_step: Option<i64>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AuthChallenge {
    pub id: String,
    pub kind: String,
    pub user_id: Option<UserId>,
    pub challenge_hash: String,
    pub expires_at: i64,
}

impl TotpRecord {
    /// Decrypt with the store keyring. A missing or mismatched key fails closed.
    pub fn open(&self, store: &DatabaseStore) -> Result<Vec<u8>, DomainError> {
        let aad = totp_aad(self.user_id);
        let (plain, _) =
            store
                .keyring()?
                .open_blob(&self.ciphertext, &self.nonce, aad.as_bytes())?;
        Ok(plain.to_vec())
    }
}

fn now() -> i64 {
    time::OffsetDateTime::now_utc().unix_timestamp()
}

fn db(e: sqlx::Error) -> DomainError {
    let _ = e;
    DomainError::internal()
}

fn text(value: &str, max: usize) -> Result<(), DomainError> {
    if value.is_empty()
        || value.len() > max
        || value.chars().any(|c| c.is_control() || c == '\u{7f}')
    {
        return Err(DomainError::validation("invalid account security value"));
    }
    Ok(())
}

fn passkey_summary(row: &sqlx::any::AnyRow) -> Result<PasskeySummary, DomainError> {
    Ok(PasskeySummary {
        id: row.get("id"),
        name: row.get("name"),
        created_at: row.get("created_at"),
        last_used_at: row.get("last_used_at"),
    })
}

fn passkey_record(row: &sqlx::any::AnyRow) -> Result<PasskeyRecord, DomainError> {
    let sign_count: i64 = row.get("sign_count");
    Ok(PasskeyRecord {
        id: row.get("id"),
        user_id: row
            .get::<String, _>("user_id")
            .parse()
            .map_err(|_| DomainError::internal())?,
        credential_id: row.get("credential_id"),
        public_key: row.get("public_key"),
        sign_count: u32::try_from(sign_count).map_err(|_| DomainError::internal())?,
        transports: row.get("transports"),
        name: row.get("name"),
        created_at: row.get("created_at"),
        last_used_at: row.get("last_used_at"),
    })
}

impl DatabaseStore {
    /// Status shown by the account security page.
    pub async fn account_security(&self, user: UserId) -> Result<AccountSecurity, DomainError> {
        let totp = sqlx::query("SELECT enabled, confirmed_at FROM account_totp WHERE user_id = $1")
            .bind(user.to_string())
            .fetch_optional(&self.pool)
            .await
            .map_err(db)?;
        let (totp_enabled, totp_confirmed_at) = match totp {
            Some(row) => (
                row.get::<i64, _>("enabled") == 1,
                row.get::<Option<i64>, _>("confirmed_at"),
            ),
            None => (false, None),
        };
        let recovery_codes_remaining: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM account_recovery_codes WHERE user_id = $1 AND used_at IS NULL",
        )
        .bind(user.to_string())
        .fetch_one(&self.pool)
        .await
        .map_err(db)?;
        let rows = sqlx::query(
            "SELECT id, name, created_at, last_used_at FROM account_passkeys WHERE user_id = $1 ORDER BY created_at, id",
        )
        .bind(user.to_string())
        .fetch_all(&self.pool)
        .await
        .map_err(db)?;
        let passkeys = rows
            .iter()
            .map(passkey_summary)
            .collect::<Result<Vec<_>, _>>()?;
        Ok(AccountSecurity {
            totp_enabled,
            totp_confirmed_at,
            recovery_codes_remaining,
            passkeys,
        })
    }

    /// Seal and replace a pending (not yet confirmed) TOTP seed.
    pub async fn set_totp_pending(&self, user: UserId, secret: &[u8]) -> Result<(), DomainError> {
        if secret.len() < 16 || secret.len() > 64 {
            return Err(DomainError::validation("invalid two-factor secret"));
        }
        let aad = totp_aad(user);
        let (ciphertext, nonce) = self.keyring()?.seal_blob(secret, aad.as_bytes())?;
        let mut tx = self.pool.begin().await.map_err(db)?;
        lock_security_row(&mut tx, user).await?;
        let enabled: Option<i64> =
            sqlx::query_scalar("SELECT enabled FROM account_totp WHERE user_id = $1")
                .bind(user.to_string())
                .fetch_optional(&mut *tx)
                .await
                .map_err(db)?;
        if enabled == Some(1) {
            return Err(DomainError::conflict(
                "Two-factor authentication is already enabled",
            ));
        }
        sqlx::query(
            "INSERT INTO account_totp(user_id, secret_ciphertext, secret_nonce, enabled, confirmed_at, last_used_step, created_at) \
             VALUES($1,$2,$3,0,NULL,NULL,$4) \
             ON CONFLICT(user_id) DO UPDATE SET secret_ciphertext=$2, secret_nonce=$3, enabled=0, confirmed_at=NULL, last_used_step=NULL, created_at=$4",
        )
        .bind(user.to_string())
        .bind(ciphertext)
        .bind(nonce)
        .bind(now())
        .execute(&mut *tx)
        .await
        .map_err(db)?;
        tx.commit().await.map_err(db)
    }

    pub async fn totp_record(&self, user: UserId) -> Result<Option<TotpRecord>, DomainError> {
        let row = sqlx::query(
            "SELECT secret_ciphertext, secret_nonce, enabled, last_used_step FROM account_totp WHERE user_id = $1",
        )
        .bind(user.to_string())
        .fetch_optional(&self.pool)
        .await
        .map_err(db)?;
        row.map(|row| {
            Ok(TotpRecord {
                user_id: user,
                ciphertext: row.get("secret_ciphertext"),
                nonce: row.get("secret_nonce"),
                enabled: row.get::<i64, _>("enabled") == 1,
                last_used_step: row.get("last_used_step"),
            })
        })
        .transpose()
    }

    pub async fn verify_totp_key(&self) -> Result<(), DomainError> {
        let rows = sqlx::query("SELECT user_id, secret_ciphertext, secret_nonce FROM account_totp")
            .fetch_all(&self.pool)
            .await
            .map_err(db)?;
        let ring = self.keyring()?;
        for row in rows {
            let user_id: UserId = row
                .get::<String, _>("user_id")
                .parse()
                .map_err(|_| DomainError::internal())?;
            let ct: Vec<u8> = row.get("secret_ciphertext");
            let nonce: Vec<u8> = row.get("secret_nonce");
            let aad = totp_aad(user_id);
            ring.open_blob(&ct, &nonce, aad.as_bytes()).map_err(|_| {
                DomainError::validation("master key does not decrypt existing two-factor secrets")
            })?;
        }
        Ok(())
    }

    pub(crate) async fn backfill_totp_encryption(&self) -> Result<usize, DomainError> {
        let ring = self.keyring()?;
        let rows = sqlx::query("SELECT user_id, secret_ciphertext, secret_nonce FROM account_totp")
            .fetch_all(&self.pool)
            .await
            .map_err(db)?;
        let mut rewritten = 0;
        for row in rows {
            let user_str: String = row.get("user_id");
            let ct: Vec<u8> = row.get("secret_ciphertext");
            let nonce: Vec<u8> = row.get("secret_nonce");
            if is_blob_envelope_for(&ct, ring.primary().fingerprint()) {
                continue;
            }
            let user_id: UserId = user_str.parse().map_err(|_| DomainError::internal())?;
            let aad = totp_aad(user_id);
            let (plain, needs_reencrypt) = ring.open_blob(&ct, &nonce, aad.as_bytes())?;
            if !needs_reencrypt {
                continue;
            }
            let (new_ct, new_nonce) = ring.seal_blob(&plain, aad.as_bytes())?;
            let affected = sqlx::query(
                "UPDATE account_totp SET secret_ciphertext = $1, secret_nonce = $2
                 WHERE user_id = $3 AND secret_ciphertext = $4 AND secret_nonce = $5",
            )
            .bind(new_ct)
            .bind(new_nonce)
            .bind(&user_str)
            .bind(&ct)
            .bind(&nonce)
            .execute(&self.pool)
            .await
            .map_err(db)?
            .rows_affected();
            rewritten += affected as usize;
        }
        Ok(rewritten)
    }

    /// Atomically consume a TOTP step so the same code cannot authenticate
    /// twice. Returns false when the step was already used or is older.
    pub async fn consume_totp_step(&self, user: UserId, step: i64) -> Result<bool, DomainError> {
        let rows = sqlx::query(
            "UPDATE account_totp SET last_used_step = $1 \
             WHERE user_id = $2 AND enabled = 1 AND (last_used_step IS NULL OR last_used_step < $1)",
        )
        .bind(step)
        .bind(user.to_string())
        .execute(&self.pool)
        .await
        .map_err(db)?
        .rows_affected();
        Ok(rows == 1)
    }

    /// Confirm TOTP after the first valid code and install one-time recovery
    /// codes. The consumed step is recorded in the same transaction.
    pub async fn enable_totp(
        &self,
        user: UserId,
        step: i64,
        recovery_code_hashes: &[String],
    ) -> Result<(), DomainError> {
        if recovery_code_hashes.is_empty() || recovery_code_hashes.len() > 32 {
            return Err(DomainError::validation("invalid recovery codes"));
        }
        for hash in recovery_code_hashes {
            hash_text(hash)?;
        }
        let mut tx = self.pool.begin().await.map_err(db)?;
        lock_security_row(&mut tx, user).await?;
        let row = sqlx::query("SELECT enabled FROM account_totp WHERE user_id = $1")
            .bind(user.to_string())
            .fetch_optional(&mut *tx)
            .await
            .map_err(db)?
            .ok_or_else(|| DomainError::conflict("Start two-factor setup before confirming it"))?;
        if row.get::<i64, _>("enabled") == 1 {
            return Err(DomainError::conflict(
                "Two-factor authentication is already enabled",
            ));
        }
        let timestamp = now();
        sqlx::query(
            "UPDATE account_totp SET enabled = 1, confirmed_at = $1, last_used_step = $2 WHERE user_id = $3",
        )
        .bind(timestamp)
        .bind(step)
        .bind(user.to_string())
        .execute(&mut *tx)
        .await
        .map_err(db)?;
        sqlx::query("DELETE FROM account_recovery_codes WHERE user_id = $1")
            .bind(user.to_string())
            .execute(&mut *tx)
            .await
            .map_err(db)?;
        for hash in recovery_code_hashes {
            sqlx::query(
                "INSERT INTO account_recovery_codes(user_id, code_hash, created_at) VALUES($1,$2,$3)",
            )
            .bind(user.to_string())
            .bind(hash)
            .bind(timestamp)
            .execute(&mut *tx)
            .await
            .map_err(db)?;
        }
        tx.commit().await.map_err(db)
    }

    /// Remove TOTP and all outstanding recovery codes.
    pub async fn disable_totp(&self, user: UserId) -> Result<(), DomainError> {
        let mut tx = self.pool.begin().await.map_err(db)?;
        lock_security_row(&mut tx, user).await?;
        let rows = sqlx::query("DELETE FROM account_totp WHERE user_id = $1")
            .bind(user.to_string())
            .execute(&mut *tx)
            .await
            .map_err(db)?
            .rows_affected();
        sqlx::query("DELETE FROM account_recovery_codes WHERE user_id = $1")
            .bind(user.to_string())
            .execute(&mut *tx)
            .await
            .map_err(db)?;
        tx.commit().await.map_err(db)?;
        if rows == 0 {
            return Err(DomainError::not_found(
                "Two-factor authentication is not enabled",
            ));
        }
        Ok(())
    }

    /// Replace recovery codes after a fresh TOTP proof. Old codes are revoked.
    /// The caller must have consumed a valid TOTP step first.
    pub async fn replace_recovery_codes(
        &self,
        user: UserId,
        recovery_code_hashes: &[String],
    ) -> Result<(), DomainError> {
        if recovery_code_hashes.is_empty() || recovery_code_hashes.len() > 32 {
            return Err(DomainError::validation("invalid recovery codes"));
        }
        for hash in recovery_code_hashes {
            hash_text(hash)?;
        }
        let mut tx = self.pool.begin().await.map_err(db)?;
        lock_security_row(&mut tx, user).await?;
        let enabled: Option<i64> =
            sqlx::query_scalar("SELECT enabled FROM account_totp WHERE user_id = $1")
                .bind(user.to_string())
                .fetch_optional(&mut *tx)
                .await
                .map_err(db)?;
        if enabled != Some(1) {
            return Err(DomainError::not_found(
                "Two-factor authentication is not enabled",
            ));
        }
        sqlx::query("DELETE FROM account_recovery_codes WHERE user_id = $1")
            .bind(user.to_string())
            .execute(&mut *tx)
            .await
            .map_err(db)?;
        let timestamp = now();
        for hash in recovery_code_hashes {
            sqlx::query(
                "INSERT INTO account_recovery_codes(user_id, code_hash, created_at) VALUES($1,$2,$3)",
            )
            .bind(user.to_string())
            .bind(hash)
            .bind(timestamp)
            .execute(&mut *tx)
            .await
            .map_err(db)?;
        }
        tx.commit().await.map_err(db)
    }

    /// Consume one recovery code. A used or unknown code returns false.
    pub async fn consume_recovery_code(
        &self,
        user: UserId,
        code_hash: &str,
    ) -> Result<bool, DomainError> {
        hash_text(code_hash)?;
        let rows = sqlx::query(
            "UPDATE account_recovery_codes SET used_at = $1 \
             WHERE user_id = $2 AND code_hash = $3 AND used_at IS NULL",
        )
        .bind(now())
        .bind(user.to_string())
        .bind(code_hash)
        .execute(&self.pool)
        .await
        .map_err(db)?
        .rows_affected();
        Ok(rows == 1)
    }

    pub async fn insert_passkey(&self, record: &PasskeyRecord) -> Result<(), DomainError> {
        text(&record.id, 128)?;
        text(&record.name, 64)?;
        text(&record.credential_id, 1024)?;
        text(&record.public_key, 512)?;
        if record.transports.len() > 256 {
            return Err(DomainError::validation("invalid passkey transports"));
        }
        let count: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM account_passkeys WHERE user_id = $1 AND name = $2",
        )
        .bind(record.user_id.to_string())
        .bind(&record.name)
        .fetch_one(&self.pool)
        .await
        .map_err(db)?;
        if count != 0 {
            return Err(DomainError::conflict(
                "A passkey with that name already exists",
            ));
        }
        sqlx::query(
            "INSERT INTO account_passkeys(id, user_id, credential_id, public_key, sign_count, transports, name, created_at, last_used_at) \
             VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9)",
        )
        .bind(&record.id)
        .bind(record.user_id.to_string())
        .bind(&record.credential_id)
        .bind(&record.public_key)
        .bind(i64::from(record.sign_count))
        .bind(&record.transports)
        .bind(&record.name)
        .bind(record.created_at)
        .bind(record.last_used_at)
        .execute(&self.pool)
        .await
        .map(|_| ())
        .map_err(|e| match e {
            sqlx::Error::Database(error) if error.is_unique_violation() => {
                DomainError::conflict("This passkey is already registered")
            }
            _ => DomainError::internal(),
        })
    }

    /// Credential ids already registered to the user, used as WebAuthn
    /// `excludeCredentials` so a browser cannot enrol the same authenticator
    /// twice.
    pub async fn passkey_credential_ids(&self, user: UserId) -> Result<Vec<String>, DomainError> {
        let rows = sqlx::query(
            "SELECT credential_id FROM account_passkeys WHERE user_id = $1 ORDER BY created_at, id",
        )
        .bind(user.to_string())
        .fetch_all(&self.pool)
        .await
        .map_err(db)?;
        Ok(rows
            .into_iter()
            .map(|row| row.get("credential_id"))
            .collect())
    }

    pub async fn passkey_by_credential_id(
        &self,
        credential_id: &str,
    ) -> Result<Option<PasskeyRecord>, DomainError> {
        text(credential_id, 1024)?;
        let row = sqlx::query(
            "SELECT id, user_id, credential_id, public_key, sign_count, transports, name, created_at, last_used_at \
             FROM account_passkeys WHERE credential_id = $1",
        )
        .bind(credential_id)
        .fetch_optional(&self.pool)
        .await
        .map_err(db)?;
        row.as_ref().map(passkey_record).transpose()
    }

    /// Delete one passkey owned by the user. Unknown ids are not distinguishable
    /// from passkeys owned by someone else.
    pub async fn delete_passkey(&self, user: UserId, id: &str) -> Result<(), DomainError> {
        text(id, 128)?;
        let rows = sqlx::query("DELETE FROM account_passkeys WHERE id = $1 AND user_id = $2")
            .bind(id)
            .bind(user.to_string())
            .execute(&self.pool)
            .await
            .map_err(db)?
            .rows_affected();
        if rows == 0 {
            return Err(DomainError::not_found("Passkey not found"));
        }
        Ok(())
    }

    pub async fn update_passkey_use(
        &self,
        id: &str,
        sign_count: u32,
        last_used_at: i64,
    ) -> Result<(), DomainError> {
        let rows = sqlx::query(
            "UPDATE account_passkeys SET sign_count = $1, last_used_at = $2 WHERE id = $3",
        )
        .bind(i64::from(sign_count))
        .bind(last_used_at)
        .bind(id)
        .execute(&self.pool)
        .await
        .map_err(db)?
        .rows_affected();
        if rows != 1 {
            return Err(DomainError::internal());
        }
        Ok(())
    }

    /// Store a single-use WebAuthn ceremony. Only the challenge hash is kept.
    pub async fn create_auth_challenge(
        &self,
        kind: &str,
        user: Option<UserId>,
        challenge_hash: &str,
    ) -> Result<String, DomainError> {
        if !matches!(kind, "passkey-register" | "passkey-login") {
            return Err(DomainError::validation("invalid authentication ceremony"));
        }
        hash_text(challenge_hash)?;
        let now = now();
        let mut bytes = [0u8; 32];
        rand::RngCore::fill_bytes(&mut rand::thread_rng(), &mut bytes);
        let id = URL_SAFE_NO_PAD.encode(bytes);
        sqlx::query("DELETE FROM account_auth_challenges WHERE expires_at < $1")
            .bind(now - CHALLENGE_SWEEP_SECONDS)
            .execute(&self.pool)
            .await
            .map_err(db)?;
        sqlx::query(
            "INSERT INTO account_auth_challenges(id, kind, user_id, challenge_hash, created_at, expires_at) \
             VALUES($1,$2,$3,$4,$5,$6)",
        )
        .bind(&id)
        .bind(kind)
        .bind(user.map(|u| u.to_string()))
        .bind(challenge_hash)
        .bind(now)
        .bind(now + CHALLENGE_TTL_SECONDS)
        .execute(&self.pool)
        .await
        .map_err(db)?;
        Ok(id)
    }

    /// Consume a ceremony exactly once. Expired or already consumed ids return
    /// `None`; the caller must fail closed.
    pub async fn consume_auth_challenge(
        &self,
        id: &str,
        kind: &str,
    ) -> Result<Option<AuthChallenge>, DomainError> {
        if id.len() != 43
            || !id
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
        {
            return Ok(None);
        }
        let now = now();
        let consumed = sqlx::query(
            "UPDATE account_auth_challenges SET consumed_at = $1 \
             WHERE id = $2 AND kind = $3 AND consumed_at IS NULL AND expires_at > $1",
        )
        .bind(now)
        .bind(id)
        .bind(kind)
        .execute(&self.pool)
        .await
        .map_err(db)?
        .rows_affected();
        if consumed != 1 {
            return Ok(None);
        }
        let row = sqlx::query(
            "SELECT id, kind, user_id, challenge_hash, expires_at FROM account_auth_challenges WHERE id = $1",
        )
        .bind(id)
        .fetch_optional(&self.pool)
        .await
        .map_err(db)?;
        row.map(|row| {
            let user_id = row.get::<Option<String>, _>("user_id");
            Ok(AuthChallenge {
                id: row.get("id"),
                kind: row.get("kind"),
                user_id: user_id
                    .map(|value| value.parse().map_err(|_| DomainError::internal()))
                    .transpose()?,
                challenge_hash: row.get("challenge_hash"),
                expires_at: row.get("expires_at"),
            })
        })
        .transpose()
    }

    /// Revoke every management session for this local account except the
    /// caller's current session (used after a password change).
    pub async fn revoke_other_local_sessions(
        &self,
        user: UserId,
        keep_token_hash: Option<&str>,
    ) -> Result<u64, DomainError> {
        if let Some(hash) = keep_token_hash {
            hash_text(hash)?;
        }
        let rows = sqlx::query(
            "UPDATE admin_sessions SET revoked_at = $1 \
             WHERE issuer = 'veilway:local' AND subject = $2 AND revoked_at IS NULL AND token_hash <> $3",
        )
        .bind(now())
        .bind(user.to_string())
        .bind(keep_token_hash.unwrap_or(""))
        .execute(&self.pool)
        .await
        .map_err(db)?
        .rows_affected();
        Ok(rows)
    }

    /// Reset a local account's password, revoke its passkeys and two-factor
    /// material, and end every management session atomically. Used by platform
    /// administrators so a lost authenticator can never permanently lock out an
    /// account.
    pub async fn reset_local_credentials(
        &self,
        user: UserId,
        password_hash: &str,
    ) -> Result<(), DomainError> {
        if !password_hash.starts_with("$argon2id$") || password_hash.len() > 512 {
            return Err(DomainError::validation("Invalid password hash"));
        }
        let _writer = self.writer.lock().await;
        let mut tx = self.pool.begin().await.map_err(db)?;
        lock_security_row(&mut tx, user).await?;
        let rows = sqlx::query("UPDATE local_users SET password_hash = $1 WHERE id = $2")
            .bind(password_hash)
            .bind(user.to_string())
            .execute(&mut *tx)
            .await
            .map_err(db)?
            .rows_affected();
        if rows != 1 {
            return Err(DomainError::not_found("User not found"));
        }
        delete_security_rows(&mut tx, user).await?;
        sqlx::query(
            "UPDATE admin_sessions SET revoked_at = $1 \
             WHERE issuer = 'veilway:local' AND subject = $2 AND revoked_at IS NULL",
        )
        .bind(now())
        .bind(user.to_string())
        .execute(&mut *tx)
        .await
        .map_err(db)?;
        tx.commit().await.map_err(db)
    }

    /// Active platform administrators, used to prevent deleting the last one.
    pub async fn active_platform_admin_count(&self) -> Result<i64, DomainError> {
        sqlx::query_scalar(
            "SELECT COUNT(*) FROM local_users WHERE platform_admin = 1 AND active = 1",
        )
        .fetch_one(&self.pool)
        .await
        .map_err(db)
    }

    /// Shared spaces where the user is the active owner. The internal personal
    /// scope (`ws-<userId>`) is excluded so accounts without shared-space
    /// ownership can still delete themselves.
    pub async fn owned_workspaces(
        &self,
        user: UserId,
    ) -> Result<Vec<(String, String)>, DomainError> {
        let personal_slug = format!("ws-{user}");
        let rows = sqlx::query(
            "SELECT w.slug, w.display_name FROM workspace_members m \
             JOIN workspaces w ON w.id = m.workspace_id \
             WHERE m.user_id = $1 AND m.role = 'owner' AND m.active = 1 AND w.slug != $2 \
             ORDER BY w.created_at, w.id",
        )
        .bind(user.to_string())
        .bind(personal_slug)
        .fetch_all(&self.pool)
        .await
        .map_err(db)?;
        Ok(rows
            .into_iter()
            .map(|row| (row.get("slug"), row.get("display_name")))
            .collect())
    }
}

/// Serialize security changes for one user. The guard row is a no-op UPDATE so
/// SQLite takes the write lock before reading state.
async fn lock_security_row(tx: &mut Transaction<'_, Any>, user: UserId) -> Result<(), DomainError> {
    let rows = sqlx::query("UPDATE local_users SET id = id WHERE id = $1")
        .bind(user.to_string())
        .execute(&mut **tx)
        .await
        .map_err(db)?
        .rows_affected();
    if rows != 1 {
        return Err(DomainError::not_found("User not found"));
    }
    Ok(())
}

/// Remove passkeys, TOTP and recovery codes inside an existing transaction.
pub(crate) async fn delete_security_rows(
    tx: &mut Transaction<'_, Any>,
    user: UserId,
) -> Result<(), DomainError> {
    for statement in [
        "DELETE FROM account_totp WHERE user_id = $1",
        "DELETE FROM account_recovery_codes WHERE user_id = $1",
        "DELETE FROM account_passkeys WHERE user_id = $1",
        "DELETE FROM account_auth_challenges WHERE user_id = $1",
    ] {
        sqlx::query(statement)
            .bind(user.to_string())
            .execute(&mut **tx)
            .await
            .map_err(db)?;
    }
    Ok(())
}

fn hash_text(value: &str) -> Result<(), DomainError> {
    if value.len() != 64 || !value.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(DomainError::validation("invalid hash"));
    }
    Ok(())
}
