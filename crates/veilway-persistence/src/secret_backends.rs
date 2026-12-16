//! SQLite persistence for external Vault / OpenBao secret backends.
//!
//! Public read methods always redact authentication tokens and AppRole secret IDs.
//! Only internal gateway resolvers decrypt the sealed authentication material.

use crate::{
    DatabaseStore,
    credential_encryption::{
        decrypt_credential_envelope, is_text_envelope_for, secret_backend_aad,
    },
    store::fmt_time,
};
use sqlx::Row;
use time::OffsetDateTime;
use veilway_domain::{
    CredentialId, DomainError, ErrorCode, SecretBackend, SecretBackendId, SecretBackendSummary,
    SecretBackendType, VaultAuthConfig, WorkspaceId,
};

fn db(_: sqlx::Error) -> DomainError {
    DomainError::internal()
}

fn parse_time(s: &str) -> OffsetDateTime {
    OffsetDateTime::parse(s, &time::format_description::well_known::Rfc3339)
        .unwrap_or(OffsetDateTime::UNIX_EPOCH)
}

impl DatabaseStore {
    pub async fn has_secret_backends(&self) -> Result<bool, DomainError> {
        let count: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM (SELECT id FROM secret_backends WHERE encrypted_secret IS NOT NULL LIMIT 1) AS existing_backends",
        )
        .fetch_one(&self.pool)
        .await
        .map_err(db)?;
        Ok(count > 0)
    }

    pub async fn verify_secret_backend_key(&self) -> Result<(), DomainError> {
        let rows = sqlx::query(
            "SELECT id, encrypted_secret, secret_nonce FROM secret_backends WHERE encrypted_secret IS NOT NULL",
        )
        .fetch_all(&self.pool)
        .await
        .map_err(db)?;
        let ring = self.keyring()?;
        for row in rows {
            let id: SecretBackendId = row
                .get::<String, _>("id")
                .parse()
                .map_err(|_| DomainError::internal())?;
            let ct: String = row.get("encrypted_secret");
            let nonce: String = row
                .get::<Option<String>, _>("secret_nonce")
                .ok_or_else(DomainError::internal)?;
            let aad = secret_backend_aad(id.0);
            ring.decrypt_text_envelope(&ct, &nonce, aad.as_bytes())
                .map_err(|_| {
                    DomainError::validation(
                        "master key does not decrypt existing secret backend credentials",
                    )
                })?;
        }
        Ok(())
    }

    pub(crate) async fn backfill_secret_backend_encryption(&self) -> Result<usize, DomainError> {
        let ring = self.keyring()?;
        let rows = sqlx::query(
            "SELECT id, encrypted_secret, secret_nonce FROM secret_backends WHERE encrypted_secret IS NOT NULL",
        )
        .fetch_all(&self.pool)
        .await
        .map_err(db)?;
        let mut rewritten = 0;
        for row in rows {
            let id_str: String = row.get("id");
            let ct: String = row.get("encrypted_secret");
            let Some(nonce) = row.get::<Option<String>, _>("secret_nonce") else {
                continue;
            };
            if is_text_envelope_for(&ct, ring.primary().fingerprint()) {
                continue;
            }
            let id: SecretBackendId = id_str.parse().map_err(|_| DomainError::internal())?;
            let aad = secret_backend_aad(id.0);
            let (plain, needs_reencrypt) =
                ring.decrypt_text_envelope(&ct, &nonce, aad.as_bytes())?;
            if !needs_reencrypt {
                continue;
            }
            let (new_ct, new_nonce) = ring.encrypt_text_envelope(&plain, aad.as_bytes())?;
            let affected = sqlx::query(
                "UPDATE secret_backends SET encrypted_secret = $1, secret_nonce = $2
                 WHERE id = $3 AND encrypted_secret = $4 AND secret_nonce = $5",
            )
            .bind(&new_ct)
            .bind(&new_nonce)
            .bind(&id_str)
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

    pub async fn create_secret_backend(
        &self,
        backend: &SecretBackend,
        allow_insecure_http: bool,
    ) -> Result<SecretBackend, DomainError> {
        backend.validate(true, allow_insecure_http)?;
        let ring = self.keyring()?;
        let aad = secret_backend_aad(backend.id.0);
        let (encrypted_secret, secret_nonce) = match backend.auth.secret_material() {
            Some(secret) => {
                let (ct, nonce) = ring.encrypt_text_envelope(secret.as_bytes(), aad.as_bytes())?;
                (Some(ct), Some(nonce))
            }
            None => (None, None),
        };
        let auth_json =
            serde_json::to_string(&backend.auth.redacted()).map_err(|_| DomainError::internal())?;
        let allowed_json =
            serde_json::to_string(&backend.allowed_paths).map_err(|_| DomainError::internal())?;
        let normalized_addr = veilway_domain::validate_backend_address(
            &backend.address,
            allow_insecure_http || backend.tls_skip_verify,
        )?;

        sqlx::query(
            "INSERT INTO secret_backends (
                id, name, backend_type, address, namespace, auth_method, auth_config_json,
                encrypted_secret, secret_nonce, ca_cert_pem, tls_skip_verify, allowed_paths_json,
                created_at, updated_at
             ) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14)",
        )
        .bind(backend.id.to_string())
        .bind(&backend.name)
        .bind(backend.backend_type.as_str())
        .bind(&normalized_addr)
        .bind(&backend.namespace)
        .bind(backend.auth.method_name())
        .bind(&auth_json)
        .bind(&encrypted_secret)
        .bind(&secret_nonce)
        .bind(&backend.ca_cert_pem)
        .bind(i64::from(backend.tls_skip_verify))
        .bind(&allowed_json)
        .bind(fmt_time(&backend.created_at))
        .bind(fmt_time(&backend.updated_at))
        .execute(&self.pool)
        .await
        .map_err(|e| match e {
            sqlx::Error::Database(err) if err.is_unique_violation() => {
                DomainError::conflict("a secret backend with this name already exists")
            }
            _ => DomainError::internal(),
        })?;

        let mut redacted = backend.redacted();
        redacted.address = normalized_addr;
        Ok(redacted)
    }

    pub async fn list_secret_backends(&self) -> Result<Vec<SecretBackend>, DomainError> {
        let rows = sqlx::query(
            "SELECT id, name, backend_type, address, namespace, auth_config_json,
                    ca_cert_pem, tls_skip_verify, allowed_paths_json, created_at, updated_at
             FROM secret_backends ORDER BY name ASC",
        )
        .fetch_all(&self.pool)
        .await
        .map_err(db)?;
        rows.iter().map(row_to_redacted_backend).collect()
    }

    pub async fn list_secret_backend_summaries(
        &self,
    ) -> Result<Vec<SecretBackendSummary>, DomainError> {
        let rows =
            sqlx::query("SELECT id, name, backend_type FROM secret_backends ORDER BY name ASC")
                .fetch_all(&self.pool)
                .await
                .map_err(db)?;
        let mut out = Vec::with_capacity(rows.len());
        for row in rows {
            out.push(SecretBackendSummary {
                id: row
                    .get::<String, _>("id")
                    .parse()
                    .map_err(|_| DomainError::internal())?,
                name: row.get("name"),
                backend_type: row.get::<String, _>("backend_type").parse()?,
            });
        }
        Ok(out)
    }

    pub async fn get_secret_backend(
        &self,
        id: SecretBackendId,
    ) -> Result<Option<SecretBackend>, DomainError> {
        let row = sqlx::query(
            "SELECT id, name, backend_type, address, namespace, auth_config_json,
                    ca_cert_pem, tls_skip_verify, allowed_paths_json, created_at, updated_at
             FROM secret_backends WHERE id = $1",
        )
        .bind(id.to_string())
        .fetch_optional(&self.pool)
        .await
        .map_err(db)?;
        row.as_ref().map(row_to_redacted_backend).transpose()
    }

    pub async fn resolve_secret_backend_by_name(
        &self,
        name: &str,
    ) -> Result<Option<SecretBackend>, DomainError> {
        let row = sqlx::query(
            "SELECT id, name, backend_type, address, namespace, auth_config_json,
                    encrypted_secret, secret_nonce, ca_cert_pem, tls_skip_verify,
                    allowed_paths_json, created_at, updated_at
             FROM secret_backends WHERE name = $1",
        )
        .bind(name)
        .fetch_optional(&self.pool)
        .await
        .map_err(db)?;
        let Some(row) = row else {
            return Ok(None);
        };
        self.decrypt_backend_row(&row).map(Some)
    }

    pub async fn resolve_secret_backend_by_id(
        &self,
        id: SecretBackendId,
    ) -> Result<Option<SecretBackend>, DomainError> {
        let row = sqlx::query(
            "SELECT id, name, backend_type, address, namespace, auth_config_json,
                    encrypted_secret, secret_nonce, ca_cert_pem, tls_skip_verify,
                    allowed_paths_json, created_at, updated_at
             FROM secret_backends WHERE id = $1",
        )
        .bind(id.to_string())
        .fetch_optional(&self.pool)
        .await
        .map_err(db)?;
        let Some(row) = row else {
            return Ok(None);
        };
        self.decrypt_backend_row(&row).map(Some)
    }

    fn decrypt_backend_row(&self, row: &sqlx::any::AnyRow) -> Result<SecretBackend, DomainError> {
        let mut backend = row_to_redacted_backend(row)?;
        let encrypted: Option<String> = row.get("encrypted_secret");
        let nonce: Option<String> = row.get("secret_nonce");
        if let Some(encrypted) = encrypted {
            let nonce = nonce.ok_or_else(DomainError::internal)?;
            let aad = secret_backend_aad(backend.id.0);
            let (plain, _) =
                self.keyring()?
                    .decrypt_text_envelope(&encrypted, &nonce, aad.as_bytes())?;
            let secret = String::from_utf8(plain.to_vec()).map_err(|_| DomainError::internal())?;
            backend.auth = backend.auth.with_secret_material(Some(secret));
        }
        Ok(backend)
    }

    pub async fn update_secret_backend(
        &self,
        id: SecretBackendId,
        update: &SecretBackend,
        allow_insecure_http: bool,
    ) -> Result<SecretBackend, DomainError> {
        let existing = self
            .resolve_secret_backend_by_id(id)
            .await?
            .ok_or_else(|| DomainError::not_found("secret backend not found"))?;

        if existing.name != update.name
            && self.count_secret_backend_references(&existing.name).await? > 0
        {
            return Err(DomainError::new(
                ErrorCode::CredentialInUse,
                "cannot rename a secret backend while credentials reference it",
            ));
        }

        let merged_auth = match (
            update.auth.secret_material(),
            existing.auth.method_name() == update.auth.method_name(),
        ) {
            (Some(new_secret), _) => update
                .auth
                .with_secret_material(Some(new_secret.to_owned())),
            (None, true) => update
                .auth
                .with_secret_material(existing.auth.secret_material().map(str::to_owned)),
            (None, false) => update.auth.clone(),
        };

        let mut candidate = update.clone();
        candidate.id = id;
        candidate.auth = merged_auth;
        candidate.created_at = existing.created_at;
        candidate.validate(true, allow_insecure_http)?;

        let normalized_addr = veilway_domain::validate_backend_address(
            &candidate.address,
            allow_insecure_http || candidate.tls_skip_verify,
        )?;
        candidate.address = normalized_addr;

        let ring = self.keyring()?;
        let aad = secret_backend_aad(id.0);
        let (encrypted_secret, secret_nonce) = match candidate.auth.secret_material() {
            Some(secret) => {
                let (ct, nonce) = ring.encrypt_text_envelope(secret.as_bytes(), aad.as_bytes())?;
                (Some(ct), Some(nonce))
            }
            None => (None, None),
        };
        let auth_json = serde_json::to_string(&candidate.auth.redacted())
            .map_err(|_| DomainError::internal())?;
        let allowed_json =
            serde_json::to_string(&candidate.allowed_paths).map_err(|_| DomainError::internal())?;

        let rows = sqlx::query(
            "UPDATE secret_backends
             SET name = $1, backend_type = $2, address = $3, namespace = $4,
                 auth_method = $5, auth_config_json = $6, encrypted_secret = $7,
                 secret_nonce = $8, ca_cert_pem = $9, tls_skip_verify = $10,
                 allowed_paths_json = $11, updated_at = $12
             WHERE id = $13",
        )
        .bind(&candidate.name)
        .bind(candidate.backend_type.as_str())
        .bind(&candidate.address)
        .bind(&candidate.namespace)
        .bind(candidate.auth.method_name())
        .bind(&auth_json)
        .bind(&encrypted_secret)
        .bind(&secret_nonce)
        .bind(&candidate.ca_cert_pem)
        .bind(i64::from(candidate.tls_skip_verify))
        .bind(&allowed_json)
        .bind(fmt_time(&candidate.updated_at))
        .bind(id.to_string())
        .execute(&self.pool)
        .await
        .map_err(|e| match e {
            sqlx::Error::Database(err) if err.is_unique_violation() => {
                DomainError::conflict("a secret backend with this name already exists")
            }
            _ => DomainError::internal(),
        })?
        .rows_affected();

        if rows == 0 {
            return Err(DomainError::not_found("secret backend not found"));
        }
        Ok(candidate.redacted())
    }

    pub async fn delete_secret_backend(&self, id: SecretBackendId) -> Result<(), DomainError> {
        let existing = self
            .get_secret_backend(id)
            .await?
            .ok_or_else(|| DomainError::not_found("secret backend not found"))?;
        let refs = self.count_secret_backend_references(&existing.name).await?;
        if refs > 0 {
            return Err(DomainError::new(
                ErrorCode::CredentialInUse,
                format!(
                    "secret backend '{}' is still referenced by {} credential(s)",
                    existing.name, refs
                ),
            ));
        }
        let rows = sqlx::query("DELETE FROM secret_backends WHERE id = $1")
            .bind(id.to_string())
            .execute(&self.pool)
            .await
            .map_err(db)?
            .rows_affected();
        if rows == 0 {
            return Err(DomainError::not_found("secret backend not found"));
        }
        Ok(())
    }

    pub async fn count_secret_backend_references(
        &self,
        backend_name: &str,
    ) -> Result<usize, DomainError> {
        let rows =
            sqlx::query("SELECT id, workspace_id, encrypted_payload, nonce FROM credentials")
                .fetch_all(&self.pool)
                .await
                .map_err(db)?;
        let ring = self.keyring()?;
        let mut count = 0;
        for row in rows {
            let id: CredentialId = row
                .get::<String, _>("id")
                .parse()
                .map_err(|_| DomainError::internal())?;
            let ws: WorkspaceId = row
                .get::<String, _>("workspace_id")
                .parse()
                .map_err(|_| DomainError::internal())?;
            let payload: String = row.get("encrypted_payload");
            let nonce: String = row.get("nonce");
            let (data, _) = decrypt_credential_envelope(ring, ws, id, &payload, &nonce)?;
            if data
                .referenced_secret_backends()
                .iter()
                .any(|name| name == backend_name)
            {
                count += 1;
            }
        }
        Ok(count)
    }
}

fn row_to_redacted_backend(row: &sqlx::any::AnyRow) -> Result<SecretBackend, DomainError> {
    let id: SecretBackendId = row
        .get::<String, _>("id")
        .parse()
        .map_err(|_| DomainError::internal())?;
    let backend_type: SecretBackendType = row.get::<String, _>("backend_type").parse()?;
    let auth: VaultAuthConfig = serde_json::from_str(&row.get::<String, _>("auth_config_json"))
        .map_err(|_| DomainError::internal())?;
    let allowed_paths: Vec<String> =
        serde_json::from_str(&row.get::<String, _>("allowed_paths_json"))
            .map_err(|_| DomainError::internal())?;
    Ok(SecretBackend {
        id,
        name: row.get("name"),
        backend_type,
        address: row.get("address"),
        namespace: row.get("namespace"),
        auth: auth.redacted(),
        ca_cert_pem: row.get("ca_cert_pem"),
        tls_skip_verify: row.get::<i64, _>("tls_skip_verify") != 0,
        allowed_paths,
        created_at: parse_time(&row.get::<String, _>("created_at")),
        updated_at: parse_time(&row.get::<String, _>("updated_at")),
    })
}

#[async_trait::async_trait]
impl veilway_credential::SecretBackendStore for DatabaseStore {
    async fn resolve_secret_backend_by_name(
        &self,
        name: &str,
    ) -> Result<Option<SecretBackend>, DomainError> {
        self.resolve_secret_backend_by_name(name).await
    }
}
