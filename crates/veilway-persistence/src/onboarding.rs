//! SQLite persistence for short-lived SSH Onboarding Batches (ADR-0030).
//!
//! Secret payloads are encrypted immediately under `VEILWAY_MASTER_KEY` with
//! `(batch_id, cred_tag)` AAD, never returned by read queries, and physically
//! deleted as soon as a batch is committed, discarded, or expired.

use crate::{AdminAuthEvent, DatabaseStore};
use sqlx::Row;
use std::collections::BTreeMap;
use veilway_domain::*;
use zeroize::Zeroizing;

fn db(_: sqlx::Error) -> DomainError {
    DomainError::internal()
}

fn secret_aad(batch_id: OnboardingBatchId, cred_tag: &str) -> String {
    format!("veilway:onboarding:v1:{batch_id}:{cred_tag}")
}

impl DatabaseStore {
    async fn purge_expired_onboarding_tx(
        &self,
        tx: &mut sqlx::Transaction<'_, sqlx::Any>,
        now_ts: i64,
    ) -> Result<(), DomainError> {
        // Expire stale pending batches (and recover any crashed committing batch past TTL + 5m).
        sqlx::query(
            "UPDATE onboarding_batches
             SET status = 'expired', decided_at = COALESCE(decided_at, $1)
             WHERE (status = 'pending' AND expires_at <= $1)
                OR (status = 'committing' AND expires_at + 300 <= $1)",
        )
        .bind(now_ts)
        .execute(&mut **tx)
        .await
        .map_err(db)?;

        // Physically delete secret material for every non-pending / expired batch.
        sqlx::query(
            "DELETE FROM onboarding_batch_secrets
             WHERE batch_id IN (
                 SELECT id FROM onboarding_batches
                 WHERE status NOT IN ('pending', 'committing') OR expires_at <= $1
             )",
        )
        .bind(now_ts)
        .execute(&mut **tx)
        .await
        .map_err(db)?;

        // Garbage-collect finalized batch envelopes older than 24 hours.
        sqlx::query(
            "DELETE FROM onboarding_batches
             WHERE status != 'pending' AND status != 'committing' AND created_at <= $1",
        )
        .bind(now_ts - 86_400)
        .execute(&mut **tx)
        .await
        .map_err(db)?;

        Ok(())
    }

    pub async fn create_onboarding_batch(
        &self,
        workspace_id: WorkspaceId,
        user_id: UserId,
        installation_id: AgentId,
        device_name: &str,
        client_type: &str,
        input: &CreateOnboardingBatchInput,
    ) -> Result<OnboardingBatchRecord, DomainError> {
        input.validate()?;
        let keyring = self.keyring()?;
        let batch_id = OnboardingBatchId::new();
        let now_ts = time::OffsetDateTime::now_utc().unix_timestamp();
        let expires_at = now_ts + ONBOARDING_BATCH_TTL_SECONDS;

        let items_json =
            serde_json::to_string(&input.items).map_err(|_| DomainError::internal())?;
        let mut prepared_secrets = Vec::with_capacity(input.credentials.len());
        let mut summaries = Vec::with_capacity(input.credentials.len());

        for cred in &input.credentials {
            let summary = cred.to_summary();
            let meta_json = serde_json::to_string(&summary).map_err(|_| DomainError::internal())?;
            let sealed = if let Some(data) = &cred.data {
                let raw =
                    Zeroizing::new(serde_json::to_vec(data).map_err(|_| DomainError::internal())?);
                let aad = secret_aad(batch_id, &cred.cred_tag);
                Some(keyring.encrypt_text_envelope(&raw, aad.as_bytes())?)
            } else {
                None
            };
            summaries.push(summary);
            prepared_secrets.push((
                cred.cred_tag.clone(),
                cred.kind.to_string(),
                meta_json,
                sealed,
            ));
        }

        let _writer = self.writer.lock().await;
        let mut tx = self.application_transaction(workspace_id).await?;
        self.purge_expired_onboarding_tx(&mut tx, now_ts).await?;

        let pending_count: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM onboarding_batches
             WHERE user_id = $1 AND status IN ('pending', 'committing') AND expires_at > $2",
        )
        .bind(user_id.to_string())
        .bind(now_ts)
        .fetch_one(&mut *tx)
        .await
        .map_err(db)?;

        if pending_count >= ONBOARDING_MAX_PENDING_PER_USER {
            return Err(DomainError::conflict(
                "Too many pending onboarding batches. Confirm or discard existing batches in the console first.",
            ));
        }

        sqlx::query(
            "INSERT INTO onboarding_batches
                (id, workspace_id, user_id, installation_id, device_name, client_type, status, items_json, outcomes_json, created_at, expires_at)
             VALUES ($1, $2, $3, $4, $5, $6, 'pending', $7, '[]', $8, $9)",
        )
        .bind(batch_id.to_string())
        .bind(workspace_id.to_string())
        .bind(user_id.to_string())
        .bind(installation_id.to_string())
        .bind(device_name)
        .bind(client_type)
        .bind(&items_json)
        .bind(now_ts)
        .bind(expires_at)
        .execute(&mut *tx)
        .await
        .map_err(db)?;

        for (cred_tag, kind, meta_json, sealed) in prepared_secrets {
            let (payload, nonce) = match sealed {
                Some((p, n)) => (Some(p), Some(n)),
                None => (None, None),
            };
            sqlx::query(
                "INSERT INTO onboarding_batch_secrets
                    (batch_id, cred_tag, kind, meta_json, encrypted_payload, nonce)
                 VALUES ($1, $2, $3, $4, $5, $6)",
            )
            .bind(batch_id.to_string())
            .bind(cred_tag)
            .bind(kind)
            .bind(meta_json)
            .bind(payload)
            .bind(nonce)
            .execute(&mut *tx)
            .await
            .map_err(db)?;
        }

        tx.commit().await.map_err(db)?;

        Ok(OnboardingBatchRecord {
            id: batch_id,
            workspace_id,
            user_id,
            installation_id,
            device_name: device_name.to_string(),
            client_type: client_type.to_string(),
            status: OnboardingBatchStatus::Pending,
            items: input.items.clone(),
            credentials: summaries,
            outcomes: Vec::new(),
            created_at: now_ts,
            expires_at,
            decided_at: None,
        })
    }

    pub async fn list_pending_onboarding_batches_for_user(
        &self,
        user_id: UserId,
    ) -> Result<Vec<OnboardingBatchSummary>, DomainError> {
        let now_ts = time::OffsetDateTime::now_utc().unix_timestamp();
        let mut tx = self.pool.begin().await.map_err(db)?;
        self.purge_expired_onboarding_tx(&mut tx, now_ts).await?;
        let rows = sqlx::query(
            "SELECT id, workspace_id, user_id, installation_id, device_name, client_type, status, items_json, created_at, expires_at
             FROM onboarding_batches
             WHERE user_id = $1 AND status = 'pending' AND expires_at > $2
             ORDER BY created_at DESC",
        )
        .bind(user_id.to_string())
        .bind(now_ts)
        .fetch_all(&mut *tx)
        .await
        .map_err(db)?;
        tx.commit().await.map_err(db)?;

        let mut list = Vec::with_capacity(rows.len());
        for row in rows {
            let items_raw: String = row.try_get(7).map_err(db)?;
            let items: Vec<OnboardingStagedItem> =
                serde_json::from_str(&items_raw).map_err(|_| DomainError::internal())?;
            list.push(OnboardingBatchSummary {
                id: row
                    .try_get::<String, _>(0)
                    .map_err(db)?
                    .parse()
                    .map_err(|_| DomainError::internal())?,
                workspace_id: row
                    .try_get::<String, _>(1)
                    .map_err(db)?
                    .parse()
                    .map_err(|_| DomainError::internal())?,
                user_id: row
                    .try_get::<String, _>(2)
                    .map_err(db)?
                    .parse()
                    .map_err(|_| DomainError::internal())?,
                installation_id: row
                    .try_get::<String, _>(3)
                    .map_err(db)?
                    .parse()
                    .map_err(|_| DomainError::internal())?,
                device_name: row.try_get(4).map_err(db)?,
                client_type: row.try_get(5).map_err(db)?,
                status: row.try_get::<String, _>(6).map_err(db)?.parse()?,
                item_count: items.len(),
                created_at: row.try_get(8).map_err(db)?,
                expires_at: row.try_get(9).map_err(db)?,
            });
        }
        Ok(list)
    }

    /// Read a batch for the owning human user. Never selects `encrypted_payload` or `nonce`.
    pub async fn get_onboarding_batch_for_user(
        &self,
        batch_id: OnboardingBatchId,
        user_id: UserId,
    ) -> Result<Option<OnboardingBatchRecord>, DomainError> {
        let now_ts = time::OffsetDateTime::now_utc().unix_timestamp();
        let mut tx = self.pool.begin().await.map_err(db)?;
        self.purge_expired_onboarding_tx(&mut tx, now_ts).await?;
        let record = self
            .load_batch_record_tx(&mut tx, batch_id, user_id, None)
            .await?;
        tx.commit().await.map_err(db)?;
        Ok(record)
    }

    /// Read a batch's status & outcomes for the exact submitting DPoP device.
    pub async fn get_onboarding_batch_for_device(
        &self,
        batch_id: OnboardingBatchId,
        installation_id: AgentId,
        user_id: UserId,
    ) -> Result<Option<OnboardingBatchRecord>, DomainError> {
        let now_ts = time::OffsetDateTime::now_utc().unix_timestamp();
        let mut tx = self.pool.begin().await.map_err(db)?;
        self.purge_expired_onboarding_tx(&mut tx, now_ts).await?;
        let record = self
            .load_batch_record_tx(&mut tx, batch_id, user_id, Some(installation_id))
            .await?;
        tx.commit().await.map_err(db)?;
        Ok(record)
    }

    async fn load_batch_record_tx(
        &self,
        tx: &mut sqlx::Transaction<'_, sqlx::Any>,
        batch_id: OnboardingBatchId,
        user_id: UserId,
        installation_id: Option<AgentId>,
    ) -> Result<Option<OnboardingBatchRecord>, DomainError> {
        let row = sqlx::query(
            "SELECT id, workspace_id, user_id, installation_id, device_name, client_type, status, items_json, outcomes_json, created_at, expires_at, decided_at
             FROM onboarding_batches
             WHERE id = $1 AND user_id = $2",
        )
        .bind(batch_id.to_string())
        .bind(user_id.to_string())
        .fetch_optional(&mut **tx)
        .await
        .map_err(db)?;

        let Some(row) = row else {
            return Ok(None);
        };
        let inst: AgentId = row
            .try_get::<String, _>(3)
            .map_err(db)?
            .parse()
            .map_err(|_| DomainError::internal())?;
        if let Some(expected_inst) = installation_id
            && inst != expected_inst
        {
            return Ok(None);
        }

        let meta_rows = sqlx::query(
            "SELECT meta_json FROM onboarding_batch_secrets
             WHERE batch_id = $1 ORDER BY cred_tag",
        )
        .bind(batch_id.to_string())
        .fetch_all(&mut **tx)
        .await
        .map_err(db)?;

        let mut credentials = Vec::with_capacity(meta_rows.len());
        for mrow in meta_rows {
            let raw: String = mrow.try_get(0).map_err(db)?;
            let summary: OnboardingStagedCredentialSummary =
                serde_json::from_str(&raw).map_err(|_| DomainError::internal())?;
            credentials.push(summary);
        }

        let items_raw: String = row.try_get(7).map_err(db)?;
        let outcomes_raw: String = row.try_get(8).map_err(db)?;
        Ok(Some(OnboardingBatchRecord {
            id: row
                .try_get::<String, _>(0)
                .map_err(db)?
                .parse()
                .map_err(|_| DomainError::internal())?,
            workspace_id: row
                .try_get::<String, _>(1)
                .map_err(db)?
                .parse()
                .map_err(|_| DomainError::internal())?,
            user_id: row
                .try_get::<String, _>(2)
                .map_err(db)?
                .parse()
                .map_err(|_| DomainError::internal())?,
            installation_id: inst,
            device_name: row.try_get(4).map_err(db)?,
            client_type: row.try_get(5).map_err(db)?,
            status: row.try_get::<String, _>(6).map_err(db)?.parse()?,
            items: serde_json::from_str(&items_raw).map_err(|_| DomainError::internal())?,
            credentials,
            outcomes: serde_json::from_str(&outcomes_raw).map_err(|_| DomainError::internal())?,
            created_at: row.try_get(9).map_err(db)?,
            expires_at: row.try_get(10).map_err(db)?,
            decided_at: row.try_get(11).map_err(db)?,
        }))
    }

    /// Atomically claim a pending batch (`pending -> committing`) and decrypt its
    /// staged secrets into memory so concurrent double-clicks cannot double-import.
    pub async fn claim_onboarding_batch_for_commit(
        &self,
        batch_id: OnboardingBatchId,
        user_id: UserId,
    ) -> Result<(OnboardingBatchRecord, BTreeMap<String, CredentialData>), DomainError> {
        let keyring = self.keyring()?;
        let now_ts = time::OffsetDateTime::now_utc().unix_timestamp();
        let mut tx = self.pool.begin().await.map_err(db)?;
        self.purge_expired_onboarding_tx(&mut tx, now_ts).await?;

        let record = self
            .load_batch_record_tx(&mut tx, batch_id, user_id, None)
            .await?
            .ok_or_else(|| DomainError::not_found("Onboarding batch not found"))?;

        match record.status {
            OnboardingBatchStatus::Pending => {}
            OnboardingBatchStatus::Committing => {
                return Err(DomainError::conflict(
                    "This onboarding batch is already being processed",
                ));
            }
            OnboardingBatchStatus::Committed => {
                return Err(DomainError::conflict(
                    "This onboarding batch has already been confirmed",
                ));
            }
            OnboardingBatchStatus::Discarded => {
                return Err(DomainError::conflict("This onboarding batch was discarded"));
            }
            OnboardingBatchStatus::Expired => {
                return Err(DomainError::conflict(
                    "This onboarding batch has expired. Run veilway onboard stage again.",
                ));
            }
        }

        let updated = sqlx::query(
            "UPDATE onboarding_batches
             SET status = 'committing'
             WHERE id = $1 AND user_id = $2 AND status = 'pending' AND expires_at > $3",
        )
        .bind(batch_id.to_string())
        .bind(user_id.to_string())
        .bind(now_ts)
        .execute(&mut *tx)
        .await
        .map_err(db)?;

        if updated.rows_affected() != 1 {
            return Err(DomainError::conflict(
                "This onboarding batch is no longer pending",
            ));
        }

        let secret_rows = sqlx::query(
            "SELECT cred_tag, encrypted_payload, nonce
             FROM onboarding_batch_secrets
             WHERE batch_id = $1 AND encrypted_payload IS NOT NULL AND nonce IS NOT NULL",
        )
        .bind(batch_id.to_string())
        .fetch_all(&mut *tx)
        .await
        .map_err(db)?;

        let mut secrets = BTreeMap::new();
        for srow in secret_rows {
            let cred_tag: String = srow.try_get(0).map_err(db)?;
            let payload: String = srow.try_get(1).map_err(db)?;
            let nonce: String = srow.try_get(2).map_err(db)?;
            let aad = secret_aad(batch_id, &cred_tag);
            let (plain, _) = keyring.decrypt_text_envelope(&payload, &nonce, aad.as_bytes())?;
            let data: CredentialData =
                serde_json::from_slice(&plain).map_err(|_| DomainError::internal())?;
            secrets.insert(cred_tag, data);
        }

        tx.commit().await.map_err(db)?;
        Ok((record, secrets))
    }

    /// Release a `committing` claim back to `pending` when validation fails
    /// before any resources are created, so the user can fix the form and retry.
    pub async fn unclaim_onboarding_batch(
        &self,
        batch_id: OnboardingBatchId,
        user_id: UserId,
    ) -> Result<(), DomainError> {
        sqlx::query(
            "UPDATE onboarding_batches
             SET status = 'pending'
             WHERE id = $1 AND user_id = $2 AND status = 'committing'",
        )
        .bind(batch_id.to_string())
        .bind(user_id.to_string())
        .execute(&self.pool)
        .await
        .map_err(db)?;
        Ok(())
    }

    /// Finalize a committed batch and physically wipe all staged secrets.
    pub async fn complete_onboarding_batch(
        &self,
        workspace_id: WorkspaceId,
        batch_id: OnboardingBatchId,
        user_id: UserId,
        outcomes: &[OnboardingItemOutcome],
        audit: Option<&AdminAuthEvent>,
    ) -> Result<OnboardingBatchRecord, DomainError> {
        let now_ts = time::OffsetDateTime::now_utc().unix_timestamp();
        let outcomes_json = serde_json::to_string(outcomes).map_err(|_| DomainError::internal())?;
        let _writer = self.writer.lock().await;
        let mut tx = self.application_transaction(workspace_id).await?;

        sqlx::query("DELETE FROM onboarding_batch_secrets WHERE batch_id = $1")
            .bind(batch_id.to_string())
            .execute(&mut *tx)
            .await
            .map_err(db)?;

        sqlx::query(
            "UPDATE onboarding_batches
             SET status = 'committed', outcomes_json = $1, decided_at = $2
             WHERE id = $3 AND user_id = $4",
        )
        .bind(&outcomes_json)
        .bind(now_ts)
        .bind(batch_id.to_string())
        .bind(user_id.to_string())
        .execute(&mut *tx)
        .await
        .map_err(db)?;

        if let Some(event) = audit {
            crate::admin_auth::insert_admin_event(&mut tx, event).await?;
        }

        let record = self
            .load_batch_record_tx(&mut tx, batch_id, user_id, None)
            .await?
            .ok_or_else(DomainError::internal)?;
        tx.commit().await.map_err(db)?;
        Ok(record)
    }

    /// Discard a pending batch and physically wipe all staged secrets immediately.
    pub async fn discard_onboarding_batch(
        &self,
        batch_id: OnboardingBatchId,
        user_id: UserId,
        audit: Option<&AdminAuthEvent>,
    ) -> Result<OnboardingBatchRecord, DomainError> {
        let now_ts = time::OffsetDateTime::now_utc().unix_timestamp();
        let mut tx = self.pool.begin().await.map_err(db)?;
        self.purge_expired_onboarding_tx(&mut tx, now_ts).await?;

        let existing = self
            .load_batch_record_tx(&mut tx, batch_id, user_id, None)
            .await?
            .ok_or_else(|| DomainError::not_found("Onboarding batch not found"))?;

        if existing.status != OnboardingBatchStatus::Pending {
            return Err(DomainError::conflict(
                "Only pending onboarding batches can be discarded",
            ));
        }

        sqlx::query("DELETE FROM onboarding_batch_secrets WHERE batch_id = $1")
            .bind(batch_id.to_string())
            .execute(&mut *tx)
            .await
            .map_err(db)?;

        sqlx::query(
            "UPDATE onboarding_batches
             SET status = 'discarded', decided_at = $1
             WHERE id = $2 AND user_id = $3 AND status = 'pending'",
        )
        .bind(now_ts)
        .bind(batch_id.to_string())
        .bind(user_id.to_string())
        .execute(&mut *tx)
        .await
        .map_err(db)?;

        if let Some(event) = audit {
            crate::admin_auth::insert_admin_event(&mut tx, event).await?;
        }

        let record = self
            .load_batch_record_tx(&mut tx, batch_id, user_id, None)
            .await?
            .ok_or_else(DomainError::internal)?;
        tx.commit().await.map_err(db)?;
        Ok(record)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Keyring, MasterKey};

    async fn setup_test_store() -> (DatabaseStore, WorkspaceId, UserId) {
        let pool = crate::connect_and_migrate("sqlite::memory:").await.unwrap();
        let keyring = Keyring::from_single(MasterKey::generate_ephemeral());
        let store = DatabaseStore::with_keyring(pool, keyring);
        let ws = Workspace {
            id: WorkspaceId::new(),
            slug: "ws-01900000-0000-7000-8000-000000000111".into(),
            display_name: "Personal".into(),
            created_at: time::OffsetDateTime::now_utc(),
        };
        store.create_workspace(&ws).await.unwrap();
        let uid: UserId = "01900000-0000-7000-8000-000000000111".parse().unwrap();
        sqlx::query(
            "INSERT INTO local_users (id, username, display_name, password_hash, platform_admin, active, created_at)
             VALUES ($1, 'alice', 'Alice', 'argon2id$test', 1, 1, 1700000000)",
        )
        .bind(uid.to_string())
        .execute(&store.pool)
        .await
        .unwrap();
        (store, ws.id, uid)
    }

    #[tokio::test]
    async fn onboarding_batch_encrypts_secrets_never_echoes_and_wipes_on_commit_or_discard() {
        let (store, ws_id, user_id) = setup_test_store().await;
        let inst_id = AgentId::new();
        let other_inst = AgentId::new();
        let other_user = UserId::new();

        let input = CreateOnboardingBatchInput {
            client_type: Some("antigravity".into()),
            items: vec![OnboardingStagedItem {
                item_id: "cand_01".into(),
                source: "tshell".into(),
                source_name: "prod".into(),
                source_group: Some("公司".into()),
                suggested_name: "生产服务器".into(),
                suggested_group: Some("公司".into()),
                description: None,
                host: "192.168.80.161".into(),
                port: 22,
                user: "nextsmile".into(),
                authentication: SshAuthentication::Password,
                cred_tag: Some("cred_tag_0001".into()),
                auth_inferred: None,
                known_host_fingerprints: vec![
                    "SHA256:6PIh+aa6kbRXNro/PvhdLLjWT3QCxbiESdvVPpti1t4".into(),
                ],
                proxy: None,
                jump_hosts: vec![],
                route_warnings: vec![],
                proxy_command_hint: None,
            }],
            credentials: vec![OnboardingStagedCredentialInput {
                cred_tag: "cred_tag_0001".into(),
                kind: CredentialKind::Password,
                suggested_name: Some("生产密码".into()),
                source_named: false,
                is_default_ssh_key: false,
                label: None,
                needs_passphrase: false,
                data: Some(CredentialData::Password {
                    username: Some("nextsmile".into()),
                    password: "NEVER_ECHO_THIS_PASSWORD_777".into(),
                }),
            }],
        };

        let created = store
            .create_onboarding_batch(
                ws_id,
                user_id,
                inst_id,
                "MacBook-Pro",
                "antigravity",
                &input,
            )
            .await
            .unwrap();

        // Raw SQLite must never contain the cleartext password.
        let raw_payload: String = sqlx::query_scalar(
            "SELECT encrypted_payload FROM onboarding_batch_secrets WHERE batch_id = $1",
        )
        .bind(created.id.to_string())
        .fetch_one(&store.pool)
        .await
        .unwrap();
        assert!(!raw_payload.contains("NEVER_ECHO_THIS_PASSWORD_777"));

        // User read API returns metadata only (zero secrets) and blocks other accounts/devices.
        let fetched = store
            .get_onboarding_batch_for_user(created.id, user_id)
            .await
            .unwrap()
            .unwrap();
        assert!(fetched.credentials[0].has_secret);
        assert!(
            !serde_json::to_string(&fetched)
                .unwrap()
                .contains("NEVER_ECHO_THIS_PASSWORD_777")
        );
        assert!(
            store
                .get_onboarding_batch_for_user(created.id, other_user)
                .await
                .unwrap()
                .is_none()
        );
        assert!(
            store
                .get_onboarding_batch_for_device(created.id, other_inst, user_id)
                .await
                .unwrap()
                .is_none()
        );

        // Atomic claim decrypts secrets once and blocks concurrent double-click claim.
        let (_, secrets) = store
            .claim_onboarding_batch_for_commit(created.id, user_id)
            .await
            .unwrap();
        assert_eq!(secrets.len(), 1);
        assert!(
            store
                .claim_onboarding_batch_for_commit(created.id, user_id)
                .await
                .is_err()
        );

        // Finalizing physically deletes staged secret rows.
        let outcomes = vec![OnboardingItemOutcome {
            item_id: "cand_01".into(),
            name: "生产服务器".into(),
            action: "created_active".into(),
            application_id: Some(ConnectorId::new()),
            host_key_status: Some("verified_known_hosts".into()),
            observed_fingerprint: Some("SHA256:6PIh+aa6kbRXNro/PvhdLLjWT3QCxbiESdvVPpti1t4".into()),
            expected_fingerprints: vec![],
            error_stage: None,
            message: None,
        }];
        let committed = store
            .complete_onboarding_batch(ws_id, created.id, user_id, &outcomes, None)
            .await
            .unwrap();
        assert_eq!(committed.status, OnboardingBatchStatus::Committed);

        let remaining_secrets: i64 =
            sqlx::query_scalar("SELECT COUNT(*) FROM onboarding_batch_secrets WHERE batch_id = $1")
                .bind(created.id.to_string())
                .fetch_one(&store.pool)
                .await
                .unwrap();
        assert_eq!(remaining_secrets, 0);
    }
}
