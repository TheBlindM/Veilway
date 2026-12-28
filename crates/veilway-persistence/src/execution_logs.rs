//! Access and retention for previously stored execution content.
use crate::{
    DatabaseStore, credential_encryption::is_text_envelope_for, workspace_members::member_role_tx,
};
use serde::{Deserialize, Serialize};
use sqlx::{Any, Row, Transaction};
use veilway_domain::*;

fn default_quota_mib() -> u32 {
    1024
}

fn default_true() -> bool {
    true
}

fn default_max_summary_bytes() -> usize {
    DEFAULT_MAX_SUMMARY_BYTES
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExecutionLogPolicy {
    pub enabled: bool,
    pub retention_days: u32,
    pub max_body_bytes: usize,
    pub minimum_role: WorkspaceRole,
    #[serde(default = "default_true")]
    pub record_protocol_activity: bool,
    #[serde(default)]
    pub record_protocol_content: bool,
    #[serde(default = "default_quota_mib")]
    pub recording_quota_mib: u32,
    #[serde(default)]
    pub record_terminal_output: bool,
    #[serde(default)]
    pub backpressure_mode: BackpressureMode,
    #[serde(default = "default_max_summary_bytes")]
    pub max_summary_bytes: usize,
}
impl Default for ExecutionLogPolicy {
    fn default() -> Self {
        Self {
            enabled: true,
            retention_days: 7,
            max_body_bytes: 16_384,
            minimum_role: WorkspaceRole::Owner,
            record_protocol_activity: true,
            record_protocol_content: false,
            recording_quota_mib: default_quota_mib(),
            record_terminal_output: false,
            backpressure_mode: BackpressureMode::BestEffort,
            max_summary_bytes: DEFAULT_MAX_SUMMARY_BYTES,
        }
    }
}
impl ExecutionLogPolicy {
    fn validate(&self) -> Result<(), DomainError> {
        if !(1..=1_048_576).contains(&self.recording_quota_mib) {
            return Err(DomainError::validation(
                "Recording quota must be 1–1048576 MiB",
            ));
        }
        if !(1..=90).contains(&self.retention_days)
            || !(1024..=65_536).contains(&self.max_body_bytes)
            || !(MIN_MAX_SUMMARY_BYTES..=MAX_MAX_SUMMARY_BYTES).contains(&self.max_summary_bytes)
        {
            return Err(DomainError::validation(
                "Log retention must be 1–90 days, body limit 1024–65536 bytes, and activity summary limit 256–16384 bytes",
            ));
        }
        Ok(())
    }
}
#[derive(Debug, Serialize, Deserialize)]
pub struct LogBody {
    pub text: String,
    pub truncated: bool,
}
#[derive(Debug, Serialize, Deserialize)]
pub struct ExecutionLog {
    pub input: LogBody,
    pub output: Option<LogBody>,
    pub redacted: bool,
    pub expires_at: i64,
}
fn db(_: sqlx::Error) -> DomainError {
    DomainError::internal()
}
fn now() -> i64 {
    time::OffsetDateTime::now_utc().unix_timestamp()
}
pub(crate) fn role_rank(role: WorkspaceRole) -> u8 {
    match role {
        WorkspaceRole::Member => 0,
        WorkspaceRole::Editor => 1,
        WorkspaceRole::Owner => 2,
    }
}
pub(crate) async fn policy_tx(
    tx: &mut Transaction<'_, Any>,
    ws: WorkspaceId,
) -> Result<ExecutionLogPolicy, DomainError> {
    let row = sqlx::query("SELECT enabled,retention_days,max_body_bytes,minimum_role,record_protocol_activity,record_terminal_output,backpressure_mode,max_summary_bytes,record_protocol_content,recording_quota_mib FROM workspace_log_policies WHERE workspace_id=$1").bind(ws.to_string()).fetch_optional(&mut **tx).await.map_err(db)?;
    row.map(|r| {
        let role = match r.get::<String, _>("minimum_role").as_str() {
            "member" => WorkspaceRole::Member,
            "editor" => WorkspaceRole::Editor,
            "owner" => WorkspaceRole::Owner,
            _ => return Err(DomainError::internal()),
        };
        let backpressure_mode =
            BackpressureMode::parse(r.get::<String, _>("backpressure_mode").as_str())?;
        let p = ExecutionLogPolicy {
            enabled: r.get::<i64, _>("enabled") == 1,
            retention_days: r.get::<i64, _>("retention_days") as u32,
            max_body_bytes: r.get::<i64, _>("max_body_bytes") as usize,
            minimum_role: role,
            record_protocol_activity: r.get::<i64, _>("record_protocol_activity") == 1,
            record_protocol_content: r.get::<i64, _>("record_protocol_content") == 1,
            recording_quota_mib: r.get::<i64, _>("recording_quota_mib") as u32,
            record_terminal_output: r.get::<i64, _>("record_terminal_output") == 1,
            backpressure_mode,
            max_summary_bytes: r.get::<i64, _>("max_summary_bytes") as usize,
        };
        p.validate()?;
        Ok(p)
    })
    .unwrap_or_else(|| Ok(ExecutionLogPolicy::default()))
}

impl DatabaseStore {
    /// A development restart must never generate a replacement key while any
    /// encrypted credential, two-factor secret or execution content still exists.
    pub async fn has_encrypted_material(&self) -> Result<bool, DomainError> {
        if self.has_credentials().await? {
            return Ok(true);
        }
        let logs: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM (SELECT invocation_id FROM execution_logs LIMIT 1) AS existing_logs",
        )
        .fetch_one(&self.pool)
        .await
        .map_err(db)?;
        if logs != 0 {
            return Ok(true);
        }
        let totp: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM (SELECT user_id FROM account_totp LIMIT 1) AS existing_totp",
        )
        .fetch_one(&self.pool)
        .await
        .map_err(db)?;
        if totp != 0 {
            return Ok(true);
        }
        let recordings: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM (SELECT id FROM session_recordings UNION ALL SELECT id FROM operation_decisions WHERE resource_payload IS NOT NULL LIMIT 1) AS existing_recordings",
        )
        .fetch_one(&self.pool)
        .await
        .map_err(db)?;
        if recordings != 0 {
            return Ok(true);
        }
        self.has_secret_backends().await
    }

    pub async fn verify_execution_log_key(&self) -> Result<(), DomainError> {
        let row = sqlx::query(
            "SELECT workspace_id,invocation_id FROM execution_logs WHERE expires_at>$1 LIMIT 1",
        )
        .bind(now())
        .fetch_optional(&self.pool)
        .await
        .map_err(db)?;
        if let Some(row) = row {
            let ws = row
                .get::<String, _>("workspace_id")
                .parse()
                .map_err(|_| DomainError::internal())?;
            let id = row
                .get::<String, _>("invocation_id")
                .parse()
                .map_err(|_| DomainError::internal())?;
            self.execution_log(ws, id, None).await.map_err(|_| {
                DomainError::validation("master key does not decrypt existing execution logs")
            })?;
        }
        Ok(())
    }

    pub async fn execution_log_policy(
        &self,
        ws: WorkspaceId,
    ) -> Result<ExecutionLogPolicy, DomainError> {
        let mut tx = self.pool.begin().await.map_err(db)?;
        policy_tx(&mut tx, ws).await
    }
    /// None denotes an independently authenticated OIDC administrator.
    pub async fn update_execution_log_policy(
        &self,
        ws: WorkspaceId,
        actor: Option<UserId>,
        policy: &ExecutionLogPolicy,
    ) -> Result<(), DomainError> {
        policy.validate()?;
        let mut tx = self.pool.begin().await.map_err(db)?;
        crate::agent_identity::lock_guard(&mut tx).await?;
        if let Some(actor) = actor
            && member_role_tx(&mut tx, ws, actor).await? != WorkspaceRole::Owner
        {
            return Err(DomainError::capability_denied(
                "Only the workspace owner can change execution logging",
            ));
        }
        sqlx::query("INSERT INTO workspace_log_policies (
            workspace_id,enabled,retention_days,max_body_bytes,minimum_role,record_protocol_activity,
            record_terminal_output,backpressure_mode,max_summary_bytes,record_protocol_content,recording_quota_mib
        ) VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11) ON CONFLICT(workspace_id) DO UPDATE SET
            enabled=$2,retention_days=$3,max_body_bytes=$4,minimum_role=$5,record_protocol_activity=$6,
            record_terminal_output=$7,backpressure_mode=$8,max_summary_bytes=$9,record_protocol_content=$10,
            recording_quota_mib=$11")
            .bind(ws.to_string())
            .bind(i64::from(policy.enabled))
            .bind(i64::from(policy.retention_days))
            .bind(policy.max_body_bytes as i64)
            .bind(policy.minimum_role.as_str())
            .bind(i64::from(policy.record_protocol_activity))
            .bind(i64::from(policy.record_terminal_output))
            .bind(policy.backpressure_mode.as_str())
            .bind(policy.max_summary_bytes as i64)
            .bind(i64::from(policy.record_protocol_content && policy.record_protocol_activity && policy.enabled))
            .bind(i64::from(policy.recording_quota_mib))
            .execute(&mut *tx)
            .await
            .map_err(db)?;
        // A shorter retention applies to existing content; increasing it never
        // resurrects or extends previously captured content.
        let retention_secs = i64::from(policy.retention_days) * 86400;
        let max_expiry = now() + retention_secs;
        sqlx::query("UPDATE execution_logs SET expires_at=created_at+$2 WHERE workspace_id=$1 AND expires_at>created_at+$2").bind(ws.to_string()).bind(retention_secs).execute(&mut *tx).await.map_err(db)?;
        sqlx::query("DELETE FROM execution_logs WHERE workspace_id=$1 AND expires_at<=$2")
            .bind(ws.to_string())
            .bind(now())
            .execute(&mut *tx)
            .await
            .map_err(db)?;
        sqlx::query(
            "UPDATE session_recordings SET expires_at=$2 WHERE workspace_id=$1 AND expires_at>$2",
        )
        .bind(ws.to_string())
        .bind(max_expiry)
        .execute(&mut *tx)
        .await
        .map_err(db)?;
        sqlx::query("UPDATE connection_sessions SET recording_expires_at=$2 WHERE workspace_id=$1 AND recording_expires_at IS NOT NULL AND recording_expires_at>$2")
            .bind(ws.to_string())
            .bind(max_expiry)
            .execute(&mut *tx)
            .await
            .map_err(db)?;
        tx.commit().await.map_err(db)
    }
    pub async fn execution_log(
        &self,
        ws: WorkspaceId,
        invocation: InvocationId,
        actor: Option<UserId>,
    ) -> Result<Option<ExecutionLog>, DomainError> {
        let mut tx = self.pool.begin().await.map_err(db)?;
        crate::agent_identity::lock_guard(&mut tx).await?;
        let policy = policy_tx(&mut tx, ws).await?;
        if let Some(actor) = actor
            && role_rank(member_role_tx(&mut tx, ws, actor).await?) < role_rank(policy.minimum_role)
        {
            return Err(DomainError::capability_denied(
                "Execution content access is restricted by the workspace owner",
            ));
        }
        let row=sqlx::query("SELECT ciphertext,nonce,expires_at FROM execution_logs WHERE workspace_id=$1 AND invocation_id=$2 AND expires_at>$3").bind(ws.to_string()).bind(invocation.to_string()).bind(now()).fetch_optional(&mut *tx).await.map_err(db)?;
        let Some(row) = row else {
            return Ok(None);
        };
        let ring = self.keyring()?;
        let ciphertext: String = row.get("ciphertext");
        let nonce: String = row.get("nonce");
        let aad = format!("{ws}:{invocation}");
        let (raw, _) = ring.decrypt_execution_log(&ciphertext, &nonce, aad.as_bytes())?;
        let mut content: ExecutionLog =
            serde_json::from_slice(&raw).map_err(|_| DomainError::internal())?;
        content.expires_at = row.get("expires_at");
        tx.commit().await.map_err(db)?;
        Ok(Some(content))
    }

    pub(crate) async fn backfill_execution_log_encryption(&self) -> Result<usize, DomainError> {
        let ring = self.keyring()?;
        let rows = sqlx::query(
            "SELECT workspace_id, invocation_id, ciphertext, nonce FROM execution_logs WHERE expires_at > $1",
        )
        .bind(now())
        .fetch_all(&self.pool)
        .await
        .map_err(db)?;
        let mut rewritten = 0;
        for row in rows {
            let ws_str: String = row.get("workspace_id");
            let inv_str: String = row.get("invocation_id");
            let ct: String = row.get("ciphertext");
            let nonce: String = row.get("nonce");
            if is_text_envelope_for(&ct, ring.primary().fingerprint()) {
                continue;
            }
            let aad = format!("{ws_str}:{inv_str}");
            let (plain, needs_reencrypt) =
                ring.decrypt_execution_log(&ct, &nonce, aad.as_bytes())?;
            if !needs_reencrypt {
                continue;
            }
            let (new_ct, new_nonce) = ring.encrypt_execution_log(&plain, aad.as_bytes())?;
            let affected = sqlx::query(
                "UPDATE execution_logs SET ciphertext = $1, nonce = $2
                 WHERE workspace_id = $3 AND invocation_id = $4 AND ciphertext = $5 AND nonce = $6",
            )
            .bind(&new_ct)
            .bind(&new_nonce)
            .bind(&ws_str)
            .bind(&inv_str)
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
    pub async fn purge_execution_logs(&self, limit: u32) -> Result<u64, DomainError> {
        let result = sqlx::query("DELETE FROM execution_logs WHERE invocation_id IN (SELECT invocation_id FROM execution_logs WHERE expires_at<=$1 ORDER BY expires_at LIMIT $2)").bind(now()).bind(i64::from(limit.clamp(1,1000))).execute(&self.pool).await.map_err(db)?;
        Ok(result.rows_affected())
    }
}
