//! Access and retention for previously stored execution content.
use crate::{DatabaseStore, workspace_members::member_role_tx};
use aes_gcm::{
    Aes256Gcm,
    aead::{Aead, KeyInit, Payload, generic_array::GenericArray},
};
use base64::{Engine, engine::general_purpose::STANDARD};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use sqlx::{Any, Row, Transaction};
use veilway_domain::*;

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExecutionLogPolicy {
    pub enabled: bool,
    pub retention_days: u32,
    pub max_body_bytes: usize,
    pub minimum_role: WorkspaceRole,
}
impl Default for ExecutionLogPolicy {
    fn default() -> Self {
        Self {
            enabled: true,
            retention_days: 7,
            max_body_bytes: 16_384,
            minimum_role: WorkspaceRole::Owner,
        }
    }
}
impl ExecutionLogPolicy {
    fn validate(&self) -> Result<(), DomainError> {
        if !(1..=90).contains(&self.retention_days)
            || !(1024..=65_536).contains(&self.max_body_bytes)
        {
            return Err(DomainError::validation(
                "Log retention must be 1–90 days and body limit 1024–65536 bytes",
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
fn role_rank(role: WorkspaceRole) -> u8 {
    match role {
        WorkspaceRole::Member => 0,
        WorkspaceRole::Editor => 1,
        WorkspaceRole::Owner => 2,
    }
}
async fn policy_tx(
    tx: &mut Transaction<'_, Any>,
    ws: WorkspaceId,
) -> Result<ExecutionLogPolicy, DomainError> {
    let row = sqlx::query("SELECT enabled,retention_days,max_body_bytes,minimum_role FROM workspace_log_policies WHERE workspace_id=$1").bind(ws.to_string()).fetch_optional(&mut **tx).await.map_err(db)?;
    row.map(|r| {
        let role = match r.get::<String, _>("minimum_role").as_str() {
            "member" => WorkspaceRole::Member,
            "editor" => WorkspaceRole::Editor,
            "owner" => WorkspaceRole::Owner,
            _ => return Err(DomainError::internal()),
        };
        let p = ExecutionLogPolicy {
            enabled: r.get::<i64, _>("enabled") == 1,
            retention_days: r.get::<i64, _>("retention_days") as u32,
            max_body_bytes: r.get::<i64, _>("max_body_bytes") as usize,
            minimum_role: role,
        };
        p.validate()?;
        Ok(p)
    })
    .unwrap_or_else(|| Ok(ExecutionLogPolicy::default()))
}

impl DatabaseStore {
    /// A development restart must never generate a replacement key while any
    /// encrypted credential or execution content still exists.
    pub async fn has_encrypted_material(&self) -> Result<bool, DomainError> {
        Ok(self.has_credentials().await? || sqlx::query_scalar::<_, i64>("SELECT COUNT(*) FROM (SELECT invocation_id FROM execution_logs LIMIT 1) AS existing_logs")
            .fetch_one(&self.pool).await.map_err(db)? != 0)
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
    /// None denotes an independently authenticated bootstrap/OIDC administrator.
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
        sqlx::query("INSERT INTO workspace_log_policies(workspace_id,enabled,retention_days,max_body_bytes,minimum_role) VALUES($1,$2,$3,$4,$5) ON CONFLICT(workspace_id) DO UPDATE SET enabled=$2,retention_days=$3,max_body_bytes=$4,minimum_role=$5")
            .bind(ws.to_string()).bind(i64::from(policy.enabled)).bind(i64::from(policy.retention_days)).bind(policy.max_body_bytes as i64).bind(policy.minimum_role.as_str()).execute(&mut *tx).await.map_err(db)?;
        // A shorter retention applies to existing content; increasing it never
        // resurrects or extends previously captured content.
        sqlx::query("UPDATE execution_logs SET expires_at=created_at+$2 WHERE workspace_id=$1 AND expires_at>created_at+$2").bind(ws.to_string()).bind(i64::from(policy.retention_days)*86400).execute(&mut *tx).await.map_err(db)?;
        sqlx::query("DELETE FROM execution_logs WHERE workspace_id=$1 AND expires_at<=$2")
            .bind(ws.to_string())
            .bind(now())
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
        let master = self.master_key.as_ref().ok_or_else(DomainError::internal)?;
        let key =
            Sha256::digest([b"veilway:execution-log:v1:".as_slice(), master.as_bytes()].concat());
        let cipher = Aes256Gcm::new(GenericArray::from_slice(&key));
        let encrypted = STANDARD
            .decode(row.get::<String, _>("ciphertext"))
            .map_err(|_| DomainError::internal())?;
        let nonce = STANDARD
            .decode(row.get::<String, _>("nonce"))
            .map_err(|_| DomainError::internal())?;
        if nonce.len() != 12 {
            return Err(DomainError::internal());
        }
        let aad = format!("{ws}:{invocation}");
        let raw = cipher
            .decrypt(
                GenericArray::from_slice(&nonce),
                Payload {
                    msg: &encrypted,
                    aad: aad.as_bytes(),
                },
            )
            .map_err(|_| DomainError::internal())?;
        let mut content: ExecutionLog =
            serde_json::from_slice(&raw).map_err(|_| DomainError::internal())?;
        content.expires_at = row.get("expires_at");
        tx.commit().await.map_err(db)?;
        Ok(Some(content))
    }
    pub async fn purge_execution_logs(&self, limit: u32) -> Result<u64, DomainError> {
        let result = sqlx::query("DELETE FROM execution_logs WHERE invocation_id IN (SELECT invocation_id FROM execution_logs WHERE expires_at<=$1 ORDER BY expires_at LIMIT $2)").bind(now()).bind(i64::from(limit.clamp(1,1000))).execute(&self.pool).await.map_err(db)?;
        Ok(result.rows_affected())
    }
}
