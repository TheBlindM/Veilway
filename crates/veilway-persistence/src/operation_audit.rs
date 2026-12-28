//! Durable, value-free decisions for guarded native operations.
mod denials;
use crate::{
    DatabaseStore,
    execution_logs::{policy_tx, role_rank},
    store::fmt_time,
    workspace_members::member_role_tx,
};
use serde::{Deserialize, Serialize};
use sqlx::{Any, Row, Transaction};
use time::OffsetDateTime;
use uuid::Uuid;
use veilway_domain::{Application, ConnectorId, DomainError, UserId, WorkspaceId};

fn db(_: sqlx::Error) -> DomainError {
    DomainError::internal()
}

pub struct Decision<'a> {
    pub resource: Option<veilway_domain::denial::SqlResource>,
    pub session: Uuid,
    pub sequence: u64,
    pub workspace: WorkspaceId,
    pub app: &'a Application,
    pub fingerprint: &'a str,
    pub operation: &'static str,
    pub statement_kind: Option<&'static str>,
    pub review: Option<&'a serde_json::Value>,
    pub denial: Option<&'static str>,
}

#[derive(Deserialize, Default)]
#[serde(deny_unknown_fields)]
pub struct OperationFilter {
    pub id: Option<Uuid>,
    pub reason: Option<String>,
    pub policy_revision: Option<i64>,
    pub runtime_session_id: Option<String>,
    pub application_id: Option<ConnectorId>,
    pub user_id: Option<UserId>,
    pub device_id: Option<String>,
    pub session_id: Option<Uuid>,
    pub decision: Option<String>,
    pub protocol: Option<String>,
    pub operation: Option<String>,
    pub outcome: Option<String>,
    pub since: Option<i64>,
    pub limit: Option<u32>,
    pub offset: Option<u32>,
}

#[derive(Serialize)]
pub struct OperationRecord {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub denial_detail: Option<veilway_domain::denial::DenialDetail>,
    pub id: String,
    pub session_id: String,
    pub sequence: i64,
    pub application_id: String,
    pub application_name: String,
    pub user_id: Option<String>,
    pub user_name: Option<String>,
    pub client_type: Option<String>,
    pub device_id: String,
    pub runtime_session_id: Option<String>,
    pub policy_revision: i64,
    pub template_id: Option<String>,
    pub template_version: Option<i64>,
    pub review: Option<serde_json::Value>,
    pub protocol: String,
    pub operation: String,
    pub statement_kind: Option<String>,
    pub decision: String,
    pub reason: String,
    pub outcome: String,
    pub delivery_interrupted: bool,
    pub rows: Option<i64>,
    pub bytes: Option<i64>,
    pub latency_ms: Option<i64>,
    pub occurred_at: String,
}

pub(crate) async fn published_policy_tx(
    tx: &mut Transaction<'_, Any>,
    app: &Application,
    versions: Option<&std::collections::BTreeMap<String, String>>,
) -> Result<Option<String>, DomainError> {
    let denied = || DomainError::capability_denied("Application access policy needs verification");
    let row=sqlx::query("SELECT policy_json,fingerprint,checked_credentials,template_json FROM application_policy_versions WHERE application_id=$1 AND revision=$2")
        .bind(app.id.to_string()).bind(app.config_version as i64).fetch_optional(&mut **tx).await.map_err(db)?.ok_or_else(denied)?;
    let raw: String = row.try_get(0).map_err(db)?;
    let stored: serde_json::Value = serde_json::from_str(&raw).map_err(|_| denied())?;
    let template: Option<String> = row.try_get(3).map_err(db)?;
    if template
        .as_deref()
        .map(serde_json::from_str::<serde_json::Value>)
        .transpose()
        .map_err(|_| denied())?
        .as_ref()
        != app.config.get("permission_template")
    {
        return Err(denied());
    }
    let policy = app.access_policy()?;
    if policy.is_none() {
        return if stored == serde_json::json!({"kind":"transparent"}) {
            Ok(None)
        } else {
            Err(denied())
        };
    }
    if stored != app.config["access_policy"] || policy.is_some_and(|p| p.empty()) {
        return Err(denied());
    }
    let fingerprint: Option<String> = row.try_get(1).map_err(db)?;
    let credentials: Option<String> = row.try_get(2).map_err(db)?;
    if let Some(v) = versions
        && credentials.as_deref() != Some(&serde_json::to_string(v).map_err(|_| denied())?)
    {
        return Err(denied());
    }
    Ok(Some(
        fingerprint.filter(|f| !f.is_empty()).ok_or_else(denied)?,
    ))
}

impl DatabaseStore {
    pub async fn policy_fingerprint(
        &self,
        app: &Application,
        versions: &std::collections::BTreeMap<String, String>,
    ) -> Result<String, DomainError> {
        let mut tx = self.pool.begin().await.map_err(db)?;
        let value = published_policy_tx(&mut tx, app, Some(versions)).await?;
        tx.commit().await.map_err(db)?;
        value.ok_or_else(DomainError::internal)
    }

    /// Only the current catalog can be invalidated by a running session.
    /// An old session cannot erase a freshly verified replacement.
    pub async fn invalidate_catalog(
        &self,
        app: &Application,
        signature: &str,
    ) -> Result<(), DomainError> {
        let _gate = self.operation_barrier().write_owned().await;
        let updated = sqlx::query(
            "UPDATE application_policy_versions SET fingerprint=NULL,check_id=NULL
           WHERE application_id=$1 AND revision=$2 AND fingerprint=$3",
        )
        .bind(app.id.to_string())
        .bind(app.config_version as i64)
        .bind(signature)
        .execute(&self.pool)
        .await
        .map_err(db)?;
        if updated.rows_affected() != 0 {
            self.notify_connection_change()
        }
        Ok(())
    }

    pub async fn start_policy_check(&self, app: &Application) -> Result<String, DomainError> {
        let check = Uuid::new_v4().to_string();
        let result = sqlx::query(
            "UPDATE application_policy_versions SET check_id=$1 WHERE application_id=$2 AND revision=$3",
        )
        .bind(&check)
        .bind(app.id.to_string())
        .bind(app.config_version as i64)
        .execute(&self.pool)
        .await
        .map_err(db)?;
        if result.rows_affected() != 1 {
            return Err(DomainError::conflict("Missing Application policy version"));
        }
        Ok(check)
    }

    pub async fn record_operation(&self, d: Decision<'_>) -> Result<Uuid, DomainError> {
        let id = Uuid::now_v7();
        let (payload, nonce) = if d.denial == Some("RESOURCE_DENIED")
            && let Some(resource) = d.resource
        {
            let data = serde_json::to_vec(&resource).map_err(|_| DomainError::internal())?;
            let (payload, nonce) = self.keyring()?.encrypt_text_envelope(
                &data,
                format!("veilway:denial:v1:{}:{id}", d.workspace).as_bytes(),
            )?;
            (Some(payload), Some(nonce))
        } else {
            (None, None)
        };
        let review = d.review.map(serde_json::Value::to_string);
        let _writer = self.writer.lock().await;
        let mut tx = self.pool.begin().await.map_err(db)?;
        crate::agent_identity::lock_guard(&mut tx).await?;
        let policy = policy_tx(&mut tx, d.workspace).await?;
        let now = OffsetDateTime::now_utc();
        let inserted=sqlx::query(
            "INSERT INTO operation_decisions(id,workspace_id,session_id,sequence,application_id,
               policy_revision,operation,decision,reason,occurred_at,expires_at,statement_kind,review_json,resource_payload,resource_nonce)
             SELECT $1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$14,$15,$16 FROM connection_sessions c
             WHERE c.id=$3 AND c.workspace_id=$2 AND c.application_id=$5 AND c.config_version=$6
               AND c.status='active' AND c.protocol IN ('mysql','postgres','redis','http','ssh') AND ($8='deny' OR c.established_at IS NOT NULL)
               AND ($8='deny' OR EXISTS(
                  SELECT 1 FROM application_policy_versions p JOIN applications a ON a.id=p.application_id AND a.config_version=p.revision
                  WHERE p.application_id=$5 AND p.revision=$6 AND p.fingerprint=$13
                    AND json_extract(a.policy,'$.enabled')=1 AND json_extract(a.connection_state,'$.state')='connected'))")
            .bind(id.to_string()).bind(d.workspace.to_string()).bind(d.session.to_string())
            .bind(d.sequence as i64).bind(d.app.id.to_string()).bind(d.app.config_version as i64)
            .bind(d.operation).bind(if d.denial.is_some(){"deny"}else{"allow"})
            .bind(d.denial.unwrap_or("ALLOWED")).bind(fmt_time(&now))
            .bind(now.unix_timestamp()+i64::from(policy.retention_days)*86400)
            .bind(d.statement_kind).bind(d.fingerprint).bind(review).bind(payload).bind(nonce).execute(&mut *tx).await.map_err(db)?;
        if inserted.rows_affected() != 1 {
            return Err(DomainError::internal());
        }
        tx.commit().await.map_err(db)?;
        Ok(id)
    }

    pub async fn complete_operation(
        &self,
        id: Uuid,
        outcome: &'static str,
        rows: u64,
        bytes: u64,
        latency_ms: u64,
    ) -> Result<(), DomainError> {
        let _writer = self.writer.lock().await;
        let result = sqlx::query(
            "INSERT INTO operation_outcomes(operation_id,outcome,row_count,byte_count,latency_ms)
              SELECT id,$2,$3,$4,$5 FROM operation_decisions WHERE id=$1 AND decision='allow'",
        )
        .bind(id.to_string())
        .bind(outcome)
        .bind(rows as i64)
        .bind(bytes as i64)
        .bind(latency_ms as i64)
        .execute(&self.pool)
        .await
        .map_err(db)?;
        if result.rows_affected() != 1 {
            return Err(DomainError::internal());
        }
        Ok(())
    }

    pub async fn operation_interrupted(&self, id: Uuid) -> Result<(), DomainError> {
        let _writer = self.writer.lock().await;
        sqlx::query("UPDATE operation_outcomes SET delivery_interrupted=1 WHERE operation_id=$1")
            .bind(id.to_string())
            .execute(&self.pool)
            .await
            .map_err(db)?;
        Ok(())
    }

    pub async fn operations(
        &self,
        ws: WorkspaceId,
        actor: Option<UserId>,
        f: &OperationFilter,
    ) -> Result<Vec<OperationRecord>, DomainError> {
        let limit = f.limit.unwrap_or(50);
        if !(1..=100).contains(&limit)
            || f.offset.unwrap_or(0) > 100_000
            || f.decision
                .as_deref()
                .is_some_and(|s| !matches!(s, "allow" | "deny"))
            || f.policy_revision.is_some_and(|rev| rev <= 0)
            || [
                &f.outcome,
                &f.device_id,
                &f.operation,
                &f.reason,
                &f.runtime_session_id,
            ]
            .into_iter()
            .flatten()
            .any(|s| s.len() > 80)
        {
            return Err(DomainError::validation("Invalid operation audit filters"));
        }
        let since = f
            .since
            .map(OffsetDateTime::from_unix_timestamp)
            .transpose()
            .map_err(|_| DomainError::validation("Invalid audit timestamp"))?;
        let mut tx = self.pool.begin().await.map_err(db)?;
        let policy = policy_tx(&mut tx, ws).await?;
        if let Some(actor) = actor
            && role_rank(member_role_tx(&mut tx, ws, actor).await?) < role_rank(policy.minimum_role)
        {
            return Err(DomainError::capability_denied(
                "Operation audit access is restricted",
            ));
        }
        let rows=sqlx::query(
            "WITH records AS (
               SELECT d.*, json_extract(p.template_json,'$.id') AS template_id, json_extract(p.template_json,'$.version') AS template_version,c.protocol,c.context_json,c.user_id,c.device_id,
                   CASE WHEN d.decision='deny' THEN 'not_sent' ELSE COALESCE(o.outcome,'unknown') END AS result,
                   o.row_count,o.byte_count,o.latency_ms,COALESCE(o.delivery_interrupted,0) AS interrupted
               FROM operation_decisions d JOIN connection_sessions c ON c.id=d.session_id AND c.workspace_id=d.workspace_id
               LEFT JOIN application_policy_versions p ON p.application_id=d.application_id AND p.revision=d.policy_revision
               LEFT JOIN operation_outcomes o ON o.operation_id=d.id
               WHERE d.workspace_id=$1 AND d.expires_at>$2
                 AND ($3 IS NULL OR d.application_id=$3) AND ($4 IS NULL OR d.session_id=$4)
                 AND ($5 IS NULL OR d.decision=$5) AND ($6 IS NULL OR d.occurred_at>=$6)
                 AND ($7 IS NULL OR c.user_id=$7) AND ($8 IS NULL OR c.device_id=$8)
                 AND ($9 IS NULL OR d.operation=$9)
                 AND ($10 IS NULL OR d.id=$10)
                 AND ($11 IS NULL OR d.reason=$11)
                 AND ($12 IS NULL OR d.policy_revision=$12)
                 AND ($13 IS NULL OR json_extract(c.context_json,'$.runtime_session_id')=$13))
             SELECT * FROM records WHERE ($14 IS NULL OR result=$14) AND ($15 IS NULL OR protocol=$15)
             ORDER BY occurred_at DESC,id DESC LIMIT $16 OFFSET $17")
            .bind(ws.to_string()).bind(OffsetDateTime::now_utc().unix_timestamp())
            .bind(f.application_id.map(|x|x.to_string())).bind(f.session_id.map(|x|x.to_string()))
            .bind(f.decision.as_deref()).bind(since.as_ref().map(fmt_time)).bind(f.user_id.map(|x|x.to_string()))
            .bind(f.device_id.as_deref()).bind(f.operation.as_deref())
            .bind(f.id.map(|x|x.to_string())).bind(f.reason.as_deref()).bind(f.policy_revision)
            .bind(f.runtime_session_id.as_deref()).bind(f.outcome.as_deref()).bind(f.protocol.as_deref())
            .bind(i64::from(limit)).bind(i64::from(f.offset.unwrap_or(0))).fetch_all(&mut *tx).await.map_err(db)?;
        tx.commit().await.map_err(db)?;
        let ids = rows
            .iter()
            .filter(|r| r.get::<String, _>("decision") == "deny")
            .map(|r| r.get::<String, _>("id"))
            .collect();
        let mut details = self.denial_details(ws, ids, None).await?;
        rows.into_iter()
            .map(|r| {
                let context: veilway_domain::AuditContext =
                    serde_json::from_str(&r.try_get::<String, _>("context_json").map_err(db)?)
                        .map_err(|_| DomainError::internal())?;
                Ok(OperationRecord {
                    denial_detail: details.remove(&r.get::<String, _>("id")),
                    id: r.try_get("id").map_err(db)?,
                    session_id: r.try_get("session_id").map_err(db)?,
                    sequence: r.try_get("sequence").map_err(db)?,
                    application_id: r.try_get("application_id").map_err(db)?,
                    application_name: context.application_name.unwrap_or_default(),
                    user_id: r.try_get("user_id").map_err(db)?,
                    user_name: context.user_name,
                    device_id: r.try_get("device_id").map_err(db)?,
                    client_type: context.client_type,
                    runtime_session_id: context.runtime_session_id,
                    review: r
                        .try_get::<Option<String>, _>("review_json")
                        .map_err(db)?
                        .as_deref()
                        .map(serde_json::from_str)
                        .transpose()
                        .map_err(|_| DomainError::internal())?,
                    template_id: r.try_get("template_id").map_err(db)?,
                    template_version: r.try_get("template_version").map_err(db)?,
                    policy_revision: r.try_get("policy_revision").map_err(db)?,
                    protocol: r.try_get("protocol").map_err(db)?,
                    operation: r.try_get("operation").map_err(db)?,
                    statement_kind: r.try_get("statement_kind").map_err(db)?,
                    decision: r.try_get("decision").map_err(db)?,
                    reason: r.try_get("reason").map_err(db)?,
                    outcome: r.try_get("result").map_err(db)?,
                    delivery_interrupted: r.try_get::<i64, _>("interrupted").map_err(db)? != 0,
                    rows: r.try_get("row_count").map_err(db)?,
                    bytes: r.try_get("byte_count").map_err(db)?,
                    latency_ms: r.try_get("latency_ms").map_err(db)?,
                    occurred_at: r.try_get("occurred_at").map_err(db)?,
                })
            })
            .collect()
    }

    pub async fn purge_operation_audits(&self) -> Result<(), DomainError> {
        sqlx::query("DELETE FROM operation_decisions WHERE id IN (SELECT id FROM operation_decisions WHERE expires_at<=$1 LIMIT 1000)")
            .bind(OffsetDateTime::now_utc().unix_timestamp()).execute(&self.pool).await.map_err(db)?;
        sqlx::query("DELETE FROM application_policy_versions AS p WHERE NOT EXISTS (SELECT 1 FROM applications a WHERE a.id=p.application_id AND a.config_version=p.revision)
            AND NOT EXISTS (SELECT 1 FROM operation_decisions d WHERE d.application_id=p.application_id AND d.policy_revision=p.revision)")
            .execute(&self.pool).await.map_err(db)?;
        Ok(())
    }
}
