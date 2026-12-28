//! Owner-only schedules. Completion and publication share a transaction.
use super::{audit_change, db, inventory, uuid};
use crate::{AdminAuthEvent, DatabaseStore};
use sqlx::{Any, Row, Transaction, any::AnyRow};
use time::OffsetDateTime;
use uuid::Uuid;
use veilway_domain::{
    Application, ConnectorId, CredentialId, CredentialKind, DomainError, UserId, WorkspaceId,
};

fn changed() -> DomainError {
    DomainError::conflict("JumpServer sync schedule changed, refresh before continuing")
}

fn unavailable() -> DomainError {
    DomainError::capability_denied("JumpServer sync credential is unavailable or does not match")
}

fn now() -> i64 {
    OffsetDateTime::now_utc().unix_timestamp()
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub struct JumpSyncCredential {
    pub id: CredentialId,
    pub kind: CredentialKind,
    revision: i64,
}

async fn credential(
    tx: &mut Transaction<'_, Any>,
    app: &Application,
    user: UserId,
    id: CredentialId,
    kind: CredentialKind,
) -> Result<JumpSyncCredential, DomainError> {
    if !matches!(
        kind,
        CredentialKind::AccessKey | CredentialKind::Password | CredentialKind::Token
    ) {
        return Err(unavailable());
    }
    // A shared application does not authorize forwarding its credentials.
    let revision: i64 = sqlx::query_scalar(
        "SELECT revision FROM credentials WHERE id=$1 AND workspace_id=$2 AND owner_user_id=$3
         AND material_owner_id=$3 AND kind=$4 AND enabled=1 AND bound_application_id IS NULL",
    )
    .bind(id.to_string())
    .bind(app.workspace_id.to_string())
    .bind(user.to_string())
    .bind(kind.to_string())
    .fetch_optional(&mut **tx)
    .await
    .map_err(db)?
    .ok_or_else(unavailable)?;
    Ok(JumpSyncCredential { id, kind, revision })
}

pub struct JumpSyncSchedule {
    pub id: Uuid,
    pub app: ConnectorId,
    pub workspace: WorkspaceId,
    pub user: UserId,
    pub credential_id: CredentialId,
    pub credential_name: String,
    pub config_version: u64,
    pub base_url: String,
    pub ca_pem: Option<String>,
    pub http_consent: bool,
    pub upstream_user: Uuid,
    pub org_id: Uuid,
    pub org_name: String,
    pub interval_minutes: i64,
    pub last_synced_at: i64,
    pub next_run_at: i64,
    pub last_error: Option<String>,
    pub paused: bool,
    lease: Option<String>,
}

const SELECT_PLAN: &str = "SELECT s.*, a.workspace_id, c.name AS credential_name
    FROM jump_sync_schedules s
    JOIN applications a ON a.id=s.application_id AND a.owner_user_id=s.user_id
    JOIN credentials c ON c.id=s.credential_id AND c.workspace_id=a.workspace_id AND c.owner_user_id=s.user_id
    WHERE s.application_id=$1 AND s.user_id=$2";

fn decode(row: AnyRow) -> Result<JumpSyncSchedule, DomainError> {
    let id = |field: &str| uuid(row.try_get(field).map_err(db)?);
    Ok(JumpSyncSchedule {
        id: id("id")?,
        app: ConnectorId(id("application_id")?),
        workspace: WorkspaceId(id("workspace_id")?),
        user: UserId(id("user_id")?),
        credential_id: CredentialId(id("credential_id")?),
        credential_name: row.try_get("credential_name").map_err(db)?,
        config_version: row.try_get::<i64, _>("config_version").map_err(db)? as u64,
        base_url: row.try_get("base_url").map_err(db)?,
        ca_pem: row.try_get("ca_pem").map_err(db)?,
        http_consent: row.try_get::<i64, _>("http_consent").map_err(db)? == 1,
        upstream_user: id("upstream_user")?,
        org_id: id("org_id")?,
        org_name: row.try_get("org_name").map_err(db)?,
        interval_minutes: row.try_get("interval_minutes").map_err(db)?,
        last_synced_at: row.try_get("last_synced_at").map_err(db)?,
        next_run_at: row.try_get("next_run_at").map_err(db)?,
        last_error: row.try_get("last_error").map_err(db)?,
        paused: row.try_get::<i64, _>("paused").map_err(db)? == 1,
        lease: row.try_get("lease_id").map_err(db)?,
    })
}

pub enum JumpSyncPlan<'a> {
    Once,
    Set {
        previous: Option<Uuid>,
        base_url: &'a str,
        ca_pem: Option<&'a str>,
        http_consent: bool,
        upstream_user: Uuid,
        org_name: &'a str,
        interval_minutes: u16,
    },
    Complete {
        schedule: &'a JumpSyncSchedule,
        org_name: &'a str,
    },
}

pub struct JumpSyncWrite<'a> {
    pub credential: JumpSyncCredential,
    pub plan: JumpSyncPlan<'a>,
}

impl JumpSyncWrite<'_> {
    pub(super) async fn apply(
        self,
        tx: &mut Transaction<'_, Any>,
        app: &Application,
        user: UserId,
        org_id: Uuid,
    ) -> Result<(), DomainError> {
        let c = self.credential;
        if credential(tx, app, user, c.id, c.kind).await? != c {
            return Err(unavailable());
        }
        let at = now();
        match self.plan {
            JumpSyncPlan::Once => {}
            _ if c.kind != CredentialKind::AccessKey || org_id.is_nil() => {
                return Err(unavailable());
            }
            JumpSyncPlan::Set {
                previous,
                base_url,
                ca_pem,
                http_consent,
                upstream_user,
                org_name,
                interval_minutes,
            } => {
                if !(5..=1440).contains(&interval_minutes) || upstream_user.is_nil() {
                    return Err(changed());
                }
                if let Some(id) = previous {
                    remove(tx, app, user, id).await?;
                }
                let inserted = sqlx::query(
                    "INSERT INTO jump_sync_schedules
                     (application_id,id,config_version,user_id,credential_id,base_url,ca_pem,http_consent,
                      upstream_user,org_id,org_name,interval_minutes,last_synced_at,next_run_at)
                     VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14)
                     ON CONFLICT(application_id) DO NOTHING",
                )
                .bind(app.id.to_string())
                .bind(Uuid::now_v7().to_string())
                .bind(app.config_version as i64)
                .bind(user.to_string())
                .bind(c.id.to_string())
                .bind(base_url)
                .bind(ca_pem)
                .bind(i64::from(http_consent))
                .bind(upstream_user.to_string())
                .bind(org_id.to_string())
                .bind(org_name)
                .bind(i64::from(interval_minutes))
                .bind(at)
                .bind(at + i64::from(interval_minutes) * 60)
                .execute(&mut **tx)
                .await
                .map_err(db)?;
                if inserted.rows_affected() != 1 {
                    return Err(changed());
                }
            }
            JumpSyncPlan::Complete { schedule, org_name } => {
                let updated = sqlx::query(
                    "UPDATE jump_sync_schedules SET org_name=$1,last_synced_at=$2,next_run_at=$2+interval_minutes*60,
                     last_error=NULL,paused=0,lease_id=NULL,lease_until=0
                     WHERE id=$3 AND lease_id=$4 AND application_id=$5 AND config_version=$6 AND user_id=$7
                     AND credential_id=$8 AND org_id=$9 AND lease_until>$2",
                )
                .bind(org_name)
                .bind(at)
                .bind(schedule.id.to_string())
                .bind(&schedule.lease)
                .bind(app.id.to_string())
                .bind(app.config_version as i64)
                .bind(user.to_string())
                .bind(c.id.to_string())
                .bind(org_id.to_string())
                .execute(&mut **tx)
                .await
                .map_err(db)?;
                if updated.rows_affected() != 1 {
                    return Err(changed());
                }
            }
        }
        Ok(())
    }
}

async fn remove(
    tx: &mut Transaction<'_, Any>,
    app: &Application,
    user: UserId,
    id: Uuid,
) -> Result<(), DomainError> {
    let deleted = sqlx::query(
        "DELETE FROM jump_sync_schedules WHERE application_id=$1 AND user_id=$2 AND id=$3",
    )
    .bind(app.id.to_string())
    .bind(user.to_string())
    .bind(id.to_string())
    .execute(&mut **tx)
    .await
    .map_err(db)?;
    if deleted.rows_affected() != 1 {
        return Err(changed());
    }
    Ok(())
}

impl DatabaseStore {
    pub async fn jump_sync_credential(
        &self,
        app: &Application,
        user: UserId,
        id: CredentialId,
        kind: CredentialKind,
    ) -> Result<JumpSyncCredential, DomainError> {
        let mut tx = self.pool.begin().await.map_err(db)?;
        inventory(&mut tx, app.id, user, Some(app), true).await?;
        let c = credential(&mut tx, app, user, id, kind).await?;
        tx.commit().await.map_err(db)?;
        Ok(c)
    }

    pub async fn jump_sync_schedule(
        &self,
        app: ConnectorId,
        user: UserId,
    ) -> Result<Option<JumpSyncSchedule>, DomainError> {
        sqlx::query(SELECT_PLAN)
            .bind(app.to_string())
            .bind(user.to_string())
            .fetch_optional(&self.pool)
            .await
            .map_err(db)?
            .map(decode)
            .transpose()
    }

    pub async fn unschedule_jump_sync(
        &self,
        app: &Application,
        user: UserId,
        id: Uuid,
        audit: &AdminAuthEvent,
    ) -> Result<(), DomainError> {
        let mut tx = self.application_transaction(app.workspace_id).await?;
        inventory(&mut tx, app.id, user, Some(app), false).await?;
        remove(&mut tx, app, user, id).await?;
        audit_change(&mut tx, app, user, audit).await?;
        tx.commit().await.map_err(db)
    }

    pub async fn due_jump_syncs(&self) -> Result<Vec<(ConnectorId, UserId, Uuid)>, DomainError> {
        let rows = sqlx::query(
            "SELECT application_id,user_id,id FROM jump_sync_schedules
             WHERE paused=0 AND next_run_at<=$1 AND lease_until<=$1 ORDER BY next_run_at LIMIT 16",
        )
        .bind(now())
        .fetch_all(&self.pool)
        .await
        .map_err(db)?;
        rows.into_iter()
            .map(|row| {
                let application = uuid(row.try_get(0).map_err(db)?)?;
                let user = uuid(row.try_get(1).map_err(db)?)?;
                let schedule = uuid(row.try_get(2).map_err(db)?)?;
                Ok((ConnectorId(application), UserId(user), schedule))
            })
            .collect()
    }

    /// A lease outlives the transport's 240s deadline. A crashed process does
    /// not prevent a later run, and an expired worker cannot publish a result.
    pub async fn claim_jump_sync(
        &self,
        app: ConnectorId,
        user: UserId,
        id: Uuid,
        force: bool,
    ) -> Result<JumpSyncSchedule, DomainError> {
        let mut tx = self.pool.begin().await.map_err(db)?;
        let updated = sqlx::query(
            "UPDATE jump_sync_schedules SET lease_id=$1, lease_until=$2+300
             WHERE application_id=$3 AND user_id=$4 AND id=$5 AND lease_until<=$2
             AND ($6=1 OR (paused=0 AND next_run_at<=$2))",
        )
        .bind(Uuid::new_v4().to_string())
        .bind(now())
        .bind(app.to_string())
        .bind(user.to_string())
        .bind(id.to_string())
        .bind(i64::from(force))
        .execute(&mut *tx)
        .await
        .map_err(db)?;
        if updated.rows_affected() != 1 {
            return Err(changed());
        }
        let schedule = decode(
            sqlx::query(SELECT_PLAN)
                .bind(app.to_string())
                .bind(user.to_string())
                .fetch_optional(&mut *tx)
                .await
                .map_err(db)?
                .ok_or_else(changed)?,
        )?;
        tx.commit().await.map_err(db)?;
        Ok(schedule)
    }

    pub async fn jump_sync_claim_active(
        &self,
        task: &JumpSyncSchedule,
    ) -> Result<bool, DomainError> {
        Ok(sqlx::query(
            "SELECT 1 FROM jump_sync_schedules WHERE id=$1 AND lease_id=$2 AND lease_until>$3",
        )
        .bind(task.id.to_string())
        .bind(&task.lease)
        .bind(now())
        .fetch_optional(&self.pool)
        .await
        .map_err(db)?
        .is_some())
    }

    pub async fn fail_jump_sync(
        &self,
        task: &JumpSyncSchedule,
        reason: &str,
    ) -> Result<(), DomainError> {
        sqlx::query(
            "UPDATE jump_sync_schedules SET lease_id=NULL, lease_until=0, paused=$1, last_error=$2,
             next_run_at=$3+interval_minutes*60 WHERE id=$4 AND lease_id=$5",
        )
        .bind(i64::from(reason != "upstream"))
        .bind(reason)
        .bind(now())
        .bind(task.id.to_string())
        .bind(&task.lease)
        .execute(&self.pool)
        .await
        .map_err(db)?;
        Ok(())
    }
}
