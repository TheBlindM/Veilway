//! A personal JumpServer inventory. Display metadata never selects an SSH
//! destination. Only the immutable (asset UUID, account) pair is used to log in.

pub(crate) mod schedule;

use super::{db, row_to_application};
use crate::{AdminAuthEvent, DatabaseStore, admin_auth::insert_admin_event};
use serde::{Deserialize, Serialize};
use sqlx::{Any, Row, Transaction, any::AnyRow};
use std::collections::{HashMap, HashSet};
use uuid::Uuid;
use veilway_domain::{Application, ConnectorId, DomainError, SshProfile, UserId};

#[derive(Clone, Debug, Serialize, PartialEq, Eq)]
pub struct JumpAsset {
    pub id: Uuid,
    pub asset_id: Uuid,
    pub name: String,
    pub address: String,
    pub account: String,
    pub group: String,
    pub org_name: String,
    pub node_paths: Vec<String>,
    pub favorite: bool,
    pub agent_allowed: bool,
    pub synced: bool,
    pub unavailable: bool,
    pub last_used_at: Option<i64>,
    /// Internal generation. An in-flight login cannot survive a revoke/regrant.
    #[serde(skip)]
    pub grant_id: Option<Uuid>,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct JumpAssetInput {
    pub asset_id: Uuid,
    #[serde(default)]
    pub name: String,
    #[serde(default)]
    pub address: String,
    pub account: String,
    #[serde(default)]
    pub group: String,
    // Only the authenticated sync path can populate upstream metadata.
    #[serde(skip)]
    pub org_name: String,
    #[serde(skip)]
    pub node_paths: Vec<String>,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize)]
pub struct JumpAssetSyncResult {
    pub added: usize,
    pub updated: usize,
    pub unavailable: usize,
}

#[derive(Clone, Copy)]
pub enum JumpAssetChange<'a> {
    AgentAllowed(bool),
    Favorite(bool),
    Group(&'a str),
    Delete,
}

fn missing() -> DomainError {
    DomainError::not_found("JumpServer inventory or asset not found")
}

fn uuid(value: String) -> Result<Uuid, DomainError> {
    Uuid::parse_str(&value).map_err(|_| DomainError::internal())
}

fn asset(row: AnyRow) -> Result<JumpAsset, DomainError> {
    let grant_id = row
        .try_get::<Option<String>, _>("grant_id")
        .map_err(db)?
        .map(uuid)
        .transpose()?;
    Ok(JumpAsset {
        id: uuid(row.try_get("id").map_err(db)?)?,
        asset_id: uuid(row.try_get("asset_id").map_err(db)?)?,
        name: row.try_get("display_name").map_err(db)?,
        address: row.try_get("address").map_err(db)?,
        account: row.try_get("account").map_err(db)?,
        group: row.try_get("group_name").map_err(db)?,
        org_name: row.try_get("org_name").map_err(db)?,
        node_paths: serde_json::from_str(&row.try_get::<String, _>("node_paths_json").map_err(db)?)
            .map_err(|_| DomainError::internal())?,
        favorite: row.try_get::<i64, _>("favorite").map_err(db)? == 1,
        agent_allowed: grant_id.is_some(),
        synced: row.try_get::<i64, _>("synced").map_err(db)? == 1,
        unavailable: row.try_get::<i64, _>("unavailable").map_err(db)? == 1,
        grant_id,
        last_used_at: row.try_get("last_used_at").map_err(db)?,
    })
}

fn metadata(text: &str, limit: usize) -> Result<&str, DomainError> {
    let unsafe_char = |c: char| {
        c.is_control()
            || matches!(
                c,
                '\u{061c}' | '\u{200e}' | '\u{200f}' | '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}'
            )
    };
    if text.chars().any(unsafe_char) || text.trim().chars().count() > limit {
        return Err(DomainError::validation("Invalid JumpServer asset metadata"));
    }
    Ok(text.trim())
}

struct SnapshotRow<'a> {
    name: String,
    address: &'a str,
    group: &'a str,
    org_name: &'a str,
    node_paths: Vec<&'a str>,
}

impl SnapshotRow<'_> {
    fn paths_json(&self) -> Result<String, DomainError> {
        serde_json::to_string(&self.node_paths).map_err(|_| DomainError::internal())
    }
}

impl JumpAssetInput {
    fn validated(&self, profile: &SshProfile) -> Result<(String, &str, &str), DomainError> {
        profile.for_asset(self.asset_id, &self.account)?;
        let address = metadata(&self.address, 255)?;
        let group = metadata(&self.group, 64)?;
        let name = match metadata(&self.name, 128)? {
            "" if !address.is_empty() && address.chars().count() <= 128 => address.to_owned(),
            "" => self.asset_id.to_string(),
            text => text.to_owned(),
        };
        Ok((name, address, group))
    }

    fn snapshot(&self, profile: &SshProfile) -> Result<SnapshotRow<'_>, DomainError> {
        let (name, address, group) = self.validated(profile)?;
        let org_name = metadata(&self.org_name, 128)?;
        if self.node_paths.len() > 128
            || self.node_paths.iter().map(String::len).sum::<usize>() > 64 * 1024
        {
            return Err(DomainError::validation(
                "JumpServer folder metadata exceeds the limit",
            ));
        }
        let mut node_paths = Vec::with_capacity(self.node_paths.len());
        for path in &self.node_paths {
            let value = metadata(path, 4096)?;
            if value != path
                || !value.starts_with('/')
                || value[1..].split('/').any(|part| part.trim().is_empty())
            {
                return Err(DomainError::validation("Invalid JumpServer folder path"));
            }
            node_paths.push(value);
        }
        node_paths.sort_unstable();
        node_paths.dedup();
        Ok(SnapshotRow {
            name,
            address,
            group,
            org_name,
            node_paths,
        })
    }
}

fn batch(count: usize) -> Result<(), DomainError> {
    if !(1..=1000).contains(&count) {
        return Err(DomainError::validation(
            "Choose 1 to 1000 JumpServer assets",
        ));
    }
    Ok(())
}

// Re-read the owning application inside the same transaction as the asset
// operation. A previously authorized snapshot is never itself a grant.
async fn inventory(
    tx: &mut Transaction<'_, Any>,
    id: ConnectorId,
    user: UserId,
    expected: Option<&Application>,
    agent: bool,
) -> Result<SshProfile, DomainError> {
    let row = sqlx::query(
        "SELECT a.* FROM applications a
         JOIN workspaces w ON w.id = a.workspace_id
         JOIN local_users u ON u.id = a.owner_user_id AND u.active = 1
         JOIN workspace_members m ON m.workspace_id = w.id AND m.user_id = u.id
         WHERE a.id = $1 AND a.owner_user_id = $2 AND a.type_id = 'ssh-tunnel'
           AND w.slug = ('ws-' || u.id) AND m.active = 1 AND m.role = 'owner'
           AND NOT EXISTS (SELECT 1 FROM application_shares s WHERE s.application_id = a.id)",
    )
    .bind(id.to_string())
    .bind(user.to_string())
    .fetch_optional(&mut **tx)
    .await
    .map_err(db)?
    .ok_or_else(missing)?;
    let app = row_to_application(&row)?;
    let profile = SshProfile::parse(&app.config)?;
    if !profile.is_inventory()
        || (agent
            && (!app.policy.enabled || !app.connection_state.permits_execution(app.config_version)))
    {
        return Err(missing());
    }
    if let Some(snapshot) = expected {
        if snapshot.workspace_id != app.workspace_id || snapshot.owner_user_id != Some(user) {
            return Err(missing());
        }
        if snapshot.config_version != app.config_version {
            return Err(DomainError::conflict(
                "JumpServer configuration changed, refresh before continuing",
            ));
        }
    }
    Ok(profile)
}

pub(super) async fn has_grant(
    tx: &mut Transaction<'_, Any>,
    id: ConnectorId,
) -> Result<bool, DomainError> {
    Ok(sqlx::query(
        "SELECT 1 FROM jump_assets WHERE application_id = $1 AND unavailable = 0 AND grant_id IS NOT NULL LIMIT 1",
    )
    .bind(id.to_string())
    .fetch_optional(&mut **tx)
    .await
    .map_err(db)?
    .is_some())
}

pub(super) async fn check_target_change(
    tx: &mut Transaction<'_, Any>,
    current: &Application,
    updated: &Application,
    profile: &SshProfile,
) -> Result<(), DomainError> {
    let changed = |key: &str| current.config[key] != updated.config[key];
    if changed("user")
        || changed("host")
        || changed("port")
        || changed("route")
        || current.network_bindings.get("database") != updated.network_bindings.get("database")
    {
        // A browser tab or an Agent listener may still refer to the previous
        // KoKo instance. Invalidate those selections, even for ungranted rows.
        // A new endpoint must independently confirm availability of API rows.
        let pairs =
            sqlx::query("SELECT id, asset_id, account FROM jump_assets WHERE application_id = $1")
                .bind(current.id.to_string())
                .fetch_all(&mut **tx)
                .await
                .map_err(db)?;
        for row in pairs {
            profile.for_asset(
                uuid(row.try_get("asset_id").map_err(db)?)?,
                &row.try_get::<String, _>("account").map_err(db)?,
            )?;
            sqlx::query(
                "UPDATE jump_assets SET id = $3, grant_id = NULL, last_used_at = NULL,
                        unavailable = synced, sync_org_id = NULL, org_name = '', node_paths_json = '[]'
                 WHERE application_id = $1 AND id = $2",
            )
            .bind(current.id.to_string())
            .bind(row.try_get::<String, _>("id").map_err(db)?)
            .bind(Uuid::new_v4().to_string())
            .execute(&mut **tx)
            .await
            .map_err(db)?;
        }
    } else if changed("host_key_sha256")
        || changed("authentication")
        || changed("totp_mode")
        || current.credential_bindings.get("totp") != updated.credential_bindings.get("totp")
        || current.credential_bindings.get("primary") != updated.credential_bindings.get("primary")
    {
        sqlx::query("UPDATE jump_assets SET grant_id = NULL WHERE application_id = $1 AND grant_id IS NOT NULL")
            .bind(current.id.to_string()).execute(&mut **tx).await.map_err(db)?;
    }
    Ok(())
}

async fn audit_change(
    tx: &mut Transaction<'_, Any>,
    app: &Application,
    user: UserId,
    event: &AdminAuthEvent,
) -> Result<(), DomainError> {
    if event.issuer.as_deref() != Some("veilway:local")
        || event.subject.as_deref() != Some(user.to_string().as_str())
        || event.workspace_id != Some(app.workspace_id)
        || event.outcome != "success"
    {
        return Err(DomainError::capability_denied(
            "Invalid JumpServer audit context",
        ));
    }
    insert_admin_event(tx, event).await
}

impl DatabaseStore {
    pub async fn list_jump_assets(
        &self,
        app: &Application,
        user: UserId,
    ) -> Result<Vec<JumpAsset>, DomainError> {
        self.jump_assets_for(app, user, false).await
    }

    pub async fn list_agent_jump_assets(
        &self,
        app: &Application,
        user: UserId,
    ) -> Result<Vec<JumpAsset>, DomainError> {
        self.jump_assets_for(app, user, true).await
    }

    async fn jump_assets_for(
        &self,
        app: &Application,
        user: UserId,
        agent: bool,
    ) -> Result<Vec<JumpAsset>, DomainError> {
        let mut tx = self.pool.begin().await.map_err(db)?;
        inventory(&mut tx, app.id, user, Some(app), agent).await?;
        let rows = sqlx::query(
            "SELECT * FROM jump_assets WHERE application_id = $1 AND ($2 = 0 OR (unavailable = 0 AND grant_id IS NOT NULL))
             ORDER BY group_name, display_name, account, id"
        )
        .bind(app.id.to_string()).bind(i64::from(agent))
        .fetch_all(&mut *tx).await.map_err(db)?;
        tx.commit().await.map_err(db)?;
        rows.into_iter().map(asset).collect()
    }

    pub async fn jump_asset(
        &self,
        app: &Application,
        user: UserId,
        id: Uuid,
    ) -> Result<JumpAsset, DomainError> {
        self.jump_asset_for(app.id, user, id, Some(app)).await
    }

    /// The caller separately authorizes the device, session and application.
    /// Only an explicit grant under the current inventory is returned.
    pub async fn authorized_jump_asset(
        &self,
        app_id: ConnectorId,
        user: UserId,
        id: Uuid,
    ) -> Result<JumpAsset, DomainError> {
        self.jump_asset_for(app_id, user, id, None).await
    }

    async fn jump_asset_for(
        &self,
        app_id: ConnectorId,
        user: UserId,
        id: Uuid,
        human_app: Option<&Application>,
    ) -> Result<JumpAsset, DomainError> {
        let mut tx = self.pool.begin().await.map_err(db)?;
        let agent = human_app.is_none();
        let profile = inventory(&mut tx, app_id, user, human_app, agent).await?;
        let row = sqlx::query(
            "SELECT * FROM jump_assets WHERE application_id = $1 AND id = $2 AND unavailable = 0 AND ($3 = 0 OR grant_id IS NOT NULL)"
        )
        .bind(app_id.to_string()).bind(id.to_string()).bind(i64::from(agent))
        .fetch_optional(&mut *tx).await.map_err(db)?.ok_or_else(missing)?;
        let selected = asset(row)?;
        profile.for_asset(selected.asset_id, &selected.account)?;
        tx.commit().await.map_err(db)?;
        Ok(selected)
    }

    pub async fn upsert_jump_assets(
        &self,
        app: &Application,
        user: UserId,
        rows: &[JumpAssetInput],
        audit: &AdminAuthEvent,
    ) -> Result<(), DomainError> {
        batch(rows.len())?;
        let mut tx = self.application_transaction(app.workspace_id).await?;
        let profile = inventory(&mut tx, app.id, user, Some(app), false).await?;
        let mut seen = HashSet::new();
        for row in rows {
            let (name, address, group) = row.validated(&profile)?;
            if !seen.insert((row.asset_id, &row.account)) {
                return Err(DomainError::validation(
                    "Duplicate JumpServer asset and account",
                ));
            }
            // Re-importing a pair must preserve local preferences, last use,
            // row identity and the exact grant generation (including NULL).
            sqlx::query(
                "INSERT INTO jump_assets (id, application_id, asset_id, account, display_name, address, group_name)
                 VALUES ($1,$2,$3,$4,$5,$6,$7)
                 ON CONFLICT (application_id, asset_id, account) DO UPDATE SET
                   display_name = excluded.display_name, address = excluded.address, group_name = excluded.group_name"
            )
            .bind(Uuid::new_v4().to_string()).bind(app.id.to_string()).bind(row.asset_id.to_string())
            .bind(&row.account).bind(name).bind(address).bind(group)
            .execute(&mut *tx).await.map_err(db)?;
        }
        audit_change(&mut tx, app, user, audit).await?;
        tx.commit().await.map_err(db)
    }

    /// Legacy snapshots can only withdraw API-created rows without an organization.
    pub async fn sync_jump_assets(
        &self,
        app: &Application,
        user: UserId,
        rows: &[JumpAssetInput],
        audit: &AdminAuthEvent,
    ) -> Result<JumpAssetSyncResult, DomainError> {
        self.apply_jump_snapshot(app, user, None, rows, audit, None)
            .await
    }

    /// Commit one complete inventory for a verified JumpServer organization.
    /// Never submit a partial page or substitute an empty snapshot on failure.
    pub async fn sync_jump_assets_for_org(
        &self,
        app: &Application,
        user: UserId,
        org_id: Uuid,
        rows: &[JumpAssetInput],
        audit: &AdminAuthEvent,
    ) -> Result<JumpAssetSyncResult, DomainError> {
        self.apply_jump_snapshot(app, user, Some(org_id), rows, audit, None)
            .await
    }

    /// Verify the reusable credential and publish the schedule and inventory
    /// in a single transaction, even on a later background run.
    pub async fn sync_jump_assets_with_credential(
        &self,
        app: &Application,
        user: UserId,
        org_id: Uuid,
        rows: &[JumpAssetInput],
        audit: &AdminAuthEvent,
        write: schedule::JumpSyncWrite<'_>,
    ) -> Result<JumpAssetSyncResult, DomainError> {
        self.apply_jump_snapshot(app, user, Some(org_id), rows, audit, Some(write))
            .await
    }

    async fn apply_jump_snapshot(
        &self,
        app: &Application,
        user: UserId,
        org_id: Option<Uuid>,
        rows: &[JumpAssetInput],
        audit: &AdminAuthEvent,
        write: Option<schedule::JumpSyncWrite<'_>>,
    ) -> Result<JumpAssetSyncResult, DomainError> {
        if rows.len() > 10_000 {
            return Err(DomainError::validation(
                "JumpServer snapshot exceeds 10000 assets",
            ));
        }
        // A scheduled sync has no HTTP mutation middleware. Serialize the
        // grant changes here after fetching the snapshot, before opening a
        // writer transaction, just like a manual revocation.
        let _commit = self.operation_barrier().write_owned().await;
        let mut tx = self.application_transaction(app.workspace_id).await?;
        let profile = inventory(&mut tx, app.id, user, Some(app), write.is_some()).await?;
        if let Some(write) = write {
            write
                .apply(
                    &mut tx,
                    app,
                    user,
                    org_id.ok_or_else(DomainError::internal)?,
                )
                .await?;
        }
        let mut incoming = HashMap::with_capacity(rows.len());
        for row in rows {
            let key = (row.asset_id, row.account.clone());
            if incoming.insert(key, row.snapshot(&profile)?).is_some() {
                return Err(DomainError::validation(
                    "Duplicate JumpServer asset and account",
                ));
            }
        }

        // Read once under the same write lock as grant changes. Match by pair,
        // preserve all local preferences and skip writes for unchanged rows.
        let app_id = app.id.to_string();
        let org_id = org_id.map(|id| id.to_string());
        let existing = sqlx::query("SELECT * FROM jump_assets WHERE application_id = $1")
            .bind(&app_id)
            .fetch_all(&mut *tx)
            .await
            .map_err(db)?;
        let mut result = JumpAssetSyncResult::default();
        for row in existing {
            let previous_org: Option<String> = row.try_get("sync_org_id").map_err(db)?;
            let old = asset(row)?;
            if let Some(mut next) = incoming.remove(&(old.asset_id, old.account)) {
                // An existing grant must never move to a different organization.
                if previous_org.is_some() && previous_org != org_id {
                    return Err(DomainError::conflict(
                        "JumpServer asset belongs to another organization",
                    ));
                }
                // Only a positive match assigns a legacy API row to its org.
                // Manual and CSV rows keep their original lifecycle.
                let scope = if old.synced { org_id.as_deref() } else { None };
                if !old.synced {
                    next.org_name = "";
                    next.node_paths.clear();
                }
                if previous_org.as_deref() == scope
                    && !old.unavailable
                    && next.name == old.name
                    && next.address == old.address
                    && next.org_name == old.org_name
                    && next.node_paths == old.node_paths
                {
                    continue;
                }
                sqlx::query(
                    "UPDATE jump_assets SET display_name = $3, address = $4, unavailable = 0, sync_org_id = $5,
                            org_name = $6, node_paths_json = $7
                     WHERE application_id = $1 AND id = $2",
                )
                .bind(&app_id)
                .bind(old.id.to_string())
                .bind(&next.name)
                .bind(next.address)
                .bind(scope)
                .bind(next.org_name)
                .bind(next.paths_json()?)
                .execute(&mut *tx)
                .await
                .map_err(db)?;
                result.updated += 1;
            } else if old.synced && !old.unavailable && previous_org == org_id {
                sqlx::query(
                    "UPDATE jump_assets SET unavailable = 1, grant_id = NULL
                     WHERE application_id = $1 AND id = $2 AND synced = 1 AND unavailable = 0",
                )
                .bind(&app_id)
                .bind(old.id.to_string())
                .execute(&mut *tx)
                .await
                .map_err(db)?;
                result.unavailable += 1;
            }
        }
        for ((asset_id, account), next) in incoming {
            sqlx::query(
                "INSERT INTO jump_assets (id, application_id, asset_id, account, display_name, address, group_name, synced, sync_org_id, org_name, node_paths_json)
                 VALUES ($1,$2,$3,$4,$5,$6,$7,1,$8,$9,$10)",
            )
            .bind(Uuid::new_v4().to_string())
            .bind(&app_id)
            .bind(asset_id.to_string())
            .bind(account)
            .bind(&next.name)
            .bind(next.address)
            .bind(next.group)
            .bind(org_id.as_deref())
            .bind(next.org_name)
            .bind(next.paths_json()?)
            .execute(&mut *tx).await.map_err(db)?;
            result.added += 1;
        }
        audit_change(&mut tx, app, user, audit).await?;
        tx.commit().await.map_err(db)?;
        if result.unavailable != 0 {
            self.notify_connection_change();
        }
        Ok(result)
    }

    pub async fn update_jump_assets(
        &self,
        app: &Application,
        user: UserId,
        ids: &[Uuid],
        change: JumpAssetChange<'_>,
        audit: &AdminAuthEvent,
    ) -> Result<(), DomainError> {
        batch(ids.len())?;
        if ids.iter().collect::<HashSet<_>>().len() != ids.len() {
            return Err(DomainError::validation(
                "Duplicate JumpServer asset selection",
            ));
        }
        let mut tx = self.application_transaction(app.workspace_id).await?;
        inventory(&mut tx, app.id, user, Some(app), false).await?;
        for id in ids {
            let query = match change {
                // Re-selecting an already granted asset in a bulk edit must
                // not terminate an active SSH session. Only NULL gets a new ID.
                JumpAssetChange::AgentAllowed(true) => sqlx::query(
                    "UPDATE jump_assets SET grant_id = COALESCE(grant_id, $3) WHERE application_id = $1 AND id = $2 AND unavailable = 0",
                )
                .bind(app.id.to_string())
                .bind(id.to_string())
                .bind(Uuid::new_v4().to_string()),
                JumpAssetChange::AgentAllowed(false) => sqlx::query(
                    "UPDATE jump_assets SET grant_id = NULL WHERE application_id = $1 AND id = $2",
                )
                .bind(app.id.to_string())
                .bind(id.to_string()),
                JumpAssetChange::Favorite(favorite) => sqlx::query(
                    "UPDATE jump_assets SET favorite = $3 WHERE application_id = $1 AND id = $2",
                )
                .bind(app.id.to_string())
                .bind(id.to_string())
                .bind(i64::from(favorite)),
                JumpAssetChange::Group(group) => sqlx::query(
                    "UPDATE jump_assets SET group_name = $3 WHERE application_id = $1 AND id = $2",
                )
                .bind(app.id.to_string())
                .bind(id.to_string())
                .bind(metadata(group, 64)?),
                JumpAssetChange::Delete => {
                    sqlx::query("DELETE FROM jump_assets WHERE application_id = $1 AND id = $2")
                        .bind(app.id.to_string())
                        .bind(id.to_string())
                }
            };
            if query.execute(&mut *tx).await.map_err(db)?.rows_affected() != 1 {
                return Err(missing());
            }
        }
        audit_change(&mut tx, app, user, audit).await?;
        tx.commit().await.map_err(db)?;
        if matches!(
            change,
            JumpAssetChange::AgentAllowed(_) | JumpAssetChange::Delete
        ) {
            self.notify_connection_change();
        }
        Ok(())
    }

    pub async fn touch_jump_asset(
        &self,
        app: &Application,
        user: UserId,
        id: Uuid,
    ) -> Result<(), DomainError> {
        let mut tx = self.application_transaction(app.workspace_id).await?;
        inventory(&mut tx, app.id, user, Some(app), false).await?;
        let result = sqlx::query(
            "UPDATE jump_assets SET last_used_at = $3 WHERE application_id = $1 AND id = $2 AND unavailable = 0",
        )
        .bind(app.id.to_string())
        .bind(id.to_string())
        .bind(time::OffsetDateTime::now_utc().unix_timestamp())
        .execute(&mut *tx)
        .await
        .map_err(db)?;
        if result.rows_affected() != 1 {
            return Err(missing());
        }
        tx.commit().await.map_err(db)
    }
}
