//! Group configuration follows the same control-plane boundary as application
//! configuration. The approval runtime owns protocol validation and resolution.
use crate::{AdminAuthEvent, DatabaseStore};
use serde::Serialize;
use serde_json::{Value, json};
use sqlx::{Any, Row, Transaction};
use veilway_domain::{
    APPLICATION_GROUP_MAX_DEPTH, Application, ApplicationGroupId, ConnectorId, DomainError,
    WorkspaceId,
};

#[derive(Clone, Debug, Serialize, PartialEq, Eq)]
pub struct GroupGuardEntry {
    pub group_id: ApplicationGroupId,
    pub name: String,
    pub revision: u64,
    pub config: Option<Value>,
}

fn db(_: sqlx::Error) -> DomainError {
    DomainError::internal()
}

/// Load the entire chain in a single read snapshot. Missing or corrupt ancestors
/// must never silently remove a restriction from a guarded application.
async fn chain_tx(
    tx: &mut Transaction<'_, Any>,
    workspace: WorkspaceId,
    group: Option<ApplicationGroupId>,
) -> Result<Vec<GroupGuardEntry>, DomainError> {
    let Some(group) = group else {
        return Ok(Vec::new());
    };
    let rows = sqlx::query(
        "WITH RECURSIVE lineage(id, parent_id, depth) AS (
           SELECT id, parent_id, 1 FROM application_groups WHERE workspace_id = $1 AND id = $2
           UNION ALL
           SELECT g.id, g.parent_id, l.depth + 1
           FROM lineage l JOIN application_groups g ON g.id = l.parent_id
           WHERE g.workspace_id = $1 AND l.depth < $3
         )
         SELECT g.id, g.name, g.guard_revision, g.guard_config, g.parent_id
         FROM lineage l JOIN application_groups g ON g.id = l.id
         ORDER BY l.depth DESC",
    )
    .bind(workspace.to_string())
    .bind(group.to_string())
    .bind(i64::from(APPLICATION_GROUP_MAX_DEPTH))
    .fetch_all(&mut **tx)
    .await
    .map_err(db)?;
    let root = rows
        .first()
        .ok_or_else(|| DomainError::not_found("application group not found"))?;
    if root.try_get::<Option<String>, _>(4).map_err(db)?.is_some() {
        return Err(DomainError::conflict(
            "Incomplete application group hierarchy",
        ));
    }
    rows.iter()
        .map(|row| {
            let config = row.try_get::<Option<String>, _>(3).map_err(db)?;
            Ok(GroupGuardEntry {
                group_id: row
                    .try_get::<String, _>(0)
                    .map_err(db)?
                    .parse()
                    .map_err(|_| DomainError::internal())?,
                name: row.try_get(1).map_err(db)?,
                revision: row
                    .try_get::<i64, _>(2)
                    .map_err(db)?
                    .try_into()
                    .map_err(|_| DomainError::internal())?,
                config: config
                    .map(|s| serde_json::from_str(&s))
                    .transpose()
                    .map_err(|_| DomainError::internal())?,
            })
        })
        .collect()
}

pub(crate) async fn membership_tx(
    tx: &mut Transaction<'_, Any>,
    workspace: WorkspaceId,
    app: ConnectorId,
) -> Result<Option<ApplicationGroupId>, DomainError> {
    let id: Option<String> = sqlx::query_scalar(
        "SELECT group_id FROM application_group_members WHERE workspace_id = $1 AND application_id = $2"
    ).bind(workspace.to_string()).bind(app.to_string()).fetch_optional(&mut **tx).await.map_err(db)?;
    id.map(|v| v.parse().map_err(|_| DomainError::internal()))
        .transpose()
}

/// A move is not permission to detach an inherited binding. Moving within
/// a protected branch, or into a more restricted branch, remains possible.
pub(crate) async fn check_group_transition_tx(
    tx: &mut Transaction<'_, Any>,
    workspace: WorkspaceId,
    from: Option<ApplicationGroupId>,
    to: Option<ApplicationGroupId>,
) -> Result<(), DomainError> {
    if from == to || from.is_none() {
        return Ok(());
    }
    let old = chain_tx(tx, workspace, from).await?;
    if old.iter().all(|g| g.config.is_none()) {
        return Ok(());
    }
    let new = chain_tx(tx, workspace, to).await?;
    if old
        .iter()
        .any(|g| g.config.is_some() && !new.iter().any(|n| n.group_id == g.group_id))
    {
        return Err(DomainError::conflict(
            "Moving would remove inherited operation guard rules. Review the folder bindings first.",
        ));
    }
    Ok(())
}

fn application_guard_owner(application: &Application) -> Option<Value> {
    if let Some(owner) = application
        .config
        .get("experimental_approval")
        .and_then(|v| v.get("owner"))
        && owner.get("issuer").and_then(Value::as_str).is_some()
        && owner.get("subject").and_then(Value::as_str).is_some()
    {
        return Some(owner.clone());
    }
    application
        .owner_user_id
        .or(application.created_by)
        .map(|uid| json!({"issuer": "veilway:local", "subject": uid.to_string()}))
}

pub(crate) async fn check_application_target_owner_tx(
    tx: &mut Transaction<'_, Any>,
    workspace: WorkspaceId,
    application: &Application,
    to: Option<ApplicationGroupId>,
) -> Result<(), DomainError> {
    let Some(group) = to else {
        return Ok(());
    };
    let Some(app_owner) = application_guard_owner(application) else {
        return Ok(());
    };
    let chain = chain_tx(tx, workspace, Some(group)).await?;
    if chain
        .iter()
        .filter_map(|g| g.config.as_ref())
        .any(|cfg| cfg.get("owner") != Some(&app_owner))
    {
        return Err(DomainError::capability_denied(
            "Only the folder policy owner can place guarded applications in this folder",
        ));
    }
    Ok(())
}

/// Prevent two OIDC administrators from creating a chain that neither
/// principal can resolve, either by binding an ancestor or by reparenting.
async fn check_subtree_owner_tx(
    tx: &mut Transaction<'_, Any>,
    workspace: WorkspaceId,
    id: ApplicationGroupId,
    owner: &Value,
) -> Result<(), DomainError> {
    let issuer = owner["issuer"].as_str().ok_or_else(DomainError::internal)?;
    let subject = owner["subject"]
        .as_str()
        .ok_or_else(DomainError::internal)?;
    let conflict: i64 = sqlx::query_scalar(
        "WITH RECURSIVE subtree(id) AS (
           SELECT id FROM application_groups WHERE workspace_id = $1 AND id = $2
           UNION
           SELECT g.id FROM application_groups g JOIN subtree s ON g.parent_id = s.id
           WHERE g.workspace_id = $1
         )
         SELECT EXISTS(
           SELECT 1 FROM subtree JOIN application_groups g ON g.id = subtree.id
           WHERE g.guard_config IS NOT NULL AND
             (json_extract(g.guard_config, '$.owner.issuer') IS NOT $3 OR
              json_extract(g.guard_config, '$.owner.subject') IS NOT $4)
           UNION ALL
           SELECT 1 FROM subtree
           JOIN application_group_members m ON m.group_id = subtree.id AND m.workspace_id = $1
           JOIN applications a ON a.id = m.application_id AND a.workspace_id = $1
           WHERE json_extract(a.config, '$.experimental_approval.enabled') = 1
             AND (
               (json_extract(a.config, '$.experimental_approval.owner.issuer') IS NOT NULL
                AND (json_extract(a.config, '$.experimental_approval.owner.issuer') IS NOT $3
                     OR json_extract(a.config, '$.experimental_approval.owner.subject') IS NOT $4))
               OR (json_extract(a.config, '$.experimental_approval.owner.issuer') IS NULL
                   AND COALESCE(a.owner_user_id, a.created_by) IS NOT NULL
                   AND ('veilway:local' IS NOT $3 OR COALESCE(a.owner_user_id, a.created_by) IS NOT $4))
             )
         )",
    )
    .bind(workspace.to_string())
    .bind(id.to_string())
    .bind(issuer)
    .bind(subject)
    .fetch_one(&mut **tx)
    .await
    .map_err(db)?;
    if conflict != 0 {
        return Err(DomainError::capability_denied(
            "A descendant folder or guarded application has a different policy owner",
        ));
    }
    Ok(())
}

pub(crate) async fn check_reparent_tx(
    tx: &mut Transaction<'_, Any>,
    workspace: WorkspaceId,
    id: ApplicationGroupId,
    from: Option<ApplicationGroupId>,
    to: Option<ApplicationGroupId>,
) -> Result<(), DomainError> {
    check_group_transition_tx(tx, workspace, from, to).await?;
    let target = chain_tx(tx, workspace, to).await?;
    if let Some(binding) = target.iter().find_map(|g| g.config.as_ref()) {
        check_subtree_owner_tx(tx, workspace, id, &binding["owner"]).await?;
    }
    Ok(())
}

pub(crate) async fn guarded_subtree_tx(
    tx: &mut Transaction<'_, Any>,
    workspace: WorkspaceId,
    id: ApplicationGroupId,
) -> Result<Vec<ConnectorId>, DomainError> {
    let ids: Vec<String> = sqlx::query_scalar(
        "WITH RECURSIVE subtree(id) AS (
           SELECT id FROM application_groups WHERE workspace_id = $1 AND id = $2
           UNION
           SELECT g.id FROM application_groups g JOIN subtree s ON g.parent_id = s.id
           WHERE g.workspace_id = $1
         )
         SELECT a.id FROM subtree s JOIN application_group_members m ON m.group_id = s.id
         JOIN applications a ON a.id = m.application_id
         WHERE m.workspace_id = $1 AND a.workspace_id = $1
         AND json_extract(a.config, '$.experimental_approval.enabled') = 1",
    )
    .bind(workspace.to_string())
    .bind(id.to_string())
    .fetch_all(&mut **tx)
    .await
    .map_err(db)?;
    ids.into_iter()
        .map(|s| s.parse().map_err(|_| DomainError::internal()))
        .collect()
}

impl DatabaseStore {
    pub async fn group_guard_chain(
        &self,
        workspace: WorkspaceId,
        id: ApplicationGroupId,
    ) -> Result<Vec<GroupGuardEntry>, DomainError> {
        let mut tx = self.pool.begin().await.map_err(db)?;
        let entries = chain_tx(&mut tx, workspace, Some(id)).await?;
        tx.commit().await.map_err(db)?;
        Ok(entries)
    }

    pub async fn application_guard_chain(
        &self,
        workspace: WorkspaceId,
        id: ConnectorId,
    ) -> Result<Vec<GroupGuardEntry>, DomainError> {
        let mut tx = self.pool.begin().await.map_err(db)?;
        let group = membership_tx(&mut tx, workspace, id).await?;
        let entries = chain_tx(&mut tx, workspace, group).await?;
        tx.commit().await.map_err(db)?;
        Ok(entries)
    }

    /// Persist only a validated selection of templates and an optional SSH
    /// preset. Never perform sidecar I/O while holding the control-plane writer.
    pub async fn update_group_guard(
        &self,
        workspace: WorkspaceId,
        id: ApplicationGroupId,
        expected_revision: u64,
        config: Option<&Value>,
        audit: &AdminAuthEvent,
    ) -> Result<(), DomainError> {
        let _writer = self.writer.lock().await;
        let mut tx = self.application_transaction(workspace).await?;
        let chain = chain_tx(&mut tx, workspace, Some(id)).await?;
        let current = chain.last().ok_or_else(DomainError::internal)?;
        if current.revision != expected_revision {
            return Err(DomainError::conflict(
                "Folder policy changed. Refresh before saving.",
            ));
        }
        let issuer = audit.issuer.as_deref().ok_or_else(DomainError::internal)?;
        let subject = audit.subject.as_deref().ok_or_else(DomainError::internal)?;
        let owner = json!({"issuer":issuer, "subject":subject});
        if chain
            .iter()
            .filter_map(|entry| entry.config.as_ref())
            .chain(config)
            .any(|value| value.get("owner") != Some(&owner))
        {
            return Err(DomainError::capability_denied(
                "Only the folder policy owner can edit these rules",
            ));
        }
        if config.is_some() {
            check_subtree_owner_tx(&mut tx, workspace, id, &owner).await?;
        }
        let affected = guarded_subtree_tx(&mut tx, workspace, id).await?;
        sqlx::query(
            "UPDATE application_groups SET guard_config = $3, guard_revision = guard_revision + 1,
             updated_at = $4 WHERE workspace_id = $1 AND id = $2",
        )
        .bind(workspace.to_string())
        .bind(id.to_string())
        .bind(config.map(Value::to_string))
        .bind(crate::store::fmt_time(&time::OffsetDateTime::now_utc()))
        .execute(&mut *tx)
        .await
        .map_err(db)?;
        crate::admin_auth::insert_admin_event(&mut tx, audit).await?;
        tx.commit().await.map_err(db)?;
        for app in affected {
            self.notify_policy_revocation(app, true, true);
        }
        Ok(())
    }
}

/// Only new SSH applications use the closest explicitly selected preset.
/// Template rules stay live on the group. Copying the protocol limits makes
/// subsequent re-syncs preserve the owner's edits and explicit opt-out.
pub(crate) async fn sync_guard_tx(
    tx: &mut Transaction<'_, Any>,
    source: &crate::resource_sync::ResourceSyncSourceRecord,
    group: Option<ApplicationGroupId>,
) -> Result<Option<Value>, DomainError> {
    let chain = chain_tx(tx, source.workspace_id, group).await?;
    for binding in chain.iter().rev().filter_map(|e| e.config.as_ref()) {
        let Some(policy) = binding.get("auto_ssh").filter(|p| !p.is_null()) else {
            continue;
        };
        let invalid = || {
            DomainError::conflict(
                "Invalid automatic SSH guard. Review the folder policy before syncing.",
            )
        };
        let family = match policy["mode"].as_str() {
            Some("fixed") => "fixed",
            Some("controlled") => "shell",
            _ => return Err(invalid()),
        };
        let owner = binding.get("owner").ok_or_else(invalid)?;
        if policy["kind"] != "ssh_restricted"
            || !binding["templates"][family].is_object()
            || !owner["issuer"].is_string()
            || !owner["subject"].is_string()
        {
            return Err(invalid());
        }
        // Scheduled runs use a scheduler actor. Only the source creator may
        // pre-authorize automatic adoption of a new host's guard.
        let issuer = owner["issuer"].as_str().ok_or_else(invalid)?;
        let subject = owner["subject"].as_str().ok_or_else(invalid)?;
        let same_owner = match source.owner_user_id {
            Some(uid) => issuer == "veilway:local" && uid.to_string() == subject,
            None => {
                issuer != "veilway:local"
                    && source.created_by_issuer.as_deref() == Some(issuer)
                    && source.created_by.strip_prefix("user:") == Some(subject)
            }
        };
        if !same_owner {
            return Err(DomainError::capability_denied(
                "Automatic SSH guard and sync source owners must match",
            ));
        }
        return Ok(Some(json!({
            "enabled": true, "policy": policy, "owner": owner,
            "rules": {"deny":[], "approve":[], "ai":false}
        })));
    }
    Ok(None)
}
