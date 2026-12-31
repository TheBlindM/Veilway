//! Application configuration, access sources and management operations.
//! SSH deployment targets also retain their separate connection projection.

use crate::DatabaseStore;
use crate::agent_identity::lock_guard;
use crate::capability_quota::lock_workspace;
use serde::Serialize;
use sqlx::{Any, Row, Transaction};
use std::collections::BTreeMap;
use veilway_domain::application::is_connection_type;
use veilway_domain::*;

fn db(_: sqlx::Error) -> DomainError {
    DomainError::internal()
}

async fn require_sync_available_tx(
    tx: &mut Transaction<'_, Any>,
    id: ConnectorId,
) -> Result<(), DomainError> {
    let binding = sqlx::query(
        "SELECT upstream_unavailable, out_of_scope FROM application_sync_bindings WHERE application_id = $1"
    ).bind(id.to_string()).fetch_optional(&mut **tx).await.map_err(db)?;
    if let Some(row) = binding {
        if row.try_get::<i64, _>(0).map_err(db)? != 0 {
            return Err(DomainError::conflict(
                "This synced target is currently unavailable upstream; re-sync after upstream access is restored",
            ));
        }
        if row.try_get::<i64, _>(1).map_err(db)? != 0 {
            return Err(DomainError::conflict(
                "This target is outside the sync scope. Update the mapping and sync again.",
            ));
        }
    }
    Ok(())
}

/// A group name collision is a user-visible conflict; every other database
/// failure stays an opaque internal error so SQL details never reach a client.
fn group_db_error(error: sqlx::Error) -> DomainError {
    if error
        .as_database_error()
        .is_some_and(|database| database.is_unique_violation())
    {
        DomainError::conflict("a group with this name already exists")
    } else {
        db(error)
    }
}

fn share_db_error(error: sqlx::Error) -> DomainError {
    if error
        .as_database_error()
        .is_some_and(|database| database.is_unique_violation())
    {
        DomainError::conflict("this application is already shared into the space")
    } else {
        db(error)
    }
}

fn row_to_application_share(row: &sqlx::any::AnyRow) -> Result<ApplicationShare, DomainError> {
    let text = |index: usize| -> Result<String, DomainError> {
        row.try_get::<String, _>(index)
            .map_err(|_| DomainError::internal())
    };
    let time = |value: String| -> Result<time::OffsetDateTime, DomainError> {
        time::OffsetDateTime::parse(&value, &time::format_description::well_known::Rfc3339)
            .map_err(|_| DomainError::internal())
    };
    Ok(ApplicationShare {
        id: text(0)?.parse().map_err(|_| DomainError::internal())?,
        application_id: text(1)?.parse().map_err(|_| DomainError::internal())?,
        workspace_id: text(2)?.parse().map_err(|_| DomainError::internal())?,
        shared_by_user_id: text(3)?.parse().map_err(|_| DomainError::internal())?,
        created_at: time(text(4)?)?,
        updated_at: time(text(5)?)?,
    })
}

fn encode<T: Serialize>(value: &T) -> Result<String, DomainError> {
    serde_json::to_string(value).map_err(|_| DomainError::internal())
}

fn decode<T: serde::de::DeserializeOwned>(value: &str) -> Result<T, DomainError> {
    serde_json::from_str(value).map_err(|_| DomainError::internal())
}

fn timestamp(epoch: i64) -> Result<String, DomainError> {
    Ok(crate::store::fmt_time(
        &time::OffsetDateTime::from_unix_timestamp(epoch).map_err(|_| DomainError::internal())?,
    ))
}

fn row_to_application(row: &sqlx::any::AnyRow) -> Result<Application, DomainError> {
    let text = |column: &str| -> Result<String, DomainError> {
        row.try_get::<String, _>(column)
            .map_err(|_| DomainError::internal())
    };
    let time = |value: String| -> Result<time::OffsetDateTime, DomainError> {
        time::OffsetDateTime::parse(&value, &time::format_description::well_known::Rfc3339)
            .map_err(|_| DomainError::internal())
    };
    Ok(Application {
        id: text("id")?.parse().map_err(|_| DomainError::internal())?,
        workspace_id: text("workspace_id")?
            .parse()
            .map_err(|_| DomainError::internal())?,
        name: text("name")?,

        type_id: text("type_id")?,

        config_schema_version: u32::try_from(
            row.try_get::<i64, _>("config_schema_version")
                .map_err(|_| DomainError::internal())?,
        )
        .map_err(|_| DomainError::internal())?,
        config: decode(&text("config")?)?,
        operations: decode(&text("operations")?)?,
        policy: decode(&text("policy")?)?,
        config_version: u64::try_from(
            row.try_get::<i64, _>("config_version")
                .map_err(|_| DomainError::internal())?,
        )
        .map_err(|_| DomainError::internal())?,
        connection_state: decode(&text("connection_state")?)?,
        legacy_kind: row
            .try_get::<Option<String>, _>("legacy_kind")
            .map_err(|_| DomainError::internal())?,
        owner_user_id: row
            .try_get::<Option<String>, _>("owner_user_id")
            .map_err(|_| DomainError::internal())?
            .map(|value| value.parse().map_err(|_| DomainError::internal()))
            .transpose()?,
        created_by: row
            .try_get::<Option<String>, _>("created_by")
            .map_err(|_| DomainError::internal())?
            .map(|value| value.parse().map_err(|_| DomainError::internal()))
            .transpose()?,
        credential_bindings: BTreeMap::new(),
        network_bindings: BTreeMap::new(),
        created_at: time(text("created_at")?)?,
        updated_at: time(text("updated_at")?)?,
    })
}

/// Raw group row loaded for in-memory hierarchy, canonical path, depth, cycle,
/// and subtree count resolution within a single workspace.
pub(crate) struct RawGroupRow {
    pub(crate) id: ApplicationGroupId,
    pub(crate) parent_id: Option<ApplicationGroupId>,
    pub(crate) name: String,
    direct_count: u64,
    created_at: time::OffsetDateTime,
    updated_at: time::OffsetDateTime,
}

pub(crate) struct ResolvedGroupTree {
    pub(crate) rows: Vec<RawGroupRow>,
    by_id: std::collections::HashMap<ApplicationGroupId, usize>,
    children: std::collections::HashMap<Option<ApplicationGroupId>, Vec<ApplicationGroupId>>,
    summaries: Vec<ApplicationGroupSummary>,
    summary_by_id: std::collections::HashMap<ApplicationGroupId, ApplicationGroupSummary>,
    paths_by_id: std::collections::HashMap<ApplicationGroupId, String>,
}

impl ResolvedGroupTree {
    fn max_descendant_offset(&self, id: ApplicationGroupId) -> u32 {
        fn walk(
            id: ApplicationGroupId,
            children: &std::collections::HashMap<
                Option<ApplicationGroupId>,
                Vec<ApplicationGroupId>,
            >,
            seen: &mut std::collections::HashSet<ApplicationGroupId>,
        ) -> u32 {
            if !seen.insert(id) {
                return 0;
            }
            children
                .get(&Some(id))
                .into_iter()
                .flatten()
                .map(|&child| 1 + walk(child, children, seen))
                .max()
                .unwrap_or(0)
        }
        walk(id, &self.children, &mut std::collections::HashSet::new())
    }

    fn is_ancestor_or_self(
        &self,
        candidate_ancestor: ApplicationGroupId,
        node: ApplicationGroupId,
    ) -> bool {
        let mut seen = std::collections::HashSet::new();
        let mut cur = Some(node);
        while let Some(gid) = cur {
            if gid == candidate_ancestor {
                return true;
            }
            if !seen.insert(gid) {
                break;
            }
            cur = self
                .by_id
                .get(&gid)
                .and_then(|&idx| self.rows[idx].parent_id);
        }
        false
    }
}

const GROUP_ROW_QUERY: &str = "SELECT g.id, g.parent_id, g.name, \
    (SELECT COUNT(*) FROM application_group_members m WHERE m.group_id = g.id AND m.workspace_id = g.workspace_id), \
    g.created_at, g.updated_at \
    FROM application_groups g WHERE g.workspace_id = $1 ORDER BY g.created_at, g.name, g.id";

fn parse_raw_group_row(row: &sqlx::any::AnyRow) -> Result<RawGroupRow, DomainError> {
    let text = |index: usize| -> Result<String, DomainError> {
        row.try_get::<String, _>(index)
            .map_err(|_| DomainError::internal())
    };
    let time = |value: String| -> Result<time::OffsetDateTime, DomainError> {
        time::OffsetDateTime::parse(&value, &time::format_description::well_known::Rfc3339)
            .map_err(|_| DomainError::internal())
    };
    let parent_id = row
        .try_get::<Option<String>, _>(1)
        .map_err(|_| DomainError::internal())?
        .map(|raw| raw.parse().map_err(|_| DomainError::internal()))
        .transpose()?;
    let count = row
        .try_get::<i64, _>(3)
        .map_err(|_| DomainError::internal())?;
    Ok(RawGroupRow {
        id: text(0)?.parse().map_err(|_| DomainError::internal())?,
        parent_id,
        name: text(2)?,
        direct_count: u64::try_from(count).map_err(|_| DomainError::internal())?,
        created_at: time(text(4)?)?,
        updated_at: time(text(5)?)?,
    })
}

fn resolve_group_tree(rows: Vec<RawGroupRow>) -> Result<ResolvedGroupTree, DomainError> {
    use std::collections::{HashMap, HashSet};

    let mut by_id = HashMap::with_capacity(rows.len());
    for (idx, row) in rows.iter().enumerate() {
        by_id.insert(row.id, idx);
    }

    let mut children: HashMap<Option<ApplicationGroupId>, Vec<ApplicationGroupId>> = HashMap::new();
    for row in &rows {
        let effective_parent = row.parent_id.filter(|pid| by_id.contains_key(pid));
        children.entry(effective_parent).or_default().push(row.id);
    }

    fn compute_subtree_count(
        id: ApplicationGroupId,
        rows: &[RawGroupRow],
        by_id: &HashMap<ApplicationGroupId, usize>,
        children: &HashMap<Option<ApplicationGroupId>, Vec<ApplicationGroupId>>,
        memo: &mut HashMap<ApplicationGroupId, u64>,
        visiting: &mut HashSet<ApplicationGroupId>,
    ) -> Result<u64, DomainError> {
        if let Some(&cached) = memo.get(&id) {
            return Ok(cached);
        }
        if !visiting.insert(id) {
            return Err(DomainError::internal());
        }
        let Some(&idx) = by_id.get(&id) else {
            visiting.remove(&id);
            return Ok(0);
        };
        let mut total = rows[idx].direct_count;
        if let Some(kids) = children.get(&Some(id)) {
            for &kid in kids {
                total = total.saturating_add(compute_subtree_count(
                    kid, rows, by_id, children, memo, visiting,
                )?);
            }
        }
        visiting.remove(&id);
        memo.insert(id, total);
        Ok(total)
    }

    let mut subtree_memo = HashMap::with_capacity(rows.len());
    let mut visiting = HashSet::new();
    let mut summary_by_id = HashMap::with_capacity(rows.len());
    let mut paths_by_id = HashMap::with_capacity(rows.len());

    for row in &rows {
        let mut segments = Vec::with_capacity(APPLICATION_GROUP_MAX_DEPTH as usize);
        let mut seen = HashSet::new();
        let mut cur = Some(row.id);
        while let Some(gid) = cur {
            if !seen.insert(gid) {
                return Err(DomainError::internal());
            }
            let Some(&idx) = by_id.get(&gid) else {
                break;
            };
            segments.push(rows[idx].name.as_str());
            cur = rows[idx].parent_id.filter(|pid| by_id.contains_key(pid));
        }
        segments.reverse();
        let depth = u32::try_from(segments.len()).map_err(|_| DomainError::internal())?;
        let path = segments.join("/");
        let subtree_application_count = compute_subtree_count(
            row.id,
            &rows,
            &by_id,
            &children,
            &mut subtree_memo,
            &mut visiting,
        )?;
        paths_by_id.insert(row.id, path.clone());
        summary_by_id.insert(
            row.id,
            ApplicationGroupSummary {
                id: row.id,
                parent_id: row.parent_id,
                name: row.name.clone(),
                path,
                depth,
                application_count: row.direct_count,
                subtree_application_count,
                created_at: row.created_at,
                updated_at: row.updated_at,
            },
        );
    }

    fn collect_dfs(
        parent: Option<ApplicationGroupId>,
        children: &HashMap<Option<ApplicationGroupId>, Vec<ApplicationGroupId>>,
        summary_by_id: &HashMap<ApplicationGroupId, ApplicationGroupSummary>,
        visited: &mut HashSet<ApplicationGroupId>,
        out: &mut Vec<ApplicationGroupSummary>,
    ) {
        if let Some(kids) = children.get(&parent) {
            for &kid in kids {
                if visited.insert(kid)
                    && let Some(summary) = summary_by_id.get(&kid)
                {
                    out.push(summary.clone());
                    collect_dfs(Some(kid), children, summary_by_id, visited, out);
                }
            }
        }
    }

    let mut summaries = Vec::with_capacity(rows.len());
    let mut visited = HashSet::with_capacity(rows.len());
    collect_dfs(
        None,
        &children,
        &summary_by_id,
        &mut visited,
        &mut summaries,
    );
    for row in &rows {
        if visited.insert(row.id)
            && let Some(summary) = summary_by_id.get(&row.id)
        {
            summaries.push(summary.clone());
        }
    }

    Ok(ResolvedGroupTree {
        rows,
        by_id,
        children,
        summaries,
        summary_by_id,
        paths_by_id,
    })
}

pub(crate) async fn load_group_tree_tx(
    tx: &mut Transaction<'_, Any>,
    workspace: WorkspaceId,
) -> Result<ResolvedGroupTree, DomainError> {
    let rows = sqlx::query(GROUP_ROW_QUERY)
        .bind(workspace.to_string())
        .fetch_all(&mut **tx)
        .await
        .map_err(db)?;
    let raw: Vec<RawGroupRow> = rows
        .iter()
        .map(parse_raw_group_row)
        .collect::<Result<_, _>>()?;
    resolve_group_tree(raw)
}

async fn load_group_tree_pool(
    pool: &sqlx::Pool<Any>,
    workspace: WorkspaceId,
) -> Result<ResolvedGroupTree, DomainError> {
    let rows = sqlx::query(GROUP_ROW_QUERY)
        .bind(workspace.to_string())
        .fetch_all(pool)
        .await
        .map_err(db)?;
    let raw: Vec<RawGroupRow> = rows
        .iter()
        .map(parse_raw_group_row)
        .collect::<Result<_, _>>()?;
    resolve_group_tree(raw)
}

async fn bindings_tx(
    tx: &mut Transaction<'_, Any>,
    application: ConnectorId,
) -> Result<(BTreeMap<String, String>, BTreeMap<String, NetworkBinding>), DomainError> {
    let credentials = sqlx::query(
        "SELECT alias, credential_ref FROM application_credential_bindings WHERE application_id = $1",
    )
    .bind(application.to_string())
    .fetch_all(&mut **tx)
    .await
    .map_err(db)?;
    let mut credential_bindings = BTreeMap::new();
    for row in credentials {
        credential_bindings.insert(
            row.try_get::<String, _>(0)
                .map_err(|_| DomainError::internal())?,
            row.try_get::<String, _>(1)
                .map_err(|_| DomainError::internal())?,
        );
    }
    let networks = sqlx::query(
        "SELECT alias, transport, host, port FROM application_network_bindings WHERE application_id = $1",
    )
    .bind(application.to_string())
    .fetch_all(&mut **tx)
    .await
    .map_err(db)?;
    let mut network_bindings = BTreeMap::new();
    for row in networks {
        let transport: String = row.try_get(1).map_err(|_| DomainError::internal())?;
        let port: i64 = row.try_get(3).map_err(|_| DomainError::internal())?;
        network_bindings.insert(
            row.try_get::<String, _>(0)
                .map_err(|_| DomainError::internal())?,
            NetworkBinding {
                transport: transport.parse()?,
                host: row.try_get(2).map_err(|_| DomainError::internal())?,
                port: u16::try_from(port).map_err(|_| DomainError::validation("invalid port"))?,
            },
        );
    }
    Ok((credential_bindings, network_bindings))
}

pub(crate) async fn get_application_tx(
    tx: &mut Transaction<'_, Any>,
    workspace: WorkspaceId,
    id: ConnectorId,
) -> Result<Option<Application>, DomainError> {
    let row = sqlx::query(
        "SELECT id, workspace_id, name, type_id, config_schema_version, config, operations, policy, config_version, connection_state, legacy_kind, created_by, created_at, updated_at, owner_user_id
         FROM applications
         WHERE id = $2 AND (
           workspace_id = $1 OR EXISTS (
             SELECT 1 FROM application_shares s
             WHERE s.application_id = applications.id AND s.workspace_id = $1
           )
         )",
    )
    .bind(workspace.to_string())
    .bind(id.to_string())
    .fetch_optional(&mut **tx)
    .await
    .map_err(db)?;
    let Some(row) = row else {
        return Ok(None);
    };
    let mut application = row_to_application(&row)?;
    let (credentials, networks) = bindings_tx(tx, application.id).await?;
    application.credential_bindings = credentials;
    application.network_bindings = networks;
    Ok(Some(application))
}

/// Re-check every local credential binding inside the writing transaction.
/// The edit handler resolves kinds before taking the workspace lock; this
/// check closes the window in which a credential could be deleted or moved
/// between that read and the insert. Compatibility applications may carry
/// external provider references and are exempt.
async fn ensure_local_bindings_tx(
    tx: &mut Transaction<'_, Any>,
    application: &Application,
) -> Result<(), DomainError> {
    let mut seen_inline = std::collections::HashSet::new();
    for reference in application.credential_bindings.values() {
        let id: CredentialId = if let Some(clean) = reference.strip_prefix("cred_") {
            clean
                .parse()
                .map_err(|_| DomainError::workspace_mismatch())?
        } else if application.legacy_kind.is_some() {
            continue;
        } else {
            reference
                .parse()
                .map_err(|_| DomainError::workspace_mismatch())?
        };
        let bound_app: Option<Option<String>> = sqlx::query_scalar(
            "SELECT bound_application_id FROM credentials WHERE workspace_id = $1 AND id = $2",
        )
        .bind(application.workspace_id.to_string())
        .bind(id.to_string())
        .fetch_optional(&mut **tx)
        .await
        .map_err(db)?;
        let Some(bound_app) = bound_app else {
            return Err(DomainError::workspace_mismatch());
        };
        if let Some(owner_app) = bound_app {
            if owner_app != application.id.to_string() {
                return Err(DomainError::workspace_mismatch());
            }
            if !seen_inline.insert(id) {
                return Err(DomainError::validation(
                    "inline application credentials cannot be shared across multiple slots",
                ));
            }
        }
    }
    Ok(())
}

pub(crate) async fn insert_application_row_tx(
    tx: &mut Transaction<'_, Any>,
    application: &Application,
) -> Result<(), DomainError> {
    application.validate_shape()?;
    sqlx::query(
        "INSERT INTO applications (id, workspace_id, name, type_id, config_schema_version, config, operations, policy, config_version, connection_state, legacy_kind, created_by, created_at, updated_at, owner_user_id)
         VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15)",
    )
    .bind(application.id.to_string())
    .bind(application.workspace_id.to_string())
    .bind(&application.name)
    .bind(&application.type_id)
    .bind(application.config_schema_version as i64)
    .bind(encode(&application.config)?)
    .bind(encode(&application.operations)?)
    .bind(encode(&application.policy)?)
    .bind(application.config_version as i64)
    .bind(encode(&application.connection_state)?)
    .bind(&application.legacy_kind)
    .bind(application.created_by.map(|user| user.to_string()))
    .bind(crate::store::fmt_time(&application.created_at))
    .bind(crate::store::fmt_time(&application.updated_at))
    .bind(
        application
            .owner_user_id
            .or(application.created_by)
            .map(|user| user.to_string()),
    )
    .execute(&mut **tx)
    .await
    .map_err(db)?;
    Ok(())
}

pub(crate) async fn insert_application_bindings_tx(
    tx: &mut Transaction<'_, Any>,
    application: &Application,
) -> Result<(), DomainError> {
    for (alias, reference) in &application.credential_bindings {
        sqlx::query(
            "INSERT INTO application_credential_bindings (application_id, alias, credential_ref) VALUES ($1, $2, $3)",
        )
        .bind(application.id.to_string())
        .bind(alias)
        .bind(reference)
        .execute(&mut **tx)
        .await
        .map_err(db)?;
    }
    for (alias, binding) in &application.network_bindings {
        sqlx::query(
            "INSERT INTO application_network_bindings (application_id, alias, transport, host, port) VALUES ($1, $2, $3, $4, $5)",
        )
        .bind(application.id.to_string())
        .bind(alias)
        .bind(binding.transport.as_str())
        .bind(&binding.host)
        .bind(i64::from(binding.port))
        .execute(&mut **tx)
        .await
        .map_err(db)?;
    }
    Ok(())
}

pub(crate) async fn update_application_tx(
    tx: &mut Transaction<'_, Any>,
    application: &Application,
) -> Result<(), DomainError> {
    application.validate_shape()?;
    ensure_local_bindings_tx(tx, application).await?;
    let result = sqlx::query(
        "UPDATE applications SET name=$3, config=$4, operations=$5, policy=$6, config_version=$7, connection_state=$8, updated_at=$9 WHERE workspace_id=$1 AND id=$2",
    )
    .bind(application.workspace_id.to_string())
    .bind(application.id.to_string())
    .bind(&application.name)
    .bind(encode(&application.config)?)
    .bind(encode(&application.operations)?)
    .bind(encode(&application.policy)?)
    .bind(application.config_version as i64)
    .bind(encode(&application.connection_state)?)
    .bind(crate::store::fmt_time(&application.updated_at))
    .execute(&mut **tx)
    .await
    .map_err(db)?;
    if result.rows_affected() == 0 {
        return Err(DomainError::not_found("application not found"));
    }
    sqlx::query("DELETE FROM application_credential_bindings WHERE application_id = $1")
        .bind(application.id.to_string())
        .execute(&mut **tx)
        .await
        .map_err(db)?;
    for (alias, reference) in &application.credential_bindings {
        sqlx::query(
            "INSERT INTO application_credential_bindings (application_id, alias, credential_ref) VALUES ($1, $2, $3)",
        )
        .bind(application.id.to_string())
        .bind(alias)
        .bind(reference)
        .execute(&mut **tx)
        .await
        .map_err(db)?;
    }
    sqlx::query("DELETE FROM application_network_bindings WHERE application_id = $1")
        .bind(application.id.to_string())
        .execute(&mut **tx)
        .await
        .map_err(db)?;
    for (alias, binding) in &application.network_bindings {
        sqlx::query(
            "INSERT INTO application_network_bindings (application_id, alias, transport, host, port) VALUES ($1, $2, $3, $4, $5)",
        )
        .bind(application.id.to_string())
        .bind(alias)
        .bind(binding.transport.as_str())
        .bind(&binding.host)
        .bind(i64::from(binding.port))
        .execute(&mut **tx)
        .await
        .map_err(db)?;
    }
    Ok(())
}

impl DatabaseStore {
    pub(crate) async fn application_transaction(
        &self,
        workspace: WorkspaceId,
    ) -> Result<Transaction<'_, Any>, DomainError> {
        let mut tx = self.pool.begin().await.map_err(db)?;
        // Auth guard precedes workspace/capability/key locks. Legacy operations
        // never acquire the auth guard after taking those locks.
        lock_guard(&mut tx).await?;
        if !lock_workspace(&mut tx, workspace).await? {
            return Err(DomainError::not_found("workspace not found"));
        }
        Ok(tx)
    }

    /// Unified directory. It reads only the generic table so legacy and
    /// generic rows can never produce two entries for one application id.
    pub async fn list_applications(
        &self,
        workspace: WorkspaceId,
    ) -> Result<Vec<ApplicationSummary>, DomainError> {
        // The membership join is scoped to the same workspace and requires the
        // group to still exist, so a stale membership row can never point the
        // console at a group the workspace cannot see.
        let rows = sqlx::query(
            "SELECT a.id, a.workspace_id, a.name, a.type_id, a.config_schema_version, a.config, a.operations, a.policy, a.config_version, a.connection_state, a.legacy_kind, a.created_by, a.created_at, a.updated_at, a.owner_user_id, g.id AS group_id, s.id AS share_id, w.slug AS source_slug, w.display_name AS source_name, owner.display_name AS owner_display_name, sb.source_id AS sync_source_id, rss.name AS sync_source_name, rss.provider_kind AS sync_provider_kind, COALESCE(sb.upstream_unavailable, 0) AS sync_upstream_unavailable, COALESCE(sb.out_of_scope, 0) AS sync_out_of_scope, sb.extra_paths_json AS sync_extra_paths_json
             FROM applications a
             LEFT JOIN application_group_members m ON m.application_id = a.id AND m.workspace_id = $1
             LEFT JOIN application_groups g ON g.id = m.group_id AND g.workspace_id = a.workspace_id
             LEFT JOIN application_shares s ON s.application_id = a.id AND s.workspace_id = $1
             LEFT JOIN application_sync_bindings sb ON sb.application_id = a.id
             LEFT JOIN resource_sync_sources rss ON rss.id = sb.source_id AND rss.workspace_id = a.workspace_id
             JOIN workspaces w ON w.id = $1
             LEFT JOIN local_users owner ON owner.id = a.owner_user_id
             WHERE a.workspace_id = $1 OR s.id IS NOT NULL
             ORDER BY a.created_at, a.name",
        )
        .bind(workspace.to_string())
        .fetch_all(&self.pool)
        .await
        .map_err(db)?;
        let group_tree = load_group_tree_pool(&self.pool, workspace).await?;
        let mut applications = Vec::with_capacity(rows.len());
        for row in rows {
            let application = row_to_application(&row)?;
            let mut summary = ApplicationSummary::from_application(&application);
            summary.shared = application.workspace_id != workspace;
            if summary.shared {
                summary.description = None;
            } else if let Some(source_id) = row
                .try_get::<Option<String>, _>("sync_source_id")
                .map_err(db)?
            {
                summary.sync_source_id = Some(source_id);
                summary.sync_source_name = row.try_get("sync_source_name").map_err(db)?;
                summary.sync_provider_kind = row.try_get("sync_provider_kind").map_err(db)?;
                summary.upstream_unavailable = row
                    .try_get::<i64, _>("sync_upstream_unavailable")
                    .map_err(db)?
                    != 0;
                summary.out_of_scope = row.try_get::<i64, _>("sync_out_of_scope").map_err(db)? != 0;
                if let Some(raw_extra) = row
                    .try_get::<Option<String>, _>("sync_extra_paths_json")
                    .map_err(db)?
                    && let Ok(extra_paths) = serde_json::from_str::<Vec<String>>(&raw_extra)
                    && !extra_paths.is_empty()
                {
                    let extra_joined = extra_paths.join(" ");
                    summary.description = Some(match summary.description.take() {
                        Some(desc) if !desc.is_empty() => format!("{desc}\n{extra_joined}"),
                        _ => extra_joined,
                    });
                }
            }
            summary.owner_display_name = row.try_get("owner_display_name").map_err(db)?;
            summary.group_id = row
                .try_get::<Option<String>, _>("group_id")
                .map_err(|_| DomainError::internal())?;
            if !summary.shared
                && let Some(gid) = summary
                    .group_id
                    .as_deref()
                    .and_then(|raw| raw.parse::<ApplicationGroupId>().ok())
            {
                summary.group_path = group_tree.paths_by_id.get(&gid).cloned();
            }
            if is_connection_type(&application.type_id)
                && application.policy.enabled
                && application
                    .connection_state
                    .permits_execution(application.config_version)
            {
                if summary.shared {
                    let share_id: String = row.try_get("share_id").map_err(db)?;
                    summary.connection_sources.push(ConnectionSource::Shared {
                        share_id: share_id.parse().map_err(|_| DomainError::internal())?,
                        workspace_id: workspace,
                        workspace_slug: row.try_get("source_slug").map_err(db)?,
                        workspace_name: row.try_get("source_name").map_err(db)?,
                    });
                } else {
                    summary.connection_sources.push(ConnectionSource::Personal {
                        workspace_id: workspace,
                    });
                }
            }
            applications.push(summary);
        }
        Ok(applications)
    }

    pub async fn get_application(
        &self,
        workspace: WorkspaceId,
        id: ConnectorId,
    ) -> Result<Option<Application>, DomainError> {
        let mut tx = self.pool.begin().await.map_err(db)?;
        let application = get_application_tx(&mut tx, workspace, id).await?;
        drop(tx);
        Ok(application)
    }

    /// Operations this application exposes in the requested space. For a
    /// shared application these are the same operations as the source.
    pub async fn application_visible_operations(
        &self,
        workspace: WorkspaceId,
        id: ConnectorId,
    ) -> Result<Vec<String>, DomainError> {
        self.get_application(workspace, id)
            .await?
            .map(|application| application.operations)
            .ok_or_else(|| DomainError::not_found("application not found"))
    }

    /// Resolve the application owner independently of the legacy workspace
    /// column. Rows created before owner backfill fall back to `created_by`.
    pub async fn application_owner(&self, id: ConnectorId) -> Result<Option<UserId>, DomainError> {
        let row = sqlx::query("SELECT owner_user_id, created_by FROM applications WHERE id = $1")
            .bind(id.to_string())
            .fetch_optional(&self.pool)
            .await
            .map_err(db)?;
        let Some(row) = row else {
            return Ok(None);
        };
        let owner: Option<String> = row.try_get(0).map_err(|_| DomainError::internal())?;
        let created_by: Option<String> = row.try_get(1).map_err(|_| DomainError::internal())?;
        Ok(owner.or(created_by).and_then(|value| value.parse().ok()))
    }

    /// Share one owned application into a shared space. The application is not
    /// copied; all of its operations are available to the space.
    pub async fn create_application_share(
        &self,
        application: ConnectorId,
        workspace: WorkspaceId,
        actor: UserId,
    ) -> Result<ApplicationShare, DomainError> {
        let _writer = self.writer.lock().await;
        let mut tx = self.application_transaction(workspace).await?;
        // Lock the application for the duration of the share transaction.
        let changed = sqlx::query("UPDATE applications SET id = id WHERE id = $1")
            .bind(application.to_string())
            .execute(&mut *tx)
            .await
            .map_err(db)?
            .rows_affected();
        if changed != 1 {
            return Err(DomainError::not_found("application not found"));
        }
        let row = sqlx::query("SELECT owner_user_id, created_by FROM applications WHERE id = $1")
            .bind(application.to_string())
            .fetch_one(&mut *tx)
            .await
            .map_err(db)?;
        let owner: Option<String> = row.try_get(0).map_err(|_| DomainError::internal())?;
        let created_by: Option<String> = row.try_get(1).map_err(|_| DomainError::internal())?;
        let owner = owner
            .or(created_by)
            .and_then(|value| value.parse::<UserId>().ok())
            .ok_or_else(|| DomainError::validation("application has no owner"))?;
        if owner != actor {
            return Err(DomainError::capability_denied(
                "only the application owner may share it",
            ));
        }
        let role = crate::workspace_members::member_role_tx(&mut tx, workspace, actor).await?;
        if !role.can_edit() {
            return Err(DomainError::capability_denied(
                "editing permission is required to share this application",
            ));
        }
        let slug: String = sqlx::query_scalar("SELECT slug FROM workspaces WHERE id = $1")
            .bind(workspace.to_string())
            .fetch_one(&mut *tx)
            .await
            .map_err(db)?;
        if slug
            .strip_prefix("ws-")
            .is_some_and(|id| id.parse::<UserId>().is_ok())
        {
            return Err(DomainError::validation("Choose a shared space"));
        }

        let share = ApplicationShare {
            id: ApplicationShareId::new(),
            application_id: application,
            workspace_id: workspace,
            shared_by_user_id: actor,
            created_at: time::OffsetDateTime::now_utc(),
            updated_at: time::OffsetDateTime::now_utc(),
        };
        sqlx::query(
            "INSERT INTO application_shares
             (id, application_id, workspace_id, shared_by_user_id, created_at, updated_at)
             VALUES ($1,$2,$3,$4,$5,$6)",
        )
        .bind(share.id.to_string())
        .bind(share.application_id.to_string())
        .bind(share.workspace_id.to_string())
        .bind(share.shared_by_user_id.to_string())
        .bind(crate::store::fmt_time(&share.created_at))
        .bind(crate::store::fmt_time(&share.updated_at))
        .execute(&mut *tx)
        .await
        .map_err(share_db_error)?;
        record_share_event(&mut tx, &share, actor, true).await?;
        tx.commit().await.map_err(db)?;
        Ok(share)
    }

    pub async fn list_application_shares(
        &self,
        application: ConnectorId,
    ) -> Result<Vec<ApplicationShare>, DomainError> {
        let rows = sqlx::query(
            "SELECT id, application_id, workspace_id, shared_by_user_id, created_at, updated_at
             FROM application_shares WHERE application_id = $1 ORDER BY created_at, id",
        )
        .bind(application.to_string())
        .fetch_all(&self.pool)
        .await
        .map_err(db)?;
        rows.iter().map(row_to_application_share).collect()
    }

    pub async fn list_application_shares_in_workspace(
        &self,
        application: ConnectorId,
        workspace: WorkspaceId,
    ) -> Result<Vec<ApplicationShare>, DomainError> {
        let rows = sqlx::query(
            "SELECT id, application_id, workspace_id, shared_by_user_id, created_at, updated_at
             FROM application_shares WHERE application_id = $1 AND workspace_id = $2
             ORDER BY created_at, id",
        )
        .bind(application.to_string())
        .bind(workspace.to_string())
        .fetch_all(&self.pool)
        .await
        .map_err(db)?;
        rows.iter().map(row_to_application_share).collect()
    }

    pub async fn delete_application_share(
        &self,
        application: ConnectorId,
        workspace: WorkspaceId,
        share: ApplicationShareId,
        actor: UserId,
    ) -> Result<(), DomainError> {
        let _writer = self.writer.lock().await;
        let mut tx = self.application_transaction(workspace).await?;
        let row = sqlx::query(
            "SELECT id, application_id, workspace_id, shared_by_user_id, created_at, updated_at
             FROM application_shares WHERE id = $1 AND application_id = $2 AND workspace_id = $3",
        )
        .bind(share.to_string())
        .bind(application.to_string())
        .bind(workspace.to_string())
        .fetch_optional(&mut *tx)
        .await
        .map_err(db)?
        .ok_or_else(|| DomainError::not_found("application share not found"))?;
        let share = row_to_application_share(&row)?;
        let owner: Option<String> = sqlx::query_scalar(
            "SELECT COALESCE(owner_user_id, created_by) FROM applications WHERE id = $1",
        )
        .bind(application.to_string())
        .fetch_one(&mut *tx)
        .await
        .map_err(db)?;
        if owner.as_deref() != Some(actor.to_string().as_str()) {
            let role = crate::workspace_members::member_role_tx(&mut tx, workspace, actor).await?;
            if !role.can_edit() {
                return Err(DomainError::capability_denied(
                    "editing permission is required to remove this application from the space",
                ));
            }
        }
        sqlx::query("DELETE FROM application_shares WHERE id = $1")
            .bind(share.id.to_string())
            .execute(&mut *tx)
            .await
            .map_err(db)?;
        record_share_event(&mut tx, &share, actor, false).await?;
        tx.commit().await.map_err(db)?;
        self.revocations.unshare(share.id);
        drop(_writer);
        Ok(())
    }

    /// Workspace application groups in hierarchical folder-tree order, each with
    /// its canonical path, depth, direct membership count, and subtree count.
    pub async fn list_application_groups(
        &self,
        workspace: WorkspaceId,
    ) -> Result<Vec<ApplicationGroupSummary>, DomainError> {
        Ok(load_group_tree_pool(&self.pool, workspace).await?.summaries)
    }

    /// Create a root group. Names are trimmed, bounded, `/`-free, and unique
    /// among sibling root groups in the workspace.
    pub async fn create_application_group(
        &self,
        workspace: WorkspaceId,
        name: &str,
    ) -> Result<ApplicationGroupSummary, DomainError> {
        self.create_application_group_with_parent(workspace, name, None)
            .await
    }

    /// Create a root or nested application group (up to 8 levels deep).
    pub async fn create_application_group_with_parent(
        &self,
        workspace: WorkspaceId,
        name: &str,
        parent_id: Option<ApplicationGroupId>,
    ) -> Result<ApplicationGroupSummary, DomainError> {
        let name = validate_application_group_name(name)?;
        let _writer = self.writer.lock().await;
        let mut tx = self.application_transaction(workspace).await?;
        let tree = load_group_tree_tx(&mut tx, workspace).await?;

        let (depth, path) = match parent_id {
            None => (1, name.clone()),
            Some(pid) => {
                let parent = tree
                    .summary_by_id
                    .get(&pid)
                    .ok_or_else(|| DomainError::not_found("parent application group not found"))?;
                let next_depth = parent.depth + 1;
                if next_depth > APPLICATION_GROUP_MAX_DEPTH {
                    return Err(DomainError::validation(format!(
                        "application group hierarchy cannot exceed {APPLICATION_GROUP_MAX_DEPTH} levels"
                    )));
                }
                (next_depth, format!("{}/{name}", parent.path))
            }
        };

        if tree
            .rows
            .iter()
            .any(|row| row.parent_id == parent_id && row.name == name)
        {
            return Err(DomainError::conflict(
                "a group with this name already exists",
            ));
        }

        let id = ApplicationGroupId::new();
        let now = time::OffsetDateTime::now_utc();
        sqlx::query(
            "INSERT INTO application_groups (id, workspace_id, parent_id, name, created_at, updated_at) VALUES ($1,$2,$3,$4,$5,$6)",
        )
        .bind(id.to_string())
        .bind(workspace.to_string())
        .bind(parent_id.map(|pid| pid.to_string()))
        .bind(&name)
        .bind(crate::store::fmt_time(&now))
        .bind(crate::store::fmt_time(&now))
        .execute(&mut *tx)
        .await
        .map_err(group_db_error)?;
        tx.commit().await.map_err(db)?;
        Ok(ApplicationGroupSummary {
            id,
            parent_id,
            name,
            path,
            depth,
            application_count: 0,
            subtree_application_count: 0,
            created_at: now,
            updated_at: now,
        })
    }

    /// Rename a group without changing its parent or membership.
    pub async fn rename_application_group(
        &self,
        workspace: WorkspaceId,
        id: ApplicationGroupId,
        name: &str,
    ) -> Result<ApplicationGroupSummary, DomainError> {
        self.update_application_group(workspace, id, Some(name), None)
            .await
    }

    /// Rename and/or reparent an application group, enforcing sibling uniqueness,
    /// strict cycle detection, and max subtree depth `<= 8`.
    pub async fn update_application_group(
        &self,
        workspace: WorkspaceId,
        id: ApplicationGroupId,
        name: Option<&str>,
        parent_id: Option<Option<ApplicationGroupId>>,
    ) -> Result<ApplicationGroupSummary, DomainError> {
        if name.is_none() && parent_id.is_none() {
            return Err(DomainError::validation(
                "at least one of name or parent_id must be provided",
            ));
        }
        let validated_name = name.map(validate_application_group_name).transpose()?;
        let _writer = self.writer.lock().await;
        let mut tx = self.application_transaction(workspace).await?;
        let tree = load_group_tree_tx(&mut tx, workspace).await?;
        let &current_idx = tree
            .by_id
            .get(&id)
            .ok_or_else(|| DomainError::not_found("application group not found"))?;
        let current = &tree.rows[current_idx];

        let target_name = validated_name.unwrap_or_else(|| current.name.clone());
        let target_parent = parent_id.unwrap_or(current.parent_id);

        let new_depth = match target_parent {
            None => 1,
            Some(pid) => {
                if pid == id {
                    return Err(DomainError::validation(
                        "an application group cannot be its own parent",
                    ));
                }
                let parent_summary = tree
                    .summary_by_id
                    .get(&pid)
                    .ok_or_else(|| DomainError::not_found("parent application group not found"))?;
                if tree.is_ancestor_or_self(id, pid) {
                    return Err(DomainError::validation(
                        "cannot move an application group into its own descendant",
                    ));
                }
                parent_summary.depth + 1
            }
        };

        let max_subtree_depth = new_depth + tree.max_descendant_offset(id);
        if max_subtree_depth > APPLICATION_GROUP_MAX_DEPTH {
            return Err(DomainError::validation(format!(
                "application group hierarchy cannot exceed {APPLICATION_GROUP_MAX_DEPTH} levels"
            )));
        }

        if tree
            .rows
            .iter()
            .any(|row| row.id != id && row.parent_id == target_parent && row.name == target_name)
        {
            return Err(DomainError::conflict(
                "a group with this name already exists",
            ));
        }

        let mut affected = Vec::new();
        if current.parent_id != target_parent {
            affected = crate::group_guards::guarded_subtree_tx(&mut tx, workspace, id).await?;
            crate::group_guards::check_reparent_tx(
                &mut tx,
                workspace,
                id,
                current.parent_id,
                target_parent,
            )
            .await?;
        }
        let now = time::OffsetDateTime::now_utc();
        sqlx::query(
            "UPDATE application_groups SET name = $3, parent_id = $4, updated_at = $5 WHERE workspace_id = $1 AND id = $2",
        )
        .bind(workspace.to_string())
        .bind(id.to_string())
        .bind(&target_name)
        .bind(target_parent.map(|pid| pid.to_string()))
        .bind(crate::store::fmt_time(&now))
        .execute(&mut *tx)
        .await
        .map_err(group_db_error)?;
        let updated_tree = load_group_tree_tx(&mut tx, workspace).await?;
        let summary = updated_tree
            .summary_by_id
            .get(&id)
            .cloned()
            .ok_or_else(DomainError::internal)?;
        tx.commit().await.map_err(db)?;
        for app in affected {
            self.notify_policy_revocation(app, true, true);
        }
        Ok(summary)
    }

    /// Delete a group without ever deleting Application entities.
    /// Direct child groups are reparented up one level to the deleted group's
    /// `parent_id`, and applications directly in the deleted group become ungrouped.
    pub async fn delete_application_group(
        &self,
        workspace: WorkspaceId,
        id: ApplicationGroupId,
    ) -> Result<(), DomainError> {
        let _writer = self.writer.lock().await;
        let mut tx = self.application_transaction(workspace).await?;
        let existing_row = sqlx::query(
            "SELECT parent_id, guard_config FROM application_groups WHERE workspace_id = $1 AND id = $2",
        )
        .bind(workspace.to_string())
        .bind(id.to_string())
        .fetch_optional(&mut *tx)
        .await
        .map_err(db)?;
        let Some(existing_row) = existing_row else {
            return Err(DomainError::not_found("application group not found"));
        };
        if existing_row
            .try_get::<Option<String>, _>(1)
            .map_err(db)?
            .is_some()
        {
            return Err(DomainError::conflict(
                "Remove this folder's template bindings before deleting it.",
            ));
        }
        let mapped: i64 = sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM resource_sync_folder_mappings WHERE destination_group_id = $1)")
            .bind(id.to_string()).fetch_one(&mut *tx).await.map_err(db)?;
        if mapped != 0 {
            return Err(DomainError::conflict(
                "This folder is a sync destination. Change the mapping before deleting it.",
            ));
        }
        let guarded_members: i64 = sqlx::query_scalar(
            "SELECT EXISTS(SELECT 1 FROM application_group_members m JOIN applications a ON m.application_id = a.id
             WHERE m.group_id = $1 AND a.workspace_id = $2 AND json_extract(a.config, '$.experimental_approval.enabled') = 1)"
        ).bind(id.to_string()).bind(workspace.to_string()).fetch_one(&mut *tx).await.map_err(db)?;
        if guarded_members != 0 {
            crate::group_guards::check_group_transition_tx(&mut tx, workspace, Some(id), None)
                .await?;
        }
        let target_parent_id: Option<String> = existing_row
            .try_get(0)
            .map_err(|_| DomainError::internal())?;
        let now = time::OffsetDateTime::now_utc();

        sqlx::query(
            "DELETE FROM application_group_members WHERE workspace_id = $1 AND group_id = $2",
        )
        .bind(workspace.to_string())
        .bind(id.to_string())
        .execute(&mut *tx)
        .await
        .map_err(db)?;
        // Reparent direct children before removing the parent row so foreign-key
        // integrity holds throughout the transaction.
        sqlx::query(
            "UPDATE application_groups SET parent_id = $3, updated_at = $4 WHERE workspace_id = $1 AND parent_id = $2",
        )
        .bind(workspace.to_string())
        .bind(id.to_string())
        .bind(&target_parent_id)
        .bind(crate::store::fmt_time(&now))
        .execute(&mut *tx)
        .await
        .map_err(group_db_error)?;
        sqlx::query("DELETE FROM application_groups WHERE workspace_id = $1 AND id = $2")
            .bind(workspace.to_string())
            .bind(id.to_string())
            .execute(&mut *tx)
            .await
            .map_err(db)?;
        tx.commit().await.map_err(db)
    }

    /// Move one application into a group (recording `manual_override = 1`), or
    /// clear its membership with `None`. Both the application and the target
    /// group must belong to the workspace.
    pub async fn set_application_group(
        &self,
        workspace: WorkspaceId,
        application_id: ConnectorId,
        group_id: Option<ApplicationGroupId>,
    ) -> Result<(), DomainError> {
        self.set_application_group_with_override(workspace, application_id, group_id, true)
            .await
    }

    /// Assign or clear an application's group with an explicit `manual_override`
    /// flag (`true` for human control-plane moves, `false` for automated sync).
    pub async fn set_application_group_with_override(
        &self,
        workspace: WorkspaceId,
        application_id: ConnectorId,
        group_id: Option<ApplicationGroupId>,
        manual_override: bool,
    ) -> Result<(), DomainError> {
        let _writer = self.writer.lock().await;
        let mut tx = self.application_transaction(workspace).await?;
        let application = get_application_tx(&mut tx, workspace, application_id)
            .await?
            .ok_or_else(|| DomainError::not_found("application not found"))?;
        if application.workspace_id != workspace {
            return Err(DomainError::capability_denied(
                "Only the application's owning scope can assign its folder",
            ));
        }
        let guarded =
            application.config["experimental_approval"]["enabled"].as_bool() == Some(true);
        let mut policy_change = false;
        if guarded {
            let from =
                crate::group_guards::membership_tx(&mut tx, workspace, application_id).await?;
            crate::group_guards::check_group_transition_tx(&mut tx, workspace, from, group_id)
                .await?;
            crate::group_guards::check_application_target_owner_tx(
                &mut tx,
                workspace,
                &application,
                group_id,
            )
            .await?;
            policy_change = from != group_id;
        }
        match group_id {
            Some(group) => {
                let group_exists: Option<String> = sqlx::query_scalar(
                    "SELECT id FROM application_groups WHERE workspace_id = $1 AND id = $2",
                )
                .bind(workspace.to_string())
                .bind(group.to_string())
                .fetch_optional(&mut *tx)
                .await
                .map_err(db)?;
                if group_exists.is_none() {
                    return Err(DomainError::not_found("application group not found"));
                }
                let override_flag: i64 = i64::from(manual_override);
                sqlx::query(
                    "INSERT INTO application_group_members (application_id, group_id, workspace_id, manual_override, created_at) \
                     VALUES ($1,$2,$3,$4,$5) \
                     ON CONFLICT (application_id) DO UPDATE SET \
                       group_id = excluded.group_id, \
                       workspace_id = excluded.workspace_id, \
                       manual_override = excluded.manual_override, \
                       created_at = excluded.created_at",
                )
                .bind(application_id.to_string())
                .bind(group.to_string())
                .bind(workspace.to_string())
                .bind(override_flag)
                .bind(crate::store::fmt_time(&time::OffsetDateTime::now_utc()))
                .execute(&mut *tx)
                .await
                .map_err(db)?;
            }
            None => {
                sqlx::query(
                    "DELETE FROM application_group_members WHERE application_id = $1 AND workspace_id = $2",
                )
                .bind(application_id.to_string())
                .bind(workspace.to_string())
                .execute(&mut *tx)
                .await
                .map_err(db)?;
            }
        }
        if manual_override {
            sqlx::query(
                "UPDATE application_sync_bindings SET group_manual_override = 1 WHERE application_id = $1",
            )
            .bind(application_id.to_string())
            .execute(&mut *tx)
            .await
            .map_err(db)?;
        }
        tx.commit().await.map_err(db)?;
        if policy_change {
            self.notify_policy_revocation(application_id, true, true);
        }
        Ok(())
    }

    /// List all owned applications currently assigned to `id` or any of its
    /// descendant subgroups (up to 8 levels).
    pub async fn list_application_group_subtree_applications(
        &self,
        workspace: WorkspaceId,
        id: ApplicationGroupId,
    ) -> Result<Vec<Application>, DomainError> {
        let group_exists: Option<String> = sqlx::query_scalar(
            "SELECT id FROM application_groups WHERE workspace_id = $1 AND id = $2",
        )
        .bind(workspace.to_string())
        .bind(id.to_string())
        .fetch_optional(&self.pool)
        .await
        .map_err(db)?;
        if group_exists.is_none() {
            return Err(DomainError::not_found("application group not found"));
        }
        let rows = sqlx::query(
            "WITH RECURSIVE subtree(id, lvl) AS (
               SELECT id, 1 FROM application_groups WHERE workspace_id = $1 AND id = $2
               UNION ALL
               SELECT g.id, s.lvl + 1
               FROM application_groups g
               JOIN subtree s ON g.parent_id = s.id AND g.workspace_id = $1
               WHERE s.lvl < $3
             )
             SELECT a.id, a.workspace_id, a.name, a.type_id, a.config_schema_version, a.config,
                    a.operations, a.policy, a.config_version, a.connection_state, a.legacy_kind,
                    a.created_by, a.created_at, a.updated_at, a.owner_user_id
             FROM applications a
             JOIN application_group_members m
               ON m.application_id = a.id AND m.workspace_id = a.workspace_id
             JOIN subtree s ON s.id = m.group_id
             WHERE a.workspace_id = $1",
        )
        .bind(workspace.to_string())
        .bind(id.to_string())
        .bind(i64::from(APPLICATION_GROUP_MAX_DEPTH))
        .fetch_all(&self.pool)
        .await
        .map_err(db)?;
        rows.iter().map(row_to_application).collect()
    }

    /// Atomically enable or disable every owned application in group `id` and
    /// its descendant subgroups (up to 8 levels). When disabling, fires live
    /// post-commit revocation notifications for every application that
    /// transitioned from enabled to disabled.
    pub async fn set_application_group_subtree_policy(
        &self,
        workspace: WorkspaceId,
        id: ApplicationGroupId,
        enabled: bool,
        audit: Option<&crate::AdminAuthEvent>,
    ) -> Result<u64, DomainError> {
        let _writer = self.writer.lock().await;
        let mut tx = self.application_transaction(workspace).await?;
        let group_exists: Option<String> = sqlx::query_scalar(
            "SELECT id FROM application_groups WHERE workspace_id = $1 AND id = $2",
        )
        .bind(workspace.to_string())
        .bind(id.to_string())
        .fetch_optional(&mut *tx)
        .await
        .map_err(db)?;
        if group_exists.is_none() {
            return Err(DomainError::not_found("application group not found"));
        }

        let rows = sqlx::query(
            "WITH RECURSIVE subtree(id, lvl) AS (
               SELECT id, 1 FROM application_groups WHERE workspace_id = $1 AND id = $2
               UNION ALL
               SELECT g.id, s.lvl + 1
               FROM application_groups g
               JOIN subtree s ON g.parent_id = s.id AND g.workspace_id = $1
               WHERE s.lvl < $3
             )
             SELECT a.id, a.policy, a.config, COALESCE(sb.upstream_unavailable OR sb.out_of_scope, 0)
             FROM applications a
             JOIN application_group_members m
               ON m.application_id = a.id AND m.workspace_id = a.workspace_id
             JOIN subtree s ON s.id = m.group_id
             LEFT JOIN application_sync_bindings sb ON sb.application_id = a.id
             WHERE a.workspace_id = $1",
        )
        .bind(workspace.to_string())
        .bind(id.to_string())
        .bind(i64::from(APPLICATION_GROUP_MAX_DEPTH))
        .fetch_all(&mut *tx)
        .await
        .map_err(db)?;

        let now = crate::store::fmt_time(&time::OffsetDateTime::now_utc());
        let mut changed_ids = Vec::new();
        for row in rows {
            let app_id: ConnectorId = row
                .try_get::<String, _>(0)
                .map_err(|_| DomainError::internal())?
                .parse()
                .map_err(|_| DomainError::internal())?;
            let mut policy: ApplicationPolicy = decode(
                &row.try_get::<String, _>(1)
                    .map_err(|_| DomainError::internal())?,
            )?;
            let config: serde_json::Value = decode(
                &row.try_get::<String, _>(2)
                    .map_err(|_| DomainError::internal())?,
            )?;
            let sync_unavailable = row
                .try_get::<i64, _>(3)
                .map_err(|_| DomainError::internal())?
                != 0;
            if enabled
                && (sync_unavailable
                    || config
                        .get("upstream_unavailable")
                        .and_then(serde_json::Value::as_bool)
                        .unwrap_or(false))
            {
                continue;
            }
            if policy.enabled != enabled {
                policy.enabled = enabled;
                sqlx::query(
                    "UPDATE applications SET policy = $3, updated_at = $4 WHERE workspace_id = $1 AND id = $2",
                )
                .bind(workspace.to_string())
                .bind(app_id.to_string())
                .bind(encode(&policy)?)
                .bind(&now)
                .execute(&mut *tx)
                .await
                .map_err(db)?;
                changed_ids.push(app_id);
            }
        }

        if let Some(event) = audit {
            crate::admin_auth::insert_admin_event(&mut tx, event).await?;
        }
        tx.commit().await.map_err(db)?;
        if !enabled {
            for app_id in &changed_ids {
                self.notify_policy_revocation(*app_id, false, false);
            }
        }
        drop(_writer);
        Ok(changed_ids.len() as u64)
    }

    pub async fn find_application_by_name(
        &self,
        workspace: WorkspaceId,
        name: &str,
    ) -> Result<Option<Application>, DomainError> {
        let id: Option<String> =
            sqlx::query_scalar("SELECT id FROM applications WHERE workspace_id = $1 AND name = $2")
                .bind(workspace.to_string())
                .bind(name)
                .fetch_optional(&self.pool)
                .await
                .map_err(db)?;
        match id {
            Some(id) => {
                let id = id.parse().map_err(|_| DomainError::internal())?;
                self.get_application(workspace, id).await
            }
            None => Ok(None),
        }
    }

    /// Persist a fully validated application. The caller resolves its
    /// type, verifies credential references and computes the operation
    /// snapshot; this method enforces storage invariants.
    pub async fn create_application(
        &self,
        application: &Application,
        created_by: Option<UserId>,
        audit: Option<&crate::AdminAuthEvent>,
    ) -> Result<(), DomainError> {
        self.create_application_with_inline_credentials(application, &[], created_by, audit)
            .await
    }

    pub async fn create_application_with_inline_credentials(
        &self,
        application: &Application,
        inline_credentials: &[(CredentialId, CredentialData)],
        created_by: Option<UserId>,
        audit: Option<&crate::AdminAuthEvent>,
    ) -> Result<(), DomainError> {
        self.create_application_in_group(application, None, inline_credentials, created_by, audit)
            .await
    }

    /// Membership and application creation must succeed together. Otherwise a
    /// failed assignment could leave an accessible application outside its policy.
    pub async fn create_application_in_group(
        &self,
        application: &Application,
        group_id: Option<ApplicationGroupId>,
        inline_credentials: &[(CredentialId, CredentialData)],
        created_by: Option<UserId>,
        audit: Option<&crate::AdminAuthEvent>,
    ) -> Result<(), DomainError> {
        let mut application = application.clone();
        if application.owner_user_id.is_none() {
            application.owner_user_id = created_by.or(application.created_by);
        }
        let _writer = self.writer.lock().await;
        let mut tx = self
            .application_transaction(application.workspace_id)
            .await?;
        let existing: Option<String> =
            sqlx::query_scalar("SELECT id FROM applications WHERE workspace_id = $1 AND name = $2")
                .bind(application.workspace_id.to_string())
                .bind(&application.name)
                .fetch_optional(&mut *tx)
                .await
                .map_err(db)?;
        if existing.is_some() {
            return Err(DomainError::conflict(
                "an application with this name already exists",
            ));
        }
        insert_application_row_tx(&mut tx, &application).await?;
        if let Some(group) = group_id {
            let result = sqlx::query(
                "INSERT INTO application_group_members(application_id, group_id, workspace_id, manual_override, created_at)
                 SELECT $1, id, workspace_id, 1, $4 FROM application_groups WHERE workspace_id = $2 AND id = $3"
            ).bind(application.id.to_string()).bind(application.workspace_id.to_string())
             .bind(group.to_string()).bind(crate::store::fmt_time(&application.created_at))
             .execute(&mut *tx).await.map_err(db)?;
            if result.rows_affected() == 0 {
                return Err(DomainError::not_found("application group not found"));
            }
            if application.config["experimental_approval"]["enabled"].as_bool() == Some(true) {
                crate::group_guards::check_application_target_owner_tx(
                    &mut tx,
                    application.workspace_id,
                    &application,
                    Some(group),
                )
                .await?;
            }
        }
        let created_by_label = match created_by.or(application.created_by) {
            Some(user) => format!("user:{user}"),
            None => audit
                .and_then(|event| event.subject.as_deref())
                .map_or_else(|| "system".to_string(), |subject| format!("user:{subject}")),
        };
        for (cred_id, data) in inline_credentials {
            self.insert_inline_credential_tx(
                &mut tx,
                (application.workspace_id, application.id),
                *cred_id,
                data,
                &created_by_label,
                application.created_at,
            )
            .await?;
        }
        ensure_local_bindings_tx(&mut tx, &application).await?;
        insert_application_bindings_tx(&mut tx, &application).await?;
        if let Some(user) = created_by.or(application.created_by) {
            sqlx::query(
                "INSERT INTO workspace_resource_creators(workspace_id,resource_id,user_id) VALUES($1,$2,$3)",
            )
            .bind(application.workspace_id.to_string())
            .bind(application.id.to_string())
            .bind(user.to_string())
            .execute(&mut *tx)
            .await
            .map_err(db)?;
        }
        if let Some(event) = audit {
            crate::admin_auth::insert_admin_event(&mut tx, event).await?;
        }
        tx.commit().await.map_err(db)
    }

    /// Save an application; connection changes advance the config version and
    /// invalidate the previous check. Names and policy do not affect connectivity.
    pub async fn update_application(
        &self,
        application: &Application,
        expected_config_version: Option<u64>,
        audit: Option<&crate::AdminAuthEvent>,
    ) -> Result<Application, DomainError> {
        self.update_application_with_inline_credentials(
            application,
            &[],
            None,
            expected_config_version,
            audit,
        )
        .await
    }

    pub async fn update_application_with_inline_credentials(
        &self,
        application: &Application,
        inline_credentials: &[(CredentialId, CredentialData)],
        actor: Option<UserId>,
        expected_config_version: Option<u64>,
        audit: Option<&crate::AdminAuthEvent>,
    ) -> Result<Application, DomainError> {
        let _writer = self.writer.lock().await;
        let mut tx = self
            .application_transaction(application.workspace_id)
            .await?;
        let current = get_application_tx(&mut tx, application.workspace_id, application.id)
            .await?
            .ok_or_else(|| DomainError::not_found("application not found"))?;
        if let Some(expected) = expected_config_version
            && expected != current.config_version
        {
            return Err(DomainError::conflict(
                "application changed; refresh before saving",
            ));
        }
        if application.policy.enabled {
            require_sync_available_tx(&mut tx, application.id).await?;
        }
        let mut updated = application.clone();
        let configuration_changed = current.config != updated.config
            || current.credential_bindings != updated.credential_bindings
            || current.network_bindings != updated.network_bindings
            || current.operations != updated.operations;
        // Name and policy changes do not invalidate a connection check: the
        // check proves the upstream binding, not the administrative toggle.
        if configuration_changed {
            updated.config_version = current.config_version + 1;
            updated.connection_state = ApplicationConnectionState::Draft;
        } else {
            updated.config_version = current.config_version;
            updated.connection_state = current.connection_state.clone();
        }
        updated.created_at = current.created_at;
        updated.created_by = current.created_by;
        updated.legacy_kind = current.legacy_kind.clone();
        updated.updated_at = time::OffsetDateTime::now_utc();
        let same_name: Option<String> = sqlx::query_scalar(
            "SELECT id FROM applications WHERE workspace_id = $1 AND name = $2 AND id <> $3",
        )
        .bind(application.workspace_id.to_string())
        .bind(&updated.name)
        .bind(application.id.to_string())
        .fetch_optional(&mut *tx)
        .await
        .map_err(db)?;
        if same_name.is_some() {
            return Err(DomainError::conflict(
                "an application with this name already exists",
            ));
        }
        let created_by_label = match actor.or(current.owner_user_id).or(current.created_by) {
            Some(user) => format!("user:{user}"),
            None => audit
                .and_then(|event| event.subject.as_deref())
                .map_or_else(|| "system".to_string(), |subject| format!("user:{subject}")),
        };
        for (cred_id, data) in inline_credentials {
            self.insert_inline_credential_tx(
                &mut tx,
                (updated.workspace_id, updated.id),
                *cred_id,
                data,
                &created_by_label,
                updated.updated_at,
            )
            .await?;
        }
        if updated.config["experimental_approval"]["enabled"].as_bool() == Some(true) {
            let current_group =
                crate::group_guards::membership_tx(&mut tx, updated.workspace_id, updated.id)
                    .await?;
            crate::group_guards::check_application_target_owner_tx(
                &mut tx,
                updated.workspace_id,
                &updated,
                current_group,
            )
            .await?;
        }
        update_application_tx(&mut tx, &updated).await?;
        sqlx::query(
            "DELETE FROM credentials
             WHERE workspace_id = $1
               AND bound_application_id = $2
               AND ('cred_' || id) NOT IN (
                 SELECT credential_ref FROM application_credential_bindings WHERE application_id = $2
               )",
        )
        .bind(updated.workspace_id.to_string())
        .bind(updated.id.to_string())
        .execute(&mut *tx)
        .await
        .map_err(db)?;
        if let Some(event) = audit {
            crate::admin_auth::insert_admin_event(&mut tx, event).await?;
        }
        tx.commit().await.map_err(db)?;
        self.notify_policy_revocation(
            updated.id,
            updated.policy.enabled,
            configuration_changed || (current.policy.enabled && current.policy != updated.policy),
        );
        drop(_writer);
        Ok(updated)
    }

    pub(crate) fn notify_policy_revocation(
        &self,
        id: ConnectorId,
        enabled: bool,
        active_change: bool,
    ) {
        if !enabled {
            self.revocations.disable(id);
        } else if active_change {
            self.revocations.changed(id);
        }
    }

    pub async fn set_application_policy(
        &self,
        workspace: WorkspaceId,
        id: ConnectorId,
        policy: &ApplicationPolicy,
        audit: Option<&crate::AdminAuthEvent>,
    ) -> Result<(), DomainError> {
        let _writer = self.writer.lock().await;
        let mut tx = self.application_transaction(workspace).await?;
        let mut application = get_application_tx(&mut tx, workspace, id)
            .await?
            .ok_or_else(|| DomainError::not_found("application not found"))?;
        policy.validate_for_type(&application.type_id)?;
        if policy.enabled {
            require_sync_available_tx(&mut tx, id).await?;
        }
        let previous = application.policy.clone();
        application.policy = policy.clone();
        application.updated_at = time::OffsetDateTime::now_utc();
        update_application_tx(&mut tx, &application).await?;
        if let Some(event) = audit {
            crate::admin_auth::insert_admin_event(&mut tx, event).await?;
        }
        tx.commit().await.map_err(db)?;
        self.notify_policy_revocation(id, policy.enabled, previous.enabled && &previous != policy);
        drop(_writer);
        Ok(())
    }

    pub async fn set_application_connection_state(
        &self,
        workspace: WorkspaceId,
        id: ConnectorId,
        expected_config_version: u64,
        state: ApplicationConnectionState,
    ) -> Result<(), DomainError> {
        self.set_checked_application_connection_state(
            workspace,
            id,
            expected_config_version,
            None,
            state,
        )
        .await
    }

    /// Compare both the application version and the credential ciphertext
    /// versions under the same locks used by credential rotation/disable.
    pub async fn set_checked_application_connection_state(
        &self,
        workspace: WorkspaceId,
        id: ConnectorId,
        expected_config_version: u64,
        expected_credentials: Option<&BTreeMap<String, String>>,
        state: ApplicationConnectionState,
    ) -> Result<(), DomainError> {
        let _writer = self.writer.lock().await;
        let mut tx = self.application_transaction(workspace).await?;
        let mut application = get_application_tx(&mut tx, workspace, id)
            .await?
            .ok_or_else(|| DomainError::not_found("application not found"))?;
        if application.config_version != expected_config_version {
            return Err(DomainError::conflict(
                "application configuration changed; run the check again",
            ));
        }
        if let Some(expected) = expected_credentials {
            let current =
                credential_versions_tx(&mut tx, workspace, &application.credential_bindings)
                    .await?;
            if &current != expected {
                return Err(DomainError::conflict(
                    "application credentials changed; run the check again",
                ));
            }
        }
        application.connection_state = state;
        application.updated_at = time::OffsetDateTime::now_utc();
        update_application_tx(&mut tx, &application).await?;
        tx.commit().await.map_err(db)
    }

    /// Delete an application, its bindings, and inline bound credentials.
    /// Reusable workspace credentials are not deleted with it.
    pub async fn delete_application(
        &self,
        workspace: WorkspaceId,
        id: ConnectorId,
        audit: Option<&crate::AdminAuthEvent>,
    ) -> Result<(), DomainError> {
        let _writer = self.writer.lock().await;
        let mut tx = self.application_transaction(workspace).await?;
        get_application_tx(&mut tx, workspace, id)
            .await?
            .ok_or_else(|| DomainError::not_found("application not found"))?;
        sqlx::query(
            "DELETE FROM application_group_members WHERE workspace_id = $1 AND application_id = $2",
        )
        .bind(workspace.to_string())
        .bind(id.to_string())
        .execute(&mut *tx)
        .await
        .map_err(db)?;

        sqlx::query(
            "DELETE FROM workspace_resource_creators WHERE workspace_id = $1 AND resource_id = $2",
        )
        .bind(workspace.to_string())
        .bind(id.to_string())
        .execute(&mut *tx)
        .await
        .map_err(db)?;
        sqlx::query("DELETE FROM applications WHERE workspace_id = $1 AND id = $2")
            .bind(workspace.to_string())
            .bind(id.to_string())
            .execute(&mut *tx)
            .await
            .map_err(db)?;
        sqlx::query(
            "DELETE FROM credentials WHERE workspace_id = $1 AND bound_application_id = $2",
        )
        .bind(workspace.to_string())
        .bind(id.to_string())
        .execute(&mut *tx)
        .await
        .map_err(db)?;
        if let Some(event) = audit {
            crate::admin_auth::insert_admin_event(&mut tx, event).await?;
        }
        tx.commit().await.map_err(db)?;
        self.revocations.removed(id);
        drop(_writer);
        Ok(())
    }

    /// Bound credential kinds for validation. Only local workspace
    /// credentials are resolvable here; external provider references remain
    /// available to deployment targets.
    pub async fn application_credential_kinds(
        &self,
        application: &Application,
    ) -> Result<BTreeMap<String, CredentialKind>, DomainError> {
        let mut kinds = BTreeMap::new();
        for (alias, reference) in &application.credential_bindings {
            if let Some(kind) = self
                .credential_binding_kind(application.workspace_id, reference)
                .await?
            {
                kinds.insert(alias.clone(), kind);
            }
        }
        Ok(kinds)
    }

    /// Resolve the kind of one local workspace credential reference. Returns
    /// `None` for external provider references and unknown references; the
    /// management API rejects those for native application bindings so a
    /// cross-workspace or fabricated reference cannot be stored.
    pub async fn credential_binding_kind(
        &self,
        workspace: WorkspaceId,
        reference: &str,
    ) -> Result<Option<CredentialKind>, DomainError> {
        Ok(self
            .credential_binding_meta(workspace, reference)
            .await?
            .map(|(kind, _)| kind))
    }

    pub async fn credential_binding_meta(
        &self,
        workspace: WorkspaceId,
        reference: &str,
    ) -> Result<Option<(CredentialKind, Option<ConnectorId>)>, DomainError> {
        let Some(id) = crate::revocations::parse_local_credential_ref(reference) else {
            return Ok(None);
        };
        let row = sqlx::query(
            "SELECT kind, bound_application_id FROM credentials WHERE workspace_id = $1 AND id = $2",
        )
        .bind(workspace.to_string())
        .bind(id.to_string())
        .fetch_optional(&self.pool)
        .await
        .map_err(db)?;
        let Some(row) = row else {
            return Ok(None);
        };
        let kind: String = row.try_get(0).map_err(db)?;
        let bound_app: Option<ConnectorId> = row
            .try_get::<Option<String>, _>(1)
            .map_err(db)?
            .map(|value| value.parse().map_err(|_| DomainError::internal()))
            .transpose()?;
        let parsed_kind = match kind.as_str() {
            "password" => CredentialKind::Password,
            "keypair" => CredentialKind::Keypair,
            "token" => CredentialKind::Token,
            "totp" => CredentialKind::Totp,
            "ssh_ca" => CredentialKind::SshCa,
            "certificate" => CredentialKind::Certificate,
            "access_key" => CredentialKind::AccessKey,
            _ => return Err(DomainError::internal()),
        };
        Ok(Some((parsed_kind, bound_app)))
    }

    /// Fingerprint encrypted records, never password bytes. Rotation changes
    /// the ciphertext/nonce even when timestamp precision is insufficient.
    pub async fn application_credential_versions(
        &self,
        application: &Application,
    ) -> Result<BTreeMap<String, String>, DomainError> {
        self.credential_binding_versions(application.workspace_id, &application.credential_bindings)
            .await
    }

    pub async fn credential_binding_versions(
        &self,
        workspace: WorkspaceId,
        bindings: &BTreeMap<String, String>,
    ) -> Result<BTreeMap<String, String>, DomainError> {
        let mut tx = self.pool.begin().await.map_err(db)?;
        let result = credential_versions_tx(&mut tx, workspace, bindings).await?;
        tx.commit().await.map_err(db)?;
        Ok(result)
    }

    /// Resolve the bound credential material for an application connection. It is
    /// called only after authorization and connection-state checks, and the
    /// result is delivered over the private worker channel.
    pub async fn application_secret_material(
        &self,
        application: &Application,
    ) -> Result<BTreeMap<String, CredentialData>, DomainError> {
        // Re-read the application before using its bindings: a concurrent
        // workspace move or rebind must not be served from a stale snapshot.
        let current = self
            .get_application(application.workspace_id, application.id)
            .await?
            .ok_or_else(|| {
                DomainError::capability_denied(
                    "the application is no longer available in this workspace",
                )
            })?;
        if current.config_version != application.config_version {
            return Err(DomainError::conflict(
                "the application configuration changed; retry the invocation",
            ));
        }
        let mut material = BTreeMap::new();
        for (alias, reference) in &current.credential_bindings {
            let data = self
                .resolve_credential_by_id(current.workspace_id, reference)
                .await?
                .ok_or_else(|| {
                    DomainError::capability_denied(
                        "a bound application credential is not available in this workspace",
                    )
                })?;
            material.insert(alias.clone(), data);
        }
        Ok(material)
    }
}

// ---------------------------------------------------------------------------
// Authorization
// ---------------------------------------------------------------------------

async fn record_share_event(
    tx: &mut Transaction<'_, Any>,
    share: &ApplicationShare,
    actor: UserId,
    created: bool,
) -> Result<(), DomainError> {
    let event = crate::AdminAuthEvent {
        id: uuid::Uuid::now_v7().to_string(),
        issuer: Some("veilway:local".into()),
        subject: Some(actor.to_string()),
        session_id: None,
        action: if created {
            "application.share.create"
        } else {
            "application.share.revoke"
        }
        .into(),
        outcome: "success".into(),
        method: Some(if created { "POST" } else { "DELETE" }.into()),
        route: Some(format!(
            "/api/v1/workspaces/{{slug}}/applications/{}/shares/{}",
            share.application_id, share.id
        )),
        request_id: uuid::Uuid::now_v7().to_string(),
        occurred_at: time::OffsetDateTime::now_utc().unix_timestamp(),
        workspace_id: Some(share.workspace_id),
        capability_id: None,
    };
    crate::admin_auth::insert_admin_event(&mut *tx, &event).await
}

pub(crate) const DEVICE_VISIBLE_APPLICATION: &str = "
    (a.workspace_id = $1
     OR EXISTS (SELECT 1 FROM application_shares s WHERE s.application_id = a.id AND s.workspace_id = $1)
     OR EXISTS (
         SELECT 1 FROM workspace_members m
         WHERE m.user_id = $2 AND m.active = 1
           AND (m.workspace_id = a.workspace_id OR EXISTS (
               SELECT 1 FROM application_shares s
               WHERE s.application_id = a.id AND s.workspace_id = m.workspace_id
           ))
     ))";

async fn installation_account_tx(
    tx: &mut Transaction<'_, Any>,
    principal: &Principal,
) -> Result<Option<String>, DomainError> {
    let now: i64 = sqlx::query_scalar("SELECT epoch_seconds FROM agent_auth_clock")
        .fetch_one(&mut **tx)
        .await
        .map_err(db)?;
    crate::device_enrollments::validate_installation(tx, principal.agent_id, now).await?;
    let raw: Option<String> = sqlx::query_scalar(
        "SELECT record FROM agent_installations WHERE workspace_id=$1 AND id=$2",
    )
    .bind(principal.workspace_id.to_string())
    .bind(principal.agent_id.to_string())
    .fetch_optional(&mut **tx)
    .await
    .map_err(db)?;
    let Some(raw) = raw else {
        return Err(DomainError::capability_denied(
            "An enrolled device is required",
        ));
    };
    let installation: InstallationRecord = decode(&raw)?;
    let owner = installation
        .installation
        .owner_user_id
        .filter(|user| installation.installation.workspace_slug == format!("ws-{user}"));
    Ok(owner.map(|id| id.to_string()))
}

async fn visible_application_tx(
    tx: &mut Transaction<'_, Any>,
    principal: &Principal,
    id: ConnectorId,
    account: &str,
) -> Result<Application, DomainError> {
    let workspace: Option<String> = sqlx::query_scalar(&format!(
        "SELECT a.workspace_id FROM applications a WHERE a.id = $3 AND {DEVICE_VISIBLE_APPLICATION}"
    ))
    .bind(principal.workspace_id.to_string())
    .bind(account)
    .bind(id.to_string())
    .fetch_optional(&mut **tx)
    .await
    .map_err(db)?;
    let denied = || DomainError::capability_denied("application is unavailable or not authorized");
    let workspace: WorkspaceId = workspace
        .ok_or_else(denied)?
        .parse()
        .map_err(|_| DomainError::internal())?;
    let application = get_application_tx(tx, workspace, id)
        .await?
        .ok_or_else(denied)?;
    if !application.policy.enabled || !is_connection_type(&application.type_id) {
        return Err(denied());
    }
    if !application
        .connection_state
        .permits_execution(application.config_version)
    {
        return Err(DomainError::capability_denied(
            "application is awaiting a connection check",
        ));
    }
    Ok(application)
}

async fn connection_sources_tx(
    tx: &mut Transaction<'_, Any>,
    principal: &Principal,
    user: UserId,
    application: &Application,
) -> Result<Vec<ConnectionSource>, DomainError> {
    let mut sources = Vec::new();
    if application.owner_user_id == Some(user) && application.workspace_id == principal.workspace_id
    {
        sources.push(ConnectionSource::Personal {
            workspace_id: application.workspace_id,
        });
    }
    let shared = sqlx::query(
        "SELECT s.id, w.id, w.slug, w.display_name
         FROM application_shares s
         JOIN workspaces w ON w.id = s.workspace_id
         JOIN workspace_members m ON m.workspace_id = w.id
         WHERE s.application_id = $1 AND m.user_id = $2 AND m.active = 1
         ORDER BY w.display_name, w.id",
    )
    .bind(application.id.to_string())
    .bind(user.to_string())
    .fetch_all(&mut **tx)
    .await
    .map_err(db)?;
    for row in shared {
        sources.push(ConnectionSource::Shared {
            share_id: row
                .try_get::<String, _>(0)
                .map_err(db)?
                .parse()
                .map_err(|_| DomainError::internal())?,
            workspace_id: row
                .try_get::<String, _>(1)
                .map_err(db)?
                .parse()
                .map_err(|_| DomainError::internal())?,
            workspace_slug: row.try_get(2).map_err(db)?,
            workspace_name: row.try_get(3).map_err(db)?,
        });
    }
    Ok(sources)
}

impl DatabaseStore {
    pub async fn authorize_native_connection(
        &self,
        principal: &Principal,
        application_id: ConnectorId,
        share: Option<ApplicationShareId>,
    ) -> Result<AuthorizedConnection, DomainError> {
        let denied = || {
            DomainError::capability_denied("The application or connection source is unavailable")
        };
        let mut tx = self.pool.begin().await.map_err(db)?;
        let account = installation_account_tx(&mut tx, principal)
            .await?
            .ok_or_else(denied)?;
        let user = account.parse().map_err(|_| DomainError::internal())?;
        let application =
            visible_application_tx(&mut tx, principal, application_id, &account).await?;
        if !is_connection_type(&application.type_id) {
            return Err(denied());
        }
        let owner = application.owner_user_id.ok_or_else(denied)?;
        let source = connection_sources_tx(&mut tx, principal, user, &application)
            .await?
            .into_iter()
            .find(|source| match source {
                ConnectionSource::Personal { .. } => share.is_none(),
                ConnectionSource::Shared { share_id, .. } => share == Some(*share_id),
            })
            .ok_or_else(denied)?;
        tx.commit().await.map_err(db)?;
        Ok(AuthorizedConnection {
            application,
            user_id: user,
            resource_owner_user_id: owner,
            source,
        })
    }
}

#[async_trait::async_trait]
impl veilway_policy::ApplicationStore for DatabaseStore {
    async fn accessible_applications(
        &self,
        principal: &Principal,
    ) -> Result<Vec<ApplicationSummary>, DomainError> {
        let raw: Option<String> = sqlx::query_scalar(
            "SELECT record FROM agent_installations WHERE workspace_id=$1 AND id=$2",
        )
        .bind(principal.workspace_id.to_string())
        .bind(principal.agent_id.to_string())
        .fetch_optional(&self.pool)
        .await
        .map_err(db)?;
        let Some(raw) = raw else {
            return Ok(vec![]);
        };
        let record: InstallationRecord = decode(&raw)?;
        let now: i64 = sqlx::query_scalar("SELECT epoch_seconds FROM agent_auth_clock")
            .fetch_one(&self.pool)
            .await
            .map_err(db)?;
        if record.installation.status != InstallationStatus::Active
            || record.installation.expires_at.is_some_and(|at| at <= now)
            || principal.session_expires_at.unix_timestamp() <= now
        {
            return Ok(vec![]);
        }
        let granted: Option<String> = sqlx::query_scalar(
            "SELECT id FROM capabilities WHERE id=$1 AND workspace_id=$2 AND agent_id=$3 AND revoked_at IS NULL AND expires_at>$4",
        )
        .bind(record.capability_id.to_string())
        .bind(principal.workspace_id.to_string())
        .bind(principal.agent_id.to_string())
        .bind(timestamp(now)?)
        .fetch_optional(&self.pool)
        .await
        .map_err(db)?;
        if granted.is_none() {
            return Ok(vec![]);
        }
        let mut tx = self.pool.begin().await.map_err(db)?;
        let Some(account) = installation_account_tx(&mut tx, principal).await? else {
            return Ok(vec![]);
        };
        let user = account.parse().map_err(|_| DomainError::internal())?;
        let rows = sqlx::query(&format!(
            "SELECT a.id, a.workspace_id, a.name, a.type_id,
                    a.config_schema_version, a.config, a.operations, a.policy, a.config_version,
                    a.connection_state, a.legacy_kind, a.created_by, a.created_at, a.updated_at,
                    a.owner_user_id
             , owner.display_name AS owner_display_name
             , COALESCE(sb.upstream_unavailable OR sb.out_of_scope, 0) AS sync_upstream_unavailable
             , sb.extra_paths_json AS sync_extra_paths_json
             FROM applications a
             LEFT JOIN local_users owner ON owner.id = a.owner_user_id
             LEFT JOIN application_sync_bindings sb ON sb.application_id = a.id
             WHERE {DEVICE_VISIBLE_APPLICATION} ORDER BY a.name, a.id"
        ))
        .bind(principal.workspace_id.to_string())
        .bind(&account)
        .fetch_all(&mut *tx)
        .await
        .map_err(db)?;
        let group_tree = load_group_tree_tx(&mut tx, principal.workspace_id).await?;
        let membership_rows = sqlx::query(
            "SELECT m.application_id, m.group_id
             FROM application_group_members m
             JOIN application_groups g
               ON g.id = m.group_id AND g.workspace_id = m.workspace_id
             WHERE m.workspace_id = $1",
        )
        .bind(principal.workspace_id.to_string())
        .fetch_all(&mut *tx)
        .await
        .map_err(db)?;
        let mut group_by_app: std::collections::HashMap<ConnectorId, ApplicationGroupId> =
            std::collections::HashMap::with_capacity(membership_rows.len());
        for mrow in membership_rows {
            if let (Ok(app_id), Ok(group_id)) = (
                mrow.try_get::<String, _>(0)
                    .map_err(|_| DomainError::internal())?
                    .parse::<ConnectorId>(),
                mrow.try_get::<String, _>(1)
                    .map_err(|_| DomainError::internal())?
                    .parse::<ApplicationGroupId>(),
            ) {
                group_by_app.insert(app_id, group_id);
            }
        }

        let mut applications = Vec::new();
        for row in &rows {
            let sync_unavailable = row
                .try_get::<i64, _>("sync_upstream_unavailable")
                .map_err(db)?
                != 0;
            if sync_unavailable {
                continue;
            }
            let application = row_to_application(row)?;
            if !application.policy.enabled
                || !is_connection_type(&application.type_id)
                || !application
                    .connection_state
                    .permits_execution(application.config_version)
            {
                continue;
            }
            let mut summary = ApplicationSummary::from_application(&application);
            summary.connection_sources =
                connection_sources_tx(&mut tx, principal, user, &application).await?;
            if summary.connection_sources.is_empty() {
                continue;
            }
            if application.workspace_id == principal.workspace_id {
                if let Some(&gid) = group_by_app.get(&application.id) {
                    summary.group_id = Some(gid.to_string());
                    summary.group_path = group_tree.paths_by_id.get(&gid).cloned();
                }
                if let Some(raw_extra) = row
                    .try_get::<Option<String>, _>("sync_extra_paths_json")
                    .map_err(db)?
                    && let Ok(extra_paths) = serde_json::from_str::<Vec<String>>(&raw_extra)
                    && !extra_paths.is_empty()
                {
                    let extra_joined = extra_paths.join(" ");
                    summary.description = Some(match summary.description.take() {
                        Some(desc) if !desc.is_empty() => format!("{desc}\n{extra_joined}"),
                        _ => extra_joined,
                    });
                }
            } else {
                // Never leak another user's private personal-scope folder names or
                // private config remarks across shared spaces.
                summary.description = None;
            }
            summary.owner_display_name = row.try_get("owner_display_name").map_err(db)?;
            applications.push(summary);
        }
        Ok(applications)
    }
}

async fn credential_versions_tx(
    tx: &mut Transaction<'_, Any>,
    workspace: WorkspaceId,
    bindings: &BTreeMap<String, String>,
) -> Result<BTreeMap<String, String>, DomainError> {
    use sha2::{Digest, Sha256};
    let mut versions = BTreeMap::new();
    for (alias, reference) in bindings {
        let id = crate::revocations::parse_local_credential_ref(reference)
            .ok_or_else(|| DomainError::validation("invalid bound credential"))?;
        let row: Option<(String, String, i64, i64)> = sqlx::query_as(
                "SELECT encrypted_payload, nonce, enabled, revision FROM credentials WHERE workspace_id=$1 AND id=$2",
            )
            .bind(workspace.to_string())
            .bind(id.to_string())
            .fetch_optional(&mut **tx)
            .await
            .map_err(db)?;
        let row =
            row.ok_or_else(|| DomainError::capability_denied("bound credential is unavailable"))?;
        if row.2 == 0 {
            return Err(DomainError::credential_disabled());
        }
        versions.insert(
            alias.clone(),
            format!(
                "{:x}",
                Sha256::digest(encode(&(row.0, row.1, row.3))?.as_bytes())
            ),
        );
    }
    Ok(versions)
}
