//! Reconcile identity-based upstream subtrees in the same transaction as their
//! applications. Legacy, unmapped sources continue to use name-based paths.

use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};

use serde::{Deserialize, Serialize};
use sqlx::{Any, Row, Transaction};
use veilway_domain::{
    APPLICATION_GROUP_MAX_DEPTH, ApplicationGroupId, DomainError, WorkspaceId,
    validate_application_group_name,
};

use super::{CommitResourceSyncInput, ResourceSyncSourceRecord, db};
use crate::{applications::ResolvedGroupTree, group_guards::check_group_transition_tx};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FolderMapping {
    pub source_node_id: String,
    pub destination_group_id: Option<ApplicationGroupId>,
}

#[derive(Debug, Clone, Serialize)]
pub struct SourceFolder {
    pub id: String,
    pub parent_id: Option<String>,
    pub name: String,
    pub path: String,
}

type GroupKey = (Option<ApplicationGroupId>, String);
type GroupIndex = HashMap<GroupKey, ApplicationGroupId>;

#[derive(Default)]
pub(super) struct MappedFolders {
    pub groups: HashMap<String, ApplicationGroupId>,
    pub paths: HashMap<ApplicationGroupId, String>,
    pub moved_subtree: HashSet<ApplicationGroupId>,
}

impl MappedFolders {
    /// A single account must never be duplicated or silently assigned a weaker
    /// policy. Prefer its existing primary group, otherwise use stable node IDs.
    pub async fn placement(
        &self,
        tx: &mut Transaction<'_, Any>,
        workspace: WorkspaceId,
        node_ids: &[String],
        current: Option<ApplicationGroupId>,
        pinned: bool,
    ) -> Result<Option<(ApplicationGroupId, Vec<String>)>, DomainError> {
        let mut matching: Vec<_> = node_ids
            .iter()
            .filter_map(|id| self.groups.get(id).map(|&group| (id, group)))
            .collect();
        matching.sort_unstable_by_key(|&(id, group)| (Some(group) != current, id));
        matching.dedup();
        let Some((_, primary)) = matching.first().copied() else {
            return Ok(None);
        };
        let mut extra = Vec::new();
        if pinned
            && current != Some(primary)
            && let Some(primary_path) = self.paths.get(&primary)
        {
            extra.push(primary_path.clone());
        }
        for (_, group) in matching.into_iter().skip(1) {
            if !pinned {
                check_group_transition_tx(tx, workspace, Some(group), Some(primary)).await?;
                check_group_transition_tx(tx, workspace, Some(primary), Some(group)).await?;
            }
            let path = self
                .paths
                .get(&group)
                .cloned()
                .ok_or_else(DomainError::internal)?;
            if !extra.contains(&path) {
                extra.push(path);
            }
        }
        Ok(Some((primary, extra)))
    }
}

/// Validate the whole graph, including local children carried by an upstream
/// move. A local destination might itself be inside a synchronized subtree.
fn validate_tree(
    nodes: &HashMap<ApplicationGroupId, GroupKey>,
    moved: &HashSet<ApplicationGroupId>,
    mapped: &mut MappedFolders,
) -> Result<(), DomainError> {
    for &id in nodes.keys() {
        let mut cursor = Some(id);
        let mut ancestors = Vec::new();
        while let Some(group) = cursor {
            if ancestors.len() >= APPLICATION_GROUP_MAX_DEPTH as usize {
                return Err(DomainError::conflict(
                    "Folder mapping creates a cycle or exceeds 8 levels",
                ));
            }
            let (parent, name) = nodes
                .get(&group)
                .ok_or_else(|| DomainError::conflict("Folder mapping destination is missing"))?;
            if moved.contains(&group) {
                mapped.moved_subtree.insert(id);
            }
            ancestors.push(name.as_str());
            cursor = *parent;
        }
        ancestors.reverse();
        mapped.paths.insert(id, ancestors.join("/"));
    }
    Ok(())
}

struct SelectedFolder<'a> {
    folder: &'a SourceFolder,
    destination: Option<ApplicationGroupId>,
    root: bool,
}

/// Traverse by parent IDs, never by string prefix. Ancestor and descendant
/// selections with the same destination collapse to one root.
fn selected_subtrees<'a>(
    folders: &'a [SourceFolder],
    rules: &[FolderMapping],
) -> Result<Vec<SelectedFolder<'a>>, DomainError> {
    let mut children: HashMap<&str, Vec<&SourceFolder>> = HashMap::new();
    let mut by_id = HashMap::new();
    for folder in folders {
        if by_id.insert(folder.id.as_str(), folder).is_some() {
            return Err(DomainError::validation("Duplicate source folder identity"));
        }
        if let Some(parent) = folder.parent_id.as_deref() {
            children.entry(parent).or_default().push(folder);
        }
    }
    let mut destinations = BTreeMap::new();
    for rule in rules {
        if !by_id.contains_key(rule.source_node_id.as_str()) {
            return Err(DomainError::conflict(
                "Selected source folder is no longer visible",
            ));
        }
        if let Some(previous) =
            destinations.insert(rule.source_node_id.as_str(), rule.destination_group_id)
            && previous != rule.destination_group_id
        {
            return Err(DomainError::conflict(
                "A source folder cannot have two destinations",
            ));
        }
    }
    let mut queue = VecDeque::new();
    for (&id, &dest) in &destinations {
        let source = *by_id.get(id).ok_or_else(DomainError::internal)?;
        let mut cursor = source.parent_id.as_deref();
        let mut root = true;
        let mut seen = HashSet::new();
        while let Some(parent) = cursor {
            if !seen.insert(parent) {
                return Err(DomainError::conflict("Cycle in upstream folder tree"));
            }
            if let Some(&other) = destinations.get(parent) {
                if other != dest {
                    return Err(DomainError::conflict(
                        "Overlapping source folders have different destinations",
                    ));
                }
                root = false;
            }
            cursor = by_id
                .get(parent)
                .and_then(|folder| folder.parent_id.as_deref());
        }
        if root {
            queue.push_back((source, dest, true));
        }
    }
    let mut ordered = Vec::new();
    while let Some((folder, dest, root)) = queue.pop_front() {
        ordered.push(SelectedFolder {
            folder,
            destination: dest,
            root,
        });
        if let Some(kids) = children.get(folder.id.as_str()) {
            queue.extend(kids.iter().map(|&kid| (kid, dest, false)));
        }
    }
    Ok(ordered)
}

pub(super) async fn reconcile(
    tx: &mut Transaction<'_, Any>,
    input: &CommitResourceSyncInput<'_>,
    source: &ResourceSyncSourceRecord,
    tree: &ResolvedGroupTree,
    index: &mut GroupIndex,
    now: &str,
) -> Result<Option<MappedFolders>, DomainError> {
    let mappings = input.folder_mappings.unwrap_or(&source.folder_mappings);
    if mappings.is_empty() && source.folder_mappings.is_empty() {
        return Ok(None);
    }
    let org = input
        .organization_id
        .as_deref()
        .filter(|_| input.save_organization)
        .ok_or_else(|| DomainError::validation("Folder mappings require a saved organization"))?;
    if !source.folder_mappings.is_empty()
        && source
            .organization_id
            .as_deref()
            .is_some_and(|saved| saved != org)
    {
        return Err(DomainError::conflict(
            "Folder mappings belong to another organization",
        ));
    }
    let selected = selected_subtrees(input.folders, mappings)?;
    let source_id = source.id.to_string();
    if input.folder_mappings.is_some() {
        sqlx::query("DELETE FROM resource_sync_folder_mappings WHERE source_id = $1")
            .bind(&source_id)
            .execute(&mut **tx)
            .await
            .map_err(db)?;
    }
    if mappings.is_empty() {
        return Ok(None);
    }
    let mut nodes: HashMap<_, _> = tree
        .rows
        .iter()
        .map(|g| (g.id, (g.parent_id, g.name.clone())))
        .collect();
    let mut bindings = HashMap::new();
    for row in sqlx::query(
        "SELECT source_node_id, group_id FROM resource_sync_folders
                             WHERE source_id = $1 AND organization_id = $2",
    )
    .bind(&source_id)
    .bind(org)
    .fetch_all(&mut **tx)
    .await
    .map_err(db)?
    {
        let gid: ApplicationGroupId = row
            .try_get::<String, _>(1)
            .map_err(db)?
            .parse()
            .map_err(|_| DomainError::internal())?;
        bindings.insert(row.try_get::<String, _>(0).map_err(db)?, gid);
    }
    // Vacate old `(parent, name)` slots in both `index` and SQLite for bound
    // folders in `selected` before walking top-down in BFS order. Eager BFS
    // writes ensure newly created parent folders and reparented ancestors are
    // already committed in `tx` when descendants run `check_reparent_tx`, while
    // temporary placeholder names prevent transient UNIQUE collisions on swaps.
    let mut staged_ids = HashSet::new();
    for sel in &selected {
        if let Some(&gid) = bindings.get(&sel.folder.id)
            && staged_ids.insert(gid)
        {
            if let Some(prev_key) = nodes.get(&gid)
                && index.get(prev_key) == Some(&gid)
            {
                index.remove(prev_key);
            }
            sqlx::query(
                "UPDATE application_groups SET name = $1
                 WHERE id = $2 AND workspace_id = $3",
            )
            .bind(format!("__vw_sync_{gid}"))
            .bind(gid.to_string())
            .bind(input.workspace_id.to_string())
            .execute(&mut **tx)
            .await
            .map_err(db)?;
        }
    }
    let mut mapped = MappedFolders::default();
    let mut moved = HashSet::new();
    for SelectedFolder {
        folder,
        destination,
        root,
    } in selected
    {
        let parent = if root {
            if destination.is_some_and(|gid| !nodes.contains_key(&gid)) {
                return Err(DomainError::validation(
                    "Destination folder must exist in this scope",
                ));
            }
            if input.folder_mappings.is_some() {
                sqlx::query(
                    "INSERT INTO resource_sync_folder_mappings
                             (source_id, organization_id, source_node_id, destination_group_id)
                             VALUES ($1, $2, $3, $4)",
                )
                .bind(&source_id)
                .bind(org)
                .bind(&folder.id)
                .bind(destination.map(|id| id.to_string()))
                .execute(&mut **tx)
                .await
                .map_err(db)?;
            }
            destination
        } else {
            Some(
                *folder
                    .parent_id
                    .as_ref()
                    .and_then(|id| mapped.groups.get(id))
                    .ok_or_else(DomainError::internal)?,
            )
        };
        let name = validate_application_group_name(&folder.name)?;
        let key = (parent, name.clone());
        let bound = bindings.get(&folder.id).copied();
        if index.get(&key).is_some_and(|&id| Some(id) != bound) {
            return Err(DomainError::conflict(format!(
                "Folder '{name}' already exists under this destination. Choose another destination"
            )));
        }
        // Reject excessively deep new subtrees before writing thousands
        // of descendants, and reject cycles before walking guard ancestry.
        let mut cursor = parent;
        let mut depth = 1;
        while let Some(gid) = cursor {
            if Some(gid) == bound || depth >= APPLICATION_GROUP_MAX_DEPTH {
                return Err(DomainError::conflict(
                    "Folder mapping creates a cycle or exceeds 8 levels",
                ));
            }
            depth += 1;
            cursor = nodes.get(&gid).and_then(|entry| entry.0);
        }
        let gid = if let Some(id) = bound {
            let previous = nodes.get(&id).ok_or_else(DomainError::internal)?.clone();
            if previous != key {
                if previous.0 != parent {
                    crate::group_guards::check_reparent_tx(
                        tx,
                        input.workspace_id,
                        id,
                        previous.0,
                        parent,
                    )
                    .await?;
                    moved.insert(id);
                }
                sqlx::query(
                    "UPDATE application_groups SET name = $1, parent_id = $2, updated_at = $3
                     WHERE id = $4 AND workspace_id = $5",
                )
                .bind(&name)
                .bind(parent.map(|id| id.to_string()))
                .bind(now)
                .bind(id.to_string())
                .bind(input.workspace_id.to_string())
                .execute(&mut **tx)
                .await
                .map_err(db)?;
            } else {
                sqlx::query(
                    "UPDATE application_groups SET name = $1
                     WHERE id = $2 AND workspace_id = $3",
                )
                .bind(&name)
                .bind(id.to_string())
                .bind(input.workspace_id.to_string())
                .execute(&mut **tx)
                .await
                .map_err(db)?;
            }
            id
        } else {
            let id = ApplicationGroupId::new();
            sqlx::query(
                "INSERT INTO application_groups
                     (id, workspace_id, parent_id, name, created_at, updated_at, owner_user_id)
                     VALUES ($1, $2, $3, $4, $5, $5, $6)",
            )
            .bind(id.to_string())
            .bind(input.workspace_id.to_string())
            .bind(parent.map(|id| id.to_string()))
            .bind(&name)
            .bind(now)
            .bind(source.owner_user_id.map(|id| id.to_string()))
            .execute(&mut **tx)
            .await
            .map_err(db)?;
            sqlx::query(
                "INSERT INTO resource_sync_folders
                     (source_id, organization_id, source_node_id, group_id) VALUES ($1, $2, $3, $4)",
            )
            .bind(&source_id)
            .bind(org)
            .bind(&folder.id)
            .bind(id.to_string())
            .execute(&mut **tx)
            .await
            .map_err(db)?;
            id
        };
        nodes.insert(gid, key.clone());
        index.insert(key, gid);
        mapped.groups.insert(folder.id.clone(), gid);
    }
    validate_tree(&nodes, &moved, &mut mapped)?;
    Ok(Some(mapped))
}
