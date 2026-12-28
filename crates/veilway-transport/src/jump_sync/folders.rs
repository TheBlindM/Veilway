//! JumpServer v4.10.16 returns node references on assets, but only the
//! current user's permitted nodes may supply a display path. In particular,
//! a direct grant need not grant access to the node that contains the asset.
use super::{
    catalog::{PAGE_SIZE, Page},
    invalid_response,
};
use serde::Deserialize;
use serde_json::Value;
use std::collections::{BTreeSet, HashMap, HashSet};
use uuid::Uuid;
use veilway_domain::DomainError;
use veilway_persistence::JumpAssetInput;

pub(super) const MAX_PER_ASSET: usize = 128;
const MAX_NODES: usize = 50_000;
const MAX_DIRECTORY_BYTES: usize = 16 * 1024 * 1024;

#[derive(Deserialize)]
#[serde(untagged)]
pub(super) enum NodeRef {
    Object { id: Uuid },
    Id(Uuid),
}

impl NodeRef {
    fn id(&self) -> Uuid {
        match self {
            Self::Object { id } | Self::Id(id) => *id,
        }
    }
}

#[derive(Deserialize)]
struct Node {
    // Favorite and Ungrouped are synthetic nodes with non-UUID IDs.
    id: String,
    org_id: Option<String>,
    full_value: Option<String>,
}

async fn load<F>(
    org: Uuid,
    get: &impl Fn(String) -> F,
) -> Result<HashMap<Uuid, String>, DomainError>
where
    F: Future<Output = Result<Value, DomainError>>,
{
    let mut index = HashMap::new();
    let mut special = HashSet::new();
    let mut remaining = MAX_DIRECTORY_BYTES;
    let mut total = None;
    let mut offset = 0;
    loop {
        let uri = format!("/api/v1/perms/users/self/nodes/?limit={PAGE_SIZE}&offset={offset}");
        let page = Page::<Node>::parse(get(uri).await?, offset, &mut total, MAX_NODES)?;
        let last = page.last();
        offset += page.results.len();
        for node in page.results {
            if matches!(node.id.as_str(), "favorite" | "ungrouped") {
                if !special.insert(node.id) {
                    return Err(invalid_response());
                }
                continue;
            }
            let id = node.id.parse::<Uuid>().map_err(|_| invalid_response())?;
            if id.is_nil() || node.org_id.as_deref().and_then(|v| v.parse().ok()) != Some(org) {
                return Err(invalid_response());
            }
            let path = node.full_value.ok_or_else(invalid_response)?;
            // Do not truncate paths: this could merge different environments.
            if !path.starts_with('/')
                || path.chars().count() > 4096
                || path[1..]
                    .split('/')
                    .any(|segment| segment.trim().is_empty())
                || super::catalog::display(&path, 4096) != path
            {
                return Err(invalid_response());
            }
            remaining = remaining
                .checked_sub(path.len())
                .ok_or_else(invalid_response)?;
            if index.insert(id, path).is_some() {
                return Err(invalid_response());
            }
        }
        if last {
            return Ok(index);
        }
    }
}

pub(super) async fn populate<F>(
    rows: &mut [JumpAssetInput],
    memberships: HashMap<Uuid, Vec<NodeRef>>,
    org: Uuid,
    get: &impl Fn(String) -> F,
) -> Result<(), DomainError>
where
    F: Future<Output = Result<Value, DomainError>>,
{
    let index = load(org, get).await?;
    // Bound amplification when many accounts refer to the same long paths.
    let mut remaining = MAX_DIRECTORY_BYTES;
    for row in rows {
        let Some(nodes) = memberships.get(&row.asset_id) else {
            continue;
        };
        let paths: BTreeSet<_> = nodes
            .iter()
            .filter_map(|node| index.get(&node.id()))
            .collect();
        let size = paths.iter().map(|s| s.len()).sum::<usize>();
        if size > 64 * 1024 {
            return Err(invalid_response());
        }
        remaining = remaining.checked_sub(size).ok_or_else(invalid_response)?;
        row.node_paths = paths.into_iter().cloned().collect();
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use std::{cell::RefCell, future::ready};

    #[tokio::test]
    async fn malformed_paths_or_incomplete_pages_fail_the_entire_sync() {
        let org = Uuid::from_u128(2);
        let node = json!({"id":Uuid::from_u128(4),"org_id":org,"full_value":"/root/prod"});
        let first = json!({"count":2,"next":"more","results":[node]});
        let run = async |pages: Vec<Value>| {
            let pages = RefCell::new(pages.into_iter());
            load(org, &|_| {
                ready(pages.borrow_mut().next().ok_or_else(invalid_response))
            })
            .await
        };
        assert!(run(vec![first.clone()]).await.is_err());
        assert!(
            run(vec![first, json!({"count":2,"next":null,"results":[node]})])
                .await
                .is_err()
        );
        for path in [
            "",
            "/",
            "prod",
            "/root//prod",
            "/root/ ",
            "/root/prod\n",
            "/root/\u{202e}prod",
        ] {
            let mut invalid = node.clone();
            invalid["full_value"] = json!(path);
            assert!(
                run(vec![json!({"count":1,"next":null,"results":[invalid]})])
                    .await
                    .is_err()
            );
        }
    }
}
