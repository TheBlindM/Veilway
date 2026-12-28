//! JumpServer v4.10.16, apps/perms/{urls,serializers}/user_permission.py.
//! A completed snapshot can withdraw SSH grants. Missing pages, inconsistent
//! identities and failed detail requests must never produce a partial catalog.

use super::{
    Client,
    client::Auth,
    folders::{self, NodeRef},
    invalid_response,
    organization::Organization,
};
use futures_util::{StreamExt, stream};
use serde::{Deserialize, de::DeserializeOwned};
use serde_json::Value;
use std::collections::{HashMap, HashSet};
use time::{OffsetDateTime, macros::format_description};
use uuid::Uuid;
use veilway_domain::{DomainError, SshProfile};
use veilway_persistence::JumpAssetInput;

const ASSETS: &str = "/api/v1/perms/users/self/assets/";
pub(super) const PAGE_SIZE: usize = 100;
const MAX_ITEMS: usize = 10_000;
const PARALLEL_DETAILS: usize = 5;

pub(super) struct Catalog {
    pub upstream_total: usize,
    pub rows: Vec<JumpAssetInput>,
    pub skipped: usize,
}

#[derive(Deserialize)]
pub(super) struct Page<T> {
    count: usize,
    // Required, including an explicit null on the last page. Never follow a
    // server-provided URL with the user's authorization.
    next: Value,
    pub results: Vec<T>,
}

impl<T: DeserializeOwned> Page<T> {
    pub(super) fn parse(
        body: Value,
        offset: usize,
        total: &mut Option<usize>,
        maximum: usize,
    ) -> Result<Self, DomainError> {
        let page: Self = decode(body)?;
        let count = *total.get_or_insert(page.count);
        let end = offset + page.results.len();
        if page.count != count
            || count > maximum
            || page.results.len() > PAGE_SIZE
            || end > count
            || (page.results.is_empty() && end < count)
        {
            return Err(invalid_response());
        }
        match (end == count, &page.next) {
            (true, Value::Null) => Ok(page),
            (false, Value::String(next)) if !next.is_empty() => Ok(page),
            _ => Err(invalid_response()),
        }
    }

    pub(super) fn last(&self) -> bool {
        self.next.is_null()
    }
}

#[derive(Deserialize)]
struct Asset {
    id: Uuid,
    org_id: Uuid,
    name: String,
    address: String,
    is_active: bool,
    org_name: Option<String>,
    nodes: Option<Vec<NodeRef>>,
}

#[derive(Deserialize)]
struct Detail {
    id: Uuid,
    org_id: Uuid,
    is_active: Option<bool>,
    nodes: Option<Vec<NodeRef>>,
    permed_protocols: Vec<Protocol>,
    permed_accounts: Vec<Value>,
}

#[derive(Deserialize)]
struct Protocol {
    name: String,
}

#[derive(Deserialize)]
struct Account {
    has_username: bool,
    has_secret: bool,
    secret_type: Option<String>,
    actions: Vec<Action>,
    date_expired: Option<String>,
}

#[derive(Deserialize)]
struct Action {
    value: String,
}

fn decode<T: DeserializeOwned>(body: Value) -> Result<T, DomainError> {
    if body.get("error").is_some() {
        return Err(invalid_response());
    }
    serde_json::from_value(body).map_err(|_| invalid_response())
}

pub(super) async fn fetch(
    client: &Client<'_>,
    profile: &SshProfile,
    auth: Auth<'_>,
    org: &Organization,
) -> Result<Catalog, DomainError> {
    let mut catalog = collect(profile, org.id, |path| async move {
        client.get(&path, auth, Some(org.id)).await
    })
    .await?;
    for row in &mut catalog.rows {
        row.org_name.clone_from(&org.name);
    }
    Ok(catalog)
}

async fn collect<F>(
    profile: &SshProfile,
    org_id: Uuid,
    get: impl Fn(String) -> F,
) -> Result<Catalog, DomainError>
where
    F: Future<Output = Result<Value, DomainError>>,
{
    let mut assets = Vec::new();
    let mut ids = HashSet::new();
    let mut total = None;
    loop {
        // An explicit empty search asks assets/pagination.py for a queryset
        // count instead of the cached sum of permission tree node sizes.
        let path = format!(
            "{ASSETS}?limit={PAGE_SIZE}&offset={}&order=name&q=",
            assets.len()
        );
        let page = Page::<Asset>::parse(get(path).await?, assets.len(), &mut total, MAX_ITEMS)?;
        let last = page.last();
        if page.results.iter().any(|a| {
            a.org_id != org_id
                || a.id.is_nil()
                || !ids.insert(a.id)
                || a.nodes
                    .as_ref()
                    .is_some_and(|refs| refs.len() > folders::MAX_PER_ASSET)
        }) {
            return Err(invalid_response());
        }
        // Bound retained display data per asset, even if the server sends
        // unexpectedly large strings on many consecutive pages.
        for mut asset in page.results {
            asset.name = display(&asset.name, 128);
            asset.address = display(&asset.address, 255);
            asset.org_name = asset.org_name.map(|text| display(&text, 64));
            assets.push(asset);
        }
        if last {
            break;
        }
    }

    assets.retain(|asset| asset.is_active);
    let mut catalog = Catalog {
        upstream_total: ids.len(),
        rows: Vec::new(),
        skipped: ids.len() - assets.len(),
    };
    // Drop all remaining requests together on any error or cancellation.
    let mut details = stream::iter(assets)
        .map(|asset| {
            let request = get(format!("{ASSETS}{}/", asset.id));
            async move { (asset, request.await) }
        })
        .buffer_unordered(PARALLEL_DETAILS);
    let mut memberships = HashMap::new();
    while let Some((mut asset, result)) = details.next().await {
        let mut detail: Detail = decode(result?)?;
        let id = asset.id;
        let nodes = detail
            .nodes
            .take()
            .or_else(|| asset.nodes.take())
            .unwrap_or_default();
        if nodes.len() > folders::MAX_PER_ASSET {
            return Err(invalid_response());
        }
        let before = catalog.rows.len();
        catalog.append(profile, asset, detail)?;
        if !nodes.is_empty() && catalog.rows.len() > before {
            memberships.insert(id, nodes);
        }
    }
    if !memberships.is_empty() {
        folders::populate(&mut catalog.rows, memberships, org_id, &get).await?;
    }
    Ok(catalog)
}

// The upstream address can be 767 characters. These fields are for display
// only. Never shorten or normalize the account that selects the actual login.
pub(super) fn display(text: &str, limit: usize) -> String {
    let mut chars = text.trim().chars().map(|c| {
        if c.is_control() || matches!(c, '\u{061c}' | '\u{200e}' | '\u{200f}' | '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}') {
            ' '
        } else {
            c
        }
    });
    let mut result: String = chars.by_ref().take(limit).collect();
    if chars.next().is_some() {
        result.pop();
        result.push('…');
    }
    result
}

impl Catalog {
    fn append(
        &mut self,
        profile: &SshProfile,
        asset: Asset,
        detail: Detail,
    ) -> Result<(), DomainError> {
        if asset.id != detail.id || asset.org_id != detail.org_id || detail.is_active == Some(false)
        {
            return Err(invalid_response());
        }
        if detail.permed_accounts.is_empty()
            || !detail
                .permed_protocols
                .iter()
                .any(|p| p.name.eq_ignore_ascii_case("ssh"))
        {
            self.skipped += 1;
            return Ok(());
        }

        // KoKo's GetMatchedAccounts compares usernames before any other
        // account checks. An unusable second match still makes a login ambiguous.
        let mut matches = HashMap::new();
        for account in &detail.permed_accounts {
            if let Some(username) = account["username"].as_str() {
                *matches.entry(username).or_insert(0usize) += 1;
            }
        }
        let group = asset.org_name.unwrap_or_default();
        for account in &detail.permed_accounts {
            // @USER can expose the real platform username and a cached login
            // secret. Its alias, not just its username, marks it as virtual.
            if account["alias"]
                .as_str()
                .is_some_and(|a| a.starts_with('@'))
            {
                self.skipped += 1;
                continue;
            }
            let username = account["username"].as_str().ok_or_else(invalid_response)?;
            if matches[username] != 1
                || profile.for_asset(asset.id, username).is_err()
                || !Account::deserialize(account)
                    .map_err(|_| invalid_response())?
                    .can_connect()?
            {
                self.skipped += 1;
                continue;
            }
            if self.rows.len() >= MAX_ITEMS {
                return Err(invalid_response());
            }
            self.rows.push(JumpAssetInput {
                asset_id: asset.id,
                name: asset.name.clone(),
                address: asset.address.clone(),
                account: username.to_owned(),
                group: group.clone(),
                org_name: String::new(),
                node_paths: Vec::new(),
            });
        }
        Ok(())
    }
}

impl Account {
    fn can_connect(&self) -> Result<bool, DomainError> {
        if let Some(expiry) = &self.date_expired {
            let format = format_description!(
                "[year]/[month]/[day] [hour]:[minute]:[second] [offset_hour sign:mandatory][offset_minute]"
            );
            let expires = OffsetDateTime::parse(expiry, format).map_err(|_| invalid_response())?;
            if expires <= OffsetDateTime::now_utc() {
                return Ok(false);
            }
        }
        Ok(self.has_username
            && self.has_secret
            && matches!(
                self.secret_type.as_deref(),
                None | Some("password" | "ssh_key")
            )
            && self.actions.iter().any(|a| a.value == "connect"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use std::{cell::Cell, future::ready};

    const ORG: Uuid = Uuid::from_u128(2);

    fn profile() -> SshProfile {
        SshProfile::parse(&json!({
            "profile":"jumpserver","jumpserver":{"mode":"inventory"},"user":"alice"
        }))
        .unwrap()
    }

    fn asset(n: u128) -> Value {
        json!({"id":Uuid::from_u128(n),"org_id":ORG,"name":"web","address":"192.0.2.1","is_active":true,"org_name":"华东"})
    }

    fn account(name: &str) -> Value {
        json!({"username":name, "alias":"internal", "has_username":true, "has_secret":true,
            "secret_type":"ssh_key","actions":[{"value":"connect","label":"连接"}],"date_expired":null})
    }

    fn detail(id: Uuid) -> Value {
        json!({"id":id,"org_id":ORG,"permed_protocols":[{"name":"ssh","port":22}],
            "permed_accounts":[account("deploy")]})
    }

    #[tokio::test]
    async fn fetches_only_fixed_paths_with_bounded_parallelism() {
        let active = &Cell::new(0);
        let peak = &Cell::new(0);
        let catalog = collect(&profile(), ORG, |path| async move {
            let id = match path.as_str() {
                "/api/v1/perms/users/self/assets/?limit=100&offset=0&order=name&q=" => {
                    let mut rows: Vec<_> = (1..=100).map(asset).collect();
                    rows[0]["is_active"] = json!(false);
                    rows[1]["address"] = json!("a".repeat(767));
                    rows[1]["org_name"] = json!("组".repeat(100));
                    rows[1]["name"] = json!("a\u{202e}b");
                    return Ok(
                        json!({"count":101,"next":"https://untrusted.invalid","results":rows}),
                    );
                }
                "/api/v1/perms/users/self/assets/?limit=100&offset=100&order=name&q=" => {
                    return Ok(json!({"count":101,"next":null,"results":[asset(101)]}));
                }
                _ => path
                    .strip_prefix(ASSETS)
                    .unwrap()
                    .strip_suffix('/')
                    .unwrap()
                    .parse::<Uuid>()
                    .unwrap(),
            };
            assert!((2..=101).contains(&id.as_u128()));
            active.set(active.get() + 1);
            peak.set(peak.get().max(active.get()));
            tokio::task::yield_now().await;
            active.set(active.get() - 1);
            Ok(detail(id))
        })
        .await
        .unwrap();
        assert_eq!(peak.get(), PARALLEL_DETAILS);
        assert_eq!(catalog.skipped, 1);
        assert_eq!(catalog.upstream_total, 101);
        assert_eq!(catalog.rows.len(), 100);
        let row = catalog
            .rows
            .iter()
            .find(|row| row.asset_id.as_u128() == 2)
            .unwrap();
        assert_eq!(row.name, "a b");
        assert_eq!(row.address.chars().count(), 255);
        assert_eq!(row.group.chars().count(), 64);
        assert!(
            catalog
                .rows
                .iter()
                .any(|row| row.group == "华东" && row.account == "deploy")
        );
    }

    #[tokio::test]
    async fn joins_visible_paginated_nodes_to_every_eligible_account_without_inventing_paths() {
        let prod = Uuid::from_u128(100);
        let test = Uuid::from_u128(101);
        let hidden = Uuid::from_u128(102);
        let catalog = collect(&profile(), ORG, |path| {
            ready(Ok(match path.as_str() {
                "/api/v1/perms/users/self/assets/?limit=100&offset=0&order=name&q=" => {
                    let mut direct = asset(2);
                    direct["nodes"] = json!([{"id":hidden,"name":"Private"}]);
                    json!({"count":2,"next":null,"results":[asset(1),direct]})
                }
                "/api/v1/perms/users/self/nodes/?limit=100&offset=0" => json!({
                    "count":4, "next":"https://untrusted.invalid", "results":[
                        {"id":"favorite"},{"id":prod,"org_id":ORG,"full_value":"/根/生产/订单"}
                    ]
                }),
                "/api/v1/perms/users/self/nodes/?limit=100&offset=2" => json!({
                    "count":4, "next":null, "results":[
                        {"id":"ungrouped"},{"id":test,"org_id":ORG,"full_value":"/根/测试/订单"}
                    ]
                }),
                _ => {
                    let id: Uuid = path
                        .strip_prefix(ASSETS)
                        .unwrap()
                        .trim_end_matches('/')
                        .parse()
                        .unwrap();
                    let mut data = detail(id);
                    if id.as_u128() == 1 {
                        data["nodes"] = json!([prod,{"id":test,"name":"订单"},prod,hidden]);
                        data["permed_accounts"] = json!([account("deploy"), account("readonly")]);
                    }
                    data
                }
            }))
        })
        .await
        .unwrap();
        assert_eq!(catalog.rows.len(), 3);
        for row in catalog.rows {
            if row.asset_id.as_u128() == 1 {
                assert_eq!(row.node_paths, ["/根/测试/订单", "/根/生产/订单"]);
            } else {
                assert!(row.node_paths.is_empty());
            }
        }
    }

    #[tokio::test]
    async fn partial_or_inconsistent_snapshots_never_return_rows() {
        let empty = json!({"count":0,"next":null,"results":[]});
        let first = json!({"count":2,"next":"more","results":[asset(1)]});
        let second = json!({"count":2,"next":null,"results":[asset(2)]});
        let run = async |responses: Vec<Value>| {
            let responses = std::cell::RefCell::new(responses.into_iter());
            collect(&profile(), ORG, |_| {
                ready(responses.borrow_mut().next().ok_or_else(invalid_response))
            })
            .await
        };
        assert!(run(vec![empty.clone()]).await.unwrap().rows.is_empty());
        for bad in [
            vec![json!([])],
            vec![json!({"count":0,"results":[]})],
            vec![json!({"count":0,"results":[],"next":null,"error":"login_required"})],
            vec![json!({"count":1,"results":[],"next":"empty"})],
            vec![json!({"count":2,"results":[asset(1)],"next":null})],
            vec![json!({"count":1,"results":[asset(1)],"next":"unexpected"})],
            vec![json!({"count":0,"results":[asset(1)],"next":null})],
            vec![json!({"count":10001,"results":[asset(1)],"next":"more"})],
            vec![first.clone()],
            vec![first.clone(), empty],
            vec![
                first.clone(),
                json!({"count":2,"next":null,"results":[asset(1)]}),
            ],
            vec![first.clone(), second.clone(), detail(Uuid::from_u128(1))],
            vec![
                first.clone(),
                second.clone(),
                detail(Uuid::from_u128(1)),
                detail(Uuid::from_u128(3)),
            ],
            vec![
                first,
                second,
                detail(Uuid::from_u128(1)),
                json!({"id":Uuid::from_u128(2),"error":"failure"}),
            ],
        ] {
            assert!(run(bad).await.is_err());
        }
    }

    #[test]
    fn only_unique_ssh_auto_login_accounts_with_connect_are_imported() {
        let mut catalog = Catalog {
            upstream_total: 2,
            rows: vec![],
            skipped: 0,
        };
        let mut data = detail(Uuid::from_u128(1));
        let accounts = data["permed_accounts"].as_array_mut().unwrap();
        accounts.push(account("readonly"));
        accounts.push(account("ambiguous"));
        accounts.push(json!({"alias":"@INPUT","username":null}));
        for (name, field, value) in [
            ("ambiguous", "has_secret", json!(false)),
            ("invalid", "has_username", json!(false)),
            ("manual", "has_secret", json!(false)),
            ("other", "actions", json!([{"value":"upload"}])),
            ("alice", "alias", json!("@USER")),
            (
                "expired",
                "date_expired",
                json!("2000/01/01 08:01:01 +0800"),
            ),
            ("invalid#account", "alias", json!("invalid")),
            ("abcdefghijklmnopqrstuvwxyz", "alias", json!("long")),
        ] {
            let mut row = account(name);
            row[field] = value;
            accounts.push(row);
        }
        catalog
            .append(&profile(), decode(asset(1)).unwrap(), decode(data).unwrap())
            .unwrap();
        assert_eq!(catalog.rows.len(), 2);
        assert_eq!(catalog.skipped, 10);
        assert_eq!(catalog.rows[0].account, "deploy");
        assert_eq!(catalog.rows[1].account, "readonly");
        let mut unsupported = detail(Uuid::from_u128(2));
        unsupported["permed_protocols"][0]["name"] = json!("rdp");
        unsupported["permed_accounts"] = json!([{"username":null}]);
        catalog
            .append(
                &profile(),
                decode(asset(2)).unwrap(),
                decode(unsupported).unwrap(),
            )
            .unwrap();
        assert_eq!(catalog.rows.len(), 2);
        assert_eq!(catalog.skipped, 11);
    }
}
