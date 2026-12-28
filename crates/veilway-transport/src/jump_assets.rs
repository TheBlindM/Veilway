//! The browser owns inventory and grants. Agent endpoints resolve only a
//! pre-authorized local row, never a caller-supplied SSH destination or login.
use crate::{
    AppState,
    admin_auth::{AdminAuth, LocalBrowser},
    applications::management_event,
    auth::McpSessionAuth,
    error::{ApiError, request_id_from},
    native_connection,
};
use axum::{
    Json,
    extract::{Path, Query, State, rejection::JsonRejection},
    http::{HeaderMap, StatusCode, header},
    response::{IntoResponse, Response},
};
use serde::Deserialize;
use serde_json::{Value, json};
use std::sync::Arc;
use uuid::Uuid;
use veilway_domain::{
    Application, AuthorizedConnection, ConnectionSource, ConnectorId, DomainError, JumpAssetAudit,
    UserId, WorkspaceRole,
};
use veilway_persistence::{JumpAsset, JumpAssetChange, JumpAssetInput};

pub(super) async fn owned(
    state: &AppState,
    browser: &LocalBrowser,
    slug: &str,
    id: ConnectorId,
) -> Result<Application, ApiError> {
    let fail = |error| browser.error(error);
    let missing = || fail(DomainError::not_found("JumpServer application not found"));
    let ws = state
        .store
        .get_workspace_by_slug(slug)
        .await
        .map_err(fail)?;
    let app = state
        .store
        .get_application(ws.id, id)
        .await
        .map_err(fail)?
        .ok_or_else(missing)?;
    if app.owner_user_id != Some(browser.user)
        || !app
            .ssh_profile()
            .map_err(fail)?
            .is_some_and(|p| p.is_inventory())
    {
        return Err(missing());
    }
    native_connection::require_personal_scope(&app, &ws).map_err(fail)?;
    state
        .store
        .require_workspace_role(ws.id, browser.user, WorkspaceRole::Owner)
        .await
        .map_err(fail)?;
    Ok(app)
}

pub(super) async fn list(
    axum::Extension(registry): axum::Extension<crate::jump_sync::Registry>,
    State(state): State<AppState>,
    browser: LocalBrowser,
    Path((slug, id)): Path<(String, ConnectorId)>,
) -> Result<Json<Value>, ApiError> {
    let app = owned(&state, &browser, &slug, id).await?;
    let rows = state
        .store
        .list_jump_assets(&app, browser.user)
        .await
        .map_err(|e| browser.error(e))?;
    let mut sync = registry.status(&browser, &app);
    if let Some(task) = state
        .store
        .jump_sync_schedule(app.id, browser.user)
        .await
        .map_err(|e| browser.error(e))?
    {
        sync["schedule"] = crate::jump_sync::schedule_status(&task);
    }
    Ok(Json(json!({"assets":rows,"sync":sync})))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Import {
    assets: Vec<JumpAssetInput>,
}

fn input<T>(browser: &LocalBrowser, data: Result<Json<T>, JsonRejection>) -> Result<T, ApiError> {
    // Never echo the contents of an accidentally uploaded credential file.
    data.map(|v| v.0)
        .map_err(|_| browser.error(DomainError::validation("Invalid JumpServer asset request")))
}

pub(super) async fn upsert(
    State(state): State<AppState>,
    browser: LocalBrowser,
    Path((slug, id)): Path<(String, ConnectorId)>,
    data: Result<Json<Import>, JsonRejection>,
) -> Result<StatusCode, ApiError> {
    let body = input(&browser, data)?;
    let app = owned(&state, &browser, &slug, id).await?;
    let audit = management_event(
        &browser.context,
        app.workspace_id,
        "jumpserver.assets.imported",
        id,
        "/assets",
    );
    state
        .store
        .upsert_jump_assets(&app, browser.user, &body.assets, &audit)
        .await
        .map_err(|e| browser.error(e))?;
    Ok(StatusCode::NO_CONTENT)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Change {
    ids: Vec<Uuid>,
    agent_allowed: Option<bool>,
    favorite: Option<bool>,
    group: Option<String>,
}

pub(super) async fn update(
    State(state): State<AppState>,
    browser: LocalBrowser,
    Path((slug, id)): Path<(String, ConnectorId)>,
    data: Result<Json<Change>, JsonRejection>,
) -> Result<StatusCode, ApiError> {
    let body = input(&browser, data)?;
    let (change, action) = match (body.agent_allowed, body.favorite, body.group.as_deref()) {
        (Some(true), None, None) => (
            JumpAssetChange::AgentAllowed(true),
            "jumpserver.assets.granted",
        ),
        (Some(false), None, None) => (
            JumpAssetChange::AgentAllowed(false),
            "jumpserver.assets.revoked",
        ),
        (None, Some(value), None) => (
            JumpAssetChange::Favorite(value),
            "jumpserver.assets.favorite",
        ),
        (None, None, Some(group)) => (JumpAssetChange::Group(group), "jumpserver.assets.grouped"),
        _ => {
            return Err(browser.error(DomainError::validation(
                "Change one asset property at a time",
            )));
        }
    };
    let app = owned(&state, &browser, &slug, id).await?;
    let audit = management_event(&browser.context, app.workspace_id, action, id, "/assets");
    state
        .store
        .update_jump_assets(&app, browser.user, &body.ids, change, &audit)
        .await
        .map_err(|e| browser.error(e))?;
    Ok(StatusCode::NO_CONTENT)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Selection {
    ids: Vec<Uuid>,
}

pub(super) async fn delete(
    State(state): State<AppState>,
    browser: LocalBrowser,
    Path((slug, id)): Path<(String, ConnectorId)>,
    data: Result<Json<Selection>, JsonRejection>,
) -> Result<StatusCode, ApiError> {
    let body = input(&browser, data)?;
    let app = owned(&state, &browser, &slug, id).await?;
    let audit = management_event(
        &browser.context,
        app.workspace_id,
        "jumpserver.assets.removed",
        id,
        "/assets",
    );
    state
        .store
        .update_jump_assets(
            &app,
            browser.user,
            &body.ids,
            JumpAssetChange::Delete,
            &audit,
        )
        .await
        .map_err(|e| browser.error(e))?;
    Ok(StatusCode::NO_CONTENT)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Search {
    q: Option<String>,
    folder: Option<String>,
    org_name: Option<String>,
    offset: Option<usize>,
    limit: Option<usize>,
}

impl Search {
    fn validate(&mut self) -> Result<(), DomainError> {
        let invalid = || DomainError::validation("Invalid JumpServer asset search or page size");
        let valid = |s: &str, max| s.chars().count() <= max && !s.chars().any(char::is_control);
        if !(1..=100).contains(&self.limit.unwrap_or(50))
            || self.q.as_deref().is_some_and(|q| !valid(q, 128))
            || self
                .org_name
                .as_deref()
                .is_some_and(|org| org.trim().is_empty() || !valid(org, 128))
        {
            return Err(invalid());
        }
        if let Some(folder) = &mut self.folder {
            if !valid(folder, 4096) {
                return Err(invalid());
            }
            if folder.ends_with('/') {
                folder.pop();
            }
            if !folder.starts_with('/') || folder[1..].split('/').any(|part| part.trim().is_empty())
            {
                return Err(invalid());
            }
        }
        if let Some(q) = &mut self.q {
            *q = q.trim().to_lowercase();
        }
        Ok(())
    }

    fn matches(&self, row: &JumpAsset) -> bool {
        if self
            .org_name
            .as_ref()
            .is_some_and(|org| org != &row.org_name)
        {
            return false;
        }
        if let Some(folder) = &self.folder
            && !row.node_paths.iter().any(|path| {
                path.strip_prefix(folder.as_str())
                    .is_some_and(|rest| rest.is_empty() || rest.starts_with('/'))
            })
        {
            return false;
        }
        self.q.as_deref().is_none_or(|q| {
            q.is_empty()
                || [
                    &row.name,
                    &row.address,
                    &row.account,
                    &row.group,
                    &row.org_name,
                ]
                .into_iter()
                .chain(&row.node_paths)
                .any(|field| field.to_lowercase().contains(q))
        })
    }
}

pub(super) fn public_row(asset: &JumpAsset) -> Value {
    let mut summary = json!({"id":asset.id, "name":asset.name, "address":asset.address, "account":asset.account, "group":asset.group});
    if !asset.org_name.is_empty() {
        summary["org_name"] = json!(asset.org_name);
        summary["node_paths"] = json!(asset.node_paths);
    }
    summary
}

fn unavailable() -> DomainError {
    DomainError::capability_denied("JumpServer asset unavailable or not authorized")
}

fn inventory(state: &AppState, access: &AuthorizedConnection) -> Result<bool, DomainError> {
    if !access
        .application
        .ssh_profile()?
        .is_some_and(|p| p.is_inventory())
    {
        return Ok(false);
    }
    if !matches!(state.admin_auth, AdminAuth::Local(_))
        || !matches!(access.source, ConnectionSource::Personal { .. })
        || access.application.owner_user_id != Some(access.user_id)
    {
        return Err(unavailable());
    }
    Ok(true)
}

pub(super) async fn discover(
    State(state): State<AppState>,
    McpSessionAuth(principal, _, _): McpSessionAuth,
    Path(id): Path<ConnectorId>,
    Query(mut query): Query<Search>,
    headers: HeaderMap,
) -> Result<Response, ApiError> {
    let fail = |e| ApiError::new(e, request_id_from(&headers));
    query.validate().map_err(fail)?;
    let access = state
        .store
        .authorize_native_connection(&principal, id, None)
        .await
        .map_err(fail)?;
    if !inventory(&state, &access).map_err(fail)? {
        return Err(fail(unavailable()));
    }
    state
        .store
        .application_credential_versions(&access.application)
        .await
        .map_err(fail)?;
    let rows = state
        .store
        .list_agent_jump_assets(&access.application, access.user_id)
        .await
        .map_err(fail)?;
    // Scope the count and search to granted rows. Do not expose ungranted
    // catalog size, upstream UUIDs, favorites or the authorization generation.
    let filtered: Vec<_> = rows
        .iter()
        .filter(|row| row.agent_allowed && row.grant_id.is_some())
        .filter(|row| query.matches(row))
        .collect();
    let assets: Vec<_> = filtered
        .iter()
        .copied()
        .skip(query.offset.unwrap_or(0))
        .take(query.limit.unwrap_or(50))
        .map(public_row)
        .collect();
    Ok((
        [(header::CACHE_CONTROL, "no-store")],
        Json(json!({"assets":assets,"total":filtered.len()})),
    )
        .into_response())
}

pub(super) async fn select(
    state: &AppState,
    access: &AuthorizedConnection,
    id: Option<Uuid>,
    opening: bool,
) -> Result<Option<Arc<JumpAsset>>, DomainError> {
    match (inventory(state, access)?, id) {
        (false, None) => Ok(None),
        (true, None) if !opening => Ok(None),
        (true, Some(id)) => {
            let asset = state
                .store
                .authorized_jump_asset(access.application.id, access.user_id, id)
                .await
                .map_err(|_| unavailable())?;
            if !asset.agent_allowed || asset.grant_id.is_none() {
                return Err(unavailable());
            }
            Ok(Some(Arc::new(asset)))
        }
        _ => Err(unavailable()),
    }
}

pub(super) async fn still_granted(
    state: &AppState,
    app: ConnectorId,
    user: UserId,
    asset: &JumpAsset,
) -> bool {
    // Revoking and re-granting between two polls must never revive an old SSH session.
    matches!(state.store.authorized_jump_asset(app,user,asset.id).await,
        Ok(current) if current.grant_id.is_some() && current.grant_id == asset.grant_id
            && current.account == asset.account && current.asset_id == asset.asset_id)
}

/// Project one immutable per-login target. The application in storage and all
/// authorization checks keep their original inventory configuration.
pub(super) fn target(app: &Application, asset: &JumpAsset) -> Result<Application, DomainError> {
    app.ssh_profile()?
        .ok_or_else(unavailable)?
        .for_asset(asset.asset_id, &asset.account)?;
    let mut selected = app.clone();
    selected.config["jumpserver"] =
        json!({"mode":"direct","asset_id":asset.asset_id,"account":asset.account});
    Ok(selected)
}

pub(super) fn audit(asset: &JumpAsset) -> JumpAssetAudit {
    JumpAssetAudit {
        id: asset.id,
        asset_id: asset.asset_id,
        name: asset.name.clone(),
        account: asset.account.clone(),
    }
}

pub(super) async fn record_use(
    state: &AppState,
    app: &Application,
    user: UserId,
    asset: &JumpAsset,
) {
    // A best-effort timestamp must never keep a connection waiting on a database lock.
    let _ = tokio::time::timeout(
        std::time::Duration::from_millis(500),
        state.store.touch_jump_asset(app, user, asset.id),
    )
    .await;
}
