//! HTTP snapshot and Server-Sent Events (SSE) routes for the Console Live Activity Feed.

use std::{collections::HashMap, convert::Infallible, time::Duration};

use axum::{
    Extension, Json,
    extract::{Path, Query, State},
    http::{HeaderMap, header},
    response::{
        IntoResponse, Response,
        sse::{Event, KeepAlive, Sse},
    },
};
use serde::{Deserialize, Serialize};
use serde_json::json;
use tokio_stream::{
    StreamExt,
    wrappers::{BroadcastStream, errors::BroadcastStreamRecvError},
};
use veilway_domain::{DomainError, UserId, WorkspaceId, WorkspaceRole};
use veilway_persistence::live_feed::{LiveFeedItem, LiveFeedSourceKind};

use crate::{
    AppState,
    error::{ApiError, request_id_from},
    workspace_sharing::HumanActor,
};

#[derive(Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct LiveFeedQuery {
    /// Comma-separated workspace slugs (for `All scopes` or single-scope selection).
    pub workspaces: Option<String>,
    pub since: Option<i64>,
    pub limit: Option<usize>,
}

#[derive(Serialize)]
pub(crate) struct LiveFeedSnapshotResponse {
    pub items: Vec<LiveFeedItem>,
}

async fn resolve_authorized_workspaces(
    state: &AppState,
    raw_slugs: Option<&str>,
    single_slug: Option<&str>,
    actor: Option<UserId>,
) -> Result<Vec<(WorkspaceId, String)>, DomainError> {
    let mut slugs: Vec<String> = Vec::new();
    if let Some(single) = single_slug {
        slugs.push(single.trim().to_owned());
    }
    if let Some(raw) = raw_slugs {
        for part in raw.split(',').map(str::trim).filter(|s| !s.is_empty()) {
            if !slugs.iter().any(|existing| existing == part) {
                slugs.push(part.to_owned());
            }
        }
    }
    if slugs.is_empty() || slugs.len() > 32 {
        return Err(DomainError::validation(
            "Provide between 1 and 32 workspace slugs",
        ));
    }

    let mut resolved = Vec::with_capacity(slugs.len());
    for slug in slugs {
        if !slug
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
        {
            return Err(DomainError::validation("Invalid workspace slug"));
        }
        let ws = match state.store.get_workspace_by_slug(&slug).await {
            Ok(ws) => ws,
            Err(err) => {
                // In local multi-user mode, do not leak existence of private spaces.
                if actor.is_some() {
                    return Err(DomainError::capability_denied(
                        "Workspace access is not authorized",
                    ));
                }
                return Err(err);
            }
        };
        if let Some(user_id) = actor {
            state
                .store
                .require_workspace_role(ws.id, user_id, WorkspaceRole::Member)
                .await
                .map_err(|_| {
                    DomainError::capability_denied("Workspace access is not authorized")
                })?;
        }
        resolved.push((ws.id, ws.slug));
    }
    Ok(resolved)
}

pub(crate) async fn snapshot(
    State(state): State<AppState>,
    Query(query): Query<LiveFeedQuery>,
    actor: Option<Extension<HumanActor>>,
    headers: HeaderMap,
) -> Result<Response, ApiError> {
    let fail = |error| ApiError::new(error, request_id_from(&headers));
    let actor_id = actor.map(|Extension(a)| a.0);
    let workspaces =
        resolve_authorized_workspaces(&state, query.workspaces.as_deref(), None, actor_id)
            .await
            .map_err(fail)?;
    let items = state
        .store
        .hydrate_live_feed(
            &workspaces,
            actor_id,
            query.since,
            query.limit.unwrap_or(50),
        )
        .await
        .map_err(fail)?;
    Ok((
        [(header::CACHE_CONTROL, "no-store")],
        Json(LiveFeedSnapshotResponse { items }),
    )
        .into_response())
}

pub(crate) async fn workspace_snapshot(
    State(state): State<AppState>,
    Path(slug): Path<String>,
    Query(query): Query<LiveFeedQuery>,
    actor: Option<Extension<HumanActor>>,
    headers: HeaderMap,
) -> Result<Response, ApiError> {
    let fail = |error| ApiError::new(error, request_id_from(&headers));
    let actor_id = actor.map(|Extension(a)| a.0);
    let workspaces = resolve_authorized_workspaces(&state, None, Some(&slug), actor_id)
        .await
        .map_err(fail)?;
    let items = state
        .store
        .hydrate_live_feed(
            &workspaces,
            actor_id,
            query.since,
            query.limit.unwrap_or(50),
        )
        .await
        .map_err(fail)?;
    Ok((
        [(header::CACHE_CONTROL, "no-store")],
        Json(LiveFeedSnapshotResponse { items }),
    )
        .into_response())
}

pub(crate) async fn stream(
    State(state): State<AppState>,
    Query(query): Query<LiveFeedQuery>,
    actor: Option<Extension<HumanActor>>,
    headers: HeaderMap,
) -> Result<Response, ApiError> {
    let fail = |error| ApiError::new(error, request_id_from(&headers));
    let actor_id = actor.map(|Extension(a)| a.0);
    let workspaces =
        resolve_authorized_workspaces(&state, query.workspaces.as_deref(), None, actor_id)
            .await
            .map_err(fail)?;
    Ok(build_sse_response(state, workspaces, actor_id))
}

pub(crate) async fn workspace_stream(
    State(state): State<AppState>,
    Path(slug): Path<String>,
    actor: Option<Extension<HumanActor>>,
    headers: HeaderMap,
) -> Result<Response, ApiError> {
    let fail = |error| ApiError::new(error, request_id_from(&headers));
    let actor_id = actor.map(|Extension(a)| a.0);
    let workspaces = resolve_authorized_workspaces(&state, None, Some(&slug), actor_id)
        .await
        .map_err(fail)?;
    Ok(build_sse_response(state, workspaces, actor_id))
}

fn build_sse_response(
    state: AppState,
    workspaces: Vec<(WorkspaceId, String)>,
    actor_id: Option<UserId>,
) -> Response {
    let allowed_map: HashMap<WorkspaceId, String> = workspaces.into_iter().collect();
    let rx = state.store.live_feed_subscribe();
    let initial = tokio_stream::once(Ok::<Event, Infallible>(
        Event::default().comment("connected"),
    ));
    let allowed_for_lag: Vec<WorkspaceId> = allowed_map.keys().copied().collect();
    let updates = BroadcastStream::new(rx).filter_map(move |msg| {
        let allowed_map = allowed_map.clone();
        let store = state.store.clone();
        // Use a small synchronous filter + async check inside `then` below; here we keep
        // only matching workspace notifications or lag warnings.
        match msg {
            Ok(mut item) => {
                let slug = allowed_map.get(&item.workspace_id)?;
                item.workspace_slug = Some(slug.clone());
                Some((store, Some(item), 0_u64))
            }
            Err(BroadcastStreamRecvError::Lagged(skipped)) => Some((store, None, skipped)),
        }
    });

    let checked =
        futures_util::StreamExt::filter_map(updates, move |(store, maybe_item, skipped)| {
            let allowed_for_lag = allowed_for_lag.clone();
            async move {
                if let Some(item) = maybe_item {
                    if let Some(user_id) = actor_id {
                        // Re-verify active membership dynamically so removed members immediately stop receiving events.
                        if store
                            .require_workspace_role(
                                item.workspace_id,
                                user_id,
                                WorkspaceRole::Member,
                            )
                            .await
                            .is_err()
                        {
                            return None;
                        }
                    }
                    if item.source_kind == LiveFeedSourceKind::ProtocolActivity
                        && !store
                            .can_view_protocol_activity(item.workspace_id, actor_id)
                            .await
                            .unwrap_or(false)
                    {
                        return None;
                    }
                    Event::default()
                        .event("activity")
                        .json_data(&item)
                        .ok()
                        .map(Ok::<Event, Infallible>)
                } else {
                    if let Some(user_id) = actor_id {
                        let mut still_member = false;
                        for ws_id in &allowed_for_lag {
                            if store
                                .require_workspace_role(*ws_id, user_id, WorkspaceRole::Member)
                                .await
                                .is_ok()
                            {
                                still_member = true;
                                break;
                            }
                        }
                        if !still_member {
                            return None;
                        }
                    }
                    Some(Ok::<Event, Infallible>(
                        Event::default()
                            .event("lagged")
                            .data(json!({ "skipped": skipped }).to_string()),
                    ))
                }
            }
        });

    let combined = futures_util::StreamExt::chain(initial, checked);
    Sse::new(combined)
        .keep_alive(
            KeepAlive::new()
                .interval(Duration::from_secs(15))
                .text("keepalive"),
        )
        .into_response()
}
