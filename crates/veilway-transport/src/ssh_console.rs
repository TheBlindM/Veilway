//! Workspace configuration history endpoint.
use crate::{
    AppState,
    error::{ApiError, request_id_from},
};
use axum::{
    Json,
    extract::{Path, Query, State},
    http::HeaderMap,
};
use serde::Deserialize;
use serde_json::{Value, json};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ConfigurationEventQuery {
    #[serde(default = "default_configuration_event_limit")]
    pub limit: u32,
    #[serde(default)]
    pub offset: u32,
}

fn default_configuration_event_limit() -> u32 {
    50
}

pub async fn activity(
    State(state): State<AppState>,
    Path(slug): Path<String>,
    Query(query): Query<ConfigurationEventQuery>,
    headers: HeaderMap,
) -> Result<Json<Value>, ApiError> {
    let fail = |e| ApiError::new(e, request_id_from(&headers));
    let ws = state
        .store
        .get_workspace_by_slug(&slug)
        .await
        .map_err(fail)?;
    let events = state
        .store
        .list_workspace_admin_events(ws.id, query.limit.min(200), query.offset)
        .await
        .map_err(fail)?;
    let total = state
        .store
        .count_workspace_admin_events(ws.id)
        .await
        .map_err(fail)?;
    Ok(Json(json!({"events": events, "total": total})))
}
