//! Application groups: workspace-scoped folders that organize the console list.
//!
//! Membership is independent of the access contract, so assigning an
//! application to a group never changes its policy, operations or connection
//! state. Editors and owners may organize the space's applications.
use crate::{
    AppState,
    error::{ApiError, request_id_from},
};
use axum::{
    Json,
    extract::{Path, State},
    http::{HeaderMap, StatusCode},
};
use serde::Deserialize;
use veilway_domain::*;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GroupNameRequest {
    pub name: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SetApplicationGroupRequest {
    /// An id moves the application into that group; `null` clears membership.
    #[serde(default)]
    pub group_id: Option<ApplicationGroupId>,
}

async fn workspace(state: &AppState, slug: &str, request_id: &str) -> Result<Workspace, ApiError> {
    state
        .store
        .get_workspace_by_slug(slug)
        .await
        .map_err(|error| ApiError::new(error, request_id))
}

pub async fn list(
    State(state): State<AppState>,
    Path(slug): Path<String>,
    headers: HeaderMap,
) -> Result<Json<Vec<ApplicationGroupSummary>>, ApiError> {
    let request_id = request_id_from(&headers);
    let ws = workspace(&state, &slug, &request_id).await?;
    Ok(Json(
        state
            .store
            .list_application_groups(ws.id)
            .await
            .map_err(|error| ApiError::new(error, &request_id))?,
    ))
}

pub async fn create(
    State(state): State<AppState>,
    Path(slug): Path<String>,
    headers: HeaderMap,
    Json(body): Json<GroupNameRequest>,
) -> Result<(StatusCode, Json<ApplicationGroupSummary>), ApiError> {
    let request_id = request_id_from(&headers);
    let ws = workspace(&state, &slug, &request_id).await?;
    let group = state
        .store
        .create_application_group(ws.id, &body.name)
        .await
        .map_err(|error| ApiError::new(error, &request_id))?;
    Ok((StatusCode::CREATED, Json(group)))
}

pub async fn rename(
    State(state): State<AppState>,
    Path((slug, id)): Path<(String, ApplicationGroupId)>,
    headers: HeaderMap,
    Json(body): Json<GroupNameRequest>,
) -> Result<Json<ApplicationGroupSummary>, ApiError> {
    let request_id = request_id_from(&headers);
    let ws = workspace(&state, &slug, &request_id).await?;
    Ok(Json(
        state
            .store
            .rename_application_group(ws.id, id, &body.name)
            .await
            .map_err(|error| ApiError::new(error, &request_id))?,
    ))
}

pub async fn delete(
    State(state): State<AppState>,
    Path((slug, id)): Path<(String, ApplicationGroupId)>,
    headers: HeaderMap,
) -> Result<StatusCode, ApiError> {
    let request_id = request_id_from(&headers);
    let ws = workspace(&state, &slug, &request_id).await?;
    state
        .store
        .delete_application_group(ws.id, id)
        .await
        .map_err(|error| ApiError::new(error, &request_id))?;
    Ok(StatusCode::NO_CONTENT)
}

pub async fn set_group(
    State(state): State<AppState>,
    Path((slug, id)): Path<(String, ConnectorId)>,
    headers: HeaderMap,
    Json(body): Json<SetApplicationGroupRequest>,
) -> Result<StatusCode, ApiError> {
    let request_id = request_id_from(&headers);
    let ws = workspace(&state, &slug, &request_id).await?;
    state
        .store
        .set_application_group(ws.id, id, body.group_id)
        .await
        .map_err(|error| ApiError::new(error, &request_id))?;
    Ok(StatusCode::NO_CONTENT)
}
