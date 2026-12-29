//! Application groups: workspace-scoped folders that organize the console list.
//!
//! Membership is independent of the access contract, so assigning an
//! application to a group never changes its policy, operations or connection
//! state. Editors and owners may organize the space's applications.
use crate::{
    AppState,
    error::{ApiError, request_id_from},
    native_connection,
};
use axum::{
    Extension, Json,
    extract::{Path, State},
    http::{HeaderMap, StatusCode},
};
use serde::{Deserialize, Serialize};
use veilway_domain::*;
use veilway_persistence::AdminMutationContext;

fn deserialize_double_option<'de, T, D>(deserializer: D) -> Result<Option<Option<T>>, D::Error>
where
    T: Deserialize<'de>,
    D: serde::Deserializer<'de>,
{
    Option::<T>::deserialize(deserializer).map(Some)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CreateApplicationGroupRequest {
    pub name: String,
    #[serde(default)]
    pub parent_id: Option<ApplicationGroupId>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UpdateApplicationGroupRequest {
    #[serde(default)]
    pub name: Option<String>,
    #[serde(default, deserialize_with = "deserialize_double_option")]
    pub parent_id: Option<Option<ApplicationGroupId>>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SetApplicationGroupPolicyRequest {
    pub enabled: bool,
}

#[derive(Serialize)]
pub struct ApplicationGroupPolicyResponse {
    pub enabled: bool,
    pub updated_count: u64,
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
    Json(body): Json<CreateApplicationGroupRequest>,
) -> Result<(StatusCode, Json<ApplicationGroupSummary>), ApiError> {
    let request_id = request_id_from(&headers);
    let ws = workspace(&state, &slug, &request_id).await?;
    let group = state
        .store
        .create_application_group_with_parent(ws.id, &body.name, body.parent_id)
        .await
        .map_err(|error| ApiError::new(error, &request_id))?;
    Ok((StatusCode::CREATED, Json(group)))
}

pub async fn update(
    State(state): State<AppState>,
    Path((slug, id)): Path<(String, ApplicationGroupId)>,
    headers: HeaderMap,
    Json(body): Json<UpdateApplicationGroupRequest>,
) -> Result<Json<ApplicationGroupSummary>, ApiError> {
    let request_id = request_id_from(&headers);
    let ws = workspace(&state, &slug, &request_id).await?;
    Ok(Json(
        state
            .store
            .update_application_group(ws.id, id, body.name.as_deref(), body.parent_id)
            .await
            .map_err(|error| ApiError::new(error, &request_id))?,
    ))
}

pub async fn set_subtree_policy(
    State(state): State<AppState>,
    Path((slug, id)): Path<(String, ApplicationGroupId)>,
    Extension(context): Extension<AdminMutationContext>,
    headers: HeaderMap,
    Json(body): Json<SetApplicationGroupPolicyRequest>,
) -> Result<Json<ApplicationGroupPolicyResponse>, ApiError> {
    let request_id = request_id_from(&headers);
    let fail = |error| ApiError::new(error, &request_id);
    let ws = workspace(&state, &slug, &request_id).await?;
    let subtree_apps = state
        .store
        .list_application_group_subtree_applications(ws.id, id)
        .await
        .map_err(fail)?;
    for app in &subtree_apps {
        native_connection::require_personal_scope(app, &ws).map_err(fail)?;
    }
    let action = if body.enabled {
        "application_group.subtree_enabled"
    } else {
        "application_group.subtree_disabled"
    };
    let event = veilway_persistence::AdminAuthEvent {
        id: uuid::Uuid::now_v7().to_string(),
        issuer: Some(context.issuer),
        subject: Some(context.subject),
        session_id: context.session_id,
        action: action.into(),
        outcome: "success".into(),
        method: Some(context.method),
        route: Some(format!(
            "/api/v1/workspaces/{{slug}}/application-groups/{id}/policy"
        )),
        request_id: context.request_id,
        occurred_at: time::OffsetDateTime::now_utc().unix_timestamp(),
        workspace_id: Some(ws.id),
        capability_id: None,
    };
    let updated_count = state
        .store
        .set_application_group_subtree_policy(ws.id, id, body.enabled, Some(&event))
        .await
        .map_err(fail)?;
    Ok(Json(ApplicationGroupPolicyResponse {
        enabled: body.enabled,
        updated_count,
    }))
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
