//! Content is a separate API from metadata, with current workspace-role checks.
use crate::{
    AppState,
    error::{ApiError, request_id_from},
    workspace_sharing::HumanActor,
};
use axum::{
    Extension, Json,
    extract::{Path, State},
    http::HeaderMap,
    response::{IntoResponse, Response},
};
use serde_json::json;
use veilway_domain::*;
use veilway_persistence::execution_logs::ExecutionLogPolicy;

pub async fn get_policy(
    State(s): State<AppState>,
    Path(slug): Path<String>,
    headers: HeaderMap,
) -> Result<Json<ExecutionLogPolicy>, ApiError> {
    let fail = |e| ApiError::new(e, request_id_from(&headers));
    let ws = s.store.get_workspace_by_slug(&slug).await.map_err(fail)?;
    Ok(Json(
        s.store.execution_log_policy(ws.id).await.map_err(fail)?,
    ))
}
pub async fn update_policy(
    State(s): State<AppState>,
    Path(slug): Path<String>,
    actor: Option<Extension<HumanActor>>,
    headers: HeaderMap,
    Json(policy): Json<ExecutionLogPolicy>,
) -> Result<Json<ExecutionLogPolicy>, ApiError> {
    let fail = |e| ApiError::new(e, request_id_from(&headers));
    let ws = s.store.get_workspace_by_slug(&slug).await.map_err(fail)?;
    s.store
        .update_execution_log_policy(ws.id, actor.map(|v| v.0.0), &policy)
        .await
        .map_err(fail)?;
    Ok(Json(policy))
}
pub async fn detail(
    State(s): State<AppState>,
    Path((slug, id)): Path<(String, String)>,
    actor: Option<Extension<HumanActor>>,
    headers: HeaderMap,
) -> Result<Response, ApiError> {
    let fail = |e| ApiError::new(e, request_id_from(&headers));
    let ws = s.store.get_workspace_by_slug(&slug).await.map_err(fail)?;
    let id = id
        .parse::<InvocationId>()
        .map_err(|_| fail(DomainError::validation("Invalid invocation id")))?;
    let content = s
        .store
        .execution_log(ws.id, id, actor.map(|v| v.0.0))
        .await
        .map_err(fail)?;
    Ok((
        [(axum::http::header::CACHE_CONTROL, "no-store")],
        Json(json!({"content":content})),
    )
        .into_response())
}
