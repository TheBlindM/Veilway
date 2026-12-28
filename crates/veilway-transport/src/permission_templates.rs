use crate::{
    AppState,
    error::{ApiError, request_id_from},
    workspace_sharing::HumanActor,
};
use axum::{
    Extension, Json,
    extract::{Path, State},
    http::{HeaderMap, header},
    response::{IntoResponse, Response},
};
use veilway_domain::{DomainError, WorkspaceId};
use veilway_persistence::applications::templates::Change;
async fn workspace(
    state: &AppState,
    slug: &str,
    actor: HumanActor,
) -> Result<WorkspaceId, DomainError> {
    if slug != format!("ws-{}", actor.0) {
        return Err(DomainError::capability_denied(
            "Personal workspace required",
        ));
    }
    Ok(state.store.get_workspace_by_slug(slug).await?.id)
}
pub(crate) async fn list(
    State(state): State<AppState>,
    Path(slug): Path<String>,
    Extension(actor): Extension<HumanActor>,
    headers: HeaderMap,
) -> Result<Response, ApiError> {
    let fail = |e| ApiError::new(e, request_id_from(&headers));
    let ws = workspace(&state, &slug, HumanActor(actor.0))
        .await
        .map_err(fail)?;
    let result = state
        .store
        .permission_templates(ws, actor.0)
        .await
        .map_err(fail)?;
    Ok(([(header::CACHE_CONTROL, "no-store")], Json(result)).into_response())
}
pub(crate) async fn change(
    State(state): State<AppState>,
    Path(slug): Path<String>,
    Extension(actor): Extension<HumanActor>,
    headers: HeaderMap,
    Json(change): Json<Change>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let fail = |e| ApiError::new(e, request_id_from(&headers));
    let ws = workspace(&state, &slug, HumanActor(actor.0))
        .await
        .map_err(fail)?;
    Ok(Json(
        state
            .store
            .change_permissions(ws, actor.0, change)
            .await
            .map_err(fail)?,
    ))
}
