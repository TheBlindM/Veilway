//! Explicit application shares into a shared space.
//!
//! The application and its credentials remain owned by the user. A share only
//! makes the whole application available in one space; it never copies the
//! application or reveals credentials to space members.

use crate::{
    AppState,
    error::{ApiError, request_id_from},
    workspace_sharing::HumanActor,
};
use axum::{
    Extension, Json,
    extract::{Path, State},
    http::{HeaderMap, StatusCode},
};
use serde::{Deserialize, Serialize};
use veilway_domain::*;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CreateApplicationShareRequest {}

#[derive(Serialize)]
pub struct ApplicationShareResponse {
    pub id: ApplicationShareId,
    pub application_id: ConnectorId,
    pub workspace_id: WorkspaceId,
    pub shared_by_user_id: UserId,
    pub created_at: String,
    pub updated_at: String,
}

impl From<ApplicationShare> for ApplicationShareResponse {
    fn from(share: ApplicationShare) -> Self {
        Self {
            id: share.id,
            application_id: share.application_id,
            workspace_id: share.workspace_id,
            shared_by_user_id: share.shared_by_user_id,
            created_at: share
                .created_at
                .format(&time::format_description::well_known::Rfc3339)
                .unwrap_or_default(),
            updated_at: share
                .updated_at
                .format(&time::format_description::well_known::Rfc3339)
                .unwrap_or_default(),
        }
    }
}

async fn workspace(state: &AppState, slug: &str, request_id: &str) -> Result<Workspace, ApiError> {
    state
        .store
        .get_workspace_by_slug(slug)
        .await
        .map_err(|error| ApiError::new(error, request_id))
}

fn parse_application(id: &str, request_id: &str) -> Result<ConnectorId, ApiError> {
    id.parse().map_err(|_| {
        ApiError::new(
            DomainError::validation("application id is invalid"),
            request_id,
        )
    })
}

pub async fn list(
    State(state): State<AppState>,
    Path((slug, application)): Path<(String, String)>,
    Extension(actor): Extension<HumanActor>,
    headers: HeaderMap,
) -> Result<Json<Vec<ApplicationShareResponse>>, ApiError> {
    let request_id = request_id_from(&headers);
    let ws = workspace(&state, &slug, &request_id).await?;
    let application = parse_application(&application, &request_id)?;
    let owner = state
        .store
        .application_owner(application)
        .await
        .map_err(|error| ApiError::new(error, &request_id))?;
    let shares = if owner == Some(actor.0) {
        state
            .store
            .list_application_shares(application)
            .await
            .map_err(|error| ApiError::new(error, &request_id))?
    } else if state
        .store
        .require_workspace_role(ws.id, actor.0, WorkspaceRole::Owner)
        .await
        .is_ok()
    {
        state
            .store
            .list_application_shares_in_workspace(application, ws.id)
            .await
            .map_err(|error| ApiError::new(error, &request_id))?
    } else {
        return Err(ApiError::new(
            DomainError::capability_denied(
                "only the application owner or shared-space owner may view shares",
            ),
            &request_id,
        ));
    };
    Ok(Json(
        shares
            .into_iter()
            .map(ApplicationShareResponse::from)
            .collect(),
    ))
}

pub async fn create(
    State(state): State<AppState>,
    Path((slug, application)): Path<(String, String)>,
    Extension(actor): Extension<HumanActor>,
    headers: HeaderMap,
    Json(_body): Json<CreateApplicationShareRequest>,
) -> Result<(StatusCode, Json<ApplicationShareResponse>), ApiError> {
    let request_id = request_id_from(&headers);
    let ws = workspace(&state, &slug, &request_id).await?;
    let application = parse_application(&application, &request_id)?;
    let share = state
        .store
        .create_application_share(application, ws.id, actor.0)
        .await
        .map_err(|error| ApiError::new(error, &request_id))?;
    Ok((
        StatusCode::CREATED,
        Json(ApplicationShareResponse::from(share)),
    ))
}

pub async fn delete(
    State(state): State<AppState>,
    Path((slug, application, share)): Path<(String, String, String)>,
    Extension(actor): Extension<HumanActor>,
    headers: HeaderMap,
) -> Result<StatusCode, ApiError> {
    let request_id = request_id_from(&headers);
    let ws = workspace(&state, &slug, &request_id).await?;
    let application = parse_application(&application, &request_id)?;
    let share: ApplicationShareId = share.parse().map_err(|_| {
        ApiError::new(
            DomainError::validation("application share id is invalid"),
            &request_id,
        )
    })?;
    state
        .store
        .delete_application_share(application, ws.id, share, actor.0)
        .await
        .map_err(|error| ApiError::new(error, &request_id))?;
    Ok(StatusCode::NO_CONTENT)
}
