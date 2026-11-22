//! Platform administrator APIs for user management and system settings.
use crate::{
    AppState,
    admin_auth::AdminAuth,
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

#[derive(Serialize)]
pub struct UserSummaryResponse {
    pub id: String,
    pub username: String,
    pub display_name: String,
    pub active: bool,
    pub platform_admin: bool,
    pub created_at: i64,
}

impl From<User> for UserSummaryResponse {
    fn from(u: User) -> Self {
        Self {
            id: u.id.to_string(),
            username: u.username,
            display_name: u.display_name,
            active: u.active,
            platform_admin: u.platform_admin,
            created_at: u.created_at,
        }
    }
}

async fn require_admin(state: &AppState, actor: Option<&HumanActor>) -> Result<(), DomainError> {
    if let Some(actor) = actor {
        let u = state.store.local_user(actor.0).await?;
        if !u.platform_admin {
            return Err(DomainError::capability_denied(
                "Platform administrator access required",
            ));
        }
    }
    // If actor is None, it is bootstrap or OIDC administrator which is already platform admin
    Ok(())
}

pub async fn list_users(
    State(state): State<AppState>,
    actor: Option<Extension<HumanActor>>,
    headers: HeaderMap,
) -> Result<Json<Vec<UserSummaryResponse>>, ApiError> {
    let fail = |e| ApiError::new(e, request_id_from(&headers));
    require_admin(&state, actor.as_ref().map(|a| &a.0))
        .await
        .map_err(fail)?;
    let users = state.store.list_users().await.map_err(fail)?;
    Ok(Json(users.into_iter().map(Into::into).collect()))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CreateUserRequest {
    pub username: String,
    pub display_name: String,
    pub password: String,
    #[serde(default)]
    pub platform_admin: bool,
}

pub async fn create_user(
    State(state): State<AppState>,
    actor: Option<Extension<HumanActor>>,
    headers: HeaderMap,
    Json(body): Json<CreateUserRequest>,
) -> Result<(StatusCode, Json<UserSummaryResponse>), ApiError> {
    let fail = |e| ApiError::new(e, request_id_from(&headers));
    require_admin(&state, actor.as_ref().map(|a| &a.0))
        .await
        .map_err(fail)?;

    let hashed = match &state.admin_auth {
        AdminAuth::Local(a) => a.hash(body.password).await.map_err(fail)?,
        _ => {
            return Err(fail(DomainError::validation(
                "Local accounts are not enabled",
            )));
        }
    };

    let user = state
        .store
        .create_local_user(
            &body.username,
            &body.display_name,
            &hashed,
            body.platform_admin,
        )
        .await
        .map_err(fail)?;
    Ok((StatusCode::CREATED, Json(user.into())))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UpdateUserRequest {
    pub display_name: Option<String>,
    pub active: Option<bool>,
    pub platform_admin: Option<bool>,
}

pub async fn update_user(
    State(state): State<AppState>,
    actor: Option<Extension<HumanActor>>,
    Path(id): Path<String>,
    headers: HeaderMap,
    Json(body): Json<UpdateUserRequest>,
) -> Result<Json<UserSummaryResponse>, ApiError> {
    let fail = |e| ApiError::new(e, request_id_from(&headers));
    require_admin(&state, actor.as_ref().map(|a| &a.0))
        .await
        .map_err(fail)?;

    let user_id = id
        .parse::<UserId>()
        .map_err(|_| fail(DomainError::validation("Invalid user ID")))?;

    if let Some(actor) = &actor
        && actor.0.0 == user_id
    {
        if body.active == Some(false) {
            return Err(fail(DomainError::conflict(
                "Cannot deactivate your own account",
            )));
        }
        if body.platform_admin == Some(false) {
            return Err(fail(DomainError::conflict(
                "Cannot revoke your own platform administrator role",
            )));
        }
    }

    let user = state
        .store
        .update_user_profile(
            user_id,
            body.display_name.as_deref(),
            body.active,
            body.platform_admin,
        )
        .await
        .map_err(fail)?;

    Ok(Json(user.into()))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ResetPasswordRequest {
    pub password: String,
}

pub async fn reset_password(
    State(state): State<AppState>,
    actor: Option<Extension<HumanActor>>,
    Path(id): Path<String>,
    headers: HeaderMap,
    Json(body): Json<ResetPasswordRequest>,
) -> Result<StatusCode, ApiError> {
    let fail = |e| ApiError::new(e, request_id_from(&headers));
    require_admin(&state, actor.as_ref().map(|a| &a.0))
        .await
        .map_err(fail)?;

    let user_id = id
        .parse::<UserId>()
        .map_err(|_| fail(DomainError::validation("Invalid user ID")))?;

    let hashed = match &state.admin_auth {
        AdminAuth::Local(a) => a.hash(body.password).await.map_err(fail)?,
        _ => {
            return Err(fail(DomainError::validation(
                "Local accounts are not enabled",
            )));
        }
    };

    // An administrator reset is the recovery path for a lost authenticator:
    // clear the old second factors and end every existing session in the same
    // transaction. Otherwise a user who lost both their authenticator and
    // recovery codes could never sign in again.
    state
        .store
        .reset_local_credentials(user_id, &hashed)
        .await
        .map_err(fail)?;
    Ok(StatusCode::NO_CONTENT)
}

pub async fn delete_user(
    State(state): State<AppState>,
    actor: Option<Extension<HumanActor>>,
    Path(id): Path<String>,
    headers: HeaderMap,
) -> Result<StatusCode, ApiError> {
    let fail = |e| ApiError::new(e, request_id_from(&headers));
    require_admin(&state, actor.as_ref().map(|a| &a.0))
        .await
        .map_err(fail)?;

    let user_id = id
        .parse::<UserId>()
        .map_err(|_| fail(DomainError::validation("Invalid user ID")))?;

    if let Some(actor) = &actor
        && actor.0.0 == user_id
    {
        return Err(fail(DomainError::conflict(
            "Cannot delete your own account",
        )));
    }

    state.store.delete_user(user_id).await.map_err(fail)?;
    Ok(StatusCode::NO_CONTENT)
}

#[derive(Serialize, Deserialize)]
pub struct SystemSettingsResponse {
    pub allow_registration: bool,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UpdateSystemSettingsRequest {
    pub allow_registration: bool,
}

pub async fn get_settings(
    State(state): State<AppState>,
    actor: Option<Extension<HumanActor>>,
    headers: HeaderMap,
) -> Result<Json<SystemSettingsResponse>, ApiError> {
    let fail = |e| ApiError::new(e, request_id_from(&headers));
    require_admin(&state, actor.as_ref().map(|a| &a.0))
        .await
        .map_err(fail)?;
    let allow_registration = state.store.is_registration_allowed().await.map_err(fail)?;
    Ok(Json(SystemSettingsResponse { allow_registration }))
}

pub async fn update_settings(
    State(state): State<AppState>,
    actor: Option<Extension<HumanActor>>,
    headers: HeaderMap,
    Json(body): Json<UpdateSystemSettingsRequest>,
) -> Result<Json<SystemSettingsResponse>, ApiError> {
    let fail = |e| ApiError::new(e, request_id_from(&headers));
    require_admin(&state, actor.as_ref().map(|a| &a.0))
        .await
        .map_err(fail)?;
    state
        .store
        .set_registration_allowed(body.allow_registration)
        .await
        .map_err(fail)?;
    Ok(Json(SystemSettingsResponse {
        allow_registration: body.allow_registration,
    }))
}
