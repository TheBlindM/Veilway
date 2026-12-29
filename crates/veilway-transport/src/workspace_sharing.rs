//! Space roles govern configuration and membership management; members use applications through their enrolled devices.
use crate::{
    AppState,
    error::{ApiError, request_id_from},
};
use axum::{
    Extension, Json,
    extract::{Path, Query, Request, State},
    http::{HeaderMap, StatusCode},
};
use serde::Deserialize;
use serde_json::{Value, json};
use veilway_domain::*;
#[derive(Clone, Copy)]
pub struct HumanActor(pub UserId);

fn permission_denied() -> DomainError {
    DomainError::capability_denied("This change requires the workspace owner")
}
fn not_a_local_account() -> DomainError {
    DomainError::capability_denied(
        "Joining shared workspaces requires a local account; single sign-on accounts join by administrator action",
    )
}
pub async fn authorize(s: &AppState, r: &mut Request, user: UserId) -> Result<(), DomainError> {
    let uri = r
        .extensions()
        .get::<axum::extract::OriginalUri>()
        .map(|v| v.0.clone())
        .unwrap_or_else(|| r.uri().clone());
    let path = uri.path();
    let method = r.method().as_str().to_owned();
    let read = matches!(method.as_str(), "GET" | "HEAD" | "OPTIONS");
    if path == "/api/v1/workspaces"
        || path == "/api/v1/workspace-discovery"
        || read && (path == "/api/v1/live-feed" || path == "/api/v1/live-feed/stream")
    {
        return Ok(());
    }
    if let Some(rest) = path.strip_prefix("/api/v1/workspaces/") {
        let (slug, tail) = rest.split_once('/').ok_or_else(permission_denied)?;
        if slug.is_empty() || !slug.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-') {
            return Err(permission_denied());
        }
        if tail == "join" && method == "POST" {
            // Any signed-in account may redeem a code or ask a discoverable
            // workspace to let it in; the repository re-checks both doors.
            return Ok(());
        }
        let ws = s.store.get_workspace_by_slug(slug).await?;
        let role = s
            .store
            .require_workspace_role(ws.id, user, WorkspaceRole::Member)
            .await?;
        r.extensions_mut().insert(ws.id);
        if role == WorkspaceRole::Owner {
            return Ok(());
        }
        // The invite code and pending requests are owner-only, including reads.
        if tail == "profile"
            || tail == "join-settings"
            || tail == "invite-code"
            || tail == "join-requests"
            || tail.starts_with("join-requests/")
        {
            return Err(permission_denied());
        }
        if read {
            return Ok(());
        }
        // The repository checks the installation's account before revocation.
        if method == "POST" && tail.starts_with("installations/") && tail.ends_with("/revoke") {
            return Ok(());
        }
        if !role.can_edit() {
            return Err(DomainError::capability_denied(
                "Editing permission is required",
            ));
        }
        // Editors maintain application connections and their same-space
        // credentials directly. Space membership and ownership remain Owner-only.
        let resource = tail.split('/').next().unwrap_or_default();
        if matches!(
            resource,
            "applications" | "application-groups" | "credentials"
        ) {
            return Ok(());
        }
        return Err(permission_denied());
    }
    if path.starts_with("/api/v1/device-enrollments/")
        || path == "/api/v1/onboarding/batches"
        || path.starts_with("/api/v1/onboarding/batches/")
    {
        return Ok(());
    } // repository checks actual enrollment / personal-account batch scope
    let account = s.store.local_user(user).await?;
    let application_types = read
        && (path == "/api/v1/application-types" || path.starts_with("/api/v1/application-types/"));
    if application_types
        || read && path == "/api/v1/secret-backends/summary"
        // Every signed-in human owns their own account security settings;
        // these routes never name a workspace and never widen its role.
        || path == "/api/v1/account"
        || path.starts_with("/api/v1/account/")
        || (path.starts_with("/api/v1/experimental/approval/")
            && !path.starts_with("/api/v1/experimental/approval/settings"))
        || account.platform_admin
            && (path.starts_with("/api/v1/users")
                || path.starts_with("/api/v1/settings")
                || path.starts_with("/api/v1/secret-backends")
                || path == "/api/v1/system-settings/experimental-approval"
                || path == "/api/v1/system-settings/experimental-approval/test-ai"
                || path == "/api/v1/experimental/approval/settings"
                || path == "/api/v1/experimental/approval/settings/test-ai")
    {
        return Ok(());
    }
    Err(permission_denied())
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProfileInput {
    pub display_name: String,
    pub description: String,
}

pub async fn get_profile(
    State(s): State<AppState>,
    Path(slug): Path<String>,
    Extension(actor): Extension<HumanActor>,
    h: HeaderMap,
) -> Result<Json<Value>, ApiError> {
    let fail = |e| ApiError::new(e, request_id_from(&h));
    let ws = s.store.get_workspace_by_slug(&slug).await.map_err(fail)?;
    let profile = s
        .store
        .workspace_profile(ws.id, actor.0)
        .await
        .map_err(fail)?;
    Ok(Json(json!(profile)))
}

pub async fn update_profile(
    State(s): State<AppState>,
    Path(slug): Path<String>,
    Extension(actor): Extension<HumanActor>,
    h: HeaderMap,
    Json(b): Json<ProfileInput>,
) -> Result<Json<Value>, ApiError> {
    let fail = |e| ApiError::new(e, request_id_from(&h));
    let ws = s.store.get_workspace_by_slug(&slug).await.map_err(fail)?;
    let profile = s
        .store
        .update_workspace_profile(ws.id, actor.0, &b.display_name, &b.description)
        .await
        .map_err(fail)?;
    Ok(Json(json!(profile)))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct JoinSettingsInput {
    pub require_approval: bool,
    pub discoverable: bool,
    pub member_limit: i64,
    pub link_ttl_seconds: i64,
    pub invite_role: WorkspaceRole,
    pub version: i64,
}

pub async fn get_join_settings(
    State(s): State<AppState>,
    Path(slug): Path<String>,
    Extension(actor): Extension<HumanActor>,
    h: HeaderMap,
) -> Result<Json<Value>, ApiError> {
    let fail = |e| ApiError::new(e, request_id_from(&h));
    let ws = s.store.get_workspace_by_slug(&slug).await.map_err(fail)?;
    let settings = s
        .store
        .workspace_join_settings(ws.id, actor.0)
        .await
        .map_err(fail)?;
    Ok(Json(json!(settings)))
}

pub async fn update_join_settings(
    State(s): State<AppState>,
    Path(slug): Path<String>,
    Extension(actor): Extension<HumanActor>,
    h: HeaderMap,
    Json(b): Json<JoinSettingsInput>,
) -> Result<Json<Value>, ApiError> {
    let fail = |e| ApiError::new(e, request_id_from(&h));
    let ws = s.store.get_workspace_by_slug(&slug).await.map_err(fail)?;
    let settings = s
        .store
        .update_workspace_join_settings(
            ws.id,
            actor.0,
            JoinSettingsUpdate {
                require_approval: b.require_approval,
                discoverable: b.discoverable,
                member_limit: b.member_limit,
                link_ttl_seconds: b.link_ttl_seconds,
                invite_role: b.invite_role,
                version: b.version,
            },
        )
        .await
        .map_err(fail)?;
    Ok(Json(json!(settings)))
}

/// Invite codes are short, typed by hand and rotated often. 64 bits of OS
/// randomness keeps guessing out of reach once combined with rate limiting.
fn new_invite_code() -> String {
    let mut bytes = [0u8; 8];
    rand::RngCore::fill_bytes(&mut rand::thread_rng(), &mut bytes);
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

pub async fn rotate_invite_code(
    State(s): State<AppState>,
    Path(slug): Path<String>,
    Extension(actor): Extension<HumanActor>,
    h: HeaderMap,
) -> Result<Json<Value>, ApiError> {
    let fail = |e| ApiError::new(e, request_id_from(&h));
    let ws = s.store.get_workspace_by_slug(&slug).await.map_err(fail)?;
    let settings = s
        .store
        .rotate_workspace_invite_code(ws.id, actor.0, &new_invite_code())
        .await
        .map_err(fail)?;
    Ok(Json(json!(settings)))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct JoinInput {
    #[serde(default)]
    pub code: Option<String>,
}

/// Redeem an invite code for this workspace, or ask a discoverable workspace to
/// let the caller in. Approval policy decides between membership and a request.
pub async fn join(
    State(s): State<AppState>,
    Path(slug): Path<String>,
    actor: Option<Extension<HumanActor>>,
    h: HeaderMap,
    Json(b): Json<JoinInput>,
) -> Result<Json<Value>, ApiError> {
    let fail = |e| ApiError::new(e, request_id_from(&h));
    let actor = actor
        .map(|Extension(actor)| actor)
        .ok_or_else(|| fail(not_a_local_account()))?;
    let outcome = match b.code.as_deref().filter(|code| !code.trim().is_empty()) {
        Some(code) => {
            let preview = s.store.preview_invite_code(code).await.map_err(fail)?;
            if preview.workspace_slug != slug {
                return Err(fail(DomainError::not_found(
                    "Invitation code does not belong to this workspace",
                )));
            }
            s.store.join_with_code(code, actor.0).await.map_err(fail)?
        }
        None => s
            .store
            .request_workspace_join(&slug, actor.0)
            .await
            .map_err(fail)?,
    };
    Ok(Json(json!(outcome)))
}

pub async fn list_members(
    State(s): State<AppState>,
    Path(slug): Path<String>,
    h: HeaderMap,
) -> Result<Json<Value>, ApiError> {
    let fail = |e| ApiError::new(e, request_id_from(&h));
    let ws = s.store.get_workspace_by_slug(&slug).await.map_err(fail)?;
    let members = s.store.list_workspace_members(ws.id).await.map_err(fail)?;
    Ok(Json(json!(members)))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UpdateMemberInput {
    pub role: WorkspaceRole,
    pub version: i64,
}

pub async fn update_member(
    State(s): State<AppState>,
    Path((slug, user_id_str)): Path<(String, String)>,
    Extension(actor): Extension<HumanActor>,
    h: HeaderMap,
    Json(b): Json<UpdateMemberInput>,
) -> Result<Json<Value>, ApiError> {
    let fail = |e| ApiError::new(e, request_id_from(&h));
    let ws = s.store.get_workspace_by_slug(&slug).await.map_err(fail)?;
    let target: UserId = user_id_str.parse().map_err(|_| {
        ApiError::new(
            DomainError::validation("Invalid user id"),
            request_id_from(&h),
        )
    })?;
    let updated = s
        .store
        .update_workspace_member(ws.id, actor.0, target, b.version, b.role, true)
        .await
        .map_err(fail)?;
    Ok(Json(json!(updated)))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RemoveMemberInput {
    pub version: i64,
}

pub async fn remove_member(
    State(s): State<AppState>,
    Path((slug, user_id_str)): Path<(String, String)>,
    Extension(actor): Extension<HumanActor>,
    h: HeaderMap,
    Json(b): Json<RemoveMemberInput>,
) -> Result<StatusCode, ApiError> {
    let fail = |e| ApiError::new(e, request_id_from(&h));
    let ws = s.store.get_workspace_by_slug(&slug).await.map_err(fail)?;
    let target: UserId = user_id_str.parse().map_err(|_| {
        ApiError::new(
            DomainError::validation("Invalid user id"),
            request_id_from(&h),
        )
    })?;
    s.store
        .update_workspace_member(
            ws.id,
            actor.0,
            target,
            b.version,
            WorkspaceRole::Member,
            false,
        )
        .await
        .map_err(fail)?;
    Ok(StatusCode::NO_CONTENT)
}

pub async fn list_join_requests(
    State(s): State<AppState>,
    Path(slug): Path<String>,
    Extension(actor): Extension<HumanActor>,
    h: HeaderMap,
) -> Result<Json<Value>, ApiError> {
    let fail = |e| ApiError::new(e, request_id_from(&h));
    let ws = s.store.get_workspace_by_slug(&slug).await.map_err(fail)?;
    let requests = s
        .store
        .list_join_requests(ws.id, actor.0)
        .await
        .map_err(fail)?;
    Ok(Json(json!(requests)))
}

pub async fn approve_join_request(
    State(s): State<AppState>,
    Path((slug, id)): Path<(String, String)>,
    Extension(actor): Extension<HumanActor>,
    h: HeaderMap,
) -> Result<StatusCode, ApiError> {
    let fail = |e| ApiError::new(e, request_id_from(&h));
    let ws = s.store.get_workspace_by_slug(&slug).await.map_err(fail)?;
    s.store
        .decide_join_request(ws.id, actor.0, &id, true)
        .await
        .map_err(fail)?;
    Ok(StatusCode::NO_CONTENT)
}

pub async fn reject_join_request(
    State(s): State<AppState>,
    Path((slug, id)): Path<(String, String)>,
    Extension(actor): Extension<HumanActor>,
    h: HeaderMap,
) -> Result<StatusCode, ApiError> {
    let fail = |e| ApiError::new(e, request_id_from(&h));
    let ws = s.store.get_workspace_by_slug(&slug).await.map_err(fail)?;
    s.store
        .decide_join_request(ws.id, actor.0, &id, false)
        .await
        .map_err(fail)?;
    Ok(StatusCode::NO_CONTENT)
}

#[derive(Deserialize)]
pub struct DiscoveryQuery {
    #[serde(default)]
    pub q: Option<String>,
}

pub async fn discover_workspaces(
    State(s): State<AppState>,
    actor: Option<Extension<HumanActor>>,
    h: HeaderMap,
    Query(query): Query<DiscoveryQuery>,
) -> Result<Json<Value>, ApiError> {
    let fail = |e| ApiError::new(e, request_id_from(&h));
    let actor = actor
        .map(|Extension(actor)| actor)
        .ok_or_else(|| fail(not_a_local_account()))?;
    let workspaces = s
        .store
        .discover_workspaces(actor.0, query.q.as_deref().unwrap_or_default())
        .await
        .map_err(fail)?;
    Ok(Json(json!(workspaces)))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OwnershipInput {
    target_user_id: UserId,
    owner_version: i64,
    target_version: i64,
}
pub async fn transfer_ownership(
    State(state): State<AppState>,
    Path(slug): Path<String>,
    Extension(actor): Extension<HumanActor>,
    headers: HeaderMap,
    Json(input): Json<OwnershipInput>,
) -> Result<StatusCode, ApiError> {
    let fail = |e| ApiError::new(e, request_id_from(&headers));
    let workspace = state
        .store
        .get_workspace_by_slug(&slug)
        .await
        .map_err(fail)?;
    state
        .store
        .transfer_workspace_ownership(
            workspace.id,
            actor.0,
            input.owner_version,
            input.target_user_id,
            input.target_version,
        )
        .await
        .map_err(fail)?;
    Ok(StatusCode::NO_CONTENT)
}
