//! Workspace management policy. Human membership never implies Agent execution.
use crate::{
    AppState,
    error::{ApiError, request_id_from},
};
use axum::{
    Extension, Json,
    extract::{Path, Request, State},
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
fn decode_target_name(raw: &str) -> String {
    url::form_urlencoded::parse(format!("name={}", raw.replace('+', "%2B")).as_bytes())
        .next()
        .map(|(_, v)| v.into_owned())
        .unwrap_or_default()
}
async fn own_credential(
    s: &AppState,
    workspace: WorkspaceId,
    user: UserId,
    reference: &str,
) -> Result<(), DomainError> {
    let id = reference
        .strip_prefix("cred_")
        .and_then(|v| v.parse::<CredentialId>().ok())
        .ok_or_else(permission_denied)?;
    let summary = s
        .store
        .get_credential_summary(workspace, id)
        .await?
        .ok_or_else(permission_denied)?;
    if summary.material_owner_id != Some(user) {
        return Err(permission_denied());
    }
    Ok(())
}
async fn own_route_credentials(
    s: &AppState,
    workspace: WorkspaceId,
    user: UserId,
    reference: &str,
    route: &ConnectionRoute,
) -> Result<(), DomainError> {
    own_credential(s, workspace, user, reference).await?;
    if let Some(proxy) = &route.proxy
        && let Some(reference) = &proxy.credential_ref
    {
        own_credential(s, workspace, user, reference).await?;
    }
    for jump in &route.jump_hosts {
        own_credential(s, workspace, user, &jump.credential_ref).await?;
    }
    Ok(())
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
    if path == "/api/v1/workspaces" || path == "/api/v1/workspaces/invitations/accept" {
        return Ok(());
    }
    if let Some(rest) = path.strip_prefix("/api/v1/workspaces/") {
        let (slug, tail) = rest.split_once('/').ok_or_else(permission_denied)?;
        if slug.is_empty() || !slug.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-') {
            return Err(permission_denied());
        }
        let ws = s.store.get_workspace_by_slug(slug).await?;
        let role = s
            .store
            .require_workspace_role(ws.id, user, WorkspaceRole::Viewer)
            .await?;
        r.extensions_mut().insert(ws.id);
        if role == WorkspaceRole::Owner {
            return Ok(());
        }
        if read {
            if tail == "invitations" {
                return Err(permission_denied());
            }
            return Ok(());
        }
        if role != WorkspaceRole::Editor {
            return Err(permission_denied());
        }
        if tail == "credentials" && method == "POST" {
            return Ok(());
        }
        if let Some(id) = tail.strip_prefix("credentials/")
            && !id.contains('/')
            && matches!(method.as_str(), "PUT" | "DELETE")
        {
            let credential = id
                .parse::<CredentialId>()
                .map_err(|_| permission_denied())?;
            let summary = s
                .store
                .get_credential_summary(ws.id, credential)
                .await?
                .ok_or_else(permission_denied)?;
            if summary.material_owner_id != Some(user) || summary.referenced_count > 0 {
                return Err(permission_denied());
            }
            return Ok(());
        }
        if tail == "ssh-connection-proposals" && method == "POST" {
            return Ok(());
        }
        if let Some(rest) = tail.strip_prefix("ssh-connection-proposals/") {
            let (id, action) = rest.split_once('/').unwrap_or((rest, ""));
            if !id.is_empty() && !id.contains('/') && method == "POST" && action == "cancel" {
                // The handler checks that the author or owner is cancelling.
                return Ok(());
            }
            return Err(permission_denied());
        }
        let creating = tail == "ssh-targets" && method == "POST";
        let Some(target_tail) = tail.strip_prefix("ssh-targets/").or(creating.then_some("")) else {
            return Err(permission_denied());
        };
        let (name, action) = target_tail.split_once('/').unwrap_or((target_tail, ""));
        if !creating
            && !matches!(
                (method.as_str(), action),
                ("PUT", "") | ("PUT", "connection") | ("POST", "check") | ("DELETE", "")
            )
        {
            return Err(permission_denied());
        }
        let target = if creating {
            None
        } else {
            Some(
                s.store
                    .get_ssh_target(ws.id, &decode_target_name(name))
                    .await?
                    .ok_or_else(permission_denied)?,
            )
        };
        let own = if let Some(target) = &target {
            s.store.resource_created_by(ws.id, target.id, user).await?
        } else {
            true
        };
        if method == "DELETE" {
            if !own {
                return Err(permission_denied());
            }
            return Ok(());
        }
        let body = std::mem::replace(r.body_mut(), axum::body::Body::empty());
        let raw = axum::body::to_bytes(body, 160 * 1024)
            .await
            .map_err(|_| DomainError::validation("Request is too large"))?;
        let value: Value = serde_json::from_slice(&raw)
            .map_err(|_| DomainError::validation("Invalid application update"))?;
        if creating {
            let input: crate::admin::CreateSshTargetRequest = serde_json::from_value(value.clone())
                .map_err(|_| DomainError::validation("Invalid application details"))?;
            own_route_credentials(
                s,
                ws.id,
                user,
                &input.credential_ref,
                &input.connection_route,
            )
            .await?;
        } else {
            if !action.is_empty() || method != "PUT" {
                return Err(permission_denied());
            }
            let object = value.as_object().ok_or_else(permission_denied)?;
            if object
                .keys()
                .any(|key| !matches!(key.as_str(), "name" | "description" | "expected_version"))
            {
                return Err(permission_denied());
            }
        }
        *r.body_mut() = axum::body::Body::from(raw);
        return Ok(());
    }
    if path.starts_with("/api/v1/device-enrollments/") {
        return Ok(());
    } // repository checks actual enrollment scope
    let account = s.store.local_user(user).await?;
    if read && path == "/api/v1/session-policy"
        || account.platform_admin
            && (path.starts_with("/api/v1/plugins")
                || path.starts_with("/api/v1/plugin-catalog")
                || path.starts_with("/api/v1/users")
                || path.starts_with("/api/v1/settings"))
    {
        return Ok(());
    }
    Err(permission_denied())
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Invite {
    email: String,
    role: WorkspaceRole,
}
pub async fn invite(
    State(s): State<AppState>,
    Path(slug): Path<String>,
    Extension(actor): Extension<HumanActor>,
    h: HeaderMap,
    Json(b): Json<Invite>,
) -> Result<(StatusCode, Json<Value>), ApiError> {
    let fail = |e| ApiError::new(e, request_id_from(&h));
    let ws = s.store.get_workspace_by_slug(&slug).await.map_err(fail)?;
    let token = crate::admin_auth::random_token();
    let i = s
        .store
        .create_workspace_invitation(
            ws.id,
            actor.0,
            &b.email,
            b.role,
            &hash_token(&token),
            604800,
        )
        .await
        .map_err(fail)?;
    Ok((
        StatusCode::CREATED,
        Json(json!({"invitation":i,"token":token})),
    ))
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
            WorkspaceRole::Viewer,
            false,
        )
        .await
        .map_err(fail)?;
    Ok(StatusCode::NO_CONTENT)
}

pub async fn list_invitations(
    State(s): State<AppState>,
    Path(slug): Path<String>,
    h: HeaderMap,
) -> Result<Json<Value>, ApiError> {
    let fail = |e| ApiError::new(e, request_id_from(&h));
    let ws = s.store.get_workspace_by_slug(&slug).await.map_err(fail)?;
    let invitations = s
        .store
        .list_workspace_invitations(ws.id)
        .await
        .map_err(fail)?;
    Ok(Json(json!(invitations)))
}

pub async fn cancel_invitation(
    State(s): State<AppState>,
    Path((slug, id)): Path<(String, String)>,
    Extension(actor): Extension<HumanActor>,
    h: HeaderMap,
) -> Result<StatusCode, ApiError> {
    let fail = |e| ApiError::new(e, request_id_from(&h));
    let ws = s.store.get_workspace_by_slug(&slug).await.map_err(fail)?;
    s.store
        .cancel_workspace_invitation(ws.id, actor.0, &id)
        .await
        .map_err(fail)?;
    Ok(StatusCode::NO_CONTENT)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AcceptInvitationInput {
    pub invitation_token: String,
}

pub async fn accept_invitation(
    State(s): State<AppState>,
    Extension(actor): Extension<HumanActor>,
    h: HeaderMap,
    Json(b): Json<AcceptInvitationInput>,
) -> Result<(StatusCode, Json<Value>), ApiError> {
    let fail = |e| ApiError::new(e, request_id_from(&h));
    let hash = crate::local_accounts::invitation_hash(&b.invitation_token).map_err(fail)?;
    let member = s
        .store
        .accept_workspace_invitation(&hash, actor.0)
        .await
        .map_err(fail)?;
    Ok((StatusCode::OK, Json(json!(member))))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OperationsInput {
    operations: Vec<String>,
}
pub async fn grant_operations(
    State(s): State<AppState>,
    Path((slug, user, application)): Path<(String, UserId, ConnectorId)>,
    Extension(actor): Extension<HumanActor>,
    h: HeaderMap,
    Json(input): Json<OperationsInput>,
) -> Result<StatusCode, ApiError> {
    let fail = |e| ApiError::new(e, request_id_from(&h));
    let workspace = s.store.get_workspace_by_slug(&slug).await.map_err(fail)?;
    s.store
        .grant_member_application_operations(
            workspace.id,
            actor.0,
            user,
            application,
            &input.operations,
        )
        .await
        .map_err(fail)?;
    Ok(StatusCode::NO_CONTENT)
}
pub async fn member_applications(
    State(s): State<AppState>,
    Path((slug, user)): Path<(String, UserId)>,
    h: HeaderMap,
) -> Result<Json<Value>, ApiError> {
    let fail = |e| ApiError::new(e, request_id_from(&h));
    let workspace = s.store.get_workspace_by_slug(&slug).await.map_err(fail)?;
    let mut result = Vec::new();
    for app in s
        .store
        .list_applications(workspace.id)
        .await
        .map_err(fail)?
    {
        let operations = s
            .store
            .member_application_operations(workspace.id, user, app.id)
            .await
            .map_err(fail)?;
        result.push(json!({"application_id":app.id,"name":app.name,"operations":operations,"available_operations":app.operations}));
    }
    Ok(Json(json!(result)))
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
