//! Control-plane admin API: workspaces, credentials and audit queries.

use axum::extract::{Path, Query, State};
use axum::http::HeaderMap;
use axum::{Extension, Json};
use serde::{Deserialize, Serialize};
use time::OffsetDateTime;
use veilway_domain::{
    Credential, CredentialData, CredentialKind, CredentialSummary, CredentialUsage, DomainError,
    ErrorCode, Workspace, ids::*,
};

use crate::error::{ApiError, request_id_from};
use crate::state::AppState;

// ---------------------------------------------------------------------------
// Request / response DTOs (admin API only; not the MCP surface)
// ---------------------------------------------------------------------------

#[derive(Debug, Deserialize)]
pub struct CreateWorkspaceRequest {
    #[serde(default)]
    pub slug: Option<String>,
    pub display_name: String,
}

#[derive(Debug, Serialize)]
pub struct WorkspaceResponse {
    pub id: String,
    pub slug: String,
    pub display_name: String,
    pub role: Option<veilway_domain::WorkspaceRole>,
    /// Active members, applications and newest audit event. Lets a workspace
    /// card say something meaningful instead of echoing the slug.
    pub member_count: i64,
    pub application_count: i64,
    pub last_activity_at: Option<String>,
}

#[derive(Debug, Deserialize)]
pub struct AuditQuery {
    #[serde(default = "default_audit_limit")]
    pub limit: u32,
    #[serde(default)]
    pub offset: u32,
    pub status: Option<veilway_domain::AuditStatus>,
    pub user_id: Option<UserId>,
    pub application_id: Option<ConnectorId>,
    pub client_type: Option<String>,
    pub since: Option<i64>,
    /// Case-insensitive literal match over tool name, error code and connector.
    pub q: Option<String>,
}

fn default_audit_limit() -> u32 {
    50
}

pub async fn list_workspaces(
    State(state): State<AppState>,
    actor: Option<Extension<crate::workspace_sharing::HumanActor>>,
    headers: HeaderMap,
) -> Result<Json<Vec<WorkspaceResponse>>, ApiError> {
    let request_id = request_id_from(&headers);
    let workspaces: Vec<(Workspace, Option<veilway_domain::WorkspaceRole>)> = match &actor {
        Some(Extension(actor)) => {
            state
                .store
                .user_workspaces_with_roles(actor.0)
                .await
                .map(|items| {
                    items
                        .into_iter()
                        .map(|(workspace, role)| (workspace, Some(role)))
                        .collect()
                })
        }
        None => state.store.list_workspaces().await.map(|items| {
            items
                .into_iter()
                .map(|workspace| (workspace, None))
                .collect()
        }),
    }
    .map_err(|e| ApiError::new(e, &request_id))?;
    let stats = state
        .store
        .workspace_stats()
        .await
        .map_err(|e| ApiError::new(e, &request_id))?;
    let out = workspaces
        .into_iter()
        .map(|(w, role)| {
            let stat = stats.get(&w.id).cloned().unwrap_or_default();
            WorkspaceResponse {
                id: w.id.to_string(),
                slug: w.slug,
                display_name: w.display_name,
                role,
                member_count: stat.member_count,
                application_count: stat.application_count,
                last_activity_at: stat.last_activity_at,
            }
        })
        .collect();
    Ok(Json(out))
}

pub async fn create_workspace(
    State(state): State<AppState>,
    actor: Option<Extension<crate::workspace_sharing::HumanActor>>,
    headers: HeaderMap,
    Json(body): Json<CreateWorkspaceRequest>,
) -> Result<(axum::http::StatusCode, Json<WorkspaceResponse>), ApiError> {
    let request_id = request_id_from(&headers);

    let id = WorkspaceId::new();
    let slug = match body.slug {
        Some(slug) => {
            validate_slug(&slug).map_err(|e| ApiError::new(e, &request_id))?;
            slug
        }
        None => id.to_string(),
    };
    let ws = Workspace {
        id,
        slug,
        display_name: body.display_name,
        created_at: OffsetDateTime::now_utc(),
    };
    match &actor {
        Some(Extension(actor)) => state.store.create_user_workspace(&ws, actor.0).await,
        None => state.store.create_workspace(&ws).await,
    }
    .map_err(|e| ApiError::new(e, &request_id))?;
    // Creating through a user session also creates the owner membership, so the
    // new workspace already has exactly one member.
    let member_count = if actor.is_some() { 1 } else { 0 };
    Ok((
        axum::http::StatusCode::CREATED,
        Json(WorkspaceResponse {
            id: ws.id.to_string(),
            slug: ws.slug,
            display_name: ws.display_name,
            role: actor.map(|_| veilway_domain::WorkspaceRole::Owner),
            member_count,
            application_count: 0,
            last_activity_at: None,
        }),
    ))
}

pub async fn list_audit_events(
    State(state): State<AppState>,
    Path(slug): Path<String>,
    headers: HeaderMap,
    Query(q): Query<AuditQuery>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let request_id = request_id_from(&headers);
    let ws = state
        .store
        .get_workspace_by_slug(&slug)
        .await
        .map_err(|e| ApiError::new(e, &request_id))?;
    let filter = veilway_persistence::AuditFilter {
        limit: q.limit.min(200),
        offset: q.offset,
        status: q.status,
        user_id: q.user_id,
        application_id: q.application_id,
        client_type: q.client_type,
        since: q
            .since
            .and_then(|epoch| OffsetDateTime::from_unix_timestamp(epoch).ok()),
        query: q.q,
    };
    let events = state
        .store
        .list_audit_events_filtered(ws.id, &filter)
        .await
        .map_err(|e| ApiError::new(e, &request_id))?;
    let total = state
        .store
        .count_audit_events_filtered(ws.id, &filter)
        .await
        .map_err(|e| ApiError::new(e, &request_id))?;
    let body: Vec<serde_json::Value> = events
        .into_iter()
        .map(|e| {
            serde_json::json!({
                "id": e.id.to_string(),
                "session_id": e.session_id.to_string(),
                "agent_id":e.agent_id.to_string(),
                "context":e.context,
                "tool_name": e.tool_name,
                "contract_version": e.contract_version,
                "capability_id": e.capability_id.map(|id| id.to_string()),
                "decision_allow": e.decision_allow,
                "mcp_request_id": e.mcp_request_id,
                "status": e.status.as_str(),
                "error_code": e.error_code.map(|c| c.as_str()),
                "connector_ref": e.connector_ref,
                "implementation": e.implementation,
                "latency_ms": e.latency_ms,
                "bytes_in": e.bytes_in,
                "bytes_out": e.bytes_out,
                "occurred_at": e.occurred_at.format(&time::format_description::well_known::Rfc3339).unwrap_or_default(),
            })
        })
        .collect();
    Ok(Json(serde_json::json!({ "events": body, "total": total })))
}

fn validate_slug(slug: &str) -> Result<(), DomainError> {
    let ok = !slug.is_empty()
        && slug.len() <= 64
        && slug
            .chars()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-');
    if ok {
        Ok(())
    } else {
        Err(DomainError::validation(
            "slug must be 1-64 chars of [a-z0-9-]",
        ))
    }
}

// ---------------------------------------------------------------------------
// Credential DTOs and Handlers
// ---------------------------------------------------------------------------

#[derive(Deserialize)]
pub struct CreateCredentialRequest {
    pub name: String,
    pub kind: CredentialKind,
    #[serde(default)]
    pub description: Option<String>,
    pub data: serde_json::Value,
}

#[derive(Deserialize)]
pub struct UpdateCredentialRequest {
    #[serde(default)]
    pub name: Option<String>,
    #[serde(default)]
    pub description: Option<String>,
    #[serde(default)]
    pub data: Option<serde_json::Value>,
}

#[derive(Debug, Serialize)]
pub struct CredentialSummaryResponse {
    pub material_owner_id: Option<UserId>,
    pub id: String,
    pub name: String,
    pub kind: String,
    pub description: Option<String>,
    pub enabled: bool,
    pub referenced_count: usize,
    pub created_by: String,
    pub created_at: String,
    pub updated_at: String,
}

impl From<CredentialSummary> for CredentialSummaryResponse {
    fn from(s: CredentialSummary) -> Self {
        let format = |timestamp: OffsetDateTime| {
            timestamp
                .format(&time::format_description::well_known::Rfc3339)
                .unwrap_or_default()
        };
        Self {
            material_owner_id: s.material_owner_id,
            id: s.id.to_string(),
            name: s.name,
            kind: s.kind.to_string(),
            description: s.description,
            enabled: s.enabled,
            referenced_count: s.referenced_count,
            created_by: s.created_by,
            created_at: format(s.created_at),
            updated_at: format(s.updated_at),
        }
    }
}

pub async fn create_credential(
    State(state): State<AppState>,
    Path(slug): Path<String>,
    headers: HeaderMap,
    Extension(context): Extension<veilway_persistence::AdminMutationContext>,
    Json(body): Json<CreateCredentialRequest>,
) -> Result<(axum::http::StatusCode, Json<CredentialSummaryResponse>), ApiError> {
    let request_id = request_id_from(&headers);
    let ws = state
        .store
        .get_workspace_by_slug(&slug)
        .await
        .map_err(|e| ApiError::new(e, &request_id))?;

    if body.kind == CredentialKind::Totp && context.issuer != "veilway:local" {
        return Err(ApiError::new(
            DomainError::capability_denied("TOTP credentials require a personal workspace"),
            &request_id,
        ));
    }
    let mut data_val = body.data;
    if let Some(obj) = data_val.as_object_mut()
        && !obj.contains_key("type")
    {
        obj.insert(
            "type".to_string(),
            serde_json::Value::String(body.kind.to_string()),
        );
    }
    let data: CredentialData = serde_json::from_value(data_val).map_err(|_| {
        ApiError::new(
            DomainError::validation("invalid credential data"),
            &request_id,
        )
    })?;

    let now = OffsetDateTime::now_utc();
    let cred_id = CredentialId::new();
    let created_by = format!("user:{}", context.subject);
    let cred = Credential {
        id: cred_id,
        workspace_id: ws.id,
        name: body.name,
        kind: body.kind,
        enabled: true,
        description: body.description,
        created_by,
        created_at: now,
        updated_at: now,
    };

    state
        .store
        .create_credential(&cred, &data)
        .await
        .map_err(|e| ApiError::new(e, &request_id))?;

    let summary = state
        .store
        .get_credential_summary(ws.id, cred_id)
        .await
        .map_err(|e| ApiError::new(e, &request_id))?
        .filter(|summary| summary.bound_application_id.is_none())
        .ok_or_else(|| {
            ApiError::new(DomainError::not_found("credential not found"), &request_id)
        })?;

    Ok((
        axum::http::StatusCode::CREATED,
        Json(CredentialSummaryResponse::from(summary)),
    ))
}

fn visible_credential(
    summary: &CredentialSummary,
    actor: &Option<Extension<crate::workspace_sharing::HumanActor>>,
) -> bool {
    summary.bound_application_id.is_none()
        && (summary.kind != CredentialKind::Totp
            || actor
                .as_ref()
                .is_some_and(|Extension(user)| summary.material_owner_id == Some(user.0)))
}

pub async fn list_credentials(
    State(state): State<AppState>,
    Path(slug): Path<String>,
    headers: HeaderMap,
    actor: Option<Extension<crate::workspace_sharing::HumanActor>>,
) -> Result<Json<Vec<CredentialSummaryResponse>>, ApiError> {
    let request_id = request_id_from(&headers);
    let ws = state
        .store
        .get_workspace_by_slug(&slug)
        .await
        .map_err(|e| ApiError::new(e, &request_id))?;

    let mut list = state
        .store
        .list_credentials(ws.id)
        .await
        .map_err(|e| ApiError::new(e, &request_id))?;
    list.retain(|summary| visible_credential(summary, &actor));
    // A read-only member only needs the credentials their visible
    // applications already bind. Unreferenced credential names remain
    // owner/editor metadata instead of workspace-wide disclosure.
    if let Some(Extension(actor)) = actor {
        let role = state
            .store
            .require_workspace_role(ws.id, actor.0, veilway_domain::WorkspaceRole::Member)
            .await
            .map_err(|e| ApiError::new(e, &request_id))?;
        if role == veilway_domain::WorkspaceRole::Member {
            list.retain(|credential| credential.referenced_count > 0);
        }
    }

    Ok(Json(
        list.into_iter()
            .map(CredentialSummaryResponse::from)
            .collect(),
    ))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PromoteCredentialRequest {
    pub name: String,
    #[serde(default)]
    pub description: Option<String>,
}

pub async fn promote_credential(
    State(state): State<AppState>,
    Path((slug, id)): Path<(String, String)>,
    headers: HeaderMap,
    Extension(context): Extension<veilway_persistence::AdminMutationContext>,
    Json(body): Json<PromoteCredentialRequest>,
) -> Result<Json<CredentialSummaryResponse>, ApiError> {
    let request_id = request_id_from(&headers);
    let ws = state
        .store
        .get_workspace_by_slug(&slug)
        .await
        .map_err(|e| ApiError::new(e, &request_id))?;
    let cred_id = id.parse::<CredentialId>().map_err(|_| {
        ApiError::new(
            DomainError::validation("invalid credential id"),
            &request_id,
        )
    })?;
    let actor = (context.issuer == "veilway:local")
        .then(|| context.subject.parse::<UserId>())
        .transpose()
        .map_err(|_| ApiError::new(DomainError::internal(), &request_id))?;
    let name = body.name.trim();
    let description = body
        .description
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let summary = state
        .store
        .promote_credential(ws.id, cred_id, name, description, actor)
        .await
        .map_err(|e| ApiError::new(e, &request_id))?;
    Ok(Json(CredentialSummaryResponse::from(summary)))
}

pub async fn get_credential(
    State(state): State<AppState>,
    Path((slug, id)): Path<(String, String)>,
    headers: HeaderMap,
    actor: Option<Extension<crate::workspace_sharing::HumanActor>>,
) -> Result<Json<CredentialSummaryResponse>, ApiError> {
    let request_id = request_id_from(&headers);
    let ws = state
        .store
        .get_workspace_by_slug(&slug)
        .await
        .map_err(|e| ApiError::new(e, &request_id))?;

    let cred_id = id.parse::<CredentialId>().map_err(|_| {
        ApiError::new(
            DomainError::validation("invalid credential id"),
            &request_id,
        )
    })?;

    let summary = state
        .store
        .get_credential_summary(ws.id, cred_id)
        .await
        .map_err(|e| ApiError::new(e, &request_id))?
        .filter(|summary| visible_credential(summary, &actor))
        .ok_or_else(|| {
            ApiError::new(DomainError::not_found("credential not found"), &request_id)
        })?;
    if let Some(Extension(actor)) = actor {
        let role = state
            .store
            .require_workspace_role(ws.id, actor.0, veilway_domain::WorkspaceRole::Member)
            .await
            .map_err(|e| ApiError::new(e, &request_id))?;
        if role == veilway_domain::WorkspaceRole::Member && summary.referenced_count == 0 {
            return Err(ApiError::new(
                DomainError::not_found("credential not found"),
                &request_id,
            ));
        }
    }

    Ok(Json(CredentialSummaryResponse::from(summary)))
}

/// Safe dependency view used before deleting or moving a credential. It lists
/// only applications in the caller's workspace and never returns configuration
/// or secret material.
pub async fn credential_usage(
    State(state): State<AppState>,
    Path((slug, id)): Path<(String, String)>,
    headers: HeaderMap,
    actor: Option<Extension<crate::workspace_sharing::HumanActor>>,
) -> Result<Json<CredentialUsage>, ApiError> {
    let request_id = request_id_from(&headers);
    let ws = state
        .store
        .get_workspace_by_slug(&slug)
        .await
        .map_err(|e| ApiError::new(e, &request_id))?;
    let cred_id = id.parse::<CredentialId>().map_err(|_| {
        ApiError::new(
            DomainError::validation("invalid credential id"),
            &request_id,
        )
    })?;
    state
        .store
        .get_credential_summary(ws.id, cred_id)
        .await
        .map_err(|e| ApiError::new(e, &request_id))?
        .filter(|summary| visible_credential(summary, &actor))
        .ok_or_else(|| {
            ApiError::new(DomainError::not_found("credential not found"), &request_id)
        })?;
    let usage = state
        .store
        .credential_usage(ws.id, cred_id)
        .await
        .map_err(|e| ApiError::new(e, &request_id))?;
    Ok(Json(usage))
}

async fn set_credential_status(
    state: &AppState,
    slug: &str,
    id: &str,
    headers: &HeaderMap,
    context: &veilway_persistence::AdminMutationContext,
    enabled: bool,
) -> Result<Json<CredentialSummaryResponse>, ApiError> {
    let request_id = request_id_from(headers);
    let ws = state
        .store
        .get_workspace_by_slug(slug)
        .await
        .map_err(|e| ApiError::new(e, &request_id))?;
    let cred_id = id.parse::<CredentialId>().map_err(|_| {
        ApiError::new(
            DomainError::validation("invalid credential id"),
            &request_id,
        )
    })?;
    // Local sessions always carry a user id; OIDC identities are
    // platform administrators without a workspace membership row.
    let actor = (context.issuer == "veilway:local")
        .then(|| context.subject.parse::<UserId>())
        .transpose()
        .map_err(|_| ApiError::new(DomainError::internal(), &request_id))?;
    state
        .store
        .set_credential_enabled(ws.id, cred_id, actor, enabled)
        .await
        .map_err(|e| ApiError::new(e, &request_id))?;
    let summary = state
        .store
        .get_credential_summary(ws.id, cred_id)
        .await
        .map_err(|e| ApiError::new(e, &request_id))?
        .filter(|summary| summary.bound_application_id.is_none())
        .ok_or_else(|| {
            ApiError::new(DomainError::not_found("credential not found"), &request_id)
        })?;
    Ok(Json(CredentialSummaryResponse::from(summary)))
}

pub async fn disable_credential(
    State(state): State<AppState>,
    Path((slug, id)): Path<(String, String)>,
    headers: HeaderMap,
    Extension(context): Extension<veilway_persistence::AdminMutationContext>,
) -> Result<Json<CredentialSummaryResponse>, ApiError> {
    set_credential_status(&state, &slug, &id, &headers, &context, false).await
}

pub async fn enable_credential(
    State(state): State<AppState>,
    Path((slug, id)): Path<(String, String)>,
    headers: HeaderMap,
    Extension(context): Extension<veilway_persistence::AdminMutationContext>,
) -> Result<Json<CredentialSummaryResponse>, ApiError> {
    set_credential_status(&state, &slug, &id, &headers, &context, true).await
}

pub async fn update_credential(
    State(state): State<AppState>,
    Path((slug, id)): Path<(String, String)>,
    headers: HeaderMap,
    Extension(context): Extension<veilway_persistence::AdminMutationContext>,
    Json(body): Json<UpdateCredentialRequest>,
) -> Result<Json<CredentialSummaryResponse>, ApiError> {
    let request_id = request_id_from(&headers);
    let ws = state
        .store
        .get_workspace_by_slug(&slug)
        .await
        .map_err(|e| ApiError::new(e, &request_id))?;

    let cred_id = id.parse::<CredentialId>().map_err(|_| {
        ApiError::new(
            DomainError::validation("invalid credential id"),
            &request_id,
        )
    })?;

    let existing = state
        .store
        .get_credential_summary(ws.id, cred_id)
        .await
        .map_err(|e| ApiError::new(e, &request_id))?
        .ok_or_else(|| {
            ApiError::new(DomainError::not_found("credential not found"), &request_id)
        })?;

    let new_data: Option<CredentialData> = if let Some(mut data_val) = body.data {
        if let Some(obj) = data_val.as_object_mut()
            && !obj.contains_key("type")
        {
            obj.insert(
                "type".to_string(),
                serde_json::Value::String(existing.kind.to_string()),
            );
        }
        let parsed = serde_json::from_value(data_val).map_err(|_| {
            ApiError::new(
                DomainError::validation("invalid credential data"),
                &request_id,
            )
        })?;
        Some(parsed)
    } else {
        None
    };

    let updated_name = body.name.unwrap_or(existing.name);
    let updated_desc = match body.description {
        Some(d) => Some(d),
        None => existing.description,
    };
    let now = OffsetDateTime::now_utc();

    let updated_cred = Credential {
        id: cred_id,
        workspace_id: ws.id,
        name: updated_name,
        kind: existing.kind,
        enabled: existing.enabled,
        description: updated_desc,
        created_by: existing.created_by,
        created_at: existing.created_at,
        updated_at: now,
    };

    match context.issuer.as_str() {
        "veilway:local" => {
            state
                .store
                .update_user_credential(
                    &updated_cred,
                    new_data.as_ref(),
                    context
                        .subject
                        .parse()
                        .map_err(|_| ApiError::new(DomainError::internal(), &request_id))?,
                )
                .await
        }
        _ => {
            state
                .store
                .update_credential(&updated_cred, new_data.as_ref())
                .await
        }
    }
    .map_err(|e| ApiError::new(e, &request_id))?;

    let summary = state
        .store
        .get_credential_summary(ws.id, cred_id)
        .await
        .map_err(|e| ApiError::new(e, &request_id))?
        .filter(|summary| summary.bound_application_id.is_none())
        .ok_or_else(|| {
            ApiError::new(DomainError::not_found("credential not found"), &request_id)
        })?;

    Ok(Json(CredentialSummaryResponse::from(summary)))
}

pub async fn delete_credential(
    State(state): State<AppState>,
    Path((slug, id)): Path<(String, String)>,
    headers: HeaderMap,
    Extension(context): Extension<veilway_persistence::AdminMutationContext>,
) -> Result<axum::http::StatusCode, ApiError> {
    let request_id = request_id_from(&headers);
    let ws = state
        .store
        .get_workspace_by_slug(&slug)
        .await
        .map_err(|e| ApiError::new(e, &request_id))?;

    let cred_id = id.parse::<CredentialId>().map_err(|_| {
        ApiError::new(
            DomainError::validation("invalid credential id"),
            &request_id,
        )
    })?;

    let outcome = if context.issuer == "veilway:local" {
        let user = context
            .subject
            .parse()
            .map_err(|_| ApiError::new(DomainError::internal(), &request_id))?;
        state
            .store
            .delete_user_credential(ws.id, cred_id, user)
            .await
    } else {
        state.store.delete_credential(ws.id, cred_id).await
    };
    match outcome {
        Ok(()) => Ok(axum::http::StatusCode::NO_CONTENT),
        Err(error) if error.code == ErrorCode::CredentialInUse => {
            // Return the visible dependency list with the refusal. The list is
            // scoped to this workspace, so it cannot disclose another tenant's
            // application names.
            let usage = state
                .store
                .credential_usage(ws.id, cred_id)
                .await
                .map_err(|e| ApiError::new(e, &request_id))?;
            Err(
                ApiError::new(error, &request_id).with_details(serde_json::json!({
                    "credential_id": cred_id.to_string(),
                    "applications": usage.applications,
                    "other_reference_count": usage.other_reference_count,
                })),
            )
        }
        Err(error) => Err(ApiError::new(error, &request_id)),
    }
}
