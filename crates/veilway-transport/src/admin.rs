//! Control-plane admin API: workspaces, agents, client keys, capabilities,
//! sessions and audit queries.
//!
//! Mount control-plane handlers through the router's `admin_auth::guard`.
//! Agent session exchange uses its own client-key authorization instead.
//!
//! Rule (docs/04-task-plan.md §6/DoD): plaintext client keys and session
//! tokens appear in exactly one response — the creation response. Everything
//! at rest contains only client-key hashes and immutable JWT grants.

use axum::body::Bytes;
use axum::extract::{Path, Query, State};
use axum::http::HeaderMap;
use axum::{Extension, Json};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use time::OffsetDateTime;
use veilway_domain::{
    Agent, Capability, ClientKey, ClientKeySessionPolicy, Credential, CredentialData,
    CredentialKind, CredentialSummary, CredentialUsage, DomainError, ErrorCode, SessionScope,
    Workspace, hash_token, ids::*,
};
use veilway_identity::agent::{parse_agent_public_jwk, strict_json_from_slice};

use crate::auth::generate_client_key;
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
pub struct CreateAgentRequest {
    pub name: String,
}

#[derive(Debug, Serialize)]
pub struct AgentResponse {
    pub id: String,
    pub name: String,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CreateClientKeyRequest {
    pub label: String,
    #[serde(default)]
    pub agent_id: Option<String>,
    pub scopes: Vec<SessionScope>,
    pub max_session_ttl_minutes: u32,
    pub dpop_public_jwk: serde_json::Value,
}

#[derive(Serialize)]
pub struct CreateClientKeyResponse {
    pub id: String,
    pub label: String,
    /// Plaintext key — returned ONCE. Clients must store it immediately.
    pub client_key: String,
    pub session_policy: Option<ClientKeySessionPolicy>,
    pub dpop_jkt: Option<String>,
}

#[derive(Serialize)]
pub struct ClientKeyResponse {
    pub id: String,
    pub label: String,
    pub agent_id: Option<String>,
    pub created_at: String,
    pub revoked_at: Option<String>,
    pub last_used_at: Option<String>,
    pub session_policy: Option<ClientKeySessionPolicy>,
    pub dpop_jkt: Option<String>,
}

impl From<ClientKey> for ClientKeyResponse {
    fn from(key: ClientKey) -> Self {
        let format = |t: OffsetDateTime| {
            t.format(&time::format_description::well_known::Rfc3339)
                .unwrap_or_default()
        };
        Self {
            id: key.id.to_string(),
            label: key.label,
            agent_id: key.agent_id.map(|id| id.to_string()),
            created_at: format(key.created_at),
            revoked_at: key.revoked_at.map(format),
            last_used_at: key.last_used_at.map(format),
            session_policy: key.session_policy,
            dpop_jkt: key.dpop_jkt,
        }
    }
}

#[derive(Debug, Deserialize)]
pub struct CreateCapabilityRequest {
    #[serde(default)]
    pub agent_id: Option<String>,
    pub tool_patterns: Vec<String>,
    #[serde(default)]
    pub resource_constraints: BTreeMap<String, Vec<String>>,
    #[serde(default)]
    pub rate_limit_per_minute: Option<u32>,
    #[serde(default)]
    pub approval_required: Vec<String>,
    pub ttl_minutes: i64,
}

#[derive(Debug, Serialize)]
pub struct CapabilityResponse {
    pub id: String,
    pub tool_patterns: Vec<String>,
    pub rate_limit_per_minute: Option<u32>,
    pub expires_at: String,
    pub revoked_at: Option<String>,
}

impl From<Capability> for CapabilityResponse {
    fn from(capability: Capability) -> Self {
        let format = |timestamp: OffsetDateTime| {
            timestamp
                .format(&time::format_description::well_known::Rfc3339)
                .unwrap_or_default()
        };
        Self {
            id: capability.id.to_string(),
            tool_patterns: capability.tool_patterns,
            rate_limit_per_minute: capability.rate_limit_per_minute,
            expires_at: format(capability.expires_at),
            revoked_at: capability.revoked_at.map(format),
        }
    }
}

#[derive(Serialize)]
pub struct SessionPolicyResponse {
    pub audience: String,
    pub max_session_ttl_minutes: u32,
    pub scopes: [SessionScope; 2],
}

pub async fn session_policy(State(state): State<AppState>) -> Json<SessionPolicyResponse> {
    Json(SessionPolicyResponse {
        audience: state.agent_auth.issuer_policy().audience().to_owned(),
        max_session_ttl_minutes: state.agent_auth.issuer_policy().max_ttl_minutes(),
        scopes: [SessionScope::McpAccess, SessionScope::ProxyAccess],
    })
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

pub async fn create_agent(
    State(state): State<AppState>,
    Path(slug): Path<String>,
    headers: HeaderMap,
    Json(body): Json<CreateAgentRequest>,
) -> Result<(axum::http::StatusCode, Json<AgentResponse>), ApiError> {
    let request_id = request_id_from(&headers);
    let ws = state
        .store
        .get_workspace_by_slug(&slug)
        .await
        .map_err(|e| ApiError::new(e, &request_id))?;
    let agent = Agent {
        id: AgentId::new(),
        workspace_id: ws.id,
        name: body.name,
        created_at: OffsetDateTime::now_utc(),
    };
    state
        .store
        .create_agent(&agent)
        .await
        .map_err(|e| ApiError::new(e, &request_id))?;
    Ok((
        axum::http::StatusCode::CREATED,
        Json(AgentResponse {
            id: agent.id.to_string(),
            name: agent.name,
        }),
    ))
}

pub async fn list_client_keys(
    State(state): State<AppState>,
    Path(slug): Path<String>,
    headers: HeaderMap,
) -> Result<Json<Vec<ClientKeyResponse>>, ApiError> {
    let request_id = request_id_from(&headers);
    let ws = state
        .store
        .get_workspace_by_slug(&slug)
        .await
        .map_err(|e| ApiError::new(e, &request_id))?;
    let keys = state
        .store
        .list_client_keys(ws.id)
        .await
        .map_err(|e| ApiError::new(e, &request_id))?;
    Ok(Json(
        keys.into_iter().map(ClientKeyResponse::from).collect(),
    ))
}

pub async fn create_client_key(
    State(state): State<AppState>,
    Path(slug): Path<String>,
    headers: HeaderMap,
    raw_body: Bytes,
) -> Result<(axum::http::StatusCode, Json<CreateClientKeyResponse>), ApiError> {
    let request_id = request_id_from(&headers);
    let body: CreateClientKeyRequest =
        strict_json_from_slice(&raw_body, 16 * 1024).map_err(|_| {
            ApiError::new(
                DomainError::validation("invalid client key request"),
                &request_id,
            )
        })?;
    let binding = parse_agent_public_jwk(&body.dpop_public_jwk.to_string()).map_err(|_| {
        ApiError::new(
            DomainError::validation("invalid Agent public JWK"),
            &request_id,
        )
    })?;
    let session_policy = ClientKeySessionPolicy {
        audience: state.agent_auth.issuer_policy().audience().to_owned(),
        scopes: body.scopes,
        max_session_ttl_minutes: body.max_session_ttl_minutes,
    };
    session_policy
        .validate()
        .map_err(|e| ApiError::new(e, &request_id))?;
    if session_policy.max_session_ttl_minutes > state.agent_auth.issuer_policy().max_ttl_minutes() {
        return Err(ApiError::new(
            DomainError::validation("key TTL exceeds the server session limit"),
            &request_id,
        ));
    }
    let ws = state
        .store
        .get_workspace_by_slug(&slug)
        .await
        .map_err(|e| ApiError::new(e, &request_id))?;
    let agent_id = body
        .agent_id
        .as_deref()
        .map(|s| s.parse::<AgentId>())
        .transpose()
        .map_err(|_| ApiError::new(DomainError::validation("invalid agent_id"), &request_id))?;

    let plaintext = generate_client_key();
    let key = ClientKey {
        id: ClientKeyId::new(),
        workspace_id: ws.id,
        agent_id,
        label: body.label.clone(),
        key_hash: hash_token(&plaintext),
        created_at: OffsetDateTime::now_utc(),
        revoked_at: None,
        last_used_at: None,
        session_policy: Some(session_policy),
        dpop_jkt: Some(binding.jkt().to_owned()),
    };
    state
        .store
        .create_client_key(&key)
        .await
        .map_err(|e| ApiError::new(e, &request_id))?;
    Ok((
        axum::http::StatusCode::CREATED,
        Json(CreateClientKeyResponse {
            id: key.id.to_string(),
            label: body.label,
            client_key: plaintext,
            session_policy: key.session_policy,
            dpop_jkt: key.dpop_jkt,
        }),
    ))
}

pub async fn rotate_client_key(
    State(state): State<AppState>,
    Path((slug, id)): Path<(String, String)>,
    headers: HeaderMap,
) -> Result<(axum::http::StatusCode, Json<CreateClientKeyResponse>), ApiError> {
    let request_id = request_id_from(&headers);
    let ws = state
        .store
        .get_workspace_by_slug(&slug)
        .await
        .map_err(|e| ApiError::new(e, &request_id))?;
    let id = id.parse::<ClientKeyId>().map_err(|_| {
        ApiError::new(
            DomainError::validation("invalid client key id"),
            &request_id,
        )
    })?;
    let plaintext = generate_client_key();
    let replacement = state
        .store
        .rotate_client_key(ws.id, id, ClientKeyId::new(), &hash_token(&plaintext))
        .await
        .map_err(|e| ApiError::new(e, &request_id))?;
    Ok((
        axum::http::StatusCode::CREATED,
        Json(CreateClientKeyResponse {
            id: replacement.id.to_string(),
            label: replacement.label,
            client_key: plaintext,
            session_policy: replacement.session_policy,
            dpop_jkt: replacement.dpop_jkt,
        }),
    ))
}

pub async fn revoke_client_key(
    State(state): State<AppState>,
    Path((slug, id)): Path<(String, String)>,
    headers: HeaderMap,
) -> Result<axum::http::StatusCode, ApiError> {
    let request_id = request_id_from(&headers);
    let ws = state
        .store
        .get_workspace_by_slug(&slug)
        .await
        .map_err(|e| ApiError::new(e, &request_id))?;
    let id = id.parse::<ClientKeyId>().map_err(|_| {
        ApiError::new(
            DomainError::validation("invalid client key id"),
            &request_id,
        )
    })?;
    state
        .store
        .revoke_client_key(ws.id, id)
        .await
        .map_err(|e| ApiError::new(e, &request_id))?;
    Ok(axum::http::StatusCode::NO_CONTENT)
}

pub async fn create_capability(
    State(state): State<AppState>,
    Path(slug): Path<String>,
    headers: HeaderMap,
    Json(body): Json<CreateCapabilityRequest>,
) -> Result<(axum::http::StatusCode, Json<CapabilityResponse>), ApiError> {
    let request_id = request_id_from(&headers);
    let ws = state
        .store
        .get_workspace_by_slug(&slug)
        .await
        .map_err(|e| ApiError::new(e, &request_id))?;

    if body.tool_patterns.is_empty() {
        return Err(ApiError::new(
            DomainError::validation("tool_patterns must not be empty"),
            &request_id,
        ));
    }
    if body.ttl_minutes <= 0 || body.ttl_minutes > 60 * 24 * 30 {
        return Err(ApiError::new(
            DomainError::validation("ttl_minutes must be in (0, 43200]"),
            &request_id,
        ));
    }

    let agent_id = body
        .agent_id
        .as_deref()
        .map(|s| s.parse::<AgentId>())
        .transpose()
        .map_err(|_| ApiError::new(DomainError::validation("invalid agent_id"), &request_id))?;

    let cap = Capability {
        id: CapabilityId::new(),
        workspace_id: ws.id,
        agent_id,
        tool_patterns: body.tool_patterns,
        resource_constraints: body.resource_constraints,
        rate_limit_per_minute: body.rate_limit_per_minute,
        approval_required: body.approval_required,
        expires_at: OffsetDateTime::now_utc() + time::Duration::minutes(body.ttl_minutes),
        created_at: OffsetDateTime::now_utc(),
        revoked_at: None,
    };
    state
        .store
        .create_capability(&cap)
        .await
        .map_err(|e| ApiError::new(e, &request_id))?;
    state.store.notify_connection_change();
    Ok((axum::http::StatusCode::CREATED, Json(cap.into())))
}

pub async fn revoke_session(
    State(state): State<AppState>,
    Path(session_id): Path<String>,
    headers: HeaderMap,
) -> Result<axum::http::StatusCode, ApiError> {
    let request_id = request_id_from(&headers);
    let id: SessionId = session_id
        .parse()
        .map_err(|_| ApiError::new(DomainError::validation("invalid session id"), &request_id))?;
    state
        .store
        .revoke_session(id)
        .await
        .map_err(|e| ApiError::new(e, &request_id))?;
    Ok(axum::http::StatusCode::NO_CONTENT)
}

pub async fn list_agents(
    State(state): State<AppState>,
    Path(slug): Path<String>,
    headers: HeaderMap,
) -> Result<Json<Vec<AgentResponse>>, ApiError> {
    let request_id = request_id_from(&headers);
    let ws = state
        .store
        .get_workspace_by_slug(&slug)
        .await
        .map_err(|e| ApiError::new(e, &request_id))?;
    let agents = state
        .store
        .list_agents(ws.id)
        .await
        .map_err(|e| ApiError::new(e, &request_id))?;
    Ok(Json(
        agents
            .into_iter()
            .map(|a| AgentResponse {
                id: a.id.to_string(),
                name: a.name,
            })
            .collect(),
    ))
}

pub async fn list_capabilities(
    State(state): State<AppState>,
    Path(slug): Path<String>,
    headers: HeaderMap,
) -> Result<Json<Vec<CapabilityResponse>>, ApiError> {
    let request_id = request_id_from(&headers);
    let ws = state
        .store
        .get_workspace_by_slug(&slug)
        .await
        .map_err(|e| ApiError::new(e, &request_id))?;
    let caps = state
        .store
        .list_capabilities(ws.id)
        .await
        .map_err(|e| ApiError::new(e, &request_id))?;
    Ok(Json(caps.into_iter().map(Into::into).collect()))
}

pub async fn revoke_capability(
    State(state): State<AppState>,
    Path((slug, id)): Path<(String, String)>,
    Extension(context): Extension<veilway_persistence::AdminMutationContext>,
) -> Result<axum::http::StatusCode, ApiError> {
    let request_id = &context.request_id;
    let ws = state
        .store
        .get_workspace_by_slug(&slug)
        .await
        .map_err(|error| ApiError::new(error, request_id))?;
    let id = id
        .parse::<CapabilityId>()
        .map_err(|_| ApiError::new(DomainError::validation("invalid capability id"), request_id))?;
    state
        .store
        .revoke_capability(ws.id, id, &context)
        .await
        .map_err(|error| ApiError::new(error, request_id))?;
    state.store.notify_connection_change();
    Ok(axum::http::StatusCode::NO_CONTENT)
}

pub async fn list_capability_events(
    State(state): State<AppState>,
    Path((slug, id)): Path<(String, String)>,
    Extension(context): Extension<veilway_persistence::AdminMutationContext>,
    Query(query): Query<AuditQuery>,
) -> Result<Json<Vec<veilway_persistence::AdminAuthEvent>>, ApiError> {
    let request_id = &context.request_id;
    let ws = state
        .store
        .get_workspace_by_slug(&slug)
        .await
        .map_err(|error| ApiError::new(error, request_id))?;
    let id = id
        .parse::<CapabilityId>()
        .map_err(|_| ApiError::new(DomainError::validation("invalid capability id"), request_id))?;
    state
        .store
        .list_capability_events(ws.id, id, query.limit)
        .await
        .map(Json)
        .map_err(|error| ApiError::new(error, request_id))
}

// ---------------------------------------------------------------------------
// Proxy rules
// ---------------------------------------------------------------------------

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

fn validate_target_name(name: &str) -> Result<(), DomainError> {
    let trimmed = name.trim();
    if trimmed.is_empty() || trimmed.chars().count() > 64 {
        return Err(DomainError::validation("name must be 1-64 characters"));
    }
    if trimmed.contains(['\0', '\r', '\n', '\t', '/']) {
        return Err(DomainError::validation(
            "name cannot contain control characters or '/'",
        ));
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// SSH targets (deploy.image.pull)
// ---------------------------------------------------------------------------

#[derive(Debug, Deserialize)]
pub struct CreateSshTargetRequest {
    pub name: String,
    #[serde(default)]
    pub description: Option<String>,
    pub host: String,
    #[serde(default = "default_ssh_port")]
    pub port: u16,
    pub user: String,
    pub credential_ref: String,
    #[serde(default)]
    pub authentication: veilway_domain::SshAuthentication,
    #[serde(default)]
    pub host_key_sha256: String,
    #[serde(default)]
    pub managed: bool,
    #[serde(default)]
    pub connection_route: veilway_domain::ConnectionRoute,
    #[serde(default)]
    pub image_repo_allowlist: Vec<String>,
}

fn default_ssh_port() -> u16 {
    22
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UpdateSshConnectionRequest {
    pub host_key_sha256: String,
    #[serde(default)]
    pub connection_route: veilway_domain::ConnectionRoute,
    #[serde(default)]
    pub authentication: Option<veilway_domain::SshAuthentication>,
    #[serde(default)]
    pub credential_ref: Option<String>,
}

pub async fn update_ssh_connection(
    State(state): State<AppState>,
    actor: Option<Extension<crate::workspace_sharing::HumanActor>>,
    Path((slug, name)): Path<(String, String)>,
    headers: HeaderMap,
    Json(body): Json<UpdateSshConnectionRequest>,
) -> Result<Json<SshTargetResponse>, ApiError> {
    let request_id = request_id_from(&headers);
    let ws = state
        .store
        .get_workspace_by_slug(&slug)
        .await
        .map_err(|e| ApiError::new(e, &request_id))?;
    state
        .store
        .update_ssh_connection(
            ws.id,
            &name,
            &body.host_key_sha256,
            &body.connection_route,
            body.authentication,
            body.credential_ref.as_deref(),
        )
        .await
        .map_err(|e| ApiError::new(e, &request_id))?;
    let target = state
        .store
        .get_ssh_target(ws.id, &name)
        .await
        .map_err(|e| ApiError::new(e, &request_id))?
        .ok_or_else(|| {
            ApiError::new(DomainError::not_found("ssh target not found"), &request_id)
        })?;
    // Connection-target changes are security-relevant. Record the resource id
    // in addition to the generic management.authorized event.
    let event = veilway_persistence::AdminAuthEvent {
        id: uuid::Uuid::now_v7().to_string(),
        issuer: Some(
            actor
                .as_ref()
                .map_or("veilway:bootstrap", |_| "veilway:local")
                .into(),
        ),
        subject: Some(
            actor
                .as_ref()
                .map_or_else(|| "bootstrap".to_string(), |value| value.0.0.to_string()),
        ),
        session_id: None,
        action: "application.connection_changed".to_string(),
        outcome: "success".to_string(),
        method: Some("PUT".to_string()),
        route: Some(format!(
            "/api/v1/workspaces/{{slug}}/ssh-targets/{}/connection",
            target.id
        )),
        request_id: uuid::Uuid::now_v7().to_string(),
        occurred_at: time::OffsetDateTime::now_utc().unix_timestamp(),
        workspace_id: Some(ws.id),
        capability_id: None,
    };
    state
        .store
        .append_admin_auth_event(&event)
        .await
        .map_err(|e| ApiError::new(e, &request_id))?;
    Ok(Json(ssh_target_response(&target)))
}

#[derive(Debug, Serialize)]
pub struct SshTargetResponse {
    pub id: String,
    pub name: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    pub host: String,
    pub port: u16,
    pub user: String,
    pub credential_ref: String,
    pub authentication: veilway_domain::SshAuthentication,
    pub host_key_sha256: String,
    pub connection_route: veilway_domain::ConnectionRoute,
    pub image_repo_allowlist: Vec<String>,
}

pub(crate) fn ssh_target_response(t: &veilway_domain::SshTarget) -> SshTargetResponse {
    SshTargetResponse {
        id: t.id.to_string(),
        name: t.name.clone(),
        description: t.description.clone(),
        host: t.host.clone(),
        port: t.port,
        user: t.user.clone(),
        credential_ref: t.credential_ref.clone(),
        authentication: t.authentication,
        host_key_sha256: t.host_key_sha256.clone(),
        connection_route: t.connection_route.clone(),
        image_repo_allowlist: t.image_repo_allowlist.clone(),
    }
}

pub async fn create_ssh_target(
    State(state): State<AppState>,
    actor: Option<Extension<crate::workspace_sharing::HumanActor>>,
    Path(slug): Path<String>,
    headers: HeaderMap,
    Json(body): Json<CreateSshTargetRequest>,
) -> Result<(axum::http::StatusCode, Json<SshTargetResponse>), ApiError> {
    let request_id = request_id_from(&headers);
    let ws = state
        .store
        .get_workspace_by_slug(&slug)
        .await
        .map_err(|e| ApiError::new(e, &request_id))?;

    validate_target_name(&body.name).map_err(|e| ApiError::new(e, &request_id))?;
    veilway_domain::NetworkEndpoint {
        host: body.host.clone(),
        port: body.port,
    }
    .validate()
    .map_err(|e| ApiError::new(e, &request_id))?;
    veilway_domain::validate_ssh_user(&body.user).map_err(|e| ApiError::new(e, &request_id))?;
    veilway_domain::validate_credential_reference(&body.credential_ref)
        .map_err(|e| ApiError::new(e, &request_id))?;
    if !body.host_key_sha256.is_empty() {
        veilway_domain::validate_host_key_pin(&body.host_key_sha256)
            .map_err(|e| ApiError::new(e, &request_id))?;
    }
    body.connection_route
        .validate()
        .map_err(|e| ApiError::new(e, &request_id))?;
    if body.host.is_empty() || body.host.contains([' ', '/', '\t']) || body.host.len() > 253 {
        return Err(ApiError::new(
            DomainError::validation("host must be a hostname or IP"),
            &request_id,
        ));
    }
    if body.user.is_empty() || body.user.len() > 64 {
        return Err(ApiError::new(
            DomainError::validation("user must be 1-64 chars"),
            &request_id,
        ));
    }
    for prefix in &body.image_repo_allowlist {
        if prefix.contains(' ') || prefix.is_empty() {
            return Err(ApiError::new(
                DomainError::validation(
                    "image_repo_allowlist prefixes must be non-empty, no spaces",
                ),
                &request_id,
            ));
        }
    }

    let target = veilway_domain::SshTarget {
        id: ConnectorId::new(),
        workspace_id: ws.id,
        name: body.name,
        description: body
            .description
            .map(|d| d.trim().to_string())
            .filter(|d| !d.is_empty()),
        host: body.host,
        port: body.port,
        user: body.user,
        credential_ref: body.credential_ref,
        authentication: body.authentication,
        host_key_sha256: body.host_key_sha256,
        connection_route: body.connection_route,
        image_repo_allowlist: body.image_repo_allowlist,
        created_at: OffsetDateTime::now_utc(),
    };
    if let Some(Extension(actor)) = actor {
        state.store.create_owned_ssh_draft(&target, actor.0).await
    } else if body.managed {
        state.store.create_ssh_draft(&target).await
    } else {
        state.store.create_ssh_target(&target).await
    }
    .map_err(|e| ApiError::new(e, &request_id))?;

    Ok((
        axum::http::StatusCode::CREATED,
        Json(ssh_target_response(&target)),
    ))
}

pub async fn list_ssh_targets(
    State(state): State<AppState>,
    Path(slug): Path<String>,
    headers: HeaderMap,
) -> Result<Json<Vec<SshTargetResponse>>, ApiError> {
    let request_id = request_id_from(&headers);
    let ws = state
        .store
        .get_workspace_by_slug(&slug)
        .await
        .map_err(|e| ApiError::new(e, &request_id))?;
    let targets = state
        .store
        .list_ssh_targets(ws.id)
        .await
        .map_err(|e| ApiError::new(e, &request_id))?;
    Ok(Json(targets.iter().map(ssh_target_response).collect()))
}

pub async fn get_ssh_target(
    State(state): State<AppState>,
    Path((slug, name)): Path<(String, String)>,
    headers: HeaderMap,
) -> Result<Json<SshTargetResponse>, ApiError> {
    let request_id = request_id_from(&headers);
    let ws = state
        .store
        .get_workspace_by_slug(&slug)
        .await
        .map_err(|e| ApiError::new(e, &request_id))?;
    let target = state
        .store
        .get_ssh_target(ws.id, &name)
        .await
        .map_err(|e| ApiError::new(e, &request_id))?
        .ok_or_else(|| {
            ApiError::new(DomainError::not_found("ssh target not found"), &request_id)
        })?;
    Ok(Json(ssh_target_response(&target)))
}

pub async fn delete_ssh_target(
    State(state): State<AppState>,
    Path((slug, name)): Path<(String, String)>,
    headers: HeaderMap,
) -> Result<axum::http::StatusCode, ApiError> {
    let request_id = request_id_from(&headers);
    let ws = state
        .store
        .get_workspace_by_slug(&slug)
        .await
        .map_err(|e| ApiError::new(e, &request_id))?;
    state
        .store
        .delete_ssh_target(ws.id, &name)
        .await
        .map_err(|e| ApiError::new(e, &request_id))?;
    Ok(axum::http::StatusCode::NO_CONTENT)
}

#[derive(Debug, Deserialize)]
pub struct UpdateSshTargetRequest {
    #[serde(default)]
    pub expected_version: Option<i64>,
    #[serde(default)]
    pub name: Option<String>,
    #[serde(default)]
    pub description: Option<String>,
    #[serde(default)]
    pub host: Option<String>,
    #[serde(default)]
    pub port: Option<u16>,
    #[serde(default)]
    pub user: Option<String>,
    #[serde(default)]
    pub credential_ref: Option<String>,
    #[serde(default)]
    pub authentication: Option<veilway_domain::SshAuthentication>,
    #[serde(default)]
    pub host_key_sha256: Option<String>,
    #[serde(default)]
    pub connection_route: Option<veilway_domain::ConnectionRoute>,
    #[serde(default)]
    pub image_repo_allowlist: Option<Vec<String>>,
}

pub async fn update_ssh_target(
    State(state): State<AppState>,
    Path((slug, name)): Path<(String, String)>,
    headers: HeaderMap,
    actor: Option<Extension<crate::workspace_sharing::HumanActor>>,
    Json(body): Json<UpdateSshTargetRequest>,
) -> Result<Json<SshTargetResponse>, ApiError> {
    let request_id = request_id_from(&headers);
    let ws = state
        .store
        .get_workspace_by_slug(&slug)
        .await
        .map_err(|e| ApiError::new(e, &request_id))?;

    let existing = state
        .store
        .get_ssh_target(ws.id, &name)
        .await
        .map_err(|e| ApiError::new(e, &request_id))?
        .ok_or_else(|| {
            ApiError::new(DomainError::not_found("ssh target not found"), &request_id)
        })?;

    let new_name = match body.name {
        Some(ref n) => {
            validate_target_name(n).map_err(|e| ApiError::new(e, &request_id))?;
            n.clone()
        }
        None => existing.name.clone(),
    };

    let address_changed = body
        .host
        .as_ref()
        .is_some_and(|host| host != &existing.host)
        || body.port.is_some_and(|port| port != existing.port);
    let pin = body.host_key_sha256.unwrap_or_else(|| {
        if address_changed {
            String::new()
        } else {
            existing.host_key_sha256.clone()
        }
    });

    let updated = veilway_domain::SshTarget {
        id: existing.id,
        workspace_id: ws.id,
        name: new_name,
        description: body
            .description
            .map(|d| d.trim().to_string())
            .filter(|d| !d.is_empty())
            .or(existing.description),
        host: body.host.unwrap_or(existing.host),
        port: body.port.unwrap_or(existing.port),
        user: body.user.unwrap_or(existing.user),
        credential_ref: body.credential_ref.unwrap_or(existing.credential_ref),
        authentication: body.authentication.unwrap_or(existing.authentication),
        host_key_sha256: pin,
        connection_route: body.connection_route.unwrap_or(existing.connection_route),
        image_repo_allowlist: body
            .image_repo_allowlist
            .unwrap_or(existing.image_repo_allowlist),
        created_at: existing.created_at,
    };

    let updated = if let Some(Extension(actor)) = actor {
        state
            .store
            .update_user_ssh_target(ws.id, &name, &updated, body.expected_version, actor.0)
            .await
            .map_err(|e| ApiError::new(e, &request_id))?
    } else {
        state
            .store
            .update_ssh_target_checked(ws.id, &name, &updated, body.expected_version)
            .await
            .map_err(|e| ApiError::new(e, &request_id))?;
        updated
    };

    Ok(Json(ssh_target_response(&updated)))
}

// ---------------------------------------------------------------------------
// ACR / registry credentials
// ---------------------------------------------------------------------------

#[derive(Debug, Deserialize)]
pub struct CreateAcrCredentialRequest {
    pub name: String,
    pub registry: String,
    pub credential_ref: String,
}

#[derive(Debug, Serialize)]
pub struct AcrCredentialResponse {
    pub id: String,
    pub name: String,
    pub registry: String,
    pub credential_ref: String,
}

fn acr_credential_response(c: &veilway_domain::AcrCredential) -> AcrCredentialResponse {
    AcrCredentialResponse {
        id: c.id.to_string(),
        name: c.name.clone(),
        registry: c.registry.clone(),
        credential_ref: c.credential_ref.clone(),
    }
}

pub async fn create_acr_credential(
    State(state): State<AppState>,
    Path(slug): Path<String>,
    headers: HeaderMap,
    Json(body): Json<CreateAcrCredentialRequest>,
) -> Result<(axum::http::StatusCode, Json<AcrCredentialResponse>), ApiError> {
    let request_id = request_id_from(&headers);
    let ws = state
        .store
        .get_workspace_by_slug(&slug)
        .await
        .map_err(|e| ApiError::new(e, &request_id))?;

    validate_slug(&body.name).map_err(|e| ApiError::new(e, &request_id))?;
    // Registry authorities may include a private registry's TCP port. Do not
    // accept URLs, userinfo or arbitrary text in this shell-bound identifier.
    let invalid_registry = || {
        ApiError::new(
            DomainError::validation(
                "registry requires a hostname or IPv4 address with an optional nonzero port; no URL, userinfo or path",
            ),
            &request_id,
        )
    };
    let (host, port) = if let Some((host, port)) = body.registry.split_once(':') {
        if port.is_empty() || !port.bytes().all(|byte| byte.is_ascii_digit()) {
            return Err(invalid_registry());
        }
        (host, port.parse::<u16>().map_err(|_| invalid_registry())?)
    } else {
        (body.registry.as_str(), 443)
    };
    veilway_domain::NetworkEndpoint {
        host: host.to_owned(),
        port,
    }
    .validate()
    .map_err(|_| invalid_registry())?;

    let cred = veilway_domain::AcrCredential {
        id: ConnectorId::new(),
        workspace_id: ws.id,
        name: body.name,
        registry: body.registry,
        credential_ref: body.credential_ref,
        created_at: OffsetDateTime::now_utc(),
    };
    state
        .store
        .create_acr_credential(&cred)
        .await
        .map_err(|e| ApiError::new(e, &request_id))?;
    Ok((
        axum::http::StatusCode::CREATED,
        Json(acr_credential_response(&cred)),
    ))
}

pub async fn list_acr_credentials(
    State(state): State<AppState>,
    Path(slug): Path<String>,
    headers: HeaderMap,
) -> Result<Json<Vec<AcrCredentialResponse>>, ApiError> {
    let request_id = request_id_from(&headers);
    let ws = state
        .store
        .get_workspace_by_slug(&slug)
        .await
        .map_err(|e| ApiError::new(e, &request_id))?;
    let creds = state
        .store
        .list_acr_credentials(ws.id)
        .await
        .map_err(|e| ApiError::new(e, &request_id))?;
    Ok(Json(creds.iter().map(acr_credential_response).collect()))
}

// ---------------------------------------------------------------------------
// Credential DTOs and Handlers
// ---------------------------------------------------------------------------

#[derive(Debug, Deserialize)]
pub struct CreateCredentialRequest {
    pub name: String,
    pub kind: CredentialKind,
    #[serde(default)]
    pub description: Option<String>,
    pub data: serde_json::Value,
}

#[derive(Debug, Deserialize)]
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
        .filter(|summary| summary.bound_application_id.is_none())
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
        .filter(|summary| summary.bound_application_id.is_none())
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
    // Local sessions always carry a user id; bootstrap/OIDC identities are
    // platform administrators without a workspace membership row.
    let actor = context.subject.parse::<UserId>().ok();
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

pub async fn reveal_credential(
    State(state): State<AppState>,
    Path((slug, id)): Path<(String, String)>,
    headers: HeaderMap,
) -> Result<Json<CredentialData>, ApiError> {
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

    // V1 does not expose stored credential material to any browser or Agent.
    // Rotation is the supported recovery path; it keeps the reference and
    // updates every dependent application on its next authentication.
    let exists = state
        .store
        .get_credential_summary(ws.id, cred_id)
        .await
        .map_err(|e| ApiError::new(e, &request_id))?
        .filter(|summary| summary.bound_application_id.is_none());
    exists.ok_or_else(|| {
        ApiError::new(DomainError::not_found("credential not found"), &request_id)
    })?;
    Err(ApiError::new(
        DomainError::capability_denied(
            "Saved credential material cannot be read or exported; rotate it instead",
        ),
        &request_id,
    ))
}
