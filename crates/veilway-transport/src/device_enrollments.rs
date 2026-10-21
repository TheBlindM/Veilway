//! Public device pairing and authenticated browser approval.
use crate::{
    AppState,
    agent_auth::{AgentAuthError, proof_header, resource_token},
    error::{ApiError, request_id_from},
};
use axum::{
    Json,
    body::Bytes,
    extract::{OriginalUri, Path, State},
    http::{HeaderMap, Method, StatusCode, Version},
};
use serde::Deserialize;
use serde_json::{Value, json};
use veilway_domain::*;
use veilway_identity::agent::{
    DpopRequestTarget, DpopVerifier, parse_agent_public_jwk, strict_json_from_slice,
};
use veilway_persistence::device_enrollments::StartEnrollment;

fn private_code() -> String {
    format!(
        "vwd_{}{}",
        uuid::Uuid::new_v4().simple(),
        uuid::Uuid::new_v4().simple()
    )
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct StartInput {
    workspace: String,
    registration_id: String,
    device_name: String,
    client_name: String,
    public_key_jwk: Value,
    device_code: Option<String>,
    user_id: Option<UserId>,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PollInput {
    enrollment_id: String,
}

pub async fn start(
    State(state): State<AppState>,
    OriginalUri(uri): OriginalUri,
    method: Method,
    version: Version,
    headers: HeaderMap,
    raw: Bytes,
) -> Result<(StatusCode, Json<Value>), AgentAuthError> {
    let request_id = request_id_from(&headers);
    let fail = |e| AgentAuthError::bootstrap(e, &request_id);
    let input: StartInput = strict_json_from_slice(&raw, 8192)
        .map_err(|_| fail(DomainError::validation("Invalid device pairing request")))?;
    let target = state
        .agent_auth
        .request_target(&headers, &uri, version)
        .map_err(fail)?;
    let proof = DpopVerifier::verify_bootstrap(
        proof_header(&headers).map_err(fail)?,
        &DpopRequestTarget {
            method: method.as_str(),
            htu: &target,
        },
    )
    .map_err(fail)?;
    let public = parse_agent_public_jwk(&input.public_key_jwk.to_string()).map_err(fail)?;
    if public.jkt() != proof.jkt {
        return Err(fail(DomainError::auth_required(
            "Device public key does not match its possession proof",
        )));
    }
    if matches!(state.admin_auth, crate::admin_auth::AdminAuth::Local(_)) && input.user_id.is_none()
    {
        return Err(fail(DomainError::validation(
            "Copy the Agent configuration for your signed-in account from the console",
        )));
    }
    let workspace = state
        .store
        .get_workspace_by_slug(&input.workspace)
        .await
        .map_err(|_| {
            fail(DomainError::auth_required(
                "Device pairing is unavailable for this workspace",
            ))
        })?;
    let code = input.device_code.unwrap_or_else(private_code);
    if code.len() != 68
        || !code.starts_with("vwd_")
        || !code[4..].bytes().all(|b| b.is_ascii_hexdigit())
    {
        return Err(fail(DomainError::validation("Invalid device credential")));
    }
    let result = state
        .store
        .start_device_enrollment(
            StartEnrollment {
                workspace,
                registration_id: input.registration_id,
                device_name: input.device_name,
                client_name: input.client_name,
                public_key_jwk: public.public_jwk(),
                device_code_hash: hash_token(&code),
                requested_user_id: input.user_id,
            },
            &proof,
            state.agent_auth.replay_policy(),
        )
        .await
        .map_err(fail)?;
    match result {
        DpopOutcome::UseNonce(n) => Err(AgentAuthError::nonce(n, false, &request_id)),
        DpopOutcome::Granted(e) => {
            let user_code = state
                .store
                .enrollment_user_code(e.workspace_id, &e.registration_id, &e.jkt)
                .map_err(fail)?;
            Ok((
                StatusCode::CREATED,
                Json(
                    json!({"enrollment_id":e.id,"verification_uri":format!("{}/device",state.agent_auth.public_origin()),
                "user_code":user_code,"device_code":code,"expires_in":e.expires_at-time::OffsetDateTime::now_utc().unix_timestamp(),"interval":5}),
                ),
            ))
        }
    }
}
pub async fn poll(
    State(state): State<AppState>,
    OriginalUri(uri): OriginalUri,
    method: Method,
    version: Version,
    headers: HeaderMap,
    raw: Bytes,
) -> Result<Json<Value>, AgentAuthError> {
    let request_id = request_id_from(&headers);
    let fail = |e| AgentAuthError::resource(e, &request_id);
    let input: PollInput = strict_json_from_slice(&raw, 1024)
        .map_err(|_| fail(DomainError::validation("Invalid device poll request")))?;
    let code = resource_token(&headers).map_err(fail)?;
    if !code.starts_with("vwd_") || code.len() != 68 {
        return Err(fail(DomainError::auth_required(
            "Invalid device credential",
        )));
    }
    let target = state
        .agent_auth
        .request_target(&headers, &uri, version)
        .map_err(fail)?;
    let proof = DpopVerifier::verify_enrollment(
        proof_header(&headers).map_err(fail)?,
        &DpopRequestTarget {
            method: method.as_str(),
            htu: &target,
        },
        code,
    )
    .map_err(fail)?;
    if let Some(actor) = state
        .store
        .device_enrollment_approver(&input.enrollment_id, &hash_token(code), &proof.jkt)
        .await
        .map_err(fail)?
        && !state.admin_auth.allows_device_approver(&actor)
    {
        return Err(fail(DomainError::auth_required(
            "Device approver is no longer authorized",
        )));
    }
    match state
        .store
        .poll_device_enrollment(
            &input.enrollment_id,
            &hash_token(code),
            &proof,
            state.agent_auth.replay_policy(),
            &ClientKeySessionPolicy {
                audience: state.agent_auth.issuer_policy().audience().into(),
                scopes: vec![SessionScope::McpAccess],
                max_session_ttl_minutes: 5.min(state.agent_auth.issuer_policy().max_ttl_minutes()),
            },
        )
        .await
        .map_err(fail)?
    {
        DpopOutcome::UseNonce(n) => Err(AgentAuthError::nonce(n, true, &request_id)),
        DpopOutcome::Granted(v) => Ok(Json(v)),
    }
}
pub async fn list(
    State(state): State<AppState>,
    Path(slug): Path<String>,
    headers: HeaderMap,
) -> Result<Json<Vec<Installation>>, ApiError> {
    let fail = |e| ApiError::new(e, request_id_from(&headers));
    let ws = state
        .store
        .get_workspace_by_slug(&slug)
        .await
        .map_err(fail)?;
    Ok(Json(
        state.store.list_installations(ws.id).await.map_err(fail)?,
    ))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LookupInput {
    user_code: String,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ApproveInput {
    expected_version: i64,
    application_ids: Vec<ConnectorId>,
    ttl_days: Option<u32>,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RejectInput {
    expected_version: i64,
}

pub async fn lookup(
    State(state): State<AppState>,
    axum::Extension(actor): axum::Extension<veilway_persistence::AdminMutationContext>,
    headers: HeaderMap,
    Json(input): Json<LookupInput>,
) -> Result<Json<Value>, ApiError> {
    let fail = |e| ApiError::new(e, request_id_from(&headers));
    if input.user_code.len() > 32 {
        return Err(fail(DomainError::validation("Invalid pairing code")));
    }
    let enrollment = state
        .store
        .lookup_device_enrollment(&input.user_code, &actor)
        .await
        .map_err(fail)?;
    let mut value = serde_json::to_value(&enrollment).map_err(|_| fail(DomainError::internal()))?;
    if actor.issuer == "veilway:local" {
        let user = actor
            .subject
            .parse::<UserId>()
            .map_err(|_| fail(DomainError::internal()))?;
        let role = state
            .store
            .require_workspace_role(enrollment.workspace_id, user, WorkspaceRole::Viewer)
            .await
            .map_err(fail)?;
        value["reviewer_role"] =
            serde_json::to_value(role).map_err(|_| fail(DomainError::internal()))?;
    }
    Ok(Json(value))
}
pub async fn approve(
    State(state): State<AppState>,
    Path(id): Path<String>,
    axum::Extension(actor): axum::Extension<veilway_persistence::AdminMutationContext>,
    headers: HeaderMap,
    Json(input): Json<ApproveInput>,
) -> Result<Json<DeviceEnrollment>, ApiError> {
    let fail = |e| ApiError::new(e, request_id_from(&headers));
    Ok(Json(
        state
            .store
            .decide_device_enrollment(
                &id,
                input.expected_version,
                Some(input.application_ids),
                input.ttl_days,
                &actor,
            )
            .await
            .map_err(fail)?,
    ))
}
pub async fn reject(
    State(state): State<AppState>,
    Path(id): Path<String>,
    axum::Extension(actor): axum::Extension<veilway_persistence::AdminMutationContext>,
    headers: HeaderMap,
    Json(input): Json<RejectInput>,
) -> Result<Json<DeviceEnrollment>, ApiError> {
    let fail = |e| ApiError::new(e, request_id_from(&headers));
    Ok(Json(
        state
            .store
            .decide_device_enrollment(&id, input.expected_version, None, None, &actor)
            .await
            .map_err(fail)?,
    ))
}
pub async fn revoke(
    State(state): State<AppState>,
    Path((slug, id)): Path<(String, AgentId)>,
    axum::Extension(actor): axum::Extension<veilway_persistence::AdminMutationContext>,
    headers: HeaderMap,
) -> Result<Json<Installation>, ApiError> {
    let fail = |e| ApiError::new(e, request_id_from(&headers));
    let ws = state
        .store
        .get_workspace_by_slug(&slug)
        .await
        .map_err(fail)?;
    Ok(Json(
        state
            .store
            .revoke_installation(ws.id, id, &actor)
            .await
            .map_err(fail)?,
    ))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct TokenInput {
    installation_id: AgentId,
    user_id: Option<UserId>,
    #[serde(default = "default_client")]
    client_type: String,
    runtime_session_id: Option<String>,
    run_id: Option<String>,
}
fn default_client() -> String {
    "mcp".into()
}
pub async fn token(
    State(state): State<AppState>,
    OriginalUri(uri): OriginalUri,
    method: Method,
    version: Version,
    headers: HeaderMap,
    raw: Bytes,
) -> Result<(StatusCode, Json<Value>), AgentAuthError> {
    let request_id = request_id_from(&headers);
    let fail = |e| AgentAuthError::bootstrap(e, &request_id);
    let input: TokenInput = strict_json_from_slice(&raw, 4096)
        .map_err(|_| fail(DomainError::validation("Invalid device token request")))?;
    let target = state
        .agent_auth
        .request_target(&headers, &uri, version)
        .map_err(fail)?;
    let proof = DpopVerifier::verify_bootstrap(
        proof_header(&headers).map_err(fail)?,
        &DpopRequestTarget {
            method: method.as_str(),
            htu: &target,
        },
    )
    .map_err(fail)?;
    let record = state
        .store
        .get_installation(input.installation_id)
        .await
        .map_err(|_| fail(DomainError::auth_required("Device authentication required")))?;
    if matches!(state.admin_auth, crate::admin_auth::AdminAuth::Local(_))
        && (input.user_id.is_none() || input.user_id != record.installation.owner_user_id)
    {
        return Err(fail(DomainError::capability_denied(
            "Use the Agent configuration exported for this device's account",
        )));
    }
    if record.installation.jkt != proof.jkt {
        return Err(fail(DomainError::auth_required(
            "Device authentication required",
        )));
    }
    if !state
        .admin_auth
        .allows_device_approver(&record.installation.approved_by)
    {
        return Err(fail(DomainError::auth_required(
            "Device approver is no longer authorized",
        )));
    }
    let runtime_id = input
        .runtime_session_id
        .unwrap_or_else(|| uuid::Uuid::new_v4().to_string());
    let request = JwtSessionIssueRequest {
        id: SessionId::new(),
        agent_id: input.installation_id,
        workspace_id: record.installation.workspace_id,
        run_id: input.run_id,
        audience: state.agent_auth.issuer_policy().audience().into(),
        scopes: vec![SessionScope::McpAccess],
        ttl_minutes: Some(5.min(i64::from(
            state.agent_auth.issuer_policy().max_ttl_minutes(),
        ))),
        runtime: Some(DeviceRuntimeRequest {
            id: runtime_id.clone(),
            client_type: input.client_type,
        }),
    };
    let grant = match state
        .store
        .issue_dpop_session(
            record.key_id,
            &request,
            state.agent_auth.issuer_policy(),
            &proof,
            state.agent_auth.replay_policy(),
        )
        .await
        .map_err(fail)?
    {
        DpopOutcome::UseNonce(n) => return Err(AgentAuthError::nonce(n, false, &request_id)),
        DpopOutcome::Granted(grant) => grant,
    };
    let jwt = match state.agent_auth.tokens().sign(&grant.claims) {
        Ok(jwt) => jwt,
        Err(_) => {
            let _ = state.store.revoke_session(grant.claims.jti).await;
            return Err(fail(DomainError::internal()));
        }
    };
    let expires = time::OffsetDateTime::from_unix_timestamp(grant.claims.exp)
        .map_err(|_| fail(DomainError::internal()))?
        .format(&time::format_description::well_known::Rfc3339)
        .map_err(|_| fail(DomainError::internal()))?;
    Ok((
        StatusCode::CREATED,
        Json(
            json!({"installation_id":input.installation_id,"runtime_session_id":runtime_id,"session_id":grant.claims.jti,"session_token":jwt,
        "expires_at":expires,"expires_in":grant.claims.exp-grant.claims.iat,"token_type":"DPoP","audience":grant.claims.aud,"scopes":["mcp:access"]}),
        ),
    ))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ApplicationsInput {
    expected_version: i64,
    application_ids: Vec<ConnectorId>,
}
pub async fn update_applications(
    State(state): State<AppState>,
    Path((slug, id)): Path<(String, AgentId)>,
    axum::Extension(actor): axum::Extension<veilway_persistence::AdminMutationContext>,
    headers: HeaderMap,
    Json(input): Json<ApplicationsInput>,
) -> Result<Json<Installation>, ApiError> {
    let fail = |e| ApiError::new(e, request_id_from(&headers));
    let ws = state
        .store
        .get_workspace_by_slug(&slug)
        .await
        .map_err(fail)?;
    Ok(Json(
        state
            .store
            .update_installation_applications(
                ws.id,
                id,
                input.expected_version,
                input.application_ids,
                &actor,
            )
            .await
            .map_err(fail)?,
    ))
}
pub async fn sessions(
    State(state): State<AppState>,
    Path((slug, id)): Path<(String, AgentId)>,
    headers: HeaderMap,
) -> Result<Json<Vec<Value>>, ApiError> {
    let fail = |e| ApiError::new(e, request_id_from(&headers));
    let ws = state
        .store
        .get_workspace_by_slug(&slug)
        .await
        .map_err(fail)?;
    Ok(Json(
        state
            .store
            .list_installation_sessions(ws.id, id)
            .await
            .map_err(fail)?,
    ))
}
pub async fn end_runtime(
    State(state): State<AppState>,
    Path(id): Path<String>,
    auth: crate::auth::McpSessionAuth,
    headers: HeaderMap,
) -> Result<StatusCode, ApiError> {
    state
        .store
        .end_runtime_session(&id, &auth.0)
        .await
        .map_err(|e| ApiError::new(e, request_id_from(&headers)))?;
    Ok(StatusCode::NO_CONTENT)
}
