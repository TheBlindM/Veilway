//! Application directory and policy management. No enrollment or installation codes.
use crate::{
    AppState,
    error::{ApiError, request_id_from},
    native_connection, native_routing,
};
use axum::{
    Extension, Json,
    extract::{Path, State},
    http::{HeaderMap, StatusCode},
};
use futures_util::{StreamExt, stream};
use serde::{Deserialize, Serialize};
use std::{
    collections::{BTreeMap, BTreeSet},
    time::{Duration, Instant},
};
use tokio::sync::Semaphore;
use veilway_domain::*;
use veilway_persistence::AdminMutationContext;

pub async fn list(
    State(state): State<AppState>,
    Path(slug): Path<String>,
    headers: HeaderMap,
) -> Result<Json<Vec<ApplicationSummary>>, ApiError> {
    let fail = |error| ApiError::new(error, request_id_from(&headers));
    let ws = state
        .store
        .get_workspace_by_slug(&slug)
        .await
        .map_err(fail)?;
    Ok(Json(
        state.store.list_applications(ws.id).await.map_err(fail)?,
    ))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ApplicationLatencyRequest {
    ids: BTreeSet<ConnectorId>,
}

static LATENCY_PROBES: Semaphore = Semaphore::const_new(32);

/// Measure the gateway's TCP connection through the saved route. This does not
/// authenticate to the target or write the application connection check state.
pub async fn measure_latencies(
    State(state): State<AppState>,
    Path(slug): Path<String>,
    headers: HeaderMap,
    Json(body): Json<ApplicationLatencyRequest>,
) -> Result<Json<BTreeMap<ConnectorId, Option<u64>>>, ApiError> {
    let fail = |error| ApiError::new(error, request_id_from(&headers));
    if body.ids.len() > 32 {
        return Err(fail(DomainError::validation(
            "At most 32 applications per latency request",
        )));
    }
    let workspace = state
        .store
        .get_workspace_by_slug(&slug)
        .await
        .map_err(fail)?;
    let dialer = native_routing::dialer(&state, workspace.id)
        .await
        .map_err(fail)?;
    let mut targets = Vec::new();
    for id in body.ids {
        let Some(app) = state
            .store
            .get_application(workspace.id, id)
            .await
            .map_err(fail)?
        else {
            continue;
        };
        if app.workspace_id != workspace.id
            || !app.policy.enabled
            || !matches!(
                app.connection_state,
                ApplicationConnectionState::Connected { .. }
            )
            || !app.connection_state.permits_execution(app.config_version)
        {
            continue;
        }
        if native_connection::matches(&app) {
            if native_connection::require_personal_scope(&app, &workspace).is_err() {
                continue;
            }
            if let (Some(binding), Ok(route)) = (
                app.network_bindings.get("database"),
                native_routing::route(&app),
            ) {
                targets.push((
                    id,
                    NetworkEndpoint {
                        host: binding.host.clone(),
                        port: binding.port,
                    },
                    route,
                ));
            }
        } else if app.legacy_kind.as_deref() == Some("ssh")
            && let Some(target) = state
                .store
                .get_ssh_target_by_id(workspace.id, id)
                .await
                .map_err(fail)?
            && state
                .store
                .ssh_console_state(&target)
                .await
                .map_err(fail)?
                .check_status
                == "passed"
        {
            targets.push((
                id,
                NetworkEndpoint {
                    host: target.host,
                    port: target.port,
                },
                target.connection_route,
            ));
        }
    }
    let results = stream::iter(targets)
        .map(|(id, endpoint, route)| {
            let dialer = &dialer;
            async move {
                let _permit = LATENCY_PROBES.try_acquire().ok()?;
                let started = Instant::now();
                let latency =
                    tokio::time::timeout(Duration::from_secs(5), dialer.connect(&endpoint, &route))
                        .await
                        .ok()
                        .and_then(Result::ok)
                        .map(|_| started.elapsed().as_millis() as u64);
                Some((id, latency))
            }
        })
        .buffer_unordered(8)
        .filter_map(std::future::ready)
        .collect()
        .await;
    Ok(Json(results))
}

pub async fn set_policy(
    State(state): State<AppState>,
    Path((slug, id)): Path<(String, ConnectorId)>,
    Extension(context): Extension<AdminMutationContext>,
    headers: HeaderMap,
    Json(policy): Json<ApplicationPolicy>,
) -> Result<StatusCode, ApiError> {
    let fail = |error| ApiError::new(error, request_id_from(&headers));
    let ws = state
        .store
        .get_workspace_by_slug(&slug)
        .await
        .map_err(fail)?;
    let current = state
        .store
        .get_application(ws.id, id)
        .await
        .map_err(fail)?
        .ok_or_else(|| {
            ApiError::new(
                DomainError::not_found("application not found"),
                request_id_from(&headers),
            )
        })?;
    native_connection::require_personal_scope(&current, &ws).map_err(fail)?;
    let event = management_event(&context, ws.id, "application.policy.updated", id, "/policy");
    state
        .store
        .set_application_policy(current.workspace_id, id, &policy, Some(&event))
        .await
        .map_err(fail)?;
    Ok(StatusCode::NO_CONTENT)
}

#[derive(Serialize)]
pub struct ApplicationTypeResponse {
    pub type_id: String,
    pub display_name: String,
    pub declaration: veilway_domain::ApplicationType,
}

fn type_response(declaration: veilway_domain::ApplicationType) -> ApplicationTypeResponse {
    ApplicationTypeResponse {
        type_id: declaration.id.clone(),
        display_name: declaration.display_name.clone(),
        declaration,
    }
}

pub async fn list_application_types(
    State(state): State<AppState>,
) -> Json<Vec<ApplicationTypeResponse>> {
    let mut types = Vec::new();
    if matches!(state.admin_auth, crate::admin_auth::AdminAuth::Local(_)) {
        types.extend(
            native_connection::TYPES
                .into_iter()
                .filter_map(native_connection::declaration_for)
                .map(type_response),
        );
    }
    types.sort_by(|left, right| left.type_id.cmp(&right.type_id));
    Json(types)
}

pub async fn get_application_type(
    State(state): State<AppState>,
    Path(type_id): Path<String>,
    headers: HeaderMap,
) -> Result<Json<ApplicationTypeResponse>, ApiError> {
    if matches!(state.admin_auth, crate::admin_auth::AdminAuth::Local(_))
        && let Some(declaration) = native_connection::declaration_for(&type_id)
    {
        return Ok(Json(type_response(declaration)));
    }
    Err(ApiError::new(
        DomainError::not_found("Unknown application type"),
        request_id_from(&headers),
    ))
}

#[derive(Serialize)]
pub struct SshHostKeyResponse {
    fingerprint: String,
    route: ConnectionRoute,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SshHostKeyRequest {
    host: String,
    port: u16,
    #[serde(default)]
    route: ConnectionRoute,
    #[serde(default)]
    credential_bindings: BTreeMap<String, String>,
    #[serde(default)]
    host_key_sha256: Option<String>,
}

/// Administrator-only discovery through the same controlled route as runtime.
/// Jump credentials remain at the gateway; the target is never authenticated.
/// This observes identities without mutating an application or its trust.
pub async fn discover_ssh_host_key(
    State(state): State<AppState>,
    Path(slug): Path<String>,
    Extension(context): Extension<AdminMutationContext>,
    headers: HeaderMap,
    Json(body): Json<SshHostKeyRequest>,
) -> Result<Json<SshHostKeyResponse>, ApiError> {
    let request_id = request_id_from(&headers);
    let fail = |error| ApiError::new(error, &request_id);
    let actor: UserId = context.subject.parse().map_err(|_| {
        fail(DomainError::capability_denied(
            "An account is required to check an SSH host",
        ))
    })?;
    if !matches!(&state.admin_auth, crate::admin_auth::AdminAuth::Local(_))
        || slug != format!("ws-{actor}")
    {
        return Err(fail(DomainError::capability_denied(
            "Check the SSH host in your personal scope",
        )));
    }
    let workspace = state
        .store
        .get_workspace_by_slug(&slug)
        .await
        .map_err(fail)?;
    let endpoint = NetworkEndpoint {
        host: body.host,
        port: body.port,
    };
    endpoint.validate().map_err(fail)?;
    let route = native_routing::bind_route(body.route, &body.credential_bindings).map_err(fail)?;
    route.validate_for_discovery().map_err(fail)?;
    let definition = native_connection::declaration_for("ssh-tunnel").expect("built-in SSH");
    for (alias, reference) in &body.credential_bindings {
        let slot = definition
            .credential_slots
            .iter()
            .find(|slot| slot.alias == *alias && alias.starts_with("route_"))
            .ok_or_else(|| fail(DomainError::validation("Invalid route credential slot")))?;
        let id: CredentialId = reference
            .strip_prefix("cred_")
            .unwrap_or(reference)
            .parse()
            .map_err(|_| {
                fail(DomainError::validation(
                    "Invalid route credential reference",
                ))
            })?;
        let credential = state
            .store
            .get_credential_summary(workspace.id, id)
            .await
            .map_err(fail)?
            .ok_or_else(|| {
                fail(DomainError::validation(
                    "Route credential is unavailable in this scope",
                ))
            })?;
        if !credential.enabled {
            return Err(fail(DomainError::credential_disabled()));
        }
        if !slot.accepted_kinds.contains(&credential.kind) {
            return Err(fail(DomainError::validation(
                "Route credential type does not match its role",
            )));
        }
        if let Some(hop) = route
            .jump_hosts
            .iter()
            .enumerate()
            .find_map(|(index, hop)| (alias == &format!("route_jump_{index}")).then_some(hop))
        {
            let valid_kind = match hop.authentication {
                SshAuthentication::Password => credential.kind == CredentialKind::Password,
                SshAuthentication::PrivateKey => credential.kind == CredentialKind::Keypair,
                SshAuthentication::Certificate => matches!(
                    credential.kind,
                    CredentialKind::Certificate | CredentialKind::SshCa
                ),
            };
            if !valid_kind {
                return Err(fail(DomainError::validation(
                    "SSH jump credential does not match authentication method",
                )));
            }
        }
    }
    let credential_versions = state
        .store
        .credential_binding_versions(workspace.id, &body.credential_bindings)
        .await
        .map_err(fail)?;
    let (fingerprint, route) = tokio::time::timeout(Duration::from_secs(30), async {
        native_routing::dialer(&state, workspace.id)
            .await?
            .discover_ssh_route(&endpoint, &route, body.host_key_sha256.as_deref())
            .await
    })
    .await
    .map_err(|_| {
        fail(
            DomainError::new(
                ErrorCode::UpstreamUnavailable,
                "SSH host key discovery timed out",
            )
            .at_connection_stage(ConnectionStage::Timeout),
        )
    })?
    .map_err(fail)?;
    if state
        .store
        .credential_binding_versions(workspace.id, &body.credential_bindings)
        .await
        .map_err(fail)?
        != credential_versions
    {
        return Err(fail(DomainError::conflict(
            "application credentials changed; run the check again",
        )));
    }
    Ok(Json(SshHostKeyResponse { fingerprint, route }))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CreateApplicationRequest {
    pub name: String,
    pub type_id: String,
    #[serde(default)]
    pub config: serde_json::Value,
    #[serde(default)]
    pub credential_bindings: BTreeMap<String, String>,
    #[serde(default)]
    pub network_bindings: BTreeMap<String, veilway_domain::NetworkBinding>,
    #[serde(default)]
    pub policy: Option<ApplicationPolicy>,
    /// A draft may omit required credential slots; it cannot be executed or
    /// checked until they are bound.
    #[serde(default)]
    pub save_as_draft: bool,
}

pub async fn create_application(
    State(state): State<AppState>,
    Path(slug): Path<String>,
    Extension(context): Extension<AdminMutationContext>,
    headers: HeaderMap,
    Json(body): Json<CreateApplicationRequest>,
) -> Result<(StatusCode, Json<ApplicationDetailResponse>), ApiError> {
    let request_id = request_id_from(&headers);
    let fail = |error| ApiError::new(error, &request_id);
    let ws = state
        .store
        .get_workspace_by_slug(&slug)
        .await
        .map_err(fail)?;
    let actor: veilway_domain::UserId = context.subject.parse().map_err(|_| {
        fail(DomainError::capability_denied(
            "An account is required to create an application",
        ))
    })?;
    if ws.slug != format!("ws-{actor}") {
        return Err(fail(DomainError::capability_denied(
            "Create the application in your personal scope",
        )));
    }
    let definition = native_connection::declaration_for(&body.type_id)
        .ok_or_else(|| fail(DomainError::not_found("Unknown application type")))?;
    let config = if body.config.is_null() {
        serde_json::json!({})
    } else {
        body.config
    };
    let kinds = credential_kinds(&state, ws.id, &body.credential_bindings).await?;
    let network = derived_network(&definition, &config)?;
    let now = time::OffsetDateTime::now_utc();
    let application = Application {
        id: ConnectorId::new(),
        workspace_id: ws.id,
        name: body.name,
        type_id: body.type_id.clone(),

        config_schema_version: definition.config_schema_version,
        config,
        credential_bindings: body.credential_bindings,
        network_bindings: network,
        operations: definition
            .operations
            .iter()
            .map(|operation| operation.id.clone())
            .collect(),
        policy: body.policy.unwrap_or_default(),
        config_version: 1,
        connection_state: veilway_domain::ApplicationConnectionState::Draft,
        legacy_kind: None,
        owner_user_id: Some(actor),
        created_by: Some(actor),
        created_at: now,
        updated_at: now,
    };
    application
        .validate_against_type(&definition, &kinds, !body.save_as_draft)
        .map_err(fail)?;
    // An explicit network binding supplied by the administrator must match the
    // configured target; it cannot point somewhere the configuration does not.
    for (alias, binding) in &body.network_bindings {
        if application.network_bindings.get(alias) != Some(binding) {
            return Err(fail(DomainError::validation(
                "network binding does not match the configured application target",
            )));
        }
    }
    let event = management_event(&context, ws.id, "application.created", application.id, "");
    state
        .store
        .create_application(&application, application.created_by, Some(&event))
        .await
        .map_err(fail)?;
    Ok((
        StatusCode::CREATED,
        Json(detail_response(&state, &application).await?),
    ))
}

/// Append a safe management audit event. Only identifiers and the route are
/// recorded; configuration values and credential references are omitted.
fn management_event(
    context: &AdminMutationContext,
    workspace: WorkspaceId,
    action: &str,
    id: ConnectorId,
    suffix: &str,
) -> veilway_persistence::AdminAuthEvent {
    veilway_persistence::AdminAuthEvent {
        id: uuid::Uuid::now_v7().to_string(),
        issuer: Some(context.issuer.clone()),
        subject: Some(context.subject.clone()),
        session_id: context.session_id.clone(),
        action: action.into(),
        outcome: "success".into(),
        method: Some(context.method.clone()),
        route: Some(format!(
            "/api/v1/workspaces/{{slug}}/applications/{id}{suffix}"
        )),
        request_id: context.request_id.clone(),
        occurred_at: time::OffsetDateTime::now_utc().unix_timestamp(),
        workspace_id: Some(workspace),
        capability_id: None,
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UpdateApplicationRequest {
    #[serde(default)]
    pub name: Option<String>,
    #[serde(default)]
    pub config: Option<serde_json::Value>,
    #[serde(default)]
    pub credential_bindings: Option<BTreeMap<String, String>>,
    #[serde(default)]
    pub network_bindings: Option<BTreeMap<String, veilway_domain::NetworkBinding>>,
    #[serde(default)]
    pub policy: Option<ApplicationPolicy>,
    #[serde(default)]
    pub expected_config_version: Option<u64>,
}

pub async fn update_application(
    State(state): State<AppState>,
    Path((slug, id)): Path<(String, ConnectorId)>,
    Extension(context): Extension<veilway_persistence::AdminMutationContext>,
    headers: HeaderMap,
    Json(body): Json<UpdateApplicationRequest>,
) -> Result<Json<ApplicationDetailResponse>, ApiError> {
    let request_id = request_id_from(&headers);
    let fail = |error| ApiError::new(error, &request_id);
    let ws = state
        .store
        .get_workspace_by_slug(&slug)
        .await
        .map_err(fail)?;
    let current = state
        .store
        .get_application(ws.id, id)
        .await
        .map_err(fail)?
        .ok_or_else(|| {
            ApiError::new(DomainError::not_found("application not found"), &request_id)
        })?;
    if let Ok(actor) = context.subject.parse::<UserId>() {
        state
            .store
            .require_workspace_role(ws.id, actor, WorkspaceRole::Editor)
            .await
            .map_err(fail)?;
    }
    native_connection::require_personal_scope(&current, &ws).map_err(fail)?;
    let definition = application_contract(&current).map_err(fail)?;
    let mut updated = current.clone();
    if let Some(name) = body.name {
        updated.name = name;
    }
    if let Some(config) = body.config {
        updated.config = config;
    }
    if let Some(bindings) = body.credential_bindings {
        updated.credential_bindings = bindings;
    }
    if let Some(policy) = body.policy {
        updated.policy = policy;
    }
    updated.network_bindings = derived_network(&definition, &updated.config)?;
    if let Some(supplied) = body.network_bindings {
        for (alias, binding) in &supplied {
            if updated.network_bindings.get(alias) != Some(binding) {
                return Err(fail(DomainError::validation(
                    "network binding does not match the configured application target",
                )));
            }
        }
    }
    updated.operations = definition
        .operations
        .iter()
        .map(|operation| operation.id.clone())
        .collect();
    let kinds =
        credential_kinds(&state, current.workspace_id, &updated.credential_bindings).await?;
    updated
        .validate_against_type(&definition, &kinds, false)
        .map_err(fail)?;
    let event = management_event(&context, ws.id, "application.updated", updated.id, "");
    let saved = state
        .store
        .update_application(&updated, body.expected_config_version, Some(&event))
        .await
        .map_err(fail)?;
    Ok(Json(detail_response(&state, &saved).await?))
}

pub async fn get_application(
    State(state): State<AppState>,
    Path((slug, id)): Path<(String, ConnectorId)>,
    headers: HeaderMap,
) -> Result<Json<ApplicationDetailResponse>, ApiError> {
    let request_id = request_id_from(&headers);
    let ws = state
        .store
        .get_workspace_by_slug(&slug)
        .await
        .map_err(|error| ApiError::new(error, &request_id))?;
    let application = state
        .store
        .get_application(ws.id, id)
        .await
        .map_err(|error| ApiError::new(error, &request_id))?
        .ok_or_else(|| {
            ApiError::new(DomainError::not_found("application not found"), &request_id)
        })?;
    let mut detail = detail_response(&state, &application).await?;
    if native_connection::matches(&application) && application.workspace_id != ws.id {
        detail.config = serde_json::json!({});
        detail.credential_bindings.clear();
        detail.network_bindings.clear();
        if let veilway_domain::ApplicationConnectionState::Failed { connection, .. } =
            &mut detail.connection_state
        {
            *connection = None;
        }
    }
    Ok(Json(detail))
}

pub async fn delete_application(
    State(state): State<AppState>,
    Path((slug, id)): Path<(String, ConnectorId)>,
    Extension(context): Extension<veilway_persistence::AdminMutationContext>,
    headers: HeaderMap,
) -> Result<StatusCode, ApiError> {
    let request_id = request_id_from(&headers);
    let fail = |error| ApiError::new(error, &request_id);
    let ws = state
        .store
        .get_workspace_by_slug(&slug)
        .await
        .map_err(fail)?;
    let current = state
        .store
        .get_application(ws.id, id)
        .await
        .map_err(fail)?
        .ok_or_else(|| {
            ApiError::new(DomainError::not_found("application not found"), &request_id)
        })?;
    if let Ok(actor) = context.subject.parse::<UserId>() {
        let owner = state
            .store
            .application_owner(current.id)
            .await
            .map_err(fail)?;
        if owner != Some(actor) {
            state
                .store
                .require_workspace_role(ws.id, actor, WorkspaceRole::Editor)
                .await
                .map_err(fail)?;
        }
    }
    if current.workspace_id != ws.id {
        let actor = context
            .subject
            .parse::<UserId>()
            .map_err(|_| fail(DomainError::capability_denied("A space member is required")))?;
        let share = state
            .store
            .list_application_shares_in_workspace(id, ws.id)
            .await
            .map_err(fail)?
            .into_iter()
            .next()
            .ok_or_else(|| fail(DomainError::not_found("application share not found")))?;
        state
            .store
            .delete_application_share(id, ws.id, share.id, actor)
            .await
            .map_err(fail)?;
        return Ok(StatusCode::NO_CONTENT);
    } else {
        let event = management_event(&context, ws.id, "application.deleted", id, "");
        state
            .store
            .delete_application(current.workspace_id, id, Some(&event))
            .await
            .map_err(fail)?;
    }
    Ok(StatusCode::NO_CONTENT)
}

pub async fn check_application(
    State(state): State<AppState>,
    Path((slug, id)): Path<(String, ConnectorId)>,
    headers: HeaderMap,
) -> Result<Json<ApplicationDetailResponse>, ApiError> {
    let request_id = request_id_from(&headers);
    let fail = |error| ApiError::new(error, &request_id);
    let ws = state
        .store
        .get_workspace_by_slug(&slug)
        .await
        .map_err(fail)?;
    let application = state
        .store
        .get_application(ws.id, id)
        .await
        .map_err(fail)?
        .ok_or_else(|| {
            ApiError::new(DomainError::not_found("application not found"), &request_id)
        })?;
    native_connection::require_personal_scope(&application, &ws).map_err(fail)?;
    let definition = application_contract(&application).map_err(fail)?;
    let kinds = state
        .store
        .application_credential_kinds(&application)
        .await
        .map_err(fail)?;
    application
        .validate_against_type(&definition, &kinds, true)
        .map_err(fail)?;
    let checked_config_version = application.config_version;
    let credential_versions = state
        .store
        .application_credential_versions(&application)
        .await
        .map_err(fail)?;
    let started = Instant::now();
    let outcome = native_connection::check(&state, &application).await;
    let failure = outcome.as_ref().err().cloned();
    let state_value = match &failure {
        None => veilway_domain::ApplicationConnectionState::Connected {
            checked_config_version,
            checked_at: time::OffsetDateTime::now_utc(),
            latency_ms: Some(started.elapsed().as_millis() as u64),
            message: None,
        },
        Some(error) => veilway_domain::ApplicationConnectionState::Failed {
            checked_config_version,
            checked_at: time::OffsetDateTime::now_utc(),
            message: safe_check_message(error),
            connection: error.connection.clone(),
        },
    };
    state
        .store
        .set_checked_application_connection_state(
            ws.id,
            id,
            checked_config_version,
            Some(&credential_versions),
            state_value,
        )
        .await
        .map_err(fail)?;
    if let Some(error) = failure {
        return Err(fail(error));
    }
    let refreshed = state
        .store
        .get_application(ws.id, id)
        .await
        .map_err(fail)?
        .ok_or_else(|| {
            ApiError::new(DomainError::not_found("application not found"), &request_id)
        })?;
    Ok(Json(detail_response(&state, &refreshed).await?))
}

fn application_contract(
    application: &Application,
) -> Result<veilway_domain::ApplicationType, DomainError> {
    if native_connection::matches(application)
        && let Some(definition) = native_connection::declaration_for(&application.type_id)
    {
        return Ok(definition);
    }
    Err(DomainError::not_found("Unknown application type"))
}

fn safe_check_message(error: &DomainError) -> String {
    error.message.chars().take(256).collect()
}

#[derive(Serialize)]
pub struct ApplicationDetailResponse {
    pub application_type: Option<ApplicationTypeResponse>,
    pub id: ConnectorId,
    pub name: String,
    pub type_id: String,
    pub config_schema_version: u32,
    pub config: serde_json::Value,
    pub credential_bindings: BTreeMap<String, CredentialBindingResponse>,
    pub network_bindings: BTreeMap<String, veilway_domain::NetworkBinding>,
    pub operations: Vec<String>,
    pub policy: ApplicationPolicy,
    pub config_version: u64,
    pub connection_state: veilway_domain::ApplicationConnectionState,
    pub legacy_kind: Option<String>,
    pub owner_user_id: Option<veilway_domain::UserId>,
    pub created_at: String,
    pub updated_at: String,
}

#[derive(Serialize)]
pub struct CredentialBindingResponse {
    pub credential_ref: String,
    pub kind: Option<String>,
}

async fn credential_kinds(
    state: &AppState,
    workspace: veilway_domain::WorkspaceId,
    bindings: &BTreeMap<String, String>,
) -> Result<BTreeMap<String, veilway_domain::CredentialKind>, ApiError> {
    let mut kinds = BTreeMap::new();
    for (alias, reference) in bindings {
        let kind = state
            .store
            .credential_binding_kind(workspace, reference)
            .await
            .map_err(|error| ApiError::new(error, ""))?
            .ok_or_else(|| {
                ApiError::new(
                    DomainError::validation(
                        "credential binding must reference a credential in this workspace",
                    ),
                    "",
                )
            })?;
        kinds.insert(alias.clone(), kind);
    }
    Ok(kinds)
}

fn derived_network(
    declaration: &veilway_domain::ApplicationType,
    config: &serde_json::Value,
) -> Result<BTreeMap<String, veilway_domain::NetworkBinding>, ApiError> {
    declaration
        .network_endpoints(config)
        .map_err(|error| ApiError::new(error, ""))
}

async fn detail_response(
    state: &AppState,
    application: &Application,
) -> Result<ApplicationDetailResponse, ApiError> {
    let mut credential_bindings = BTreeMap::new();
    for (alias, reference) in &application.credential_bindings {
        let kind = state
            .store
            .credential_binding_kind(application.workspace_id, reference)
            .await
            .map_err(|error| ApiError::new(error, ""))?;
        credential_bindings.insert(
            alias.clone(),
            CredentialBindingResponse {
                credential_ref: reference.clone(),
                kind: kind.map(|kind| kind.to_string()),
            },
        );
    }
    let application_type = application_contract(application).ok().map(type_response);
    Ok(ApplicationDetailResponse {
        application_type,
        id: application.id,
        name: application.name.clone(),
        type_id: application.type_id.clone(),
        config_schema_version: application.config_schema_version,
        config: application.config.clone(),
        credential_bindings,
        network_bindings: application.network_bindings.clone(),
        operations: application.operations.clone(),
        policy: application.policy.clone(),
        config_version: application.config_version,
        connection_state: application.connection_state.clone(),
        legacy_kind: application.legacy_kind.clone(),
        owner_user_id: application.owner_user_id,
        created_at: application
            .created_at
            .format(&time::format_description::well_known::Rfc3339)
            .unwrap_or_default(),
        updated_at: application
            .updated_at
            .format(&time::format_description::well_known::Rfc3339)
            .unwrap_or_default(),
    })
}
