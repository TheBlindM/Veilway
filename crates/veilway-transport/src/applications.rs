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

fn require_policy_owner(
    application: &Application,
    context: &AdminMutationContext,
) -> Result<(), DomainError> {
    if (matches!(
        application.type_id.as_str(),
        "mysql-tunnel" | "postgres-tunnel"
    ) || application.config.get("access_policy").is_some())
        && (context.issuer != "veilway:local"
            || application
                .owner_user_id
                .is_none_or(|id| id.to_string() != context.subject))
    {
        return Err(DomainError::capability_denied(
            "Only the application owner can manage access",
        ));
    }
    Ok(())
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
    require_policy_owner(&current, &context).map_err(fail)?;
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
    application_id: Option<ConnectorId>,
    #[serde(default)]
    route: ConnectionRoute,
    #[serde(default)]
    credential_bindings: BTreeMap<String, String>,
    #[serde(default)]
    inline_credentials: BTreeMap<String, CredentialData>,
    #[serde(default)]
    host_key_sha256: Option<String>,
}

fn valid_ssh_jump_kind(auth: SshAuthentication, kind: CredentialKind) -> bool {
    match auth {
        SshAuthentication::Password => kind == CredentialKind::Password,
        SshAuthentication::PrivateKey => kind == CredentialKind::Keypair,
        SshAuthentication::Certificate => {
            matches!(kind, CredentialKind::Certificate | CredentialKind::SshCa)
        }
    }
}

fn sync_route_credential_refs(
    route: &mut ConnectionRoute,
    generated_refs: &BTreeMap<String, String>,
) -> Result<(), DomainError> {
    for (alias, cred_ref) in generated_refs {
        if let Some(index_str) = alias.strip_prefix("route_jump_") {
            let index: usize = index_str
                .parse()
                .map_err(|_| DomainError::validation("Invalid route credential slot"))?;
            let hop = route.jump_hosts.get_mut(index).ok_or_else(|| {
                DomainError::validation(
                    "Inline jump credential does not match a configured SSH jump",
                )
            })?;
            hop.credential_ref = cred_ref.clone();
        } else if alias == "route_proxy" {
            let proxy = route.proxy.as_mut().ok_or_else(|| {
                DomainError::validation("Inline proxy credential requires a configured proxy")
            })?;
            proxy.credential_ref = Some(cred_ref.clone());
        } else if alias == "route_proxy_ca" {
            let proxy = route.proxy.as_mut().ok_or_else(|| {
                DomainError::validation("Inline proxy CA credential requires a configured proxy")
            })?;
            proxy.tls_ca_ref = Some(cred_ref.clone());
        }
    }
    Ok(())
}

fn sync_config_route_refs(
    config: &mut serde_json::Value,
    generated_refs: &BTreeMap<String, String>,
) -> Result<(), DomainError> {
    if !generated_refs
        .keys()
        .any(|alias| alias.starts_with("route_"))
    {
        return Ok(());
    }
    let Some(raw_route) = config
        .get("route")
        .and_then(serde_json::Value::as_str)
        .filter(|value| !value.trim().is_empty())
    else {
        return Err(DomainError::validation(
            "Inline route credentials require a configured connection route",
        ));
    };
    let mut route: ConnectionRoute = serde_json::from_str(raw_route)
        .map_err(|_| DomainError::validation("Invalid connection route"))?;
    sync_route_credential_refs(&mut route, generated_refs)?;
    let encoded = serde_json::to_string(&route).map_err(|_| DomainError::internal())?;
    if let Some(obj) = config.as_object_mut() {
        obj.insert("route".to_string(), serde_json::Value::String(encoded));
    }
    Ok(())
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
    let definition = native_connection::declaration_for("ssh-tunnel").expect("built-in SSH");
    let mut effective_bindings = body.credential_bindings.clone();
    let mut effective_route = body.route;
    let mut ephemeral_secrets = BTreeMap::new();
    let mut ephemeral_refs = BTreeMap::new();
    let mut ephemeral_kinds = BTreeMap::new();
    for (alias, data) in body.inline_credentials {
        if body.credential_bindings.contains_key(&alias) {
            return Err(fail(DomainError::validation(
                "Route credential slot cannot specify both a credential binding and inline material",
            )));
        }
        let slot = definition
            .credential_slots
            .iter()
            .find(|slot| slot.alias == alias && alias.starts_with("route_"))
            .ok_or_else(|| fail(DomainError::validation("Invalid route credential slot")))?;
        data.validate().map_err(fail)?;
        let kind = data.kind();
        if !slot.accepted_kinds.contains(&kind) {
            return Err(fail(DomainError::validation(
                "Route credential type does not match its role",
            )));
        }
        let ephemeral_id = CredentialId::new();
        let ephemeral_ref = format!("cred_{ephemeral_id}");
        effective_bindings.insert(alias.clone(), ephemeral_ref.clone());
        ephemeral_refs.insert(alias.clone(), ephemeral_ref);
        ephemeral_kinds.insert(alias, kind);
        ephemeral_secrets.insert(ephemeral_id, data);
    }
    sync_route_credential_refs(&mut effective_route, &ephemeral_refs).map_err(fail)?;
    let route = native_routing::bind_route(effective_route, &effective_bindings).map_err(fail)?;
    route.validate_for_discovery().map_err(fail)?;
    for (alias, kind) in &ephemeral_kinds {
        if let Some(hop) = route
            .jump_hosts
            .iter()
            .enumerate()
            .find_map(|(index, hop)| (alias == &format!("route_jump_{index}")).then_some(hop))
            && !valid_ssh_jump_kind(hop.authentication, *kind)
        {
            return Err(fail(DomainError::validation(
                "SSH jump credential does not match authentication method",
            )));
        }
    }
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
        if let Some(bound_app) = credential.bound_application_id
            && Some(bound_app) != body.application_id
        {
            return Err(fail(DomainError::validation(
                "Route credential belongs to another application",
            )));
        }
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
            && !valid_ssh_jump_kind(hop.authentication, credential.kind)
        {
            return Err(fail(DomainError::validation(
                "SSH jump credential does not match authentication method",
            )));
        }
    }
    let credential_versions = state
        .store
        .credential_binding_versions(workspace.id, &body.credential_bindings)
        .await
        .map_err(fail)?;
    let (fingerprint, mut route) = tokio::time::timeout(Duration::from_secs(30), async {
        native_routing::dialer_with_ephemeral(&state, workspace.id, ephemeral_secrets)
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
    for alias in ephemeral_refs.keys() {
        if let Some(index_str) = alias.strip_prefix("route_jump_")
            && let Ok(index) = index_str.parse::<usize>()
            && let Some(hop) = route.jump_hosts.get_mut(index)
        {
            hop.credential_ref.clear();
        } else if alias == "route_proxy"
            && let Some(proxy) = route.proxy.as_mut()
        {
            proxy.credential_ref = None;
        } else if alias == "route_proxy_ca"
            && let Some(proxy) = route.proxy.as_mut()
        {
            proxy.tls_ca_ref = None;
        }
    }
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
    pub inline_credentials: BTreeMap<String, CredentialData>,
    #[serde(default)]
    pub network_bindings: BTreeMap<String, veilway_domain::NetworkBinding>,
    #[serde(default)]
    pub policy: Option<ApplicationPolicy>,
    /// A draft may omit required credential slots; it cannot be executed or
    /// checked until they are bound.
    #[serde(default)]
    pub save_as_draft: bool,
}

struct PreparedInlineCredentials {
    records: Vec<(CredentialId, CredentialData)>,
    kinds: BTreeMap<String, CredentialKind>,
}

fn prepare_inline_credentials(
    definition: &ApplicationType,
    config: &mut serde_json::Value,
    bindings: &mut BTreeMap<String, String>,
    explicit_bindings: Option<&BTreeMap<String, String>>,
    inline_credentials: BTreeMap<String, CredentialData>,
) -> Result<PreparedInlineCredentials, DomainError> {
    let mut records = Vec::with_capacity(inline_credentials.len());
    let mut generated_refs = BTreeMap::new();
    let mut generated_kinds = BTreeMap::new();
    for (alias, data) in inline_credentials {
        if data.kind() == CredentialKind::Totp {
            return Err(DomainError::validation(
                "Select a saved personal TOTP credential",
            ));
        }
        if explicit_bindings
            .and_then(|map| map.get(&alias))
            .is_some_and(|reference| !reference.trim().is_empty())
        {
            return Err(DomainError::validation(
                "credential slot cannot specify both a credential binding and inline secret material",
            ));
        }
        let slot = definition.credential_slot(&alias).ok_or_else(|| {
            DomainError::validation("application supplied an unknown credential slot")
        })?;
        data.validate()?;
        let kind = data.kind();
        if !slot.accepted_kinds.contains(&kind) {
            return Err(DomainError::validation(
                "bound credential kind is not accepted by the application slot",
            ));
        }
        let cred_id = CredentialId::new();
        let cred_ref = format!("cred_{cred_id}");
        bindings.insert(alias.clone(), cred_ref.clone());
        generated_refs.insert(alias.clone(), cred_ref);
        generated_kinds.insert(alias, kind);
        records.push((cred_id, data));
    }
    sync_config_route_refs(config, &generated_refs)?;
    Ok(PreparedInlineCredentials {
        records,
        kinds: generated_kinds,
    })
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
    let mut config = if body.config.is_null() {
        serde_json::json!({})
    } else {
        body.config
    };
    // Older forms may omit the policy on existing transparent applications.
    // For new Agent entry points an omitted field is never consent to unrestricted access.
    let human_menu = body.type_id == "ssh-tunnel"
        && config["profile"] == "jumpserver"
        && config["jumpserver"]["mode"] == "menu";
    if !human_menu && config.get("access_policy").is_none() {
        return Err(fail(DomainError::validation(
            "Select an application access policy or explicitly confirm basic access",
        )));
    }
    ensure_local_ssh(&state, &body.type_id, &config).map_err(fail)?;
    let application_id = ConnectorId::new();
    let explicit_bindings = body.credential_bindings.clone();
    let mut merged_bindings = body.credential_bindings;
    let PreparedInlineCredentials {
        records: inline_records,
        mut kinds,
    } = prepare_inline_credentials(
        &definition,
        &mut config,
        &mut merged_bindings,
        Some(&explicit_bindings),
        body.inline_credentials,
    )
    .map_err(fail)?;
    let existing_bindings: BTreeMap<String, String> = merged_bindings
        .iter()
        .filter(|(alias, _)| !kinds.contains_key(*alias))
        .map(|(alias, reference)| (alias.clone(), reference.clone()))
        .collect();
    kinds.extend(credential_kinds(&state, ws.id, application_id, &existing_bindings).await?);
    let network = derived_network(&definition, &config)?;
    let now = time::OffsetDateTime::now_utc();
    let application = Application {
        id: application_id,
        workspace_id: ws.id,
        name: body.name,
        type_id: body.type_id.clone(),

        config_schema_version: definition.config_schema_version,
        config,
        credential_bindings: merged_bindings,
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
    if !body.save_as_draft
        && application.type_id == "ssh-tunnel"
        && application.config["host_key_sha256"]
            .as_str()
            .unwrap_or_default()
            .trim()
            .is_empty()
    {
        return Err(fail(DomainError::validation(
            "$.host_key_sha256 is required",
        )));
    }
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
        .create_application_with_inline_credentials(
            &application,
            &inline_records,
            application.created_by,
            Some(&event),
        )
        .await
        .map_err(fail)?;
    Ok((
        StatusCode::CREATED,
        Json(detail_response(&state, &application).await?),
    ))
}

/// Append a safe management audit event. Only identifiers and the route are
/// recorded; configuration values and credential references are omitted.
pub(crate) fn management_event(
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
    pub inline_credentials: BTreeMap<String, CredentialData>,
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
    let actor = context.subject.parse::<UserId>().ok();
    if let Some(actor) = actor {
        state
            .store
            .require_workspace_role(ws.id, actor, WorkspaceRole::Editor)
            .await
            .map_err(fail)?;
    }
    native_connection::require_personal_scope(&current, &ws).map_err(fail)?;
    require_policy_owner(&current, &context).map_err(fail)?;
    let definition = application_contract(&current).map_err(fail)?;
    let mut updated = current.clone();
    if let Some(name) = body.name {
        updated.name = name;
    }
    if let Some(config) = body.config {
        if current.type_id == native_connection::ssh::TYPE
            && SshProfile::parse(&current.config)
                .map_err(fail)?
                .is_interactive()
            && (config.get("profile").is_none() || config.get("interactive_auth").is_none())
        {
            return Err(fail(DomainError::conflict(
                "Use an updated console to edit interactive SSH",
            )));
        }
        updated.config = config;
    }
    require_policy_owner(&updated, &context).map_err(fail)?;
    ensure_local_ssh(&state, &updated.type_id, &updated.config).map_err(fail)?;
    let explicit_bindings = body.credential_bindings;
    if let Some(bindings) = &explicit_bindings {
        updated.credential_bindings = bindings.clone();
    }
    // A workspace editor must never redirect another user's authenticator
    // to a different endpoint or enable automatic replies on their behalf.
    if (current.credential_bindings.contains_key("totp")
        || updated.credential_bindings.contains_key("totp"))
        && (context.issuer != "veilway:local" || actor.is_none() || actor != current.owner_user_id)
    {
        return Err(fail(DomainError::capability_denied(
            "Only the owner can edit an application using TOTP",
        )));
    }
    if let Some(policy) = body.policy {
        updated.policy = policy;
    }
    let PreparedInlineCredentials {
        records: inline_records,
        mut kinds,
    } = prepare_inline_credentials(
        &definition,
        &mut updated.config,
        &mut updated.credential_bindings,
        explicit_bindings.as_ref(),
        body.inline_credentials,
    )
    .map_err(fail)?;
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
    let existing_bindings: BTreeMap<String, String> = updated
        .credential_bindings
        .iter()
        .filter(|(alias, _)| !kinds.contains_key(*alias))
        .map(|(alias, reference)| (alias.clone(), reference.clone()))
        .collect();
    kinds.extend(
        credential_kinds(&state, current.workspace_id, updated.id, &existing_bindings).await?,
    );
    updated
        .validate_against_type(&definition, &kinds, false)
        .map_err(fail)?;
    let event = management_event(&context, ws.id, "application.updated", updated.id, "");
    let saved = state
        .store
        .update_application_with_inline_credentials(
            &updated,
            &inline_records,
            actor,
            body.expected_config_version,
            Some(&event),
        )
        .await
        .map_err(fail)?;
    Ok(Json(detail_response(&state, &saved).await?))
}

pub async fn get_application(
    State(state): State<AppState>,
    Path((slug, id)): Path<(String, ConnectorId)>,
    actor: Option<Extension<crate::workspace_sharing::HumanActor>>,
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
    if application.credential_bindings.contains_key("totp")
        && actor.is_none_or(|Extension(user)| application.owner_user_id != Some(user.0))
    {
        return Err(ApiError::new(
            DomainError::not_found("application not found"),
            &request_id,
        ));
    }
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

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CatalogRequest {
    expected_config_version: u64,
}

pub async fn sql_catalog(
    State(state): State<AppState>,
    Path((slug, id)): Path<(String, ConnectorId)>,
    Extension(context): Extension<AdminMutationContext>,
    headers: HeaderMap,
    Json(req): Json<CatalogRequest>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let fail = |e| ApiError::new(e, request_id_from(&headers));
    let ws = state
        .store
        .get_workspace_by_slug(&slug)
        .await
        .map_err(fail)?;
    let app = state
        .store
        .get_application(ws.id, id)
        .await
        .map_err(fail)?
        .ok_or_else(|| fail(DomainError::not_found("Application not found")))?;
    native_connection::require_personal_scope(&app, &ws).map_err(fail)?;
    require_policy_owner(&app, &context).map_err(fail)?;
    if !matches!(app.type_id.as_str(), "mysql-tunnel" | "postgres-tunnel") {
        return Err(fail(DomainError::capability_denied(
            "Only the application owner can inspect its catalog",
        )));
    }
    if app.config_version != req.expected_config_version {
        return Err(fail(DomainError::conflict(
            "Refresh the application before inspecting the catalog",
        )));
    }
    let creds = state
        .store
        .application_credential_versions(&app)
        .await
        .map_err(fail)?;
    let policy = MysqlReadPolicy {
        kind: if app.type_id == "postgres-tunnel" {
            mysql_access::PG_QUERY_ONLY
        } else {
            mysql_access::QUERY_ONLY
        }
        .into(),
        database: app.config["database"]
            .as_str()
            .unwrap_or_default()
            .to_owned(),
        tables: vec![],
        allow_catalog: false,
        limits: MysqlLimits {
            rows: 1000,
            response_bytes: 8388608,
            timeout_ms: 10000,
        },
    };
    let (tables, _) = native_connection::sql_catalog(&state, &app, &policy)
        .await
        .map_err(fail)?;
    let latest = state.store.get_application(ws.id, id).await.map_err(fail)?;
    if latest.is_none_or(|a| a.config_version != req.expected_config_version)
        || state
            .store
            .application_credential_versions(&app)
            .await
            .map_err(fail)?
            != creds
    {
        return Err(fail(DomainError::conflict(
            "Database connection changed during catalog check",
        )));
    }
    Ok(Json(serde_json::json!({"tables":tables})))
}

pub async fn check_application(
    State(state): State<AppState>,
    Extension(context): Extension<AdminMutationContext>,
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
    require_policy_owner(&application, &context).map_err(fail)?;
    let definition = application_contract(&application).map_err(fail)?;
    let kinds = state
        .store
        .application_credential_kinds(&application)
        .await
        .map_err(fail)?;
    application
        .validate_against_type(&definition, &kinds, true)
        .map_err(fail)?;
    if application.type_id == native_connection::ssh::TYPE
        && SshProfile::parse(&application.config)
            .map_err(fail)?
            .is_interactive()
    {
        return Err(fail(DomainError::conflict(
            "Use the interactive SSH check in an updated console",
        )));
    }
    let credential_versions = state
        .store
        .application_credential_versions(&application)
        .await
        .map_err(fail)?;
    let started = Instant::now();
    if let Some(policy) = application.access_policy().map_err(fail)? {
        let check = state
            .store
            .start_policy_check(&application)
            .await
            .map_err(fail)?;
        let result = match &policy {
            AccessPolicy::Sql(p) => native_connection::sql_catalog(&state, &application, p)
                .await
                .map(|(_, hash)| hash),
            other => native_connection::check(&state, &application)
                .await
                .map(|_| format!("{}:1", other.kind())),
        };
        let fingerprint = result.as_deref().ok();
        let outcome = result.as_ref().map(|_| ()).map_err(|e| (*e).clone());
        let _lock = state.store.operation_barrier().write_owned().await;
        state
            .store
            .publish_checked_state(
                ws.id,
                id,
                application.config_version,
                Some(&credential_versions),
                checked_state(&application, started, &outcome),
                Some((&check, fingerprint)),
            )
            .await
            .map_err(fail)?;
        state.store.notify_connection_change();
        outcome.map_err(fail)?;
    } else {
        let outcome = native_connection::check(&state, &application).await;
        save_check_result(&state, &application, &credential_versions, started, outcome)
            .await
            .map_err(fail)?;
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

fn ensure_local_ssh(
    state: &AppState,
    type_id: &str,
    config: &serde_json::Value,
) -> Result<(), DomainError> {
    if type_id == native_connection::ssh::TYPE
        && SshProfile::parse(config)?.is_interactive()
        && !matches!(state.admin_auth, crate::admin_auth::AdminAuth::Local(_))
    {
        return Err(DomainError::capability_denied(
            "Interactive SSH requires a local account",
        ));
    }
    Ok(())
}

pub(crate) async fn save_check_result(
    state: &AppState,
    application: &Application,
    credential_versions: &BTreeMap<String, String>,
    started: Instant,
    outcome: Result<(), DomainError>,
) -> Result<(), DomainError> {
    state
        .store
        .set_checked_application_connection_state(
            application.workspace_id,
            application.id,
            application.config_version,
            Some(credential_versions),
            checked_state(application, started, &outcome),
        )
        .await?;
    outcome
}

pub(crate) fn checked_state(
    application: &Application,
    started: Instant,
    outcome: &Result<(), DomainError>,
) -> ApplicationConnectionState {
    let checked_config_version = application.config_version;
    match outcome.as_ref().err() {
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
    }
}

pub(crate) fn application_contract(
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
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub inline: bool,
}

async fn credential_kinds(
    state: &AppState,
    workspace: veilway_domain::WorkspaceId,
    application_id: ConnectorId,
    bindings: &BTreeMap<String, String>,
) -> Result<BTreeMap<String, veilway_domain::CredentialKind>, ApiError> {
    let mut kinds = BTreeMap::new();
    for (alias, reference) in bindings {
        let (kind, bound_app) = state
            .store
            .credential_binding_meta(workspace, reference)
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
        if let Some(bound_app) = bound_app
            && bound_app != application_id
        {
            return Err(ApiError::new(
                DomainError::validation("credential binding belongs to another application"),
                "",
            ));
        }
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
        let meta = state
            .store
            .credential_binding_meta(application.workspace_id, reference)
            .await
            .map_err(|error| ApiError::new(error, ""))?;
        let kind = meta.map(|(kind, _)| kind);
        let inline = meta
            .and_then(|(_, bound_app)| bound_app)
            .is_some_and(|bound_app| bound_app == application.id);
        credential_bindings.insert(
            alias.clone(),
            CredentialBindingResponse {
                credential_ref: reference.clone(),
                kind: kind.map(|kind| kind.to_string()),
                inline,
            },
        );
    }
    let application_type = application_contract(application).ok().map(type_response);
    let mut connection_state = application.connection_state.clone();
    if veilway_domain::application::is_connection_type(&application.type_id)
        && connection_state.permits_execution(application.config_version)
        && !state.store.access_policy_current(application).await
    {
        connection_state = ApplicationConnectionState::Draft;
    }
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
        connection_state,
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
