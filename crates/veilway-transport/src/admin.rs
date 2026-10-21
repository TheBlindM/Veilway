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
    CredentialKind, CredentialSummary, DomainError, SessionScope, Workspace, hash_token, ids::*,
};
use veilway_identity::agent::{parse_agent_public_jwk, strict_json_from_slice};
use veilway_plugin::{
    PluginBinding, PluginCatalogEntry, PluginHealth, PluginLifecycle, PluginManifest,
    PluginManifestDiff, PluginPack, PluginPermissions, PluginSecurity, diff_plugin_manifests,
};

use crate::auth::generate_client_key;
use crate::error::{ApiError, request_id_from};
use crate::state::AppState;

// ---------------------------------------------------------------------------
// Request / response DTOs (admin API only; not the MCP surface)
// ---------------------------------------------------------------------------

#[derive(Debug, Deserialize)]
pub struct CreateWorkspaceRequest {
    pub slug: String,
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
}

fn default_audit_limit() -> u32 {
    50
}

#[derive(Debug, Serialize)]
pub struct PluginResponse {
    pub id: String,
    pub version: String,
    pub namespace: String,
    pub display_name: String,
    pub publisher: String,
    pub lifecycle: PluginLifecycle,
    pub permissions: PluginPermissions,
    pub packs: Vec<PluginPack>,
    pub action_count: usize,
    pub security: PluginSecurity,
}

#[derive(Debug, Deserialize)]
pub struct BindPluginRequest {
    pub packs: Vec<String>,
    /// Opaque broker references only. The API never accepts or returns
    /// credential bytes in this field.
    #[serde(default)]
    pub credential_refs: BTreeMap<String, String>,
    #[serde(default)]
    pub connections: BTreeMap<String, veilway_plugin::PluginConnection>,
}

#[derive(Debug, Deserialize)]
pub struct AdmitPluginPackageRequest {
    pub plugin_id: String,
    pub artifact_digest: String,
}

#[derive(Debug, Deserialize)]
pub struct UpgradePluginRequest {
    pub artifact_digest: String,
    /// Required when the candidate changes actions, packs or permissions.
    /// A no-op implementation/version bump remains directly upgradeable.
    #[serde(default)]
    pub acknowledge_manifest_changes: bool,
}

#[derive(Debug, Serialize)]
pub struct PluginUpgradePreviewResponse {
    pub plugin_id: String,
    pub current_version: String,
    pub candidate_version: String,
    pub artifact_digest: String,
    pub security: PluginSecurity,
    pub diff: PluginManifestDiff,
}

#[derive(Debug, Deserialize, Default)]
pub struct PluginCatalogQuery {
    /// Case-insensitive search across id, namespace, publisher, description
    /// and categories. The catalog source remains read-only.
    #[serde(default)]
    pub q: Option<String>,
    #[serde(default)]
    pub limit: Option<usize>,
}

#[derive(Debug, Deserialize)]
pub struct PluginCatalogInstallRequest {
    /// The immutable artifact selected in the catalog UI. A catalog refresh
    /// must not silently replace the version that the operator selected.
    pub artifact_digest: String,
}

#[derive(Debug, Serialize)]
pub struct PluginCatalogResponse {
    pub id: String,
    pub version: String,
    pub namespace: String,
    pub display_name: String,
    pub publisher: String,
    pub description: String,
    pub categories: Vec<String>,
    pub artifact_digest: String,
    pub permissions: PluginPermissions,
    pub packs: Vec<PluginPack>,
    pub action_count: usize,
    /// The installed state is a separate view from catalog metadata. A
    /// catalog entry never implies that its tools are agent-visible.
    pub installed: Option<PluginResponse>,
}

fn plugin_response(
    manifest: PluginManifest,
    lifecycle: PluginLifecycle,
    security: PluginSecurity,
) -> PluginResponse {
    let action_count = manifest.actions.len();
    PluginResponse {
        id: manifest.id,
        version: manifest.version,
        namespace: manifest.namespace,
        display_name: manifest.display_name,
        publisher: manifest.publisher,
        lifecycle,
        permissions: manifest.permissions,
        packs: manifest.packs,
        action_count,
        security,
    }
}

fn plugin_catalog_response(
    entry: PluginCatalogEntry,
    installed: Option<PluginResponse>,
) -> PluginCatalogResponse {
    let action_count = entry.manifest.actions.len();
    PluginCatalogResponse {
        id: entry.id,
        version: entry.version,
        namespace: entry.namespace,
        display_name: entry.display_name,
        publisher: entry.publisher,
        description: entry.description,
        categories: entry.categories,
        artifact_digest: entry.artifact_digest,
        permissions: entry.manifest.permissions,
        packs: entry.manifest.packs,
        action_count,
        installed,
    }
}

// ---------------------------------------------------------------------------
// Handlers
// ---------------------------------------------------------------------------

pub async fn list_plugins(
    State(state): State<AppState>,
) -> Result<Json<Vec<PluginResponse>>, ApiError> {
    let mut response = Vec::new();
    for installation in state.plugins.installations().await {
        response.push(plugin_response(
            installation.manifest,
            installation.lifecycle,
            installation.security,
        ));
    }
    Ok(Json(response))
}

/// List operator-approved catalog entries. This is discovery metadata only;
/// it does not expose package contents as an Agent tool and does not grant a
/// workspace binding.
pub async fn list_plugin_catalog(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(query): Query<PluginCatalogQuery>,
) -> Result<Json<Vec<PluginCatalogResponse>>, ApiError> {
    let request_id = request_id_from(&headers);
    let Some(source) = &state.plugin_catalog else {
        return Ok(Json(Vec::new()));
    };
    let limit = query.limit.unwrap_or(100).clamp(1, 100);
    let installed = state.plugins.installations().await;
    let entries = source
        .list(query.q.as_deref())
        .await
        .map_err(|e| ApiError::new(e, &request_id))?;
    Ok(Json(
        entries
            .into_iter()
            .take(limit)
            .map(|entry| {
                let installed = installed
                    .iter()
                    .find(|item| item.manifest.id == entry.id)
                    .map(|item| {
                        plugin_response(
                            item.manifest.clone(),
                            item.lifecycle,
                            item.security.clone(),
                        )
                    });
                plugin_catalog_response(entry, installed)
            })
            .collect(),
    ))
}

/// Install an entry selected from the operator-approved catalog. If a trusted
/// package source is configured, the immutable artifact is admitted in the
/// same request; otherwise the manifest is staged as unverified and remains
/// disabled until explicit package admission.
pub async fn install_catalog_plugin(
    State(state): State<AppState>,
    Path(plugin_id): Path<String>,
    headers: HeaderMap,
    Json(body): Json<PluginCatalogInstallRequest>,
) -> Result<(axum::http::StatusCode, Json<PluginResponse>), ApiError> {
    let request_id = request_id_from(&headers);
    let source = state.plugin_catalog.as_ref().ok_or_else(|| {
        ApiError::new(
            DomainError::not_found("plugin catalog is not configured"),
            &request_id,
        )
    })?;
    let entry = source
        .get(&plugin_id)
        .await
        .map_err(|e| ApiError::new(e, &request_id))?
        .ok_or_else(|| {
            ApiError::new(
                DomainError::not_found("plugin catalog entry not found"),
                &request_id,
            )
        })?;
    if body.artifact_digest != entry.artifact_digest {
        return Err(ApiError::new(
            DomainError::validation("plugin catalog entry changed; refresh and select it again"),
            &request_id,
        ));
    }
    let core_contracts = state
        .store
        .list_tool_contracts()
        .await
        .map_err(|e| ApiError::new(e, &request_id))?;
    let plugin_tool_names: std::collections::BTreeSet<String> = entry
        .manifest
        .actions
        .iter()
        .map(|action| action.tool_name(&entry.manifest.namespace))
        .collect();
    if core_contracts
        .iter()
        .any(|contract| plugin_tool_names.contains(&contract.name))
    {
        return Err(ApiError::new(
            DomainError::validation("plugin action name collides with a Core tool contract"),
            &request_id,
        ));
    }
    state
        .plugins
        .register_manifest(entry.manifest.clone())
        .await
        .map_err(|e| ApiError::new(e, &request_id))?;

    if let Some(package_source) = &state.plugin_packages {
        let package = match package_source
            .load_verified(&entry.id, &entry.artifact_digest)
            .await
        {
            Ok(package) => package,
            Err(error) => {
                let _ = state
                    .plugins
                    .quarantine_unverified(&entry.id, error.message.clone())
                    .await;
                return Err(ApiError::new(error, &request_id));
            }
        };
        let manifests_match = serde_json::to_value(package.manifest())
            .ok()
            .zip(serde_json::to_value(&entry.manifest).ok())
            .is_some_and(|(left, right)| left == right);
        if !manifests_match {
            let reason = "catalog manifest does not match verified package";
            let _ = state.plugins.quarantine_unverified(&entry.id, reason).await;
            return Err(ApiError::new(
                DomainError::capability_denied(reason),
                &request_id,
            ));
        }
        state
            .plugins
            .install_verified(package)
            .await
            .map_err(|e| ApiError::new(e, &request_id))?;
    }

    Ok((
        axum::http::StatusCode::CREATED,
        Json(plugin_response(
            entry.manifest,
            PluginLifecycle::Installed,
            state
                .plugins
                .installations()
                .await
                .into_iter()
                .find(|item| item.manifest.id == plugin_id)
                .map(|item| item.security)
                .unwrap_or_else(PluginSecurity::unverified),
        )),
    ))
}

/// Register manifest metadata for catalog review. This endpoint intentionally
/// creates an unverified record: package admission must later supply signed
/// runtime and SBOM evidence before the plugin can be enabled.
pub async fn install_plugin(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(manifest): Json<PluginManifest>,
) -> Result<(axum::http::StatusCode, Json<PluginResponse>), ApiError> {
    let request_id = request_id_from(&headers);
    let plugin_tool_names: std::collections::BTreeSet<String> = manifest
        .actions
        .iter()
        .map(|action| action.tool_name(&manifest.namespace))
        .collect();
    let core_contracts = state
        .store
        .list_tool_contracts()
        .await
        .map_err(|e| ApiError::new(e, &request_id))?;
    if core_contracts
        .iter()
        .any(|contract| plugin_tool_names.contains(&contract.name))
    {
        return Err(ApiError::new(
            DomainError::validation("plugin action name collides with a Core tool contract"),
            &request_id,
        ));
    }
    state
        .plugins
        .register_manifest(manifest.clone())
        .await
        .map_err(|e| ApiError::new(e, &request_id))?;
    Ok((
        axum::http::StatusCode::CREATED,
        Json(plugin_response(
            manifest,
            PluginLifecycle::Installed,
            PluginSecurity::unverified(),
        )),
    ))
}

/// Promote a staged immutable package to `verified`. The package source is
/// configured by the server; callers cannot provide a filesystem path or a
/// public key in this request.
pub async fn admit_plugin_package(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(body): Json<AdmitPluginPackageRequest>,
) -> Result<(axum::http::StatusCode, Json<PluginResponse>), ApiError> {
    let request_id = request_id_from(&headers);
    let source = state.plugin_packages.as_ref().ok_or_else(|| {
        ApiError::new(
            DomainError::not_found("trusted plugin package source is not configured"),
            &request_id,
        )
    })?;
    let package = match source
        .load_verified(&body.plugin_id, &body.artifact_digest)
        .await
    {
        Ok(package) => package,
        Err(error) => {
            let _ = state
                .plugins
                .quarantine_unverified(&body.plugin_id, error.message.clone())
                .await;
            return Err(ApiError::new(error, &request_id));
        }
    };
    let manifest = package.manifest().clone();
    let security = package.security().clone();
    let plugin_tool_names: std::collections::BTreeSet<String> = manifest
        .actions
        .iter()
        .map(|action| action.tool_name(&manifest.namespace))
        .collect();
    let core_contracts = state
        .store
        .list_tool_contracts()
        .await
        .map_err(|e| ApiError::new(e, &request_id))?;
    if core_contracts
        .iter()
        .any(|contract| plugin_tool_names.contains(&contract.name))
    {
        return Err(ApiError::new(
            DomainError::validation("plugin action name collides with a Core tool contract"),
            &request_id,
        ));
    }
    state
        .plugins
        .install_verified(package)
        .await
        .map_err(|e| ApiError::new(e, &request_id))?;
    let lifecycle = state
        .plugins
        .lifecycle(&manifest.id)
        .await
        .unwrap_or(PluginLifecycle::Installed);
    Ok((
        axum::http::StatusCode::CREATED,
        Json(plugin_response(manifest, lifecycle, security)),
    ))
}

/// Stage, health-check and activate a new immutable artifact for an existing
/// plugin id. The previous verified revision remains available to rollback.
pub async fn preview_plugin_upgrade(
    State(state): State<AppState>,
    Path(plugin_id): Path<String>,
    headers: HeaderMap,
    Json(body): Json<UpgradePluginRequest>,
) -> Result<Json<PluginUpgradePreviewResponse>, ApiError> {
    let request_id = request_id_from(&headers);
    let source = state.plugin_packages.as_ref().ok_or_else(|| {
        ApiError::new(
            DomainError::not_found("trusted plugin package source is not configured"),
            &request_id,
        )
    })?;
    let package = source
        .load_verified(&plugin_id, &body.artifact_digest)
        .await
        .map_err(|e| ApiError::new(e, &request_id))?;
    let current = state
        .plugins
        .installations()
        .await
        .into_iter()
        .find(|installation| installation.manifest.id == plugin_id)
        .ok_or_else(|| ApiError::new(DomainError::not_found("plugin not found"), &request_id))?;
    let candidate_manifest = package.manifest().clone();
    let diff = diff_plugin_manifests(&current.manifest, &candidate_manifest)
        .map_err(|e| ApiError::new(e, &request_id))?;
    Ok(Json(PluginUpgradePreviewResponse {
        plugin_id,
        current_version: current.manifest.version,
        candidate_version: candidate_manifest.version,
        artifact_digest: body.artifact_digest,
        security: package.security().clone(),
        diff,
    }))
}

pub async fn upgrade_plugin(
    State(state): State<AppState>,
    Path(plugin_id): Path<String>,
    headers: HeaderMap,
    Json(body): Json<UpgradePluginRequest>,
) -> Result<Json<PluginResponse>, ApiError> {
    let request_id = request_id_from(&headers);
    let source = state.plugin_packages.as_ref().ok_or_else(|| {
        ApiError::new(
            DomainError::not_found("trusted plugin package source is not configured"),
            &request_id,
        )
    })?;
    let package = source
        .load_verified(&plugin_id, &body.artifact_digest)
        .await
        .map_err(|e| ApiError::new(e, &request_id))?;
    let manifest = package.manifest().clone();
    let current = state
        .plugins
        .installations()
        .await
        .into_iter()
        .find(|installation| installation.manifest.id == plugin_id)
        .ok_or_else(|| ApiError::new(DomainError::not_found("plugin not found"), &request_id))?;
    let diff = diff_plugin_manifests(&current.manifest, &manifest)
        .map_err(|e| ApiError::new(e, &request_id))?;
    if diff.requires_reapproval() && !body.acknowledge_manifest_changes {
        return Err(ApiError::new(
            DomainError::capability_denied(
                "manifest changes require an explicit upgrade preview acknowledgement",
            ),
            &request_id,
        ));
    }
    let plugin_tool_names: std::collections::BTreeSet<String> = manifest
        .actions
        .iter()
        .map(|action| action.tool_name(&manifest.namespace))
        .collect();
    let core_contracts = state
        .store
        .list_tool_contracts()
        .await
        .map_err(|e| ApiError::new(e, &request_id))?;
    if core_contracts
        .iter()
        .any(|contract| plugin_tool_names.contains(&contract.name))
    {
        return Err(ApiError::new(
            DomainError::validation("plugin action name collides with a Core tool contract"),
            &request_id,
        ));
    }
    state
        .plugins
        .upgrade_verified(package)
        .await
        .map_err(|e| ApiError::new(e, &request_id))?;
    let installation = state
        .plugins
        .installations()
        .await
        .into_iter()
        .find(|installation| installation.manifest.id == plugin_id)
        .ok_or_else(|| ApiError::new(DomainError::not_found("plugin not found"), &request_id))?;
    Ok(Json(plugin_response(
        installation.manifest,
        installation.lifecycle,
        installation.security,
    )))
}

pub async fn rollback_plugin(
    State(state): State<AppState>,
    Path(plugin_id): Path<String>,
    headers: HeaderMap,
) -> Result<Json<PluginResponse>, ApiError> {
    let request_id = request_id_from(&headers);
    state
        .plugins
        .rollback(&plugin_id)
        .await
        .map_err(|e| ApiError::new(e, &request_id))?;
    let installation = state
        .plugins
        .installations()
        .await
        .into_iter()
        .find(|installation| installation.manifest.id == plugin_id)
        .ok_or_else(|| ApiError::new(DomainError::not_found("plugin not found"), &request_id))?;
    Ok(Json(plugin_response(
        installation.manifest,
        installation.lifecycle,
        installation.security,
    )))
}

pub async fn plugin_health(
    State(state): State<AppState>,
    Path(plugin_id): Path<String>,
    headers: HeaderMap,
) -> Result<Json<PluginHealth>, ApiError> {
    let request_id = request_id_from(&headers);
    let health = state
        .plugins
        .health(&plugin_id)
        .await
        .map_err(|e| ApiError::new(e, &request_id))?;
    Ok(Json(health))
}

pub async fn enable_plugin(
    State(state): State<AppState>,
    Path(plugin_id): Path<String>,
    headers: HeaderMap,
) -> Result<axum::http::StatusCode, ApiError> {
    let request_id = request_id_from(&headers);
    state
        .plugins
        .enable(&plugin_id)
        .await
        .map_err(|e| ApiError::new(e, &request_id))?;
    Ok(axum::http::StatusCode::NO_CONTENT)
}

pub async fn disable_plugin(
    State(state): State<AppState>,
    Path(plugin_id): Path<String>,
    headers: HeaderMap,
) -> Result<axum::http::StatusCode, ApiError> {
    let request_id = request_id_from(&headers);
    state
        .plugins
        .disable(&plugin_id)
        .await
        .map_err(|e| ApiError::new(e, &request_id))?;
    Ok(axum::http::StatusCode::NO_CONTENT)
}

pub async fn bind_plugin(
    State(state): State<AppState>,
    Path((slug, plugin_id)): Path<(String, String)>,
    headers: HeaderMap,
    Json(body): Json<BindPluginRequest>,
) -> Result<axum::http::StatusCode, ApiError> {
    let request_id = request_id_from(&headers);
    let workspace = state
        .store
        .get_workspace_by_slug(&slug)
        .await
        .map_err(|e| ApiError::new(e, &request_id))?;
    state
        .plugins
        .bind_workspace_for(
            &plugin_id,
            PluginBinding {
                workspace_id: workspace.id,
                packs: body.packs,
                credential_refs: body.credential_refs,
                connections: body.connections,
            },
        )
        .await
        .map_err(|e| ApiError::new(e, &request_id))?;
    Ok(axum::http::StatusCode::NO_CONTENT)
}

pub async fn unbind_plugin(
    State(state): State<AppState>,
    Path((slug, plugin_id)): Path<(String, String)>,
    headers: HeaderMap,
) -> Result<axum::http::StatusCode, ApiError> {
    let request_id = request_id_from(&headers);
    let workspace = state
        .store
        .get_workspace_by_slug(&slug)
        .await
        .map_err(|e| ApiError::new(e, &request_id))?;
    state
        .plugins
        .unbind_workspace(&plugin_id, workspace.id)
        .await
        .map_err(|e| ApiError::new(e, &request_id))?;
    Ok(axum::http::StatusCode::NO_CONTENT)
}

pub async fn list_workspaces(
    State(state): State<AppState>,
    actor: Option<Extension<crate::workspace_sharing::HumanActor>>,
    headers: HeaderMap,
) -> Result<Json<Vec<WorkspaceResponse>>, ApiError> {
    let request_id = request_id_from(&headers);
    let workspaces = match &actor {
        Some(Extension(actor)) => state.store.user_workspaces(actor.0).await,
        None => state.store.list_workspaces().await,
    }
    .map_err(|e| ApiError::new(e, &request_id))?;
    let stats = state
        .store
        .workspace_stats()
        .await
        .map_err(|e| ApiError::new(e, &request_id))?;
    let mut out = Vec::new();
    for w in workspaces {
        let role = if let Some(Extension(actor)) = &actor {
            Some(
                state
                    .store
                    .workspace_member(w.id, actor.0)
                    .await
                    .map_err(|e| ApiError::new(e, &request_id))?
                    .role,
            )
        } else {
            None
        };
        let stat = stats.get(&w.id).cloned().unwrap_or_default();
        out.push(WorkspaceResponse {
            id: w.id.to_string(),
            slug: w.slug,
            display_name: w.display_name,
            role,
            member_count: stat.member_count,
            application_count: stat.application_count,
            last_activity_at: stat.last_activity_at,
        });
    }
    Ok(Json(out))
}

pub async fn create_workspace(
    State(state): State<AppState>,
    actor: Option<Extension<crate::workspace_sharing::HumanActor>>,
    headers: HeaderMap,
    Json(body): Json<CreateWorkspaceRequest>,
) -> Result<(axum::http::StatusCode, Json<WorkspaceResponse>), ApiError> {
    let request_id = request_id_from(&headers);

    validate_slug(&body.slug).map_err(|e| ApiError::new(e, &request_id))?;
    let ws = Workspace {
        id: WorkspaceId::new(),
        slug: body.slug.clone(),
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
    // Capability changes alter the Agent-visible tool surface. Notify the
    // MCP SSE stream, while keeping call-time policy as the source of truth.
    state.plugins.notify_workspace_catalog_changed(ws.id);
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
    let result = state
        .store
        .revoke_capability(ws.id, id, &context)
        .await
        .map_err(|error| ApiError::new(error, request_id))?;
    if result.newly_revoked {
        state.plugins.notify_workspace_catalog_changed(ws.id);
    }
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

#[derive(Debug, Deserialize)]
pub struct CreateProxyRuleRequest {
    pub slug: String,
    pub upstream_base_url: String,
    pub allowed_methods: Vec<String>,
    #[serde(default = "default_path_prefix")]
    pub allowed_path_prefix: String,
    #[serde(default)]
    pub allowed_headers: Vec<String>,
    pub credential_ref: String,
    #[serde(default = "default_injection_mode")]
    pub injection_mode: String,
    #[serde(default)]
    pub injection_name: Option<String>,
    #[serde(default = "default_timeout_ms")]
    pub timeout_ms: u32,
    #[serde(default = "default_max_response_bytes")]
    pub max_response_bytes: u32,
}

fn default_path_prefix() -> String {
    "/".into()
}
fn default_injection_mode() -> String {
    "bearer".into()
}
fn default_timeout_ms() -> u32 {
    10_000
}
fn default_max_response_bytes() -> u32 {
    1_000_000
}

#[derive(Debug, Serialize)]
pub struct ProxyRuleResponse {
    pub id: String,
    pub slug: String,
    pub upstream_base_url: String,
    pub allowed_methods: Vec<String>,
    pub allowed_path_prefix: String,
    pub allowed_headers: Vec<String>,
    pub credential_ref: String,
    pub injection_mode: String,
    pub injection_name: Option<String>,
    pub timeout_ms: u32,
    pub max_response_bytes: u32,
}

fn proxy_rule_response(r: &veilway_domain::ProxyRule) -> ProxyRuleResponse {
    ProxyRuleResponse {
        id: r.id.to_string(),
        slug: r.slug.clone(),
        upstream_base_url: r.upstream_base_url.clone(),
        allowed_methods: r.allowed_methods.clone(),
        allowed_path_prefix: r.allowed_path_prefix.clone(),
        allowed_headers: r.allowed_headers.clone(),
        credential_ref: r.credential_ref.clone(),
        injection_mode: r.injection_mode.as_str().to_string(),
        injection_name: r.injection_name.clone(),
        timeout_ms: r.timeout_ms,
        max_response_bytes: r.max_response_bytes,
    }
}

pub async fn create_proxy_rule(
    State(state): State<AppState>,
    Path(slug): Path<String>,
    headers: HeaderMap,
    Json(body): Json<CreateProxyRuleRequest>,
) -> Result<(axum::http::StatusCode, Json<ProxyRuleResponse>), ApiError> {
    let request_id = request_id_from(&headers);
    let ws = state
        .store
        .get_workspace_by_slug(&slug)
        .await
        .map_err(|e| ApiError::new(e, &request_id))?;

    validate_slug(&body.slug).map_err(|e| ApiError::new(e, &request_id))?;
    let injection_mode =
        veilway_domain::InjectionMode::parse(&body.injection_mode).ok_or_else(|| {
            ApiError::new(
                DomainError::validation("injection_mode must be bearer|header|query_param"),
                &request_id,
            )
        })?;
    if body.allowed_methods.is_empty() {
        return Err(ApiError::new(
            DomainError::validation("allowed_methods must not be empty"),
            &request_id,
        ));
    }
    let methods: Vec<String> = body
        .allowed_methods
        .iter()
        .map(|m| m.to_ascii_uppercase())
        .collect();
    if methods.iter().any(|m| {
        !matches!(
            m.as_str(),
            "GET" | "POST" | "PUT" | "PATCH" | "DELETE" | "HEAD" | "OPTIONS"
        )
    }) {
        return Err(ApiError::new(
            DomainError::validation("unsupported http method in allowed_methods"),
            &request_id,
        ));
    }
    let base = body.upstream_base_url.trim_end_matches('/');
    if !(base.starts_with("https://") || base.starts_with("http://")) || base.contains(' ') {
        return Err(ApiError::new(
            DomainError::validation("upstream_base_url must be an http(s) origin"),
            &request_id,
        ));
    }
    if !body.allowed_path_prefix.starts_with('/') {
        return Err(ApiError::new(
            DomainError::validation("allowed_path_prefix must start with '/'"),
            &request_id,
        ));
    }

    let rule = veilway_domain::ProxyRule {
        id: ConnectorId::new(),
        workspace_id: ws.id,
        slug: body.slug,
        upstream_base_url: base.to_string(),
        allowed_methods: methods,
        allowed_path_prefix: body.allowed_path_prefix,
        allowed_headers: body
            .allowed_headers
            .iter()
            .map(|h| h.to_ascii_lowercase())
            .collect(),
        credential_ref: body.credential_ref,
        injection_mode,
        injection_name: body.injection_name,
        timeout_ms: body.timeout_ms.clamp(100, 60_000),
        max_response_bytes: body.max_response_bytes.clamp(1, 10_000_000),
        created_at: OffsetDateTime::now_utc(),
    };
    state
        .store
        .create_proxy_rule(&rule)
        .await
        .map_err(|e| ApiError::new(e, &request_id))?;
    Ok((
        axum::http::StatusCode::CREATED,
        Json(proxy_rule_response(&rule)),
    ))
}

pub async fn list_proxy_rules(
    State(state): State<AppState>,
    Path(slug): Path<String>,
    headers: HeaderMap,
) -> Result<Json<Vec<ProxyRuleResponse>>, ApiError> {
    let request_id = request_id_from(&headers);
    let ws = state
        .store
        .get_workspace_by_slug(&slug)
        .await
        .map_err(|e| ApiError::new(e, &request_id))?;
    let rules = state
        .store
        .list_proxy_rules(ws.id)
        .await
        .map_err(|e| ApiError::new(e, &request_id))?;
    Ok(Json(rules.iter().map(proxy_rule_response).collect()))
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
    let events = state
        .store
        .list_audit_events_filtered(
            ws.id,
            &veilway_persistence::AuditFilter {
                limit: q.limit.min(200),
                offset: q.offset,
                status: q.status,
                user_id: q.user_id,
                application_id: q.application_id,
                client_type: q.client_type,
                since: q
                    .since
                    .and_then(|epoch| OffsetDateTime::from_unix_timestamp(epoch).ok()),
            },
        )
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
    Ok(Json(serde_json::json!({ "events": body })))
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
) -> Result<Json<Vec<CredentialSummaryResponse>>, ApiError> {
    let request_id = request_id_from(&headers);
    let ws = state
        .store
        .get_workspace_by_slug(&slug)
        .await
        .map_err(|e| ApiError::new(e, &request_id))?;

    let list = state
        .store
        .list_credentials(ws.id)
        .await
        .map_err(|e| ApiError::new(e, &request_id))?;

    Ok(Json(
        list.into_iter()
            .map(CredentialSummaryResponse::from)
            .collect(),
    ))
}

pub async fn get_credential(
    State(state): State<AppState>,
    Path((slug, id)): Path<(String, String)>,
    headers: HeaderMap,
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
        .ok_or_else(|| {
            ApiError::new(DomainError::not_found("credential not found"), &request_id)
        })?;

    Ok(Json(CredentialSummaryResponse::from(summary)))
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

    if context.issuer == "veilway:local" {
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
    }
    .map_err(|e| ApiError::new(e, &request_id))?;

    Ok(axum::http::StatusCode::NO_CONTENT)
}

pub async fn reveal_credential(
    State(state): State<AppState>,
    Path((slug, id)): Path<(String, String)>,
    headers: HeaderMap,
    Extension(context): Extension<veilway_persistence::AdminMutationContext>,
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

    let res = state
        .store
        .reveal_credential(ws.id, cred_id)
        .await
        .map_err(|e| ApiError::new(e, &request_id))?
        .ok_or_else(|| {
            ApiError::new(DomainError::not_found("credential not found"), &request_id)
        })?;

    // Fail-closed audit emission: must persist before returning decrypted secret.
    let audit_event = veilway_persistence::AdminAuthEvent {
        id: uuid::Uuid::now_v7().to_string(),
        issuer: Some(context.issuer.clone()),
        subject: Some(context.subject.clone()),
        session_id: context.session_id.clone(),
        action: "credential.reveal".to_string(),
        outcome: "success".to_string(),
        method: Some("POST".to_string()),
        route: Some(format!("/api/v1/workspaces/{slug}/credentials/{id}/reveal")),
        request_id: request_id.clone(),
        occurred_at: time::OffsetDateTime::now_utc().unix_timestamp(),
        workspace_id: Some(ws.id),
        capability_id: None,
    };

    state
        .store
        .append_admin_auth_event(&audit_event)
        .await
        .map_err(|e| ApiError::new(e, &request_id))?;

    Ok(Json(res.1))
}
