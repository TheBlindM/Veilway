//! Control-plane REST API, DTOs, single-gateway SSH host-key verification, and
//! coordinator for generic Resource Sync Sources (`ADR-0033`).

pub mod http_client;
pub mod jumpserver;
pub mod provider;
pub mod scheduler;

pub use provider::{
    ProviderContext, ProviderSnapshot, ResourceSyncError, ResourceSyncOrganization,
    ResourceSyncProvider, SyncErrorCode, SyncedResourceCandidate, provider_for_kind,
};
pub use scheduler::{run_due_resource_syncs_once, spawn_resource_sync_scheduler};

use std::time::Duration;

use axum::{
    Extension, Json,
    body::Bytes,
    extract::{Path, Query, State},
    http::{HeaderMap, StatusCode},
};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use time::OffsetDateTime;
use veilway_domain::{
    ConnectionRoute, ConnectionStage, CredentialId, DomainError, ErrorCode, NetworkEndpoint,
    ResourceSyncSourceId, UserId, Workspace, WorkspaceId, validate_host_key_pin,
};
use veilway_persistence::{
    AdminAuthEvent, AdminMutationContext,
    resource_sync::{
        CommitResourceSyncInput, DeleteResourceSyncMode, FolderMapping, NewResourceSyncSource,
        RESOURCE_SYNC_LEASE_DURATION_SECONDS, ResourceSyncSourcePatch, ResourceSyncSourceRecord,
        SyncedApplicationCandidate,
    },
};

use crate::{
    AppState,
    admin_auth::AdminAuth,
    error::{ApiError, request_id_from},
    native_routing,
};

use http_client::{SYNC_REQUEST_TIMEOUT, validate_sync_site_policy};

fn deserialize_double_option<'de, T, D>(deserializer: D) -> Result<Option<Option<T>>, D::Error>
where
    T: Deserialize<'de>,
    D: serde::Deserializer<'de>,
{
    Option::<T>::deserialize(deserializer).map(Some)
}

fn default_provider_kind() -> String {
    "jumpserver".into()
}

fn fmt_epoch_rfc3339(epoch: i64) -> String {
    OffsetDateTime::from_unix_timestamp(epoch)
        .unwrap_or_else(|_| OffsetDateTime::now_utc())
        .format(&time::format_description::well_known::Rfc3339)
        .unwrap_or_default()
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ResourceSyncSourceResponse {
    pub id: String,
    pub workspace_id: String,
    pub name: String,
    pub provider_kind: String,
    pub api_base_url: String,
    pub allow_insecure_http: bool,
    pub tls_ca_pem: Option<String>,
    pub gateway_host: String,
    pub gateway_port: u16,
    pub gateway_host_key_sha256: String,
    pub ssh_credential_id: String,
    pub totp_credential_id: Option<String>,
    pub access_key_credential_id: Option<String>,
    pub organization_id: Option<String>,
    pub organization_name: Option<String>,
    pub root_group_name: Option<String>,
    pub folder_mappings: Vec<FolderMapping>,
    pub default_enabled: bool,
    pub schedule_enabled: bool,
    pub schedule_interval_minutes: Option<u32>,
    pub synced_application_count: u64,
    pub unavailable_application_count: u64,
    pub last_synced_at: Option<String>,
    pub next_run_at: Option<String>,
    pub sync_in_progress: bool,
    pub last_error_code: Option<String>,
    pub last_error_message: Option<String>,
    pub created_at: String,
    pub updated_at: String,
}

impl ResourceSyncSourceResponse {
    pub fn from_record(rec: ResourceSyncSourceRecord, now_epoch: i64) -> Self {
        let in_progress = rec.sync_in_progress(now_epoch);
        Self {
            id: rec.id.to_string(),
            workspace_id: rec.workspace_id.to_string(),
            name: rec.name,
            provider_kind: rec.provider_kind,
            api_base_url: rec.api_base_url,
            allow_insecure_http: rec.allow_insecure_http,
            tls_ca_pem: rec.tls_ca_pem,
            gateway_host: rec.gateway_host,
            gateway_port: rec.gateway_port,
            gateway_host_key_sha256: rec.gateway_host_key_sha256,
            ssh_credential_id: rec.ssh_credential_id.to_string(),
            totp_credential_id: rec.totp_credential_id.map(|id| id.to_string()),
            access_key_credential_id: rec.access_key_credential_id.map(|id| id.to_string()),
            organization_id: rec.organization_id,
            organization_name: rec.organization_name,
            root_group_name: rec.root_group_name,
            folder_mappings: rec.folder_mappings,
            default_enabled: rec.default_enabled,
            schedule_enabled: rec.schedule_enabled,
            schedule_interval_minutes: rec.schedule_interval_minutes,
            synced_application_count: rec.synced_application_count,
            unavailable_application_count: rec.unavailable_application_count,
            last_synced_at: rec.last_synced_at.map(fmt_epoch_rfc3339),
            next_run_at: rec.next_run_at.map(fmt_epoch_rfc3339),
            sync_in_progress: in_progress,
            last_error_code: rec.last_error_code,
            last_error_message: rec.last_error_message,
            created_at: fmt_epoch_rfc3339(rec.created_at),
            updated_at: fmt_epoch_rfc3339(rec.updated_at),
        }
    }
}

#[derive(Deserialize)]
pub struct CreateResourceSyncSourceInput {
    pub name: String,
    #[serde(default = "default_provider_kind")]
    pub provider_kind: String,
    pub api_base_url: String,
    #[serde(default)]
    pub allow_insecure_http: bool,
    #[serde(default)]
    pub confirm_insecure_http_risk: bool,
    #[serde(default)]
    pub tls_ca_pem: Option<String>,
    pub gateway_host: String,
    pub gateway_port: u16,
    #[serde(default)]
    pub gateway_host_key_sha256: Option<String>,
    pub ssh_credential_id: String,
    #[serde(default)]
    pub totp_credential_id: Option<String>,
    #[serde(default)]
    pub access_key_credential_id: Option<String>,
    #[serde(default)]
    pub organization_id: Option<String>,
    #[serde(default)]
    pub organization_name: Option<String>,
    #[serde(default)]
    pub root_group_name: Option<String>,
    #[serde(default)]
    pub default_enabled: bool,
    #[serde(default)]
    pub schedule_enabled: bool,
    #[serde(default)]
    pub schedule_interval_minutes: Option<u32>,
}

#[derive(Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UpdateResourceSyncSourceInput {
    #[serde(default)]
    pub name: Option<String>,
    #[serde(default)]
    pub api_base_url: Option<String>,
    #[serde(default)]
    pub allow_insecure_http: Option<bool>,
    #[serde(default)]
    pub confirm_insecure_http_risk: bool,
    #[serde(default, deserialize_with = "deserialize_double_option")]
    pub tls_ca_pem: Option<Option<String>>,
    #[serde(default)]
    pub gateway_host: Option<String>,
    #[serde(default)]
    pub gateway_port: Option<u16>,
    #[serde(default, deserialize_with = "deserialize_double_option")]
    pub gateway_host_key_sha256: Option<Option<String>>,
    #[serde(default)]
    pub ssh_credential_id: Option<String>,
    #[serde(default, deserialize_with = "deserialize_double_option")]
    pub totp_credential_id: Option<Option<String>>,
    #[serde(default, deserialize_with = "deserialize_double_option")]
    pub access_key_credential_id: Option<Option<String>>,
    #[serde(default, deserialize_with = "deserialize_double_option")]
    pub organization_id: Option<Option<String>>,
    #[serde(default, deserialize_with = "deserialize_double_option")]
    pub organization_name: Option<Option<String>>,
    #[serde(default, deserialize_with = "deserialize_double_option")]
    pub root_group_name: Option<Option<String>>,
    #[serde(default)]
    pub default_enabled: Option<bool>,
    #[serde(default)]
    pub schedule_enabled: Option<bool>,
    #[serde(default, deserialize_with = "deserialize_double_option")]
    pub schedule_interval_minutes: Option<Option<u32>>,
}

#[derive(Deserialize)]
#[serde(tag = "mode", rename_all = "snake_case")]
pub enum ResourceSyncAuthInput {
    AccessKey {
        #[serde(default)]
        credential_id: Option<String>,
    },
    BearerToken {
        token: String,
    },
    Continuation {
        token: String,
    },
    WebPassword {
        username: String,
        password: String,
        #[serde(default)]
        otp_code: Option<String>,
        #[serde(default)]
        use_bound_totp: bool,
    },
}

#[derive(Default, Deserialize)]
pub struct RunResourceSyncInput {
    #[serde(default)]
    pub auth: Option<ResourceSyncAuthInput>,
    #[serde(default)]
    pub organization_id: Option<String>,
    #[serde(default)]
    pub organization_name: Option<String>,
    #[serde(default)]
    pub save_organization: Option<bool>,
    #[serde(default)]
    pub folder_mappings: Option<Vec<FolderMapping>>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DiscoverOrganizationsResponse {
    pub organizations: Vec<ResourceSyncOrganization>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ResourceSyncRunResult {
    pub source_id: String,
    pub organization_id: Option<String>,
    pub organization_name: Option<String>,
    pub created_count: usize,
    pub updated_count: usize,
    pub unchanged_count: usize,
    pub restored_count: usize,
    pub deactivated_count: usize,
    pub out_of_scope_count: usize,
    pub groups_created_count: usize,
    pub skipped_count: usize,
    pub synced_at: String,
    pub source: ResourceSyncSourceResponse,
}

#[derive(Default, Deserialize)]
pub struct DeleteResourceSyncQuery {
    #[serde(default)]
    pub mode: Option<String>,
}

fn validate_source_name(raw: &str) -> Result<String, DomainError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.chars().count() > 80 || trimmed.chars().any(char::is_control) {
        return Err(DomainError::validation(
            "resource sync source name must be between 1 and 80 characters without control characters",
        ));
    }
    Ok(trimmed.to_owned())
}

fn normalize_opt_text(
    raw: Option<String>,
    max_chars: usize,
    label: &str,
) -> Result<Option<String>, DomainError> {
    let Some(val) = raw else {
        return Ok(None);
    };
    let trimmed = val.trim();
    if trimmed.is_empty() {
        return Ok(None);
    }
    if trimmed.chars().count() > max_chars || trimmed.chars().any(char::is_control) {
        return Err(DomainError::validation(format!(
            "{label} must not exceed {max_chars} characters or contain control characters"
        )));
    }
    Ok(Some(trimmed.to_owned()))
}

fn parse_credential_id(raw: &str, label: &str) -> Result<CredentialId, DomainError> {
    let trimmed = raw.trim();
    trimmed
        .strip_prefix("cred_")
        .unwrap_or(trimmed)
        .parse::<CredentialId>()
        .map_err(|_| DomainError::validation(format!("invalid {label} credential id")))
}

fn parse_opt_credential_id(
    raw: Option<String>,
    label: &str,
) -> Result<Option<CredentialId>, DomainError> {
    match raw.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
        None => Ok(None),
        Some(s) => parse_credential_id(s, label).map(Some),
    }
}

/// Parse either `{ "auth": { "mode": "..." }, ... }`, `{ "mode": "...", ... }`,
/// or `{}` / empty body (which defaults to bound `access_key` authentication).
fn parse_run_sync_body(raw: &Bytes) -> Result<RunResourceSyncInput, DomainError> {
    if raw.is_empty() || raw.iter().all(u8::is_ascii_whitespace) {
        return Ok(RunResourceSyncInput::default());
    }
    if raw.len() > 64 * 1024 {
        return Err(DomainError::validation("request body exceeds 64 KiB"));
    }
    let val: Value = serde_json::from_slice(raw)
        .map_err(|_| DomainError::validation("invalid JSON request body"))?;
    let Some(obj) = val.as_object() else {
        return Err(DomainError::validation(
            "request body must be a JSON object",
        ));
    };
    if obj.get("auth").is_none() && obj.get("mode").is_some() {
        let mut auth_map = serde_json::Map::new();
        for key in [
            "mode",
            "credential_id",
            "token",
            "username",
            "password",
            "otp_code",
            "use_bound_totp",
        ] {
            if let Some(v) = obj.get(key) {
                auth_map.insert(key.to_owned(), v.clone());
            }
        }
        let auth: ResourceSyncAuthInput = serde_json::from_value(Value::Object(auth_map))
            .map_err(|_| DomainError::validation("invalid resource sync auth input"))?;
        let mut input: RunResourceSyncInput = serde_json::from_value(val)
            .map_err(|_| DomainError::validation("invalid resource sync request payload"))?;
        input.auth = Some(auth);
        return Ok(input);
    }
    serde_json::from_value(val)
        .map_err(|_| DomainError::validation("invalid resource sync request payload"))
}

async fn resolve_authorized_scope(
    state: &AppState,
    slug: &str,
    context: &AdminMutationContext,
    request_id: &str,
) -> Result<(Workspace, Option<UserId>, String), ApiError> {
    let fail = |e| ApiError::new(e, request_id);
    let ws = state
        .store
        .get_workspace_by_slug(slug)
        .await
        .map_err(fail)?;
    match &state.admin_auth {
        AdminAuth::Local(_) => {
            let uid: UserId = context.subject.parse().map_err(|_| {
                fail(DomainError::capability_denied(
                    "Personal account session required",
                ))
            })?;
            if ws.slug != format!("ws-{uid}") {
                return Err(fail(DomainError::capability_denied(
                    "Manage resource sync sources in your personal scope",
                )));
            }
            Ok((ws, Some(uid), format!("user:{uid}")))
        }
        AdminAuth::Oidc(_) => Ok((ws, None, format!("user:{}", context.subject))),
    }
}

/// Dial `gateway_host:gateway_port` once via `veilway_connect` SSH host-key discovery.
/// If `expected_pin` is omitted/empty, returns the discovered `SHA256:...` fingerprint (TOFU).
/// If `expected_pin` is supplied, validates syntax (`400`) and verifies exact match (`502` on mismatch).
async fn verify_or_discover_gateway_host_key(
    state: &AppState,
    workspace_id: WorkspaceId,
    gateway_host: &str,
    gateway_port: u16,
    expected_pin: Option<&str>,
    request_id: &str,
) -> Result<String, ApiError> {
    let fail = |e| ApiError::new(e, request_id);
    let endpoint = NetworkEndpoint {
        host: gateway_host.trim().to_owned(),
        port: gateway_port,
    };
    endpoint.validate().map_err(fail)?;

    let cleaned_expected = expected_pin.map(str::trim).filter(|s| !s.is_empty());
    if let Some(pin) = cleaned_expected {
        validate_host_key_pin(pin).map_err(fail)?;
    }

    let dialer = native_routing::dialer(state, workspace_id)
        .await
        .map_err(fail)?;
    let (discovered, _) = tokio::time::timeout(
        Duration::from_secs(15),
        dialer.discover_ssh_route(&endpoint, &ConnectionRoute::default(), None),
    )
    .await
    .map_err(|_| {
        fail(
            DomainError::new(
                ErrorCode::UpstreamUnavailable,
                "Gateway SSH host key discovery timed out",
            )
            .at_connection_stage(ConnectionStage::Timeout),
        )
    })?
    .map_err(fail)?;

    if let Some(expected) = cleaned_expected
        && discovered != expected
    {
        return Err(fail(
            DomainError::new(
                ErrorCode::UpstreamUnavailable,
                "Gateway SSH host key fingerprint does not match the expected SHA256 pin",
            )
            .at_connection_stage(ConnectionStage::HostKey),
        ));
    }

    Ok(discovered)
}

fn sync_management_event(
    context: &AdminMutationContext,
    workspace: WorkspaceId,
    action: &str,
    source_id: ResourceSyncSourceId,
    suffix: &str,
) -> AdminAuthEvent {
    AdminAuthEvent {
        id: uuid::Uuid::now_v7().to_string(),
        issuer: Some(context.issuer.clone()),
        subject: Some(context.subject.clone()),
        session_id: context.session_id.clone(),
        action: action.into(),
        outcome: "success".into(),
        method: Some(context.method.clone()),
        route: Some(format!(
            "/api/v1/workspaces/{{slug}}/resource-sync-sources/{source_id}{suffix}"
        )),
        request_id: context.request_id.clone(),
        occurred_at: OffsetDateTime::now_utc().unix_timestamp(),
        workspace_id: Some(workspace),
        capability_id: None,
    }
}

/// `GET /api/v1/workspaces/{slug}/resource-sync-sources`
pub async fn list(
    State(state): State<AppState>,
    Path(slug): Path<String>,
    Extension(context): Extension<AdminMutationContext>,
    headers: HeaderMap,
) -> Result<Json<Vec<ResourceSyncSourceResponse>>, ApiError> {
    let request_id = request_id_from(&headers);
    let (ws, _, _) = resolve_authorized_scope(&state, &slug, &context, &request_id).await?;
    let now_epoch = OffsetDateTime::now_utc().unix_timestamp();
    let records = state
        .store
        .list_resource_sync_sources(ws.id)
        .await
        .map_err(|e| ApiError::new(e, &request_id))?;
    Ok(Json(
        records
            .into_iter()
            .map(|r| ResourceSyncSourceResponse::from_record(r, now_epoch))
            .collect(),
    ))
}

/// `GET /api/v1/workspaces/{slug}/resource-sync-sources/{id}`
pub async fn get(
    State(state): State<AppState>,
    Path((slug, id)): Path<(String, ResourceSyncSourceId)>,
    Extension(context): Extension<AdminMutationContext>,
    headers: HeaderMap,
) -> Result<Json<ResourceSyncSourceResponse>, ApiError> {
    let request_id = request_id_from(&headers);
    let (ws, _, _) = resolve_authorized_scope(&state, &slug, &context, &request_id).await?;
    let now_epoch = OffsetDateTime::now_utc().unix_timestamp();
    let record = state
        .store
        .get_resource_sync_source(ws.id, id)
        .await
        .map_err(|e| ApiError::new(e, &request_id))?
        .ok_or_else(|| {
            ApiError::new(
                DomainError::not_found("resource sync source not found"),
                &request_id,
            )
        })?;
    Ok(Json(ResourceSyncSourceResponse::from_record(
        record, now_epoch,
    )))
}

/// `POST /api/v1/workspaces/{slug}/resource-sync-sources`
pub async fn create(
    State(state): State<AppState>,
    Path(slug): Path<String>,
    Extension(context): Extension<AdminMutationContext>,
    headers: HeaderMap,
    Json(body): Json<CreateResourceSyncSourceInput>,
) -> Result<(StatusCode, Json<ResourceSyncSourceResponse>), ApiError> {
    let request_id = request_id_from(&headers);
    let fail = |e| ApiError::new(e, &request_id);
    let (ws, owner_user_id, created_by) =
        resolve_authorized_scope(&state, &slug, &context, &request_id).await?;

    let name = validate_source_name(&body.name).map_err(fail)?;
    let provider_kind = body.provider_kind.trim().to_ascii_lowercase();
    provider_for_kind(&provider_kind).map_err(fail)?;

    let validated_site = validate_sync_site_policy(
        &state,
        &body.api_base_url,
        body.allow_insecure_http,
        body.tls_ca_pem.as_deref(),
        true,
        body.confirm_insecure_http_risk,
        &request_id,
    )
    .await?;

    let ssh_credential_id = parse_credential_id(&body.ssh_credential_id, "SSH").map_err(fail)?;
    let totp_credential_id =
        parse_opt_credential_id(body.totp_credential_id, "TOTP").map_err(fail)?;
    let access_key_credential_id =
        parse_opt_credential_id(body.access_key_credential_id, "access_key").map_err(fail)?;
    let organization_id =
        normalize_opt_text(body.organization_id, 128, "organization_id").map_err(fail)?;
    let organization_name =
        normalize_opt_text(body.organization_name, 128, "organization_name").map_err(fail)?;
    let root_group_name =
        normalize_opt_text(body.root_group_name, 64, "root_group_name").map_err(fail)?;

    let gateway_host = body.gateway_host.trim().to_owned();
    let pinned_host_key = verify_or_discover_gateway_host_key(
        &state,
        ws.id,
        &gateway_host,
        body.gateway_port,
        body.gateway_host_key_sha256.as_deref(),
        &request_id,
    )
    .await?;

    let source_id = ResourceSyncSourceId::new();
    let now_epoch = OffsetDateTime::now_utc().unix_timestamp();
    let event = sync_management_event(
        &context,
        ws.id,
        "resource_sync_source.created",
        source_id,
        "",
    );
    let created = state
        .store
        .create_resource_sync_source(
            &NewResourceSyncSource {
                id: source_id,
                workspace_id: ws.id,
                owner_user_id,
                created_by,
                name,
                provider_kind,
                api_base_url: validated_site.normalized_base_url,
                allow_insecure_http: validated_site.allow_insecure_http,
                tls_ca_pem: validated_site.tls_ca_pem,
                gateway_host,
                gateway_port: body.gateway_port,
                gateway_host_key_sha256: pinned_host_key,
                ssh_credential_id,
                totp_credential_id,
                access_key_credential_id,
                organization_id,
                organization_name,
                root_group_name,
                default_enabled: body.default_enabled,
                schedule_enabled: body.schedule_enabled,
                schedule_interval_minutes: body.schedule_interval_minutes,
                now_epoch,
            },
            Some(&event),
        )
        .await
        .map_err(fail)?;

    Ok((
        StatusCode::CREATED,
        Json(ResourceSyncSourceResponse::from_record(created, now_epoch)),
    ))
}

/// `PATCH /api/v1/workspaces/{slug}/resource-sync-sources/{id}`
pub async fn update(
    State(state): State<AppState>,
    Path((slug, id)): Path<(String, ResourceSyncSourceId)>,
    Extension(context): Extension<AdminMutationContext>,
    headers: HeaderMap,
    Json(body): Json<UpdateResourceSyncSourceInput>,
) -> Result<Json<ResourceSyncSourceResponse>, ApiError> {
    let request_id = request_id_from(&headers);
    let fail = |e| ApiError::new(e, &request_id);
    let (ws, _, _) = resolve_authorized_scope(&state, &slug, &context, &request_id).await?;

    let current = state
        .store
        .get_resource_sync_source(ws.id, id)
        .await
        .map_err(fail)?
        .ok_or_else(|| fail(DomainError::not_found("resource sync source not found")))?;

    let name = body
        .name
        .as_deref()
        .map(validate_source_name)
        .transpose()
        .map_err(fail)?;

    let site_changed = body.api_base_url.is_some()
        || body.allow_insecure_http.is_some()
        || body.tls_ca_pem.is_some();
    let (api_base_url, allow_insecure_http, tls_ca_pem) = if site_changed {
        let next_url = body
            .api_base_url
            .as_deref()
            .unwrap_or(&current.api_base_url);
        let next_allow_http = body
            .allow_insecure_http
            .unwrap_or(current.allow_insecure_http);
        let next_ca = match &body.tls_ca_pem {
            Some(v) => v.as_deref(),
            None => current.tls_ca_pem.as_deref(),
        };
        let was_already_confirmed_same_http = current.allow_insecure_http
            && current.api_base_url.starts_with("http://")
            && next_url.trim().trim_end_matches('/') == current.api_base_url;
        let validated = validate_sync_site_policy(
            &state,
            next_url,
            next_allow_http,
            next_ca,
            !was_already_confirmed_same_http,
            body.confirm_insecure_http_risk,
            &request_id,
        )
        .await?;
        (
            Some(validated.normalized_base_url),
            Some(validated.allow_insecure_http),
            Some(validated.tls_ca_pem),
        )
    } else {
        (None, None, None)
    };

    let next_gw_host = body
        .gateway_host
        .as_deref()
        .map(str::trim)
        .unwrap_or(&current.gateway_host)
        .to_owned();
    let next_gw_port = body.gateway_port.unwrap_or(current.gateway_port);
    let endpoint_changed =
        next_gw_host != current.gateway_host || next_gw_port != current.gateway_port;
    let normalized_pin_input = match &body.gateway_host_key_sha256 {
        None => None,
        Some(None) => Some(None),
        Some(Some(raw)) => {
            let trimmed = raw.trim();
            if trimmed.is_empty() {
                Some(None)
            } else {
                Some(Some(trimmed))
            }
        }
    };
    let explicit_pin_change = match normalized_pin_input {
        None => false,
        Some(None) => true,
        Some(Some(pin)) => pin != current.gateway_host_key_sha256,
    };
    let gateway_changed = endpoint_changed || explicit_pin_change;

    let gateway_host_key_sha256 = if gateway_changed {
        let expected_pin = match normalized_pin_input {
            Some(Some(pin)) if !endpoint_changed || explicit_pin_change => Some(pin),
            _ => None,
        };
        let verified = verify_or_discover_gateway_host_key(
            &state,
            ws.id,
            &next_gw_host,
            next_gw_port,
            expected_pin,
            &request_id,
        )
        .await?;
        Some(verified)
    } else {
        None
    };

    let ssh_credential_id = body
        .ssh_credential_id
        .as_deref()
        .map(|s| parse_credential_id(s, "SSH"))
        .transpose()
        .map_err(fail)?;
    let totp_credential_id = match body.totp_credential_id {
        Some(inner) => Some(parse_opt_credential_id(inner, "TOTP").map_err(fail)?),
        None => None,
    };
    let access_key_credential_id = match body.access_key_credential_id {
        Some(inner) => Some(parse_opt_credential_id(inner, "access_key").map_err(fail)?),
        None => None,
    };
    let organization_id = match body.organization_id {
        Some(inner) => Some(normalize_opt_text(inner, 128, "organization_id").map_err(fail)?),
        None => None,
    };
    let organization_name = match body.organization_name {
        Some(inner) => Some(normalize_opt_text(inner, 128, "organization_name").map_err(fail)?),
        None => None,
    };
    let root_group_name = match body.root_group_name {
        Some(inner) => Some(normalize_opt_text(inner, 64, "root_group_name").map_err(fail)?),
        None => None,
    };

    let now_epoch = OffsetDateTime::now_utc().unix_timestamp();
    let event = sync_management_event(&context, ws.id, "resource_sync_source.updated", id, "");
    let updated = state
        .store
        .update_resource_sync_source(
            ws.id,
            id,
            &ResourceSyncSourcePatch {
                name,
                api_base_url,
                allow_insecure_http,
                tls_ca_pem,
                gateway_host: gateway_changed.then_some(next_gw_host),
                gateway_port: gateway_changed.then_some(next_gw_port),
                gateway_host_key_sha256,
                ssh_credential_id,
                totp_credential_id,
                access_key_credential_id,
                organization_id,
                organization_name,
                root_group_name,
                default_enabled: body.default_enabled,
                schedule_enabled: body.schedule_enabled,
                schedule_interval_minutes: body.schedule_interval_minutes,
                now_epoch,
            },
            Some(&event),
        )
        .await
        .map_err(fail)?;

    Ok(Json(ResourceSyncSourceResponse::from_record(
        updated, now_epoch,
    )))
}

/// `DELETE /api/v1/workspaces/{slug}/resource-sync-sources/{id}?mode=detach|delete_applications`
pub async fn delete(
    State(state): State<AppState>,
    Path((slug, id)): Path<(String, ResourceSyncSourceId)>,
    Query(query): Query<DeleteResourceSyncQuery>,
    Extension(context): Extension<AdminMutationContext>,
    headers: HeaderMap,
) -> Result<StatusCode, ApiError> {
    let request_id = request_id_from(&headers);
    let fail = |e| ApiError::new(e, &request_id);
    let (ws, _, _) = resolve_authorized_scope(&state, &slug, &context, &request_id).await?;

    let mode = match query.mode.as_deref().map(str::trim) {
        None | Some("") | Some("detach") => DeleteResourceSyncMode::Detach,
        Some("delete_applications") => DeleteResourceSyncMode::DeleteApplications,
        Some(_) => {
            return Err(fail(DomainError::validation(
                "delete mode must be 'detach' or 'delete_applications'",
            )));
        }
    };

    let event = sync_management_event(&context, ws.id, "resource_sync_source.deleted", id, "");
    state
        .store
        .delete_resource_sync_source(ws.id, id, mode, Some(&event))
        .await
        .map_err(fail)?;

    Ok(StatusCode::NO_CONTENT)
}

/// `POST /api/v1/workspaces/{slug}/resource-sync-sources/{id}/organizations`
pub async fn discover_organizations(
    State(state): State<AppState>,
    Path((slug, id)): Path<(String, ResourceSyncSourceId)>,
    Extension(context): Extension<AdminMutationContext>,
    headers: HeaderMap,
    raw_body: Bytes,
) -> Result<Json<DiscoverOrganizationsResponse>, ApiError> {
    let request_id = request_id_from(&headers);
    let fail = |e| ApiError::new(e, &request_id);
    let (ws, _, _) = resolve_authorized_scope(&state, &slug, &context, &request_id).await?;

    let parsed = parse_run_sync_body(&raw_body).map_err(fail)?;
    let source = state
        .store
        .get_resource_sync_source(ws.id, id)
        .await
        .map_err(fail)?
        .ok_or_else(|| fail(DomainError::not_found("resource sync source not found")))?;

    let auth = parsed.auth.unwrap_or(ResourceSyncAuthInput::AccessKey {
        credential_id: None,
    });
    let provider = provider_for_kind(&source.provider_kind).map_err(fail)?;
    let actor = crate::ssh_challenges::ChallengeActor::from_admin(&context);
    let ctx = ProviderContext {
        state: &state,
        workspace_id: ws.id,
        source: &source,
        auth: &auth,
        actor: Some(actor),
    };

    let organizations = tokio::time::timeout(
        Duration::from_secs(60),
        provider.discover_organizations(&ctx),
    )
    .await
    .map_err(|_| {
        ResourceSyncError::upstream_unreachable("Upstream organization discovery timed out")
            .into_api_error(&request_id)
    })?
    .map_err(|e| e.into_api_error(&request_id))?;

    Ok(Json(DiscoverOrganizationsResponse { organizations }))
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum SyncMode {
    Folders,
    Preview,
    Apply,
}

/// All steps use the same upstream authentication, organization check and
/// single-use continuation handling. Only Apply can commit a snapshot.
pub async fn sync(
    State(state): State<AppState>,
    Extension(mode): Extension<SyncMode>,
    Path((slug, id)): Path<(String, ResourceSyncSourceId)>,
    Extension(context): Extension<AdminMutationContext>,
    headers: HeaderMap,
    raw_body: Bytes,
) -> Result<Json<Value>, ApiError> {
    let request_id = request_id_from(&headers);
    let fail = |e| ApiError::new(e, &request_id);
    let (ws, _, _) = resolve_authorized_scope(&state, &slug, &context, &request_id).await?;

    let input = parse_run_sync_body(&raw_body).map_err(fail)?;
    let requested_org_id =
        normalize_opt_text(input.organization_id, 128, "organization_id").map_err(fail)?;
    let _requested_org_name =
        normalize_opt_text(input.organization_name, 128, "organization_name").map_err(fail)?;
    let save_org = input.save_organization.unwrap_or(true);

    let now_epoch = OffsetDateTime::now_utc().unix_timestamp();
    let (mut source, lease_token) = state
        .store
        .acquire_resource_sync_lease(ws.id, id, now_epoch, RESOURCE_SYNC_LEASE_DURATION_SECONDS)
        .await
        .map_err(|e| {
            if e.code == ErrorCode::Conflict {
                ApiError::new(e, &request_id).with_details(json!({
                    "reason": "sync_in_progress"
                }))
            } else {
                ApiError::new(e, &request_id)
            }
        })?;

    if let Some(mappings) = &input.folder_mappings {
        source.folder_mappings.clone_from(mappings);
    }
    let auth = input.auth.unwrap_or(ResourceSyncAuthInput::AccessKey {
        credential_id: None,
    });
    let uses_bound_access_key = matches!(
        &auth,
        ResourceSyncAuthInput::AccessKey { credential_id }
            if credential_id.is_none()
                || credential_id
                    .as_deref()
                    .and_then(|s| parse_credential_id(s, "access_key").ok())
                    == source.access_key_credential_id
    );

    let actor = crate::ssh_challenges::ChallengeActor::from_admin(&context);
    let actor_for_stash = actor.clone();
    let outcome = tokio::time::timeout(SYNC_REQUEST_TIMEOUT, async {
        let provider =
            provider_for_kind(&source.provider_kind).map_err(ResourceSyncError::from_domain)?;
        let ctx = ProviderContext {
            state: &state,
            workspace_id: ws.id,
            source: &source,
            auth: &auth,
            actor: Some(actor),
        };
        if mode == SyncMode::Folders {
            let directory = provider
                .discover_folders(&ctx, requested_org_id.as_deref())
                .await?;
            return Ok((directory, None));
        }
        let snapshot = provider
            .fetch_snapshot(&ctx, requested_org_id.as_deref())
            .await?;
        let mapped: Vec<SyncedApplicationCandidate> = snapshot
            .candidates
            .into_iter()
            .map(SyncedApplicationCandidate::from)
            .collect();
        let commit_now = OffsetDateTime::now_utc().unix_timestamp();
        let event =
            sync_management_event(&context, ws.id, "resource_sync_source.synced", id, "/sync");
        let committed = state
            .store
            .commit_resource_sync_snapshot(CommitResourceSyncInput {
                workspace_id: ws.id,
                source_id: id,
                lease_token: &lease_token,
                organization_id: Some(snapshot.directory.organization.id.clone()),
                organization_name: Some(snapshot.directory.organization.name.clone()),
                save_organization: save_org,
                candidates: &mapped,
                folders: &snapshot.directory.folders,
                folder_mappings: input.folder_mappings.as_deref(),
                preview: mode == SyncMode::Preview,
                skipped_count: snapshot.skipped_count,
                now_epoch: commit_now,
                audit: Some(&event),
            })
            .await
            .map_err(ResourceSyncError::from_domain)?;
        Ok::<_, ResourceSyncError>((snapshot.directory, Some(committed)))
    })
    .await
    .map_err(|_| {
        ResourceSyncError::upstream_unreachable(
            "Resource sync exceeded the 240-second request timeout",
        )
    })
    .and_then(|r| r);

    if mode != SyncMode::Apply {
        state
            .store
            .release_resource_sync_lease(ws.id, id, &lease_token)
            .await
            .map_err(fail)?;
    }
    match outcome {
        Ok((directory, committed)) => {
            let org = directory.organization;
            if mode != SyncMode::Apply {
                let mut result = match committed {
                    Some(c) => json!({
                        "organization": org,
                        "matched_count": c.matched_count,
                        "guarded_count": c.guarded_count,
                        "created_count": c.created_count,
                        "moved_count": c.moved_count,
                        "groups_created_count": c.groups_created_count,
                        "manual_override_count": c.manual_override_count,
                        "out_of_scope_count": c.out_of_scope_count,
                        "deactivated_count": c.deactivated_count,
                    }),
                    None => json!({"organization": org, "folders": directory.folders}),
                };
                if let Some(bearer) = directory.continuation_bearer {
                    let token = state.ssh_challenges.stash_sync_continuation(
                        ws.id,
                        id,
                        actor_for_stash,
                        bearer,
                    );
                    result["continuation_token"] = json!(token.to_string());
                }
                return Ok(Json(result));
            }
            let committed = committed.ok_or_else(|| fail(DomainError::internal()))?;
            let source_resp =
                ResourceSyncSourceResponse::from_record(committed.source, committed.synced_at);
            Ok(Json(json!(ResourceSyncRunResult {
                source_id: id.to_string(),
                organization_id: Some(org.id),
                organization_name: Some(org.name),
                created_count: committed.created_count,
                updated_count: committed.updated_count,
                unchanged_count: committed.unchanged_count,
                restored_count: committed.restored_count,
                deactivated_count: committed.deactivated_count,
                out_of_scope_count: committed.out_of_scope_count,
                groups_created_count: committed.groups_created_count,
                skipped_count: committed.skipped_count,
                synced_at: fmt_epoch_rfc3339(committed.synced_at),
                source: source_resp,
            })))
        }
        Err(mut err) => {
            if let ResourceSyncError::OrganizationSelectionRequired {
                continuation_bearer,
                continuation_token,
                ..
            } = &mut err
                && let Some(bearer) = continuation_bearer.take()
            {
                let cont_id = state.ssh_challenges.stash_sync_continuation(
                    ws.id,
                    id,
                    actor_for_stash,
                    bearer,
                );
                *continuation_token = Some(cont_id.to_string());
            }
            if mode != SyncMode::Apply {
                return Err(err.into_api_error(&request_id));
            }
            if let Some((code, msg)) = err.persisted_code_and_message() {
                let auto_pause = source.schedule_enabled
                    && (code == SyncErrorCode::CredentialDisabled
                        || (uses_bound_access_key && code.auto_pauses_schedule()));
                let _ = state
                    .store
                    .fail_resource_sync_lease(
                        ws.id,
                        id,
                        &lease_token,
                        code.as_str(),
                        &msg,
                        auto_pause,
                        false,
                        OffsetDateTime::now_utc().unix_timestamp(),
                    )
                    .await;
            } else {
                let _ = state
                    .store
                    .release_resource_sync_lease(ws.id, id, &lease_token)
                    .await;
            }
            Err(err.into_api_error(&request_id))
        }
    }
}
