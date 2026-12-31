//! Transport handlers for zero-leakage SSH Onboarding Batches (ADR-0030).
//!
//! Device routes (`/api/v1/device-onboarding/batches*`) authenticate via DPoP
//! `McpSessionAuth`. Human console routes (`/api/v1/onboarding/batches*`) run
//! behind `admin_auth::guard` with CSRF protection and strict personal-account
//! isolation. No endpoint ever echoes staged secret material.

use crate::{
    AppState,
    auth::McpSessionAuth,
    error::{ApiError, request_id_from},
    native_connection, native_routing,
    workspace_sharing::HumanActor,
};
use axum::{
    Extension, Json,
    body::Bytes,
    extract::{Path, State},
    http::{HeaderMap, StatusCode},
};
use futures_util::{StreamExt, stream};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::{
    collections::{BTreeMap, BTreeSet},
    time::{Duration, Instant},
};
use veilway_domain::*;
use veilway_identity::agent::strict_json_from_slice;
use veilway_persistence::{AdminAuthEvent, AdminMutationContext};

const MAX_STAGE_BODY_BYTES: usize = 2 * 1024 * 1024;
const COMMIT_CHECK_CONCURRENCY: usize = 8;

/// `POST /api/v1/device-onboarding/batches` (DPoP device session).
pub async fn stage_batch(
    State(state): State<AppState>,
    auth: McpSessionAuth,
    headers: HeaderMap,
    raw: Bytes,
) -> Result<(StatusCode, Json<Value>), ApiError> {
    let request_id = request_id_from(&headers);
    let fail = |error| ApiError::new(error, &request_id);

    if !matches!(state.admin_auth, crate::admin_auth::AdminAuth::Local(_)) {
        return Err(fail(DomainError::capability_denied(
            "SSH onboarding batches require personal account mode",
        )));
    }

    let installation_id = auth.1.sub;
    let record = state
        .store
        .get_installation(installation_id)
        .await
        .map_err(|_| fail(DomainError::auth_required("Device authentication required")))?;

    if record.installation.revoked_at.is_some() {
        return Err(fail(DomainError::auth_required("Device has been revoked")));
    }

    let user_id = record.installation.owner_user_id.ok_or_else(|| {
        fail(DomainError::capability_denied(
            "Device must be paired to a personal account",
        ))
    })?;

    let personal_slug = format!("ws-{user_id}");
    let ws = state
        .store
        .get_workspace_by_slug(&personal_slug)
        .await
        .map_err(fail)?;

    let input: CreateOnboardingBatchInput = strict_json_from_slice(&raw, MAX_STAGE_BODY_BYTES)
        .map_err(|_| fail(DomainError::validation("Invalid onboarding batch payload")))?;

    let client_type = input
        .client_type
        .as_deref()
        .filter(|s| !s.trim().is_empty())
        .unwrap_or(&record.installation.client_name);

    let batch = state
        .store
        .create_onboarding_batch(
            ws.id,
            user_id,
            installation_id,
            &record.installation.device_name,
            client_type,
            &input,
        )
        .await
        .map_err(fail)?;

    let confirmation_url = format!("{}/onboard/{}", state.agent_auth.public_origin(), batch.id);
    Ok((
        StatusCode::CREATED,
        Json(json!({
            "batch_id": batch.id,
            "status": batch.status,
            "confirmation_url": confirmation_url,
            "item_count": batch.items.len(),
            "expires_at": batch.expires_at,
        })),
    ))
}

/// `GET /api/v1/device-onboarding/batches/{id}` (DPoP device polling).
pub async fn poll_batch(
    State(state): State<AppState>,
    Path(id): Path<OnboardingBatchId>,
    auth: McpSessionAuth,
    headers: HeaderMap,
) -> Result<Json<Value>, ApiError> {
    let request_id = request_id_from(&headers);
    let fail = |error| ApiError::new(error, &request_id);

    let installation_id = auth.1.sub;
    let record = state
        .store
        .get_installation(installation_id)
        .await
        .map_err(|_| fail(DomainError::auth_required("Device authentication required")))?;

    let user_id = record.installation.owner_user_id.ok_or_else(|| {
        fail(DomainError::capability_denied(
            "Device must be paired to a personal account",
        ))
    })?;

    let batch = state
        .store
        .get_onboarding_batch_for_device(id, installation_id, user_id)
        .await
        .map_err(fail)?
        .ok_or_else(|| fail(DomainError::not_found("Onboarding batch not found")))?;

    Ok(Json(json!({
        "batch_id": batch.id,
        "status": batch.status,
        "expires_at": batch.expires_at,
        "decided_at": batch.decided_at,
        "outcomes": batch.outcomes,
    })))
}

/// `GET /api/v1/onboarding/batches` (Human Console session).
pub async fn list_pending(
    State(state): State<AppState>,
    Extension(HumanActor(user_id)): Extension<HumanActor>,
    headers: HeaderMap,
) -> Result<Json<Vec<OnboardingBatchSummary>>, ApiError> {
    let request_id = request_id_from(&headers);
    let batches = state
        .store
        .list_pending_onboarding_batches_for_user(user_id)
        .await
        .map_err(|e| ApiError::new(e, &request_id))?;
    Ok(Json(batches))
}

#[derive(Serialize)]
pub struct OnboardingBatchDetailResponse {
    pub batch: OnboardingBatchRecord,
    pub personal_workspace_slug: String,
    pub existing_conflicts: BTreeMap<String, OnboardingExistingMatch>,
    pub groups: Vec<ApplicationGroupSummary>,
    pub reusable_credentials: Vec<CredentialSummary>,
}

/// `GET /api/v1/onboarding/batches/{id}` (Human Console session).
pub async fn get_detail(
    State(state): State<AppState>,
    Path(id): Path<OnboardingBatchId>,
    Extension(HumanActor(user_id)): Extension<HumanActor>,
    headers: HeaderMap,
) -> Result<Json<OnboardingBatchDetailResponse>, ApiError> {
    let request_id = request_id_from(&headers);
    let fail = |e| ApiError::new(e, &request_id);

    let batch = state
        .store
        .get_onboarding_batch_for_user(id, user_id)
        .await
        .map_err(fail)?
        .ok_or_else(|| fail(DomainError::not_found("Onboarding batch not found")))?;

    let personal_slug = format!("ws-{user_id}");
    let ws = state
        .store
        .get_workspace_by_slug(&personal_slug)
        .await
        .map_err(fail)?;

    let existing_conflicts = compute_existing_conflicts(&state, ws.id, &batch.items)
        .await
        .map_err(fail)?;

    let groups = state
        .store
        .list_application_groups(ws.id)
        .await
        .map_err(fail)?;

    let reusable_credentials = state
        .store
        .list_credentials(ws.id)
        .await
        .map_err(fail)?
        .into_iter()
        .filter(|c| {
            c.bound_application_id.is_none()
                && c.enabled
                && matches!(c.kind, CredentialKind::Password | CredentialKind::Keypair)
        })
        .collect();

    Ok(Json(OnboardingBatchDetailResponse {
        batch,
        personal_workspace_slug: personal_slug,
        existing_conflicts,
        groups,
        reusable_credentials,
    }))
}

async fn compute_existing_conflicts(
    state: &AppState,
    workspace_id: WorkspaceId,
    staged_items: &[OnboardingStagedItem],
) -> Result<BTreeMap<String, OnboardingExistingMatch>, DomainError> {
    let summaries = state.store.list_applications(workspace_id).await?;
    let mut existing_by_key = BTreeMap::new();
    for summary in summaries {
        if summary.type_id != "ssh-tunnel" || summary.shared {
            continue;
        }
        let Some(app) = state
            .store
            .get_application(workspace_id, summary.id)
            .await?
        else {
            continue;
        };
        if app.workspace_id != workspace_id {
            continue;
        }
        if let Some(sig) = application_ssh_signature(&app) {
            existing_by_key
                .entry(sig)
                .or_insert(OnboardingExistingMatch {
                    application_id: app.id,
                    application_name: app.name.clone(),
                });
        }
    }

    let mut conflicts = BTreeMap::new();
    for item in staged_items {
        let hops: Vec<(String, u16, String)> = item
            .jump_hosts
            .iter()
            .map(|h| (h.host.clone(), h.port, h.user.clone()))
            .collect();
        let sig = normalized_ssh_endpoint_key(
            &item.host,
            item.port,
            &item.user,
            item.proxy.as_ref().map(|p| p.url.as_str()),
            &hops,
        );
        if let Some(matched) = existing_by_key.get(&sig) {
            conflicts.insert(item.item_id.clone(), matched.clone());
        }
    }
    Ok(conflicts)
}

fn application_ssh_signature(app: &Application) -> Option<String> {
    let host = app.config.get("host")?.as_str()?;
    let port = app.config.get("port")?.as_u64()? as u16;
    let user = app.config.get("user")?.as_str()?;
    let route: ConnectionRoute = app
        .config
        .get("route")
        .and_then(Value::as_str)
        .filter(|s| !s.trim().is_empty())
        .and_then(|s| serde_json::from_str(s).ok())
        .unwrap_or_default();
    let hops: Vec<(String, u16, String)> = route
        .jump_hosts
        .iter()
        .map(|h| (h.endpoint.host.clone(), h.endpoint.port, h.user.clone()))
        .collect();
    Some(normalized_ssh_endpoint_key(
        host,
        port,
        user,
        route.proxy.as_ref().map(|p| p.url.as_str()),
        &hops,
    ))
}

/// `POST /api/v1/onboarding/batches/{id}/discard` (Human Console session + CSRF).
pub async fn discard(
    State(state): State<AppState>,
    Path(id): Path<OnboardingBatchId>,
    Extension(HumanActor(user_id)): Extension<HumanActor>,
    Extension(context): Extension<AdminMutationContext>,
    headers: HeaderMap,
) -> Result<Json<OnboardingBatchRecord>, ApiError> {
    let request_id = request_id_from(&headers);
    let fail = |e| ApiError::new(e, &request_id);

    let personal_slug = format!("ws-{user_id}");
    let ws = state
        .store
        .get_workspace_by_slug(&personal_slug)
        .await
        .map_err(fail)?;

    let event = batch_audit_event(
        &context,
        ws.id,
        "onboarding.batch.discarded",
        id,
        "/discard",
    );
    let record = state
        .store
        .discard_onboarding_batch(id, user_id, Some(&event))
        .await
        .map_err(fail)?;
    Ok(Json(record))
}

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CommitCredentialOverride {
    #[serde(default)]
    pub name: Option<String>,
    #[serde(default)]
    pub force_reusable: Option<bool>,
    #[serde(default)]
    pub passphrase: Option<String>,
    #[serde(default)]
    pub manual_data: Option<CredentialData>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CommitOnboardingItemInput {
    pub item_id: String,
    /// `"import" | "skip" | "update_existing"`
    pub decision: String,
    #[serde(default)]
    pub name: Option<String>,
    #[serde(default)]
    pub group_name: Option<String>,
    #[serde(default)]
    pub group_id: Option<ApplicationGroupId>,
    #[serde(default)]
    pub host: Option<String>,
    #[serde(default)]
    pub port: Option<u16>,
    #[serde(default)]
    pub user: Option<String>,
    #[serde(default)]
    pub authentication: Option<SshAuthentication>,
    /// `"staged" | "existing" | "manual"`
    #[serde(default)]
    pub credential_mode: Option<String>,
    #[serde(default)]
    pub cred_tag: Option<String>,
    #[serde(default)]
    pub existing_credential_ref: Option<String>,
    #[serde(default)]
    pub manual_credential: Option<CredentialData>,
    /// `Some("")` strips the staged proxy; `Some(url)` replaces the proxy URL.
    #[serde(default)]
    pub proxy_url: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CommitOnboardingBatchRequest {
    pub items: Vec<CommitOnboardingItemInput>,
    #[serde(default)]
    pub credentials: BTreeMap<String, CommitCredentialOverride>,
}

#[derive(Clone)]
enum ResolvedSlotCredential {
    ExistingRef(String),
    Inline(CredentialData),
    Missing,
}

struct PreparedOnboardingExecution {
    item_id: String,
    display_name: String,
    application_id: ConnectorId,
    updated_existing: bool,
    missing_secret: bool,
    target_endpoint: NetworkEndpoint,
    target_known_fps: Vec<String>,
    hop_known_fps: Vec<Vec<String>>,
    route_without_pins: ConnectionRoute,
}

/// `POST /api/v1/onboarding/batches/{id}/commit` (Human Console session + CSRF).
pub async fn commit(
    State(state): State<AppState>,
    Path(id): Path<OnboardingBatchId>,
    Extension(HumanActor(user_id)): Extension<HumanActor>,
    Extension(context): Extension<AdminMutationContext>,
    headers: HeaderMap,
    Json(body): Json<CommitOnboardingBatchRequest>,
) -> Result<Json<OnboardingBatchRecord>, ApiError> {
    let request_id = request_id_from(&headers);
    let fail = |e| ApiError::new(e, &request_id);

    let personal_slug = format!("ws-{user_id}");
    let ws = state
        .store
        .get_workspace_by_slug(&personal_slug)
        .await
        .map_err(fail)?;

    let (batch, mut staged_secrets) = state
        .store
        .claim_onboarding_batch_for_commit(id, user_id)
        .await
        .map_err(fail)?;

    let result = execute_commit(
        &state,
        &ws,
        user_id,
        &context,
        &batch,
        &mut staged_secrets,
        body,
    )
    .await;
    match result {
        Ok(record) => Ok(Json(record)),
        Err(err) => {
            let _ = state.store.unclaim_onboarding_batch(id, user_id).await;
            Err(fail(err))
        }
    }
}

async fn execute_commit(
    state: &AppState,
    ws: &Workspace,
    user_id: UserId,
    context: &AdminMutationContext,
    batch: &OnboardingBatchRecord,
    staged_secrets: &mut BTreeMap<String, CredentialData>,
    body: CommitOnboardingBatchRequest,
) -> Result<OnboardingBatchRecord, DomainError> {
    // 1. Apply human browser credential overrides (manual secret or missing keypair passphrase).
    let summary_by_tag: BTreeMap<String, OnboardingStagedCredentialSummary> = batch
        .credentials
        .iter()
        .map(|c| (c.cred_tag.clone(), c.clone()))
        .collect();

    for (tag, ov) in &body.credentials {
        if let Some(manual) = &ov.manual_data {
            manual.validate()?;
            staged_secrets.insert(tag.clone(), manual.clone());
        } else if let Some(passphrase) = ov.passphrase.as_ref().filter(|p| !p.is_empty())
            && let Some(CredentialData::Keypair {
                private_key,
                public_key,
                ..
            }) = staged_secrets.get(tag).cloned()
        {
            let updated = CredentialData::Keypair {
                private_key,
                passphrase: Some(passphrase.clone()),
                public_key,
            };
            updated.validate()?;
            staged_secrets.insert(tag.clone(), updated);
        }
    }

    let decision_by_item: BTreeMap<String, &CommitOnboardingItemInput> =
        body.items.iter().map(|i| (i.item_id.clone(), i)).collect();

    // 2. Validate decisions and count `cred_tag` usage across selected items for ADR-0027 split.
    let mut tag_usage_counts: BTreeMap<String, usize> = BTreeMap::new();
    for item in &batch.items {
        let Some(dec) = decision_by_item.get(&item.item_id) else {
            continue;
        };
        if !matches!(dec.decision.as_str(), "import" | "update_existing" | "skip") {
            return Err(DomainError::validation("Invalid onboarding item decision"));
        }
        if dec.decision == "skip" {
            continue;
        }
        let mode = dec.credential_mode.as_deref().unwrap_or("staged");
        if mode == "staged" {
            let effective_tag = dec
                .cred_tag
                .as_ref()
                .or(item.cred_tag.as_ref())
                .filter(|s| !s.trim().is_empty());
            if let Some(tag) = effective_tag {
                *tag_usage_counts.entry(tag.clone()).or_default() += 1;
            }
        }
        let proxy_cleared = dec.proxy_url.as_deref() == Some("");
        if !proxy_cleared
            && let Some(proxy) = &item.proxy
            && let Some(tag) = &proxy.cred_tag
        {
            *tag_usage_counts.entry(tag.clone()).or_default() += 1;
        }
        for hop in &item.jump_hosts {
            if let Some(tag) = &hop.cred_tag {
                *tag_usage_counts.entry(tag.clone()).or_default() += 1;
            }
        }
    }

    // 3. Pre-create reusable Credentials (ADR-0027: usage >= 2 OR source_named OR force_reusable).
    let existing_creds = state.store.list_credentials(ws.id).await?;
    let mut taken_cred_names: BTreeSet<String> =
        existing_creds.iter().map(|c| c.name.clone()).collect();
    let existing_cred_map: BTreeMap<String, CredentialKind> = existing_creds
        .into_iter()
        .filter(|c| c.bound_application_id.is_none() && c.enabled)
        .map(|c| (format!("cred_{}", c.id), c.kind))
        .collect();

    let mut reusable_tag_refs: BTreeMap<String, String> = BTreeMap::new();
    for (tag, count) in &tag_usage_counts {
        if *count == 0 {
            continue;
        }
        let Some(data) = staged_secrets.get(tag) else {
            continue;
        };
        let summary = summary_by_tag.get(tag);
        let ov = body.credentials.get(tag);
        let should_reuse = *count >= 2
            || summary.is_some_and(|s| s.source_named)
            || ov.and_then(|o| o.force_reusable).unwrap_or(false);
        if should_reuse {
            let base_name = ov
                .and_then(|o| o.name.as_deref())
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .or_else(|| summary.and_then(|s| s.suggested_name.as_deref()))
                .or_else(|| summary.and_then(|s| s.label.as_deref()))
                .unwrap_or("SSH 收编凭证");
            let unique_name = disambiguate_name(base_name, 80, &mut taken_cred_names);
            let now = time::OffsetDateTime::now_utc();
            let cred = Credential {
                id: CredentialId::new(),
                workspace_id: ws.id,
                name: unique_name,
                kind: data.kind(),
                enabled: true,
                description: Some("通过 SSH 收编批次确认创建".into()),
                created_by: format!("user:{user_id}"),
                created_at: now,
                updated_at: now,
            };
            state.store.create_credential(&cred, data).await?;
            reusable_tag_refs.insert(tag.clone(), format!("cred_{}", cred.id));
        }
    }

    // 4. Prepare Personal Scope Application Groups and existing application state.
    let existing_groups = state.store.list_application_groups(ws.id).await?;
    let mut group_by_path: BTreeMap<String, ApplicationGroupId> = existing_groups
        .into_iter()
        .map(|g| (g.path, g.id))
        .collect();

    let existing_apps = state.store.list_applications(ws.id).await?;
    let mut taken_app_names: BTreeSet<String> = existing_apps
        .iter()
        .filter(|a| !a.shared)
        .map(|a| a.name.clone())
        .collect();
    let conflicts = compute_existing_conflicts(state, ws.id, &batch.items).await?;
    let ssh_def = native_connection::declaration_for("ssh-tunnel").expect("built-in ssh-tunnel");

    let mut outcomes: Vec<OnboardingItemOutcome> = Vec::with_capacity(batch.items.len());
    let mut to_probe: Vec<PreparedOnboardingExecution> = Vec::new();

    // 5. Persist each confirmed item as a clean Draft first (preserving inline credentials & group
    //    even if the subsequent live check fails or hits a host-key mismatch).
    for item in &batch.items {
        let Some(dec) = decision_by_item.get(&item.item_id) else {
            outcomes.push(OnboardingItemOutcome {
                item_id: item.item_id.clone(),
                name: item.suggested_name.clone(),
                action: "skipped".into(),
                application_id: None,
                host_key_status: None,
                observed_fingerprint: None,
                expected_fingerprints: vec![],
                error_stage: None,
                message: None,
            });
            continue;
        };

        let raw_name = dec
            .name
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or(&item.suggested_name);

        if dec.decision == "skip" {
            outcomes.push(OnboardingItemOutcome {
                item_id: item.item_id.clone(),
                name: raw_name.to_string(),
                action: "skipped".into(),
                application_id: conflicts.get(&item.item_id).map(|m| m.application_id),
                host_key_status: None,
                observed_fingerprint: None,
                expected_fingerprints: vec![],
                error_stage: None,
                message: None,
            });
            continue;
        }

        let host = dec
            .host
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or(&item.host)
            .to_string();
        let port = dec.port.unwrap_or(item.port);
        let user = dec
            .user
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or(&item.user)
            .to_string();
        NetworkEndpoint {
            host: host.clone(),
            port,
        }
        .validate()?;
        validate_ssh_user(&user)?;

        // Resolve primary credential slot.
        let mode = dec.credential_mode.as_deref().unwrap_or("staged");
        let (primary_slot, mut effective_auth) = match mode {
            "existing" => {
                let cred_ref = dec
                    .existing_credential_ref
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .ok_or_else(|| DomainError::validation("Select an existing credential"))?;
                let norm_ref = if cred_ref.starts_with("cred_") {
                    cred_ref.to_string()
                } else {
                    format!("cred_{cred_ref}")
                };
                let kind = existing_cred_map.get(&norm_ref).copied().ok_or_else(|| {
                    DomainError::validation("Selected existing credential is unavailable")
                })?;
                let auth = match kind {
                    CredentialKind::Password => SshAuthentication::Password,
                    _ => SshAuthentication::PrivateKey,
                };
                (ResolvedSlotCredential::ExistingRef(norm_ref), auth)
            }
            "manual" => match &dec.manual_credential {
                Some(data) => {
                    data.validate()?;
                    let auth = match data.kind() {
                        CredentialKind::Password => SshAuthentication::Password,
                        CredentialKind::Keypair => SshAuthentication::PrivateKey,
                        _ => {
                            return Err(DomainError::validation(
                                "Manual SSH credential must be password or keypair",
                            ));
                        }
                    };
                    (ResolvedSlotCredential::Inline(data.clone()), auth)
                }
                None => (
                    ResolvedSlotCredential::Missing,
                    dec.authentication.unwrap_or(item.authentication),
                ),
            },
            _ => {
                let tag = dec
                    .cred_tag
                    .as_ref()
                    .or(item.cred_tag.as_ref())
                    .filter(|s| !s.trim().is_empty());
                if let Some(tag) = tag {
                    if let Some(cred_ref) = reusable_tag_refs.get(tag) {
                        let kind = staged_secrets
                            .get(tag)
                            .map(CredentialData::kind)
                            .unwrap_or(CredentialKind::Keypair);
                        let auth = if kind == CredentialKind::Password {
                            SshAuthentication::Password
                        } else {
                            SshAuthentication::PrivateKey
                        };
                        (ResolvedSlotCredential::ExistingRef(cred_ref.clone()), auth)
                    } else if let Some(data) = staged_secrets.get(tag) {
                        let auth = if data.kind() == CredentialKind::Password {
                            SshAuthentication::Password
                        } else {
                            SshAuthentication::PrivateKey
                        };
                        (ResolvedSlotCredential::Inline(data.clone()), auth)
                    } else {
                        (
                            ResolvedSlotCredential::Missing,
                            dec.authentication.unwrap_or(item.authentication),
                        )
                    }
                } else {
                    (
                        ResolvedSlotCredential::Missing,
                        dec.authentication.unwrap_or(item.authentication),
                    )
                }
            }
        };
        if let Some(explicit_auth) = dec.authentication
            && matches!(primary_slot, ResolvedSlotCredential::Missing)
        {
            effective_auth = explicit_auth;
        }

        // Resolve outbound proxy & jump hops.
        let mut credential_bindings: BTreeMap<String, String> = BTreeMap::new();
        let mut inline_records: Vec<(CredentialId, CredentialData)> = Vec::new();
        let mut kinds: BTreeMap<String, CredentialKind> = BTreeMap::new();
        let mut missing_secret = false;

        match primary_slot {
            ResolvedSlotCredential::ExistingRef(r) => {
                let kind = if effective_auth == SshAuthentication::Password {
                    CredentialKind::Password
                } else {
                    CredentialKind::Keypair
                };
                credential_bindings.insert("primary".into(), r);
                kinds.insert("primary".into(), kind);
            }
            ResolvedSlotCredential::Inline(data) => {
                let cid = CredentialId::new();
                kinds.insert("primary".into(), data.kind());
                credential_bindings.insert("primary".into(), format!("cred_{cid}"));
                inline_records.push((cid, data));
            }
            ResolvedSlotCredential::Missing => {
                missing_secret = true;
            }
        }

        let effective_proxy_url = match &dec.proxy_url {
            Some(url) if url.trim().is_empty() => None,
            Some(url) => Some(url.trim().to_string()),
            None => item.proxy.as_ref().map(|p| p.url.clone()),
        };

        let mut route_proxy = None;
        if let Some(url) = effective_proxy_url {
            let mut p = ConnectionProxy {
                url,
                tls_ca_ref: None,
                credential_ref: None,
            };
            p.parse()?;
            if let Some(staged_p) = &item.proxy
                && let Some(ptag) = &staged_p.cred_tag
            {
                if let Some(r) = reusable_tag_refs.get(ptag) {
                    p.credential_ref = Some(r.clone());
                    credential_bindings.insert("route_proxy".into(), r.clone());
                    kinds.insert("route_proxy".into(), CredentialKind::Password);
                } else if let Some(data) = staged_secrets.get(ptag) {
                    let cid = CredentialId::new();
                    let cref = format!("cred_{cid}");
                    p.credential_ref = Some(cref.clone());
                    credential_bindings.insert("route_proxy".into(), cref);
                    kinds.insert("route_proxy".into(), data.kind());
                    inline_records.push((cid, data.clone()));
                } else {
                    missing_secret = true;
                }
            }
            route_proxy = Some(p);
        }

        let mut route_jumps = Vec::with_capacity(item.jump_hosts.len());
        let mut hop_known_fps = Vec::with_capacity(item.jump_hosts.len());
        for (idx, hop) in item.jump_hosts.iter().enumerate() {
            let slot_alias = format!("route_jump_{idx}");
            let mut hop_cred_ref = String::new();
            if let Some(htag) = &hop.cred_tag {
                if let Some(r) = reusable_tag_refs.get(htag) {
                    hop_cred_ref = r.clone();
                    credential_bindings.insert(slot_alias.clone(), r.clone());
                    let k = staged_secrets
                        .get(htag)
                        .map(CredentialData::kind)
                        .unwrap_or(CredentialKind::Password);
                    kinds.insert(slot_alias, k);
                } else if let Some(data) = staged_secrets.get(htag) {
                    let cid = CredentialId::new();
                    hop_cred_ref = format!("cred_{cid}");
                    credential_bindings.insert(slot_alias.clone(), hop_cred_ref.clone());
                    kinds.insert(slot_alias, data.kind());
                    inline_records.push((cid, data.clone()));
                } else {
                    missing_secret = true;
                }
            } else {
                missing_secret = true;
            }
            hop_known_fps.push(hop.known_host_fingerprints.clone());
            route_jumps.push(SshJumpHost {
                endpoint: NetworkEndpoint {
                    host: hop.host.clone(),
                    port: hop.port,
                },
                user: hop.user.clone(),
                credential_ref: hop_cred_ref,
                authentication: hop.authentication,
                // Keep empty during discovery so we observe live hop keys and verify against local `known_hosts`!
                host_key_sha256: String::new(),
            });
        }

        let route_without_pins = ConnectionRoute {
            proxy: route_proxy.clone(),
            jump_hosts: route_jumps.clone(),
        };

        // Draft config stores initial candidate pin if known locally, or omits `host_key_sha256` while in Draft.
        let mut draft_route = route_without_pins.clone();
        for (idx, hop) in draft_route.jump_hosts.iter_mut().enumerate() {
            if let Some(first_pin) = hop_known_fps.get(idx).and_then(|v| v.first()) {
                hop.host_key_sha256 = first_pin.clone();
            }
        }
        let mut config_map = serde_json::Map::new();
        config_map.insert("host".into(), json!(host));
        config_map.insert("port".into(), json!(port));
        config_map.insert("user".into(), json!(user));
        config_map.insert("authentication".into(), json!(effective_auth.as_str()));
        // ADR-0028 & ADR-0030 minimal-privilege defaults: SFTP and all forwardings strictly disabled.
        config_map.insert("allow_sftp".into(), json!(false));
        config_map.insert("allow_tcp_forwarding".into(), json!(false));
        config_map.insert("allow_remote_tcp_forwarding".into(), json!(false));
        config_map.insert("allow_streamlocal_forwarding".into(), json!(false));
        config_map.insert("allow_agent_forwarding".into(), json!(false));
        config_map.insert("allow_x11_forwarding".into(), json!(false));
        if let Some(desc) = &item.description
            && !desc.trim().is_empty()
        {
            config_map.insert("description".into(), json!(desc.trim()));
        }
        if let Some(first_pin) = item.known_host_fingerprints.first() {
            config_map.insert("host_key_sha256".into(), json!(first_pin));
        }
        if (draft_route.proxy.is_some() || !draft_route.jump_hosts.is_empty()) && !missing_secret {
            // Only serialize route into draft config right away if every hop already has a pin;
            // otherwise we'll write the discovered route pins right after probing (or keep route if pins exist).
            let all_hops_pinned = draft_route
                .jump_hosts
                .iter()
                .all(|h| !h.host_key_sha256.is_empty());
            if all_hops_pinned {
                config_map.insert(
                    "route".into(),
                    json!(
                        serde_json::to_string(&draft_route).map_err(|_| DomainError::internal())?
                    ),
                );
            }
        }
        let mut config = Value::Object(config_map);
        let network = ssh_def.network_endpoints(&config)?;

        let updating_id = if dec.decision == "update_existing" {
            conflicts.get(&item.item_id).map(|m| m.application_id)
        } else {
            None
        };

        // Resolve existing folders by ID, legacy/new hierarchical paths by
        // canonical `/`-separated segments (ADR-0030 + ADR-0033). Identical leaf
        // names can have different guard policies.
        let group_id = if let Some(id) = dec.group_id {
            if dec.group_name.is_some() || !group_by_path.values().any(|&candidate| candidate == id)
            {
                return Err(DomainError::validation(
                    "Select one existing personal application group",
                ));
            }
            Some(id)
        } else if let Some(raw_path) = dec
            .group_name
            .as_deref()
            .or(item.suggested_group.as_deref())
            .or(item.source_group.as_deref())
            .map(str::trim)
            .filter(|g| !g.is_empty() && *g != "未分组")
        {
            let segments = validate_application_group_path(raw_path)?;
            let mut parent_id: Option<ApplicationGroupId> = None;
            let mut current_path = String::new();
            for seg in segments {
                if !current_path.is_empty() {
                    current_path.push('/');
                }
                current_path.push_str(&seg);
                if let Some(&existing_gid) = group_by_path.get(&current_path) {
                    parent_id = Some(existing_gid);
                } else {
                    let created = state
                        .store
                        .create_application_group_with_parent(ws.id, &seg, parent_id)
                        .await?;
                    group_by_path.insert(created.path.clone(), created.id);
                    parent_id = Some(created.id);
                }
            }
            parent_id
        } else {
            None
        };

        let (app_id, final_name, updated_existing) = if let Some(existing_id) = updating_id
            && let Some(mut existing_app) = state.store.get_application(ws.id, existing_id).await?
        {
            let name = existing_app.name.clone();
            // Replacing the SSH endpoint must not remove a previously enabled guard.
            if let Some(guard) = existing_app.config.get("experimental_approval") {
                config["experimental_approval"] = guard.clone();
            }
            existing_app.config = config;
            existing_app.credential_bindings = credential_bindings;
            existing_app.network_bindings = network;
            existing_app.policy.enabled = false;
            existing_app.validate_against_type(&ssh_def, &kinds, false)?;
            let ev = app_audit_event(context, ws.id, "application.updated", existing_id);
            state
                .store
                .update_application_with_inline_credentials(
                    &existing_app,
                    &inline_records,
                    Some(user_id),
                    Some(existing_app.config_version),
                    Some(&ev),
                )
                .await?;
            if let Some(gid) = group_id {
                state
                    .store
                    .set_application_group(ws.id, existing_id, Some(gid))
                    .await?;
            }
            (existing_id, name, true)
        } else {
            let unique_name =
                disambiguate_name(raw_name, APPLICATION_NAME_MAX, &mut taken_app_names);
            let new_id = ConnectorId::new();
            let now = time::OffsetDateTime::now_utc();
            let app = Application {
                id: new_id,
                workspace_id: ws.id,
                name: unique_name.clone(),
                type_id: "ssh-tunnel".into(),
                config_schema_version: ssh_def.config_schema_version,
                config,
                credential_bindings,
                network_bindings: network,
                operations: ssh_def.operations.iter().map(|o| o.id.clone()).collect(),
                policy: ApplicationPolicy {
                    enabled: false,
                    max_duration_seconds: 30,
                },
                config_version: 1,
                connection_state: ApplicationConnectionState::Draft,
                legacy_kind: None,
                owner_user_id: Some(user_id),
                created_by: Some(user_id),
                created_at: now,
                updated_at: now,
            };
            app.validate_against_type(&ssh_def, &kinds, false)?;
            let ev = app_audit_event(context, ws.id, "application.created", new_id);
            state
                .store
                .create_application_in_group(
                    &app,
                    group_id,
                    &inline_records,
                    Some(user_id),
                    Some(&ev),
                )
                .await?;
            (new_id, unique_name, false)
        };

        to_probe.push(PreparedOnboardingExecution {
            item_id: item.item_id.clone(),
            display_name: final_name,
            application_id: app_id,
            updated_existing,
            missing_secret,
            target_endpoint: NetworkEndpoint { host, port },
            target_known_fps: item.known_host_fingerprints.clone(),
            hop_known_fps,
            route_without_pins,
        });
    }

    // 6. Run bounded parallel host-key verification + SSH connectivity checks (`测活`).
    let probed_outcomes: Vec<OnboardingItemOutcome> = stream::iter(to_probe)
        .map(|task| {
            let state = state.clone();
            let ws_id = ws.id;
            let ssh_def = ssh_def.clone();
            async move { probe_and_finalize_item(&state, ws_id, user_id, &ssh_def, task).await }
        })
        .buffer_unordered(COMMIT_CHECK_CONCURRENCY)
        .collect()
        .await;

    // Preserve original batch item order in `outcomes`.
    let mut probed_by_id: BTreeMap<String, OnboardingItemOutcome> = probed_outcomes
        .into_iter()
        .map(|o| (o.item_id.clone(), o))
        .collect();
    let mut ordered_outcomes = Vec::with_capacity(batch.items.len());
    let mut skip_by_id: BTreeMap<String, OnboardingItemOutcome> = outcomes
        .into_iter()
        .map(|o| (o.item_id.clone(), o))
        .collect();
    for item in &batch.items {
        if let Some(o) = probed_by_id.remove(&item.item_id) {
            ordered_outcomes.push(o);
        } else if let Some(o) = skip_by_id.remove(&item.item_id) {
            ordered_outcomes.push(o);
        }
    }

    let event = batch_audit_event(
        context,
        ws.id,
        "onboarding.batch.committed",
        batch.id,
        "/commit",
    );
    state
        .store
        .complete_onboarding_batch(ws.id, batch.id, user_id, &ordered_outcomes, Some(&event))
        .await
}

async fn probe_and_finalize_item(
    state: &AppState,
    ws_id: WorkspaceId,
    user_id: UserId,
    ssh_def: &ApplicationType,
    task: PreparedOnboardingExecution,
) -> OnboardingItemOutcome {
    let draft_action = if task.updated_existing {
        "updated_draft"
    } else {
        "created_draft"
    };
    let active_action = if task.updated_existing {
        "updated_active"
    } else {
        "created_active"
    };

    if task.missing_secret {
        return OnboardingItemOutcome {
            item_id: task.item_id,
            name: task.display_name,
            action: draft_action.into(),
            application_id: Some(task.application_id),
            host_key_status: None,
            observed_fingerprint: None,
            expected_fingerprints: task.target_known_fps,
            error_stage: None,
            message: Some("Missing login credential; saved as Application Draft.".into()),
        };
    }

    let Ok(Some(mut app)) = state
        .store
        .get_application(ws_id, task.application_id)
        .await
    else {
        return OnboardingItemOutcome {
            item_id: task.item_id,
            name: task.display_name,
            action: draft_action.into(),
            application_id: Some(task.application_id),
            host_key_status: None,
            observed_fingerprint: None,
            expected_fingerprints: vec![],
            error_stage: None,
            message: Some("Application draft could not be loaded for checking.".into()),
        };
    };

    let dialer = match native_routing::dialer(state, ws_id).await {
        Ok(d) => d,
        Err(err) => {
            return OnboardingItemOutcome {
                item_id: task.item_id,
                name: task.display_name,
                action: draft_action.into(),
                application_id: Some(task.application_id),
                host_key_status: Some("discovery_failed".into()),
                observed_fingerprint: None,
                expected_fingerprints: task.target_known_fps,
                error_stage: err.connection.as_ref().map(|c| c.stage),
                message: Some(truncate_msg(&err.message)),
            };
        }
    };

    let bound_route =
        match native_routing::bind_route(task.route_without_pins, &app.credential_bindings) {
            Ok(r) => r,
            Err(err) => {
                return OnboardingItemOutcome {
                    item_id: task.item_id,
                    name: task.display_name,
                    action: draft_action.into(),
                    application_id: Some(task.application_id),
                    host_key_status: Some("discovery_failed".into()),
                    observed_fingerprint: None,
                    expected_fingerprints: task.target_known_fps,
                    error_stage: None,
                    message: Some(truncate_msg(&err.message)),
                };
            }
        };

    // Observe live host fingerprints along the route (without sending target credentials).
    let discovery = tokio::time::timeout(
        Duration::from_secs(20),
        dialer.discover_ssh_route(&task.target_endpoint, &bound_route, None),
    )
    .await;

    let (observed_target_fp, discovered_route) = match discovery {
        Ok(Ok(res)) => res,
        Ok(Err(err)) => {
            record_failed_check(state, ws_id, &app, &err).await;
            return OnboardingItemOutcome {
                item_id: task.item_id,
                name: task.display_name,
                action: draft_action.into(),
                application_id: Some(task.application_id),
                host_key_status: Some("discovery_failed".into()),
                observed_fingerprint: None,
                expected_fingerprints: task.target_known_fps,
                error_stage: err.connection.as_ref().map(|c| c.stage),
                message: Some(truncate_msg(&err.message)),
            };
        }
        Err(_) => {
            let err = DomainError::new(
                ErrorCode::UpstreamUnavailable,
                "SSH host key discovery timed out",
            )
            .at_connection_stage(ConnectionStage::Timeout);
            record_failed_check(state, ws_id, &app, &err).await;
            return OnboardingItemOutcome {
                item_id: task.item_id,
                name: task.display_name,
                action: draft_action.into(),
                application_id: Some(task.application_id),
                host_key_status: Some("discovery_failed".into()),
                observed_fingerprint: None,
                expected_fingerprints: task.target_known_fps,
                error_stage: Some(ConnectionStage::Timeout),
                message: Some("SSH host key discovery timed out".into()),
            };
        }
    };

    // Verify jump-hop fingerprints against local `known_hosts` if local records exist.
    for (idx, hop) in discovered_route.jump_hosts.iter().enumerate() {
        if let Some(expected_hop_fps) = task.hop_known_fps.get(idx)
            && !expected_hop_fps.is_empty()
            && !expected_hop_fps.contains(&hop.host_key_sha256)
        {
            let err = DomainError::new(
                ErrorCode::UpstreamUnavailable,
                format!(
                    "SSH jump {} host key differs from local known_hosts",
                    idx + 1
                ),
            )
            .at_connection_stage(ConnectionStage::HostKey);
            record_failed_check(state, ws_id, &app, &err).await;
            return OnboardingItemOutcome {
                item_id: task.item_id,
                name: task.display_name,
                action: draft_action.into(),
                application_id: Some(task.application_id),
                host_key_status: Some("mismatch_blocked".into()),
                observed_fingerprint: Some(hop.host_key_sha256.clone()),
                expected_fingerprints: expected_hop_fps.clone(),
                error_stage: Some(ConnectionStage::HostKey),
                message: Some(format!(
                    "Jump host {} fingerprint did not match local known_hosts; saved as Draft for manual review.",
                    idx + 1
                )),
            };
        }
    }

    // Determine candidate target pin(s) under ADR-0030 3-state continuity rules:
    // 1) No local `known_hosts` -> TOFU with `observed_target_fp`.
    // 2) `observed_target_fp` in `target_known_fps` -> Verified continuity with `observed_target_fp`.
    // 3) Local `known_hosts` non-empty and doesn't contain `observed_target_fp` -> Try up to 3 local
    //    candidate pins (in case server holds multiple key algorithms, e.g. rsa + ed25519); if all
    //    fail host-key check, block activation and surface side-by-side mismatch!
    let (candidate_pins, initial_trust_status): (Vec<String>, &str) =
        if task.target_known_fps.is_empty() {
            (vec![observed_target_fp.clone()], "tofu_pinned")
        } else if task.target_known_fps.contains(&observed_target_fp) {
            (vec![observed_target_fp.clone()], "verified_known_hosts")
        } else {
            (
                task.target_known_fps.iter().take(3).cloned().collect(),
                "verified_known_hosts",
            )
        };

    let mut last_error: Option<DomainError> = None;
    let mut matched_pin: Option<String> = None;

    for candidate_pin in &candidate_pins {
        if let Some(obj) = app.config.as_object_mut() {
            obj.insert("host_key_sha256".into(), json!(candidate_pin));
            if (discovered_route.proxy.is_some() || !discovered_route.jump_hosts.is_empty())
                && let Ok(encoded) = serde_json::to_string(&discovered_route)
            {
                obj.insert("route".into(), json!(encoded));
            }
        }
        let Ok(kinds) = state.store.application_credential_kinds(&app).await else {
            break;
        };
        if app.validate_against_type(ssh_def, &kinds, true).is_err() {
            break;
        }
        let Ok(saved) = state
            .store
            .update_application_with_inline_credentials(&app, &[], Some(user_id), None, None)
            .await
        else {
            break;
        };
        app = saved;

        let started = Instant::now();
        match native_connection::check(state, &app).await {
            Ok(()) => {
                let cred_versions = state.store.application_credential_versions(&app).await.ok();
                let _ = state
                    .store
                    .set_checked_application_connection_state(
                        ws_id,
                        app.id,
                        app.config_version,
                        cred_versions.as_ref(),
                        ApplicationConnectionState::Connected {
                            checked_config_version: app.config_version,
                            checked_at: time::OffsetDateTime::now_utc(),
                            latency_ms: Some(started.elapsed().as_millis() as u64),
                            message: None,
                        },
                    )
                    .await;
                let _ = state
                    .store
                    .set_application_policy(
                        ws_id,
                        app.id,
                        &ApplicationPolicy {
                            enabled: true,
                            max_duration_seconds: app.policy.max_duration_seconds,
                        },
                        None,
                    )
                    .await;
                matched_pin = Some(candidate_pin.clone());
                break;
            }
            Err(err) => {
                let is_host_key_err = err
                    .connection
                    .as_ref()
                    .is_some_and(|c| c.stage == ConnectionStage::HostKey);
                last_error = Some(err);
                if !is_host_key_err {
                    // Server host key matched `candidate_pin`, so KEX succeeded and failure was at auth/session stage!
                    matched_pin = Some(candidate_pin.clone());
                    break;
                }
            }
        }
    }

    if matched_pin.is_some() && last_error.is_none() {
        return OnboardingItemOutcome {
            item_id: task.item_id,
            name: task.display_name,
            action: active_action.into(),
            application_id: Some(app.id),
            host_key_status: Some(initial_trust_status.into()),
            observed_fingerprint: Some(observed_target_fp),
            expected_fingerprints: task.target_known_fps,
            error_stage: None,
            message: None,
        };
    }

    // Check whether we blocked due to a true `known_hosts` fingerprint mismatch!
    if matched_pin.is_none() && !task.target_known_fps.is_empty() {
        let mismatch_err = DomainError::new(
            ErrorCode::UpstreamUnavailable,
            "Observed SSH host key does not match local known_hosts fingerprint",
        )
        .at_connection_stage(ConnectionStage::HostKey);
        record_failed_check(state, ws_id, &app, &mismatch_err).await;
        return OnboardingItemOutcome {
            item_id: task.item_id,
            name: task.display_name,
            action: draft_action.into(),
            application_id: Some(app.id),
            host_key_status: Some("mismatch_blocked".into()),
            observed_fingerprint: Some(observed_target_fp),
            expected_fingerprints: task.target_known_fps,
            error_stage: Some(ConnectionStage::HostKey),
            message: Some(
                "Observed server host key differs from local known_hosts; saved as Draft for manual host-key review.".into(),
            ),
        };
    }

    let err = last_error.unwrap_or_else(|| {
        DomainError::new(
            ErrorCode::UpstreamUnavailable,
            "SSH connectivity check failed",
        )
    });
    record_failed_check(state, ws_id, &app, &err).await;
    OnboardingItemOutcome {
        item_id: task.item_id,
        name: task.display_name,
        action: draft_action.into(),
        application_id: Some(app.id),
        host_key_status: Some(initial_trust_status.into()),
        observed_fingerprint: Some(observed_target_fp),
        expected_fingerprints: task.target_known_fps,
        error_stage: err.connection.as_ref().map(|c| c.stage),
        message: Some(truncate_msg(&err.message)),
    }
}

async fn record_failed_check(
    state: &AppState,
    ws_id: WorkspaceId,
    app: &Application,
    error: &DomainError,
) {
    let cred_versions = state.store.application_credential_versions(app).await.ok();
    let _ = state
        .store
        .set_checked_application_connection_state(
            ws_id,
            app.id,
            app.config_version,
            cred_versions.as_ref(),
            ApplicationConnectionState::Failed {
                checked_config_version: app.config_version,
                checked_at: time::OffsetDateTime::now_utc(),
                message: truncate_msg(&error.message),
                connection: error.connection.clone(),
            },
        )
        .await;
}

fn truncate_msg(msg: &str) -> String {
    msg.chars().take(256).collect()
}

fn disambiguate_name(base: &str, max_len: usize, taken: &mut BTreeSet<String>) -> String {
    let trimmed: String = base.trim().chars().take(max_len).collect();
    let fallback = if trimmed.is_empty() {
        "SSH Host".to_string()
    } else {
        trimmed
    };
    if !taken.contains(&fallback) {
        taken.insert(fallback.clone());
        return fallback;
    }
    for n in 2..=999 {
        let suffix = format!(" ({n})");
        let allowed = max_len.saturating_sub(suffix.len());
        let prefix: String = fallback.chars().take(allowed).collect();
        let candidate = format!("{prefix}{suffix}");
        if !taken.contains(&candidate) {
            taken.insert(candidate.clone());
            return candidate;
        }
    }
    let candidate = format!("SSH-{}", uuid::Uuid::now_v7().simple());
    let bounded: String = candidate.chars().take(max_len).collect();
    taken.insert(bounded.clone());
    bounded
}

fn batch_audit_event(
    context: &AdminMutationContext,
    workspace: WorkspaceId,
    action: &str,
    id: OnboardingBatchId,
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
        route: Some(format!("/api/v1/onboarding/batches/{id}{suffix}")),
        request_id: context.request_id.clone(),
        occurred_at: time::OffsetDateTime::now_utc().unix_timestamp(),
        workspace_id: Some(workspace),
        capability_id: None,
    }
}

fn app_audit_event(
    context: &AdminMutationContext,
    workspace: WorkspaceId,
    action: &str,
    id: ConnectorId,
) -> AdminAuthEvent {
    AdminAuthEvent {
        id: uuid::Uuid::now_v7().to_string(),
        issuer: Some(context.issuer.clone()),
        subject: Some(context.subject.clone()),
        session_id: context.session_id.clone(),
        action: action.into(),
        outcome: "success".into(),
        method: Some(context.method.clone()),
        route: Some(format!("/api/v1/workspaces/{{slug}}/applications/{id}")),
        request_id: context.request_id.clone(),
        occurred_at: time::OffsetDateTime::now_utc().unix_timestamp(),
        workspace_id: Some(workspace),
        capability_id: None,
    }
}
