//! Control-plane REST API for external Vault / OpenBao secret backends.
//!
//! Adapted from Warpgate's `secret_backends` admin API:
//! - Authentication tokens and AppRole secret IDs are redacted on all read/write responses.
//! - Updating a backend with an empty secret field preserves its existing sealed secret.
//! - Deleting or renaming a backend fails with 409 (`CREDENTIAL_IN_USE`) while any
//!   workspace credential references it.
//! - `test-resolve` verifies `secret://` reachability and field presence without
//!   returning the secret value to the browser.

use crate::{
    AppState,
    admin_auth::AdminAuth,
    error::{ApiError, request_id_from},
};
use axum::{
    Json,
    extract::{Path, State},
    http::{HeaderMap, StatusCode},
};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use time::OffsetDateTime;
use veilway_domain::{
    DomainError, SecretBackend, SecretBackendId, SecretBackendSummary, SecretBackendType,
    SecretRef, VaultAuthConfig,
};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SecretBackendInput {
    pub name: String,
    pub backend_type: SecretBackendType,
    pub address: String,
    #[serde(default)]
    pub namespace: Option<String>,
    pub auth: VaultAuthConfig,
    #[serde(default)]
    pub ca_cert_pem: Option<String>,
    #[serde(default)]
    pub tls_skip_verify: bool,
    #[serde(default)]
    pub allowed_paths: Vec<String>,
}

#[derive(Serialize)]
pub struct HealthCheckResponse {
    pub healthy: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TestResolveInput {
    pub reference: String,
}

fn allow_insecure_http(state: &AppState) -> bool {
    matches!(&state.admin_auth, AdminAuth::Local(auth) if auth.loopback_development)
        || std::env::var("VEILWAY_VAULT_ALLOW_INSECURE_HTTP")
            .ok()
            .is_some_and(|v| matches!(v.as_str(), "1" | "true" | "TRUE" | "yes"))
}

fn normalize_optional(value: Option<String>) -> Option<String> {
    value.map(|s| s.trim().to_owned()).filter(|s| !s.is_empty())
}

fn normalize_paths(paths: Vec<String>) -> Vec<String> {
    paths
        .into_iter()
        .map(|p| p.trim().trim_matches('/').to_owned())
        .filter(|p| !p.is_empty())
        .collect()
}

pub async fn list_summaries(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<Json<Vec<SecretBackendSummary>>, ApiError> {
    let fail = |e| ApiError::new(e, request_id_from(&headers));
    let mut summaries = state
        .store
        .list_secret_backend_summaries()
        .await
        .map_err(fail)?;
    if let Ok(registry) = state.secret_backends()
        && let Some(env_summary) = registry.has_env_backend()
        && !summaries.iter().any(|s| s.name == env_summary.name)
    {
        summaries.push(env_summary);
    }
    Ok(Json(summaries))
}

pub async fn list(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<Json<Vec<SecretBackend>>, ApiError> {
    let fail = |e| ApiError::new(e, request_id_from(&headers));
    let backends = state.store.list_secret_backends().await.map_err(fail)?;
    Ok(Json(backends))
}

pub async fn get(
    State(state): State<AppState>,
    Path(id): Path<SecretBackendId>,
    headers: HeaderMap,
) -> Result<Json<SecretBackend>, ApiError> {
    let fail = |e| ApiError::new(e, request_id_from(&headers));
    let backend = state
        .store
        .get_secret_backend(id)
        .await
        .map_err(fail)?
        .ok_or_else(|| fail(DomainError::not_found("secret backend not found")))?;
    Ok(Json(backend))
}

pub async fn create(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(input): Json<SecretBackendInput>,
) -> Result<(StatusCode, Json<SecretBackend>), ApiError> {
    let fail = |e| ApiError::new(e, request_id_from(&headers));
    let now = OffsetDateTime::now_utc();
    let backend = SecretBackend {
        id: SecretBackendId::new(),
        name: input.name.trim().to_owned(),
        backend_type: input.backend_type,
        address: input.address.trim().to_owned(),
        namespace: normalize_optional(input.namespace),
        auth: input.auth,
        ca_cert_pem: normalize_optional(input.ca_cert_pem),
        tls_skip_verify: input.tls_skip_verify,
        allowed_paths: normalize_paths(input.allowed_paths),
        created_at: now,
        updated_at: now,
    };
    let created = state
        .store
        .create_secret_backend(&backend, allow_insecure_http(&state))
        .await
        .map_err(fail)?;
    if let Ok(registry) = state.secret_backends() {
        registry.invalidate(&created.name).await;
    }
    Ok((StatusCode::CREATED, Json(created)))
}

pub async fn update(
    State(state): State<AppState>,
    Path(id): Path<SecretBackendId>,
    headers: HeaderMap,
    Json(input): Json<SecretBackendInput>,
) -> Result<Json<SecretBackend>, ApiError> {
    let fail = |e| ApiError::new(e, request_id_from(&headers));
    let previous = state.store.get_secret_backend(id).await.map_err(fail)?;
    let now = OffsetDateTime::now_utc();
    let candidate = SecretBackend {
        id,
        name: input.name.trim().to_owned(),
        backend_type: input.backend_type,
        address: input.address.trim().to_owned(),
        namespace: normalize_optional(input.namespace),
        auth: input.auth,
        ca_cert_pem: normalize_optional(input.ca_cert_pem),
        tls_skip_verify: input.tls_skip_verify,
        allowed_paths: normalize_paths(input.allowed_paths),
        created_at: now,
        updated_at: now,
    };
    let updated = state
        .store
        .update_secret_backend(id, &candidate, allow_insecure_http(&state))
        .await
        .map_err(fail)?;
    if let Ok(registry) = state.secret_backends() {
        if let Some(prev) = previous {
            registry.invalidate(&prev.name).await;
        }
        registry.invalidate(&updated.name).await;
    }
    Ok(Json(updated))
}

pub async fn delete(
    State(state): State<AppState>,
    Path(id): Path<SecretBackendId>,
    headers: HeaderMap,
) -> Result<StatusCode, ApiError> {
    let fail = |e| ApiError::new(e, request_id_from(&headers));
    let existing = state.store.get_secret_backend(id).await.map_err(fail)?;
    state.store.delete_secret_backend(id).await.map_err(fail)?;
    if let (Some(existing), Ok(registry)) = (existing, state.secret_backends()) {
        registry.invalidate(&existing.name).await;
    }
    Ok(StatusCode::NO_CONTENT)
}

pub async fn check_health(
    State(state): State<AppState>,
    Path(id): Path<SecretBackendId>,
    headers: HeaderMap,
) -> Result<Json<HealthCheckResponse>, ApiError> {
    let fail = |e| ApiError::new(e, request_id_from(&headers));
    let resolved = state
        .store
        .resolve_secret_backend_by_id(id)
        .await
        .map_err(fail)?
        .ok_or_else(|| fail(DomainError::not_found("secret backend not found")))?;
    let registry = state.secret_backends().map_err(fail)?;
    let client = registry.client_for_config(resolved).await.map_err(fail)?;
    match client.check_health().await {
        Ok(()) => Ok(Json(HealthCheckResponse {
            healthy: true,
            error: None,
        })),
        Err(err) => Ok(Json(HealthCheckResponse {
            healthy: false,
            error: Some(err.message),
        })),
    }
}

pub async fn test_resolve(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(input): Json<TestResolveInput>,
) -> Result<Json<Value>, ApiError> {
    let fail = |e| ApiError::new(e, request_id_from(&headers));
    let parsed = SecretRef::parse(input.reference.trim()).map_err(fail)?;
    let registry = state.secret_backends().map_err(fail)?;
    let resolved = registry.resolve_reference(&parsed).await.map_err(fail)?;
    // Deliberately omit the secret plaintext so the admin test endpoint never
    // acts as an arbitrary Vault read-out oracle.
    Ok(Json(json!({
        "ok": true,
        "backend": parsed.backend,
        "field": parsed.field,
        "non_empty": !resolved.is_empty(),
    })))
}
