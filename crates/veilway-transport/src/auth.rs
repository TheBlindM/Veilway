//! Authentication helpers.
//!
//! Two credential classes:
//! - **Admin token**: static bootstrap secret from config, used by the
//!   control-plane API. Constant-time compared; never logged.
//! - **Agent session**: a signed JWT accompanied by a fresh sender-bound DPoP
//!   proof; admission is checked against the persisted grant and replay state.

use axum::extract::FromRequestParts;
use axum::http::request::Parts;
use subtle::ConstantTimeEq;
use veilway_domain::{AgentJwtClaims, DomainError, Principal, SessionScope};

use crate::state::AppState;

// Matches the maximum configured administrator token and also bounds Agent
// client-key bootstrap before hashing or querying the repository.
const MAX_BEARER_TOKEN_BYTES: usize = 4096;

/// Extract a raw bearer token from the Authorization header.
pub fn bearer_token(parts: &Parts) -> Result<&str, DomainError> {
    bearer_token_from_headers(&parts.headers)
}

/// Extract a raw bearer token from a header map (usable outside extractors).
pub fn bearer_token_from_headers(headers: &axum::http::HeaderMap) -> Result<&str, DomainError> {
    if headers
        .get_all(axum::http::header::AUTHORIZATION)
        .iter()
        .count()
        != 1
    {
        return Err(DomainError::auth_required(
            "expected one Authorization header",
        ));
    }
    let value = headers
        .get(axum::http::header::AUTHORIZATION)
        .ok_or_else(|| DomainError::auth_required("missing Authorization header"))?;
    if value.as_bytes().len() > MAX_BEARER_TOKEN_BYTES + "Bearer ".len() {
        return Err(DomainError::auth_required("invalid Authorization header"));
    }
    let header = value
        .to_str()
        .map_err(|_| DomainError::auth_required("invalid Authorization header"))?;
    header
        .strip_prefix("Bearer ")
        .filter(|token| {
            !token.is_empty()
                && token.len() <= MAX_BEARER_TOKEN_BYTES
                && token.bytes().all(|byte| byte.is_ascii_graphic())
        })
        .ok_or_else(|| DomainError::auth_required("expected 'Bearer <token>'"))
}

/// Constant-time check against the configured admin token.
pub fn is_admin_token(provided: &str, configured: &str) -> bool {
    if provided.len() != configured.len() {
        return false;
    }
    provided.as_bytes().ct_eq(configured.as_bytes()).into()
}

/// An Agent principal authorized to enter the MCP surface.
pub struct McpSessionAuth(pub Principal, pub AgentJwtClaims, pub tokio::time::Instant);
/// An Agent principal authorized to enter the HTTP proxy surface.
pub struct ProxySessionAuth(pub Principal);

impl FromRequestParts<AppState> for McpSessionAuth {
    type Rejection = crate::agent_auth::AgentAuthError;

    async fn from_request_parts(
        parts: &mut Parts,
        state: &AppState,
    ) -> Result<Self, Self::Rejection> {
        authenticate_session(parts, state, SessionScope::McpAccess)
            .await
            .map(|admitted| {
                Self(
                    admitted.session.principal,
                    admitted.claims,
                    admitted.expires_at,
                )
            })
    }
}

impl FromRequestParts<AppState> for ProxySessionAuth {
    type Rejection = crate::agent_auth::AgentAuthError;

    async fn from_request_parts(
        parts: &mut Parts,
        state: &AppState,
    ) -> Result<Self, Self::Rejection> {
        authenticate_session(parts, state, SessionScope::ProxyAccess)
            .await
            .map(|admitted| Self(admitted.session.principal))
    }
}

async fn authenticate_session(
    parts: &Parts,
    state: &AppState,
    scope: SessionScope,
) -> Result<crate::agent_auth::AuthorizedAgent, crate::agent_auth::AgentAuthError> {
    let uri = parts
        .extensions
        .get::<axum::extract::OriginalUri>()
        .map(|original| &original.0)
        .unwrap_or(&parts.uri);
    let admitted = state
        .agent_auth
        .authorize_resource(
            &state.store,
            &parts.method,
            uri,
            parts.version,
            &parts.headers,
            scope,
        )
        .await?;
    state
        .check_device_approver(admitted.claims.sub)
        .await
        .map_err(|error| {
            crate::agent_auth::AgentAuthError::resource(
                error,
                crate::error::request_id_from(&parts.headers),
            )
        })?;
    Ok(admitted)
}

/// Generate a new client key (longer, distinct prefix).
pub fn generate_client_key() -> String {
    use base64::Engine;
    use base64::engine::general_purpose::URL_SAFE_NO_PAD;
    let mut bytes = [0u8; 32];
    rand::RngCore::fill_bytes(&mut rand::thread_rng(), &mut bytes);
    format!("vwk_{}", URL_SAFE_NO_PAD.encode(bytes))
}
