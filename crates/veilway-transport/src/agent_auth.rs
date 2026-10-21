//! Agent JWT/DPoP admission. Administrator cookies and bootstrap tokens use
//! their separate control-plane protocol.

use std::sync::Arc;

use axum::Json;
use axum::http::{HeaderMap, HeaderValue, Method, StatusCode, Uri, Version};
use axum::response::{IntoResponse, Response};
use veilway_domain::{
    AgentJwtClaims, DomainError, DpopNonceChallenge, DpopOutcome, DpopReplayPolicy,
    JwtIssuerPolicy, SessionRequirement, SessionScope, ValidatedSession,
};
use veilway_identity::agent::{
    AGENT_JWT_MAX_BYTES, AgentTokenService, DPOP_PROOF_MAX_BYTES, DpopRequestTarget,
    canonical_dpop_htu,
};
use veilway_persistence::DatabaseStore;

use crate::error::{ApiError, request_id_from};

#[derive(Clone)]
pub struct AgentAuth {
    tokens: Arc<AgentTokenService>,
    issuer_policy: JwtIssuerPolicy,
    public_origin: String,
    replay_policy: DpopReplayPolicy,
}

impl AgentAuth {
    /// Deployment restrictions for development HTTP are checked by server
    /// configuration. This constructor independently rejects non-origin URLs.
    pub fn new(
        tokens: Arc<AgentTokenService>,
        public_origin: String,
        max_ttl_minutes: u32,
        replay_policy: DpopReplayPolicy,
    ) -> Result<Self, DomainError> {
        // Check the original path before URL parsing can remove dot segments.
        // This origin-only policy is independent of general htu validation.
        let (_, authority_and_path) = public_origin
            .split_once("://")
            .ok_or_else(|| DomainError::validation("invalid Agent public origin"))?;
        if authority_and_path
            .split_once('/')
            .is_some_and(|(_, raw_path)| !raw_path.is_empty())
        {
            return Err(DomainError::validation("invalid Agent public origin"));
        }
        let origin = url::Url::parse(&public_origin)
            .map_err(|_| DomainError::validation("invalid Agent public origin"))?;
        if !matches!(origin.scheme(), "https" | "http")
            || !origin.username().is_empty()
            || origin.password().is_some()
            || origin.host_str().is_none()
            || origin.path() != "/"
            || origin.query().is_some()
            || origin.fragment().is_some()
            || public_origin.contains('@')
            || public_origin.contains('\\')
        {
            return Err(DomainError::validation("invalid Agent public origin"));
        }
        let normalized = canonical_dpop_htu(&public_origin)?;
        let public_origin = normalized.trim_end_matches('/').to_owned();
        let issuer_policy =
            JwtIssuerPolicy::new(tokens.issuer(), tokens.audience(), max_ttl_minutes)?;
        Ok(Self {
            tokens,
            issuer_policy,
            public_origin,
            replay_policy,
        })
    }

    pub fn issuer_policy(&self) -> &JwtIssuerPolicy {
        &self.issuer_policy
    }
    pub fn public_origin(&self) -> &str {
        &self.public_origin
    }
    pub fn tokens(&self) -> &AgentTokenService {
        &self.tokens
    }
    pub fn replay_policy(&self) -> &DpopReplayPolicy {
        &self.replay_policy
    }

    /// Build the proof target exclusively from a trusted origin and the actual
    /// request path. Forwarded headers never participate in this calculation.
    pub fn request_target(
        &self,
        headers: &HeaderMap,
        uri: &Uri,
        version: Version,
    ) -> Result<String, DomainError> {
        if version != Version::HTTP_2 && (uri.scheme().is_some() || uri.authority().is_some()) {
            return Err(DomainError::auth_required(
                "unsupported Agent request target",
            ));
        }
        let host = optional_single_header(headers, "host", 2048)?;
        let authority = if version == Version::HTTP_2 {
            uri.authority().map(|value| value.as_str())
        } else {
            None
        };
        if host.is_none() && authority.is_none() {
            return Err(DomainError::auth_required("Agent request host is required"));
        }
        for claimed in host.into_iter().chain(authority) {
            if claimed.contains(['/', '\\', '@', '?', '#']) {
                return Err(DomainError::auth_required("invalid Agent request host"));
            }
            let scheme = self
                .public_origin
                .split_once("://")
                .expect("validated origin")
                .0;
            let candidate = canonical_dpop_htu(&format!("{scheme}://{claimed}/"))?;
            if candidate.trim_end_matches('/') != self.public_origin {
                return Err(DomainError::auth_required(
                    "Agent request host is not allowed",
                ));
            }
        }
        if let Some(origin) = optional_single_header(headers, "origin", 2048)?
            && origin != self.public_origin
        {
            return Err(DomainError::auth_required(
                "Agent request origin is not allowed",
            ));
        }
        let path = uri.path();
        if !path.starts_with('/') || path.starts_with("//") {
            return Err(DomainError::auth_required("invalid Agent request target"));
        }
        canonical_dpop_htu(&format!("{}{path}", self.public_origin))
    }

    pub async fn authorize_resource(
        &self,
        store: &DatabaseStore,
        method: &Method,
        uri: &Uri,
        version: Version,
        headers: &HeaderMap,
        scope: SessionScope,
    ) -> Result<AuthorizedAgent, AgentAuthError> {
        let request_id = request_id_from(headers);
        let fail = |error| AgentAuthError::resource(error, &request_id);
        let target = self.request_target(headers, uri, version).map_err(fail)?;
        let token = resource_token(headers).map_err(fail)?;
        let proof = proof_header(headers).map_err(fail)?;
        let verified = self
            .tokens
            .verify_resource(
                token,
                proof,
                &DpopRequestTarget {
                    method: method.as_str(),
                    htu: &target,
                },
            )
            .map_err(fail)?;
        let (claims, receipt) = verified.into_parts();
        // Anchor before the database operation so lock/IO time cannot extend
        // the session beyond the database-authoritative remaining lifetime.
        let observed_instant = tokio::time::Instant::now();
        let outcome = store
            .authorize_dpop_session(
                &claims,
                &receipt,
                &SessionRequirement {
                    expected_audience: self.issuer_policy.audience(),
                    required_scope: scope,
                },
                &self.replay_policy,
            )
            .await
            .map_err(fail)?;
        match outcome {
            DpopOutcome::Granted(session) => {
                let remaining: std::time::Duration = (session.principal.session_expires_at
                    - session.observed_at)
                    .try_into()
                    .unwrap_or(std::time::Duration::ZERO);
                Ok(AuthorizedAgent {
                    session,
                    claims,
                    expires_at: observed_instant + remaining,
                })
            }
            DpopOutcome::UseNonce(challenge) => {
                Err(AgentAuthError::nonce(challenge, true, &request_id))
            }
        }
    }
}

/// The original, already admitted grant is retained only for an existing SSE
/// connection's periodic checks. It is never accepted from an HTTP caller.
pub struct AuthorizedAgent {
    pub session: ValidatedSession,
    pub claims: AgentJwtClaims,
    pub expires_at: tokio::time::Instant,
}

pub fn proof_header(headers: &HeaderMap) -> Result<&str, DomainError> {
    optional_single_header(headers, "dpop", DPOP_PROOF_MAX_BYTES)?
        .ok_or_else(|| DomainError::auth_required("DPoP proof is required"))
}

pub(crate) fn resource_token(headers: &HeaderMap) -> Result<&str, DomainError> {
    let value = optional_single_header(headers, "authorization", AGENT_JWT_MAX_BYTES + 5)?
        .ok_or_else(|| DomainError::auth_required("DPoP authorization is required"))?;
    let (scheme, token) = value
        .split_once(' ')
        .ok_or_else(|| DomainError::auth_required("DPoP authorization is required"))?;
    if !scheme.eq_ignore_ascii_case("DPoP")
        || token.is_empty()
        || token.bytes().any(|b| b.is_ascii_whitespace())
    {
        return Err(DomainError::auth_required("DPoP authorization is required"));
    }
    Ok(token)
}

fn optional_single_header<'a>(
    headers: &'a HeaderMap,
    name: &str,
    limit: usize,
) -> Result<Option<&'a str>, DomainError> {
    let mut values = headers.get_all(name).iter();
    let Some(value) = values.next() else {
        return Ok(None);
    };
    if values.next().is_some() {
        return Err(DomainError::auth_required(
            "duplicate Agent authentication header",
        ));
    }
    let value = value
        .to_str()
        .map_err(|_| DomainError::auth_required("invalid Agent authentication header"))?;
    if value.is_empty()
        || value.len() > limit
        || !value.bytes().all(|byte| (0x20..=0x7e).contains(&byte))
    {
        return Err(DomainError::auth_required(
            "invalid Agent authentication header",
        ));
    }
    Ok(Some(value))
}

/// Nonce challenges deliberately use their standard response shape without
/// changing the administrator API's existing error envelope.
pub enum AgentAuthError {
    Failure {
        error: ApiError,
        resource: bool,
    },
    UseNonce {
        challenge: DpopNonceChallenge,
        resource: bool,
        request_id: String,
    },
}

impl AgentAuthError {
    pub fn bootstrap(error: DomainError, request_id: impl Into<String>) -> Self {
        Self::Failure {
            error: ApiError::new(error, request_id),
            resource: false,
        }
    }
    pub fn resource(error: DomainError, request_id: impl Into<String>) -> Self {
        Self::Failure {
            error: ApiError::new(error, request_id),
            resource: true,
        }
    }
    pub fn nonce(
        challenge: DpopNonceChallenge,
        resource: bool,
        request_id: impl Into<String>,
    ) -> Self {
        Self::UseNonce {
            challenge,
            resource,
            request_id: request_id.into(),
        }
    }
}

impl IntoResponse for AgentAuthError {
    fn into_response(self) -> Response {
        let mut response = match self {
            Self::Failure { error, resource } => {
                let mut response = error.into_response();
                if resource && response.status() == StatusCode::UNAUTHORIZED {
                    response.headers_mut().insert(
                        "www-authenticate",
                        HeaderValue::from_static("DPoP error=\"invalid_token\""),
                    );
                }
                response
            }
            Self::UseNonce {
                challenge,
                resource,
                request_id,
            } => {
                let Ok(nonce) = HeaderValue::from_str(&challenge.nonce) else {
                    return ApiError::new(DomainError::internal(), request_id).into_response();
                };
                let mut response = (
                    if resource {
                        StatusCode::UNAUTHORIZED
                    } else {
                        StatusCode::BAD_REQUEST
                    },
                    Json(
                        serde_json::json!({ "error": "use_dpop_nonce", "request_id": request_id }),
                    ),
                )
                    .into_response();
                response.headers_mut().insert("dpop-nonce", nonce);
                if resource {
                    response.headers_mut().insert(
                        "www-authenticate",
                        HeaderValue::from_static("DPoP error=\"use_dpop_nonce\""),
                    );
                }
                response
            }
        };
        response
            .headers_mut()
            .insert("cache-control", HeaderValue::from_static("no-store"));
        response
    }
}
