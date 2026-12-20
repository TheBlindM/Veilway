//! Public test credentials and real HTTP DPoP exchanges. This module is never
//! linked into the production service; other integration suites may use #[path].
#![allow(dead_code)]

use axum::{body::Body, http::Request, response::Response};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::sync::Arc;
use tower::ServiceExt;
use veilway_domain::DpopReplayPolicy;
use veilway_identity::agent::{AgentTokenService, TrustedRsaPublicKey};
use veilway_transport::agent_auth::AgentAuth;

pub const ISSUER: &str = "https://issuer.test";
pub const AUDIENCE: &str = "https://gateway.test";
pub const PUBLIC_ORIGIN: &str = "https://gateway.test";
pub const ADMIN_SESSION_TOKEN: &str = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
pub const RSA_PRIVATE: &[u8] =
    include_bytes!("../../../../fixtures/agent-identity/rsa-private.pem");
pub const RSA_PUBLIC: &[u8] = include_bytes!("../../../../fixtures/agent-identity/rsa-public.pem");
pub const EC_PRIVATE: &[u8] = include_bytes!("../../../../fixtures/agent-identity/ec-private.pem");

pub fn local_admin_auth() -> veilway_transport::admin_auth::AdminAuth {
    veilway_transport::admin_auth::AdminAuth::local(PUBLIC_ORIGIN, false)
        .expect("test local admin auth")
}

pub fn oidc_admin_auth() -> veilway_transport::admin_auth::AdminAuth {
    let provider = veilway_identity::OidcProvider::new(veilway_identity::OidcConfig {
        issuer: "https://idp.gateway.test".into(),
        client_id: "test-console".into(),
        client_secret: None,
        redirect_uri: format!("{PUBLIC_ORIGIN}/api/v1/auth/callback"),
        allow_insecure_loopback: false,
    })
    .expect("test OIDC provider");
    veilway_transport::admin_auth::AdminAuth::oidc(
        provider,
        veilway_transport::admin_auth::OidcAdminSettings {
            public_origin: PUBLIC_ORIGIN.into(),
            allowed_subjects: vec!["oidc-admin".into()],
            session_ttl_seconds: 3600,
            allow_insecure_loopback: false,
        },
    )
    .expect("test OIDC admin auth")
}

pub fn admin_csrf_token(session_token: &str) -> String {
    let mut digest = Sha256::new();
    digest.update(b"veilway-admin-csrf-v1");
    digest.update([0]);
    digest.update(session_token.as_bytes());
    digest.update([0]);
    URL_SAFE_NO_PAD.encode(digest.finalize())
}

pub async fn seed_oidc_admin(store: &veilway_persistence::DatabaseStore) {
    let now = time::OffsetDateTime::now_utc().unix_timestamp();
    store
        .create_admin_session(
            &veilway_persistence::AdminSession {
                id: uuid::Uuid::now_v7().to_string(),
                token_hash: veilway_domain::hash_token(ADMIN_SESSION_TOKEN),
                issuer: "https://idp.gateway.test".into(),
                subject: "oidc-admin".into(),
                display_name: Some("OIDC Administrator".into()),
                created_at: now,
                expires_at: now + 3600,
                revoked_at: None,
            },
            None,
        )
        .await
        .expect("seed OIDC admin session");
}

pub async fn seed_local_admin(store: &veilway_persistence::DatabaseStore) -> veilway_domain::User {
    let user = store
        .initialize_local_user(
            "admin",
            "Administrator",
            "$argon2id$v=19$m=19456,t=2,p=1$fixture$fixture",
        )
        .await
        .expect("initialize local admin fixture");
    let now = time::OffsetDateTime::now_utc().unix_timestamp();
    store
        .create_admin_session(
            &veilway_persistence::AdminSession {
                id: uuid::Uuid::now_v7().to_string(),
                token_hash: veilway_domain::hash_token(ADMIN_SESSION_TOKEN),
                issuer: "veilway:local".into(),
                subject: user.id.to_string(),
                display_name: Some(user.display_name.clone()),
                created_at: now,
                expires_at: now + 3600,
                revoked_at: None,
            },
            None,
        )
        .await
        .expect("seed local admin session");
    user
}

pub fn token_service(audience: &str) -> Arc<AgentTokenService> {
    Arc::new(
        AgentTokenService::from_pem(
            ISSUER.to_owned(),
            audience.to_owned(),
            "test-agent-key".to_owned(),
            RSA_PRIVATE,
            vec![TrustedRsaPublicKey {
                kid: "test-agent-key".to_owned(),
                pem: RSA_PUBLIC.to_vec(),
            }],
        )
        .expect("public test RSA key pair"),
    )
}

pub fn agent_auth(audience: &str, max_ttl_minutes: u32) -> AgentAuth {
    AgentAuth::new(
        token_service(audience),
        PUBLIC_ORIGIN.to_owned(),
        max_ttl_minutes,
        DpopReplayPolicy::default(),
    )
    .expect("test Agent policy")
}

pub fn public_jwk() -> Value {
    serde_json::from_slice(include_bytes!(
        "../../../../fixtures/agent-identity/ec-public.jwk"
    ))
    .expect("public test EC JWK")
}

pub fn jkt() -> String {
    include_str!("../../../../fixtures/agent-identity/jkt.txt")
        .trim()
        .to_owned()
}

/// Call explicitly when a legacy setup helper is creating a bound key.
pub fn bound_key_body(mut body: Value) -> Value {
    if let Some(object) = body.as_object_mut() {
        object.entry("dpop_public_jwk").or_insert_with(public_jwk);
    }
    body
}

pub fn sign_proof(claims: &Value) -> String {
    let header = json!({"alg":"ES256","typ":"dpop+jwt","jwk":public_jwk()});
    let input = format!(
        "{}.{}",
        URL_SAFE_NO_PAD.encode(serde_json::to_vec(&header).unwrap()),
        URL_SAFE_NO_PAD.encode(serde_json::to_vec(claims).unwrap())
    );
    let key =
        jsonwebtoken::EncodingKey::from_ec_pem(EC_PRIVATE).expect("public test EC private key");
    let signature =
        jsonwebtoken::crypto::sign(input.as_bytes(), &key, jsonwebtoken::Algorithm::ES256)
            .expect("sign test proof");
    format!("{input}.{signature}")
}

pub fn proof(method: &str, htu: &str, access_token: Option<&str>, nonce: Option<&str>) -> String {
    let mut claims = json!({
        "htm": method, "htu": htu,
        "iat": time::OffsetDateTime::now_utc().unix_timestamp(),
        "jti": uuid::Uuid::new_v4().to_string(),
    });
    if let Some(token) = access_token {
        claims["ath"] = Value::String(URL_SAFE_NO_PAD.encode(Sha256::digest(token.as_bytes())));
    }
    if let Some(nonce) = nonce {
        claims["nonce"] = Value::String(nonce.to_owned());
    }
    sign_proof(&claims)
}

pub async fn request(
    app: &axum::Router,
    method: &str,
    uri: &str,
    token: Option<&str>,
    body: Value,
) -> Response {
    request_with_headers(app, method, uri, token, body, &[]).await
}

/// Uses a fresh proof for each attempt and retries only an explicit nonce
/// challenge from the real admission handler. It never retries a business error.
pub async fn request_with_headers(
    app: &axum::Router,
    method: &str,
    uri: &str,
    token: Option<&str>,
    body: Value,
    headers: &[(&str, &str)],
) -> Response {
    let bytes = if method == "GET" && body.is_null() {
        Vec::new()
    } else {
        body.to_string().into_bytes()
    };
    let mut all_headers = vec![("content-type", "application/json")];
    all_headers.extend_from_slice(headers);
    request_bytes_with_headers(app, method, uri, token, bytes, &all_headers).await
}

/// Binary-body variant used by proxy tests. The caller supplies Content-Type.
pub async fn request_bytes_with_headers(
    app: &axum::Router,
    method: &str,
    uri: &str,
    token: Option<&str>,
    body: Vec<u8>,
    headers: &[(&str, &str)],
) -> Response {
    let bootstrap = uri == "/test/session-issuer";
    let resource = uri == "/mcp" || uri.starts_with("/mcp?") || uri.starts_with("/proxy/");
    let htu = format!("{PUBLIC_ORIGIN}{}", uri.split('?').next().unwrap());
    let mut nonce: Option<String> = None;
    for attempt in 0..2 {
        let mut request = Request::builder()
            .method(method)
            .uri(uri)
            .header("host", "gateway.test");
        if let Some(token) = token {
            if bootstrap || resource {
                request = request
                    .header(
                        "authorization",
                        format!("{} {token}", if resource { "DPoP" } else { "Bearer" }),
                    )
                    .header(
                        "dpop",
                        proof(method, &htu, resource.then_some(token), nonce.as_deref()),
                    );
            } else {
                request = request.header("cookie", format!("__Host-veilway_admin={token}"));
                if !matches!(method, "GET" | "HEAD" | "OPTIONS") {
                    if !headers
                        .iter()
                        .any(|(name, _)| name.eq_ignore_ascii_case("origin"))
                    {
                        request = request.header("origin", PUBLIC_ORIGIN);
                    }
                    if !headers
                        .iter()
                        .any(|(name, _)| name.eq_ignore_ascii_case("x-csrf-token"))
                    {
                        request = request.header("x-csrf-token", admin_csrf_token(token));
                    }
                }
            }
        }
        for (name, value) in headers {
            request = request.header(*name, *value);
        }
        let response = app
            .clone()
            .oneshot(request.body(Body::from(body.clone())).unwrap())
            .await
            .unwrap();
        let challenge = response
            .headers()
            .get("dpop-nonce")
            .and_then(|value| value.to_str().ok())
            .map(str::to_owned);
        let expected_status = if bootstrap { 400 } else { 401 };
        if attempt == 0
            && (bootstrap || resource)
            && response.status().as_u16() == expected_status
            && challenge.is_some()
        {
            let (parts, body) = response.into_parts();
            let bytes = axum::body::to_bytes(body, 1 << 20).await.unwrap();
            if serde_json::from_slice::<Value>(&bytes)
                .ok()
                .is_some_and(|body| body["error"] == "use_dpop_nonce")
            {
                nonce = challenge;
                continue;
            }
            return Response::from_parts(parts, Body::from(bytes));
        }
        return response;
    }
    unreachable!("two attempts always return a response")
}

/// Provision a bound fixture Agent + ClientKey directly in persistence for DPoP session issuance tests.
pub async fn provision_bound_key(
    store: &veilway_persistence::DatabaseStore,
    workspace_slug: &str,
    agent_name: &str,
    scopes: &[veilway_domain::SessionScope],
    max_session_ttl_minutes: u32,
) -> Value {
    let ws = store
        .get_workspace_by_slug(workspace_slug)
        .await
        .expect("workspace exists");
    let agent = veilway_domain::Agent {
        id: veilway_domain::AgentId::new(),
        workspace_id: ws.id,
        name: agent_name.to_owned(),
        created_at: time::OffsetDateTime::now_utc(),
    };
    store
        .create_agent(&agent)
        .await
        .expect("create fixture agent");
    let raw_key = format!("vwk_fixture_{}", uuid::Uuid::new_v4().simple());
    let dpop_jkt = jkt();
    let policy = veilway_domain::ClientKeySessionPolicy {
        audience: AUDIENCE.to_owned(),
        scopes: scopes.to_vec(),
        max_session_ttl_minutes,
    };
    let key_id = veilway_domain::ClientKeyId::new();
    store
        .create_client_key(&veilway_domain::ClientKey {
            id: key_id,
            workspace_id: ws.id,
            agent_id: Some(agent.id),
            label: "Integration Agent".into(),
            key_hash: veilway_domain::hash_token(&raw_key),
            dpop_jkt: Some(dpop_jkt.clone()),
            session_policy: Some(policy.clone()),
            created_at: time::OffsetDateTime::now_utc(),
            revoked_at: None,
            last_used_at: None,
        })
        .await
        .expect("create fixture client key");
    json!({
        "id": key_id.to_string(),
        "workspace_id": ws.id.to_string(),
        "agent_id": agent.id.to_string(),
        "client_key": raw_key,
        "dpop_jkt": dpop_jkt,
        "session_policy": policy,
    })
}

pub async fn grant_workspace_tools(
    store: &veilway_persistence::DatabaseStore,
    workspace_slug: &str,
    tool_patterns: &[&str],
) -> veilway_domain::CapabilityId {
    let ws = store
        .get_workspace_by_slug(workspace_slug)
        .await
        .expect("workspace exists");
    let id = veilway_domain::CapabilityId::new();
    store
        .create_capability(&veilway_domain::Capability {
            id,
            workspace_id: ws.id,
            agent_id: None,
            tool_patterns: tool_patterns.iter().map(|p| (*p).to_owned()).collect(),
            resource_constraints: Default::default(),
            expires_at: time::OffsetDateTime::now_utc() + time::Duration::minutes(60),
            created_at: time::OffsetDateTime::now_utc(),
            revoked_at: None,
        })
        .await
        .expect("create fixture capability");
    id
}

/// Issue a bound JWT through the test DPoP exchange route.
pub async fn issue_session(
    app: &axum::Router,
    store: &veilway_persistence::DatabaseStore,
    workspace_slug: &str,
    agent_name: &str,
    run_id: Option<&str>,
    scopes: &[veilway_domain::SessionScope],
    ttl_minutes: i64,
) -> String {
    let key = provision_bound_key(
        store,
        workspace_slug,
        agent_name,
        scopes,
        ttl_minutes as u32,
    )
    .await;
    let response = request(
        app,
        "POST",
        "/test/session-issuer",
        key["client_key"].as_str(),
        json!({
            "workspace_slug":workspace_slug, "agent_name":agent_name, "run_id":run_id,
            "audience":AUDIENCE, "scopes":scopes, "ttl_minutes":ttl_minutes,
        }),
    )
    .await;
    assert_eq!(response.status(), 201, "issue DPoP integration session");
    let session: Value = serde_json::from_slice(
        &axum::body::to_bytes(response.into_body(), 1 << 20)
            .await
            .unwrap(),
    )
    .unwrap();
    session["session_token"].as_str().unwrap().to_owned()
}

/// Isolated token issuance fixture for core resource-admission tests. This
/// test-only route is not installed by the production gateway router.
pub fn with_test_issuer(app: axum::Router, state: veilway_transport::AppState) -> axum::Router {
    app.merge(
        axum::Router::new()
            .route(
                "/test/session-issuer",
                axum::routing::post(isolated_issuer::issue_fixture_session),
            )
            .with_state(state),
    )
}
pub fn test_router(state: veilway_transport::AppState) -> axum::Router {
    with_test_issuer(veilway_transport::build_router(state.clone()), state)
}
mod isolated_issuer {
    use axum::{
        Json,
        body::Bytes,
        extract::{OriginalUri, State},
        http::{HeaderMap, Method, Version},
    };
    /// Exchange a client key for a short-lived agent session. Auth: the client
    /// key itself in the Authorization header.
    use serde::{Deserialize, Serialize};
    use time::OffsetDateTime;
    use veilway_domain::SessionScope;
    use veilway_domain::{DomainError, DpopOutcome, JwtSessionIssueRequest, SessionId, hash_token};
    use veilway_identity::agent::{DpopRequestTarget, DpopVerifier, strict_json_from_slice};
    use veilway_transport::{
        AppState,
        agent_auth::{AgentAuthError, proof_header},
        auth::bearer_token_from_headers,
        error::request_id_from,
    };
    #[derive(Debug, Deserialize)]
    #[serde(deny_unknown_fields)]
    struct CreateSessionRequest {
        pub workspace_slug: String,
        pub agent_name: String,
        #[serde(default)]
        pub run_id: Option<String>,
        pub audience: String,
        pub scopes: Vec<SessionScope>,
        #[serde(default)]
        pub ttl_minutes: Option<i64>,
    }

    #[derive(Debug, Serialize)]
    pub(super) struct CreateSessionResponse {
        pub session_id: String,
        /// Plaintext session token — returned ONCE.
        pub session_token: String,
        pub expires_at: String,
        pub token_type: &'static str,
        pub audience: String,
        pub scopes: Vec<SessionScope>,
        pub expires_in: i64,
    }

    pub(super) async fn issue_fixture_session(
        State(state): State<AppState>,
        OriginalUri(uri): OriginalUri,
        method: Method,
        version: Version,
        headers: HeaderMap,
        raw_body: Bytes,
    ) -> Result<(axum::http::StatusCode, Json<CreateSessionResponse>), AgentAuthError> {
        let request_id = request_id_from(&headers);
        let fail = |error| AgentAuthError::bootstrap(error, &request_id);
        let body: CreateSessionRequest = strict_json_from_slice(&raw_body, 16 * 1024)
            .map_err(|_| fail(DomainError::validation("invalid Agent session request")))?;
        let target = state
            .agent_auth
            .request_target(&headers, &uri, version)
            .map_err(fail)?;
        let raw_key = bearer_token_from_headers(&headers).map_err(fail)?;

        let key = state
            .store
            .find_client_key_by_hash(&hash_token(raw_key))
            .await
            .map_err(fail)?
            .ok_or_else(|| fail(DomainError::auth_required("invalid or revoked client key")))?;
        let proof = proof_header(&headers).map_err(fail)?;
        let receipt = DpopVerifier::verify_bootstrap(
            proof,
            &DpopRequestTarget {
                method: method.as_str(),
                htu: &target,
            },
        )
        .map_err(fail)?;

        let ws = state
            .store
            .get_workspace_by_slug(&body.workspace_slug)
            .await
            .map_err(fail)?;
        if ws.id != key.workspace_id {
            return Err(fail(DomainError::capability_denied(
                "client key does not belong to this workspace",
            )));
        }

        let _ = &body.agent_name;
        let agent_id = key
            .agent_id
            .ok_or_else(|| fail(DomainError::not_found("agent not found")))?;

        let request = JwtSessionIssueRequest {
            runtime: None,
            id: SessionId::new(),
            agent_id,
            workspace_id: ws.id,
            run_id: body.run_id,
            audience: body.audience,
            scopes: body.scopes,
            ttl_minutes: body.ttl_minutes,
        };
        let outcome = state
            .store
            .issue_dpop_session(
                key.id,
                &request,
                state.agent_auth.issuer_policy(),
                &receipt,
                state.agent_auth.replay_policy(),
            )
            .await
            .map_err(fail)?;
        let grant = match outcome {
            DpopOutcome::Granted(grant) => grant,
            DpopOutcome::UseNonce(challenge) => {
                return Err(AgentAuthError::nonce(challenge, false, &request_id));
            }
        };
        // Signing never occupies the issuance transaction. Failure cannot release
        // an already consumed proof or accidentally deliver a grant without a JWT.
        let session_token = match state.agent_auth.tokens().sign(&grant.claims) {
            Ok(token) => token,
            Err(_) => {
                let _ = tokio::time::timeout(
                    std::time::Duration::from_secs(2),
                    state.store.revoke_session(grant.claims.jti),
                )
                .await;
                return Err(fail(DomainError::internal()));
            }
        };
        let scopes = grant.claims.scopes().map_err(fail)?;
        let expires_at = OffsetDateTime::from_unix_timestamp(grant.claims.exp)
            .map_err(|_| fail(DomainError::internal()))?
            .format(&time::format_description::well_known::Rfc3339)
            .map_err(|_| fail(DomainError::internal()))?;

        Ok((
            axum::http::StatusCode::CREATED,
            Json(CreateSessionResponse {
                session_id: grant.claims.jti.to_string(),
                session_token,
                expires_at,
                token_type: "DPoP",
                expires_in: grant.claims.exp - grant.claims.iat,
                audience: grant.claims.aud,
                scopes,
            }),
        ))
    }
}
