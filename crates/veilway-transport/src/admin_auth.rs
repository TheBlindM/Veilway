//! Control-plane authentication, separate from Agent Session authorization.
use axum::{
    Json,
    extract::{RawQuery, Request, State},
    http::{HeaderMap, StatusCode},
    middleware::Next,
    response::{IntoResponse, Response},
};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::sync::Arc;
use veilway_domain::DomainError;

use crate::{
    AppState,
    auth::{bearer_token_from_headers, is_admin_token},
    error::{ApiError, request_id_from},
};

#[derive(Clone)]
pub enum AdminAuth {
    Local(Arc<crate::local_accounts::LocalAuth>),
    Bootstrap(Arc<str>),
    Oidc(Arc<OidcAdminAuth>),
}

pub struct OidcAdminSettings {
    pub public_origin: String,
    pub allowed_subjects: Vec<String>,
    pub session_ttl_seconds: u64,
    pub allow_insecure_loopback: bool,
}

pub struct OidcAdminAuth {
    provider: veilway_identity::OidcProvider,
    settings: OidcAdminSettings,
    authority: String,
    secure: bool,
}

impl AdminAuth {
    pub fn allows_device_approver(&self, actor: &veilway_domain::DeviceApprover) -> bool {
        match self {
            Self::Local(_) => {
                (actor.issuer == "veilway:local"
                    && actor.subject.parse::<veilway_domain::UserId>().is_ok())
                    || (actor.issuer == "veilway:bootstrap" && actor.subject == "bootstrap")
            }
            Self::Bootstrap(_) => {
                actor.issuer == "veilway:bootstrap" && actor.subject == "bootstrap"
            }
            Self::Oidc(auth) => {
                actor.issuer == auth.provider.issuer()
                    && auth.settings.allowed_subjects.contains(&actor.subject)
            }
        }
    }

    pub fn local(origin: &str, allow_loopback: bool) -> Result<Self, DomainError> {
        Ok(Self::Local(Arc::new(
            crate::local_accounts::LocalAuth::new(origin, allow_loopback)?,
        )))
    }
    pub fn bootstrap(token: impl Into<String>) -> Self {
        Self::Bootstrap(token.into().into())
    }

    pub fn oidc(
        provider: veilway_identity::OidcProvider,
        settings: OidcAdminSettings,
    ) -> Result<Self, DomainError> {
        let origin = url::Url::parse(&settings.public_origin)
            .map_err(|_| DomainError::validation("invalid OIDC public origin"))?;
        let loopback = origin
            .host_str()
            .and_then(|host| {
                host.trim_matches(['[', ']'])
                    .parse::<std::net::IpAddr>()
                    .ok()
            })
            .is_some_and(|ip| ip.is_loopback());
        let secure = origin.scheme() == "https";
        if !(secure || origin.scheme() == "http" && settings.allow_insecure_loopback && loopback)
            || !origin.username().is_empty()
            || origin.password().is_some()
            || origin.path() != "/"
            || origin.query().is_some()
            || origin.fragment().is_some()
            || origin.origin().ascii_serialization() != settings.public_origin
            || provider.issuer().len() > 2048
            || !(300..=28800).contains(&settings.session_ttl_seconds)
            || settings.allowed_subjects.is_empty()
            || settings.allowed_subjects.len() > 1024
            || settings
                .allowed_subjects
                .iter()
                .any(|s| s.is_empty() || s.len() > 255 || s.chars().any(char::is_control))
        {
            return Err(DomainError::validation(
                "invalid OIDC administrator settings",
            ));
        }
        let authority = origin[url::Position::BeforeHost..url::Position::AfterPort].to_string();
        Ok(Self::Oidc(Arc::new(OidcAdminAuth {
            provider,
            settings,
            authority,
            secure,
        })))
    }

    fn authenticate_bootstrap(&self, headers: &HeaderMap) -> Result<(), DomainError> {
        match self {
            Self::Bootstrap(configured)
                if is_admin_token(bearer_token_from_headers(headers)?, configured) =>
            {
                Ok(())
            }
            _ => Err(DomainError::auth_required("invalid admin credential")),
        }
    }
}

pub async fn config(State(state): State<AppState>) -> Result<Json<Value>, ApiError> {
    let allow_registration = state.store.is_registration_allowed().await.unwrap_or(false);
    if let AdminAuth::Local(_) = &state.admin_auth {
        let needs_setup = !state
            .store
            .local_initialized()
            .await
            .map_err(|e| ApiError::new(e, "auth-config"))?;
        return Ok(Json(
            json!({"mode":"local","login_url":null,"needs_setup":needs_setup,"allow_registration":allow_registration}),
        ));
    }
    Ok(match state.admin_auth {
        AdminAuth::Local(_) => unreachable!(),
        AdminAuth::Bootstrap(_) => Json(
            json!({"mode":"bootstrap","login_url":null,"allow_registration":allow_registration}),
        ),
        AdminAuth::Oidc(_) => {
            Json(json!({"mode":"oidc","login_url":"/api/v1/auth/login","allow_registration":false}))
        }
    })
}

pub async fn login(
    State(state): State<AppState>,
    headers: HeaderMap,
    RawQuery(query): RawQuery,
) -> Result<Response, ApiError> {
    let request_id = request_id_from(&headers);
    let AdminAuth::Oidc(auth) = &state.admin_auth else {
        return Err(ApiError::new(
            DomainError::not_found("OIDC login is unavailable"),
            request_id,
        ));
    };
    auth.check_host(&headers)
        .map_err(|e| ApiError::new(e, &request_id))?;
    let params = query_params(query.as_deref()).map_err(|e| ApiError::new(e, &request_id))?;
    let redirect_path = params
        .get("redirect")
        .filter(|p| safe_path(p))
        .map(String::as_str)
        .unwrap_or("/workspaces");
    let login_state = random_token();
    // A repeated login from this browser replaces its pending transaction.
    // The independently fresh state still prevents reuse of the old flow.
    let binding = cookie_token(&headers, &auth.cookie_name("oidc"))
        .map(str::to_owned)
        .unwrap_or_else(random_token);
    let nonce = derive("veilway-oidc-nonce-v1", &binding, &login_state);
    let verifier = derive("veilway-oidc-pkce-v1", &binding, &login_state);
    let challenge = URL_SAFE_NO_PAD.encode(Sha256::digest(verifier.as_bytes()));
    let location = auth
        .provider
        .authorization_url(&login_state, &nonce, &challenge)
        .await
        .map_err(|e| ApiError::new(e, &request_id))?;
    let now = time::OffsetDateTime::now_utc().unix_timestamp();
    state
        .store
        .create_admin_login(&veilway_persistence::AdminLogin {
            state_hash: veilway_domain::hash_token(&login_state),
            browser_binding_hash: veilway_domain::hash_token(&binding),
            redirect_path: redirect_path.into(),
            created_at: now,
            expires_at: now + 300,
        })
        .await
        .map_err(|e| ApiError::new(e, &request_id))?;
    Ok((
        StatusCode::FOUND,
        [
            ("location", location),
            ("set-cookie", auth.cookie("oidc", &binding, 300)),
        ],
    )
        .into_response())
}

impl OidcAdminAuth {
    fn check_host(&self, headers: &HeaderMap) -> Result<(), DomainError> {
        if single_header(headers, "host") != Some(self.authority.as_str()) {
            return Err(DomainError::capability_denied("unexpected management host"));
        }
        Ok(())
    }

    fn cookie_name(&self, kind: &str) -> String {
        format!("{}veilway_{kind}", if self.secure { "__Host-" } else { "" })
    }

    fn cookie(&self, kind: &str, value: &str, max_age: u64) -> String {
        format!(
            "{}={value}; Path=/; HttpOnly; SameSite=Lax; Max-Age={max_age}{}",
            self.cookie_name(kind),
            if self.secure { "; Secure" } else { "" }
        )
    }
}

pub(crate) fn single_header<'a>(headers: &'a HeaderMap, key: &str) -> Option<&'a str> {
    let mut values = headers.get_all(key).iter();
    let value = values.next()?.to_str().ok()?;
    if values.next().is_some() {
        return None;
    }
    Some(value)
}

fn query_params(
    query: Option<&str>,
) -> Result<std::collections::HashMap<String, String>, DomainError> {
    let query = query.unwrap_or_default();
    if query.len() > 8192 {
        return Err(DomainError::validation("invalid login parameters"));
    }
    let mut params = std::collections::HashMap::new();
    for (key, value) in url::form_urlencoded::parse(query.as_bytes()) {
        if params
            .insert(key.into_owned(), value.into_owned())
            .is_some()
        {
            return Err(DomainError::validation("invalid login parameters"));
        }
    }
    Ok(params)
}

fn safe_path(path: &str) -> bool {
    veilway_persistence::AdminLogin::valid_redirect_path(path)
}

pub(crate) fn random_token() -> String {
    let mut bytes = [0u8; 32];
    rand::RngCore::fill_bytes(&mut rand::thread_rng(), &mut bytes);
    URL_SAFE_NO_PAD.encode(bytes)
}

pub(crate) fn derive(domain: &str, binding: &str, state: &str) -> String {
    let mut digest = Sha256::new();
    digest.update(domain.as_bytes());
    digest.update([0]);
    digest.update(binding.as_bytes());
    digest.update([0]);
    digest.update(state.as_bytes());
    URL_SAFE_NO_PAD.encode(digest.finalize())
}

pub async fn callback(
    State(state): State<AppState>,
    headers: HeaderMap,
    RawQuery(query): RawQuery,
) -> Response {
    let AdminAuth::Oidc(auth) = &state.admin_auth else {
        return ApiError::new(
            DomainError::not_found("OIDC login is unavailable"),
            request_id_from(&headers),
        )
        .into_response();
    };
    let mut consumed = false;
    let mut response = if let Err(error) = auth.check_host(&headers) {
        ApiError::new(error, request_id_from(&headers)).into_response()
    } else {
        // No authorization code, upstream error or token is ever reflected.
        match tokio::time::timeout(
            std::time::Duration::from_secs(35),
            complete_login(&state, auth, &headers, query.as_deref(), &mut consumed),
        )
        .await
        {
            Ok(Ok((redirect, token))) => {
                let mut response = (StatusCode::FOUND, [("location", redirect)]).into_response();
                response.headers_mut().append(
                    "set-cookie",
                    auth.cookie("admin", &token, auth.settings.session_ttl_seconds)
                        .parse()
                        .expect("generated cookie"),
                );
                response
            }
            _ => {
                let request_id = uuid::Uuid::now_v7().to_string();
                if consumed
                    && !matches!(
                        tokio::time::timeout(
                            std::time::Duration::from_secs(2),
                            audit(
                                &state,
                                None,
                                "login.denied",
                                "denied",
                                ("GET", "/api/v1/auth/callback", &request_id)
                            )
                        )
                        .await,
                        Ok(Ok(()))
                    )
                {
                    tracing::error!("management login denial audit unavailable");
                }
                (
                    StatusCode::FOUND,
                    [("location", "/login?error=oidc_failed")],
                )
                    .into_response()
            }
        }
    };
    // An unrelated/old callback must not erase a still-valid browser flow.
    if consumed {
        response.headers_mut().append(
            "set-cookie",
            auth.cookie("oidc", "", 0)
                .parse()
                .expect("generated cookie"),
        );
    }
    response.headers_mut().insert(
        "referrer-policy",
        axum::http::HeaderValue::from_static("no-referrer"),
    );
    response
}

async fn complete_login(
    state: &AppState,
    auth: &OidcAdminAuth,
    headers: &HeaderMap,
    query: Option<&str>,
    consumed: &mut bool,
) -> Result<(String, String), DomainError> {
    let params = query_params(query)?;
    let login_state = params
        .get("state")
        .filter(|s| valid_token(s))
        .ok_or_else(invalid_session)?;
    let binding = cookie_token(headers, &auth.cookie_name("oidc")).ok_or_else(invalid_session)?;
    let login = state
        .store
        .consume_admin_login(
            &veilway_domain::hash_token(login_state),
            &veilway_domain::hash_token(binding),
        )
        .await?
        .ok_or_else(invalid_session)?;
    *consumed = true;
    if params.contains_key("error")
        || params
            .get("iss")
            .is_some_and(|issuer| issuer != auth.provider.issuer())
    {
        return Err(invalid_session());
    }
    let code = params
        .get("code")
        .filter(|c| !c.is_empty() && c.len() <= 4096 && !c.chars().any(char::is_control))
        .ok_or_else(invalid_session)?;
    let nonce = derive("veilway-oidc-nonce-v1", binding, login_state);
    let verifier = derive("veilway-oidc-pkce-v1", binding, login_state);
    let identity = auth.provider.exchange_code(code, &verifier, &nonce).await?;
    if identity.issuer != auth.provider.issuer()
        || !auth.settings.allowed_subjects.contains(&identity.subject)
    {
        return Err(invalid_session());
    }
    let token = random_token();
    let now = time::OffsetDateTime::now_utc().unix_timestamp();
    let record = veilway_persistence::AdminSession {
        id: uuid::Uuid::now_v7().to_string(),
        token_hash: veilway_domain::hash_token(&token),
        issuer: identity.issuer,
        subject: identity.subject,
        // Optional profile claims must not prevent an otherwise valid login.
        display_name: identity
            .display_name
            .filter(|v| !v.is_empty() && v.len() <= 256 && !v.chars().any(char::is_control)),
        created_at: now,
        expires_at: now + auth.settings.session_ttl_seconds as i64,
        revoked_at: None,
    };
    let old_hash =
        cookie_token(headers, &auth.cookie_name("admin")).map(veilway_domain::hash_token);
    state
        .store
        .create_admin_session(&record, old_hash.as_deref())
        .await?;
    let request_id = uuid::Uuid::now_v7().to_string();
    if let Err(error) = audit(
        state,
        Some(&record),
        "login.completed",
        "success",
        ("GET", "/api/v1/auth/callback", &request_id),
    )
    .await
    {
        // A credential is never returned unless its login event persisted.
        let _ = state.store.revoke_admin_session(&record.token_hash).await;
        return Err(error);
    }
    Ok((login.redirect_path, token))
}

pub async fn session(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<Json<Value>, ApiError> {
    match &state.admin_auth {
        AdminAuth::Local(auth) => crate::local_accounts::session(&state, auth, &headers)
            .await
            .map_err(|e| ApiError::new(e, request_id_from(&headers))),
        AdminAuth::Bootstrap(_) => {
            if state.admin_auth.authenticate_bootstrap(&headers).is_err() {
                return Ok(Json(json!({"mode":"bootstrap","authenticated":false})));
            }
            Ok(Json(json!({"mode":"bootstrap","authenticated":true,
                "user":{"issuer":"veilway:bootstrap","subject":"bootstrap","display_name":"Bootstrap administrator","role":"platform_admin"}
            })))
        }
        AdminAuth::Oidc(auth) => {
            let request_id = request_id_from(&headers);
            let session = auth
                .authenticate(&state, &headers)
                .await
                .map_err(|e| ApiError::new(e, &request_id))?;
            let Some(session) = session else {
                return Ok(Json(json!({"mode":"oidc","authenticated":false})));
            };
            let token = cookie_token(&headers, &auth.cookie_name("admin"))
                .ok_or_else(|| ApiError::new(invalid_session(), &request_id))?;
            let expires_at = time::OffsetDateTime::from_unix_timestamp(session.expires_at)
                .map_err(|_| ApiError::new(DomainError::internal(), &request_id))?
                .format(&time::format_description::well_known::Rfc3339)
                .map_err(|_| ApiError::new(DomainError::internal(), &request_id))?;
            Ok(Json(json!({"mode":"oidc","authenticated":true,
                "user":{"issuer":session.issuer,"subject":session.subject,"display_name":session.display_name,"role":"platform_admin"},
                "expires_at":expires_at,"csrf_token":derive("veilway-admin-csrf-v1", token, "")
            })))
        }
    }
}

pub async fn logout(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<Response, ApiError> {
    let request_id = request_id_from(&headers);
    match &state.admin_auth {
        AdminAuth::Local(auth) => crate::local_accounts::logout(&state, auth, &headers)
            .await
            .map_err(|e| ApiError::new(e, &request_id)),
        AdminAuth::Bootstrap(_) => {
            state
                .admin_auth
                .authenticate_bootstrap(&headers)
                .map_err(|e| ApiError::new(e, &request_id))?;
            // The holder removes its static bootstrap credential locally.
            Ok(StatusCode::NO_CONTENT.into_response())
        }
        AdminAuth::Oidc(auth) => {
            let session = auth
                .authenticate(&state, &headers)
                .await
                .map_err(|e| ApiError::new(e, &request_id))?
                .ok_or_else(|| ApiError::new(invalid_session(), &request_id))?;
            auth.check_csrf(&headers)
                .map_err(|e| ApiError::new(e, &request_id))?;
            let token = cookie_token(&headers, &auth.cookie_name("admin"))
                .ok_or_else(|| ApiError::new(invalid_session(), &request_id))?;
            let audit_id = uuid::Uuid::now_v7().to_string();
            audit(
                &state,
                Some(&session),
                "logout.authorized",
                "success",
                ("POST", "/api/v1/auth/logout", &audit_id),
            )
            .await
            .map_err(|e| ApiError::new(e, &request_id))?;
            state
                .store
                .revoke_admin_session(&veilway_domain::hash_token(token))
                .await
                .map_err(|e| ApiError::new(e, &request_id))?;
            // Revocation already committed; do not imply that retry can undo it.
            if audit(
                &state,
                Some(&session),
                "logout.completed",
                "success",
                ("POST", "/api/v1/auth/logout", &audit_id),
            )
            .await
            .is_err()
            {
                tracing::error!(request_id = %audit_id, "management logout completion audit unavailable");
            }
            Ok((
                StatusCode::NO_CONTENT,
                [("set-cookie", auth.cookie("admin", "", 0))],
            )
                .into_response())
        }
    }
}

pub async fn guard(State(state): State<AppState>, mut request: Request, next: Next) -> Response {
    let identity = match &state.admin_auth {
        AdminAuth::Local(auth) => match auth.authenticate(&state, request.headers()).await {
            Ok(Some(s)) => Ok(Some(s)),
            Ok(None) => Err(invalid_session()),
            Err(e) => Err(e),
        },
        AdminAuth::Bootstrap(_) => state
            .admin_auth
            .authenticate_bootstrap(request.headers())
            .map(|()| None),
        AdminAuth::Oidc(auth) => match auth.authenticate(&state, request.headers()).await {
            Ok(Some(session)) => Ok(Some(session)),
            Ok(None) => Err(invalid_session()),
            Err(error) => Err(error),
        },
    };
    // Correlation IDs persisted in security audit are always server generated.
    // An incoming x-request-id is arbitrary text and may itself be a secret.
    let request_id = uuid::Uuid::now_v7().to_string();
    let route = request
        .extensions()
        .get::<axum::extract::MatchedPath>()
        .map(axum::extract::MatchedPath::as_str)
        .unwrap_or("/api/v1")
        .to_string();
    let method = request.method().as_str().to_string();
    let scope = (method.as_str(), route.as_str(), request_id.as_str());
    let identity = match identity {
        Ok(identity) => identity,
        Err(error) => {
            // Unauthenticated probes cannot allocate persistent audit rows.
            // Their status is still available in safe HTTP tracing.
            return ApiError::new(error, &request_id).into_response();
        }
    };
    if let AdminAuth::Oidc(auth) = &state.admin_auth
        && !matches!(
            *request.method(),
            axum::http::Method::GET | axum::http::Method::HEAD | axum::http::Method::OPTIONS
        )
        && let Err(error) = auth.check_csrf(request.headers())
    {
        if audit(
            &state,
            identity.as_ref(),
            "management.denied",
            "denied",
            scope,
        )
        .await
        .is_err()
        {
            tracing::error!(request_id = %request_id, "management denial audit unavailable");
        }
        return ApiError::new(error, &request_id).into_response();
    }
    if let AdminAuth::Local(auth) = &state.admin_auth {
        let checked = async {
            if !matches!(
                *request.method(),
                axum::http::Method::GET | axum::http::Method::HEAD | axum::http::Method::OPTIONS
            ) {
                auth.check_csrf(request.headers())?;
            }
            let session = identity.as_ref().ok_or_else(invalid_session)?;
            let id = session
                .subject
                .parse()
                .map_err(|_| DomainError::internal())?;
            crate::workspace_sharing::authorize(&state, &mut request, id).await?;
            request
                .extensions_mut()
                .insert(crate::workspace_sharing::HumanActor(id));
            Ok::<_, DomainError>(())
        }
        .await;
        if let Err(e) = checked {
            let _ = audit_scoped(
                &state,
                identity.as_ref(),
                "management.denied",
                "denied",
                scope,
                request
                    .extensions()
                    .get::<veilway_domain::WorkspaceId>()
                    .copied(),
            )
            .await;
            return ApiError::new(e, &request_id).into_response();
        }
    }
    let workspace = request
        .extensions()
        .get::<veilway_domain::WorkspaceId>()
        .copied();
    // Admission is fail-closed before the handler can perform any side effect.
    if let Err(error) = audit_scoped(
        &state,
        identity.as_ref(),
        "management.authorized",
        "success",
        scope,
        workspace,
    )
    .await
    {
        return ApiError::new(error, &request_id).into_response();
    }
    // Pass only verified actor metadata after authentication, CSRF and the
    // required admission audit. Never copy tokens or their hashes into the
    // business mutation context, or accept caller-supplied correlation IDs.
    let (issuer, subject, session_id) = match identity.as_ref() {
        Some(session) => (
            session.issuer.clone(),
            session.subject.clone(),
            Some(session.id.clone()),
        ),
        None => ("veilway:bootstrap".into(), "bootstrap".into(), None),
    };
    request
        .extensions_mut()
        .insert(veilway_persistence::AdminMutationContext {
            issuer,
            subject,
            session_id,
            request_id: request_id.clone(),
            method: method.clone(),
            route_template: route.clone(),
        });
    let response = next.run(request).await;
    let outcome = if response.status().is_server_error() {
        "failure"
    } else if response.status().is_client_error() {
        "denied"
    } else {
        "success"
    };
    // A committed business operation cannot be rolled back by changing its
    // HTTP response. Keep the result and report missing completion evidence.
    if audit_scoped(
        &state,
        identity.as_ref(),
        "management.completed",
        outcome,
        scope,
        workspace,
    )
    .await
    .is_err()
    {
        tracing::error!(request_id = %request_id, "management completion audit unavailable");
    }
    response
}

async fn audit(
    state: &AppState,
    session: Option<&veilway_persistence::AdminSession>,
    action: &str,
    outcome: &str,
    scope: (&str, &str, &str),
) -> Result<(), DomainError> {
    audit_scoped(state, session, action, outcome, scope, None).await
}
async fn audit_scoped(
    state: &AppState,
    session: Option<&veilway_persistence::AdminSession>,
    action: &str,
    outcome: &str,
    scope: (&str, &str, &str),
    workspace: Option<veilway_domain::WorkspaceId>,
) -> Result<(), DomainError> {
    let (method, route, request_id) = scope;
    let bootstrap = matches!(state.admin_auth, AdminAuth::Bootstrap(_)) && outcome != "denied";
    let event = veilway_persistence::AdminAuthEvent {
        id: uuid::Uuid::now_v7().to_string(),
        issuer: session
            .map(|s| s.issuer.clone())
            .or_else(|| bootstrap.then(|| "veilway:bootstrap".into())),
        subject: session
            .map(|s| s.subject.clone())
            .or_else(|| bootstrap.then(|| "bootstrap".into())),
        session_id: session.map(|s| s.id.clone()),
        action: action.into(),
        outcome: outcome.into(),
        method: matches!(
            method,
            "GET" | "POST" | "PUT" | "PATCH" | "DELETE" | "HEAD" | "OPTIONS"
        )
        .then(|| method.into()),
        route: Some(route.into()),
        request_id: request_id.into(),
        occurred_at: time::OffsetDateTime::now_utc().unix_timestamp(),
        workspace_id: workspace,
        capability_id: None,
    };
    // Bound the whole insert, including connection acquisition and server-side
    // locks. After a side effect commits, a stalled audit cannot hide its result.
    tokio::time::timeout(
        std::time::Duration::from_secs(2),
        state.store.append_admin_auth_event(&event),
    )
    .await
    .map_err(|_| DomainError::internal())?
}

impl OidcAdminAuth {
    async fn authenticate(
        &self,
        state: &AppState,
        headers: &HeaderMap,
    ) -> Result<Option<veilway_persistence::AdminSession>, DomainError> {
        self.check_host(headers)?;
        let Some(token) = cookie_token(headers, &self.cookie_name("admin")) else {
            return Ok(None);
        };
        let session = state
            .store
            .validate_admin_session(&veilway_domain::hash_token(token))
            .await?;
        Ok(session.filter(|s| {
            s.issuer == self.provider.issuer()
                && self.settings.allowed_subjects.contains(&s.subject)
        }))
    }

    fn check_csrf(&self, headers: &HeaderMap) -> Result<(), DomainError> {
        let token =
            cookie_token(headers, &self.cookie_name("admin")).ok_or_else(invalid_session)?;
        let expected = derive("veilway-admin-csrf-v1", token, "");
        if single_header(headers, "origin") != Some(self.settings.public_origin.as_str())
            || !single_header(headers, "x-csrf-token")
                .is_some_and(|provided| is_admin_token(provided, &expected))
        {
            return Err(DomainError::capability_denied(
                "management request requires same-origin CSRF proof",
            ));
        }
        Ok(())
    }
}

fn invalid_session() -> DomainError {
    DomainError::auth_required("invalid administrator session")
}

fn valid_token(token: &str) -> bool {
    token.len() == 43
        && token
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
}

pub(crate) fn cookie_token<'a>(headers: &'a HeaderMap, name: &str) -> Option<&'a str> {
    let mut found = None;
    for header in headers.get_all("cookie") {
        for item in header.to_str().ok()?.split(';') {
            let Some((key, value)) = item.trim().split_once('=') else {
                continue;
            };
            if key == name {
                if found.is_some() || !valid_token(value) {
                    return None;
                }
                found = Some(value);
            }
        }
    }
    found
}
