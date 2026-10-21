//! Local human accounts. Raw passwords and invitation credentials never enter audit.
use crate::{
    AppState,
    admin_auth::{AdminAuth, cookie_token, derive, random_token, single_header},
    error::{ApiError, request_id_from},
};
use argon2::{Argon2, PasswordHash, PasswordHasher, PasswordVerifier, password_hash::SaltString};
use axum::{
    Json,
    extract::State,
    http::{HeaderMap, StatusCode},
    response::{IntoResponse, Response},
};
use serde::Deserialize;
use serde_json::{Value, json};
use std::sync::Arc;
use veilway_domain::*;
use veilway_persistence::AdminSession;

pub struct LocalAuth {
    pub origin: String,
    authority: String,
    secure: bool,
    hashing: Arc<tokio::sync::Semaphore>,
}
impl LocalAuth {
    pub fn new(origin: &str, allow_loopback: bool) -> Result<Self, DomainError> {
        let url = url::Url::parse(origin)
            .map_err(|_| DomainError::validation("Invalid public origin"))?;
        let secure = url.scheme() == "https";
        let loopback = url
            .host_str()
            .and_then(|h| h.trim_matches(['[', ']']).parse::<std::net::IpAddr>().ok())
            .is_some_and(|i| i.is_loopback());
        if !(secure || url.scheme() == "http" && allow_loopback && loopback)
            || url.origin().ascii_serialization() != origin
            || url.path() != "/"
            || url.query().is_some()
            || url.fragment().is_some()
            || !url.username().is_empty()
            || url.password().is_some()
        {
            return Err(DomainError::validation("Invalid local account settings"));
        }
        Ok(Self {
            origin: origin.into(),
            authority: url[url::Position::BeforeHost..url::Position::AfterPort].into(),
            secure,
            hashing: Arc::new(tokio::sync::Semaphore::new(2)),
        })
    }
    fn name(&self) -> String {
        format!("{}veilway_admin", if self.secure { "__Host-" } else { "" })
    }
    fn cookie(&self, value: &str, age: u32) -> String {
        format!(
            "{}={value}; Path=/; HttpOnly; SameSite=Lax; Max-Age={age}{}",
            self.name(),
            if self.secure { "; Secure" } else { "" }
        )
    }
    pub fn check_origin(&self, h: &HeaderMap) -> Result<(), DomainError> {
        self.check_host(h)?;
        if single_header(h, "origin") != Some(self.origin.as_str()) {
            return Err(DomainError::capability_denied(
                "Same-origin request required",
            ));
        }
        Ok(())
    }
    fn check_host(&self, h: &HeaderMap) -> Result<(), DomainError> {
        if single_header(h, "host") != Some(self.authority.as_str()) {
            return Err(DomainError::capability_denied("Unexpected management host"));
        }
        Ok(())
    }
    pub fn check_csrf(&self, h: &HeaderMap) -> Result<(), DomainError> {
        self.check_origin(h)?;
        let token = cookie_token(h, &self.name())
            .ok_or_else(|| DomainError::auth_required("Sign in required"))?;
        if !single_header(h, "x-csrf-token").is_some_and(|v| {
            crate::auth::is_admin_token(v, &derive("veilway-admin-csrf-v1", token, ""))
        }) {
            return Err(DomainError::capability_denied(
                "Same-origin CSRF proof required",
            ));
        }
        Ok(())
    }
    pub async fn authenticate(
        &self,
        s: &AppState,
        h: &HeaderMap,
    ) -> Result<Option<AdminSession>, DomainError> {
        self.check_host(h)?;
        let Some(token) = cookie_token(h, &self.name()) else {
            return Ok(None);
        };
        let Some(record) = s.store.validate_admin_session(&hash_token(token)).await? else {
            return Ok(None);
        };
        if record.issuer != "veilway:local" {
            return Ok(None);
        };
        let id = record
            .subject
            .parse()
            .map_err(|_| DomainError::internal())?;
        let u = s.store.local_user(id).await?;
        Ok(u.active.then_some(record))
    }
    pub async fn hash(&self, pwd: String) -> Result<String, DomainError> {
        if pwd.chars().count() < 12 || pwd.len() > 128 {
            return Err(DomainError::validation(
                "Password must contain at least 12 characters and at most 128 bytes",
            ));
        }
        let permit =
            self.hashing.clone().try_acquire_owned().map_err(|_| {
                DomainError::new(ErrorCode::RetryLater, "Sign-in is busy. Try again.")
            })?;
        tokio::task::spawn_blocking(move || {
            let _permit = permit;
            let salt = SaltString::generate(&mut rand::rngs::OsRng);
            Argon2::default()
                .hash_password(pwd.as_bytes(), &salt)
                .map(|h| h.to_string())
                .map_err(|_| DomainError::internal())
        })
        .await
        .map_err(|_| DomainError::internal())?
    }
    async fn verify(&self, pwd: String, hash: Option<String>) -> Result<bool, DomainError> {
        if pwd.len() > 128 {
            return Ok(false);
        };
        let permit =
            self.hashing.clone().try_acquire_owned().map_err(|_| {
                DomainError::new(ErrorCode::RetryLater, "Sign-in is busy. Try again.")
            })?;
        tokio::task::spawn_blocking(move || {
            let _permit = permit;
            if let Some(hash) = hash {
                let parsed = PasswordHash::new(&hash).map_err(|_| DomainError::internal())?;
                Ok(Argon2::default()
                    .verify_password(pwd.as_bytes(), &parsed)
                    .is_ok())
            } else {
                let salt = SaltString::generate(&mut rand::rngs::OsRng);
                let _ = Argon2::default()
                    .hash_password(pwd.as_bytes(), &salt)
                    .map_err(|_| DomainError::internal())?;
                Ok(false)
            }
        })
        .await
        .map_err(|_| DomainError::internal())?
    }
}
fn settings(s: &AppState) -> Result<&LocalAuth, DomainError> {
    match &s.admin_auth {
        AdminAuth::Local(a) => Ok(a),
        _ => Err(DomainError::not_found("Local accounts are unavailable")),
    }
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Setup {
    email: String,
    display_name: String,
    password: String,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SignIn {
    email: String,
    password: String,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Register {
    #[serde(default)]
    pub invitation_token: Option<String>,
    pub email: String,
    pub display_name: String,
    pub password: String,
}
async fn issue(
    s: &AppState,
    a: &LocalAuth,
    u: User,
    status: StatusCode,
    headers: &HeaderMap,
) -> Result<Response, DomainError> {
    let token = random_token();
    let now = time::OffsetDateTime::now_utc().unix_timestamp();
    let record = AdminSession {
        id: uuid::Uuid::now_v7().to_string(),
        token_hash: hash_token(&token),
        issuer: "veilway:local".into(),
        subject: u.id.to_string(),
        display_name: Some(u.display_name.clone()),
        created_at: now,
        expires_at: now + 28800,
        revoked_at: None,
    };
    let previous = cookie_token(headers, &a.name()).map(hash_token);
    s.store
        .create_admin_session(&record, previous.as_deref())
        .await?;
    Ok((
        status,
        [("set-cookie", a.cookie(&token, 28800))],
        Json(json!({"user":u})),
    )
        .into_response())
}
pub async fn setup(
    State(s): State<AppState>,
    h: HeaderMap,
    Json(b): Json<Setup>,
) -> Result<Response, ApiError> {
    let fail = |e| ApiError::new(e, request_id_from(&h));
    let a = settings(&s).map_err(fail)?;
    a.check_origin(&h).map_err(fail)?;
    if s.store.local_initialized().await.map_err(fail)? {
        return Err(fail(DomainError::conflict(
            "Account initialization has already completed",
        )));
    }
    s.store.admit_local_auth("setup").await.map_err(fail)?;
    let hashed = a.hash(b.password).await.map_err(fail)?;
    let u = s
        .store
        .initialize_local_user(&b.email, &b.display_name, &hashed)
        .await
        .map_err(fail)?;
    issue(&s, a, u, StatusCode::CREATED, &h).await.map_err(fail)
}
pub async fn sign_in(
    State(s): State<AppState>,
    h: HeaderMap,
    Json(b): Json<SignIn>,
) -> Result<Response, ApiError> {
    let fail = |e| ApiError::new(e, request_id_from(&h));
    let a = settings(&s).map_err(fail)?;
    a.check_origin(&h).map_err(fail)?;
    let email = veilway_persistence::workspace_members::normalize_email(&b.email).map_err(fail)?;
    s.store.admit_local_auth(&email).await.map_err(fail)?;
    let record = s.store.local_password_record(&email).await.map_err(fail)?;
    let good = a
        .verify(b.password, record.as_ref().map(|(_, h)| h.clone()))
        .await
        .map_err(fail)?;
    let u = record
        .filter(|(u, _)| good && u.active)
        .map(|(u, _)| u)
        .ok_or_else(|| fail(DomainError::auth_required("Email or password is incorrect")))?;
    issue(&s, a, u, StatusCode::OK, &h).await.map_err(fail)
}
pub async fn register(
    State(s): State<AppState>,
    h: HeaderMap,
    Json(b): Json<Register>,
) -> Result<Response, ApiError> {
    let fail = |e| ApiError::new(e, request_id_from(&h));
    let a = settings(&s).map_err(fail)?;
    a.check_origin(&h).map_err(fail)?;
    let email = veilway_persistence::workspace_members::normalize_email(&b.email).map_err(fail)?;
    s.store.admit_local_auth(&email).await.map_err(fail)?;
    let pwd = a.hash(b.password).await.map_err(fail)?;
    let u = if let Some(token) = b.invitation_token.filter(|t| !t.trim().is_empty()) {
        let hash = invitation_hash(&token).map_err(fail)?;
        s.store
            .lookup_workspace_invitation(&hash)
            .await
            .map_err(fail)?;
        s.store
            .register_invited_user(&hash, &email, &b.display_name, &pwd)
            .await
            .map_err(fail)?
    } else {
        s.store
            .register_open_user(&email, &b.display_name, &pwd)
            .await
            .map_err(fail)?
    };
    issue(&s, a, u, StatusCode::CREATED, &h).await.map_err(fail)
}
pub fn invitation_hash(token: &str) -> Result<String, DomainError> {
    if token.len() != 43
        || !token
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
    {
        return Err(DomainError::auth_required("Invitation is unavailable"));
    }
    Ok(hash_token(token))
}
pub async fn session(
    s: &AppState,
    a: &LocalAuth,
    h: &HeaderMap,
) -> Result<Json<Value>, DomainError> {
    let Some(record) = a.authenticate(s, h).await? else {
        return Ok(Json(json!({"mode":"local","authenticated":false})));
    };
    let u = s
        .store
        .local_user(
            record
                .subject
                .parse()
                .map_err(|_| DomainError::internal())?,
        )
        .await?;
    let token =
        cookie_token(h, &a.name()).ok_or_else(|| DomainError::auth_required("Sign in required"))?;
    let expires = time::OffsetDateTime::from_unix_timestamp(record.expires_at)
        .map_err(|_| DomainError::internal())?
        .format(&time::format_description::well_known::Rfc3339)
        .map_err(|_| DomainError::internal())?;
    Ok(Json(
        json!({"mode":"local","authenticated":true,"user":{"issuer":"veilway:local","subject":u.id,"id":u.id,"display_name":u.display_name,"email":u.email,"role":if u.platform_admin{"platform_admin"}else{"user"}},"expires_at":expires,"csrf_token":derive("veilway-admin-csrf-v1",token,"")}),
    ))
}
pub async fn logout(s: &AppState, a: &LocalAuth, h: &HeaderMap) -> Result<Response, DomainError> {
    a.authenticate(s, h)
        .await?
        .ok_or_else(|| DomainError::auth_required("Sign in required"))?;
    a.check_csrf(h)?;
    let token =
        cookie_token(h, &a.name()).ok_or_else(|| DomainError::auth_required("Sign in required"))?;
    s.store.revoke_admin_session(&hash_token(token)).await?;
    Ok((StatusCode::NO_CONTENT, [("set-cookie", a.cookie("", 0))]).into_response())
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct InvitationLookup {
    invitation_token: String,
}
pub async fn invitation(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(input): Json<InvitationLookup>,
) -> Result<Json<Value>, ApiError> {
    let fail = |e| ApiError::new(e, request_id_from(&headers));
    let auth = settings(&state).map_err(fail)?;
    auth.check_origin(&headers).map_err(fail)?;
    let hash = invitation_hash(&input.invitation_token).map_err(fail)?;
    state
        .store
        .admit_local_auth(&format!("invitation:{hash}"))
        .await
        .map_err(fail)?;
    let invitation = state
        .store
        .lookup_workspace_invitation(&hash)
        .await
        .map_err(fail)?;
    Ok(Json(json!(invitation)))
}
