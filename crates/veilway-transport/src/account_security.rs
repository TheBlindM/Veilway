//! Self-service account security: password, TOTP, passkeys and deletion.
//!
//! Every mutation is re-authenticated with either the current password, a TOTP
//! code or a one-time recovery code. Management sessions are revoked for every
//! account other than the caller after a credential change, matching the
//! "one trusted browser" expectation set by the security page.

use crate::{
    AppState,
    admin_auth::cookie_token,
    error::{ApiError, request_id_from},
    local_accounts::{LocalAuth, issue, settings},
    totp, webauthn,
    workspace_sharing::HumanActor,
};
use axum::{
    Extension, Json,
    extract::{Path, State},
    http::{HeaderMap, StatusCode},
    response::{IntoResponse, Response},
};
use serde::Deserialize;
use serde_json::{Value, json};
use veilway_domain::*;
use veilway_persistence::account_security::{
    AccountSecurity, PasskeyRecord, PasskeySummary, TotpRecord,
};

const LOCAL_UNAVAILABLE: &str = "Local accounts are unavailable";
const RECOVERY_CODE_COUNT: usize = 10;

fn now() -> i64 {
    time::OffsetDateTime::now_utc().unix_timestamp()
}

fn require_actor(actor: &Option<Extension<HumanActor>>) -> Result<UserId, DomainError> {
    actor
        .as_ref()
        .map(|value| value.0.0)
        .ok_or_else(|| DomainError::not_found(LOCAL_UNAVAILABLE))
}

fn local(state: &AppState) -> Result<&LocalAuth, DomainError> {
    settings(state)
}

fn current_token(headers: &HeaderMap, auth: &LocalAuth) -> Option<String> {
    cookie_token(headers, &auth.name()).map(hash_token)
}

async fn verify_password(state: &AppState, user: &User, password: &str) -> Result<(), DomainError> {
    if password.is_empty() || password.len() > 512 {
        return Err(DomainError::capability_denied(
            "Current password is incorrect",
        ));
    }
    let auth = local(state)?;
    let record = state.store.local_password_record(&user.username).await?;
    let good = auth
        .verify(password.to_owned(), record.map(|(_, hash)| hash))
        .await?;
    if !good {
        return Err(DomainError::capability_denied(
            "Current password is incorrect",
        ));
    }
    Ok(())
}

async fn rate_limit(state: &AppState, user: &User) -> Result<(), DomainError> {
    state.store.admit_account_security(&user.username).await
}

/// Re-authentication failures on an already authenticated account are
/// authorization failures, not an expired session. Returning 401 would make
/// the console sign the user out after a mistyped password.
fn reauthentication(error: DomainError) -> DomainError {
    match error.code {
        ErrorCode::AuthRequired | ErrorCode::TwoFactorRequired => {
            DomainError::capability_denied(error.message)
        }
        _ => error,
    }
}

/// Whether password sign-in must also present a second factor.
pub(crate) async fn second_factor_enabled(
    state: &AppState,
    user: UserId,
) -> Result<bool, DomainError> {
    Ok(state
        .store
        .totp_record(user)
        .await?
        .is_some_and(|record| record.enabled))
}

fn open_totp(state: &AppState, record: &TotpRecord) -> Result<String, DomainError> {
    let bytes = record.open(&state.store)?;
    String::from_utf8(bytes).map_err(|_| DomainError::internal())
}

/// Verify a 2FA code for password sign-in. Missing material means the account
/// is not enrolled and the password alone is sufficient.
pub(crate) async fn verify_second_factor(
    state: &AppState,
    user: UserId,
    code: Option<&str>,
) -> Result<(), DomainError> {
    let Some(record) = state.store.totp_record(user).await? else {
        return Ok(());
    };
    if !record.enabled {
        return Ok(());
    }
    let Some(code) = code.map(str::trim).filter(|value| !value.is_empty()) else {
        return Err(DomainError::new(
            ErrorCode::TwoFactorRequired,
            "Two-factor code required",
        ));
    };
    let secret = open_totp(state, &record)?;
    if let Some(step) = totp::verify_code(&secret, code, now())? {
        if state.store.consume_totp_step(user, step).await? {
            return Ok(());
        }
        return Err(DomainError::auth_required(
            "Two-factor code has already been used",
        ));
    }
    if let Ok(hash) = totp::hash_recovery_code(code)
        && state.store.consume_recovery_code(user, &hash).await?
    {
        return Ok(());
    }
    Err(DomainError::auth_required("Two-factor code is invalid"))
}

/// Verify a TOTP code only (never a recovery code) and consume its step.
async fn verify_totp_only(state: &AppState, user: UserId, code: &str) -> Result<(), DomainError> {
    let Some(record) = state.store.totp_record(user).await? else {
        return Err(DomainError::not_found(
            "Two-factor authentication is not enabled",
        ));
    };
    if !record.enabled {
        return Err(DomainError::not_found(
            "Two-factor authentication is not enabled",
        ));
    }
    let secret = open_totp(state, &record)?;
    let Some(step) = totp::verify_code(&secret, code, now())? else {
        return Err(DomainError::auth_required("Two-factor code is invalid"));
    };
    if !state.store.consume_totp_step(user, step).await? {
        return Err(DomainError::auth_required(
            "Two-factor code has already been used",
        ));
    }
    Ok(())
}

fn new_recovery_codes() -> Result<(Vec<String>, Vec<String>), DomainError> {
    let codes = (0..RECOVERY_CODE_COUNT)
        .map(|_| totp::generate_recovery_code())
        .collect::<Vec<_>>();
    let hashes = codes
        .iter()
        .map(|code| totp::hash_recovery_code(code))
        .collect::<Result<Vec<_>, _>>()?;
    Ok((codes, hashes))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ChangePassword {
    current_password: String,
    new_password: String,
    #[serde(default)]
    code: Option<String>,
}

pub async fn change_password(
    State(state): State<AppState>,
    actor: Option<Extension<HumanActor>>,
    headers: HeaderMap,
    Json(body): Json<ChangePassword>,
) -> Result<StatusCode, ApiError> {
    let fail = |error| ApiError::new(error, request_id_from(&headers));
    let user_id = require_actor(&actor).map_err(fail)?;
    let auth = local(&state).map_err(fail)?;
    let user = state.store.local_user(user_id).await.map_err(fail)?;
    rate_limit(&state, &user).await.map_err(fail)?;
    // Reject policy errors before consuming a one-time verification code.
    if body.new_password == body.current_password {
        return Err(fail(DomainError::validation(
            "New password must be different from the current password",
        )));
    }
    if body.new_password.chars().count() < 8
        || body.new_password.chars().count() > 128
        || body.new_password.len() > 512
    {
        return Err(fail(DomainError::validation(
            "Password must contain at least 8 characters and at most 128 characters",
        )));
    }
    verify_password(&state, &user, &body.current_password)
        .await
        .map_err(fail)?;
    if second_factor_enabled(&state, user_id).await.map_err(fail)? {
        verify_second_factor(&state, user_id, body.code.as_deref())
            .await
            .map_err(|error| fail(reauthentication(error)))?;
    }
    let hashed = auth.hash(body.new_password).await.map_err(fail)?;
    state
        .store
        .update_user_password(user_id, &hashed)
        .await
        .map_err(fail)?;
    state
        .store
        .revoke_other_local_sessions(user_id, current_token(&headers, auth).as_deref())
        .await
        .map_err(fail)?;
    Ok(StatusCode::NO_CONTENT)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PasswordOnly {
    password: String,
}

/// Password plus, when two-step verification is enrolled, a TOTP or recovery
/// code. Used by mutations that can add or remove a sign-in path.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PasswordProof {
    password: String,
    #[serde(default)]
    code: Option<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EnableTotp {
    code: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Proof {
    password: String,
    code: Option<String>,
}

pub async fn security_overview(
    State(state): State<AppState>,
    actor: Option<Extension<HumanActor>>,
    headers: HeaderMap,
) -> Result<Json<Value>, ApiError> {
    let fail = |error| ApiError::new(error, request_id_from(&headers));
    let user_id = require_actor(&actor).map_err(fail)?;
    let auth = local(&state).map_err(fail)?;
    let user = state.store.local_user(user_id).await.map_err(fail)?;
    let security: AccountSecurity = state.store.account_security(user_id).await.map_err(fail)?;
    let owned = state.store.owned_workspaces(user_id).await.map_err(fail)?;
    let admin_count = state
        .store
        .active_platform_admin_count()
        .await
        .map_err(fail)?;
    let mut blockers = Vec::new();
    let mut structured = Vec::new();
    if !owned.is_empty() {
        let names = owned
            .iter()
            .take(3)
            .map(|(slug, name)| format!("{name} ({slug})"))
            .collect::<Vec<_>>()
            .join(", ");
        let suffix = if owned.len() > 3 {
            format!(" and {} more", owned.len() - 3)
        } else {
            String::new()
        };
        blockers.push(format!(
            "You own {} workspace(s): {names}{suffix}. Transfer ownership before deleting your account.",
            owned.len()
        ));
        structured.push(json!({
            "code": "workspace_owner",
            "count": owned.len(),
            "workspaces": owned.iter().take(3).map(|(slug, name)| format!("{name} ({slug})")).collect::<Vec<_>>(),
        }));
    }
    if user.platform_admin && admin_count <= 1 {
        blockers.push(
            "You are the last active platform administrator. Grant another administrator access first."
                .into(),
        );
        structured.push(json!({ "code": "last_platform_admin" }));
    }
    let (passkey_available, passkey_reason) =
        match webauthn::RelyingParty::from_origin(&auth.origin) {
            Ok(_) => (true, Value::Null),
            Err(error) => (false, json!(error.message)),
        };
    Ok(Json(json!({
        "username": user.username,
        "display_name": user.display_name,
        "totp": {
            "enabled": security.totp_enabled,
            "confirmed_at": security.totp_confirmed_at,
            "recovery_codes_remaining": security.recovery_codes_remaining,
        },
        "passkeys": security.passkeys,
        "passkey_available": passkey_available,
        "passkey_unavailable_reason": passkey_reason,
        "can_delete": blockers.is_empty(),
        "delete_blocked_reason": if blockers.is_empty() { Value::Null } else { json!(blockers.join(" ")) },
        "delete_blockers": structured,
    })))
}

pub async fn totp_setup(
    State(state): State<AppState>,
    actor: Option<Extension<HumanActor>>,
    headers: HeaderMap,
    Json(body): Json<PasswordOnly>,
) -> Result<Json<Value>, ApiError> {
    let fail = |error| ApiError::new(error, request_id_from(&headers));
    let user_id = require_actor(&actor).map_err(fail)?;
    local(&state).map_err(fail)?;
    let user = state.store.local_user(user_id).await.map_err(fail)?;
    rate_limit(&state, &user).await.map_err(fail)?;
    verify_password(&state, &user, &body.password)
        .await
        .map_err(fail)?;
    let secret = totp::generate_secret();
    state
        .store
        .set_totp_pending(user_id, secret.as_bytes())
        .await
        .map_err(fail)?;
    Ok(Json(json!({
        "secret": secret,
        "otpauth_uri": totp::provisioning_uri(&user.username, &secret),
    })))
}

pub async fn totp_enable(
    State(state): State<AppState>,
    actor: Option<Extension<HumanActor>>,
    headers: HeaderMap,
    Json(body): Json<EnableTotp>,
) -> Result<Json<Value>, ApiError> {
    let fail = |error| ApiError::new(error, request_id_from(&headers));
    let user_id = require_actor(&actor).map_err(fail)?;
    let auth = local(&state).map_err(fail)?;
    let user = state.store.local_user(user_id).await.map_err(fail)?;
    rate_limit(&state, &user).await.map_err(fail)?;
    let record = state
        .store
        .totp_record(user_id)
        .await
        .map_err(fail)?
        .ok_or_else(|| fail(DomainError::conflict("Start two-factor setup first")))?;
    if record.enabled {
        return Err(fail(DomainError::conflict(
            "Two-factor authentication is already enabled",
        )));
    }
    let secret = open_totp(&state, &record).map_err(fail)?;
    let Some(step) = totp::verify_code(&secret, &body.code, now()).map_err(fail)? else {
        return Err(fail(DomainError::capability_denied(
            "Two-factor code is invalid",
        )));
    };
    let (codes, hashes) = new_recovery_codes().map_err(fail)?;
    state
        .store
        .enable_totp(user_id, step, &hashes)
        .await
        .map_err(fail)?;
    state
        .store
        .revoke_other_local_sessions(user_id, current_token(&headers, auth).as_deref())
        .await
        .map_err(fail)?;
    Ok(Json(json!({ "recovery_codes": codes })))
}

pub async fn totp_disable(
    State(state): State<AppState>,
    actor: Option<Extension<HumanActor>>,
    headers: HeaderMap,
    Json(body): Json<Proof>,
) -> Result<StatusCode, ApiError> {
    let fail = |error| ApiError::new(error, request_id_from(&headers));
    let user_id = require_actor(&actor).map_err(fail)?;
    let auth = local(&state).map_err(fail)?;
    let user = state.store.local_user(user_id).await.map_err(fail)?;
    rate_limit(&state, &user).await.map_err(fail)?;
    verify_password(&state, &user, &body.password)
        .await
        .map_err(fail)?;
    if !second_factor_enabled(&state, user_id).await.map_err(fail)? {
        return Err(fail(DomainError::not_found(
            "Two-factor authentication is not enabled",
        )));
    }
    verify_second_factor(&state, user_id, body.code.as_deref())
        .await
        .map_err(|error| fail(reauthentication(error)))?;
    state.store.disable_totp(user_id).await.map_err(fail)?;
    state
        .store
        .revoke_other_local_sessions(user_id, current_token(&headers, auth).as_deref())
        .await
        .map_err(fail)?;
    Ok(StatusCode::NO_CONTENT)
}

pub async fn totp_recovery_codes(
    State(state): State<AppState>,
    actor: Option<Extension<HumanActor>>,
    headers: HeaderMap,
    Json(body): Json<Proof>,
) -> Result<Json<Value>, ApiError> {
    let fail = |error| ApiError::new(error, request_id_from(&headers));
    let user_id = require_actor(&actor).map_err(fail)?;
    let auth = local(&state).map_err(fail)?;
    let user = state.store.local_user(user_id).await.map_err(fail)?;
    rate_limit(&state, &user).await.map_err(fail)?;
    verify_password(&state, &user, &body.password)
        .await
        .map_err(fail)?;
    let Some(code) = body
        .code
        .as_deref()
        .filter(|value| !value.trim().is_empty())
    else {
        return Err(fail(DomainError::capability_denied(
            "Two-factor code required",
        )));
    };
    verify_totp_only(&state, user_id, code)
        .await
        .map_err(|error| fail(reauthentication(error)))?;
    let (codes, hashes) = new_recovery_codes().map_err(fail)?;
    state
        .store
        .replace_recovery_codes(user_id, &hashes)
        .await
        .map_err(fail)?;
    state
        .store
        .revoke_other_local_sessions(user_id, current_token(&headers, auth).as_deref())
        .await
        .map_err(fail)?;
    Ok(Json(json!({ "recovery_codes": codes })))
}

pub async fn passkey_register_options(
    State(state): State<AppState>,
    actor: Option<Extension<HumanActor>>,
    headers: HeaderMap,
    Json(body): Json<PasswordProof>,
) -> Result<Json<Value>, ApiError> {
    let fail = |error| ApiError::new(error, request_id_from(&headers));
    let user_id = require_actor(&actor).map_err(fail)?;
    let auth = local(&state).map_err(fail)?;
    let user = state.store.local_user(user_id).await.map_err(fail)?;
    rate_limit(&state, &user).await.map_err(fail)?;
    verify_password(&state, &user, &body.password)
        .await
        .map_err(fail)?;
    if second_factor_enabled(&state, user_id).await.map_err(fail)? {
        verify_second_factor(&state, user_id, body.code.as_deref())
            .await
            .map_err(|error| fail(reauthentication(error)))?;
    }
    let relying_party = webauthn::RelyingParty::from_origin(&auth.origin).map_err(fail)?;
    let exclude = state
        .store
        .passkey_credential_ids(user_id)
        .await
        .map_err(fail)?;
    let challenge = webauthn::new_challenge();
    let ceremony = state
        .store
        .create_auth_challenge(
            "passkey-register",
            Some(user_id),
            &webauthn::challenge_hash(&challenge),
        )
        .await
        .map_err(fail)?;
    Ok(Json(webauthn::registration_options(
        &relying_party,
        user_id.0,
        &user.username,
        &user.display_name,
        &exclude,
        &challenge,
        &ceremony,
    )))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PasskeyRegistration {
    ceremony_id: String,
    name: String,
    response: Value,
}

pub async fn passkey_register_finish(
    State(state): State<AppState>,
    actor: Option<Extension<HumanActor>>,
    headers: HeaderMap,
    Json(body): Json<PasskeyRegistration>,
) -> Result<Json<PasskeySummary>, ApiError> {
    let fail = |error| ApiError::new(error, request_id_from(&headers));
    let user_id = require_actor(&actor).map_err(fail)?;
    let auth = local(&state).map_err(fail)?;
    let name = body.name.trim();
    if name.is_empty() || name.chars().count() > 64 || name.chars().any(char::is_control) {
        return Err(fail(DomainError::validation(
            "Passkey name must be 1-64 characters",
        )));
    }
    if serde_json::to_vec(&body.response).map_or(true, |bytes| bytes.len() > 131_072) {
        return Err(fail(DomainError::validation(
            "Passkey response is too large",
        )));
    }
    let challenge = state
        .store
        .consume_auth_challenge(&body.ceremony_id, "passkey-register")
        .await
        .map_err(fail)?
        .ok_or_else(|| fail(DomainError::capability_denied("Passkey ceremony expired")))?;
    if challenge.user_id != Some(user_id) {
        return Err(fail(DomainError::capability_denied(
            "Passkey ceremony expired",
        )));
    }
    let relying_party = webauthn::RelyingParty::from_origin(&auth.origin).map_err(fail)?;
    let parsed =
        webauthn::verify_registration(&relying_party, &challenge.challenge_hash, &body.response)
            .map_err(|error| fail(reauthentication(error)))?;
    let created_at = now();
    let record = PasskeyRecord {
        id: uuid::Uuid::now_v7().to_string(),
        user_id,
        credential_id: parsed.credential_id,
        public_key: parsed.public_key,
        sign_count: parsed.sign_count,
        transports: parsed.transports,
        name: name.to_owned(),
        created_at,
        last_used_at: None,
    };
    state.store.insert_passkey(&record).await.map_err(fail)?;
    state
        .store
        .revoke_other_local_sessions(user_id, current_token(&headers, auth).as_deref())
        .await
        .map_err(fail)?;
    Ok(Json(PasskeySummary {
        id: record.id,
        name: record.name,
        created_at: record.created_at,
        last_used_at: record.last_used_at,
    }))
}

pub async fn passkey_delete(
    State(state): State<AppState>,
    actor: Option<Extension<HumanActor>>,
    Path(id): Path<String>,
    headers: HeaderMap,
    Json(body): Json<PasswordProof>,
) -> Result<StatusCode, ApiError> {
    let fail = |error| ApiError::new(error, request_id_from(&headers));
    let user_id = require_actor(&actor).map_err(fail)?;
    let auth = local(&state).map_err(fail)?;
    let user = state.store.local_user(user_id).await.map_err(fail)?;
    rate_limit(&state, &user).await.map_err(fail)?;
    verify_password(&state, &user, &body.password)
        .await
        .map_err(fail)?;
    if second_factor_enabled(&state, user_id).await.map_err(fail)? {
        verify_second_factor(&state, user_id, body.code.as_deref())
            .await
            .map_err(|error| fail(reauthentication(error)))?;
    }
    state
        .store
        .delete_passkey(user_id, &id)
        .await
        .map_err(fail)?;
    state
        .store
        .revoke_other_local_sessions(user_id, current_token(&headers, auth).as_deref())
        .await
        .map_err(fail)?;
    Ok(StatusCode::NO_CONTENT)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DeleteAccount {
    password: String,
    #[serde(default)]
    code: Option<String>,
}

pub async fn delete_account(
    State(state): State<AppState>,
    actor: Option<Extension<HumanActor>>,
    headers: HeaderMap,
    Json(body): Json<DeleteAccount>,
) -> Result<Response, ApiError> {
    let fail = |error| ApiError::new(error, request_id_from(&headers));
    let user_id = require_actor(&actor).map_err(fail)?;
    let auth = local(&state).map_err(fail)?;
    let user = state.store.local_user(user_id).await.map_err(fail)?;
    if !state
        .store
        .owned_workspaces(user_id)
        .await
        .map_err(fail)?
        .is_empty()
    {
        return Err(fail(DomainError::conflict(
            "Transfer ownership of every workspace before deleting your account",
        )));
    }
    if user.platform_admin
        && state
            .store
            .active_platform_admin_count()
            .await
            .map_err(fail)?
            <= 1
    {
        return Err(fail(DomainError::conflict(
            "Grant another platform administrator access before deleting the last administrator account",
        )));
    }
    rate_limit(&state, &user).await.map_err(fail)?;
    verify_password(&state, &user, &body.password)
        .await
        .map_err(fail)?;
    if second_factor_enabled(&state, user_id).await.map_err(fail)? {
        verify_second_factor(&state, user_id, body.code.as_deref())
            .await
            .map_err(|error| fail(reauthentication(error)))?;
    }
    state.store.delete_user(user_id).await.map_err(fail)?;
    Ok((StatusCode::NO_CONTENT, [("set-cookie", auth.cookie("", 0))]).into_response())
}

/// Begin a passwordless passkey sign-in. No username is accepted, so the page
/// cannot be used to enumerate accounts.
pub async fn passkey_login_options(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<Json<Value>, ApiError> {
    let fail = |error| ApiError::new(error, request_id_from(&headers));
    let auth = local(&state).map_err(fail)?;
    auth.check_origin(&headers).map_err(fail)?;
    state
        .store
        .admit_local_auth_flow("passkey-login-options")
        .await
        .map_err(fail)?;
    let relying_party = webauthn::RelyingParty::from_origin(&auth.origin).map_err(fail)?;
    let challenge = webauthn::new_challenge();
    let ceremony = state
        .store
        .create_auth_challenge("passkey-login", None, &webauthn::challenge_hash(&challenge))
        .await
        .map_err(fail)?;
    Ok(Json(webauthn::authentication_options(
        &relying_party,
        &challenge,
        &ceremony,
    )))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PasskeyLogin {
    ceremony_id: String,
    response: Value,
}

pub async fn passkey_login_finish(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(body): Json<PasskeyLogin>,
) -> Result<Response, ApiError> {
    let fail = |error| ApiError::new(error, request_id_from(&headers));
    let auth = local(&state).map_err(fail)?;
    auth.check_origin(&headers).map_err(fail)?;
    state
        .store
        .admit_local_auth_flow("passkey-login-finish")
        .await
        .map_err(fail)?;
    if serde_json::to_vec(&body.response).map_or(true, |bytes| bytes.len() > 131_072) {
        return Err(fail(DomainError::auth_required(
            "Passkey verification failed",
        )));
    }
    let challenge = state
        .store
        .consume_auth_challenge(&body.ceremony_id, "passkey-login")
        .await
        .map_err(fail)?
        .ok_or_else(|| fail(DomainError::auth_required("Passkey verification failed")))?;
    let credential_id = webauthn::credential_id(&body.response).map_err(fail)?;
    let passkey = state
        .store
        .passkey_by_credential_id(&credential_id)
        .await
        .map_err(fail)?
        .ok_or_else(|| fail(DomainError::auth_required("Passkey verification failed")))?;
    let relying_party = webauthn::RelyingParty::from_origin(&auth.origin).map_err(fail)?;
    let assertion = webauthn::verify_assertion(
        &relying_party,
        &challenge.challenge_hash,
        &body.response,
        &webauthn::StoredCredential {
            credential_id: passkey.credential_id.clone(),
            public_key: passkey.public_key.clone(),
            sign_count: passkey.sign_count,
        },
    )
    .map_err(fail)?;
    let user = state
        .store
        .local_user(passkey.user_id)
        .await
        .map_err(fail)?;
    if !user.active {
        return Err(fail(DomainError::auth_required("Account is disabled")));
    }
    state
        .store
        .update_passkey_use(&passkey.id, assertion.sign_count, now())
        .await
        .map_err(fail)?;
    issue(&state, auth, user, StatusCode::OK, &headers, None)
        .await
        .map_err(fail)
}
