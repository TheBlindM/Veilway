//! Only fixed labels and the HTTP status may enter the service journal.
//! JumpServer can include account details and exception text even in "error".
use axum::http::StatusCode;
use http_body_util::{BodyExt, Limited};
use hyper::body::Incoming;
use serde::Deserialize;
use serde_json::Value;
use std::time::Duration;

pub(super) fn auth_stage(suffix: &str, continuing: bool) -> &'static str {
    match suffix {
        "tokens" if continuing => "token_exchange",
        "tokens" => "login",
        "mfa/send-code" => "send_code",
        "mfa/challenge" => "mfa",
        "login-confirm-ticket/status" => "approval",
        _ => "authentication",
    }
}

pub(super) fn catalog_stage(path: &str) -> &'static str {
    match path.split('?').next() {
        Some("/api/v1/users/profile/") => "profile",
        Some("/api/v1/users/profile/permissions/") => "organizations",
        Some("/api/v1/orgs/orgs/current/") => "current_organization",
        Some("/api/v1/perms/users/self/assets/") => "asset_list",
        Some("/api/v1/perms/users/self/nodes/") => "folders",
        _ => "asset_detail",
    }
}

pub(super) fn warn(stage: &'static str, status: StatusCode, reason: &'static str) {
    tracing::warn!(
        stage,
        upstream_status = status.as_u16(),
        reason,
        "JumpServer sync failed"
    );
}

// v4.10.16 apps/authentication/errors/{const,failed}.py and api/token.py.
fn category(error: &str) -> &'static str {
    match error {
        "block_global_ip_login" => "block_global_ip_login",
        "block_login" => "block_login",
        "block_mfa" => "block_mfa",
        "password_failed" => "password_failed",
        "password_decrypt_failed" => "password_decrypt_failed",
        "password_expired" => "password_expired",
        "acl_not_allow" | "acl_error" => "acl_not_allow",
        "session_empty" => "session_empty",
        "mfa_unset" | "MFA unset, please set first" => "mfa_unset",
        "mfa_failed" => "mfa_failed",
        "mfa_code_required" | "sms_code_required" => "verification_required",
        "user_invalid" | "user_inactive" | "user_expired" | "user_not_exist" => {
            "account_unavailable"
        }
        "backend_not_match" | "only_local_users_are_allowed" => "authentication_backend",
        _ => "unclassified",
    }
}

// Inspection of a rejection must be bounded and must not replace the API error.
pub(super) async fn rejection(body: Incoming) -> &'static str {
    #[derive(Deserialize)]
    struct Rejection<'a> {
        error: &'a str,
    }
    let read = Limited::new(body, 16 * 1024).collect();
    let Ok(Ok(body)) = tokio::time::timeout(Duration::from_secs(1), read).await else {
        return "unclassified";
    };
    serde_json::from_slice::<Rejection<'_>>(&body.to_bytes())
        .map(|data| category(data.error))
        .unwrap_or("unclassified")
}

pub(super) fn auth_result(stage: &'static str, status: StatusCode, data: &Value, session: bool) {
    let reason = match (stage, data["error"].as_str()) {
        ("login" | "token_exchange", Some("mfa_required" | "login_confirm_wait")) => {
            if session {
                return;
            }
            "missing_session_cookie"
        }
        ("approval", Some("login_confirm_wait")) => return,
        (_, Some(error)) => category(error),
        ("mfa" | "approval", None) if data["msg"] != "ok" => "unexpected_response",
        ("login" | "token_exchange", None)
            if data["keyword"] != "Bearer" || !data["token"].is_string() =>
        {
            "unexpected_response"
        }
        _ => return,
    };
    warn(stage, status, reason);
}
