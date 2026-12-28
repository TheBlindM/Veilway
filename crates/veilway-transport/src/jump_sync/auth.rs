//! JumpServer v4.10.16 TokenCreateApi issues an additional, server-side
//! session for MFA and login review. These are independent of SSH challenges.
use super::{
    Client,
    client::{Auth, Site, authentication_failed},
    expired, invalid_request, invalid_response,
};
use axum::http::Method;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use tokio::time::{Duration, Instant};
use uuid::Uuid;
use veilway_domain::{
    CredentialData, CredentialId, CredentialKind, DomainError, ErrorCode, validate_access_key,
};
use zeroize::{Zeroize, Zeroizing};

const TIME_TO_ANSWER: Duration = Duration::from_secs(300);
const MAX_CONNECTION: Duration = Duration::from_secs(1800);

#[derive(Deserialize)]
pub(super) struct Secret(String);
impl Drop for Secret {
    fn drop(&mut self) {
        self.0.zeroize()
    }
}

// Absent means manual. Only the initial password request can nominate a
// credential. Follow-up requests carry a session-bound challenge id only.
#[derive(Clone, Copy, Deserialize)]
#[serde(tag = "mode", rename_all = "snake_case", deny_unknown_fields)]
pub(super) enum Totp {
    Confirm { credential_id: CredentialId },
    Auto { credential_id: CredentialId },
}

#[derive(Deserialize)]
#[serde(tag = "action", rename_all = "snake_case", deny_unknown_fields)]
pub(super) enum Action {
    Login {
        base_url: String,
        ca_pem: Option<String>,
        #[serde(default)]
        allow_insecure_http: bool,
        password: Secret,
        auto_refresh: bool,
        totp: Option<Totp>,
    },
    Token {
        base_url: String,
        ca_pem: Option<String>,
        #[serde(default)]
        allow_insecure_http: bool,
        token: Secret,
        auto_refresh: bool,
    },
    AccessKey {
        base_url: String,
        ca_pem: Option<String>,
        #[serde(default)]
        allow_insecure_http: bool,
        access_key_id: Secret,
        access_key_secret: Secret,
    },
    Credential {
        base_url: String,
        ca_pem: Option<String>,
        #[serde(default)]
        allow_insecure_http: bool,
        credential_id: CredentialId,
        kind: CredentialKind,
        totp: Option<Totp>,
        #[serde(default)]
        auto_refresh: bool,
        interval_minutes: Option<u16>,
        replace_schedule_id: Option<Uuid>,
        #[serde(default)]
        allow_insecure_schedule: bool,
    },
    RunScheduled {
        schedule_id: Uuid,
    },
    Unschedule {
        schedule_id: Uuid,
    },
    SendCode {
        challenge_id: Uuid,
        method: String,
    },
    Verify {
        challenge_id: Uuid,
        method: String,
        code: Secret,
    },
    ConfirmTotp {
        challenge_id: Uuid,
    },
    Approval {
        challenge_id: Uuid,
    },
    SelectOrganization {
        challenge_id: Uuid,
        organization_id: Uuid,
    },
    Refresh,
    Disconnect,
}

impl Action {
    pub(super) fn totp(&self) -> Option<Totp> {
        match self {
            Self::Login { totp, .. } | Self::Credential { totp, .. } => *totp,
            _ => None,
        }
    }

    pub(super) fn challenge(&self) -> Option<Uuid> {
        match self {
            Self::SendCode { challenge_id, .. }
            | Self::Verify { challenge_id, .. }
            | Self::ConfirmTotp { challenge_id }
            | Self::SelectOrganization { challenge_id, .. }
            | Self::Approval { challenge_id } => Some(*challenge_id),
            _ => None,
        }
    }

    pub(super) async fn site(&self) -> Result<Option<Site>, DomainError> {
        match self {
            Self::AccessKey {
                base_url,
                ca_pem,
                allow_insecure_http,
                ..
            } => Site::parse(base_url, ca_pem.clone(), *allow_insecure_http, false)
                .await
                .map(Some),
            Self::Credential {
                base_url,
                ca_pem,
                allow_insecure_http,
                kind,
                totp,
                auto_refresh,
                interval_minutes,
                replace_schedule_id,
                allow_insecure_schedule,
                ..
            } => {
                let signing = *kind == CredentialKind::AccessKey;
                if (totp.is_some() && *kind != CredentialKind::Password)
                    || (signing && *auto_refresh)
                    || (!signing && interval_minutes.is_some())
                    || (interval_minutes.is_none() && replace_schedule_id.is_some())
                {
                    return Err(invalid_request());
                }
                if interval_minutes.is_some_and(|n| !(5..=1440).contains(&n)) {
                    return Err(DomainError::validation("Invalid JumpServer sync interval"));
                }
                if *allow_insecure_schedule != (*allow_insecure_http && interval_minutes.is_some())
                {
                    return Err(DomainError::validation("Confirm ongoing HTTP sync risk"));
                }
                Site::parse(
                    base_url,
                    ca_pem.clone(),
                    *allow_insecure_http,
                    *auto_refresh,
                )
                .await
                .map(Some)
            }
            Self::Login {
                base_url,
                ca_pem,
                allow_insecure_http,
                auto_refresh,
                ..
            }
            | Self::Token {
                base_url,
                ca_pem,
                allow_insecure_http,
                auto_refresh,
                ..
            } => Site::parse(
                base_url,
                ca_pem.clone(),
                *allow_insecure_http,
                *auto_refresh,
            )
            .await
            .map(Some),
            _ => Ok(None),
        }
    }
}

#[derive(Serialize)]
struct WebLogin<'a> {
    username: &'a str,
    password: &'a str,
}

#[derive(Serialize)]
struct MfaAnswer<'a> {
    r#type: &'a str,
    code: &'a str,
}

enum Phase {
    Initial,
    Mfa(Vec<String>),
    Approval,
    Ready(Zeroizing<String>),
    Signed { id: Secret, secret: Secret },
}

pub(super) struct Login {
    phase: Phase,
    cookie: Option<Zeroizing<String>>,
    totp: Option<Totp>,
    pub(super) expires: Instant,
    pub(super) auto_refresh: bool,
}

impl Login {
    pub(super) fn new(totp: Option<Totp>) -> Self {
        Self {
            phase: Phase::Initial,
            cookie: None,
            totp,
            expires: Instant::now() + TIME_TO_ANSWER,
            auto_refresh: false,
        }
    }

    pub(super) fn token(&self) -> Option<&str> {
        match &self.phase {
            Phase::Ready(token) => Some(token),
            _ => None,
        }
    }

    pub(super) fn authorization(&self) -> Option<Auth<'_>> {
        match &self.phase {
            Phase::Signed { id, secret } => Some(Auth::AccessKey {
                id: &id.0,
                secret: &secret.0,
            }),
            _ => self.token().map(Auth::Bearer),
        }
    }

    fn sign(&mut self, id: Secret, secret: Secret) -> Result<(), DomainError> {
        validate_access_key(&id.0, &secret.0)
            .map_err(|_| DomainError::validation("Invalid JumpServer access key"))?;
        self.phase = Phase::Signed { id, secret };
        Ok(())
    }

    pub(super) fn prompt(&self, id: Uuid) -> Option<Value> {
        match &self.phase {
            Phase::Mfa(methods) => {
                let mut prompt = json!({"status":"mfa","challenge_id":id,"methods":methods});
                if self.can_confirm_totp() {
                    prompt["confirm_totp"] = json!(true);
                }
                Some(prompt)
            }
            Phase::Approval => Some(json!({"status":"approval","challenge_id":id})),
            _ => None,
        }
    }

    pub(super) fn can_confirm_totp(&self) -> bool {
        matches!(self.totp, Some(Totp::Confirm { .. })) && self.method("otp").is_ok()
    }

    // Only JumpServer's exact authenticator method may consume this choice.
    // A repeated challenge after an answer always uses the manual flow.
    pub(super) fn take_totp(&mut self, confirmed: bool) -> Option<CredentialId> {
        if self.method("otp").is_err() {
            return None;
        }
        let id = match self.totp? {
            Totp::Confirm { credential_id } if confirmed => credential_id,
            Totp::Auto { credential_id } if !confirmed => credential_id,
            _ => return None,
        };
        self.totp = None;
        Some(id)
    }

    fn accept(&mut self, token: String) -> Result<(), DomainError> {
        let token = Zeroizing::new(token);
        if token.is_empty() || token.len() > 4096 || !token.bytes().all(|b| b.is_ascii_graphic()) {
            return Err(authentication_failed());
        }
        self.phase = Phase::Ready(token);
        self.totp = None;
        self.cookie = None;
        self.expires = Instant::now() + MAX_CONNECTION;
        Ok(())
    }

    fn read_result(&mut self, mut result: Value) -> Result<(), DomainError> {
        match result["error"].as_str() {
            Some("mfa_required") if self.cookie.is_some() => {
                let methods: Vec<_> = result["data"]["choices"]
                    .as_array()
                    .ok_or_else(invalid_response)?
                    .iter()
                    .filter_map(Value::as_str)
                    .filter(|v| matches!(*v, "otp" | "sms" | "email" | "otp_radius" | "mfa_custom"))
                    .map(str::to_owned)
                    .collect();
                if methods.is_empty() {
                    return Err(DomainError::validation(
                        "Unsupported JumpServer sign-in method. Use a personal Bearer token",
                    ));
                }
                self.phase = Phase::Mfa(methods);
                Ok(())
            }
            Some("login_confirm_wait") if self.cookie.is_some() => {
                self.phase = Phase::Approval;
                Ok(())
            }
            Some(_) => Err(authentication_failed()),
            None => {
                if result["keyword"] != "Bearer" {
                    return Err(invalid_response());
                }
                let Value::String(token) = result["token"].take() else {
                    return Err(invalid_response());
                };
                self.accept(token)
            }
        }
    }

    async fn issue(&mut self, client: &Client<'_>, body: Vec<u8>) -> Result<(), DomainError> {
        let result = client
            .auth(Method::POST, "tokens", body, &mut self.cookie)
            .await?;
        self.read_result(result)
    }

    async fn password(
        &mut self,
        client: &Client<'_>,
        username: &str,
        password: Secret,
    ) -> Result<(), DomainError> {
        if password.0.is_empty() || password.0.len() > 4096 {
            return Err(invalid_request());
        }
        let body = serde_json::to_vec(&WebLogin {
            username,
            password: &password.0,
        })
        .map_err(|_| invalid_request())?;
        drop(password);
        self.issue(client, body).await
    }

    pub(super) async fn use_saved(
        &mut self,
        client: &Client<'_>,
        username: &str,
        material: CredentialData,
        auto_refresh: bool,
    ) -> Result<(), DomainError> {
        self.auto_refresh = auto_refresh;
        match material {
            CredentialData::AccessKey { id, secret } if !auto_refresh => {
                self.sign(Secret(id), Secret(secret))
            }
            CredentialData::Password {
                username: account,
                password,
            } => {
                let password = Secret(password);
                if account
                    .as_deref()
                    .is_some_and(|name| !name.is_empty() && name != username)
                {
                    return Err(super::credential_error());
                }
                self.password(client, username, password).await
            }
            CredentialData::Token { secret } => {
                let token = Zeroizing::new(secret);
                let raw = token.trim();
                let value = raw
                    .split_once(char::is_whitespace)
                    .filter(|(prefix, _)| prefix.eq_ignore_ascii_case("Bearer"))
                    .map_or(raw, |(_, v)| v.trim_start());
                self.accept(value.to_owned())
            }
            _ => Err(super::credential_error()),
        }
    }

    fn method(&self, method: &str) -> Result<(), DomainError> {
        if matches!(&self.phase,Phase::Mfa(values) if values.iter().any(|m|m==method)) {
            Ok(())
        } else {
            Err(expired())
        }
    }

    pub(super) async fn verify_totp(
        &mut self,
        client: &Client<'_>,
        code: String,
    ) -> Result<(), DomainError> {
        self.verify(client, "otp", Secret(code)).await
    }

    async fn verify(
        &mut self,
        client: &Client<'_>,
        method: &str,
        code: Secret,
    ) -> Result<(), DomainError> {
        self.totp = None;
        if self.expires <= Instant::now() {
            return Err(expired());
        }
        self.method(method)?;
        if code.0.is_empty() || code.0.len() > 1024 {
            return Err(invalid_request());
        }
        let body = serde_json::to_vec(&MfaAnswer {
            r#type: method,
            code: &code.0,
        })
        .map_err(|_| invalid_request())?;
        drop(code);
        let failure =
            || DomainError::validation("JumpServer MFA verification failed. Sign in again");
        let result = client
            .auth(Method::POST, "mfa/challenge", body, &mut self.cookie)
            .await
            .map_err(|e| {
                if e.code == ErrorCode::ValidationFailed {
                    failure()
                } else {
                    e
                }
            })?;
        if result["msg"] != "ok" || result.get("error").is_some() {
            return Err(failure());
        }
        self.issue(client, b"{}".to_vec()).await
    }

    pub(super) async fn advance(
        &mut self,
        client: &Client<'_>,
        username: &str,
        action: Action,
    ) -> Result<(), DomainError> {
        if self.expires <= Instant::now() {
            return Err(expired());
        }
        match action {
            Action::AccessKey {
                access_key_id,
                access_key_secret,
                ..
            } => self.sign(access_key_id, access_key_secret),
            Action::Login {
                password,
                auto_refresh,
                ..
            } => {
                self.auto_refresh = auto_refresh;
                self.password(client, username, password).await
            }
            Action::Token {
                mut token,
                auto_refresh,
                ..
            } => {
                self.auto_refresh = auto_refresh;
                self.accept(std::mem::take(&mut token.0))
            }
            Action::SendCode { method, .. } => {
                self.method(&method)?;
                if !matches!(method.as_str(), "sms" | "email") {
                    return Err(invalid_request());
                }
                let body = json!({"type":method}).to_string().into_bytes();
                let result = client
                    .auth(Method::POST, "mfa/send-code", body, &mut self.cookie)
                    .await?;
                if result.get("error").is_some() {
                    return Err(authentication_failed());
                }
                Ok(())
            }
            Action::Verify { method, code, .. } => self.verify(client, &method, code).await,
            Action::Approval { .. } if matches!(self.phase, Phase::Approval) => {
                let result = client
                    .auth(
                        Method::GET,
                        "login-confirm-ticket/status",
                        vec![],
                        &mut self.cookie,
                    )
                    .await?;
                if result["error"] == "login_confirm_wait" {
                    return Ok(());
                }
                if result.get("error").is_some() || result["msg"] != "ok" {
                    return Err(authentication_failed());
                }
                self.issue(client, b"{}".to_vec()).await
            }
            Action::Refresh if self.token().is_some() => Ok(()),
            _ => Err(expired()),
        }
    }

    pub(super) async fn cancel(&mut self, client: &Client<'_>) {
        if matches!(self.phase, Phase::Approval) {
            let _ = client
                .auth(
                    Method::DELETE,
                    "login-confirm-ticket/status",
                    vec![],
                    &mut self.cookie,
                )
                .await;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn challenge_methods_are_session_bound_and_only_code_methods_are_supported() {
        let mut login = Login::new(None);
        let mfa = json!({"error":"mfa_required","data":{"choices":["face","otp","sms","passkey"]}});
        assert!(login.read_result(mfa.clone()).is_err());
        login.cookie = Some(Zeroizing::new("jms_sessionid=fixture".into()));
        login.read_result(mfa).unwrap();
        assert!(login.method("otp").is_ok());
        assert!(login.method("email").is_err());
        assert!(login.method("face").is_err());
        assert!(login.token().is_none());
        login
            .read_result(json!({"error":"login_confirm_wait"}))
            .unwrap();
        assert!(login.method("otp").is_err());
        login
            .read_result(json!({"keyword":"Bearer","token":"sample"}))
            .unwrap();
        assert_eq!(login.token(), Some("sample"));
        assert!(login.cookie.is_none());
        assert!(login.prompt(Uuid::new_v4()).is_none());
    }
}
