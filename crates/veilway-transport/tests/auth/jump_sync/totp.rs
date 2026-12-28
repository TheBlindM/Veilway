//! Exercise only the public sync API against the local fake JumpServer.
//! The peer verifies received codes using the existing account verifier.
use super::*;

pub(super) const OTHER_MFA: usize = 18;
pub(super) const REPEATED: usize = 19;
pub(super) const DENIED: usize = 20;
pub(super) const SEED: &str = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ";

pub(super) fn valid_totp(data: &Value) -> bool {
    data["type"] == "otp"
        && veilway_transport::totp::verify_code(
            SEED,
            data["code"].as_str().unwrap_or_default(),
            OffsetDateTime::now_utc().unix_timestamp(),
        )
        .unwrap()
        .is_some()
}

fn with_totp(mut body: Value, mode: &str, id: &str) -> Value {
    body["totp"] = json!({"mode":mode, "credential_id":id});
    body
}

fn confirm(mfa: &Value) -> Value {
    json!({"action":"confirm_totp", "config_version":1, "challenge_id":mfa["challenge_id"]})
}

#[tokio::test]
async fn confirm_only_generates_for_the_owning_session_then_still_waits_for_approval() {
    let (f, assets, sync) = ready_inventory().await;
    let api = Web::start(true).await;
    let id = save(&f, "totp", json!({"secret":SEED})).await;
    let login = with_totp(api.login(), "confirm", &id);
    let mfa = f.req("POST", &sync, login, 200).await;
    assert_eq!(mfa["status"], "mfa");
    assert_eq!(mfa["confirm_totp"], true);
    assert!(mfa.get("code").is_none());
    private(&mfa.to_string());
    let confirm = confirm(&mfa);
    let mut forged = confirm.clone();
    forged["credential_id"] = json!(id);
    f.req("POST", &sync, forged, 400).await;
    assert_eq!(
        call(&f.app, "POST", &sync, SECOND, confirm.clone()).await.0,
        409
    );
    assert_eq!(api.requests.load(Ordering::SeqCst), 1);
    let pending = f.req("POST", &sync, confirm.clone(), 200).await;
    assert_eq!(pending["status"], "approval");
    assert!(pending.get("code").is_none());
    private(&pending.to_string());
    f.req("POST", &sync, confirm, 409).await;
    assert_eq!(api.requests.load(Ordering::SeqCst), 3);
    assert_eq!(
        f.req("GET", &assets, Value::Null, 200).await["assets"],
        json!([])
    );
    let approve =
        json!({"action":"approval","config_version":1,"challenge_id":pending["challenge_id"]});
    let result = f.req("POST", &sync, approve, 200).await;
    assert_eq!(result["added"], 1);
    private(&result.to_string());
}

#[tokio::test]
async fn automatic_saved_password_sync_handles_otp_once_and_never_answers_other_methods() {
    let (f, _, sync) = ready_inventory().await;
    let api = Web::start(false).await;
    let id = save(&f, "totp", json!({"secret":SEED})).await;
    let password = save(&f, "password", json!({"password":PASSWORD})).await;
    let login = with_totp(
        confirmed_http(saved(&api, "password", &password)),
        "auto",
        &id,
    );
    api.mode.store(OTHER_MFA, Ordering::SeqCst);
    let pending = f.req("POST", &sync, login.clone(), 200).await;
    assert_eq!(pending["methods"], json!(["otp_radius", "email"]));
    assert!(pending.get("confirm_totp").is_none());
    f.req("POST", &sync, confirm(&pending), 409).await;
    assert_eq!(api.requests.load(Ordering::SeqCst), 1);

    api.mode.store(REPEATED, Ordering::SeqCst);
    let retry = f.req("POST", &sync, login.clone(), 200).await;
    assert_eq!(retry["methods"], json!(["otp"]));
    assert!(retry.get("confirm_totp").is_none());
    assert_eq!(api.requests.load(Ordering::SeqCst), 4);

    api.mode.store(DENIED, Ordering::SeqCst);
    let denied = f.req("POST", &sync, login.clone(), 400).await;
    assert_eq!(
        denied["error"]["message"],
        "JumpServer MFA verification failed. Sign in again"
    );
    private(&denied.to_string());
    assert_eq!(api.requests.load(Ordering::SeqCst), 6);

    api.mode.store(MULTI_ORG, Ordering::SeqCst);
    let org = f.req("POST", &sync, login, 200).await;
    assert_eq!(org["status"], "organization");
    let result = f.req("POST", &sync, select_org(&org, OPS_ORG), 200).await;
    assert_eq!(result["added"], 1);
    private(&org.to_string());
    private(&result.to_string());
}

#[tokio::test]
async fn otp_cannot_be_added_mid_login_used_as_a_token_or_confirmed_after_disable() {
    let (f, _, sync) = ready_inventory().await;
    let api = Web::start(true).await;
    let id = save(&f, "totp", json!({"secret":SEED})).await;
    let token = save(&f, "token", json!({"secret":TOKEN})).await;
    for bad in [
        with_totp(saved(&api, "token", &token), "auto", &id),
        with_totp(api.token(), "auto", &id),
        with_totp(api.login(), "always", &id),
    ] {
        f.req("POST", &sync, bad, 400).await;
    }
    assert_eq!(api.requests.load(Ordering::SeqCst), 0);
    let manual = f.req("POST", &sync, api.login(), 200).await;
    assert!(manual.get("confirm_totp").is_none());
    f.req("POST", &sync, confirm(&manual), 409).await;
    f.req("POST", &sync, with_totp(api.login(), "auto", &token), 403)
        .await;
    let pending = f
        .req("POST", &sync, with_totp(api.login(), "confirm", &id), 200)
        .await;
    let path = format!("{}/{id}/disable", credential_path(&f));
    f.req("POST", &path, json!({}), 200).await;
    f.req("POST", &sync, confirm(&pending), 403).await;
    assert_eq!(api.requests.load(Ordering::SeqCst), 3);
}
