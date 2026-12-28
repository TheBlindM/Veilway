//! Exercise the public browser API against a loopback peer. Never depend on
//! the gateway's signing helper to decide whether a wire request is valid.
use super::*;
use axum::http::request::Parts;
use base64::engine::general_purpose::STANDARD;
use hmac::{Hmac, Mac};
use sha2::Sha256;
use time::{PrimitiveDateTime, macros::format_description};

pub(super) const REJECT: usize = 15;
pub(super) const FORBIDDEN: usize = 16;
pub(super) const ROTATED: usize = 17;
pub(super) const ID: &str = "1241b476-0295-4792-895b-44c5fb25b175";
pub(super) const SECRET: &str = "access-key-secret-canary";
const NEW_ID: &str = "7653a005-81d1-4306-920c-93d158e82555";
const NEW_SECRET: &str = "rotated-secret-canary";

pub(super) fn assert_private(value: &str) {
    for canary in [ID, SECRET, NEW_ID, NEW_SECRET, "Signature keyId="] {
        assert!(!value.contains(canary));
    }
}

pub(super) fn verify(parts: &Parts, mode: usize) {
    let headers = &parts.headers;
    assert_eq!(parts.method, "GET");
    assert!(!headers.contains_key("cookie"));
    assert_eq!(headers["accept"], "application/json");
    let target = parts.uri.path_and_query().unwrap().as_str();
    assert_private(target);
    let date = headers["date"].to_str().unwrap();
    let format = format_description!(
        "[weekday repr:short], [day] [month repr:short] [year] [hour]:[minute]:[second] GMT"
    );
    let sent = PrimitiveDateTime::parse(date, format).unwrap().assume_utc();
    assert!((OffsetDateTime::now_utc() - sent).abs().whole_seconds() < 60);
    let mut lines = vec![
        format!("(request-target): get {target}"),
        "accept: application/json".into(),
        format!("date: {date}"),
    ];
    let mut names = "(request-target) accept date".to_string();
    if let Some(org) = headers.get("x-jms-org") {
        lines.push(format!("x-jms-org: {}", org.to_str().unwrap()));
        names.push_str(" x-jms-org");
    }
    let (key, secret) = if mode == ROTATED {
        (NEW_ID, NEW_SECRET)
    } else {
        (ID, SECRET)
    };
    let prefix =
        format!(r#"Signature keyId="{key}",algorithm="hmac-sha256",headers="{names}",signature=""#);
    assert_eq!(headers.get_all("authorization").iter().count(), 1);
    let encoded = headers["authorization"]
        .to_str()
        .unwrap()
        .strip_prefix(&prefix)
        .unwrap()
        .strip_suffix('"')
        .unwrap();
    let mut mac = Hmac::<Sha256>::new_from_slice(secret.as_bytes()).unwrap();
    mac.update(lines.join("\n").as_bytes());
    mac.verify_slice(&STANDARD.decode(encoded).unwrap())
        .unwrap();
    for value in headers.values() {
        for canary in [SECRET, NEW_SECRET, PASSWORD, TOKEN] {
            assert!(!value.to_str().unwrap().contains(canary));
        }
    }
}

fn schedule_action(action: &str, schedule: &Value) -> Value {
    json!({"config_version":1,"action":action,"schedule_id":schedule["id"]})
}

#[tokio::test]
async fn one_time_signatures_require_a_trusted_site_and_do_not_create_a_schedule() {
    let (f, assets, sync) = ready_inventory().await;
    let api = Web::server(true, true).await;
    let mut body = json!({
        "action":"access_key","config_version":1,"base_url":api.address,
        "access_key_id":ID,"access_key_secret":SECRET
    });
    f.req("POST", &sync, body.clone(), 502).await;
    body["ca_pem"] = json!(api.pem);
    for (field, invalid) in [
        ("access_key_id", json!("not-a-uuid")),
        ("access_key_secret", json!("")),
        ("interval_minutes", json!(60)),
    ] {
        let mut bad = body.clone();
        bad[field] = invalid;
        private(&f.req("POST", &sync, bad, 400).await.to_string());
    }
    assert_eq!(api.requests.load(Ordering::SeqCst), 0);
    let result = f.req("POST", &sync, body.clone(), 200).await;
    private(&result.to_string());
    assert_eq!(result["added"], 1);
    assert_eq!(api.requests.load(Ordering::SeqCst), 6);
    let before = f.req("GET", &assets, Value::Null, 200).await;
    assert!(before["sync"]["schedule"].is_null());
    assert_eq!(before["sync"]["connected"], false);
    assert_eq!(
        f.req("GET", &credential_path(&f), Value::Null, 200).await,
        json!([])
    );
    for (mode, status) in [
        (REJECT, 400),
        (FORBIDDEN, 403),
        (3, 403),
        (4, 502),
        (WRONG_NODE, 502),
    ] {
        api.mode.store(mode, Ordering::SeqCst);
        let error = f.req("POST", &sync, body.clone(), status).await;
        private(&error.to_string());
        if mode == REJECT {
            assert_eq!(
                error["error"]["message"],
                "JumpServer access key authentication failed"
            );
        }
        assert_eq!(f.req("GET", &assets, Value::Null, 200).await, before);
    }
    let http = Web::server(false, true).await;
    body.as_object_mut().unwrap().remove("ca_pem");
    body["base_url"] = json!(http.address);
    f.req("POST", &sync, body.clone(), 400).await;
    assert_eq!(http.connections.load(Ordering::SeqCst), 0);
    body["allow_insecure_http"] = json!(true);
    assert_eq!(f.req("POST", &sync, body, 200).await["added"], 0);
    assert_eq!(http.requests.load(Ordering::SeqCst), 6);
    private(&format!(
        "{:?}",
        f.store
            .list_admin_auth_events(None, None, 128)
            .await
            .unwrap()
    ));
}

#[tokio::test]
async fn a_saved_key_binds_one_verified_organization_and_blocks_deletion_until_unscheduled() {
    let (f, assets, sync) = ready_inventory().await;
    let api = Web::server(true, true).await;
    api.mode.store(MULTI_ORG, Ordering::SeqCst);
    let id = save(&f, "access_key", json!({"id":ID,"secret":SECRET})).await;
    let single = format!("{}/{id}", credential_path(&f));
    let mut body = saved(&api, "access_key", &id);
    for minutes in [4, 1441] {
        body["interval_minutes"] = json!(minutes);
        f.req("POST", &sync, body.clone(), 400).await;
    }
    body["interval_minutes"] = json!(15);
    assert_eq!(
        call(&f.app, "POST", &sync, OTHER, body.clone()).await.0,
        403
    );
    assert_eq!(api.requests.load(Ordering::SeqCst), 0);
    let prompt = f.req("POST", &sync, body, 200).await;
    private(&prompt.to_string());
    assert_eq!(prompt["status"], "organization");
    let pending = f.req("GET", &assets, Value::Null, 200).await;
    assert!(pending["sync"]["schedule"].is_null());
    assert_eq!(pending["assets"], json!([]));
    let choice = select_org(&prompt, OPS_ORG);
    assert_eq!(
        call(&f.app, "POST", &sync, SECOND, choice.clone()).await.0,
        409
    );
    let first = f.req("POST", &sync, choice, 200).await;
    assert_eq!(first["organization"]["id"], OPS_ORG);
    let list = f.req("GET", &assets, Value::Null, 200).await;
    private(&list.to_string());
    assert_eq!(list["sync"]["connected"], false);
    let plan = &list["sync"]["schedule"];
    assert!(plan["id"].is_string());
    assert_eq!(plan["credential_id"], id);
    assert_eq!(plan["base_url"], api.address);
    assert_eq!(plan["organization"], first["organization"]);
    assert_eq!(plan["interval_minutes"], 15);
    assert_eq!(plan["paused"], false);
    assert!(plan["last_error"].is_null());
    assert_eq!(
        plan["next_run_at"].as_i64().unwrap() - plan["last_synced_at"].as_i64().unwrap(),
        900
    );
    assert!(plan.get("ca_pem").is_none());
    assert_eq!(
        f.req("GET", &single, Value::Null, 200).await["referenced_count"],
        1
    );
    f.req("DELETE", &single, Value::Null, 409).await;
    let run = schedule_action("run_scheduled", plan);
    let stop = schedule_action("unschedule", plan);
    assert_eq!(
        call(&f.app, "POST", &sync, OTHER, stop.clone()).await.0,
        403
    );
    let (status, refreshed) = call(&f.app, "POST", &sync, SECOND, run.clone()).await;
    assert_eq!(status, 200, "{refreshed}");
    assert_eq!(refreshed["organization"], plan["organization"]);
    assert_eq!(refreshed["added"], 0);
    // Membership shrinks to Default. Never silently switch an Operations plan.
    let count = api.requests.load(Ordering::SeqCst);
    api.mode.store(1, Ordering::SeqCst);
    f.req("POST", &sync, run, 403).await;
    assert_eq!(api.requests.load(Ordering::SeqCst), count + 2);
    let unchanged = f.req("GET", &assets, Value::Null, 200).await;
    assert_eq!(unchanged["assets"], list["assets"]);
    assert_eq!(unchanged["sync"]["schedule"]["last_error"], "permission");
    assert_eq!(unchanged["sync"]["schedule"]["paused"], true);
    assert_eq!(
        f.req("POST", &sync, stop, 200).await["status"],
        "disconnected"
    );
    assert!(f.req("GET", &assets, Value::Null, 200).await["sync"]["schedule"].is_null());
    f.req("DELETE", &single, Value::Null, 204).await;
    private(&format!(
        "{:?}",
        f.store
            .list_admin_auth_events(None, None, 128)
            .await
            .unwrap()
    ));
}

#[tokio::test]
async fn replacing_a_schedule_is_atomic_and_stale_controls_cannot_run_or_remove_it() {
    let (f, assets, sync) = ready_inventory().await;
    let api = Web::server(true, true).await;
    let id = save(&f, "access_key", json!({"id":ID,"secret":SECRET})).await;
    let mut body = saved(&api, "access_key", &id);
    body["interval_minutes"] = json!(60);
    f.req("POST", &sync, body.clone(), 200).await;
    let list = f.req("GET", &assets, Value::Null, 200).await;
    let old = &list["sync"]["schedule"];
    f.req(
        "PATCH",
        &assets,
        json!({"ids":[list["assets"][0]["id"]],"agent_allowed":true}),
        204,
    )
    .await;
    let granted = f.req("GET", &assets, Value::Null, 200).await;
    body["interval_minutes"] = json!(1440);
    // A concurrent tab that never saw the original schedule must not overwrite
    // it or revoke grants with the new, now empty, snapshot.
    api.mode.store(5, Ordering::SeqCst);
    f.req("POST", &sync, body.clone(), 409).await;
    body["replace_schedule_id"] = json!(uuid::Uuid::new_v4());
    f.req("POST", &sync, body.clone(), 409).await;
    assert_eq!(f.req("GET", &assets, Value::Null, 200).await, granted);
    body["replace_schedule_id"] = old["id"].clone();
    api.mode.store(WRONG_NODE, Ordering::SeqCst);
    f.req("POST", &sync, body.clone(), 502).await;
    assert_eq!(f.req("GET", &assets, Value::Null, 200).await, granted);
    api.mode.store(1, Ordering::SeqCst);
    f.req("POST", &sync, body, 200).await;
    let next = f.req("GET", &assets, Value::Null, 200).await;
    assert_ne!(next["sync"]["schedule"]["id"], old["id"]);
    assert_eq!(next["sync"]["schedule"]["interval_minutes"], 1440);
    assert_eq!(next["assets"], granted["assets"]);
    let count = api.requests.load(Ordering::SeqCst);
    for action in ["unschedule", "run_scheduled"] {
        f.req("POST", &sync, schedule_action(action, old), 409)
            .await;
    }
    assert_eq!(api.requests.load(Ordering::SeqCst), count);
    assert_eq!(f.req("GET", &assets, Value::Null, 200).await, next);
}

#[tokio::test]
async fn private_http_background_sync_requires_explicit_consent_and_reloads_rotated_material() {
    let (f, assets, sync) = ready_inventory().await;
    let api = Web::server(false, true).await;
    let id = save(&f, "access_key", json!({"id":ID,"secret":SECRET})).await;
    let single = format!("{}/{id}", credential_path(&f));
    let mut body = saved(&api, "access_key", &id);
    body["interval_minutes"] = json!(5);
    f.req("POST", &sync, body.clone(), 400).await;
    body["allow_insecure_http"] = json!(true);
    f.req("POST", &sync, body.clone(), 400).await;
    assert_eq!(api.connections.load(Ordering::SeqCst), 0);
    body["allow_insecure_schedule"] = json!(true);
    f.req("POST", &sync, body, 200).await;
    let before = f.req("GET", &assets, Value::Null, 200).await;
    let plan = &before["sync"]["schedule"];
    let plan_id = plan["id"].as_str().unwrap();
    assert_eq!(plan["interval_minutes"], 5);
    assert_eq!(before["assets"][0]["name"], "asset-01");
    assert_eq!(api.requests.load(Ordering::SeqCst), 6);
    let rotated = f
        .req(
            "PUT",
            &single,
            json!({"data":{"id":NEW_ID,"secret":NEW_SECRET}}),
            200,
        )
        .await;
    private(&rotated.to_string());
    api.mode.store(ROTATED, Ordering::SeqCst);
    // Make this schedule due without advancing the wall clock. No browser
    // requests until the scheduler has published a new asset snapshot.
    let updated = sqlx::query("UPDATE jump_sync_schedules SET next_run_at = 0 WHERE id = $1")
        .bind(plan_id)
        .execute(&f.pool)
        .await
        .unwrap();
    assert_eq!(updated.rows_affected(), 1);
    timeout(Duration::from_secs(25), async {
        loop {
            let name: String = sqlx::query_scalar("SELECT display_name FROM jump_assets")
                .fetch_one(&f.pool)
                .await
                .unwrap();
            if name == "after-rotation" {
                break;
            }
            sleep(Duration::from_millis(100)).await;
        }
    })
    .await
    .expect("the scheduler must refresh when no browser is active");
    let after = f.req("GET", &assets, Value::Null, 200).await;
    private(&after.to_string());
    assert_eq!(after["assets"][0]["id"], before["assets"][0]["id"]);
    assert_eq!(after["assets"][0]["agent_allowed"], false);
    assert_eq!(after["sync"]["schedule"]["credential_id"], id);
    assert_eq!(after["sync"]["schedule"]["id"], plan_id);
    assert!(after["sync"]["schedule"]["next_run_at"].as_i64().unwrap() > 0);
    assert_eq!(api.requests.load(Ordering::SeqCst), 12);
    f.req("POST", &format!("{single}/disable"), json!({}), 200)
        .await;
    let paused = f.req("GET", &assets, Value::Null, 200).await;
    assert_eq!(paused["sync"]["schedule"]["paused"], true);
    assert_eq!(paused["sync"]["schedule"]["last_error"], "credential");
    f.req("POST", &sync, schedule_action("run_scheduled", plan), 403)
        .await;
    assert_eq!(api.requests.load(Ordering::SeqCst), 12);
    assert_eq!(
        f.req("GET", &assets, Value::Null, 200).await["assets"],
        after["assets"]
    );
}

#[tokio::test]
async fn reusable_password_still_requires_mfa_and_bearer_cannot_enable_a_schedule() {
    let (f, assets, sync) = ready_inventory().await;
    let api = Web::start(true).await;
    api.mode.store(1, Ordering::SeqCst);
    let pass = save(
        &f,
        "password",
        json!({"username":"owner","password":PASSWORD}),
    )
    .await;
    let token = save(&f, "token", json!({"secret":TOKEN})).await;
    let mismatched = f
        .req("POST", &sync, saved(&api, "password", &token), 403)
        .await;
    private(&mismatched.to_string());
    for (kind, id) in [("password", &pass), ("token", &token)] {
        let mut bad = saved(&api, kind, id);
        bad["interval_minutes"] = json!(60);
        f.req("POST", &sync, bad, 400).await;
    }
    assert_eq!(api.requests.load(Ordering::SeqCst), 0);
    let mfa = f
        .req("POST", &sync, saved(&api, "password", &pass), 200)
        .await;
    private(&mfa.to_string());
    assert_eq!(mfa["status"], "mfa");
    let verify = json!({"action":"verify","config_version":1,
        "challenge_id":mfa["challenge_id"],"method":"otp","code":CODE});
    assert_eq!(f.req("POST", &sync, verify, 200).await["added"], 1);
    let bearer = saved(&api, "token", &token);
    let synced = f.req("POST", &sync, bearer.clone(), 200).await;
    private(&synced.to_string());
    assert_eq!(synced["added"], 0);
    let list = f.req("GET", &assets, Value::Null, 200).await;
    assert!(list["sync"]["schedule"].is_null());
    assert_eq!(list["sync"]["connected"], false);
    let single = format!("{}/{token}", credential_path(&f));
    let count = api.requests.load(Ordering::SeqCst);
    f.req("POST", &format!("{single}/disable"), json!({}), 200)
        .await;
    f.req("POST", &sync, bearer, 403).await;
    // A credential that initially worked cannot silently become a different
    // user's web login when it is rotated.
    f.req(
        "PUT",
        &format!("{}/{pass}", credential_path(&f)),
        json!({"data":{"username":"other","password":PASSWORD}}),
        200,
    )
    .await;
    f.req("POST", &sync, saved(&api, "password", &pass), 403)
        .await;
    assert_eq!(api.requests.load(Ordering::SeqCst), count);
    private(&format!(
        "{:?}",
        f.store
            .list_admin_auth_events(None, None, 128)
            .await
            .unwrap()
    ));
}
