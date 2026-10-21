//! Browser and management-session security through the public HTTP router.
use super::oidc_identity::{
    ORIGIN, admin_cookie, json_body, login_attempt, oidc_app, provider, request,
};
use super::*;
use veilway_transport::admin_auth::{AdminAuth, OidcAdminSettings};

fn settings(subjects: &[&str]) -> OidcAdminSettings {
    OidcAdminSettings {
        public_origin: ORIGIN.into(),
        allowed_subjects: subjects.iter().map(|subject| (*subject).into()).collect(),
        session_ttl_seconds: 3600,
        allow_insecure_loopback: true,
    }
}

fn auth(fixture: &provider::Fixture, subjects: &[&str]) -> AdminAuth {
    let mut config = fixture.config();
    config.redirect_uri = format!("{ORIGIN}/api/v1/auth/callback");
    AdminAuth::oidc(
        veilway_identity::OidcProvider::new(config).unwrap(),
        settings(subjects),
    )
    .unwrap()
}

fn has_admin_cookie(response: &axum::response::Response) -> bool {
    response
        .headers()
        .get_all("set-cookie")
        .iter()
        .filter_map(|header| header.to_str().ok())
        .any(|value| {
            value.starts_with("veilway_admin=") || value.starts_with("__Host-veilway_admin=")
        })
}

fn assert_failed_callback(response: &axum::response::Response) {
    assert_eq!(response.status(), 302);
    assert_eq!(response.headers()["location"], "/login?error=oidc_failed");
    assert_eq!(response.headers()["cache-control"], "no-store");
    assert_eq!(response.headers()["referrer-policy"], "no-referrer");
    assert!(!has_admin_cookie(response));
}

async fn authenticated_cookie(app: &axum::Router, fixture: &provider::Fixture) -> String {
    let (callback, binding) = login_attempt(app, fixture, "admin-subject-001").await;
    let response = request(app, "GET", &callback, &[("cookie", &binding)], Value::Null).await;
    assert_eq!(response.headers()["location"], "/settings");
    admin_cookie(&response)
}

async fn explicit_headers_request(
    app: &axum::Router,
    method: &str,
    path: &str,
    headers: &[(&str, &str)],
) -> axum::response::Response {
    let mut builder = axum::http::Request::builder().method(method).uri(path);
    for (name, value) in headers {
        builder = builder.header(*name, *value);
    }
    app.clone()
        .oneshot(builder.body(axum::body::Body::empty()).unwrap())
        .await
        .unwrap()
}

#[tokio::test]
async fn wrong_browser_cannot_consume_the_real_browser_transaction() {
    let fixture = provider::Fixture::start().await;
    let (app, _) = oidc_app(&fixture).await;
    let (callback, binding) = login_attempt(&app, &fixture, "admin-subject-001").await;
    let wrong = format!("veilway_oidc={}", "A".repeat(43));
    assert_ne!(wrong, binding);
    let response = request(&app, "GET", &callback, &[("cookie", &wrong)], Value::Null).await;
    assert_failed_callback(&response);
    assert!(fixture.state.token_requests.lock().unwrap().is_empty());
    let response = request(&app, "GET", &callback, &[("cookie", &binding)], Value::Null).await;
    assert_eq!(response.headers()["location"], "/settings");
    assert!(has_admin_cookie(&response));
    assert_eq!(fixture.state.token_requests.lock().unwrap().len(), 1);
}

#[tokio::test]
async fn concurrent_callbacks_exchange_the_authorization_code_exactly_once() {
    let fixture = provider::Fixture::start().await;
    let (app, _) = oidc_app(&fixture).await;
    let (callback, binding) = login_attempt(&app, &fixture, "admin-subject-001").await;
    let barrier = Arc::new(tokio::sync::Barrier::new(9));
    let mut calls = tokio::task::JoinSet::new();
    for _ in 0..8 {
        let app = app.clone();
        let callback = callback.clone();
        let binding = binding.clone();
        let barrier = barrier.clone();
        calls.spawn(async move {
            barrier.wait().await;
            request(&app, "GET", &callback, &[("cookie", &binding)], Value::Null).await
        });
    }
    barrier.wait().await;
    let mut successful = Vec::new();
    while let Some(response) = calls.join_next().await {
        let response = response.unwrap();
        if has_admin_cookie(&response) {
            assert_eq!(response.headers()["location"], "/settings");
            successful.push(admin_cookie(&response));
        } else {
            assert_failed_callback(&response);
        }
    }
    assert_eq!(successful.len(), 1);
    assert_eq!(fixture.state.token_requests.lock().unwrap().len(), 1);
    assert_eq!(
        request(
            &app,
            "GET",
            "/api/v1/workspaces",
            &[("cookie", &successful[0])],
            Value::Null
        )
        .await
        .status(),
        200
    );
}

#[tokio::test]
async fn a_valid_identity_outside_the_administrator_mapping_never_gets_a_session() {
    let fixture = provider::Fixture::start().await;
    let (app, _) = oidc_app(&fixture).await;
    let (callback, binding) = login_attempt(&app, &fixture, "ordinary-user").await;
    let response = request(&app, "GET", &callback, &[("cookie", &binding)], Value::Null).await;
    assert_failed_callback(&response);
    assert_eq!(fixture.state.token_requests.lock().unwrap().len(), 1);
    assert_eq!(
        request(&app, "GET", "/api/v1/workspaces", &[], Value::Null)
            .await
            .status(),
        401
    );
    let response = request(&app, "GET", &callback, &[("cookie", &binding)], Value::Null).await;
    assert_failed_callback(&response);
    assert_eq!(fixture.state.token_requests.lock().unwrap().len(), 1);
}

#[tokio::test]
async fn duplicate_browser_and_session_cookies_fail_closed() {
    let fixture = provider::Fixture::start().await;
    let (app, _) = oidc_app(&fixture).await;
    let (callback, binding) = login_attempt(&app, &fixture, "admin-subject-001").await;
    let duplicate = format!("{binding}; {binding}");
    for cookies in [
        vec![("cookie", duplicate.as_str())],
        vec![("cookie", binding.as_str()), ("cookie", binding.as_str())],
    ] {
        assert_failed_callback(&request(&app, "GET", &callback, &cookies, Value::Null).await);
    }
    assert!(fixture.state.token_requests.lock().unwrap().is_empty());
    let response = request(&app, "GET", &callback, &[("cookie", &binding)], Value::Null).await;
    let cookie = admin_cookie(&response);
    let duplicate = format!("{cookie}; {cookie}");
    let malformed = format!("{cookie}; veilway_admin=invalid");
    for cookies in [
        vec![("cookie", duplicate.as_str())],
        vec![("cookie", cookie.as_str()), ("cookie", cookie.as_str())],
        vec![("cookie", malformed.as_str())],
    ] {
        assert_eq!(
            request(&app, "GET", "/api/v1/workspaces", &cookies, Value::Null)
                .await
                .status(),
            401
        );
    }
    assert_eq!(
        request(
            &app,
            "GET",
            "/api/v1/workspaces",
            &[("cookie", &cookie)],
            Value::Null
        )
        .await
        .status(),
        200
    );
}

#[tokio::test]
async fn host_validation_ignores_forwarded_claims_and_rejects_ambiguous_authorities() {
    let fixture = provider::Fixture::start().await;
    let (app, _) = oidc_app(&fixture).await;
    let cookie = authenticated_cookie(&app, &fixture).await;
    let spoofed = "for=192.0.2.1;host=127.0.0.1:43100;proto=http";
    for authority in [
        vec![],
        vec![("host", "attacker.invalid")],
        vec![("host", "127.0.0.1:43100"), ("host", "127.0.0.1:43100")],
    ] {
        let mut headers = authority;
        headers.extend([
            ("cookie", cookie.as_str()),
            ("forwarded", spoofed),
            ("x-forwarded-host", "127.0.0.1:43100"),
            ("x-forwarded-proto", "http"),
        ]);
        for path in [
            "/api/v1/workspaces",
            "/api/v1/auth/session",
            "/api/v1/auth/login",
        ] {
            let response = explicit_headers_request(&app, "GET", path, &headers).await;
            assert_eq!(response.status(), 403, "path {path}");
            assert!(!has_admin_cookie(&response));
        }
    }
    // An attacker-controlled forwarding header cannot override a correct
    // transport Host in either direction.
    assert_eq!(
        explicit_headers_request(
            &app,
            "GET",
            "/api/v1/workspaces",
            &[
                ("host", "127.0.0.1:43100"),
                ("cookie", &cookie),
                ("forwarded", "host=attacker.invalid;proto=https"),
                ("x-forwarded-host", "attacker.invalid")
            ]
        )
        .await
        .status(),
        200
    );
}

#[tokio::test]
async fn a_new_login_replaces_only_the_presented_old_management_session() {
    let fixture = provider::Fixture::start().await;
    let (app, store) = oidc_app(&fixture).await;
    let original = authenticated_cookie(&app, &fixture).await;
    let sibling = authenticated_cookie(&app, &fixture).await;
    let (callback, binding) = login_attempt(&app, &fixture, "admin-subject-001").await;
    let combined = format!("{binding}; {original}");
    let response = request(
        &app,
        "GET",
        &callback,
        &[("cookie", &combined)],
        Value::Null,
    )
    .await;
    assert_eq!(response.headers()["location"], "/settings");
    let replacement = admin_cookie(&response);
    assert_ne!(replacement, original);
    assert!(
        store
            .validate_admin_session(&veilway_domain::hash_token(
                original.split_once('=').unwrap().1
            ))
            .await
            .unwrap()
            .is_none()
    );
    assert_eq!(
        request(
            &app,
            "GET",
            "/api/v1/workspaces",
            &[("cookie", &original)],
            Value::Null
        )
        .await
        .status(),
        401
    );
    for cookie in [&replacement, &sibling] {
        assert_eq!(
            request(
                &app,
                "GET",
                "/api/v1/workspaces",
                &[("cookie", cookie)],
                Value::Null
            )
            .await
            .status(),
            200
        );
    }
}

#[tokio::test]
async fn removing_an_identity_mapping_invalidates_its_existing_cookie_without_database_reset() {
    let fixture = provider::Fixture::start().await;
    let (app, store) = oidc_app(&fixture).await;
    let cookie = authenticated_cookie(&app, &fixture).await;
    let token_hash = veilway_domain::hash_token(cookie.split_once('=').unwrap().1);
    assert!(
        store
            .validate_admin_session(&token_hash)
            .await
            .unwrap()
            .is_some()
    );
    let (reconfigured, _, _) = app_with_existing_store_auth(
        None,
        None,
        None,
        auth(&fixture, &["different-administrator"]),
        store.clone(),
    )
    .await;
    assert!(
        store
            .validate_admin_session(&token_hash)
            .await
            .unwrap()
            .is_some()
    );
    assert_eq!(
        request(
            &reconfigured,
            "GET",
            "/api/v1/workspaces",
            &[("cookie", &cookie)],
            Value::Null
        )
        .await
        .status(),
        401
    );
    let session = json_body(
        request(
            &reconfigured,
            "GET",
            "/api/v1/auth/session",
            &[("cookie", &cookie)],
            Value::Null,
        )
        .await,
    )
    .await;
    assert_eq!(session["authenticated"], false);
    assert!(session.get("csrf_token").is_none());
}

#[tokio::test]
async fn unsafe_redirects_fall_back_to_the_workspace_page() {
    let fixture = provider::Fixture::start().await;
    let (app, _) = oidc_app(&fixture).await;
    for redirect in [
        "https://attacker.invalid",
        "//attacker.invalid",
        "/\\attacker.invalid",
        "/%2fattacker.invalid",
        "/settings?token=private",
        "/settings#fragment",
        "/../evil",
        "/./evil",
        "/settings\nlocation:evil",
    ] {
        let query = url::form_urlencoded::Serializer::new(String::new())
            .append_pair("redirect", redirect)
            .finish();
        let response = request(
            &app,
            "GET",
            &format!("/api/v1/auth/login?{query}"),
            &[],
            Value::Null,
        )
        .await;
        assert_eq!(response.status(), 302, "redirect {redirect:?}");
        let location = url::Url::parse(response.headers()["location"].to_str().unwrap()).unwrap();
        let params: std::collections::HashMap<_, _> = location.query_pairs().into_owned().collect();
        let binding = response.headers()["set-cookie"]
            .to_str()
            .unwrap()
            .split(';')
            .next()
            .unwrap()
            .to_owned();
        let mut claims = fixture.valid_claims();
        claims["nonce"] = json!(params["nonce"]);
        fixture.set_claims(&claims, "current");
        let callback = format!(
            "/api/v1/auth/callback?code={}&state={}",
            provider::CODE,
            params["state"]
        );
        let response = request(&app, "GET", &callback, &[("cookie", &binding)], Value::Null).await;
        assert_eq!(
            response.headers()["location"],
            "/workspaces",
            "redirect {redirect:?}"
        );
        assert!(has_admin_cookie(&response));
    }
}

#[tokio::test]
async fn oversized_optional_profile_names_do_not_block_administrator_login() {
    let fixture = provider::Fixture::start().await;
    let (app, _) = oidc_app(&fixture).await;
    for name in ["a".repeat(257), "管".repeat(86)] {
        let (callback, binding) = login_attempt(&app, &fixture, "admin-subject-001").await;
        let token_reply = fixture.state.token.lock().unwrap().clone();
        let provider::Reply::Json(token_reply) = token_reply else {
            panic!("JSON token response");
        };
        let encoded_payload = token_reply["id_token"]
            .as_str()
            .unwrap()
            .split('.')
            .nth(1)
            .unwrap();
        let decoded = base64::engine::general_purpose::URL_SAFE_NO_PAD
            .decode(encoded_payload)
            .unwrap();
        let mut claims: Value = serde_json::from_slice(&decoded).unwrap();
        claims["name"] = json!(name);
        fixture.set_claims(&claims, "current");
        let response = request(&app, "GET", &callback, &[("cookie", &binding)], Value::Null).await;
        assert_eq!(response.headers()["location"], "/settings");
        let cookie = admin_cookie(&response);
        let session = json_body(
            request(
                &app,
                "GET",
                "/api/v1/auth/session",
                &[("cookie", &cookie)],
                Value::Null,
            )
            .await,
        )
        .await;
        assert_eq!(session["authenticated"], true);
        assert_eq!(session["user"]["display_name"], Value::Null);
    }
}

#[tokio::test]
async fn authentication_database_failure_returns_500_instead_of_anonymous_success() {
    let fixture = provider::Fixture::start().await;
    let pool = veilway_persistence::connect_and_migrate("sqlite::memory:")
        .await
        .unwrap();
    let store = Arc::new(SqliteStore::new(pool.clone()));
    let (app, _, _) = app_with_existing_store_auth(
        None,
        None,
        None,
        auth(&fixture, &["admin-subject-001"]),
        store,
    )
    .await;
    let cookie = authenticated_cookie(&app, &fixture).await;
    pool.close().await;
    for path in ["/api/v1/auth/session", "/api/v1/workspaces"] {
        let response = request(&app, "GET", path, &[("cookie", &cookie)], Value::Null).await;
        assert_eq!(response.status(), 500, "path {path}");
        assert_eq!(response.headers()["cache-control"], "no-store");
        let body = json_body(response).await;
        assert_eq!(body["error"]["code"], "INTERNAL");
        assert!(body.get("authenticated").is_none());
        assert!(!body.to_string().contains(cookie.split_once('=').unwrap().1));
    }
}

#[tokio::test]
async fn repeated_login_reuses_browser_binding_and_invalidates_the_older_pending_state() {
    let fixture = provider::Fixture::start().await;
    let (app, _) = oidc_app(&fixture).await;
    let (old_callback, binding) = login_attempt(&app, &fixture, "admin-subject-001").await;
    let response = request(
        &app,
        "GET",
        "/api/v1/auth/login?redirect=/settings",
        &[("cookie", &binding)],
        Value::Null,
    )
    .await;
    assert_eq!(response.status(), 302);
    let replacement_binding = response.headers()["set-cookie"]
        .to_str()
        .unwrap()
        .split(';')
        .next()
        .unwrap()
        .to_owned();
    assert_eq!(
        replacement_binding, binding,
        "a browser's pending login should replace its prior state"
    );
    let location = url::Url::parse(response.headers()["location"].to_str().unwrap()).unwrap();
    let params: std::collections::HashMap<_, _> = location.query_pairs().into_owned().collect();
    let response = request(
        &app,
        "GET",
        &old_callback,
        &[("cookie", &binding)],
        Value::Null,
    )
    .await;
    assert_failed_callback(&response);
    assert!(fixture.state.token_requests.lock().unwrap().is_empty());
    let mut claims = fixture.valid_claims();
    claims["nonce"] = json!(params["nonce"]);
    fixture.set_claims(&claims, "current");
    let callback = format!(
        "/api/v1/auth/callback?code={}&state={}",
        provider::CODE,
        params["state"]
    );
    let response = request(
        &app,
        "GET",
        &callback,
        &[("cookie", &replacement_binding)],
        Value::Null,
    )
    .await;
    assert_eq!(response.headers()["location"], "/settings");
    assert!(has_admin_cookie(&response));
    assert_eq!(fixture.state.token_requests.lock().unwrap().len(), 1);
}

#[test]
fn issuer_larger_than_the_persistence_identity_bound_is_rejected_at_startup() {
    let config = veilway_identity::OidcConfig {
        issuer: format!("https://identity.example/{}", "x".repeat(2048)),
        client_id: provider::CLIENT.into(),
        client_secret: None,
        redirect_uri: format!("{ORIGIN}/api/v1/auth/callback"),
        allow_insecure_loopback: true,
    };
    let provider = veilway_identity::OidcProvider::new(config).unwrap();
    assert!(
        AdminAuth::oidc(provider, settings(&["admin-subject-001"])).is_err(),
        "unsupported stored issuer length must fail before a browser begins login"
    );
}
