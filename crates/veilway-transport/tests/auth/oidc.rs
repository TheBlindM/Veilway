use super::*;
use veilway_transport::admin_auth::{AdminAuth, OidcAdminSettings};

#[allow(dead_code)]
#[path = "../../../veilway-identity/tests/support/mod.rs"]
pub(super) mod provider;

pub(super) const ORIGIN: &str = "http://127.0.0.1:43100";

pub(super) async fn oidc_app(fixture: &provider::Fixture) -> (axum::Router, Arc<SqliteStore>) {
    let mut config = fixture.config();
    config.redirect_uri = format!("{ORIGIN}/api/v1/auth/callback");
    let auth = AdminAuth::oidc(
        veilway_identity::OidcProvider::new(config).unwrap(),
        OidcAdminSettings {
            public_origin: ORIGIN.into(),
            allowed_subjects: vec!["admin-subject-001".into()],
            session_ttl_seconds: 3600,
            allow_insecure_loopback: true,
        },
    )
    .unwrap();
    let (app, store, _) = app_with_auth(None, None, None, auth).await;
    (app, store)
}

pub(super) async fn request(
    app: &axum::Router,
    method: &str,
    path: &str,
    headers: &[(&str, &str)],
    body: Value,
) -> axum::response::Response {
    let mut builder = axum::http::Request::builder()
        .method(method)
        .uri(path)
        .header("host", "127.0.0.1:43100")
        .header("content-type", "application/json");
    for (name, value) in headers {
        builder = builder.header(*name, *value);
    }
    app.clone()
        .oneshot(
            builder
                .body(axum::body::Body::from(body.to_string()))
                .unwrap(),
        )
        .await
        .unwrap()
}

#[tokio::test]
async fn oidc_login_binds_a_browser_and_uses_pkce_without_accepting_bootstrap_bearer() {
    let fixture = provider::Fixture::start().await;
    let (app, _) = oidc_app(&fixture).await;
    let response = request(
        &app,
        "GET",
        "/api/v1/auth/login?redirect=/settings",
        &[],
        Value::Null,
    )
    .await;
    assert_eq!(response.status(), 302);
    let location = url::Url::parse(response.headers()["location"].to_str().unwrap()).unwrap();
    assert_eq!(location.origin().ascii_serialization(), fixture.issuer);
    let params: std::collections::HashMap<_, _> = location.query_pairs().into_owned().collect();
    assert_eq!(params["response_type"], "code");
    assert_eq!(params["code_challenge_method"], "S256");
    assert_eq!(params["state"].len(), 43);
    assert_eq!(params["nonce"].len(), 43);
    let cookie = response.headers()["set-cookie"].to_str().unwrap();
    assert!(cookie.starts_with("veilway_oidc="));
    assert!(
        cookie.contains("HttpOnly") && cookie.contains("SameSite=Lax") && cookie.contains("Path=/")
    );
    assert!(!cookie.contains("Domain="));
    assert_eq!(response.headers()["cache-control"], "no-store");
    let response = request(
        &app,
        "GET",
        "/api/v1/workspaces",
        &[("authorization", &format!("Bearer {ADMIN_TOKEN}"))],
        Value::Null,
    )
    .await;
    assert_eq!(response.status(), 401);
}

pub(super) async fn login_attempt(
    app: &axum::Router,
    fixture: &provider::Fixture,
    subject: &str,
) -> (String, String) {
    let response = request(
        app,
        "GET",
        "/api/v1/auth/login?redirect=/settings",
        &[],
        Value::Null,
    )
    .await;
    assert_eq!(response.status(), 302);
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
    claims["sub"] = json!(subject);
    fixture.set_claims(&claims, "current");
    (
        format!(
            "/api/v1/auth/callback?code={}&state={}",
            provider::CODE,
            params["state"]
        ),
        binding,
    )
}

pub(super) fn admin_cookie(response: &axum::response::Response) -> String {
    response
        .headers()
        .get_all("set-cookie")
        .iter()
        .filter_map(|h| h.to_str().ok())
        .find(|v| v.starts_with("veilway_admin="))
        .expect("management cookie")
        .split(';')
        .next()
        .unwrap()
        .into()
}

pub(super) async fn json_body(response: axum::response::Response) -> Value {
    serde_json::from_slice(
        &axum::body::to_bytes(response.into_body(), 1024 * 1024)
            .await
            .unwrap(),
    )
    .unwrap()
}

#[tokio::test]
async fn oidc_callback_establishes_a_cookie_session_and_logout_persistently_revokes_it() {
    let fixture = provider::Fixture::start().await;
    let (app, store) = oidc_app(&fixture).await;
    let (callback, binding) = login_attempt(&app, &fixture, "admin-subject-001").await;
    let response = request(&app, "GET", &callback, &[("cookie", &binding)], Value::Null).await;
    assert_eq!(response.status(), 302);
    assert_eq!(response.headers()["location"], "/settings");
    assert_eq!(response.headers()["referrer-policy"], "no-referrer");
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
    assert_eq!(session["user"]["subject"], "admin-subject-001");
    let csrf = session["csrf_token"].as_str().unwrap();
    assert_eq!(csrf.len(), 43);
    assert!(
        !session
            .to_string()
            .contains(cookie.split('=').nth(1).unwrap())
    );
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
    for extra in [
        vec![],
        vec![("origin", ORIGIN)],
        vec![
            ("origin", "https://attacker.invalid"),
            ("x-csrf-token", csrf),
        ],
        vec![("origin", ORIGIN), ("x-csrf-token", "wrong")],
    ] {
        let mut headers = vec![("cookie", cookie.as_str())];
        headers.extend(extra);
        assert_eq!(
            request(
                &app,
                "POST",
                "/api/v1/workspaces",
                &headers,
                json!({"display_name":"Unauthorized", "slug":"unauthorized"})
            )
            .await
            .status(),
            403
        );
    }
    let headers = [
        ("cookie", cookie.as_str()),
        ("origin", ORIGIN),
        ("x-csrf-token", csrf),
    ];
    assert_eq!(
        request(
            &app,
            "POST",
            "/api/v1/workspaces",
            &headers,
            json!({"display_name":"OIDC", "slug":"oidc"})
        )
        .await
        .status(),
        201
    );
    let response = request(&app, "POST", "/api/v1/auth/logout", &headers, Value::Null).await;
    assert_eq!(response.status(), 204);
    assert!(
        response.headers()["set-cookie"]
            .to_str()
            .unwrap()
            .contains("Max-Age=0")
    );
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
        401
    );
    assert!(
        store
            .validate_admin_session(&veilway_domain::hash_token(
                cookie.split('=').nth(1).unwrap()
            ))
            .await
            .unwrap()
            .is_none()
    );
    let response = request(&app, "GET", &callback, &[("cookie", &binding)], Value::Null).await;
    assert_eq!(response.status(), 302);
    assert_eq!(response.headers()["location"], "/login?error=oidc_failed");
    assert_eq!(fixture.state.token_requests.lock().unwrap().len(), 1);
}

#[tokio::test]
async fn callback_traces_never_record_query_credentials_headers_or_body() {
    use std::io::Write;
    use tracing::instrument::WithSubscriber;
    #[derive(Clone)]
    struct Captured(Arc<std::sync::Mutex<Vec<u8>>>);
    impl Write for Captured {
        fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
            self.0.lock().unwrap().extend_from_slice(bytes);
            Ok(bytes.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }
    let fixture = provider::Fixture::start().await;
    let (app, _) = oidc_app(&fixture).await;
    let (callback, binding) = login_attempt(&app, &fixture, "admin-subject-001").await;
    let capture = Captured(Arc::new(std::sync::Mutex::new(Vec::new())));
    let writer = capture.clone();
    let subscriber = tracing_subscriber::fmt()
        .with_max_level(tracing::Level::TRACE)
        .with_ansi(false)
        .with_writer(move || writer.clone())
        .finish();
    async {
        request(
        &app,
        "GET",
        "/api/v1/auth/callback?code=raw-code-must-not-be-logged&state=raw-state-must-not-be-logged",
        &[
            ("cookie", "veilway_oidc=raw-cookie-must-not-be-logged"),
            ("authorization", "Bearer raw-bearer-must-not-be-logged"),
        ],
        json!({"secret":"raw-body-must-not-be-logged"}),
    ).await;
        let response = request(&app, "GET", &callback, &[("cookie", &binding)], Value::Null).await;
        assert_eq!(response.status(), 302);
        assert_eq!(response.headers()["location"], "/settings");
    }
    .with_subscriber(subscriber)
    .await;
    let output = String::from_utf8(capture.0.lock().unwrap().clone()).unwrap();
    assert!(
        output.contains("/api/v1/auth/callback"),
        "safe route correlation must remain"
    );
    for secret in [
        provider::CODE,
        provider::ACCESS_TOKEN,
        binding.split('=').nth(1).unwrap(),
        callback.split("state=").nth(1).unwrap(),
        "raw-code-must-not-be-logged",
        "raw-state-must-not-be-logged",
        "raw-cookie-must-not-be-logged",
        "raw-bearer-must-not-be-logged",
        "raw-body-must-not-be-logged",
    ] {
        assert!(
            !output.contains(secret),
            "request trace leaked credential material"
        );
    }
}

#[tokio::test]
async fn management_audits_record_identity_and_safe_route_templates_without_request_secrets() {
    let fixture = provider::Fixture::start().await;
    let (app, store) = oidc_app(&fixture).await;
    let (callback, binding) = login_attempt(&app, &fixture, "admin-subject-001").await;
    let response = request(&app, "GET", &callback, &[("cookie", &binding)], Value::Null).await;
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
    let csrf = session["csrf_token"].as_str().unwrap();
    let headers = [
        ("cookie", cookie.as_str()),
        ("origin", ORIGIN),
        ("x-csrf-token", csrf),
        ("x-request-id", "private-untrusted-request-id"),
    ];
    let response = request(
        &app,
        "POST",
        "/api/v1/workspaces?private_query=value",
        &headers,
        json!({"slug":"audit", "display_name":"private-request-body"}),
    )
    .await;
    assert_eq!(response.status(), 201);
    let response = request(
        &app,
        "POST",
        "/api/v1/workspaces/audit/agents",
        &[("cookie", &cookie)],
        Value::Null,
    )
    .await;
    assert_eq!(response.status(), 403);
    assert_eq!(
        request(&app, "POST", "/api/v1/auth/logout", &headers, Value::Null)
            .await
            .status(),
        204
    );
    let events = store.list_admin_auth_events(None, None, 100).await.unwrap();
    for (action, outcome, route) in [
        ("login.completed", "success", "/api/v1/auth/callback"),
        ("management.authorized", "success", "/api/v1/workspaces"),
        ("management.completed", "success", "/api/v1/workspaces"),
        (
            "management.denied",
            "denied",
            "/api/v1/workspaces/{slug}/agents",
        ),
        ("logout.completed", "success", "/api/v1/auth/logout"),
    ] {
        assert!(
            events.iter().any(|event| event.action == action
                && event.outcome == outcome
                && event.route.as_deref() == Some(route)
                && event.subject.as_deref() == Some("admin-subject-001")
                && event.issuer.as_deref() == Some(fixture.issuer.as_str())),
            "missing identity-aware event: {action}"
        );
    }
    let encoded = serde_json::to_string(&events).unwrap();
    for secret in [
        provider::CODE,
        provider::ACCESS_TOKEN,
        cookie.split('=').nth(1).unwrap(),
        binding.split('=').nth(1).unwrap(),
        csrf,
        "private-request-body",
        "private_query",
        "private-untrusted-request-id",
    ] {
        assert!(
            !encoded.contains(secret),
            "management audit leaked private request material"
        );
    }
}

#[tokio::test]
async fn an_unrelated_callback_does_not_erase_the_browsers_pending_login_cookie() {
    let fixture = provider::Fixture::start().await;
    let (app, _) = oidc_app(&fixture).await;
    let (callback, binding) = login_attempt(&app, &fixture, "admin-subject-001").await;
    let unrelated = format!(
        "/api/v1/auth/callback?code=unrelated&state={}",
        "A".repeat(43)
    );
    let response = request(
        &app,
        "GET",
        &unrelated,
        &[("cookie", &binding)],
        Value::Null,
    )
    .await;
    assert_eq!(response.status(), 302);
    assert_eq!(response.headers()["location"], "/login?error=oidc_failed");
    assert!(
        !response
            .headers()
            .get_all("set-cookie")
            .iter()
            .any(|value| value.to_str().unwrap().starts_with("veilway_oidc=")),
        "an unconsumed callback must preserve the pending browser binding"
    );
    let response = request(&app, "GET", &callback, &[("cookie", &binding)], Value::Null).await;
    assert_eq!(response.headers()["location"], "/settings");
    assert!(
        response
            .headers()
            .get_all("set-cookie")
            .iter()
            .any(
                |value| value.to_str().unwrap().starts_with("veilway_oidc=;")
                    && value.to_str().unwrap().contains("Max-Age=0")
            )
    );
}

#[tokio::test]
async fn unauthenticated_probes_do_not_allocate_unbounded_persistent_audit_rows() {
    let fixture = provider::Fixture::start().await;
    let (app, store) = oidc_app(&fixture).await;
    assert_eq!(
        request(&app, "GET", "/api/v1/workspaces", &[], Value::Null)
            .await
            .status(),
        401
    );
    assert_eq!(
        request(
            &app,
            "GET",
            "/api/v1/auth/callback?error=untrusted",
            &[],
            Value::Null
        )
        .await
        .status(),
        302
    );
    assert!(
        store
            .list_admin_auth_events(None, None, 100)
            .await
            .unwrap()
            .is_empty(),
        "unbound anonymous requests must not create persistent audit rows"
    );
    // A real, bounded login transaction still records a failed authorization.
    let (callback, binding) = login_attempt(&app, &fixture, "unmapped-subject").await;
    request(&app, "GET", &callback, &[("cookie", &binding)], Value::Null).await;
    assert!(
        store
            .list_admin_auth_events(None, None, 100)
            .await
            .unwrap()
            .iter()
            .any(|event| event.action == "login.denied")
    );
}

#[tokio::test]
async fn https_public_origin_sets_secure_host_only_cookies() {
    let fixture = provider::Fixture::start().await;
    let mut config = fixture.config();
    config.redirect_uri = "https://127.0.0.1:43100/api/v1/auth/callback".into();
    let auth = AdminAuth::oidc(
        veilway_identity::OidcProvider::new(config).unwrap(),
        OidcAdminSettings {
            public_origin: "https://127.0.0.1:43100".into(),
            allowed_subjects: vec!["admin-subject-001".into()],
            session_ttl_seconds: 300,
            allow_insecure_loopback: true,
        },
    )
    .unwrap();
    let (app, _, _) = app_with_auth(None, None, None, auth).await;
    let login = request(&app, "GET", "/api/v1/auth/login", &[], Value::Null).await;
    assert_eq!(login.status(), 302);
    let cookie = login.headers()["set-cookie"].to_str().unwrap();
    assert!(cookie.starts_with("__Host-veilway_oidc="));
    for required in [
        "; Secure",
        "; HttpOnly",
        "; SameSite=Lax",
        "; Path=/",
        "; Max-Age=300",
    ] {
        assert!(cookie.contains(required));
    }
    assert!(!cookie.contains("Domain="));
    let binding = cookie.split(';').next().unwrap().to_owned();
    let location = url::Url::parse(login.headers()["location"].to_str().unwrap()).unwrap();
    let params: std::collections::HashMap<_, _> = location.query_pairs().into_owned().collect();
    let mut claims = fixture.valid_claims();
    claims["nonce"] = json!(params["nonce"]);
    fixture.set_claims(&claims, "current");
    let response = request(
        &app,
        "GET",
        &format!(
            "/api/v1/auth/callback?code={}&state={}",
            provider::CODE,
            params["state"]
        ),
        &[("cookie", &binding)],
        Value::Null,
    )
    .await;
    assert_eq!(response.headers()["location"], "/workspaces");
    let cookie = response
        .headers()
        .get_all("set-cookie")
        .iter()
        .filter_map(|value| value.to_str().ok())
        .find(|value| value.starts_with("__Host-veilway_admin="))
        .unwrap();
    for required in [
        "; Secure",
        "; HttpOnly",
        "; SameSite=Lax",
        "; Path=/",
        "; Max-Age=300",
    ] {
        assert!(cookie.contains(required));
    }
    assert!(!cookie.contains("Domain="));
}

#[tokio::test]
async fn oidc_sign_in_returns_to_the_same_prefilled_device_pairing_request() {
    let fixture = provider::Fixture::start().await;
    let (app, _) = oidc_app(&fixture).await;
    let response = request(
        &app,
        "GET",
        "/api/v1/auth/login?redirect=%2Fdevice%23code%3DABCD-1234",
        &[],
        Value::Null,
    )
    .await;
    assert_eq!(response.status(), 302);
    let location = url::Url::parse(response.headers()["location"].to_str().unwrap()).unwrap();
    let params: std::collections::HashMap<_, _> = location.query_pairs().into_owned().collect();
    let cookie = response.headers()["set-cookie"]
        .to_str()
        .unwrap()
        .split(';')
        .next()
        .unwrap()
        .to_owned();
    let mut claims = fixture.valid_claims();
    claims["nonce"] = json!(params["nonce"]);
    claims["sub"] = json!("admin-subject-001");
    fixture.set_claims(&claims, "current");
    let response = request(
        &app,
        "GET",
        &format!(
            "/api/v1/auth/callback?code={}&state={}",
            provider::CODE,
            params["state"]
        ),
        &[("cookie", &cookie)],
        Value::Null,
    )
    .await;
    assert_eq!(response.status(), 302);
    assert_eq!(response.headers()["location"], "/device#code=ABCD-1234");
    assert!(!admin_cookie(&response).is_empty());
}
