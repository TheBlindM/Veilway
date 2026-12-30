use super::*;

#[tokio::test]
async fn default_auth_discovery_uses_local_setup_and_rejects_bearer_tokens() {
    let auth =
        veilway_transport::admin_auth::AdminAuth::local("https://gateway.test", false).unwrap();
    let (app, store) = app_with_auth(None, auth).await;
    let (status, config) = get(&app, "/api/v1/auth/config", None).await;
    assert_eq!(status, 200);
    assert_eq!(
        config,
        json!({
            "mode": "local",
            "login_url": null,
            "needs_setup": true,
            "allow_registration": false,
            "passkey_available": true,
        })
    );
    let (status, anonymous) = get(&app, "/api/v1/auth/session", None).await;
    assert_eq!(status, 200);
    assert_eq!(anonymous, json!({"mode": "local", "authenticated": false}));
    assert_eq!(get(&app, "/api/v1/workspaces", None).await.0, 401);

    let bearer_resp = agent_identity::request_with_headers(
        &app,
        "GET",
        "/api/v1/workspaces",
        None,
        Value::Null,
        &[("authorization", "Bearer legacy-static-admin-token")],
    )
    .await;
    assert_eq!(bearer_resp.status().as_u16(), 401);

    let setup_resp = agent_identity::request_with_headers(
        &app,
        "POST",
        "/api/v1/auth/setup",
        None,
        json!({
            "username": "owner",
            "display_name": "Owner",
            "password": "Public-fixture-password-42",
        }),
        &[("origin", "https://gateway.test")],
    )
    .await;
    assert_eq!(setup_resp.status().as_u16(), 201);
    let cookie = setup_resp
        .headers()
        .get("set-cookie")
        .unwrap()
        .to_str()
        .unwrap()
        .split(';')
        .next()
        .unwrap()
        .to_string();

    let session_resp = agent_identity::request_with_headers(
        &app,
        "GET",
        "/api/v1/auth/session",
        None,
        Value::Null,
        &[("cookie", &cookie)],
    )
    .await;
    assert_eq!(session_resp.status().as_u16(), 200);
    let identity: Value = serde_json::from_slice(
        &axum::body::to_bytes(session_resp.into_body(), 1 << 20)
            .await
            .unwrap(),
    )
    .unwrap();
    assert_eq!(identity["mode"], "local");
    assert_eq!(identity["authenticated"], true);
    assert_eq!(identity["user"]["issuer"], "veilway:local");
    assert_eq!(identity["user"]["role"], "platform_admin");
    let csrf = identity["csrf_token"].as_str().unwrap();

    let create_ws = agent_identity::request_with_headers(
        &app,
        "POST",
        "/api/v1/workspaces",
        None,
        json!({"slug": "team-local", "display_name": "Team Local"}),
        &[
            ("cookie", &cookie),
            ("origin", "https://gateway.test"),
            ("x-csrf-token", csrf),
        ],
    )
    .await;
    assert_eq!(create_ws.status().as_u16(), 201);

    let events = store.list_admin_auth_events(None, None, 20).await.unwrap();
    assert!(
        events
            .iter()
            .all(|event| event.issuer.as_deref() != Some("veilway:bootstrap")),
        "no audit event may synthesize veilway:bootstrap"
    );
    assert!(
        events
            .iter()
            .any(|event| event.issuer.as_deref() == Some("veilway:local")),
        "authenticated local admin mutations must record veilway:local"
    );

    // Default `app()` fixture must also use `local` mode rather than `bootstrap`.
    let (default_app, _) = super::app().await;
    let (status, default_config) = get(&default_app, "/api/v1/auth/config", None).await;
    assert_eq!(status, 200);
    assert_eq!(default_config["mode"], "local");
}

#[tokio::test]
async fn auth_config_reports_passkey_availability_for_local_origins_and_oidc() {
    for (origin, allow_loopback, expected) in [
        ("https://gateway.test", false, true),
        ("http://localhost:8088", true, true),
        ("http://127.0.0.1:8088", true, false),
        ("https://10.0.0.5:8443", false, false),
    ] {
        let auth = veilway_transport::admin_auth::AdminAuth::local(origin, allow_loopback).unwrap();
        let (app, _) = app_with_auth(None, auth).await;
        let (status, config) = get(&app, "/api/v1/auth/config", None).await;
        assert_eq!(status, 200, "origin={origin}");
        assert_eq!(
            config["passkey_available"], expected,
            "unexpected passkey_available for origin={origin}: {config}"
        );
    }

    let fixture = super::oidc_identity::provider::Fixture::start().await;
    let (oidc_app, _) = super::oidc_identity::oidc_app(&fixture).await;
    let (status, oidc_config) = get(&oidc_app, "/api/v1/auth/config", None).await;
    assert_eq!(status, 200);
    assert_eq!(oidc_config["mode"], "oidc");
    assert_eq!(oidc_config["passkey_available"], false);
}
