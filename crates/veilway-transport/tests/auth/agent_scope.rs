use super::*;

async fn scoped_key(app: &axum::Router, scopes: Value, ttl: u32) -> Value {
    assert_eq!(
        post(
            app,
            "/api/v1/workspaces",
            Some(ADMIN_TOKEN),
            json!({"slug":"scoped","display_name":"Scoped"})
        )
        .await
        .0,
        201
    );
    assert_eq!(
        post(
            app,
            "/api/v1/workspaces/scoped/agents",
            Some(ADMIN_TOKEN),
            json!({"name":"runner"})
        )
        .await
        .0,
        201
    );
    let (status, key) = post(
        app,
        "/api/v1/workspaces/scoped/client-keys",
        Some(ADMIN_TOKEN),
        json!({"label":"Scoped key","scopes":scopes,"max_session_ttl_minutes":ttl}),
    )
    .await;
    assert_eq!(status, 201, "{key}");
    key
}

async fn exchange_scope(app: &axum::Router, key: &Value, scopes: Value) -> (u16, Value) {
    post(
        app,
        "/test/session-issuer",
        key["client_key"].as_str(),
        json!({"workspace_slug":"scoped","agent_name":"runner",
            "audience":"https://gateway.test","scopes":scopes,"ttl_minutes":15}),
    )
    .await
}

#[tokio::test]
async fn client_key_cannot_issue_a_session_with_a_broader_entry_scope() {
    let (app, _, _) = app().await;
    let key = scoped_key(&app, json!(["mcp:access"]), 15).await;
    let (status, denied) = exchange_scope(&app, &key, json!(["proxy:access"])).await;
    assert_eq!(status, 403, "{denied}");
    assert!(denied.get("session_token").is_none());
    let (status, session) = exchange_scope(&app, &key, json!(["mcp:access"])).await;
    assert_eq!(status, 201, "{session}");
    assert_eq!(session["audience"], "https://gateway.test");
    assert_eq!(session["scopes"], json!(["mcp:access"]));
    assert_eq!(session["token_type"], "DPoP");
    assert_eq!(session["expires_in"], 900);
    assert_eq!(
        post(
            &app,
            "/mcp",
            session["session_token"].as_str(),
            json!({"jsonrpc":"2.0","id":1,"method":"ping"})
        )
        .await
        .0,
        200
    );
}

#[tokio::test]
async fn entry_scope_is_enforced_before_mcp_or_proxy_work() {
    let (app, _, _) = app().await;
    let key = scoped_key(&app, json!(["mcp:access", "proxy:access"]), 15).await;
    let (status, mcp) = exchange_scope(&app, &key, json!(["mcp:access"])).await;
    assert_eq!(status, 201);
    assert_eq!(
        get(&app, "/proxy/absent/path", mcp["session_token"].as_str())
            .await
            .0,
        403
    );
    let (status, proxy) = exchange_scope(&app, &key, json!(["proxy:access"])).await;
    assert_eq!(status, 201);
    assert_eq!(
        post(
            &app,
            "/mcp",
            proxy["session_token"].as_str(),
            json!({"jsonrpc":"2.0","id":1,"method":"ping"})
        )
        .await
        .0,
        403
    );
    assert_eq!(
        get(&app, "/mcp", proxy["session_token"].as_str()).await.0,
        403
    );
    // Having the surface scope still does not grant a rule or Capability.
    assert_eq!(
        get(&app, "/proxy/absent/path", proxy["session_token"].as_str())
            .await
            .0,
        404
    );
    let (_, tools) = post(
        &app,
        "/mcp",
        mcp["session_token"].as_str(),
        json!({"jsonrpc":"2.0","id":2,"method":"tools/list"}),
    )
    .await;
    assert_eq!(tools["result"]["tools"], json!([]));
}

#[tokio::test]
async fn configured_audience_cannot_be_replaced_by_host_or_forwarded_headers() {
    let (app, store, _) = app().await;
    let key = scoped_key(&app, json!(["mcp:access", "proxy:access"]), 15).await;
    let (_, session) = exchange_scope(&app, &key, json!(["mcp:access", "proxy:access"])).await;
    let (other, _, _) = app_with_existing_store_auth_policy(
        None,
        None,
        None,
        veilway_transport::admin_auth::AdminAuth::bootstrap(ADMIN_TOKEN),
        store,
        veilway_domain::SessionIssuerPolicy::new("https://another-gateway.test", 30).unwrap(),
    )
    .await;
    for (method, path) in [
        ("POST", "/mcp"),
        ("GET", "/mcp"),
        ("GET", "/proxy/absent/path"),
    ] {
        let response = agent_identity::request_with_headers(
            &other,
            method,
            path,
            session["session_token"].as_str(),
            json!({"jsonrpc":"2.0","id":1,"method":"ping"}),
            &[
                ("forwarded", "host=gateway.test;proto=https"),
                ("x-forwarded-host", "gateway.test"),
            ],
        )
        .await;
        assert_eq!(response.status(), 401, "{method} {path}");
    }
    let (status, _) = post(&other, "/test/session-issuer", key["client_key"].as_str(),
        json!({"workspace_slug":"scoped","agent_name":"runner","audience":"https://another-gateway.test",
            "scopes":["mcp:access"],"ttl_minutes":15})).await;
    assert_eq!(status, 403);
}

#[tokio::test]
async fn session_exchange_rejects_invalid_scope_and_ttl_instead_of_clamping() {
    let (app, _, _) = app().await;
    let key = scoped_key(&app, json!(["mcp:access"]), 15).await;
    let valid = json!({"workspace_slug":"scoped","agent_name":"runner","audience":"https://gateway.test",
        "scopes":["mcp:access"]});
    let (status, session) = post(
        &app,
        "/test/session-issuer",
        key["client_key"].as_str(),
        valid.clone(),
    )
    .await;
    assert_eq!(status, 201);
    assert_eq!(session["expires_in"], 900);
    for ttl in [-1, 0, 16, 61, 1440] {
        let mut request = valid.clone();
        request["ttl_minutes"] = json!(ttl);
        let (status, body) = post(
            &app,
            "/test/session-issuer",
            key["client_key"].as_str(),
            request,
        )
        .await;
        assert_eq!(status, 400, "ttl={ttl}: {body}");
        assert!(body.get("session_token").is_none());
    }
    for scopes in [json!([]), json!(["mcp:access", "mcp:access"])] {
        let (status, _) = exchange_scope(&app, &key, scopes).await;
        assert_eq!(status, 400);
    }
    let mut wrong = valid.clone();
    wrong["audience"] = json!("https://gateway.test/");
    assert_eq!(
        post(
            &app,
            "/test/session-issuer",
            key["client_key"].as_str(),
            wrong
        )
        .await
        .0,
        403
    );
    for field in ["audience", "scopes"] {
        let mut missing = valid.clone();
        missing.as_object_mut().unwrap().remove(field);
        assert_eq!(
            post(
                &app,
                "/test/session-issuer",
                key["client_key"].as_str(),
                missing
            )
            .await
            .0,
            400
        );
    }
    assert_eq!(
        exchange_scope(&app, &key, json!(["mcp:admin"])).await.0,
        400
    );
}

#[tokio::test]
async fn key_policy_is_explicit_bounded_and_inherited_by_rotation() {
    let (app, _, _) = app().await;
    let key = scoped_key(&app, json!(["mcp:access"]), 15).await;
    assert_eq!(get(&app, "/api/v1/session-policy", None).await.0, 401);
    let (status, policy) = get(&app, "/api/v1/session-policy", Some(ADMIN_TOKEN)).await;
    assert_eq!(status, 200);
    assert_eq!(
        policy,
        json!({"audience":"https://gateway.test","max_session_ttl_minutes":30,
        "scopes":["mcp:access","proxy:access"]})
    );
    let path = "/api/v1/workspaces/scoped/client-keys";
    for ttl in [0, 31, 61] {
        assert_eq!(
            post(
                &app,
                path,
                Some(ADMIN_TOKEN),
                json!({"label":"bad limit",
            "scopes":["mcp:access"],"max_session_ttl_minutes":ttl})
            )
            .await
            .0,
            400
        );
    }
    assert_eq!(
        post(
            &app,
            path,
            Some(ADMIN_TOKEN),
            json!({"label":"missing policy"})
        )
        .await
        .0,
        400
    );
    let (_, rotated) = post(
        &app,
        &format!("{path}/{}/rotate", key["id"].as_str().unwrap()),
        Some(ADMIN_TOKEN),
        json!({"scopes":["proxy:access"],"max_session_ttl_minutes":60}),
    )
    .await;
    assert_eq!(rotated["session_policy"], key["session_policy"]);
    assert_eq!(
        exchange_scope(&app, &rotated, json!(["proxy:access"]))
            .await
            .0,
        403
    );
    let (_, listed) = get(&app, path, Some(ADMIN_TOKEN)).await;
    assert!(
        listed
            .as_array()
            .unwrap()
            .iter()
            .all(|row| row["session_policy"] == key["session_policy"])
    );
}

#[tokio::test]
async fn idle_mcp_stream_closes_at_session_expiry_without_waiting_for_periodic_check() {
    let pool = veilway_persistence::connect_and_migrate("sqlite::memory:")
        .await
        .unwrap();
    let store = Arc::new(SqliteStore::new(pool.clone()));
    let (app, _, _) = app_with_existing_store_auth(
        None,
        None,
        None,
        veilway_transport::admin_auth::AdminAuth::bootstrap(ADMIN_TOKEN),
        store,
    )
    .await;
    let key = scoped_key(&app, json!(["mcp:access"]), 15).await;
    let (status, session) = exchange_scope(&app, &key, json!(["mcp:access"])).await;
    assert_eq!(status, 201);
    let signer = agent_identity::token_service(agent_identity::AUDIENCE);
    let mut claims = signer
        .verify(session["session_token"].as_str().unwrap())
        .unwrap()
        .into_claims();
    // Offset only this disposable database's authoritative clock. A timer
    // computed as exp - local wall clock would now wait for about one hour.
    let db_epoch = OffsetDateTime::now_utc().unix_timestamp() + 3600;
    sqlx::query("CREATE TABLE fixture_sse_clock (epoch_seconds BIGINT NOT NULL)")
        .execute(&pool)
        .await
        .unwrap();
    sqlx::query("INSERT INTO fixture_sse_clock VALUES ($1)")
        .bind(db_epoch)
        .execute(&pool)
        .await
        .unwrap();
    sqlx::query("DROP VIEW agent_auth_clock")
        .execute(&pool)
        .await
        .unwrap();
    sqlx::query("CREATE VIEW agent_auth_clock AS SELECT epoch_seconds FROM fixture_sse_clock")
        .execute(&pool)
        .await
        .unwrap();

    // Adjust a real issued grant and sign the exact matching two-second JWT.
    // Its clock, and the independent proof iat below, are deliberately offset
    // from the host. Admission still performs all public nonce/proof checks.
    claims.iat = db_epoch;
    claims.nbf = db_epoch;
    claims.exp = db_epoch + 2;
    let timestamp = |epoch| {
        OffsetDateTime::from_unix_timestamp(epoch)
            .unwrap()
            .format(&time::format_description::well_known::Rfc3339)
            .unwrap()
    };
    sqlx::query("UPDATE agent_sessions SET created_at = $1, expires_at = $2 WHERE id = $3")
        .bind(timestamp(claims.iat))
        .bind(timestamp(claims.exp))
        .bind(claims.jti.to_string())
        .execute(&pool)
        .await
        .unwrap();
    let raw = signer.sign(&claims).unwrap();
    use base64::engine::general_purpose::URL_SAFE_NO_PAD;
    use sha2::{Digest, Sha256};
    let proof = |nonce: Option<&str>| {
        let mut claims = json!({
            "htm":"GET", "htu":"https://gateway.test/mcp", "iat":db_epoch,
            "jti":uuid::Uuid::new_v4().to_string(),
            "ath":URL_SAFE_NO_PAD.encode(Sha256::digest(raw.as_bytes())),
        });
        if let Some(nonce) = nonce {
            claims["nonce"] = json!(nonce);
        }
        agent_identity::sign_proof(&claims)
    };
    let request = |proof: &str| {
        axum::http::Request::builder()
            .uri("/mcp")
            .header("host", "gateway.test")
            .header("authorization", format!("DPoP {raw}"))
            .header("dpop", proof)
            .body(axum::body::Body::empty())
            .unwrap()
    };
    let challenge = app.clone().oneshot(request(&proof(None))).await.unwrap();
    assert_eq!(challenge.status(), 401);
    let nonce = challenge.headers()["dpop-nonce"]
        .to_str()
        .unwrap()
        .to_owned();
    let challenge: Value = serde_json::from_slice(
        &axum::body::to_bytes(challenge.into_body(), 1 << 20)
            .await
            .unwrap(),
    )
    .unwrap();
    assert_eq!(challenge["error"], "use_dpop_nonce");

    let admitted_at = tokio::time::Instant::now();
    let response = app
        .clone()
        .oneshot(request(&proof(Some(&nonce))))
        .await
        .unwrap();
    assert_eq!(response.status(), 200);
    let mut stream = response.into_body().into_data_stream();
    assert!(
        tokio::time::timeout(Duration::from_secs(5), stream.next())
            .await
            .expect("two-second database TTL must close without waiting for periodic validation")
            .is_none()
    );
    assert!(
        admitted_at.elapsed() >= Duration::from_millis(1500),
        "a valid offset-clock session must not close immediately"
    );
    // No subsequent HTTP request or catalog event caused the closure; even
    // the fixture DB clock remains fixed. The admission deadline alone did.
}

#[tokio::test]
async fn duplicate_authorization_headers_never_choose_an_ambiguous_principal() {
    let (app, _, _) = app().await;
    let key = scoped_key(&app, json!(["mcp:access"]), 15).await;
    let (_, session) = exchange_scope(&app, &key, json!(["mcp:access"])).await;
    let response = agent_identity::request_with_headers(
        &app,
        "POST",
        "/mcp",
        session["session_token"].as_str(),
        json!({"jsonrpc":"2.0","id":1,"method":"ping"}),
        &[("authorization", "DPoP other-session")],
    )
    .await;
    assert_eq!(response.status(), 401);
}
