use super::*;
use axum::{body::Body, http::Request, response::Response};

fn exchange_body() -> Value {
    json!({"workspace_slug":"dpop", "agent_name":"runner", "audience":"https://gateway.test",
        "scopes":["mcp:access"], "ttl_minutes":15})
}

async fn setup(app: &axum::Router) -> Value {
    assert_eq!(
        post(
            app,
            "/api/v1/workspaces",
            Some(ADMIN_TOKEN),
            json!({"slug":"dpop","display_name":"DPoP"})
        )
        .await
        .0,
        201
    );
    assert_eq!(
        post(
            app,
            "/api/v1/workspaces/dpop/agents",
            Some(ADMIN_TOKEN),
            json!({"name":"runner"})
        )
        .await
        .0,
        201
    );
    let (status, key) = post(
        app,
        "/api/v1/workspaces/dpop/client-keys",
        Some(ADMIN_TOKEN),
        json!({
            "label":"Bound", "scopes":["mcp:access"], "max_session_ttl_minutes":15,
        }),
    )
    .await;
    assert_eq!(status, 201);
    assert_eq!(key["dpop_jkt"], agent_identity::jkt());
    key
}

async fn session(app: &axum::Router, key: &Value) -> Value {
    let (status, session) = post(
        app,
        "/test/session-issuer",
        key["client_key"].as_str(),
        exchange_body(),
    )
    .await;
    assert_eq!(status, 201);
    assert_eq!(session["token_type"], "DPoP");
    session
}

async fn raw(
    app: &axum::Router,
    method: &str,
    path: &str,
    authorization: Option<&str>,
    proof: Option<&str>,
    body: &str,
    extra_headers: &[(&str, &str)],
) -> Response {
    let mut request = Request::builder()
        .method(method)
        .uri(path)
        .header("host", "gateway.test")
        .header("content-type", "application/json");
    if let Some(authorization) = authorization {
        request = request.header("authorization", authorization);
    }
    if let Some(proof) = proof {
        request = request.header("dpop", proof);
    }
    for (name, value) in extra_headers {
        request = request.header(*name, *value);
    }
    app.clone()
        .oneshot(request.body(Body::from(body.to_owned())).unwrap())
        .await
        .unwrap()
}

async fn response_json(response: Response) -> Value {
    serde_json::from_slice(
        &axum::body::to_bytes(response.into_body(), 1 << 20)
            .await
            .unwrap(),
    )
    .unwrap()
}

async fn resource_nonce(
    app: &axum::Router,
    token: &str,
    method: &str,
    path: &str,
    body: &str,
) -> String {
    let target = format!("https://gateway.test{}", path.split('?').next().unwrap());
    let proof = agent_identity::proof(method, &target, Some(token), None);
    let response = raw(
        app,
        method,
        path,
        Some(&format!("DPoP {token}")),
        Some(&proof),
        body,
        &[],
    )
    .await;
    assert_eq!(response.status(), 401);
    assert_eq!(
        response.headers()["www-authenticate"],
        "DPoP error=\"use_dpop_nonce\""
    );
    assert_eq!(response.headers()["cache-control"], "no-store");
    let nonce = response.headers()["dpop-nonce"]
        .to_str()
        .unwrap()
        .to_owned();
    assert_eq!(response_json(response).await["error"], "use_dpop_nonce");
    nonce
}

#[tokio::test]
async fn bootstrap_requires_the_bound_key_and_an_unconsumed_nonce_proof() {
    let (app, _, _) = app().await;
    let key = setup(&app).await;
    let authorization = format!("Bearer {}", key["client_key"].as_str().unwrap());
    let body = exchange_body().to_string();
    assert_eq!(
        raw(
            &app,
            "POST",
            "/test/session-issuer",
            Some(&authorization),
            None,
            &body,
            &[]
        )
        .await
        .status(),
        401
    );
    let initial = agent_identity::proof(
        "POST",
        "https://gateway.test/test/session-issuer",
        None,
        None,
    );
    let challenge = raw(
        &app,
        "POST",
        "/test/session-issuer",
        Some(&authorization),
        Some(&initial),
        &body,
        &[],
    )
    .await;
    assert_eq!(challenge.status(), 400);
    assert_eq!(challenge.headers()["cache-control"], "no-store");
    let nonce = challenge.headers()["dpop-nonce"]
        .to_str()
        .unwrap()
        .to_owned();
    assert_eq!(response_json(challenge).await["error"], "use_dpop_nonce");
    let proof = agent_identity::proof(
        "POST",
        "https://gateway.test/test/session-issuer",
        None,
        Some(&nonce),
    );
    let created = raw(
        &app,
        "POST",
        "/test/session-issuer",
        Some(&authorization),
        Some(&proof),
        &body,
        &[],
    )
    .await;
    assert_eq!(created.status(), 201);
    let created = response_json(created).await;
    let token = created["session_token"].as_str().unwrap();
    let claims = agent_identity::token_service(agent_identity::AUDIENCE)
        .verify(token)
        .unwrap()
        .into_claims();
    assert_eq!(claims.cnf.jkt, agent_identity::jkt());
    assert_eq!(claims.client_id.to_string(), key["id"].as_str().unwrap());
    assert_eq!(
        claims.jti.to_string(),
        created["session_id"].as_str().unwrap()
    );
    assert_eq!(
        raw(
            &app,
            "POST",
            "/test/session-issuer",
            Some(&authorization),
            Some(&proof),
            &body,
            &[]
        )
        .await
        .status(),
        401
    );
    let fresh = agent_identity::proof(
        "POST",
        "https://gateway.test/test/session-issuer",
        None,
        Some(&nonce),
    );
    assert_eq!(
        raw(
            &app,
            "POST",
            "/test/session-issuer",
            Some(&authorization),
            Some(&fresh),
            &body,
            &[]
        )
        .await
        .status(),
        201
    );
}

#[tokio::test]
async fn resources_reject_bearer_and_atomically_consume_one_proof() {
    let (app, _, _) = app().await;
    let key = setup(&app).await;
    let session = session(&app, &key).await;
    let token = session["session_token"].as_str().unwrap();
    let body = r#"{"jsonrpc":"2.0","id":1,"method":"ping"}"#;
    let bearer = format!("Bearer {token}");
    let authorization = format!("DPoP {token}");
    assert_eq!(
        raw(&app, "POST", "/mcp", Some(&bearer), None, body, &[])
            .await
            .status(),
        401
    );
    assert_eq!(
        raw(&app, "POST", "/mcp", Some(&authorization), None, body, &[])
            .await
            .status(),
        401
    );
    let nonce = resource_nonce(&app, token, "POST", "/mcp", body).await;
    let proof = agent_identity::proof(
        "POST",
        "https://gateway.test/mcp",
        Some(token),
        Some(&nonce),
    );
    let (first, second) = tokio::join!(
        raw(
            &app,
            "POST",
            "/mcp",
            Some(&authorization),
            Some(&proof),
            body,
            &[]
        ),
        raw(
            &app,
            "POST",
            "/mcp",
            Some(&authorization),
            Some(&proof),
            body,
            &[]
        ),
    );
    let mut statuses = [first.status().as_u16(), second.status().as_u16()];
    statuses.sort();
    assert_eq!(statuses, [200, 401]);
    let fresh = agent_identity::proof(
        "POST",
        "https://gateway.test/mcp",
        Some(token),
        Some(&nonce),
    );
    assert_eq!(
        raw(
            &app,
            "POST",
            "/mcp",
            Some(&authorization),
            Some(&fresh),
            body,
            &[]
        )
        .await
        .status(),
        200
    );
}

#[tokio::test]
async fn signed_claims_cannot_change_the_persisted_grant() {
    let (app, _, _) = app().await;
    let key = setup(&app).await;
    let session = session(&app, &key).await;
    let claims = agent_identity::token_service(agent_identity::AUDIENCE)
        .verify(session["session_token"].as_str().unwrap())
        .unwrap()
        .into_claims();
    for field in [
        "sub",
        "workspace_id",
        "client_id",
        "run_id",
        "iat",
        "exp",
        "scope",
    ] {
        let mut changed = serde_json::to_value(&claims).unwrap();
        changed[field] = match field {
            "iat" => json!(claims.iat - 1),
            "exp" => json!(claims.exp - 1),
            "scope" => json!("mcp:access proxy:access"),
            "run_id" => json!("other-run"),
            _ => json!(uuid::Uuid::new_v4().to_string()),
        };
        if field == "iat" {
            changed["nbf"] = changed["iat"].clone();
        }
        let mut header = jsonwebtoken::Header::new(jsonwebtoken::Algorithm::RS256);
        header.typ = Some("at+jwt".to_owned());
        header.kid = Some("test-agent-key".to_owned());
        let key = jsonwebtoken::EncodingKey::from_rsa_pem(agent_identity::RSA_PRIVATE).unwrap();
        let forged = jsonwebtoken::encode(&header, &changed, &key).unwrap();
        let response = agent_identity::request(
            &app,
            "POST",
            "/mcp",
            Some(&forged),
            json!({"jsonrpc":"2.0","id":1,"method":"ping"}),
        )
        .await;
        assert_eq!(response.status(), 401, "grant field: {field}");
    }
}

#[tokio::test]
async fn key_binding_is_required_and_rejects_private_or_duplicate_json_members() {
    let (app, _, _) = app().await;
    setup(&app).await;
    let authorization = format!("Bearer {ADMIN_TOKEN}");
    let path = "/api/v1/workspaces/dpop/client-keys";
    let missing = json!({"label":"missing", "scopes":["mcp:access"], "max_session_ttl_minutes":15});
    assert_eq!(
        raw(
            &app,
            "POST",
            path,
            Some(&authorization),
            None,
            &missing.to_string(),
            &[]
        )
        .await
        .status(),
        400
    );
    let mut private = agent_identity::bound_key_body(missing);
    private["dpop_public_jwk"]["d"] = json!("private-material-canary");
    assert_eq!(
        raw(
            &app,
            "POST",
            path,
            Some(&authorization),
            None,
            &private.to_string(),
            &[]
        )
        .await
        .status(),
        400
    );
    let duplicate = format!(
        r#"{{"label":"duplicate","scopes":["mcp:access"],"max_session_ttl_minutes":15,"dpop_public_jwk":{},"dpop_public_jwk":{}}}"#,
        agent_identity::public_jwk(),
        agent_identity::public_jwk()
    );
    assert_eq!(
        raw(
            &app,
            "POST",
            path,
            Some(&authorization),
            None,
            &duplicate,
            &[]
        )
        .await
        .status(),
        400
    );
    let (_, listed) = get(&app, path, Some(ADMIN_TOKEN)).await;
    assert_eq!(listed.as_array().unwrap().len(), 1);
    assert_eq!(listed[0]["dpop_jkt"], agent_identity::jkt());
    assert!(listed[0].get("dpop_public_jwk").is_none());
}

#[tokio::test]
async fn proof_target_token_hash_and_duplicate_headers_fail_before_admission() {
    let (app, _, _) = app().await;
    let key = setup(&app).await;
    let session = session(&app, &key).await;
    let token = session["session_token"].as_str().unwrap();
    let authorization = format!("DPoP {token}");
    let body = r#"{"jsonrpc":"2.0","id":1,"method":"ping"}"#;
    let nonce = resource_nonce(&app, token, "POST", "/mcp", body).await;
    for (method, target, signed_token) in [
        ("GET", "https://gateway.test/mcp", token),
        ("POST", "https://other.test/mcp", token),
        ("POST", "https://gateway.test/other", token),
        ("POST", "https://gateway.test/mcp", "different-token"),
    ] {
        let proof = agent_identity::proof(method, target, Some(signed_token), Some(&nonce));
        assert_eq!(
            raw(
                &app,
                "POST",
                "/mcp",
                Some(&authorization),
                Some(&proof),
                body,
                &[]
            )
            .await
            .status(),
            401
        );
    }
    let proof = agent_identity::proof(
        "POST",
        "https://gateway.test/mcp",
        Some(token),
        Some(&nonce),
    );
    for headers in [
        vec![("dpop", proof.as_str())],
        vec![("authorization", authorization.as_str())],
        vec![("origin", "https://other.test")],
        vec![("host", "other.test")],
    ] {
        assert_eq!(
            raw(
                &app,
                "POST",
                "/mcp",
                Some(&authorization),
                Some(&proof),
                body,
                &headers
            )
            .await
            .status(),
            401
        );
    }
    // Rejected cryptographic/header attempts never consumed this valid proof.
    assert_eq!(
        raw(
            &app,
            "POST",
            "/mcp?mode=read",
            Some(&authorization),
            Some(&proof),
            body,
            &[
                ("forwarded", "host=other.test;proto=http"),
                ("x-forwarded-host", "other.test")
            ]
        )
        .await
        .status(),
        200
    );
}

#[tokio::test]
async fn revoked_key_and_database_failure_never_fall_back_to_a_valid_jwt_signature() {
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
    let key = setup(&app).await;
    let session = session(&app, &key).await;
    let token = session["session_token"].as_str().unwrap();
    assert_eq!(
        post(
            &app,
            &format!(
                "/api/v1/workspaces/dpop/client-keys/{}/revoke",
                key["id"].as_str().unwrap()
            ),
            Some(ADMIN_TOKEN),
            Value::Null
        )
        .await
        .0,
        204
    );
    assert_eq!(
        post(
            &app,
            "/mcp",
            Some(token),
            json!({"jsonrpc":"2.0","id":1,"method":"ping"})
        )
        .await
        .0,
        401
    );
    pool.close().await;
    assert_eq!(
        post(
            &app,
            "/mcp",
            Some(token),
            json!({"jsonrpc":"2.0","id":2,"method":"ping"})
        )
        .await
        .0,
        500
    );
}

#[tokio::test]
async fn one_sender_cannot_reuse_a_proof_identifier_across_sessions() {
    use base64::engine::general_purpose::URL_SAFE_NO_PAD;
    use sha2::{Digest, Sha256};
    let (app, _, _) = app().await;
    let key = setup(&app).await;
    let first = session(&app, &key).await;
    let second = session(&app, &key).await;
    let first = first["session_token"].as_str().unwrap();
    let second = second["session_token"].as_str().unwrap();
    let body = r#"{"jsonrpc":"2.0","id":1,"method":"ping"}"#;
    let first_nonce = resource_nonce(&app, first, "POST", "/mcp", body).await;
    let second_nonce = resource_nonce(&app, second, "POST", "/mcp", body).await;
    let identifier = uuid::Uuid::new_v4().to_string();
    for (token, nonce, expected) in [(first, first_nonce, 200), (second, second_nonce, 401)] {
        let proof = agent_identity::sign_proof(&json!({
            "htm":"POST", "htu":"https://gateway.test/mcp", "jti":identifier,
            "iat":OffsetDateTime::now_utc().unix_timestamp(), "nonce":nonce,
            "ath":URL_SAFE_NO_PAD.encode(Sha256::digest(token.as_bytes())),
        }));
        assert_eq!(
            raw(
                &app,
                "POST",
                "/mcp",
                Some(&format!("DPoP {token}")),
                Some(&proof),
                body,
                &[]
            )
            .await
            .status(),
            expected
        );
    }
    assert_eq!(
        post(
            &app,
            "/mcp",
            Some(second),
            serde_json::from_str(body).unwrap()
        )
        .await
        .0,
        200
    );
}

#[tokio::test]
async fn a_valid_proof_from_another_sender_cannot_exchange_or_use_the_bound_key() {
    use base64::engine::general_purpose::URL_SAFE_NO_PAD;
    use sha2::{Digest, Sha256};
    let other_jwk: Value =
        serde_json::from_str(include_str!("../fixtures/other-agent-public.jwk")).unwrap();
    let other_key = jsonwebtoken::EncodingKey::from_ec_pem(include_bytes!(
        "../fixtures/other-agent-private.pem"
    ))
    .unwrap();
    let (app, _, _) = app().await;
    let key = setup(&app).await;
    let issued = session(&app, &key).await;
    let token = issued["session_token"].as_str().unwrap();
    for (path, authorization, mut claims, body) in [
        (
            "/test/session-issuer",
            format!("Bearer {}", key["client_key"].as_str().unwrap()),
            json!({}),
            exchange_body().to_string(),
        ),
        (
            "/mcp",
            format!("DPoP {token}"),
            json!({"ath":URL_SAFE_NO_PAD.encode(Sha256::digest(token.as_bytes()))}),
            r#"{"jsonrpc":"2.0","id":1,"method":"ping"}"#.to_owned(),
        ),
    ] {
        claims["htm"] = json!("POST");
        claims["htu"] = json!(format!("https://gateway.test{path}"));
        claims["iat"] = json!(OffsetDateTime::now_utc().unix_timestamp());
        claims["jti"] = json!(uuid::Uuid::new_v4().to_string());
        let header = json!({"alg":"ES256","typ":"dpop+jwt","jwk":other_jwk});
        let input = format!(
            "{}.{}",
            URL_SAFE_NO_PAD.encode(header.to_string()),
            URL_SAFE_NO_PAD.encode(claims.to_string())
        );
        let signature = jsonwebtoken::crypto::sign(
            input.as_bytes(),
            &other_key,
            jsonwebtoken::Algorithm::ES256,
        )
        .unwrap();
        let proof = format!("{input}.{signature}");
        let response = raw(
            &app,
            "POST",
            path,
            Some(&authorization),
            Some(&proof),
            &body,
            &[],
        )
        .await;
        assert_eq!(response.status(), 401);
        assert!(response.headers().get("dpop-nonce").is_none());
    }
}

#[tokio::test]
async fn existing_sse_revalidates_the_grant_without_reconsuming_the_admission_proof() {
    let (app, store, plugins) = app().await;
    let key = setup(&app).await;
    let issued = session(&app, &key).await;
    let token = issued["session_token"].as_str().unwrap();
    let workspace = store.get_workspace_by_slug("dpop").await.unwrap();
    let response = agent_identity::request(&app, "GET", "/mcp", Some(token), Value::Null).await;
    assert_eq!(response.status(), 200);
    let mut stream = response.into_body().into_data_stream();
    for _ in 0..2 {
        plugins.notify_workspace_catalog_changed(workspace.id);
        assert!(
            tokio::time::timeout(Duration::from_millis(100), stream.next())
                .await
                .is_err(),
            "an admitted stream must stay open when its grant remains valid"
        );
    }
    store
        .revoke_session(issued["session_id"].as_str().unwrap().parse().unwrap())
        .await
        .unwrap();
    plugins.notify_workspace_catalog_changed(workspace.id);
    assert!(
        tokio::time::timeout(Duration::from_secs(2), stream.next())
            .await
            .unwrap()
            .is_none()
    );
    assert_eq!(
        post(
            &app,
            "/mcp",
            Some(token),
            json!({"jsonrpc":"2.0","id":1,"method":"ping"})
        )
        .await
        .0,
        401
    );
}

#[tokio::test]
async fn host_and_authority_are_validated_before_using_a_fixed_external_target() {
    let (app, _, _) = app().await;
    let key = setup(&app).await;
    let issued = session(&app, &key).await;
    let token = issued["session_token"].as_str().unwrap();
    let body = r#"{"jsonrpc":"2.0","id":1,"method":"ping"}"#;
    let nonce = resource_nonce(&app, token, "POST", "/mcp", body).await;
    let proof = agent_identity::proof(
        "POST",
        "https://gateway.test/mcp",
        Some(token),
        Some(&nonce),
    );
    for (version, uri, host, expected) in [
        (axum::http::Version::HTTP_11, "/mcp", None, 401),
        (
            axum::http::Version::HTTP_11,
            "/mcp",
            Some("other.test"),
            401,
        ),
        (
            axum::http::Version::HTTP_11,
            "https://gateway.test/mcp",
            Some("gateway.test"),
            401,
        ),
        (
            axum::http::Version::HTTP_2,
            "https://other.test/mcp",
            Some("gateway.test"),
            401,
        ),
        (
            axum::http::Version::HTTP_2,
            "https://gateway.test/mcp",
            Some("other.test"),
            401,
        ),
        (
            axum::http::Version::HTTP_2,
            "https://gateway.test/mcp?ignored=yes",
            None,
            200,
        ),
    ] {
        let mut request = Request::builder()
            .method("POST")
            .uri(uri)
            .version(version)
            .header("authorization", format!("DPoP {token}"))
            .header("dpop", &proof)
            .header("content-type", "application/json");
        if let Some(host) = host {
            request = request.header("host", host);
        }
        let response = app
            .clone()
            .oneshot(request.body(Body::from(body)).unwrap())
            .await
            .unwrap();
        assert_eq!(
            response.status(),
            expected,
            "version={version:?}, uri={uri}, host={host:?}"
        );
    }
}

#[tokio::test]
async fn bootstrap_rejects_unbounded_or_whitespace_credentials_before_database_access() {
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
    pool.close().await;
    let body = exchange_body().to_string();
    let proof = agent_identity::proof(
        "POST",
        "https://gateway.test/test/session-issuer",
        None,
        None,
    );
    for token in [
        "x".repeat(4097),
        "token with-space".to_owned(),
        "token\twith-tab".to_owned(),
        " leading-space".to_owned(),
        "trailing-space ".to_owned(),
    ] {
        let response = raw(
            &app,
            "POST",
            "/test/session-issuer",
            Some(&format!("Bearer {token}")),
            Some(&proof),
            &body,
            &[],
        )
        .await;
        assert_eq!(
            response.status(),
            401,
            "invalid bearer must fail before closed DB lookup"
        );
    }
    // The maximum accepted syntax still reaches the closed database. This
    // distinguishes the parser boundary from an unrelated earlier rejection.
    for token in ["x".repeat(4096), "vwk_valid-syntax".to_owned()] {
        let response = raw(
            &app,
            "POST",
            "/test/session-issuer",
            Some(&format!("Bearer {token}")),
            Some(&proof),
            &body,
            &[],
        )
        .await;
        assert_eq!(response.status(), 500);
    }
}
