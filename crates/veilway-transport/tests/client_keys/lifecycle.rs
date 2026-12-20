use super::*;

async fn workspace_with_agent(app: &axum::Router, slug: &str) -> String {
    assert_eq!(
        post(
            app,
            "/api/v1/workspaces",
            Some(ADMIN_SESSION),
            json!({"slug":slug,"display_name":slug})
        )
        .await
        .0,
        201
    );
    let (status, agent) = post(
        app,
        &format!("/api/v1/workspaces/{slug}/agents"),
        Some(ADMIN_SESSION),
        json!({"name":"runner"}),
    )
    .await;
    assert_eq!(status, 201);
    agent["id"].as_str().unwrap().to_owned()
}

#[tokio::test]
async fn key_list_is_workspace_scoped_metadata_and_requires_admin() {
    let (app, _) = app().await;
    let agent = workspace_with_agent(&app, "keys").await;
    workspace_with_agent(&app, "other").await;
    let path = "/api/v1/workspaces/keys/client-keys";
    let (status, key) = post(
        &app,
        path,
        Some(ADMIN_SESSION),
        json!({"scopes":["mcp:access"],"max_session_ttl_minutes":30,"label":"CI runner","agent_id":agent}),
    )
    .await;
    assert_eq!(status, 201);
    assert_eq!(get(&app, path, None).await.0, 401);
    assert_eq!(get(&app, path, key["client_key"].as_str()).await.0, 401);
    let (status, listed) = get(&app, path, Some(ADMIN_SESSION)).await;
    assert_eq!(status, 200);
    assert_eq!(listed.as_array().unwrap().len(), 1);
    assert_eq!(listed[0]["id"], key["id"]);
    assert_eq!(listed[0]["label"], "CI runner");
    assert_eq!(listed[0]["agent_id"], agent);
    assert!(listed[0]["created_at"].is_string());
    assert!(listed[0]["revoked_at"].is_null());
    assert!(listed[0]["last_used_at"].is_null());
    assert!(listed[0].get("key_hash").is_none());
    assert!(listed[0].get("client_key").is_none());
    assert!(
        !listed
            .to_string()
            .contains(key["client_key"].as_str().unwrap())
    );
    assert_eq!(
        get(
            &app,
            "/api/v1/workspaces/other/client-keys",
            Some(ADMIN_SESSION)
        )
        .await
        .1,
        json!([])
    );
}

async fn exchange(app: &axum::Router, key: &Value, slug: &str) -> (u16, Value) {
    post(
        app,
        "/test/session-issuer",
        key["client_key"].as_str(),
        json!({"audience":"https://gateway.test","scopes":["mcp:access"],"workspace_slug":slug,"agent_name":"runner","ttl_minutes":15}),
    )
    .await
}

async fn session_status(app: &axum::Router, session: &Value) -> u16 {
    post(
        app,
        "/mcp",
        session["session_token"].as_str(),
        json!({"jsonrpc":"2.0","id":1,"method":"ping"}),
    )
    .await
    .0
}

#[tokio::test]
async fn rotating_a_key_revokes_its_sessions_and_preserves_other_keys() {
    let (app, _) = client_key_app().await;
    let agent = workspace_with_agent(&app, "rotate").await;
    let path = "/api/v1/workspaces/rotate/client-keys";
    let (_, old) = post(
        &app,
        path,
        Some(ADMIN_SESSION),
        json!({"scopes":["mcp:access"],"max_session_ttl_minutes":30,"label":"bound key","agent_id":agent}),
    )
    .await;
    let (_, other) = post(
        &app,
        path,
        Some(ADMIN_SESSION),
        json!({"scopes":["mcp:access"],"max_session_ttl_minutes":30,"label":"independent"}),
    )
    .await;
    let (status, old_session) = exchange(&app, &old, "rotate").await;
    assert_eq!(status, 201);
    let (_, other_session) = exchange(&app, &other, "rotate").await;
    assert_eq!(session_status(&app, &old_session).await, 200);
    let url = format!("{path}/{}/rotate", old["id"].as_str().unwrap());
    let (status, new) = post(&app, &url, Some(ADMIN_SESSION), json!({})).await;
    assert_eq!(status, 201, "{new}");
    assert_ne!(new["id"], old["id"]);
    assert_ne!(new["client_key"], old["client_key"]);
    assert_eq!(new["label"], "bound key");
    assert_eq!(exchange(&app, &old, "rotate").await.0, 401);
    assert_eq!(session_status(&app, &old_session).await, 401);
    assert_eq!(session_status(&app, &other_session).await, 200);
    assert_eq!(exchange(&app, &new, "rotate").await.0, 201);
    assert_eq!(
        post(&app, &url, Some(ADMIN_SESSION), json!({})).await.0,
        400
    );
    let (_, listed) = get(&app, path, Some(ADMIN_SESSION)).await;
    assert_eq!(listed.as_array().unwrap().len(), 3);
    let old_meta = listed
        .as_array()
        .unwrap()
        .iter()
        .find(|k| k["id"] == old["id"])
        .unwrap();
    let new_meta = listed
        .as_array()
        .unwrap()
        .iter()
        .find(|k| k["id"] == new["id"])
        .unwrap();
    assert!(old_meta["revoked_at"].is_string());
    assert!(old_meta["last_used_at"].is_string());
    assert_eq!(new_meta["agent_id"], agent);
    assert!(new_meta["revoked_at"].is_null());
}

#[tokio::test]
async fn revoke_is_scoped_idempotent_and_does_not_revoke_a_replacement() {
    let (app, _) = client_key_app().await;
    workspace_with_agent(&app, "revoke").await;
    workspace_with_agent(&app, "outsider").await;
    let path = "/api/v1/workspaces/revoke/client-keys";
    let (_, key) = post(
        &app,
        path,
        Some(ADMIN_SESSION),
        json!({"scopes":["mcp:access"],"max_session_ttl_minutes":30,"label":"runner"}),
    )
    .await;
    let (_, session) = exchange(&app, &key, "revoke").await;
    let id = key["id"].as_str().unwrap();
    let revoke = format!("{path}/{id}/revoke");
    assert_eq!(post(&app, &revoke, None, json!({})).await.0, 401);
    assert_eq!(
        post(
            &app,
            &format!("/api/v1/workspaces/outsider/client-keys/{id}/revoke"),
            Some(ADMIN_SESSION),
            json!({})
        )
        .await
        .0,
        404
    );
    assert_eq!(
        post(
            &app,
            &format!("/api/v1/workspaces/outsider/client-keys/{id}/rotate"),
            Some(ADMIN_SESSION),
            json!({})
        )
        .await
        .0,
        404
    );
    assert_eq!(session_status(&app, &session).await, 200);
    let (_, new) = post(
        &app,
        &format!("{path}/{id}/rotate"),
        Some(ADMIN_SESSION),
        json!({}),
    )
    .await;
    let (_, new_session) = exchange(&app, &new, "revoke").await;
    let (_, before) = get(&app, path, Some(ADMIN_SESSION)).await;
    for _ in 0..2 {
        assert_eq!(
            post(&app, &revoke, Some(ADMIN_SESSION), json!({})).await.0,
            204
        );
    }
    let (_, after) = get(&app, path, Some(ADMIN_SESSION)).await;
    assert_eq!(before, after, "idempotent revoke must preserve timestamps");
    assert_eq!(session_status(&app, &session).await, 401);
    assert_eq!(session_status(&app, &new_session).await, 200);
    let revoke_new = format!("{path}/{}/revoke", new["id"].as_str().unwrap());
    assert_eq!(
        post(&app, &revoke_new, Some(ADMIN_SESSION), json!({}))
            .await
            .0,
        204
    );
    assert_eq!(session_status(&app, &new_session).await, 401);
    assert_eq!(exchange(&app, &new, "revoke").await.0, 401);
}

#[tokio::test]
async fn key_creation_rejects_foreign_agent_and_invalid_labels_without_side_effects() {
    let (app, _) = app().await;
    workspace_with_agent(&app, "scope").await;
    let foreign = workspace_with_agent(&app, "foreign").await;
    let path = "/api/v1/workspaces/scope/client-keys";
    let (status, error) = post(
        &app,
        path,
        Some(ADMIN_SESSION),
        json!({"scopes":["mcp:access"],"max_session_ttl_minutes":30,"label":"cross scope","agent_id":foreign}),
    )
    .await;
    assert_eq!(status, 403, "{error}");
    for label in [
        "".to_string(),
        "   ".to_string(),
        "line\nbreak".to_string(),
        "x".repeat(129),
    ] {
        assert_eq!(
            post(
                &app,
                path,
                Some(ADMIN_SESSION),
                json!({"scopes":["mcp:access"],"max_session_ttl_minutes":30,"label":label})
            )
            .await
            .0,
            400
        );
    }
    assert_eq!(get(&app, path, Some(ADMIN_SESSION)).await.1, json!([]));
}

#[tokio::test]
async fn credential_and_admin_responses_are_not_cacheable() {
    let (app, _) = app().await;
    workspace_with_agent(&app, "cache").await;
    for (path, token, body) in [
        (
            "/api/v1/workspaces/cache/client-keys",
            Some(ADMIN_SESSION),
            json!({"scopes":["mcp:access"],"max_session_ttl_minutes":30,"label":"cache"}),
        ),
        (
            "/api/v1/workspaces/cache/client-keys",
            None,
            json!({"scopes":["mcp:access"],"max_session_ttl_minutes":30,"label":"denied"}),
        ),
    ] {
        let response = agent_identity::request(
            &app,
            "POST",
            path,
            token,
            agent_identity::bound_key_body(body),
        )
        .await;
        assert_eq!(
            response.status().as_u16(),
            if token.is_some() { 201 } else { 401 }
        );
        assert_eq!(
            response
                .headers()
                .get("cache-control")
                .and_then(|h| h.to_str().ok()),
            Some("no-store")
        );
    }
}
