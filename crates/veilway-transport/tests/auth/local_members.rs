use super::*;
use axum::{body::Body, http::Request};
use russh::keys::ssh_key::rand_core::UnwrapErr;
async fn call(
    app: &axum::Router,
    method: &str,
    path: &str,
    body: Value,
    cookie: Option<&str>,
    csrf: Option<&str>,
) -> (u16, Value, Option<String>) {
    let mut req = Request::builder()
        .method(method)
        .uri(path)
        .header("host", "127.0.0.1:8088")
        .header("origin", "http://127.0.0.1:8088")
        .header("content-type", "application/json");
    if let Some(v) = cookie {
        req = req.header("cookie", v);
    }
    if let Some(v) = csrf {
        req = req.header("x-csrf-token", v);
    }
    let res = app
        .clone()
        .oneshot(req.body(Body::from(body.to_string())).unwrap())
        .await
        .unwrap();
    let code = res.status().as_u16();
    let cookie = res
        .headers()
        .get("set-cookie")
        .map(|v| v.to_str().unwrap().split(';').next().unwrap().to_string());
    let bytes = axum::body::to_bytes(res.into_body(), 1_000_000)
        .await
        .unwrap();
    (
        code,
        serde_json::from_slice(&bytes).unwrap_or(Value::Null),
        cookie,
    )
}

/// Issue a fresh join code with the requested role through the owner's API.
async fn join_code_for(
    app: &axum::Router,
    slug: &str,
    cookie: &str,
    csrf: &str,
    role: &str,
) -> String {
    let (status, settings, _) = call(
        app,
        "GET",
        &format!("/api/v1/workspaces/{slug}/join-settings"),
        Value::Null,
        Some(cookie),
        None,
    )
    .await;
    assert_eq!(status, 200, "join settings unavailable");
    let (status, _, _) = call(
        app,
        "PUT",
        &format!("/api/v1/workspaces/{slug}/join-settings"),
        json!({
            "require_approval": false,
            "discoverable": false,
            "member_limit": 0,
            "link_ttl_seconds": 604800,
            "invite_role": role,
            "version": settings["version"],
        }),
        Some(cookie),
        Some(csrf),
    )
    .await;
    assert_eq!(status, 200, "join settings rejected");
    let (status, rotated, _) = call(
        app,
        "POST",
        &format!("/api/v1/workspaces/{slug}/invite-code"),
        Value::Null,
        Some(cookie),
        Some(csrf),
    )
    .await;
    assert_eq!(status, 200, "invite code rotation failed");
    rotated["invite_code"].as_str().unwrap().to_string()
}

#[tokio::test]
async fn joining_routes_are_routed_for_signed_in_accounts() {
    let auth =
        veilway_transport::admin_auth::AdminAuth::local("http://127.0.0.1:8088", true).unwrap();
    let (app, _) = app_with_auth(None, auth).await;
    let (_, _, cookie) = call(
        &app,
        "POST",
        "/api/v1/auth/setup",
        json!({"username":"owner","display_name":"Owner","password":"Public-fixture-password-42"}),
        None,
        None,
    )
    .await;
    let cookie = cookie.unwrap();
    let (_, session, _) = call(
        &app,
        "GET",
        "/api/v1/auth/session",
        Value::Null,
        Some(&cookie),
        None,
    )
    .await;
    let csrf = session["csrf_token"].as_str().unwrap();

    let (status, discovery, _) = call(
        &app,
        "GET",
        "/api/v1/workspace-discovery",
        Value::Null,
        Some(&cookie),
        None,
    )
    .await;
    assert_eq!(status, 200);
    assert!(discovery.as_array().is_some());

    let (status, _, _) = call(
        &app,
        "POST",
        "/api/v1/workspaces",
        json!({"slug":"alpha","display_name":"Alpha"}),
        Some(&cookie),
        Some(csrf),
    )
    .await;
    assert_eq!(status, 201);
    let (status, settings, _) = call(
        &app,
        "GET",
        "/api/v1/workspaces/alpha/join-settings",
        Value::Null,
        Some(&cookie),
        None,
    )
    .await;
    assert_eq!(status, 200);
    assert!(settings["invite_code"].is_null());
    let (status, rotated, _) = call(
        &app,
        "POST",
        "/api/v1/workspaces/alpha/invite-code",
        Value::Null,
        Some(&cookie),
        Some(csrf),
    )
    .await;
    assert_eq!(status, 200);
    assert_eq!(rotated["invite_code"].as_str().unwrap().len(), 16);

    // A missing workspace is a domain 404 with a JSON error body, not an
    // unmatched route (which would return plain text and hide the cause).
    let (status, body, _) = call(
        &app,
        "POST",
        "/api/v1/workspaces/missing/join",
        json!({}),
        Some(&cookie),
        Some(csrf),
    )
    .await;
    assert_eq!(status, 404);
    assert!(body["error"]["message"].is_string());
}

#[tokio::test]
async fn discoverable_workspaces_are_searchable_and_joinable_by_another_account() {
    let auth =
        veilway_transport::admin_auth::AdminAuth::local("http://127.0.0.1:8088", true).unwrap();
    let (app, _) = app_with_auth(None, auth).await;
    let (_, _, owner_cookie) = call(
        &app,
        "POST",
        "/api/v1/auth/setup",
        json!({"username":"owner","display_name":"Owner","password":"Public-fixture-password-42"}),
        None,
        None,
    )
    .await;
    let owner_cookie = owner_cookie.unwrap();
    let (_, owner_session, _) = call(
        &app,
        "GET",
        "/api/v1/auth/session",
        Value::Null,
        Some(&owner_cookie),
        None,
    )
    .await;
    let owner_csrf = owner_session["csrf_token"].as_str().unwrap();

    let (status, workspace, _) = call(
        &app,
        "POST",
        "/api/v1/workspaces",
        json!({"slug":"discoverable-demo","display_name":"Discoverable Demo"}),
        Some(&owner_cookie),
        Some(owner_csrf),
    )
    .await;
    assert_eq!(status, 201);
    let workspace_id = workspace["id"].as_str().unwrap().to_string();
    let (status, profile, _) = call(
        &app,
        "GET",
        "/api/v1/workspaces/discoverable-demo/profile",
        Value::Null,
        Some(&owner_cookie),
        None,
    )
    .await;
    assert_eq!(status, 200);
    assert_eq!(profile["description"], "");
    let (status, profile, _) = call(
        &app,
        "PUT",
        "/api/v1/workspaces/discoverable-demo/profile",
        json!({"display_name":"Discoverable Demo","description":"finance shared space"}),
        Some(&owner_cookie),
        Some(owner_csrf),
    )
    .await;
    assert_eq!(status, 200);
    assert_eq!(profile["description"], "finance shared space");
    let (_, members, _) = call(
        &app,
        "GET",
        "/api/v1/workspaces/discoverable-demo/members",
        Value::Null,
        Some(&owner_cookie),
        None,
    )
    .await;
    assert!(members[0]["created_at"].is_number());
    let (_, settings, _) = call(
        &app,
        "GET",
        "/api/v1/workspaces/discoverable-demo/join-settings",
        Value::Null,
        Some(&owner_cookie),
        None,
    )
    .await;
    let (status, _, _) = call(
        &app,
        "PUT",
        "/api/v1/workspaces/discoverable-demo/join-settings",
        json!({
            "require_approval": false,
            "discoverable": true,
            "member_limit": 0,
            "link_ttl_seconds": 604800,
            "invite_role": "member",
            "version": settings["version"],
        }),
        Some(&owner_cookie),
        Some(owner_csrf),
    )
    .await;
    assert_eq!(status, 200);

    let (status, _, _) = call(
        &app,
        "POST",
        "/api/v1/users",
        json!({"username":"seeker","display_name":"Seeker","password":"Public-fixture-password-45"}),
        Some(&owner_cookie),
        Some(owner_csrf),
    )
    .await;
    assert_eq!(status, 201);
    let (status, _, seeker_cookie) = call(
        &app,
        "POST",
        "/api/v1/auth/sign-in",
        json!({"username":"seeker","password":"Public-fixture-password-45"}),
        None,
        None,
    )
    .await;
    assert_eq!(status, 200);
    let seeker_cookie = seeker_cookie.unwrap();
    let (_, seeker_session, _) = call(
        &app,
        "GET",
        "/api/v1/auth/session",
        Value::Null,
        Some(&seeker_cookie),
        None,
    )
    .await;
    let seeker_csrf = seeker_session["csrf_token"].as_str().unwrap();

    let (status, found, _) = call(
        &app,
        "GET",
        "/api/v1/workspace-discovery?q=discoverable",
        Value::Null,
        Some(&seeker_cookie),
        None,
    )
    .await;
    assert_eq!(status, 200);
    let found = found.as_array().unwrap();
    assert_eq!(found.len(), 1);
    assert_eq!(found[0]["slug"], "discoverable-demo");
    assert_eq!(found[0]["joined"], false);
    assert_eq!(found[0]["requested"], false);
    assert_eq!(found[0]["description"], "finance shared space");

    // The description is searchable too.
    let (_, by_description, _) = call(
        &app,
        "GET",
        "/api/v1/workspace-discovery?q=finance",
        Value::Null,
        Some(&seeker_cookie),
        None,
    )
    .await;
    assert_eq!(by_description.as_array().unwrap().len(), 1);

    let (status, by_id, _) = call(
        &app,
        "GET",
        &format!("/api/v1/workspace-discovery?q={workspace_id}"),
        Value::Null,
        Some(&seeker_cookie),
        None,
    )
    .await;
    assert_eq!(status, 200);
    assert_eq!(by_id.as_array().unwrap().len(), 1);

    let (_, miss, _) = call(
        &app,
        "GET",
        "/api/v1/workspace-discovery?q=unrelated",
        Value::Null,
        Some(&seeker_cookie),
        None,
    )
    .await;
    assert!(miss.as_array().unwrap().is_empty());

    let (status, joined, _) = call(
        &app,
        "POST",
        "/api/v1/workspaces/discoverable-demo/join",
        json!({}),
        Some(&seeker_cookie),
        Some(seeker_csrf),
    )
    .await;
    assert_eq!(status, 200);
    assert_eq!(joined["status"], "member");

    let (_, after, _) = call(
        &app,
        "GET",
        "/api/v1/workspace-discovery?q=discoverable",
        Value::Null,
        Some(&seeker_cookie),
        None,
    )
    .await;
    assert_eq!(after.as_array().unwrap()[0]["joined"], true);

    // The owner also sees the discoverable workspace, marked as joined.
    let (_, own, _) = call(
        &app,
        "GET",
        "/api/v1/workspace-discovery?q=discoverable",
        Value::Null,
        Some(&owner_cookie),
        None,
    )
    .await;
    assert_eq!(own.as_array().unwrap()[0]["joined"], true);
}

#[tokio::test]
async fn execution_content_has_separate_role_checks_and_policy_mutations_require_csrf() {
    use veilway_domain::*;
    let auth =
        veilway_transport::admin_auth::AdminAuth::local("http://127.0.0.1:8088", true).unwrap();
    let (app, store) = app_with_auth(None, auth).await;
    let (_, _, cookie) = call(
        &app,
        "POST",
        "/api/v1/auth/setup",
        json!({"username":"owner","display_name":"Owner","password":"Public-fixture-password-42"}),
        None,
        None,
    )
    .await;
    let cookie = cookie.unwrap();
    let (_, session, _) = call(
        &app,
        "GET",
        "/api/v1/auth/session",
        Value::Null,
        Some(&cookie),
        None,
    )
    .await;
    let csrf = session["csrf_token"].as_str().unwrap();
    assert_eq!(
        call(
            &app,
            "POST",
            "/api/v1/workspaces",
            json!({"slug":"execution","display_name":"Execution"}),
            Some(&cookie),
            Some(csrf)
        )
        .await
        .0,
        201
    );
    let ws = store.get_workspace_by_slug("execution").await.unwrap();
    let event = AuditEvent {
        id: InvocationId::new(),
        workspace_id: ws.id,
        agent_id: AgentId::new(),
        session_id: SessionId::new(),
        context: None,
        run_id: None,
        mcp_request_id: Some("req-1".into()),
        tool_name: "applications.invoke".into(),
        contract_version: Some(1),
        capability_id: None,
        normalized_input_hash: "fixture".into(),
        decision_allow: true,
        status: AuditStatus::Success,
        error_code: None,
        latency_ms: 2,
        bytes_in: 8,
        bytes_out: 12,
        connector_ref: None,
        implementation: None,
        occurred_at: OffsetDateTime::now_utc(),
    };
    store.record(event.clone()).await.unwrap();
    let path = format!(
        "/api/v1/workspaces/execution/audit-events/{}/content",
        event.id
    );
    assert_eq!(
        call(&app, "GET", &path, Value::Null, None, None).await.0,
        401
    );
    let (code, result, _) = call(&app, "GET", &path, Value::Null, Some(&cookie), None).await;
    assert_eq!(code, 200);
    assert!(result["content"].is_null());
    let (_, list, _) = call(
        &app,
        "GET",
        "/api/v1/workspaces/execution/audit-events",
        Value::Null,
        Some(&cookie),
        None,
    )
    .await;
    assert!(list.to_string().contains(&event.id.to_string()));
    let join_code = join_code_for(&app, "execution", &cookie, csrf, "member").await;
    let (_,_,viewer)=call(&app,"POST","/api/v1/auth/register",json!({"join_code":join_code,"username":"member","display_name":"Viewer","password":"Public-fixture-password-43"}),None,None).await;
    let viewer = viewer.unwrap();
    assert_eq!(
        call(&app, "GET", &path, Value::Null, Some(&viewer), None)
            .await
            .0,
        403
    );
    let policy_path = "/api/v1/workspaces/execution/execution-log-policy";
    let (code, mut policy, _) =
        call(&app, "GET", policy_path, Value::Null, Some(&viewer), None).await;
    assert_eq!(code, 200);
    policy["minimum_role"] = json!("member");
    assert_eq!(
        call(
            &app,
            "PUT",
            policy_path,
            policy.clone(),
            Some(&cookie),
            None
        )
        .await
        .0,
        403
    );
    assert_eq!(
        call(
            &app,
            "PUT",
            policy_path,
            policy.clone(),
            Some(&cookie),
            Some(csrf)
        )
        .await
        .0,
        200
    );
    assert_eq!(
        call(&app, "GET", &path, Value::Null, Some(&viewer), None)
            .await
            .0,
        200
    );
    policy["retention_days"] = json!(0);
    assert_eq!(
        call(&app, "PUT", policy_path, policy, Some(&cookie), Some(csrf))
            .await
            .0,
        400
    );
}
#[tokio::test]
async fn independent_local_accounts_share_only_the_invited_workspace_and_viewer_cannot_mutate() {
    let auth =
        veilway_transport::admin_auth::AdminAuth::local("http://127.0.0.1:8088", true).unwrap();
    let (app, _) = app_with_auth(None, auth).await;
    let (code, _, cookie) = call(
        &app,
        "POST",
        "/api/v1/auth/setup",
        json!({"username":"owner","display_name":"Owner","password":"Public-fixture-password-42"}),
        None,
        None,
    )
    .await;
    assert_eq!(code, 201);
    let cookie = cookie.unwrap();
    let (_, s, _) = call(
        &app,
        "GET",
        "/api/v1/auth/session",
        Value::Null,
        Some(&cookie),
        None,
    )
    .await;
    assert_eq!(s["mode"], "local");
    let csrf = s["csrf_token"].as_str().unwrap();
    assert_eq!(
        call(
            &app,
            "POST",
            "/api/v1/workspaces",
            json!({"slug":"alpha","display_name":"Shared alpha"}),
            Some(&cookie),
            None
        )
        .await
        .0,
        403
    );
    for slug in ["alpha", "beta"] {
        assert_eq!(
            call(
                &app,
                "POST",
                "/api/v1/workspaces",
                json!({"slug":slug,"display_name":slug}),
                Some(&cookie),
                Some(csrf)
            )
            .await
            .0,
            201
        );
    }
    let join_code = join_code_for(&app, "alpha", &cookie, csrf, "member").await;
    let (code,_,viewer_cookie)=call(&app,"POST","/api/v1/auth/register",json!({"join_code":join_code,"username":"member","display_name":"Viewer","password":"Public-fixture-password-43"}),None,None).await;
    assert_eq!(code, 201);
    let viewer_cookie = viewer_cookie.unwrap();
    let (_, s, _) = call(
        &app,
        "GET",
        "/api/v1/auth/session",
        Value::Null,
        Some(&viewer_cookie),
        None,
    )
    .await;
    let vc = s["csrf_token"].as_str().unwrap();
    let (code, list, _) = call(
        &app,
        "GET",
        "/api/v1/workspaces",
        Value::Null,
        Some(&viewer_cookie),
        None,
    )
    .await;
    assert_eq!(code, 200);
    assert_eq!(list.as_array().unwrap().len(), 2);
    let shared = list
        .as_array()
        .unwrap()
        .iter()
        .find(|scope| scope["slug"] == "alpha")
        .unwrap();
    assert_eq!(shared["role"], "member");
    assert!(list.as_array().unwrap().iter().any(|scope| {
        scope["slug"].as_str().unwrap().starts_with("ws-") && scope["role"] == "owner"
    }));
    assert_eq!(
        call(
            &app,
            "GET",
            "/api/v1/workspaces/beta/applications",
            Value::Null,
            Some(&viewer_cookie),
            None
        )
        .await
        .0,
        403
    );
    assert_eq!(
        call(
            &app,
            "POST",
            "/api/v1/workspaces/alpha/application-groups",
            json!({"name": "forbidden"}),
            Some(&viewer_cookie),
            Some(vc)
        )
        .await
        .0,
        403
    );
    assert_eq!(
        call(
            &app,
            "POST",
            "/api/v1/workspaces/alpha/invite-code",
            Value::Null,
            Some(&viewer_cookie),
            Some(vc)
        )
        .await
        .0,
        403
    );
    assert_eq!(
        call(
            &app,
            "GET",
            "/api/v1/workspaces/alpha/join-settings",
            Value::Null,
            Some(&viewer_cookie),
            None
        )
        .await
        .0,
        403
    );
    assert_eq!(call(&app,"POST","/api/v1/auth/setup",json!({"username":"other","display_name":"Other","password":"Public-fixture-password-44"}),None,None).await.0,409);
    let req = Request::builder()
        .method("GET")
        .uri("/api/v1/workspaces")
        .header("host", "127.0.0.1:8088")
        .header("origin", "http://127.0.0.1:8088")
        .header("authorization", "Bearer legacy-static-admin-token");
    let res = app
        .clone()
        .oneshot(req.body(Body::empty()).unwrap())
        .await
        .unwrap();
    assert_eq!(res.status().as_u16(), 401);
    assert_eq!(
        call(
            &app,
            "POST",
            "/api/v1/auth/logout",
            Value::Null,
            Some(&viewer_cookie),
            Some(vc)
        )
        .await
        .0,
        204
    );
    assert_eq!(
        call(
            &app,
            "GET",
            "/api/v1/workspaces",
            Value::Null,
            Some(&viewer_cookie),
            None
        )
        .await
        .0,
        401
    );
    assert_eq!(
        call(
            &app,
            "POST",
            "/api/v1/auth/sign-in",
            json!({"username":"member","password":"wrong-password"}),
            None,
            None
        )
        .await
        .0,
        401
    );
    let (code, _, re_cookie) = call(
        &app,
        "POST",
        "/api/v1/auth/sign-in",
        json!({"username":"member","password":"Public-fixture-password-43"}),
        None,
        None,
    )
    .await;
    assert_eq!(code, 200);
    let re_cookie = re_cookie.unwrap();
    let (_, s, _) = call(
        &app,
        "GET",
        "/api/v1/auth/session",
        Value::Null,
        Some(&re_cookie),
        None,
    )
    .await;
    let viewer_id = s["user"]["id"].as_str().unwrap().to_string();
    let re_vc = s["csrf_token"].as_str().unwrap();

    let (code, members, _) = call(
        &app,
        "GET",
        "/api/v1/workspaces/alpha/members",
        Value::Null,
        Some(&re_cookie),
        None,
    )
    .await;
    assert_eq!(code, 200);
    assert_eq!(members.as_array().unwrap().len(), 2);

    assert_eq!(
        call(
            &app,
            "PUT",
            &format!("/api/v1/workspaces/alpha/members/{viewer_id}"),
            json!({"role":"editor","version":1}),
            Some(&re_cookie),
            Some(re_vc),
        )
        .await
        .0,
        403
    );

    let (_, owner_session, _) = call(
        &app,
        "GET",
        "/api/v1/auth/session",
        Value::Null,
        Some(&cookie),
        None,
    )
    .await;
    let owner_csrf = owner_session["csrf_token"].as_str().unwrap();

    let (code, settings, _) = call(
        &app,
        "GET",
        "/api/v1/workspaces/alpha/join-settings",
        Value::Null,
        Some(&cookie),
        None,
    )
    .await;
    assert_eq!(code, 200);
    let version = settings["version"].as_i64().unwrap();

    let (code, rotated, _) = call(
        &app,
        "POST",
        "/api/v1/workspaces/alpha/invite-code",
        Value::Null,
        Some(&cookie),
        Some(owner_csrf),
    )
    .await;
    assert_eq!(code, 200);
    let previous = rotated["invite_code"].as_str().unwrap().to_string();
    assert_eq!(previous.len(), 16);

    // Rotating again invalidates the previous link immediately.
    let (code, rotated_again, _) = call(
        &app,
        "POST",
        "/api/v1/workspaces/alpha/invite-code",
        Value::Null,
        Some(&cookie),
        Some(owner_csrf),
    )
    .await;
    assert_eq!(code, 200);
    assert_ne!(rotated_again["invite_code"], previous);
    assert_eq!(rotated_again["version"].as_i64().unwrap(), version + 2);

    let (code, updated, _) = call(
        &app,
        "PUT",
        &format!("/api/v1/workspaces/alpha/members/{viewer_id}"),
        json!({"role":"editor","version":1}),
        Some(&cookie),
        Some(owner_csrf),
    )
    .await;
    assert_eq!(code, 200);
    assert_eq!(updated["role"], "editor");

    let (code, list, _) = call(
        &app,
        "GET",
        "/api/v1/workspaces",
        Value::Null,
        Some(&re_cookie),
        None,
    )
    .await;
    assert_eq!(code, 200);
    assert_eq!(list[0]["role"], "editor");

    let (code, _, _) = call(
        &app,
        "DELETE",
        &format!("/api/v1/workspaces/alpha/members/{viewer_id}"),
        json!({"version":2}),
        Some(&cookie),
        Some(owner_csrf),
    )
    .await;
    assert_eq!(code, 204);

    let (code, list, _) = call(
        &app,
        "GET",
        "/api/v1/workspaces",
        Value::Null,
        Some(&re_cookie),
        None,
    )
    .await;
    assert_eq!(code, 200);
    assert_eq!(list.as_array().unwrap().len(), 1);
    assert!(list[0]["slug"].as_str().unwrap().starts_with("ws-"));
    assert_eq!(list[0]["role"], "owner");
}

#[tokio::test]
async fn signing_in_again_atomically_replaces_the_browser_session() {
    let auth =
        veilway_transport::admin_auth::AdminAuth::local("http://127.0.0.1:8088", true).unwrap();
    let (app, _) = app_with_auth(None, auth).await;
    let (status, _, old) = call(
        &app,
        "POST",
        "/api/v1/auth/setup",
        json!({"username":"owner","display_name":"Owner","password":"Public-fixture-password-42"}),
        None,
        None,
    )
    .await;
    assert_eq!(status, 201);
    let old = old.unwrap();
    let (status, _, new) = call(
        &app,
        "POST",
        "/api/v1/auth/sign-in",
        json!({"username":"owner","password":"Public-fixture-password-42"}),
        Some(&old),
        None,
    )
    .await;
    assert_eq!(status, 200);
    let new = new.unwrap();
    assert_eq!(
        call(
            &app,
            "GET",
            "/api/v1/workspaces",
            Value::Null,
            Some(&old),
            None
        )
        .await
        .0,
        401
    );
    assert_eq!(
        call(
            &app,
            "GET",
            "/api/v1/workspaces",
            Value::Null,
            Some(&new),
            None
        )
        .await
        .0,
        200
    );
}

#[tokio::test]
async fn editor_can_manage_space_credentials_without_secret_reveal() {
    let auth =
        veilway_transport::admin_auth::AdminAuth::local("http://127.0.0.1:8088", true).unwrap();
    let (app, _) = app_with_auth(None, auth).await;
    let (_, _, owner_cookie) = call(
        &app,
        "POST",
        "/api/v1/auth/setup",
        json!({"username":"owner","display_name":"Owner","password":"Public-fixture-password-42"}),
        None,
        None,
    )
    .await;
    let owner_cookie = owner_cookie.unwrap();
    let (_, s, _) = call(
        &app,
        "GET",
        "/api/v1/auth/session",
        Value::Null,
        Some(&owner_cookie),
        None,
    )
    .await;
    let oc = s["csrf_token"].as_str().unwrap();
    call(
        &app,
        "POST",
        "/api/v1/workspaces",
        json!({"slug":"alpha","display_name":"Alpha"}),
        Some(&owner_cookie),
        Some(oc),
    )
    .await;
    let (_, credential, _) = call(
        &app,
        "POST",
        "/api/v1/workspaces/alpha/credentials",
        json!({"name":"owner-key","kind":"password","data":{"password":"public-fixture-secret"}}),
        Some(&owner_cookie),
        Some(oc),
    )
    .await;
    let owner_cred_id = credential["id"].as_str().unwrap();
    assert_eq!(
        call(
            &app,
            "POST",
            "/api/v1/workspaces/alpha/ssh-targets",
            json!({}),
            Some(&owner_cookie),
            Some(oc),
        )
        .await
        .0,
        404
    );
    let join_code = join_code_for(&app, "alpha", &owner_cookie, oc, "editor").await;
    let (_, _, editor_cookie) = call(
        &app,
        "POST",
        "/api/v1/auth/register",
        json!({"join_code":join_code,"username":"editor","display_name":"Editor","password":"Public-fixture-password-43"}),
        None,
        None,
    )
    .await;
    let editor_cookie = editor_cookie.unwrap();
    let (_, s, _) = call(
        &app,
        "GET",
        "/api/v1/auth/session",
        Value::Null,
        Some(&editor_cookie),
        None,
    )
    .await;
    let ec = s["csrf_token"].as_str().unwrap();
    let (status, new_credential, _) = call(
        &app,
        "POST",
        "/api/v1/workspaces/alpha/credentials",
        json!({"name":"editor-password","kind":"password","data":{"password":"editor-public-fixture"}}),
        Some(&editor_cookie),
        Some(ec),
    )
    .await;
    assert_eq!(status, 201);
    assert_eq!(
        call(
            &app,
            "PUT",
            &format!("/api/v1/workspaces/alpha/credentials/{owner_cred_id}"),
            json!({"description":"Edited metadata"}),
            Some(&editor_cookie),
            Some(ec)
        )
        .await
        .0,
        403
    );
    assert_eq!(
        call(
            &app,
            "PUT",
            &format!(
                "/api/v1/workspaces/alpha/credentials/{}",
                new_credential["id"].as_str().unwrap()
            ),
            json!({"description":"Edited own credential"}),
            Some(&editor_cookie),
            Some(ec)
        )
        .await
        .0,
        200
    );
    assert_eq!(
        call(
            &app,
            "POST",
            &format!(
                "/api/v1/workspaces/alpha/credentials/{}/reveal",
                new_credential["id"].as_str().unwrap()
            ),
            json!({}),
            Some(&editor_cookie),
            Some(ec)
        )
        .await
        .0,
        404
    );
    assert_eq!(
        call(
            &app,
            "PUT",
            &format!(
                "/api/v1/workspaces/alpha/credentials/{}",
                new_credential["id"].as_str().unwrap()
            ),
            json!({"data":{"password":"owner-rotated-public-fixture"}}),
            Some(&owner_cookie),
            Some(oc)
        )
        .await
        .0,
        200
    );
}

#[tokio::test]
async fn first_account_setup_needs_no_token_and_still_closes_after_initialization() {
    for (origin, dev) in [
        ("http://127.0.0.1:8088", true),
        ("https://console.example.test", false),
    ] {
        let auth = veilway_transport::admin_auth::AdminAuth::local(origin, dev).unwrap();
        let (app, store) = app_with_auth(None, auth).await;
        let (_, config, _) =
            call(&app, "GET", "/api/v1/auth/config", Value::Null, None, None).await;
        assert!(config.get("setup_token_required").is_none());
        assert!(config.get("has_existing_workspaces").is_none());
        assert!(config.get("has_existing_devices").is_none());
        store
            .create_workspace(&veilway_domain::Workspace {
                id: veilway_domain::WorkspaceId::new(),
                slug: "legacy".into(),
                display_name: "Legacy".into(),
                created_at: time::OffsetDateTime::now_utc(),
            })
            .await
            .unwrap();
        let (_, config, _) =
            call(&app, "GET", "/api/v1/auth/config", Value::Null, None, None).await;
        assert!(config.get("has_existing_workspaces").is_none());

        for expected in [201, 409] {
            let request = Request::builder().method("POST").uri("/api/v1/auth/setup")
                .header("host", origin.split("://").nth(1).unwrap()).header("origin", origin)
                .header("content-type", "application/json")
                .body(Body::from(json!({"username":"owner","display_name":"Owner","password":"Public-fixture-password-42"}).to_string())).unwrap();
            assert_eq!(
                app.clone()
                    .oneshot(request)
                    .await
                    .unwrap()
                    .status()
                    .as_u16(),
                expected
            );
        }
        let (_, config, _) =
            call(&app, "GET", "/api/v1/auth/config", Value::Null, None, None).await;
        assert_eq!(config["needs_setup"], false);
        assert!(config.get("has_existing_workspaces").is_none());
        assert!(config.get("has_existing_devices").is_none());
    }
}

#[tokio::test]
async fn platform_admin_can_manage_users_and_toggle_registration() {
    let auth =
        veilway_transport::admin_auth::AdminAuth::local("http://127.0.0.1:8088", true).unwrap();
    let (app, _) = app_with_auth(None, auth).await;

    // 1. First admin setup
    let (code, _, cookie) = call(
        &app,
        "POST",
        "/api/v1/auth/setup",
        json!({"username":"admin","display_name":"Admin","password":"Public-fixture-password-42"}),
        None,
        None,
    )
    .await;
    assert_eq!(code, 201);
    let admin_cookie = cookie.unwrap();

    let (_, session, _) = call(
        &app,
        "GET",
        "/api/v1/auth/session",
        Value::Null,
        Some(&admin_cookie),
        None,
    )
    .await;
    let csrf = session["csrf_token"].as_str().unwrap();

    // 2. Check initial auth config has allow_registration = false
    let (_, config, _) = call(&app, "GET", "/api/v1/auth/config", Value::Null, None, None).await;
    assert_eq!(config["allow_registration"], false);

    // 3. Trying open registration when disabled should fail (403)
    let (code, _, _) = call(
        &app,
        "POST",
        "/api/v1/auth/register",
        json!({"username":"newuser","display_name":"New User","password":"Public-fixture-password-42"}),
        None,
        None,
    )
    .await;
    assert_eq!(code, 403);

    // 4. Admin enables registration via PUT /api/v1/settings
    let (code, settings, _) = call(
        &app,
        "PUT",
        "/api/v1/settings",
        json!({"allow_registration": true}),
        Some(&admin_cookie),
        Some(csrf),
    )
    .await;
    assert_eq!(code, 200);
    assert_eq!(settings["allow_registration"], true);

    // The settings page must reload the persisted value after saving.
    let (code, persisted, _) = call(
        &app,
        "GET",
        "/api/v1/settings",
        Value::Null,
        Some(&admin_cookie),
        None,
    )
    .await;
    assert_eq!(code, 200);
    assert_eq!(persisted["allow_registration"], true);

    // 5. Check auth/config now returns allow_registration = true
    let (_, config, _) = call(&app, "GET", "/api/v1/auth/config", Value::Null, None, None).await;
    assert_eq!(config["allow_registration"], true);

    // 6. Now open registration succeeds (201)
    let (code, reg_body, user_cookie) = call(
        &app,
        "POST",
        "/api/v1/auth/register",
        json!({"username":"newuser","display_name":"New User","password":"Public-fixture-password-42"}),
        None,
        None,
    )
    .await;
    assert_eq!(code, 201);
    let new_user_cookie = user_cookie.unwrap();
    let new_user_id = reg_body["user"]["id"].as_str().unwrap();

    // 7. New user has their own workspace automatically created
    let (code, ws_list, _) = call(
        &app,
        "GET",
        "/api/v1/workspaces",
        Value::Null,
        Some(&new_user_cookie),
        None,
    )
    .await;
    assert_eq!(code, 200);
    assert_eq!(ws_list.as_array().unwrap().len(), 1);
    assert_eq!(ws_list[0]["role"], "owner");

    // Consecutive public signups each receive a distinct personal workspace.
    let (code, _, second_cookie) = call(&app, "POST", "/api/v1/auth/register", json!({"username":"another","display_name":"Another","password":"Public-fixture-password-43"}), None, None).await;
    assert_eq!(code, 201);
    let (_, second_workspaces, _) = call(
        &app,
        "GET",
        "/api/v1/workspaces",
        Value::Null,
        second_cookie.as_deref(),
        None,
    )
    .await;
    assert_eq!(second_workspaces.as_array().unwrap().len(), 1);
    assert_ne!(second_workspaces[0]["id"], ws_list[0]["id"]);
    assert_ne!(second_workspaces[0]["slug"], ws_list[0]["slug"]);

    // 8. New user (non-admin) trying to access user management is denied (403)
    let (code, _, _) = call(
        &app,
        "GET",
        "/api/v1/users",
        Value::Null,
        Some(&new_user_cookie),
        None,
    )
    .await;
    assert_eq!(code, 403);

    // 9. Admin lists users
    let (code, users, _) = call(
        &app,
        "GET",
        "/api/v1/users",
        Value::Null,
        Some(&admin_cookie),
        None,
    )
    .await;
    assert_eq!(code, 200);
    let user_arr = users.as_array().unwrap();
    assert_eq!(user_arr.len(), 3);

    // 10. Admin can deactivate new user
    let (code, updated, _) = call(
        &app,
        "PUT",
        &format!("/api/v1/users/{new_user_id}"),
        json!({"active": false}),
        Some(&admin_cookie),
        Some(csrf),
    )
    .await;
    assert_eq!(code, 200);
    assert_eq!(updated["active"], false);

    // 11. Deactivated user cannot sign in (401)
    let (code, _, _) = call(
        &app,
        "POST",
        "/api/v1/auth/sign-in",
        json!({"username":"newuser","password":"Public-fixture-password-42"}),
        None,
        None,
    )
    .await;
    assert_eq!(code, 401);

    // 12. Admin resets password
    let (code, _, _) = call(
        &app,
        "POST",
        &format!("/api/v1/users/{new_user_id}/password"),
        json!({"password":"Brand-new-password-123"}),
        Some(&admin_cookie),
        Some(csrf),
    )
    .await;
    assert_eq!(code, 204);

    // 13. Admin re-activates user
    let (code, updated, _) = call(
        &app,
        "PUT",
        &format!("/api/v1/users/{new_user_id}"),
        json!({"active": true}),
        Some(&admin_cookie),
        Some(csrf),
    )
    .await;
    assert_eq!(code, 200);
    assert_eq!(updated["active"], true);

    // 14. Now user can sign in with new password. The administrator reset also
    // revoked the account's previous sessions, so the test must use this fresh
    // cookie for the following authorization check.
    let (code, _, reactivated_cookie) = call(
        &app,
        "POST",
        "/api/v1/auth/sign-in",
        json!({"username":"newuser","password":"Brand-new-password-123"}),
        None,
        None,
    )
    .await;
    assert_eq!(code, 200);
    let reactivated_cookie = reactivated_cookie.unwrap();

    // Closing registration persists too; a regular member cannot reopen it.
    assert_eq!(
        call(
            &app,
            "PUT",
            "/api/v1/settings",
            json!({"allow_registration":false}),
            Some(&admin_cookie),
            Some(csrf)
        )
        .await
        .0,
        200
    );
    let (code, persisted, _) = call(
        &app,
        "GET",
        "/api/v1/settings",
        Value::Null,
        Some(&admin_cookie),
        None,
    )
    .await;
    assert_eq!(code, 200);
    assert_eq!(persisted["allow_registration"], false);
    let (_, regular_session, _) = call(
        &app,
        "GET",
        "/api/v1/auth/session",
        Value::Null,
        Some(&reactivated_cookie),
        None,
    )
    .await;
    assert_eq!(
        call(
            &app,
            "PUT",
            "/api/v1/settings",
            json!({"allow_registration":true}),
            Some(&reactivated_cookie),
            regular_session["csrf_token"].as_str()
        )
        .await
        .0,
        403
    );

    // 15. Admin cannot deactivate or revoke admin role on themselves
    let admin_id = session["user"]["id"].as_str().unwrap();
    let (code, _, _) = call(
        &app,
        "PUT",
        &format!("/api/v1/users/{admin_id}"),
        json!({"active": false}),
        Some(&admin_cookie),
        Some(csrf),
    )
    .await;
    assert_eq!(code, 409);
    let (code, _, _) = call(
        &app,
        "PUT",
        &format!("/api/v1/users/{admin_id}"),
        json!({"platform_admin": false}),
        Some(&admin_cookie),
        Some(csrf),
    )
    .await;
    assert_eq!(code, 409);
}

#[tokio::test]
async fn signed_in_human_can_read_the_application_type_catalog() {
    let auth =
        veilway_transport::admin_auth::AdminAuth::local("http://127.0.0.1:8088", true).unwrap();
    let (app, _) = app_with_auth(None, auth).await;
    let (_, _, cookie) = call(
        &app,
        "POST",
        "/api/v1/auth/setup",
        json!({"username":"catalog","display_name":"Catalog","password":"Public-fixture-password-42"}),
        None,
        None,
    )
    .await;
    let cookie = cookie.unwrap();
    // The console labels every application from this catalog, so reading it is
    // not an owner-only change. Only management mutations belong behind the
    // workspace owner checks.
    let (code, catalog, _) = call(
        &app,
        "GET",
        "/api/v1/application-types",
        Value::Null,
        Some(&cookie),
        None,
    )
    .await;
    assert_eq!(code, 200, "catalog read was denied: {catalog}");
    assert!(catalog.is_array());
    // An unknown type id must report "not found", never the owner-only denial.
    let (code, _, _) = call(
        &app,
        "GET",
        "/api/v1/application-types/org.example.missing",
        Value::Null,
        Some(&cookie),
        None,
    )
    .await;
    assert_ne!(code, 403);
}

#[tokio::test]
async fn application_latency_samples_tcp_without_changing_connection_verification() {
    use tokio::io::AsyncReadExt;
    use veilway_domain::ApplicationConnectionState;

    let auth =
        veilway_transport::admin_auth::AdminAuth::local("http://127.0.0.1:8088", true).unwrap();
    let store = Arc::new(SqliteStore::with_master_key(
        veilway_persistence::connect_and_migrate("sqlite::memory:")
            .await
            .unwrap(),
        veilway_persistence::MasterKey::from_bytes([42; 32]),
    ));
    let agent_auth = veilway_transport::agent_auth::AgentAuth::new(
        agent_identity::token_service(agent_identity::AUDIENCE),
        "http://127.0.0.1:8088".into(),
        30,
        veilway_domain::DpopReplayPolicy::default(),
    )
    .unwrap();
    let (app, store) = app_with_agent_auth(None, auth, store, agent_auth).await;
    let (status, _, cookie) = call(
        &app,
        "POST",
        "/api/v1/auth/setup",
        json!({"username":"owner","display_name":"Owner","password":"Public-fixture-password-42"}),
        None,
        None,
    )
    .await;
    assert_eq!(status, 201);
    let cookie = cookie.as_deref();
    let (_, session, _) = call(
        &app,
        "GET",
        "/api/v1/auth/session",
        Value::Null,
        cookie,
        None,
    )
    .await;
    let csrf = session["csrf_token"].as_str();
    let slug = format!("ws-{}", session["user"]["id"].as_str().unwrap());
    let base = format!("/api/v1/workspaces/{slug}/applications");
    let workspace = store.get_workspace_by_slug(&slug).await.unwrap();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let (status, application, _) = call(
        &app,
        "POST",
        &base,
        json!({
            "name":"Latency fixture", "type_id":"http-tunnel",
            "config":{"access_policy":{"kind":"transparent"},"scheme":"http","host":"127.0.0.1","port":port},
            "policy":{"enabled":true,"max_duration_seconds":30},
        }),
        cookie,
        csrf,
    )
    .await;
    assert_eq!(status, 201, "{application}");
    let id = application["id"].as_str().unwrap();
    let probe_path = format!("{base}/latencies");
    let request = json!({"ids":[id]});
    let (status, result, _) = call(&app, "POST", &probe_path, request.clone(), cookie, csrf).await;
    assert_eq!(status, 200);
    assert_eq!(result, json!({}), "a draft must not be probed");
    let verified = ApplicationConnectionState::Connected {
        checked_config_version: 1,
        checked_at: OffsetDateTime::now_utc(),
        latency_ms: None,
        message: None,
    };
    store
        .set_application_connection_state(workspace.id, id.parse().unwrap(), 1, verified.clone())
        .await
        .unwrap();
    let (status, result, _) = call(&app, "POST", &probe_path, request.clone(), cookie, csrf).await;
    assert_eq!(status, 200, "{result}");
    assert!(result[id].is_u64(), "{result}");
    let (mut stream, _) =
        tokio::time::timeout(std::time::Duration::from_secs(1), listener.accept())
            .await
            .unwrap()
            .unwrap();
    assert_eq!(
        stream.read(&mut [0; 1]).await.unwrap(),
        0,
        "probe must not send an HTTP request"
    );
    drop(listener);
    let (status, result, _) = call(&app, "POST", &probe_path, request, cookie, csrf).await;
    assert_eq!(status, 200);
    assert_eq!(result.get(id), Some(&Value::Null));
    let current = store
        .get_application(workspace.id, id.parse().unwrap())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(current.connection_state, verified);
}

#[tokio::test]
async fn failed_ssh_check_preserves_the_jump_diagnostic_in_application_details() {
    let auth =
        veilway_transport::admin_auth::AdminAuth::local("http://127.0.0.1:8088", true).unwrap();
    let store = Arc::new(SqliteStore::with_master_key(
        veilway_persistence::connect_and_migrate("sqlite::memory:")
            .await
            .unwrap(),
        veilway_persistence::MasterKey::from_bytes([42; 32]),
    ));
    let agent_auth = veilway_transport::agent_auth::AgentAuth::new(
        agent_identity::token_service(agent_identity::AUDIENCE),
        "http://127.0.0.1:8088".into(),
        30,
        veilway_domain::DpopReplayPolicy::default(),
    )
    .unwrap();
    let (app, _) = app_with_agent_auth(None, auth, store, agent_auth).await;
    let (status, _, cookie) = call(
        &app,
        "POST",
        "/api/v1/auth/setup",
        json!({"username":"owner","display_name":"Owner","password":"Public-fixture-password-42"}),
        None,
        None,
    )
    .await;
    assert_eq!(status, 201);
    let cookie = cookie.as_deref();
    let (_, session, _) = call(
        &app,
        "GET",
        "/api/v1/auth/session",
        Value::Null,
        cookie,
        None,
    )
    .await;
    let csrf = session["csrf_token"].as_str();
    let slug = format!("ws-{}", session["user"]["id"].as_str().unwrap());
    let base = format!("/api/v1/workspaces/{slug}");
    let secret = "public-fixture-ssh-password";
    let (status, credential, _) = call(
        &app,
        "POST",
        &format!("{base}/credentials"),
        json!({"name":"ssh-check-key","kind":"password","data":{"password":secret}}),
        cookie,
        csrf,
    )
    .await;
    assert_eq!(status, 201, "{credential}");
    let reference = format!("cred_{}", credential["id"].as_str().unwrap());

    struct JumpHost;
    impl russh::server::Handler for JumpHost {
        type Error = russh::Error;
    }
    let jump = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let jump_port = jump.local_addr().unwrap().port();
    let target = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let target_port = target.local_addr().unwrap().port();
    let key = russh::keys::PrivateKey::random(
        &mut UnwrapErr(getrandom::SysRng),
        russh::keys::Algorithm::Ed25519,
    )
    .unwrap();
    let config = Arc::new(russh::server::Config {
        keys: vec![key],
        ..Default::default()
    });
    let jump_task = tokio::spawn(async move {
        while let Ok((socket, _)) = jump.accept().await {
            let config = config.clone();
            tokio::spawn(async move {
                if let Ok(session) = russh::server::run_stream(config, socket, JumpHost).await {
                    let _ = session.await;
                }
            });
        }
    });
    let stale_pin = format!("SHA256:{}", "A".repeat(43));
    let route = json!({
        "jump_hosts": [{
            "endpoint": {"host":"127.0.0.1","port":jump_port},
            "user":"ssh-check-user",
            "authentication":"password",
            "credential_ref":reference,
            "host_key_sha256":stale_pin,
        }],
    });
    let directory = format!("{base}/applications");
    let (status, saved, _) = call(
        &app,
        "POST",
        &directory,
        json!({
            "name":"SSH check diagnostic",
            "type_id":"ssh-tunnel",
            "config":{
                "access_policy":{"kind":"transparent"},
                "host":"127.0.0.1","port":target_port,"user":"ssh-check-user",
                "authentication":"password","host_key_sha256":stale_pin,"route":route.to_string(),
            },
            "credential_bindings":{"primary":reference,"route_jump_0":reference},
        }),
        cookie,
        csrf,
    )
    .await;
    assert_eq!(status, 201, "{saved}");
    let path = format!("{directory}/{}", saved["id"].as_str().unwrap());
    let (status, failure, _) = call(
        &app,
        "POST",
        &format!("{path}/check"),
        Value::Null,
        cookie,
        csrf,
    )
    .await;
    assert_eq!(status, 502, "{failure}");
    let expected = json!({"stage":"host_key","jump":1});
    assert_eq!(failure["error"]["details"]["connection"], expected);

    let (status, reopened, _) = call(&app, "GET", &path, Value::Null, cookie, None).await;
    assert_eq!(status, 200, "{reopened}");
    let state = &reopened["connection_state"];
    assert_eq!(state["state"], "failed");
    assert_eq!(state["checked_config_version"], reopened["config_version"]);
    assert_eq!(state["connection"], expected);
    for private in ["127.0.0.1", "ssh-check-user", secret, stale_pin.as_str()] {
        assert!(!state.to_string().contains(private));
        assert!(!failure.to_string().contains(private));
    }
    jump_task.abort();
}

#[tokio::test]
async fn application_groups_scope_membership_without_changing_access() {
    let auth =
        veilway_transport::admin_auth::AdminAuth::local("http://127.0.0.1:8088", true).unwrap();
    let (app, store) = app_with_auth(None, auth).await;
    let (code, _, cookie) = call(
        &app,
        "POST",
        "/api/v1/auth/setup",
        json!({"username":"owner","display_name":"Owner","password":"Public-fixture-password-42"}),
        None,
        None,
    )
    .await;
    assert_eq!(code, 201);
    let cookie = cookie.unwrap();
    let (_, session, _) = call(
        &app,
        "GET",
        "/api/v1/auth/session",
        Value::Null,
        Some(&cookie),
        None,
    )
    .await;
    let csrf = session["csrf_token"].as_str().unwrap();
    assert_eq!(
        call(
            &app,
            "POST",
            "/api/v1/workspaces",
            json!({"slug":"grouped","display_name":"Grouped"}),
            Some(&cookie),
            Some(csrf)
        )
        .await
        .0,
        201
    );
    let groups_path = "/api/v1/workspaces/grouped/application-groups";
    let (code, group, _) = call(
        &app,
        "POST",
        groups_path,
        json!({"name":"fev"}),
        Some(&cookie),
        Some(csrf),
    )
    .await;
    assert_eq!(code, 201);
    assert_eq!(group["name"], "fev");
    assert_eq!(group["application_count"], 0);
    let group_id = group["id"].as_str().unwrap().to_string();
    // A duplicate name in the same workspace is a conflict, not a new group.
    assert_eq!(
        call(
            &app,
            "POST",
            groups_path,
            json!({"name":"fev"}),
            Some(&cookie),
            Some(csrf)
        )
        .await
        .0,
        409
    );
    // A blank name is rejected before it can reach the database.
    assert_eq!(
        call(
            &app,
            "POST",
            groups_path,
            json!({"name":"   "}),
            Some(&cookie),
            Some(csrf)
        )
        .await
        .0,
        400
    );
    let (code, list, _) = call(&app, "GET", groups_path, Value::Null, Some(&cookie), None).await;
    assert_eq!(code, 200);
    assert_eq!(list.as_array().unwrap().len(), 1);
    assert_eq!(list[0]["name"], "fev");
    assert_eq!(list[0]["application_count"], 0);

    // One native SSH application joins the unified directory.
    let (_, credential, _) = call(
        &app,
        "POST",
        "/api/v1/workspaces/grouped/credentials",
        json!({"name":"group-key","kind":"password","data":{"password":"public-fixture-secret"}}),
        Some(&cookie),
        Some(csrf),
    )
    .await;
    let reference = format!("cred_{}", credential["id"].as_str().unwrap());
    let grouped_ws = store.get_workspace_by_slug("grouped").await.unwrap();
    let grouped_app_id = veilway_domain::ConnectorId::new();
    let now = time::OffsetDateTime::now_utc();
    store
        .create_application(
            &veilway_domain::Application {
                id: grouped_app_id,
                workspace_id: grouped_ws.id,
                name: "grouped-host".into(),
                type_id: "ssh-tunnel".into(),
                config_schema_version: 1,
                config: json!({"host":"127.0.0.1","port":9,"user":"fixture","authentication":"password"}),
                credential_bindings: std::collections::BTreeMap::from([(
                    "primary".into(),
                    reference,
                )]),
                network_bindings: Default::default(),
                operations: vec!["ssh.connect".into()],
                policy: Default::default(),
                config_version: 1,
                connection_state: veilway_domain::ApplicationConnectionState::Draft,
                legacy_kind: None,
                owner_user_id: None,
                created_by: None,
                created_at: now,
                updated_at: now,
            },
            None,
            None,
        )
        .await
        .unwrap();
    let target_id = grouped_app_id.to_string();
    let assignment = format!("/api/v1/workspaces/grouped/applications/{target_id}/group");
    assert_eq!(
        call(
            &app,
            "PUT",
            &assignment,
            json!({"group_id": group_id}),
            Some(&cookie),
            Some(csrf)
        )
        .await
        .0,
        204
    );
    let applications_path = "/api/v1/workspaces/grouped/applications";
    let (_, applications, _) = call(
        &app,
        "GET",
        applications_path,
        Value::Null,
        Some(&cookie),
        None,
    )
    .await;
    assert_eq!(applications[0]["group_id"], group_id);
    let (_, list, _) = call(&app, "GET", groups_path, Value::Null, Some(&cookie), None).await;
    assert_eq!(list[0]["application_count"], 1);

    // Renaming keeps the membership; an unknown group cannot receive it.
    assert_eq!(
        call(
            &app,
            "PATCH",
            &format!("{groups_path}/{group_id}"),
            json!({"name":"pro"}),
            Some(&cookie),
            Some(csrf)
        )
        .await
        .0,
        200
    );
    assert_eq!(
        call(
            &app,
            "PUT",
            &assignment,
            json!({"group_id": "01900000-0000-7000-8000-000000000000"}),
            Some(&cookie),
            Some(csrf)
        )
        .await
        .0,
        404
    );
    // Deleting the group ungroups the application instead of deleting it.
    assert_eq!(
        call(
            &app,
            "DELETE",
            &format!("{groups_path}/{group_id}"),
            Value::Null,
            Some(&cookie),
            Some(csrf)
        )
        .await
        .0,
        204
    );
    let (_, applications, _) = call(
        &app,
        "GET",
        applications_path,
        Value::Null,
        Some(&cookie),
        None,
    )
    .await;
    assert_eq!(applications.as_array().unwrap().len(), 1);
    assert_eq!(applications[0]["name"], "grouped-host");
    assert!(applications[0].get("group_id").is_none());
    let (_, list, _) = call(&app, "GET", groups_path, Value::Null, Some(&cookie), None).await;
    assert!(list.as_array().unwrap().is_empty());
}

#[tokio::test]
async fn credential_status_and_usage_are_owner_scoped() {
    let auth =
        veilway_transport::admin_auth::AdminAuth::local("http://127.0.0.1:8088", true).unwrap();
    let (app, store) = app_with_auth(None, auth).await;
    let (_, _, owner_cookie) = call(
        &app,
        "POST",
        "/api/v1/auth/setup",
        json!({"username":"owner","display_name":"Owner","password":"Public-fixture-password-42"}),
        None,
        None,
    )
    .await;
    let owner_cookie = owner_cookie.unwrap();
    let (_, s, _) = call(
        &app,
        "GET",
        "/api/v1/auth/session",
        Value::Null,
        Some(&owner_cookie),
        None,
    )
    .await;
    let oc = s["csrf_token"].as_str().unwrap();
    assert_eq!(
        call(
            &app,
            "POST",
            "/api/v1/workspaces",
            json!({"slug":"alpha","display_name":"Alpha"}),
            Some(&owner_cookie),
            Some(oc)
        )
        .await
        .0,
        201
    );
    // A referenced credential (used by a shared application) and an
    // unreferenced one that only owners/editors may discover.
    let (_, used, _) = call(
        &app,
        "POST",
        "/api/v1/workspaces/alpha/credentials",
        json!({"name":"shared-token","kind":"token","data":{"secret":"fixture-token-value"}}),
        Some(&owner_cookie),
        Some(oc),
    )
    .await;
    let used_id = used["id"].as_str().unwrap().to_string();
    let reference = format!("cred_{used_id}");
    let alpha_ws = store.get_workspace_by_slug("alpha").await.unwrap();
    let now = time::OffsetDateTime::now_utc();
    store
        .create_application(
            &veilway_domain::Application {
                id: veilway_domain::ConnectorId::new(),
                workspace_id: alpha_ws.id,
                name: "shared-app".into(),
                type_id: "http-proxy".into(),
                config_schema_version: 1,
                config: json!({"base_url":"https://api.example.test","authentication":"bearer"}),
                credential_bindings: std::collections::BTreeMap::from([(
                    "token".into(),
                    reference,
                )]),
                network_bindings: Default::default(),
                operations: vec!["http.request".into()],
                policy: Default::default(),
                config_version: 1,
                connection_state: veilway_domain::ApplicationConnectionState::Draft,
                legacy_kind: None,
                owner_user_id: None,
                created_by: None,
                created_at: now,
                updated_at: now,
            },
            None,
            None,
        )
        .await
        .unwrap();
    let (_, idle, _) = call(
        &app,
        "POST",
        "/api/v1/workspaces/alpha/credentials",
        json!({"name":"idle-token","kind":"token","data":{"secret":"fixture-idle-value"}}),
        Some(&owner_cookie),
        Some(oc),
    )
    .await;
    let idle_id = idle["id"].as_str().unwrap().to_string();

    // Safe usage lists the dependent application and never the secret.
    let (status, usage, _) = call(
        &app,
        "GET",
        &format!("/api/v1/workspaces/alpha/credentials/{used_id}/usage"),
        Value::Null,
        Some(&owner_cookie),
        None,
    )
    .await;
    assert_eq!(status, 200, "{usage}");
    assert_eq!(usage["applications"][0]["name"], "shared-app");
    assert_eq!(usage["total_references"], 1);
    assert!(!usage.to_string().contains("fixture-token-value"));

    // Disabling is a status change, not a deletion: bindings and metadata stay.
    let (status, disabled, _) = call(
        &app,
        "POST",
        &format!("/api/v1/workspaces/alpha/credentials/{used_id}/disable"),
        Value::Null,
        Some(&owner_cookie),
        Some(oc),
    )
    .await;
    assert_eq!(status, 200, "{disabled}");
    assert_eq!(disabled["enabled"], false);
    assert_eq!(disabled["referenced_count"], 1);
    let (_, usage, _) = call(
        &app,
        "GET",
        &format!("/api/v1/workspaces/alpha/credentials/{used_id}/usage"),
        Value::Null,
        Some(&owner_cookie),
        None,
    )
    .await;
    assert_eq!(usage["total_references"], 1);
    let (status, enabled, _) = call(
        &app,
        "POST",
        &format!("/api/v1/workspaces/alpha/credentials/{used_id}/enable"),
        Value::Null,
        Some(&owner_cookie),
        Some(oc),
    )
    .await;
    assert_eq!(status, 200);
    assert_eq!(enabled["enabled"], true);

    let join_code = join_code_for(&app, "alpha", &owner_cookie, oc, "editor").await;
    let (_, _, editor_cookie) = call(
        &app,
        "POST",
        "/api/v1/auth/register",
        json!({"join_code":join_code,"username":"editor","display_name":"Editor","password":"Public-fixture-password-43"}),
        None,
        None,
    )
    .await;
    let editor_cookie = editor_cookie.unwrap();
    let (_, es, _) = call(
        &app,
        "GET",
        "/api/v1/auth/session",
        Value::Null,
        Some(&editor_cookie),
        None,
    )
    .await;
    let ec = es["csrf_token"].as_str().unwrap();

    // Editors maintain unresolved credentials, so they see workspace
    // metadata, but shared credential status remains owner-only.
    assert_eq!(
        call(
            &app,
            "POST",
            &format!("/api/v1/workspaces/alpha/credentials/{used_id}/disable"),
            Value::Null,
            Some(&editor_cookie),
            Some(ec)
        )
        .await
        .0,
        403
    );
    let (status, editor_list, _) = call(
        &app,
        "GET",
        "/api/v1/workspaces/alpha/credentials",
        Value::Null,
        Some(&editor_cookie),
        None,
    )
    .await;
    assert_eq!(status, 200);
    assert_eq!(editor_list.as_array().unwrap().len(), 2);

    // A read-only member only sees credentials their visible applications
    // bind; unreferenced names stay hidden, and status writes are refused.
    let viewer_code = join_code_for(&app, "alpha", &owner_cookie, oc, "member").await;
    let (_, _, viewer_cookie) = call(
        &app,
        "POST",
        "/api/v1/auth/register",
        json!({"join_code":viewer_code,"username":"member","display_name":"Viewer","password":"Public-fixture-password-44"}),
        None,
        None,
    )
    .await;
    let viewer_cookie = viewer_cookie.unwrap();
    let (status, viewer_list, _) = call(
        &app,
        "GET",
        "/api/v1/workspaces/alpha/credentials",
        Value::Null,
        Some(&viewer_cookie),
        None,
    )
    .await;
    assert_eq!(status, 200);
    let visible: Vec<&str> = viewer_list
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|entry| entry["name"].as_str())
        .collect();
    assert!(visible.contains(&"shared-token"));
    assert!(!visible.contains(&"idle-token"));
    assert_eq!(
        call(
            &app,
            "GET",
            &format!("/api/v1/workspaces/alpha/credentials/{idle_id}"),
            Value::Null,
            Some(&viewer_cookie),
            None
        )
        .await
        .0,
        404
    );
    assert_eq!(
        call(
            &app,
            "POST",
            &format!("/api/v1/workspaces/alpha/credentials/{used_id}/disable"),
            Value::Null,
            Some(&viewer_cookie),
            None
        )
        .await
        .0,
        403
    );

    // Deleting a referenced credential returns the visible dependency list and
    // keeps the secret out of the error.
    let (status, error, _) = call(
        &app,
        "DELETE",
        &format!("/api/v1/workspaces/alpha/credentials/{used_id}"),
        Value::Null,
        Some(&owner_cookie),
        Some(oc),
    )
    .await;
    assert_eq!(status, 409, "{error}");
    assert_eq!(error["error"]["code"], "CREDENTIAL_IN_USE");
    assert_eq!(
        error["error"]["details"]["applications"][0]["name"],
        "shared-app"
    );
    assert!(!error.to_string().contains("fixture-token-value"));

    // The store still holds the binding after the refused delete.
    let workspace = store.get_workspace_by_slug("alpha").await.unwrap();
    assert_eq!(
        store
            .credential_usage(workspace.id, used_id.parse().unwrap())
            .await
            .unwrap()
            .total_references,
        1
    );
}

#[tokio::test]
async fn shared_spaces_with_duplicate_display_names_receive_distinct_auto_generated_ids() {
    let auth =
        veilway_transport::admin_auth::AdminAuth::local("http://127.0.0.1:8088", true).unwrap();
    let (app, _) = app_with_auth(None, auth).await;
    let (_, _, owner_cookie) = call(
        &app,
        "POST",
        "/api/v1/auth/setup",
        json!({"username":"owner","display_name":"Owner","password":"Public-fixture-password-42"}),
        None,
        None,
    )
    .await;
    let owner_cookie = owner_cookie.unwrap();
    let (_, owner_session, _) = call(
        &app,
        "GET",
        "/api/v1/auth/session",
        Value::Null,
        Some(&owner_cookie),
        None,
    )
    .await;
    let owner_csrf = owner_session["csrf_token"].as_str().unwrap();

    let (status_a, first, _) = call(
        &app,
        "POST",
        "/api/v1/workspaces",
        json!({"display_name": "公司"}),
        Some(&owner_cookie),
        Some(owner_csrf),
    )
    .await;
    assert_eq!(status_a, 201, "{first}");

    let (status_b, second, _) = call(
        &app,
        "POST",
        "/api/v1/workspaces",
        json!({"display_name": "公司"}),
        Some(&owner_cookie),
        Some(owner_csrf),
    )
    .await;
    assert_eq!(status_b, 201, "{second}");

    let first_id = first["id"].as_str().unwrap().to_string();
    let second_id = second["id"].as_str().unwrap().to_string();
    assert_ne!(first_id, second_id);
    assert_eq!(first["slug"], first_id);
    assert_eq!(second["slug"], second_id);

    let (profile_status, profile, _) = call(
        &app,
        "GET",
        &format!("/api/v1/workspaces/{first_id}/profile"),
        Value::Null,
        Some(&owner_cookie),
        None,
    )
    .await;
    assert_eq!(profile_status, 200, "{profile}");
    assert_eq!(profile["id"], first_id);

    for space_id in [&first_id, &second_id] {
        let (_, settings, _) = call(
            &app,
            "GET",
            &format!("/api/v1/workspaces/{space_id}/join-settings"),
            Value::Null,
            Some(&owner_cookie),
            None,
        )
        .await;
        let (status, _, _) = call(
            &app,
            "PUT",
            &format!("/api/v1/workspaces/{space_id}/join-settings"),
            json!({
                "require_approval": false,
                "discoverable": true,
                "member_limit": 0,
                "link_ttl_seconds": 604800,
                "invite_role": "member",
                "version": settings["version"],
            }),
            Some(&owner_cookie),
            Some(owner_csrf),
        )
        .await;
        assert_eq!(status, 200);
    }

    let (status, by_name, _) = call(
        &app,
        "GET",
        "/api/v1/workspace-discovery?q=%E5%85%AC%E5%8F%B8",
        Value::Null,
        Some(&owner_cookie),
        None,
    )
    .await;
    assert_eq!(status, 200);
    let rows = by_name.as_array().unwrap();
    assert_eq!(rows.len(), 2);
    let ids: Vec<&str> = rows.iter().map(|r| r["id"].as_str().unwrap()).collect();
    assert!(ids.contains(&first_id.as_str()));
    assert!(ids.contains(&second_id.as_str()));

    let (status, by_id, _) = call(
        &app,
        "GET",
        &format!("/api/v1/workspace-discovery?q={}", &first_id[..8]),
        Value::Null,
        Some(&owner_cookie),
        None,
    )
    .await;
    assert_eq!(status, 200);
    let matched = by_id.as_array().unwrap();
    assert!(matched.iter().any(|r| r["id"] == first_id));
}

#[tokio::test]
async fn admin_created_user_receives_personal_scope_and_can_be_deleted_with_personal_resources() {
    let auth =
        veilway_transport::admin_auth::AdminAuth::local("http://127.0.0.1:8088", true).unwrap();
    let (app, _) = app_with_auth(None, auth).await;
    let (_, _, admin_cookie) = call(
        &app,
        "POST",
        "/api/v1/auth/setup",
        json!({"username":"admin","display_name":"Admin","password":"Public-fixture-password-42"}),
        None,
        None,
    )
    .await;
    let admin_cookie = admin_cookie.unwrap();
    let (_, admin_session, _) = call(
        &app,
        "GET",
        "/api/v1/auth/session",
        Value::Null,
        Some(&admin_cookie),
        None,
    )
    .await;
    let admin_csrf = admin_session["csrf_token"].as_str().unwrap();

    let (status, created, _) = call(
        &app,
        "POST",
        "/api/v1/users",
        json!({
            "username": "zyf",
            "display_name": "赵一帆",
            "password": "Public-fixture-password-42",
            "platform_admin": false
        }),
        Some(&admin_cookie),
        Some(admin_csrf),
    )
    .await;
    assert_eq!(status, 201, "{created}");
    let user_id = created["id"].as_str().unwrap();
    let expected_personal_slug = format!("ws-{user_id}");

    let (status, _, user_cookie) = call(
        &app,
        "POST",
        "/api/v1/auth/sign-in",
        json!({"username": "zyf", "password": "Public-fixture-password-42"}),
        None,
        None,
    )
    .await;
    assert_eq!(status, 200);
    let user_cookie = user_cookie.unwrap();

    let (status, scopes, _) = call(
        &app,
        "GET",
        "/api/v1/workspaces",
        Value::Null,
        Some(&user_cookie),
        None,
    )
    .await;
    assert_eq!(status, 200);
    let scope_list = scopes.as_array().unwrap();
    assert_eq!(scope_list.len(), 1);
    assert_eq!(scope_list[0]["slug"], expected_personal_slug);
    assert_eq!(scope_list[0]["role"], "owner");

    let (_, user_session, _) = call(
        &app,
        "GET",
        "/api/v1/auth/session",
        Value::Null,
        Some(&user_cookie),
        None,
    )
    .await;
    let user_csrf = user_session["csrf_token"].as_str().unwrap();

    // Personal scope does not block account self-deletion diagnostics, and user can create personal credentials.
    let (status, security, _) = call(
        &app,
        "GET",
        "/api/v1/account/security",
        Value::Null,
        Some(&user_cookie),
        None,
    )
    .await;
    assert_eq!(status, 200);
    assert_eq!(security["can_delete"], true, "{security}");

    let (status, cred, _) = call(
        &app,
        "POST",
        &format!("/api/v1/workspaces/{expected_personal_slug}/credentials"),
        json!({
            "name": "personal-db-pass",
            "kind": "password",
            "data": { "password": "secret-fixture-value" }
        }),
        Some(&user_cookie),
        Some(user_csrf),
    )
    .await;
    assert_eq!(status, 201, "{cred}");

    // Admin can delete the user cleanly even after personal resources exist.
    let (status, deleted, _) = call(
        &app,
        "DELETE",
        &format!("/api/v1/users/{user_id}"),
        Value::Null,
        Some(&admin_cookie),
        Some(admin_csrf),
    )
    .await;
    assert_eq!(status, 204, "{deleted}");
}

#[tokio::test]
async fn startup_migration_backfills_missing_personal_scopes_for_legacy_admin_created_users() {
    let dir = tempfile::tempdir().unwrap();
    let db_url = format!("sqlite://{}", dir.path().join("backfill.db").display());
    let pool = veilway_persistence::connect_and_migrate(&db_url)
        .await
        .unwrap();
    let legacy_user_id = veilway_domain::UserId::new();
    sqlx::query(
        "INSERT INTO local_users(id, username, display_name, password_hash, active, platform_admin, created_at) \
         VALUES($1, 'legacyuser', 'Legacy User', '$argon2id$fixture', 1, 0, 1700000000)",
    )
    .bind(legacy_user_id.to_string())
    .execute(&pool)
    .await
    .unwrap();
    pool.close().await;

    let reopened = veilway_persistence::connect_and_migrate(&db_url)
        .await
        .unwrap();
    let store = veilway_persistence::DatabaseStore::new(reopened);
    let scopes = store.user_workspaces(legacy_user_id).await.unwrap();
    assert_eq!(scopes.len(), 1);
    assert_eq!(scopes[0].slug, format!("ws-{legacy_user_id}"));
}

#[tokio::test]
async fn inline_application_credentials_can_be_created_isolated_promoted_and_cleaned_up_over_http()
{
    let auth =
        veilway_transport::admin_auth::AdminAuth::local("http://127.0.0.1:8088", true).unwrap();
    let store = Arc::new(SqliteStore::with_master_key(
        veilway_persistence::connect_and_migrate("sqlite::memory:")
            .await
            .unwrap(),
        veilway_persistence::MasterKey::from_bytes([77; 32]),
    ));
    let agent_auth = veilway_transport::agent_auth::AgentAuth::new(
        agent_identity::token_service(agent_identity::AUDIENCE),
        "http://127.0.0.1:8088".into(),
        30,
        veilway_domain::DpopReplayPolicy::default(),
    )
    .unwrap();
    let (app, _) = app_with_agent_auth(None, auth, store.clone(), agent_auth).await;
    let (status, _, cookie) = call(
        &app,
        "POST",
        "/api/v1/auth/setup",
        json!({"username":"owner","display_name":"Owner","password":"Public-fixture-password-42"}),
        None,
        None,
    )
    .await;
    assert_eq!(status, 201);
    let cookie = cookie.as_deref();
    let (_, session, _) = call(
        &app,
        "GET",
        "/api/v1/auth/session",
        Value::Null,
        cookie,
        None,
    )
    .await;
    let csrf = session["csrf_token"].as_str();
    let slug = format!("ws-{}", session["user"]["id"].as_str().unwrap());
    let base = format!("/api/v1/workspaces/{slug}");
    let pin = "SHA256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";

    // 1. Create an SSH application with inline target password AND inline jump private key.
    let (status, created, _) = call(
        &app,
        "POST",
        &format!("{base}/applications"),
        json!({
            "name": "Prod SSH",
            "type_id": "ssh-tunnel",
            "config": {
                "access_policy": { "kind": "transparent" },
                "host": "10.0.0.21",
                "port": 22,
                "user": "root",
                "authentication": "password",
                "host_key_sha256": pin,
                "route": serde_json::to_string(&json!({
                    "proxy": null,
                    "jump_hosts": [{
                        "endpoint": { "host": "10.0.0.1", "port": 22 },
                        "user": "jump",
                        "authentication": "private_key",
                        "credential_ref": "",
                        "host_key_sha256": pin
                    }]
                })).unwrap()
            },
            "credential_bindings": {},
            "inline_credentials": {
                "primary": { "type": "password", "username": "root", "password": "target-inline-password" },
                "route_jump_0": { "type": "keypair", "private_key": "private-key-canary" }
            },
            "policy": { "enabled": true, "max_duration_seconds": 30 }
        }),
        cookie,
        csrf,
    )
    .await;
    assert_eq!(status, 201, "{created}");
    let app_id = created["id"].as_str().unwrap();
    let primary_ref = created["credential_bindings"]["primary"]["credential_ref"]
        .as_str()
        .unwrap()
        .to_string();
    let jump_ref = created["credential_bindings"]["route_jump_0"]["credential_ref"]
        .as_str()
        .unwrap()
        .to_string();
    assert_eq!(created["credential_bindings"]["primary"]["inline"], true);
    assert_eq!(
        created["credential_bindings"]["route_jump_0"]["inline"],
        true
    );
    let saved_route: Value =
        serde_json::from_str(created["config"]["route"].as_str().unwrap()).unwrap();
    assert_eq!(saved_route["jump_hosts"][0]["credential_ref"], jump_ref);

    // 2. Global credential directory remains completely clean; direct GET on inline ID returns 404.
    let (status, list, _) = call(
        &app,
        "GET",
        &format!("{base}/credentials"),
        Value::Null,
        cookie,
        None,
    )
    .await;
    assert_eq!(status, 200);
    assert_eq!(list, json!([]));

    let primary_id = primary_ref.strip_prefix("cred_").unwrap();
    let jump_id = jump_ref.strip_prefix("cred_").unwrap();
    let (status, _, _) = call(
        &app,
        "GET",
        &format!("{base}/credentials/{primary_id}"),
        Value::Null,
        cookie,
        None,
    )
    .await;
    assert_eq!(status, 404);

    // 3. Another application cannot bind `primary_ref` while it is still inline.
    let (status, rejected, _) = call(
        &app,
        "POST",
        &format!("{base}/applications"),
        json!({
            "name": "Second SSH",
            "type_id": "ssh-tunnel",
            "config": {
                "access_policy": { "kind": "transparent" },
                "host": "10.0.0.22",
                "port": 22,
                "user": "root",
                "authentication": "password",
                "host_key_sha256": pin
            },
            "credential_bindings": { "primary": primary_ref },
            "policy": { "enabled": true, "max_duration_seconds": 30 }
        }),
        cookie,
        csrf,
    )
    .await;
    assert_eq!(status, 400, "{rejected}");

    // 4. Promote `primary_id` in place without re-sending secret material.
    let (status, promoted, _) = call(
        &app,
        "POST",
        &format!("{base}/credentials/{primary_id}/promote"),
        json!({ "name": "Prod Root Password" }),
        cookie,
        csrf,
    )
    .await;
    assert_eq!(status, 200, "{promoted}");
    assert_eq!(promoted["name"], "Prod Root Password");
    assert_eq!(promoted["referenced_count"], 1);

    let (_, list_after, _) = call(
        &app,
        "GET",
        &format!("{base}/credentials"),
        Value::Null,
        cookie,
        None,
    )
    .await;
    assert_eq!(list_after.as_array().unwrap().len(), 1);

    let (_, detail_after, _) = call(
        &app,
        "GET",
        &format!("{base}/applications/{app_id}"),
        Value::Null,
        cookie,
        None,
    )
    .await;
    assert!(detail_after["credential_bindings"]["primary"]["inline"].is_null());
    assert_eq!(
        detail_after["credential_bindings"]["route_jump_0"]["inline"],
        true
    );

    // Second SSH application can now reuse the promoted credential.
    let (status, second_created, _) = call(
        &app,
        "POST",
        &format!("{base}/applications"),
        json!({
            "name": "Second SSH",
            "type_id": "ssh-tunnel",
            "config": {
                "access_policy": { "kind": "transparent" },
                "host": "10.0.0.22",
                "port": 22,
                "user": "root",
                "authentication": "password",
                "host_key_sha256": pin
            },
            "credential_bindings": { "primary": primary_ref },
            "policy": { "enabled": true, "max_duration_seconds": 30 }
        }),
        cookie,
        csrf,
    )
    .await;
    assert_eq!(status, 201, "{second_created}");

    // 5. Deleting the first application deletes its remaining inline jump credential,
    //    while keeping the promoted credential alive for Second SSH.
    let (status, _, _) = call(
        &app,
        "DELETE",
        &format!("{base}/applications/{app_id}"),
        Value::Null,
        cookie,
        csrf,
    )
    .await;
    assert_eq!(status, 204);

    let ws = store.get_workspace_by_slug(&slug).await.unwrap();
    assert!(
        store
            .get_credential_summary(ws.id, jump_id.parse().unwrap())
            .await
            .unwrap()
            .is_none()
    );
    assert!(
        store
            .get_credential_summary(ws.id, primary_id.parse().unwrap())
            .await
            .unwrap()
            .is_some()
    );
}
