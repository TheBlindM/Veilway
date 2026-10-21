use super::*;
use axum::{body::Body, http::Request};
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

#[tokio::test]
async fn execution_content_has_separate_role_checks_and_policy_mutations_require_csrf() {
    use veilway_domain::*;
    let auth =
        veilway_transport::admin_auth::AdminAuth::local("http://127.0.0.1:8088", true).unwrap();
    let (app, store, _) = app_with_auth(None, None, None, auth).await;
    let (_,_,cookie)=call(&app,"POST","/api/v1/auth/setup",json!({"email":"owner@example.test","display_name":"Owner","password":"Public-fixture-password-42"}),None,None).await;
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
    store
        .record_execution_log(
            &event,
            &json!({"operation":"ssh.exec","input":{"command":"echo public-fixture"}}),
            Some(&json!({"stdout":"public-fixture"})),
        )
        .await
        .unwrap();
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
    assert!(
        result["content"]["input"]["text"]
            .as_str()
            .unwrap()
            .contains("echo public-fixture")
    );
    let (_, list, _) = call(
        &app,
        "GET",
        "/api/v1/workspaces/execution/audit-events",
        Value::Null,
        Some(&cookie),
        None,
    )
    .await;
    assert!(!list.to_string().contains("echo public-fixture"));
    let (_, invite, _) = call(
        &app,
        "POST",
        "/api/v1/workspaces/execution/invitations",
        json!({"email":"viewer@example.test","role":"viewer"}),
        Some(&cookie),
        Some(csrf),
    )
    .await;
    let (_,_,viewer)=call(&app,"POST","/api/v1/auth/register",json!({"invitation_token":invite["token"],"email":"viewer@example.test","display_name":"Viewer","password":"Public-fixture-password-43"}),None,None).await;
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
    policy["minimum_role"] = json!("viewer");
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
    let (app, _, _) = app_with_auth(None, None, None, auth).await;
    let (code,_,cookie)=call(&app,"POST","/api/v1/auth/setup",json!({"email":"owner@example.test","display_name":"Owner","password":"Public-fixture-password-42"}),None,None).await;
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
    let (code, inv, _) = call(
        &app,
        "POST",
        "/api/v1/workspaces/alpha/invitations",
        json!({"email":"viewer@example.test","role":"viewer"}),
        Some(&cookie),
        Some(csrf),
    )
    .await;
    assert_eq!(code, 201);
    let token = inv["token"].as_str().unwrap();
    let (code,_,viewer_cookie)=call(&app,"POST","/api/v1/auth/register",json!({"invitation_token":token,"email":"viewer@example.test","display_name":"Viewer","password":"Public-fixture-password-43"}),None,None).await;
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
    assert_eq!(list.as_array().unwrap().len(), 1);
    assert_eq!(list[0]["slug"], "alpha");
    assert_eq!(list[0]["role"], "viewer");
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
            "/api/v1/workspaces/alpha/ssh-targets",
            json!({}),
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
            "/api/v1/workspaces/alpha/invitations",
            json!({"email":"third@example.test","role":"editor"}),
            Some(&viewer_cookie),
            Some(vc)
        )
        .await
        .0,
        403
    );
    assert_eq!(call(&app,"POST","/api/v1/auth/setup",json!({"email":"other@example.test","display_name":"Other","password":"Public-fixture-password-44"}),None,None).await.0,409);
    let req = Request::builder()
        .method("GET")
        .uri("/api/v1/workspaces")
        .header("host", "127.0.0.1:8088")
        .header("origin", "http://127.0.0.1:8088")
        .header("authorization", format!("Bearer {ADMIN_TOKEN}"));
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
            json!({"email":"viewer@example.test","password":"wrong-password"}),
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
        json!({"email":"viewer@example.test","password":"Public-fixture-password-43"}),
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

    let (code, invitations, _) = call(
        &app,
        "GET",
        "/api/v1/workspaces/alpha/invitations",
        Value::Null,
        Some(&cookie),
        None,
    )
    .await;
    assert_eq!(code, 200);
    assert_eq!(invitations.as_array().unwrap().len(), 0);

    let (code, new_inv, _) = call(
        &app,
        "POST",
        "/api/v1/workspaces/alpha/invitations",
        json!({"email":"editor2@example.test","role":"editor"}),
        Some(&cookie),
        Some(owner_csrf),
    )
    .await;
    assert_eq!(code, 201);
    let inv_id = new_inv["invitation"]["id"].as_str().unwrap();

    let (code, _, _) = call(
        &app,
        "DELETE",
        &format!("/api/v1/workspaces/alpha/invitations/{inv_id}"),
        Value::Null,
        Some(&cookie),
        Some(owner_csrf),
    )
    .await;
    assert_eq!(code, 204);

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
    assert_eq!(list.as_array().unwrap().len(), 0);
}

#[tokio::test]
async fn signing_in_again_atomically_replaces_the_browser_session() {
    let auth =
        veilway_transport::admin_auth::AdminAuth::local("http://127.0.0.1:8088", true).unwrap();
    let (app, _, _) = app_with_auth(None, None, None, auth).await;
    let (status,_,old)=call(&app,"POST","/api/v1/auth/setup",json!({"email":"owner@example.test","display_name":"Owner","password":"Public-fixture-password-42"}),None,None).await;
    assert_eq!(status, 201);
    let old = old.unwrap();
    let (status, _, new) = call(
        &app,
        "POST",
        "/api/v1/auth/sign-in",
        json!({"email":"owner@example.test","password":"Public-fixture-password-42"}),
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
async fn editor_can_create_sealed_credentials_and_edit_metadata_without_redirecting_another_users_secret()
 {
    let auth =
        veilway_transport::admin_auth::AdminAuth::local("http://127.0.0.1:8088", true).unwrap();
    let (app, _, _) = app_with_auth(None, None, None, auth).await;
    let (_,_,owner_cookie)=call(&app,"POST","/api/v1/auth/setup",json!({"email":"owner@example.test","display_name":"Owner","password":"Public-fixture-password-42"}),None,None).await;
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
    let reference = format!("cred_{}", credential["id"].as_str().unwrap());
    let (status,target,_)=call(&app,"POST","/api/v1/workspaces/alpha/ssh-targets",json!({"name":"shared-host","host":"127.0.0.1","port":9,"user":"fixture","credential_ref":reference,"managed":true}),Some(&owner_cookie),Some(oc)).await;
    assert_eq!(status, 201);
    let (_, invite, _) = call(
        &app,
        "POST",
        "/api/v1/workspaces/alpha/invitations",
        json!({"email":"editor@example.test","role":"editor"}),
        Some(&owner_cookie),
        Some(oc),
    )
    .await;
    let (_,_,editor_cookie)=call(&app,"POST","/api/v1/auth/register",json!({"invitation_token":invite["token"],"email":"editor@example.test","display_name":"Editor","password":"Public-fixture-password-43"}),None,None).await;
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
    let (status,new_credential,_)=call(&app,"POST","/api/v1/workspaces/alpha/credentials",json!({"name":"editor-password","kind":"password","data":{"password":"editor-public-fixture"}}),Some(&editor_cookie),Some(ec)).await;
    assert_eq!(status, 201);
    assert_eq!(
        call(
            &app,
            "PUT",
            "/api/v1/workspaces/alpha/ssh-targets/shared-host",
            json!({"name":"renamed-host","description":"Edited metadata"}),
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
            "PUT",
            "/api/v1/workspaces/alpha/ssh-targets/renamed-host",
            json!({"host":"127.0.0.2"}),
            Some(&editor_cookie),
            Some(ec)
        )
        .await
        .0,
        403
    );
    // Even a currently equal connection field is outside an editor metadata patch.
    assert_eq!(
        call(
            &app,
            "PUT",
            "/api/v1/workspaces/alpha/ssh-targets/renamed-host",
            json!({"host":"127.0.0.1"}),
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
            "POST",
            "/api/v1/workspaces/alpha/ssh-targets/renamed-host/check",
            json!({}),
            Some(&editor_cookie),
            Some(ec)
        )
        .await
        .0,
        403
    );
    assert_eq!(call(&app,"POST","/api/v1/workspaces/alpha/ssh-targets",json!({"name":"editor-host","host":"127.0.0.1","port":9,"user":"fixture","credential_ref":format!("cred_{}",new_credential["id"].as_str().unwrap()),"managed":true}),Some(&editor_cookie),Some(ec)).await.0,201);
    assert_eq!(call(&app,"POST","/api/v1/workspaces/alpha/ssh-targets",json!({"name":"secret-forwarder","host":"127.0.0.2","user":"fixture","credential_ref":reference,"managed":true}),Some(&editor_cookie),Some(ec)).await.0,403);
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
        403
    );
    assert_eq!(
        call(
            &app,
            "PUT",
            &format!(
                "/api/v1/workspaces/alpha/members/{}/applications/{}",
                s["user"]["subject"].as_str().unwrap(),
                target["id"].as_str().unwrap()
            ),
            json!({"operations":["ssh.exec"]}),
            Some(&owner_cookie),
            Some(oc)
        )
        .await
        .0,
        204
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
    assert_eq!(call(&app,"POST","/api/v1/workspaces/alpha/ssh-targets",json!({"name":"after-owner-rotation","host":"127.0.0.2","user":"fixture","credential_ref":format!("cred_{}",new_credential["id"].as_str().unwrap()),"managed":true}),Some(&editor_cookie),Some(ec)).await.0,403);
}

#[tokio::test]
async fn first_account_setup_needs_no_token_and_still_closes_after_initialization() {
    for (origin, dev) in [
        ("http://127.0.0.1:8088", true),
        ("https://console.example.test", false),
    ] {
        let auth = veilway_transport::admin_auth::AdminAuth::local(origin, dev).unwrap();
        let (app, store, _) = app_with_auth(None, None, None, auth).await;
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
                .body(Body::from(json!({"email":"owner@example.test","display_name":"Owner","password":"Public-fixture-password-42"}).to_string())).unwrap();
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
    let (app, _, _) = app_with_auth(None, None, None, auth).await;

    // 1. First admin setup
    let (code, _, cookie) = call(
        &app,
        "POST",
        "/api/v1/auth/setup",
        json!({"email":"admin@example.test","display_name":"Admin","password":"Public-fixture-password-42"}),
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
        json!({"email":"newuser@example.test","display_name":"New User","password":"Public-fixture-password-42"}),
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
        json!({"email":"newuser@example.test","display_name":"New User","password":"Public-fixture-password-42"}),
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
    let (code, _, second_cookie) = call(&app, "POST", "/api/v1/auth/register", json!({"email":"another@example.test","display_name":"Another","password":"Public-fixture-password-43"}), None, None).await;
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
        json!({"email":"newuser@example.test","password":"Public-fixture-password-42"}),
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

    // 14. Now user can sign in with new password
    let (code, _, _) = call(
        &app,
        "POST",
        "/api/v1/auth/sign-in",
        json!({"email":"newuser@example.test","password":"Brand-new-password-123"}),
        None,
        None,
    )
    .await;
    assert_eq!(code, 200);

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
        Some(&new_user_cookie),
        None,
    )
    .await;
    assert_eq!(
        call(
            &app,
            "PUT",
            "/api/v1/settings",
            json!({"allow_registration":true}),
            Some(&new_user_cookie),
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
async fn editor_proposes_sensitive_connection_change_and_only_owner_can_approve() {
    let auth =
        veilway_transport::admin_auth::AdminAuth::local("http://127.0.0.1:8088", true).unwrap();
    let (app, _, _) = app_with_auth(None, None, None, auth).await;
    let (_, _, owner_cookie) = call(&app, "POST", "/api/v1/auth/setup", json!({"email":"owner@example.test","display_name":"Owner","password":"Public-fixture-password-42"}), None, None).await;
    let owner_cookie = owner_cookie.unwrap();
    let (_, session, _) = call(
        &app,
        "GET",
        "/api/v1/auth/session",
        Value::Null,
        Some(&owner_cookie),
        None,
    )
    .await;
    let oc = session["csrf_token"].as_str().unwrap();
    call(
        &app,
        "POST",
        "/api/v1/workspaces",
        json!({"slug":"proposals","display_name":"Proposals"}),
        Some(&owner_cookie),
        Some(oc),
    )
    .await;
    let (_, owner_credential, _) = call(
        &app,
        "POST",
        "/api/v1/workspaces/proposals/credentials",
        json!({"name":"owner-password","kind":"password","data":{"password":"public-fixture-secret"}}),
        Some(&owner_cookie),
        Some(oc),
    )
    .await;
    let owner_reference = format!("cred_{}", owner_credential["id"].as_str().unwrap());
    let (_, other_credential, _) = call(
        &app,
        "POST",
        "/api/v1/workspaces/proposals/credentials",
        json!({"name":"owner-second-password","kind":"password","data":{"password":"public-fixture-secret-2"}}),
        Some(&owner_cookie),
        Some(oc),
    )
    .await;
    let other_reference = format!("cred_{}", other_credential["id"].as_str().unwrap());
    let (status, target, _) = call(&app, "POST", "/api/v1/workspaces/proposals/ssh-targets", json!({"name":"shared-host","host":"127.0.0.1","port":9,"user":"fixture","credential_ref":owner_reference,"managed":true}), Some(&owner_cookie), Some(oc)).await;
    assert_eq!(status, 201);
    let target_id = target["id"].as_str().unwrap().to_string();
    let (_, invite, _) = call(
        &app,
        "POST",
        "/api/v1/workspaces/proposals/invitations",
        json!({"email":"editor@example.test","role":"editor"}),
        Some(&owner_cookie),
        Some(oc),
    )
    .await;
    let (_, _, editor_cookie) = call(&app, "POST", "/api/v1/auth/register", json!({"invitation_token":invite["token"],"email":"editor@example.test","display_name":"Editor","password":"Public-fixture-password-43"}), None, None).await;
    let editor_cookie = editor_cookie.unwrap();
    let (_, session, _) = call(
        &app,
        "GET",
        "/api/v1/auth/session",
        Value::Null,
        Some(&editor_cookie),
        None,
    )
    .await;
    let ec = session["csrf_token"].as_str().unwrap();
    let proposed = |host: &str, reference: &str| {
        json!({
            "target_id": target_id,
            "proposed": {
                "host": host,
                "port": 9,
                "user": "fixture",
                "credential_ref": reference,
                "authentication": "password",
                "connection_route": {"proxy": null, "jump_hosts": []}
            },
            "note": "move to the maintenance host"
        })
    };
    // A different credential is only accepted when the editor owns its material.
    assert_eq!(
        call(
            &app,
            "POST",
            "/api/v1/workspaces/proposals/ssh-connection-proposals",
            proposed("no-such-host.invalid", &other_reference),
            Some(&editor_cookie),
            Some(ec)
        )
        .await
        .0,
        403
    );
    let (status, created, _) = call(
        &app,
        "POST",
        "/api/v1/workspaces/proposals/ssh-connection-proposals",
        proposed("no-such-host.invalid", &owner_reference),
        Some(&editor_cookie),
        Some(ec),
    )
    .await;
    assert_eq!(status, 201);
    let proposal_id = created["proposal"]["id"].as_str().unwrap().to_string();
    assert_eq!(created["proposal"]["status"], "pending");
    assert_eq!(
        created["proposal"]["created_by"],
        session["user"]["subject"]
    );
    // The editor sees only their own request and cannot decide it.
    let (code, list, _) = call(
        &app,
        "GET",
        "/api/v1/workspaces/proposals/ssh-connection-proposals",
        Value::Null,
        Some(&editor_cookie),
        None,
    )
    .await;
    assert_eq!(code, 200);
    assert_eq!(list["proposals"].as_array().unwrap().len(), 1);
    for action in ["approve", "reject"] {
        assert_eq!(
            call(
                &app,
                "POST",
                &format!(
                    "/api/v1/workspaces/proposals/ssh-connection-proposals/{proposal_id}/{action}"
                ),
                json!({}),
                Some(&editor_cookie),
                Some(ec)
            )
            .await
            .0,
            403
        );
    }
    // The active connection is unchanged while the request is pending.
    let (_, current, _) = call(
        &app,
        "GET",
        "/api/v1/workspaces/proposals/ssh-targets/shared-host",
        Value::Null,
        Some(&owner_cookie),
        None,
    )
    .await;
    assert_eq!(current["host"], "127.0.0.1");
    // The owner sees the request and approves it; the check runs immediately and
    // leaves the application paused for review because the fixture host is down.
    let (code, list, _) = call(
        &app,
        "GET",
        "/api/v1/workspaces/proposals/ssh-connection-proposals?status=pending",
        Value::Null,
        Some(&owner_cookie),
        None,
    )
    .await;
    assert_eq!(code, 200);
    assert_eq!(list["proposals"].as_array().unwrap().len(), 1);
    assert_eq!(
        call(
            &app,
            "GET",
            "/api/v1/workspaces/proposals/ssh-connection-proposals?status=bogus",
            Value::Null,
            Some(&owner_cookie),
            None
        )
        .await
        .0,
        400
    );
    let (code, approved, _) = call(
        &app,
        "POST",
        &format!("/api/v1/workspaces/proposals/ssh-connection-proposals/{proposal_id}/approve"),
        json!({"note":"approved for maintenance"}),
        Some(&owner_cookie),
        Some(oc),
    )
    .await;
    assert_eq!(code, 200);
    assert_eq!(approved["proposal"]["status"], "approved");
    assert_eq!(approved["application"]["host"], "no-such-host.invalid");
    assert_eq!(approved["console_state"]["phase"], "draft");
    assert_eq!(approved["console_state"]["check_status"], "failed");
    let (_, applied, _) = call(
        &app,
        "GET",
        "/api/v1/workspaces/proposals/ssh-targets/shared-host",
        Value::Null,
        Some(&owner_cookie),
        None,
    )
    .await;
    assert_eq!(applied["host"], "no-such-host.invalid");
    // A request prepared against the old connection can no longer be approved.
    let (status, stale, _) = call(
        &app,
        "POST",
        "/api/v1/workspaces/proposals/ssh-connection-proposals",
        proposed("stale-host.invalid", &owner_reference),
        Some(&editor_cookie),
        Some(ec),
    )
    .await;
    assert_eq!(status, 201);
    let stale_id = stale["proposal"]["id"].as_str().unwrap();
    assert_eq!(
        call(
            &app,
            "PUT",
            "/api/v1/workspaces/proposals/ssh-targets/shared-host",
            json!({"host":"no-such-four.invalid"}),
            Some(&owner_cookie),
            Some(oc)
        )
        .await
        .0,
        200
    );
    assert_eq!(
        call(
            &app,
            "POST",
            &format!("/api/v1/workspaces/proposals/ssh-connection-proposals/{stale_id}/approve"),
            json!({}),
            Some(&owner_cookie),
            Some(oc)
        )
        .await
        .0,
        409
    );
    assert_eq!(
        call(
            &app,
            "POST",
            &format!("/api/v1/workspaces/proposals/ssh-connection-proposals/{stale_id}/reject"),
            json!({"note":"stale"}),
            Some(&owner_cookie),
            Some(oc)
        )
        .await
        .0,
        200
    );
}
