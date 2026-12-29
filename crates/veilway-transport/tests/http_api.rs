//! HTTP-layer integration tests: routing, bearer auth, error envelope and
//! the full admin → session → MCP flow over the Axum router (in-process,
//! no sockets).

#[path = "auth/local_members.rs"]
mod local_members;

#[path = "auth/account_security.rs"]
mod account_security;

#[path = "auth/local_discovery.rs"]
mod admin_identity;
#[path = "auth/oidc.rs"]
mod oidc_identity;
#[path = "auth/oidc_security.rs"]
mod oidc_security;

#[path = "credentials/api.rs"]
mod credentials_api;

#[path = "auth/agent_scope.rs"]
mod agent_scope;

#[path = "auth/agent_dpop.rs"]
mod agent_dpop;

#[path = "support/agent_identity.rs"]
mod agent_identity;

#[allow(unused_imports)]
use base64::Engine;
use serde_json::{Value, json};
use std::sync::Arc;
use std::time::Duration;
use time::OffsetDateTime;
use tokio_stream::StreamExt;
use tower::ServiceExt;
use veilway_domain::SessionScope;
use veilway_persistence::SqliteStore;
use veilway_transport::AppState;

#[path = "mcp/negotiation.rs"]
mod mcp_negotiation;

#[path = "live_feed/api.rs"]
mod live_feed_api;

const ADMIN_SESSION: &str = agent_identity::ADMIN_SESSION_TOKEN;

async fn app() -> (axum::Router, Arc<SqliteStore>) {
    app_with_web(None).await
}

async fn app_with_web(web_dist: Option<std::path::PathBuf>) -> (axum::Router, Arc<SqliteStore>) {
    let (app, store) = app_with_auth(web_dist, agent_identity::local_admin_auth()).await;
    agent_identity::seed_local_admin(&store).await;
    (app, store)
}

async fn client_key_app() -> (axum::Router, Arc<SqliteStore>) {
    let (app, store) = app_with_auth(None, agent_identity::oidc_admin_auth()).await;
    agent_identity::seed_oidc_admin(&store).await;
    (app, store)
}

async fn app_with_auth(
    web_dist: Option<std::path::PathBuf>,
    admin_auth: veilway_transport::admin_auth::AdminAuth,
) -> (axum::Router, Arc<SqliteStore>) {
    let pool = veilway_persistence::connect_and_migrate("sqlite::memory:")
        .await
        .unwrap();
    // Public fixture key for the ephemeral in-memory credential store.
    let store = Arc::new(SqliteStore::with_master_key(
        pool,
        veilway_persistence::MasterKey::from_bytes([42; 32]),
    ));

    app_with_existing_store_auth(web_dist, admin_auth, store).await
}

async fn app_with_existing_store_auth(
    web_dist: Option<std::path::PathBuf>,
    admin_auth: veilway_transport::admin_auth::AdminAuth,
    store: Arc<SqliteStore>,
) -> (axum::Router, Arc<SqliteStore>) {
    app_with_existing_store_auth_policy(
        web_dist,
        admin_auth,
        store,
        veilway_domain::SessionIssuerPolicy::new("https://gateway.test", 30).unwrap(),
    )
    .await
}

async fn app_with_existing_store_auth_policy(
    web_dist: Option<std::path::PathBuf>,
    admin_auth: veilway_transport::admin_auth::AdminAuth,
    store: Arc<SqliteStore>,
    agent_session_policy: veilway_domain::SessionIssuerPolicy,
) -> (axum::Router, Arc<SqliteStore>) {
    app_with_agent_auth(
        web_dist,
        admin_auth,
        store,
        agent_identity::agent_auth(
            agent_session_policy.audience(),
            agent_session_policy.max_ttl_minutes(),
        ),
    )
    .await
}

async fn app_with_agent_auth(
    web_dist: Option<std::path::PathBuf>,
    admin_auth: veilway_transport::admin_auth::AdminAuth,
    store: Arc<SqliteStore>,
    agent_auth: veilway_transport::agent_auth::AgentAuth,
) -> (axum::Router, Arc<SqliteStore>) {
    for contract in veilway_mcp::applications::application_contracts() {
        store.upsert_tool_contract(&contract).await.unwrap();
    }

    let authorizer: Arc<dyn veilway_policy::Authorize> =
        Arc::new(veilway_policy::CapabilityAuthorizer::new(store.clone()));
    let catalog: Arc<dyn veilway_mcp::ToolCatalog> = Arc::new(veilway_mcp::StoreToolCatalog::new(
        store.clone(),
        store.clone(),
    ));
    let executor: Arc<dyn veilway_mcp::ActionExecutor> =
        Arc::new(veilway_mcp::ApplicationExecutor::new(store.clone()));
    let audit: Arc<dyn veilway_domain::AuditSink> = store.clone();
    let gateway = Arc::new(veilway_mcp::McpGateway::new(
        catalog,
        authorizer.clone(),
        executor,
        audit.clone(),
    ));
    let backend_store: Arc<dyn veilway_credential::SecretBackendStore> = store.clone();
    let secret_backends = store
        .get_or_init_secret_backends(|| {
            Ok(Arc::new(veilway_credential::SecretBackendRegistry::new(
                Some(backend_store),
            )?))
        })
        .unwrap();
    let proxy_credential = Arc::new(
        veilway_credential::CompositeCredentialProvider::new()
            .with_vault_resolver(store.clone())
            .with_secret_backends(secret_backends),
    );
    let state = AppState {
        agent_auth,
        store: store.clone(),
        gateway,
        authorizer,
        audit,
        proxy_credential,
        admin_auth,
        ssh_challenges: Default::default(),
        approval: veilway_transport::experimental_approval::ApprovalRuntime::lazy_in_memory(
            store.cloned_keyring(),
            Some(store.live_feed_hub()),
        ),
    };
    (
        agent_identity::with_test_issuer(
            veilway_transport::build_router_with_web(state.clone(), web_dist),
            state,
        ),
        store,
    )
}

#[tokio::test]
async fn spa_fallback_serves_navigation_but_not_unknown_api_or_missing_assets() {
    let directory = tempfile::tempdir().unwrap();
    std::fs::write(
        directory.path().join("index.html"),
        "<html>Veilway SPA</html>",
    )
    .unwrap();
    std::fs::write(directory.path().join("app.js"), "console.log('Veilway');").unwrap();
    let (app, _) = app_with_web(Some(directory.path().into())).await;
    for path in ["/", "/settings", "/workspaces/demo"] {
        let (status, body) = get(&app, path, None).await;
        assert_eq!(status, 200, "{path}");
        assert_eq!(body["raw"], "<html>Veilway SPA</html>");
    }
    let (status, body) = get(&app, "/app.js", None).await;
    assert_eq!(status, 200);
    assert_eq!(body["raw"], "console.log('Veilway');");
    for path in [
        "/api/v1/typo",
        "/api/typo",
        "/mcp/typo",
        "/proxy/typo",
        "/assets/missing.js",
    ] {
        let (status, body) = get(&app, path, None).await;
        assert_eq!(status, 404, "{path}: {body}");
        assert!(!body.to_string().contains("Veilway SPA"));
    }
    assert_eq!(get(&app, "/api/v1/workspaces", None).await.0, 401);
}

#[cfg(unix)]
#[tokio::test]
async fn spa_files_and_index_cannot_escape_the_static_directory_through_symlinks() {
    let directory = tempfile::tempdir().unwrap();
    let web = directory.path().join("web");
    std::fs::create_dir(&web).unwrap();
    let secret = directory.path().join("private.txt");
    std::fs::write(&secret, "private-file-canary").unwrap();
    std::fs::write(web.join("index.html"), "<html>Veilway SPA</html>").unwrap();
    std::os::unix::fs::symlink(&secret, web.join("external.txt")).unwrap();
    let (app, _) = app_with_web(Some(web.clone())).await;
    let (status, body) = get(&app, "/external.txt", None).await;
    assert_eq!(status, 404);
    assert!(!body.to_string().contains("private-file-canary"));
    std::fs::remove_file(web.join("index.html")).unwrap();
    std::os::unix::fs::symlink(secret, web.join("index.html")).unwrap();
    let (status, body) = get(&app, "/settings", None).await;
    assert_eq!(status, 404);
    assert!(!body.to_string().contains("private-file-canary"));
}

async fn post(app: &axum::Router, uri: &str, token: Option<&str>, body: Value) -> (u16, Value) {
    let headers = if uri == "/mcp" {
        vec![("mcp-protocol-version", "2025-06-18")]
    } else {
        vec![]
    };
    let resp = agent_identity::request_with_headers(app, "POST", uri, token, body, &headers).await;
    let status = resp.status().as_u16();
    let bytes = axum::body::to_bytes(resp.into_body(), 1 << 20)
        .await
        .unwrap();
    let json =
        serde_json::from_slice(&bytes).unwrap_or(json!({"raw": String::from_utf8_lossy(&bytes)}));
    (status, json)
}

async fn get(app: &axum::Router, uri: &str, token: Option<&str>) -> (u16, Value) {
    let resp = agent_identity::request(app, "GET", uri, token, Value::Null).await;
    let status = resp.status().as_u16();
    let bytes = axum::body::to_bytes(resp.into_body(), 1 << 20)
        .await
        .unwrap();
    let json =
        serde_json::from_slice(&bytes).unwrap_or(json!({"raw": String::from_utf8_lossy(&bytes)}));
    (status, json)
}

async fn put(app: &axum::Router, uri: &str, token: Option<&str>, body: Value) -> (u16, Value) {
    let resp = agent_identity::request(app, "PUT", uri, token, body).await;
    let status = resp.status().as_u16();
    let bytes = axum::body::to_bytes(resp.into_body(), 1 << 20)
        .await
        .unwrap();
    let json =
        serde_json::from_slice(&bytes).unwrap_or(json!({"raw": String::from_utf8_lossy(&bytes)}));
    (status, json)
}

async fn delete(app: &axum::Router, uri: &str, token: Option<&str>) -> (u16, Value) {
    let resp = agent_identity::request(app, "DELETE", uri, token, Value::Null).await;
    let status = resp.status().as_u16();
    let bytes = axum::body::to_bytes(resp.into_body(), 1 << 20)
        .await
        .unwrap();
    let json =
        serde_json::from_slice(&bytes).unwrap_or(json!({"raw": String::from_utf8_lossy(&bytes)}));
    (status, json)
}

#[tokio::test]
async fn healthz_and_readyz() {
    let (app, _) = app().await;
    let (status, body) = get(&app, "/healthz", None).await;
    assert_eq!(status, 200);
    assert_eq!(body["raw"], "ok");
    let (status, _) = get(&app, "/readyz", None).await;
    assert_eq!(status, 200);
}

#[tokio::test]
async fn workspace_list_includes_usage_summary_fields() {
    let (app, _) = app().await;
    let admin = Some(ADMIN_SESSION);
    let (status, created) = post(
        &app,
        "/api/v1/workspaces",
        admin,
        json!({"slug":"summary","display_name":"Summary"}),
    )
    .await;
    assert_eq!(status, 201);
    // Creating a shared space through a local user session makes the creator its owner.
    assert_eq!(created["member_count"], 1);
    assert_eq!(created["application_count"], 0);
    assert!(created["last_activity_at"].is_null());

    let (status, list) = get(&app, "/api/v1/workspaces", admin).await;
    assert_eq!(status, 200);
    let item = list
        .as_array()
        .and_then(|rows| rows.iter().find(|row| row["slug"] == "summary"))
        .expect("created workspace is listed");
    assert_eq!(item["member_count"], 1);
    assert_eq!(item["application_count"], 0);
    assert!(item["last_activity_at"].is_null());
}

#[tokio::test]
async fn admin_api_requires_authenticated_session() {
    let (app, _) = app().await;
    // No session cookie.
    let (status, body) = post(
        &app,
        "/api/v1/workspaces",
        None,
        json!({"slug":"w1","display_name":"W1"}),
    )
    .await;
    assert_eq!(status, 401);
    assert_eq!(body["error"]["code"], "AUTH_REQUIRED");
    assert!(body["error"]["request_id"].is_string());
    // Invalid session cookie.
    let (status, _) = post(
        &app,
        "/api/v1/workspaces",
        Some("wrong"),
        json!({"slug":"w1","display_name":"W1"}),
    )
    .await;
    assert_eq!(status, 401);
}

#[tokio::test]
async fn mcp_stream_only_notifies_visible_changes_and_closes_after_revocation() {
    let (app, store) = client_key_app().await;
    for slug in ["stream-a", "stream-b"] {
        assert_eq!(
            post(
                &app,
                "/api/v1/workspaces",
                Some(ADMIN_SESSION),
                json!({"slug":slug, "display_name":slug}),
            )
            .await
            .0,
            201
        );
    }
    let key = agent_identity::provision_bound_key(
        &store,
        "stream-a",
        "Stream Agent",
        &[SessionScope::McpAccess],
        30,
    )
    .await;
    let (_, session) = post(
        &app,
        "/test/session-issuer",
        key["client_key"].as_str(),
        json!({"audience":"https://gateway.test","scopes":["mcp:access"],"workspace_slug":"stream-a","agent_name":"Stream Agent"}),
    )
    .await;
    let session_token = session["session_token"].as_str().unwrap();
    let response =
        agent_identity::request(&app, "GET", "/mcp", Some(session_token), Value::Null).await;
    assert_eq!(response.status(), 200);
    let mut events = response.into_body().into_data_stream();

    agent_identity::grant_workspace_tools(&store, "stream-b", &["applications.list"]).await;
    store.notify_connection_change();
    assert!(
        tokio::time::timeout(Duration::from_millis(150), events.next())
            .await
            .is_err()
    );

    agent_identity::grant_workspace_tools(&store, "stream-a", &["applications.list"]).await;
    store.notify_connection_change();
    let event = tokio::time::timeout(Duration::from_secs(2), events.next())
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    assert!(String::from_utf8_lossy(&event).contains("notifications/tools/list_changed"));

    store
        .revoke_session(session["session_id"].as_str().unwrap().parse().unwrap())
        .await
        .unwrap();
    store.notify_connection_change();
    assert!(
        tokio::time::timeout(Duration::from_secs(2), events.next())
            .await
            .unwrap()
            .is_none()
    );
}

#[tokio::test]
async fn full_http_flow_admin_to_mcp() {
    let (app, store) = client_key_app().await;
    let admin = Some(ADMIN_SESSION);

    // 1. Workspace via admin API + fixture key & capability.
    let (s, _) = post(
        &app,
        "/api/v1/workspaces",
        admin,
        json!({"slug":"demo","display_name":"Demo"}),
    )
    .await;
    assert_eq!(s, 201);
    let key_resp =
        agent_identity::provision_bound_key(&store, "demo", "Kimi", &[SessionScope::McpAccess], 30)
            .await;
    let client_key = key_resp["client_key"].as_str().unwrap().to_string();
    assert!(client_key.starts_with("vwk_"));
    agent_identity::grant_workspace_tools(&store, "demo", &["applications.list"]).await;

    // 2. Exchange client key for a session token.
    let (s, sess) = post(
        &app,
        "/test/session-issuer",
        Some(&client_key),
        json!({"audience":"https://gateway.test","scopes":["mcp:access"],"workspace_slug":"demo","agent_name":"Kimi","run_id":"run-42"}),
    )
    .await;
    assert_eq!(s, 201);
    let session_token = sess["session_token"].as_str().unwrap().to_string();
    assert_eq!(session_token.split('.').count(), 3);

    // 3. MCP initialize + tools/list + tools/call with the session token.
    let (s, init) = post(
        &app,
        "/mcp",
        Some(&session_token),
        json!({"jsonrpc":"2.0","id":1,"method":"initialize","params":{
            "protocolVersion":"2025-06-18","capabilities":{},
            "clientInfo":{"name":"Veilway HTTP test","version":"1.0"}
        }}),
    )
    .await;
    assert_eq!(s, 200);
    assert_eq!(init["result"]["serverInfo"]["name"], "veilway");

    let (s, list) = post(
        &app,
        "/mcp",
        Some(&session_token),
        json!({"jsonrpc":"2.0","id":2,"method":"tools/list"}),
    )
    .await;
    assert_eq!(s, 200);
    assert_eq!(list["result"]["tools"][0]["name"], "applications.list");

    let (s, call) = post(
        &app,
        "/mcp",
        Some(&session_token),
        json!({"jsonrpc":"2.0","id":3,"method":"tools/call",
               "params":{"name":"applications.list","arguments":{}}}),
    )
    .await;
    assert_eq!(s, 200);
    assert_eq!(call["result"]["isError"], false);
    assert_eq!(
        call["result"]["structuredContent"]["applications"],
        json!([])
    );

    // 4. Audit visible via admin API.
    let (s, audit) = get(&app, "/api/v1/workspaces/demo/audit-events", admin).await;
    assert_eq!(s, 200);
    let events = audit["events"].as_array().unwrap();
    assert!(
        events
            .iter()
            .any(|e| e["tool_name"] == "applications.list" && e["status"] == "success")
    );
    let core_event = events
        .iter()
        .find(|e| e["tool_name"] == "applications.list")
        .unwrap();
    assert_eq!(core_event["connector_ref"], "applications");
    assert!(core_event["implementation"].is_null());

    // 5. Paginated and searchable views report a filter-wide total.
    let (s, page) = get(
        &app,
        "/api/v1/workspaces/demo/audit-events?limit=1&offset=0",
        admin,
    )
    .await;
    assert_eq!(s, 200);
    assert_eq!(page["total"], 1);
    assert_eq!(page["events"].as_array().unwrap().len(), 1);
    let (s, empty) = get(
        &app,
        "/api/v1/workspaces/demo/audit-events?limit=1&offset=1",
        admin,
    )
    .await;
    assert_eq!(s, 200);
    assert_eq!(empty["total"], 1);
    assert!(empty["events"].as_array().unwrap().is_empty());
    let (s, matching) = get(
        &app,
        "/api/v1/workspaces/demo/audit-events?q=applications.list&limit=5",
        admin,
    )
    .await;
    assert_eq!(s, 200);
    assert_eq!(matching["total"], 1);
    let (s, missing) = get(
        &app,
        "/api/v1/workspaces/demo/audit-events?q=no-such-tool",
        admin,
    )
    .await;
    assert_eq!(s, 200);
    assert_eq!(missing["total"], 0);
    // A lone '%' is literal text, not a LIKE wildcard that matches everything.
    let (s, wildcard) = get(&app, "/api/v1/workspaces/demo/audit-events?q=%25", admin).await;
    assert_eq!(s, 200);
    assert_eq!(wildcard["total"], 0);
}

#[tokio::test]
async fn management_activity_is_paged_and_reports_workspace_totals() {
    let (app, _) = app().await;
    let admin = Some(ADMIN_SESSION);
    let (s, workspaces) = get(&app, "/api/v1/workspaces", admin).await;
    assert_eq!(s, 200, "{workspaces}");
    let personal_slug = workspaces
        .as_array()
        .unwrap()
        .iter()
        .find_map(|ws| ws["slug"].as_str().filter(|slug| slug.starts_with("ws-")))
        .expect("seeded local admin personal workspace")
        .to_owned();

    for index in 0..2 {
        let (s, application) = post(
            &app,
            &format!("/api/v1/workspaces/{personal_slug}/applications"),
            admin,
            json!({
                "name": format!("draft-{index}"),
                "type_id": "redis-tunnel",
                "config": {
                    "host": "10.0.0.10",
                    "port": 6379,
                    "tls": false
                },
                "save_as_draft": true
            }),
        )
        .await;
        assert_eq!(s, 201, "{index}: {application}");
        let id = application["id"].as_str().unwrap();
        let (s, body) = delete(
            &app,
            &format!("/api/v1/workspaces/{personal_slug}/applications/{id}"),
            admin,
        )
        .await;
        assert_eq!(s, 204, "{index}: {body}");
    }

    let (s, first) = get(
        &app,
        &format!("/api/v1/workspaces/{personal_slug}/configuration-events?limit=1&offset=0"),
        admin,
    )
    .await;
    assert_eq!(s, 200, "{first}");
    assert!(first["total"].as_u64().unwrap() >= 2, "{first}");
    assert_eq!(first["events"].as_array().unwrap().len(), 1);

    let (s, beyond) = get(
        &app,
        &format!("/api/v1/workspaces/{personal_slug}/configuration-events?limit=1&offset=100000"),
        admin,
    )
    .await;
    assert_eq!(s, 200, "{beyond}");
    assert!(beyond["events"].as_array().unwrap().is_empty());

    let (s, invalid) = get(
        &app,
        &format!("/api/v1/workspaces/{personal_slug}/configuration-events?limit=0"),
        admin,
    )
    .await;
    assert_eq!(s, 400, "{invalid}");
}

#[tokio::test]
async fn mcp_requires_session_token() {
    let (app, _) = app().await;
    let (s, body) = post(
        &app,
        "/mcp",
        None,
        json!({"jsonrpc":"2.0","id":1,"method":"tools/list"}),
    )
    .await;
    assert_eq!(s, 401);
    assert_eq!(body["error"]["code"], "AUTH_REQUIRED");
}

#[tokio::test]
async fn session_revocation_stops_mcp_access() {
    let (app, store) = client_key_app().await;
    let admin = Some(ADMIN_SESSION);
    let _ = post(
        &app,
        "/api/v1/workspaces",
        admin,
        json!({"slug":"rev","display_name":"R"}),
    )
    .await;
    let key_resp =
        agent_identity::provision_bound_key(&store, "rev", "Kimi", &[SessionScope::McpAccess], 30)
            .await;
    let client_key = key_resp["client_key"].as_str().unwrap().to_string();
    agent_identity::grant_workspace_tools(&store, "rev", &["applications.list"]).await;
    let (_, sess) = post(
        &app,
        "/test/session-issuer",
        Some(&client_key),
        json!({"audience":"https://gateway.test","scopes":["mcp:access"],"workspace_slug":"rev","agent_name":"Kimi"}),
    )
    .await;
    let token = sess["session_token"].as_str().unwrap().to_string();
    let session_id = sess["session_id"].as_str().unwrap().to_string();

    // Works before revocation.
    let (s, _) = post(
        &app,
        "/mcp",
        Some(&token),
        json!({"jsonrpc":"2.0","id":1,"method":"tools/list"}),
    )
    .await;
    assert_eq!(s, 200);

    store
        .revoke_session(session_id.parse().unwrap())
        .await
        .unwrap();

    let (s, body) = post(
        &app,
        "/mcp",
        Some(&token),
        json!({"jsonrpc":"2.0","id":1,"method":"tools/list"}),
    )
    .await;
    assert_eq!(s, 401);
    assert_eq!(body["error"]["code"], "SESSION_REVOKED");
}

#[tokio::test]
async fn enrolled_installation_mcp_exposes_only_application_discovery_and_retired_routes_are_unmounted()
 {
    let (app, _store) = app().await;
    let admin = Some(ADMIN_SESSION);

    let (status, session_info) = get(&app, "/api/v1/auth/session", admin).await;
    assert_eq!(status, 200, "{session_info}");
    let user_id = session_info["user"]["id"].as_str().unwrap().to_owned();
    let personal_slug = format!("ws-{user_id}");

    // Enroll a real device installation through the public enrollment + browser approval flow.
    let device_post = |path: &str, body: Value, credential: Option<&str>| {
        let app = app.clone();
        let path = path.to_owned();
        let credential = credential.map(str::to_owned);
        async move {
            let mut nonce: Option<String> = None;
            for _ in 0..2 {
                let proof = agent_identity::proof(
                    "POST",
                    &format!("https://gateway.test{path}"),
                    credential.as_deref(),
                    nonce.as_deref(),
                );
                let mut req = axum::http::Request::builder()
                    .method("POST")
                    .uri(&path)
                    .header("host", "gateway.test")
                    .header("content-type", "application/json")
                    .header("dpop", proof);
                if let Some(code) = &credential {
                    req = req.header("authorization", format!("DPoP {code}"));
                }
                let response = app
                    .clone()
                    .oneshot(req.body(axum::body::Body::from(body.to_string())).unwrap())
                    .await
                    .unwrap();
                let status = response.status().as_u16();
                nonce = response
                    .headers()
                    .get("dpop-nonce")
                    .and_then(|v| v.to_str().ok())
                    .map(str::to_owned);
                let bytes = axum::body::to_bytes(response.into_body(), 1 << 20)
                    .await
                    .unwrap();
                let parsed = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
                if nonce.is_none() {
                    return (status, parsed);
                }
            }
            panic!("device DPoP request exceeded nonce challenge limit");
        }
    };

    let (status, enrollment_req) = device_post(
        "/api/v1/device-enrollments",
        json!({
            "user_id": user_id,
            "device_name": "Boundary Workstation",
            "client_name": "codex",
            "registration_id": uuid::Uuid::new_v4().to_string(),
            "public_key_jwk": agent_identity::public_jwk()
        }),
        None,
    )
    .await;
    assert_eq!(status, 201, "{enrollment_req}");

    let (status, preview) = post(
        &app,
        "/api/v1/device-enrollments/lookup",
        admin,
        json!({"user_code": enrollment_req["user_code"]}),
    )
    .await;
    assert_eq!(status, 200, "{preview}");

    let (status, approved) = post(
        &app,
        &format!(
            "/api/v1/device-enrollments/{}/approve",
            enrollment_req["enrollment_id"].as_str().unwrap()
        ),
        admin,
        json!({"expected_version": preview["version"]}),
    )
    .await;
    assert_eq!(status, 200, "{approved}");

    let (status, enrolled) = device_post(
        "/api/v1/device-enrollments/token",
        json!({"enrollment_id": enrollment_req["enrollment_id"]}),
        enrollment_req["device_code"].as_str(),
    )
    .await;
    assert_eq!(status, 200, "{enrolled}");
    let installation_id = enrolled["installation"]["id"].as_str().unwrap();

    let (status, token_resp) = device_post(
        "/api/v1/auth/token",
        json!({
            "installation_id": installation_id,
            "user_id": user_id,
            "client_type": "codex"
        }),
        None,
    )
    .await;
    assert_eq!(status, 201, "{token_resp}");
    let mcp_token = token_resp["session_token"].as_str().unwrap();

    // POST /mcp tools/list for an enrolled Installation exposes ONLY applications.list and applications.describe.
    let (status, list) = post(
        &app,
        "/mcp",
        Some(mcp_token),
        json!({"jsonrpc":"2.0","id":1,"method":"tools/list"}),
    )
    .await;
    assert_eq!(status, 200, "{list}");
    let mut tool_names: Vec<String> = list["result"]["tools"]
        .as_array()
        .unwrap()
        .iter()
        .map(|tool| tool["name"].as_str().unwrap().to_owned())
        .collect();
    tool_names.sort();
    assert_eq!(
        tool_names,
        vec![
            "applications.describe".to_owned(),
            "applications.list".to_owned(),
        ]
    );

    // Create a credential to verify /credentials/{id}/reveal is also unmounted.
    let (status, cred) = post(
        &app,
        &format!("/api/v1/workspaces/{personal_slug}/credentials"),
        admin,
        json!({
            "name": "boundary-secret",
            "kind": "token",
            "data": {"secret": "unmounted-reveal-secret-canary"}
        }),
    )
    .await;
    assert_eq!(status, 201, "{cred}");
    let cred_id = cred["id"].as_str().unwrap();

    // Active configuration-events endpoint remains mounted.
    let (status, _) = get(
        &app,
        &format!("/api/v1/workspaces/{personal_slug}/configuration-events"),
        admin,
    )
    .await;
    assert_eq!(status, 200);

    // All retired management and legacy routes are unmounted (404).
    for retired_get in [
        format!("/api/v1/workspaces/{personal_slug}/ssh-targets"),
        format!("/api/v1/workspaces/{personal_slug}/acr-credentials"),
        format!("/api/v1/workspaces/{personal_slug}/ssh-console"),
        format!("/api/v1/workspaces/{personal_slug}/capabilities"),
        format!("/api/v1/workspaces/{personal_slug}/client-keys"),
        format!("/api/v1/workspaces/{personal_slug}/agents"),
        "/api/v1/session-policy".to_owned(),
    ] {
        let (status, body) = get(&app, &retired_get, admin).await;
        assert_eq!(status, 404, "GET {retired_get} must be unmounted: {body}");
    }

    for retired_post in [
        format!("/api/v1/workspaces/{personal_slug}/ssh-targets"),
        format!("/api/v1/workspaces/{personal_slug}/acr-credentials"),
        format!("/api/v1/workspaces/{personal_slug}/capabilities"),
        format!("/api/v1/workspaces/{personal_slug}/client-keys"),
        format!("/api/v1/workspaces/{personal_slug}/agents"),
        format!("/api/v1/workspaces/{personal_slug}/credentials/{cred_id}/reveal"),
        "/api/v1/sessions/00000000-0000-0000-0000-000000000000/revoke".to_owned(),
    ] {
        let (status, body) = post(&app, &retired_post, admin, json!({})).await;
        assert_eq!(status, 404, "POST {retired_post} must be unmounted: {body}");
        assert!(!body.to_string().contains("unmounted-reveal-secret-canary"));
    }
}

#[tokio::test]
async fn hierarchical_groups_subtree_policy_and_mcp_list_filtering() {
    let (app, store) = app().await;
    let admin = Some(ADMIN_SESSION);

    let call_admin = |method: &str, uri: &str, body: Value| {
        let app = app.clone();
        let method = method.to_owned();
        let uri = uri.to_owned();
        async move {
            let resp =
                agent_identity::request_with_headers(&app, &method, &uri, admin, body, &[]).await;
            let status = resp.status().as_u16();
            let bytes = axum::body::to_bytes(resp.into_body(), 1 << 20)
                .await
                .unwrap();
            let parsed = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
            (status, parsed)
        }
    };

    let (status, session_info) = get(&app, "/api/v1/auth/session", admin).await;
    assert_eq!(status, 200, "{session_info}");
    let user_id = session_info["user"]["id"].as_str().unwrap().to_owned();
    let personal_slug = format!("ws-{user_id}");
    let groups_uri = format!("/api/v1/workspaces/{personal_slug}/application-groups");

    // 1. Reject '/' in group names and enforce 8-level max depth + cycle detection via HTTP API.
    let (status, _) = call_admin("POST", &groups_uri, json!({"name": "Prod/Orders"})).await;
    assert_eq!(status, 400);

    let mut chain_ids = Vec::new();
    let mut parent: Option<String> = None;
    for lvl in 1..=8 {
        let payload = match &parent {
            Some(pid) => json!({"name": format!("d{lvl}"), "parent_id": pid}),
            None => json!({"name": format!("d{lvl}")}),
        };
        let (status, created) = call_admin("POST", &groups_uri, payload).await;
        assert_eq!(status, 201, "{created}");
        assert_eq!(created["depth"], lvl);
        let id = created["id"].as_str().unwrap().to_owned();
        parent = Some(id.clone());
        chain_ids.push(id);
    }
    let (status, _) = call_admin(
        "POST",
        &groups_uri,
        json!({"name": "d9", "parent_id": chain_ids[7]}),
    )
    .await;
    assert_eq!(status, 400);

    // Reject moving d1 into its descendant d4 (cycle!).
    let (status, _) = call_admin(
        "PATCH",
        &format!("{groups_uri}/{}", chain_ids[0]),
        json!({"parent_id": chain_ids[3]}),
    )
    .await;
    assert_eq!(status, 400);

    // Reparent d8 back to root via explicit `"parent_id": null`.
    let (status, reparented) = call_admin(
        "PATCH",
        &format!("{groups_uri}/{}", chain_ids[7]),
        json!({"parent_id": Value::Null}),
    )
    .await;
    assert_eq!(status, 200, "{reparented}");
    assert_eq!(reparented["depth"], 1);
    assert!(reparented["parent_id"].is_null());

    // 2. Build `Prod -> Prod/Orders -> Prod/Orders/Core` and sibling `ProdBackup`.
    let (_, prod) = call_admin("POST", &groups_uri, json!({"name": "Prod"})).await;
    let prod_id = prod["id"].as_str().unwrap().to_owned();
    let (_, orders) = call_admin(
        "POST",
        &groups_uri,
        json!({"name": "Orders", "parent_id": prod_id}),
    )
    .await;
    let orders_id = orders["id"].as_str().unwrap().to_owned();
    let (_, core) = call_admin(
        "POST",
        &groups_uri,
        json!({"name": "Core", "parent_id": orders_id}),
    )
    .await;
    let core_id = core["id"].as_str().unwrap().to_owned();
    let (_, prod_backup) = call_admin("POST", &groups_uri, json!({"name": "ProdBackup"})).await;
    let prod_backup_id = prod_backup["id"].as_str().unwrap().to_owned();

    // Seed three connected applications in the owner's personal scope.
    let ws = store.get_workspace_by_slug(&personal_slug).await.unwrap();
    let owner_uid: veilway_domain::UserId = user_id.parse().unwrap();
    let seed_connected_app = |name: &str, type_id: &str, description: Option<&str>| {
        let store = store.clone();
        let name = name.to_owned();
        let type_id = type_id.to_owned();
        let description = description.map(str::to_owned);
        async move {
            let id = veilway_domain::ConnectorId::new();
            let now = OffsetDateTime::now_utc();
            let mut cfg = json!({"host": "127.0.0.1", "port": 22, "user": "ops", "authentication": "password"});
            if let Some(desc) = description {
                cfg["description"] = json!(desc);
            }
            let app_record = veilway_domain::Application {
                id,
                workspace_id: ws.id,
                name,
                type_id,
                config_schema_version: 1,
                config: cfg,
                credential_bindings: Default::default(),
                network_bindings: Default::default(),
                operations: vec!["ssh.connect".into()],
                policy: veilway_domain::ApplicationPolicy {
                    enabled: true,
                    max_duration_seconds: 60,
                },
                config_version: 1,
                connection_state: veilway_domain::ApplicationConnectionState::Connected {
                    checked_config_version: 1,
                    checked_at: now,
                    latency_ms: Some(1),
                    message: None,
                },
                legacy_kind: None,
                owner_user_id: Some(owner_uid),
                created_by: Some(owner_uid),
                created_at: now,
                updated_at: now,
            };
            store
                .create_application(&app_record, Some(owner_uid), None)
                .await
                .unwrap();
            id
        }
    };

    let app_orders = seed_connected_app(
        "orders-ssh",
        "ssh-tunnel",
        Some("Primary order settlement gateway"),
    )
    .await;
    let app_core = seed_connected_app("core-mysql", "mysql-tunnel", None).await;
    let app_backup = seed_connected_app("backup-ssh", "ssh-tunnel", None).await;

    assert_eq!(
        call_admin(
            "PUT",
            &format!("/api/v1/workspaces/{personal_slug}/applications/{app_orders}/group"),
            json!({"group_id": orders_id}),
        )
        .await
        .0,
        204
    );
    assert_eq!(
        call_admin(
            "PUT",
            &format!("/api/v1/workspaces/{personal_slug}/applications/{app_core}/group"),
            json!({"group_id": core_id}),
        )
        .await
        .0,
        204
    );
    assert_eq!(
        call_admin(
            "PUT",
            &format!("/api/v1/workspaces/{personal_slug}/applications/{app_backup}/group"),
            json!({"group_id": prod_backup_id}),
        )
        .await
        .0,
        204
    );

    // 3. Enroll owner's device installation and test MCP `applications.list` filtering.
    let device_post = |path: &str, body: Value, credential: Option<&str>| {
        let app = app.clone();
        let path = path.to_owned();
        let credential = credential.map(str::to_owned);
        async move {
            let mut nonce: Option<String> = None;
            for _ in 0..2 {
                let proof = agent_identity::proof(
                    "POST",
                    &format!("https://gateway.test{path}"),
                    credential.as_deref(),
                    nonce.as_deref(),
                );
                let mut req = axum::http::Request::builder()
                    .method("POST")
                    .uri(&path)
                    .header("host", "gateway.test")
                    .header("content-type", "application/json")
                    .header("dpop", proof);
                if let Some(code) = &credential {
                    req = req.header("authorization", format!("DPoP {code}"));
                }
                let response = app
                    .clone()
                    .oneshot(req.body(axum::body::Body::from(body.to_string())).unwrap())
                    .await
                    .unwrap();
                let status = response.status().as_u16();
                nonce = response
                    .headers()
                    .get("dpop-nonce")
                    .and_then(|v| v.to_str().ok())
                    .map(str::to_owned);
                let bytes = axum::body::to_bytes(response.into_body(), 1 << 20)
                    .await
                    .unwrap();
                let parsed = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
                if nonce.is_none() {
                    return (status, parsed);
                }
            }
            panic!("device DPoP request exceeded nonce challenge limit");
        }
    };

    let (_, enrollment_req) = device_post(
        "/api/v1/device-enrollments",
        json!({
            "user_id": user_id,
            "device_name": "Tree Test Workstation",
            "client_name": "codex",
            "registration_id": uuid::Uuid::new_v4().to_string(),
            "public_key_jwk": agent_identity::public_jwk()
        }),
        None,
    )
    .await;
    let (_, preview) = post(
        &app,
        "/api/v1/device-enrollments/lookup",
        admin,
        json!({"user_code": enrollment_req["user_code"]}),
    )
    .await;
    post(
        &app,
        &format!(
            "/api/v1/device-enrollments/{}/approve",
            enrollment_req["enrollment_id"].as_str().unwrap()
        ),
        admin,
        json!({"expected_version": preview["version"]}),
    )
    .await;
    let (_, enrolled) = device_post(
        "/api/v1/device-enrollments/token",
        json!({"enrollment_id": enrollment_req["enrollment_id"]}),
        enrollment_req["device_code"].as_str(),
    )
    .await;
    let installation_id = enrolled["installation"]["id"].as_str().unwrap();
    let (_, token_resp) = device_post(
        "/api/v1/auth/token",
        json!({
            "installation_id": installation_id,
            "user_id": user_id,
            "client_type": "codex"
        }),
        None,
    )
    .await;
    let mcp_token = token_resp["session_token"].as_str().unwrap();

    // Segment-boundary `group_prefix`: `"Prod"` matches `Prod/Orders` and `Prod/Orders/Core`, NOT `ProdBackup`.
    let (status, mcp_res) = post(
        &app,
        "/mcp",
        Some(mcp_token),
        json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/call",
            "params": {
                "name": "applications.list",
                "arguments": {"group_prefix": "/Prod/"}
            }
        }),
    )
    .await;
    assert_eq!(status, 200, "{mcp_res}");
    let structured = &mcp_res["result"]["structuredContent"]["applications"];
    let matched_names: Vec<_> = structured
        .as_array()
        .unwrap()
        .iter()
        .map(|item| {
            (
                item["name"].as_str().unwrap(),
                item["group_path"].as_str().unwrap(),
            )
        })
        .collect();
    assert_eq!(
        matched_names,
        vec![
            ("core-mysql", "Prod/Orders/Core"),
            ("orders-ssh", "Prod/Orders"),
        ]
    );

    // Search by `config.description` via `query`.
    let (_, query_res) = post(
        &app,
        "/mcp",
        Some(mcp_token),
        json!({
            "jsonrpc": "2.0",
            "id": 2,
            "method": "tools/call",
            "params": {
                "name": "applications.list",
                "arguments": {"query": "settlement gateway"}
            }
        }),
    )
    .await;
    let queried = query_res["result"]["structuredContent"]["applications"]
        .as_array()
        .unwrap();
    assert_eq!(queried.len(), 1);
    assert_eq!(queried[0]["name"], "orders-ssh");

    // 4. Subtree bulk disable (`POST .../application-groups/{prod_id}/policy`) fires instant live revocation
    //    and records `application_group.subtree_disabled`, leaving `ProdBackup` online!
    let agent_id: veilway_domain::AgentId = installation_id.parse().unwrap();
    let mut watch_orders = store
        .watch_native_revocation(app_orders, agent_id, None)
        .into_receiver();
    let mut watch_core = store
        .watch_native_revocation(app_core, agent_id, None)
        .into_receiver();
    let mut watch_backup = store
        .watch_native_revocation(app_backup, agent_id, None)
        .into_receiver();

    let (status, disable_body) = call_admin(
        "POST",
        &format!("{groups_uri}/{prod_id}/policy"),
        json!({"enabled": false}),
    )
    .await;
    assert_eq!(status, 200, "{disable_body}");
    assert_eq!(disable_body["updated_count"], 2);
    assert_eq!(watch_orders.try_recv(), Ok("application_disabled"));
    assert_eq!(watch_core.try_recv(), Ok("application_disabled"));
    assert!(watch_backup.try_recv().is_err());

    // Disabled subtree applications immediately vanish from `applications.list`.
    let (_, after_disable) = post(
        &app,
        "/mcp",
        Some(mcp_token),
        json!({
            "jsonrpc": "2.0",
            "id": 3,
            "method": "tools/call",
            "params": {"name": "applications.list", "arguments": {}}
        }),
    )
    .await;
    let remaining: Vec<_> = after_disable["result"]["structuredContent"]["applications"]
        .as_array()
        .unwrap()
        .iter()
        .map(|a| a["name"].as_str().unwrap())
        .collect();
    assert_eq!(remaining, vec!["backup-ssh"]);

    // Bulk re-enable restores subtree applications and records `application_group.subtree_enabled`.
    let (status, enable_body) = call_admin(
        "POST",
        &format!("{groups_uri}/{prod_id}/policy"),
        json!({"enabled": true}),
    )
    .await;
    assert_eq!(status, 200, "{enable_body}");
    assert_eq!(enable_body["updated_count"], 2);

    let events = store
        .list_workspace_admin_events(ws.id, 20, 0)
        .await
        .unwrap();
    assert!(
        events
            .iter()
            .any(|e| e.action == "application_group.subtree_disabled")
    );
    assert!(
        events
            .iter()
            .any(|e| e.action == "application_group.subtree_enabled")
    );

    // 5. Deleting intermediate `Orders` reparents `Core` up to `Prod/Core` without deleting apps.
    let (status, _) = call_admin("DELETE", &format!("{groups_uri}/{orders_id}"), Value::Null).await;
    assert_eq!(status, 204);

    let (_, after_delete_list) = post(
        &app,
        "/mcp",
        Some(mcp_token),
        json!({
            "jsonrpc": "2.0",
            "id": 4,
            "method": "tools/call",
            "params": {"name": "applications.list", "arguments": {"type_id": "mysql-tunnel"}}
        }),
    )
    .await;
    let mysql_apps = after_delete_list["result"]["structuredContent"]["applications"]
        .as_array()
        .unwrap();
    assert_eq!(mysql_apps.len(), 1);
    assert_eq!(mysql_apps[0]["group_path"], "Prod/Core");
}
