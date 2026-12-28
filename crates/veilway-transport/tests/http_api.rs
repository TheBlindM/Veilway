//! HTTP-layer integration tests: routing, bearer auth, error envelope and
//! the full admin → session → MCP flow over the Axum router. SSH tunnel
//! tests use loopback sockets for real WebSocket upgrades and SSH peers.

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

#[path = "auth/ssh_browser.rs"]
mod ssh_browser;
#[path = "auth/ssh_interactive_tunnel.rs"]
mod ssh_interactive_tunnel;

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

async fn personal_workspace_slug(app: &axum::Router) -> String {
    let (s, workspaces) = get(app, "/api/v1/workspaces", Some(ADMIN_SESSION)).await;
    assert_eq!(s, 200, "{workspaces}");
    workspaces
        .as_array()
        .unwrap()
        .iter()
        .find_map(|ws| ws["slug"].as_str().filter(|slug| slug.starts_with("ws-")))
        .expect("seeded local admin personal workspace")
        .to_owned()
}

#[tokio::test]
async fn new_agent_applications_require_an_explicit_access_policy_even_as_drafts() {
    let (app, _) = app().await;
    let slug = personal_workspace_slug(&app).await;
    let path = format!("/api/v1/workspaces/{slug}/applications");
    for (kind, config) in [
        ("mysql-tunnel", json!({"host":"mysql.example.test"})),
        ("postgres-tunnel", json!({"host":"pg.example.test"})),
        ("redis-tunnel", json!({"host":"redis.example.test"})),
        ("http-tunnel", json!({"host":"api.example.test"})),
        ("ssh-tunnel", json!({"host":"ssh.example.test"})),
        (
            "ssh-tunnel",
            json!({"profile":"jumpserver","jumpserver":{"mode":"inventory"}}),
        ),
        (
            "ssh-tunnel",
            json!({"profile":"jumpserver","jumpserver":{"mode":"direct"}}),
        ),
    ] {
        let (status, body) = post(
            &app,
            &path,
            Some(ADMIN_SESSION),
            json!({"name":"missing policy","type_id":kind,"config":config,"save_as_draft":true}),
        )
        .await;
        assert_eq!(status, 400, "{kind}: {body}");
        assert!(
            body["error"]["message"]
                .as_str()
                .is_some_and(|message| message.contains("access policy")),
            "{kind}: {body}"
        );
    }
}

#[tokio::test]
async fn management_activity_is_paged_and_reports_workspace_totals() {
    let (app, _) = app().await;
    let admin = Some(ADMIN_SESSION);
    let personal_slug = personal_workspace_slug(&app).await;

    for index in 0..2 {
        let (s, application) = post(
            &app,
            &format!("/api/v1/workspaces/{personal_slug}/applications"),
            admin,
            json!({
                "name": format!("draft-{index}"),
                "type_id": "redis-tunnel",
                "config": {
                    "access_policy": { "kind": "transparent" },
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

/// Exercise the installed Agent endpoints and their nonce handshake against
/// both the HTTPS fixture and a local development origin.
async fn device_request(
    app: &axum::Router,
    origin: &str,
    method: &str,
    path: &str,
    credential: Option<&str>,
    body: Value,
) -> (u16, Value) {
    let host = origin.split_once("://").unwrap().1;
    let mut nonce: Option<String> = None;
    for attempt in 0..2 {
        let proof = agent_identity::proof(
            method,
            &format!("{origin}{}", path.split('?').next().unwrap()),
            credential,
            nonce.as_deref(),
        );
        let mut req = axum::http::Request::builder()
            .method(method)
            .uri(path)
            .header("host", host)
            .header("content-type", "application/json")
            .header("dpop", proof);
        if let Some(code) = credential {
            req = req.header("authorization", format!("DPoP {code}"));
        }
        let content = if body.is_null() {
            axum::body::Body::empty()
        } else {
            axum::body::Body::from(body.to_string())
        };
        let response = app
            .clone()
            .oneshot(req.body(content).unwrap())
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
        if attempt == 1 || nonce.is_none() || !matches!(status, 400 | 401) {
            return (status, parsed);
        }
    }
    unreachable!()
}

async fn enroll_device(
    app: &axum::Router,
    user_id: &str,
    origin: &str,
    admin_post: impl AsyncFn(&str, Value) -> (u16, Value),
) -> (String, String) {
    let device_post = async |path: &str, body: Value, credential: Option<&str>| {
        device_request(app, origin, "POST", path, credential, body).await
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

    let (status, preview) = admin_post(
        "/api/v1/device-enrollments/lookup",
        json!({"user_code": enrollment_req["user_code"]}),
    )
    .await;
    assert_eq!(status, 200, "{preview}");

    let (status, approved) = admin_post(
        &format!(
            "/api/v1/device-enrollments/{}/approve",
            enrollment_req["enrollment_id"].as_str().unwrap()
        ),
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
    (installation_id.to_owned(), mcp_token.to_owned())
}

#[tokio::test]
async fn enrolled_installation_mcp_exposes_only_application_discovery_and_retired_routes_are_unmounted()
 {
    let (app, _store) = app().await;
    let admin = Some(ADMIN_SESSION);

    let (status, session_info) = get(&app, "/api/v1/auth/session", admin).await;
    assert_eq!(status, 200, "{session_info}");
    let user_id = session_info["user"]["id"].as_str().unwrap();
    let personal_slug = format!("ws-{user_id}");
    let (_, mcp_token) = enroll_device(
        &app,
        user_id,
        agent_identity::PUBLIC_ORIGIN,
        async |path, body| post(&app, path, admin, body).await,
    )
    .await;

    // POST /mcp tools/list for an enrolled Installation exposes ONLY applications.list and applications.describe.
    let (status, list) = post(
        &app,
        "/mcp",
        Some(&mcp_token),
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
