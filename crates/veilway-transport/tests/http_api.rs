//! HTTP-layer integration tests: routing, bearer auth, error envelope and
//! the full admin → session → MCP flow over the Axum router (in-process,
//! no sockets).

#[path = "auth/local_members.rs"]
mod local_members;

#[path = "auth/account_security.rs"]
mod account_security;

#[path = "auth/bootstrap.rs"]
mod admin_identity;
#[path = "auth/oidc_audit_postgres.rs"]
mod oidc_audit_postgres;
#[path = "auth/oidc.rs"]
mod oidc_identity;
#[path = "auth/oidc_security.rs"]
mod oidc_security;

#[path = "client_keys/lifecycle.rs"]
mod client_key_lifecycle;

#[path = "capabilities/api.rs"]
mod capability_quota_api;

#[path = "capabilities/revocation.rs"]
mod capability_revocation_api;

#[path = "credentials/api.rs"]
mod credentials_api;

#[path = "auth/agent_scope.rs"]
mod agent_scope;

#[path = "auth/agent_dpop.rs"]
mod agent_dpop;

#[path = "support/agent_identity.rs"]
mod agent_identity;

use base64::Engine;
use serde_json::{Value, json};
use std::sync::Arc;
use std::time::Duration;
use time::OffsetDateTime;
use tokio_stream::StreamExt;
use tower::ServiceExt;
use veilway_domain::{
    ContractStatus, Idempotency, Risk, SideEffect, ToolContract, ids::ToolContractId,
};
use veilway_persistence::SqliteStore;
use veilway_transport::AppState;

#[path = "mcp/negotiation.rs"]
mod mcp_negotiation;

#[path = "mcp/quota.rs"]
mod mcp_quota;

#[path = "mcp/revocation.rs"]
mod mcp_revocation;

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
    let contract = ToolContract {
        id: ToolContractId::new(),
        name: "customer.summary.read".into(),
        pack: "crm-reader".into(),
        contract_version: 1,
        title: "Read customer summary".into(),
        description: "Read the authorized summary for one customer.".into(),
        input_schema: json!({
            "type": "object", "required": ["customer_id"], "additionalProperties": false,
            "properties": { "customer_id": { "type": "string", "pattern": "^cust_[a-z0-9_]+$" } }
        }),
        output_schema: json!({
            "type": "object", "required": ["customer_id", "status"],
            "properties": {
                "customer_id": { "type": "string" },
                "display_name": { "type": "string" },
                "status": { "type": "string", "enum": ["active", "inactive", "unknown"] },
                "tier": { "type": "string" }
            }
        }),
        risk: Risk::Read,
        side_effect: SideEffect::None,
        idempotency: Idempotency::NaturallyIdempotent,
        timeout_ms: 3000,
        max_output_bytes: 8192,
        resource_binding: Some("customer_id".into()),
        connector_ref: "mock-customer-api".into(),
        output_profile: Some("redact-pii".into()),
        implementation: None,
        status: ContractStatus::Active,
        published_at: OffsetDateTime::now_utc(),
    };
    store.upsert_tool_contract(&contract).await.unwrap();

    let authorizer: Arc<dyn veilway_policy::Authorize> =
        Arc::new(veilway_policy::CapabilityAuthorizer::new(store.clone()));
    let catalog: Arc<dyn veilway_mcp::ToolCatalog> = Arc::new(veilway_mcp::StoreToolCatalog::new(
        store.clone(),
        store.clone(),
    ));
    let executor: Arc<dyn veilway_mcp::ActionExecutor> =
        Arc::new(veilway_mcp::FixedActionExecutor::new(Arc::new(
            veilway_credential::MockCredentialProvider::new(),
        )));
    let audit: Arc<dyn veilway_domain::AuditSink> = store.clone();
    let gateway = Arc::new(veilway_mcp::McpGateway::new(
        catalog,
        authorizer.clone(),
        executor,
        audit.clone(),
    ));
    let state = AppState {
        agent_auth,
        store: store.clone(),
        gateway,
        authorizer,
        audit,
        proxy_credential: Arc::new(veilway_credential::MockCredentialProvider::new()),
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
    let body = if uri.ends_with("/client-keys") {
        agent_identity::bound_key_body(body)
    } else {
        body
    };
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
    assert_eq!(
        post(
            &app,
            "/api/v1/workspaces/stream-a/agents",
            Some(ADMIN_SESSION),
            json!({"name":"Stream Agent"}),
        )
        .await
        .0,
        201
    );
    let (_, key) = post(
        &app,
        "/api/v1/workspaces/stream-a/client-keys",
        Some(ADMIN_SESSION),
        json!({"scopes":["mcp:access"],"max_session_ttl_minutes":30,"label":"stream-client"}),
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

    assert_eq!(
        post(
            &app,
            "/api/v1/workspaces/stream-b/capabilities",
            Some(ADMIN_SESSION),
            json!({"tool_patterns":["customer.summary.read"],"ttl_minutes":60}),
        )
        .await
        .0,
        201
    );
    assert!(
        tokio::time::timeout(Duration::from_millis(150), events.next())
            .await
            .is_err()
    );

    assert_eq!(
        post(
            &app,
            "/api/v1/workspaces/stream-a/capabilities",
            Some(ADMIN_SESSION),
            json!({"tool_patterns":["customer.summary.read"],"ttl_minutes":60}),
        )
        .await
        .0,
        201
    );
    let event = tokio::time::timeout(Duration::from_secs(2), events.next())
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    assert!(String::from_utf8_lossy(&event).contains("notifications/tools/list_changed"));

    assert_eq!(
        post(
            &app,
            &format!(
                "/api/v1/sessions/{}/revoke",
                session["session_id"].as_str().unwrap()
            ),
            Some(ADMIN_SESSION),
            json!({}),
        )
        .await
        .0,
        204
    );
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
    let (app, _) = client_key_app().await;
    let admin = Some(ADMIN_SESSION);

    // 1. Workspace + agent + client key + capability via admin API.
    let (s, _) = post(
        &app,
        "/api/v1/workspaces",
        admin,
        json!({"slug":"demo","display_name":"Demo"}),
    )
    .await;
    assert_eq!(s, 201);
    let (s, _) = post(
        &app,
        "/api/v1/workspaces/demo/agents",
        admin,
        json!({"name":"Kimi"}),
    )
    .await;
    assert_eq!(s, 201);
    let (s, key_resp) = post(
        &app,
        "/api/v1/workspaces/demo/client-keys",
        admin,
        json!({"scopes":["mcp:access"],"max_session_ttl_minutes":30,"label":"dev"}),
    )
    .await;
    assert_eq!(s, 201);
    let client_key = key_resp["client_key"].as_str().unwrap().to_string();
    assert!(client_key.starts_with("vwk_"));
    let (s, _) = post(
        &app,
        "/api/v1/workspaces/demo/capabilities",
        admin,
        json!({"tool_patterns":["customer.summary.read"], "ttl_minutes": 60}),
    )
    .await;
    assert_eq!(s, 201);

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
    assert_eq!(list["result"]["tools"][0]["name"], "customer.summary.read");

    let (s, call) = post(
        &app,
        "/mcp",
        Some(&session_token),
        json!({"jsonrpc":"2.0","id":3,"method":"tools/call",
               "params":{"name":"customer.summary.read","arguments":{"customer_id":"cust_001"}}}),
    )
    .await;
    assert_eq!(s, 200);
    assert_eq!(call["result"]["isError"], false);
    assert_eq!(
        call["result"]["structuredContent"]["customer_id"],
        "cust_001"
    );
    // No secret material anywhere in the MCP response.
    assert!(!call.to_string().contains("internal_note"));
    assert!(!call.to_string().contains("hunter2"));

    // 4. Audit visible via admin API.
    let (s, audit) = get(&app, "/api/v1/workspaces/demo/audit-events", admin).await;
    assert_eq!(s, 200);
    let events = audit["events"].as_array().unwrap();
    assert!(
        events
            .iter()
            .any(|e| e["tool_name"] == "customer.summary.read" && e["status"] == "success")
    );
    let core_event = events
        .iter()
        .find(|e| e["tool_name"] == "customer.summary.read")
        .unwrap();
    assert_eq!(core_event["connector_ref"], "mock-customer-api");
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
        "/api/v1/workspaces/demo/audit-events?q=customer.summary&limit=5",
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
    let (s, body) = post(
        &app,
        "/api/v1/workspaces",
        admin,
        json!({"slug":"activity","display_name":"Activity"}),
    )
    .await;
    assert_eq!(s, 201, "{body}");

    for index in 0..2 {
        let (s, capability) = post(
            &app,
            "/api/v1/workspaces/activity/capabilities",
            admin,
            json!({"tool_patterns":["customer.summary.read"], "ttl_minutes": 60}),
        )
        .await;
        assert_eq!(s, 201, "{index}: {capability}");
        let id = capability["id"].as_str().unwrap();
        let (s, body) = post(
            &app,
            &format!("/api/v1/workspaces/activity/capabilities/{id}/revoke"),
            admin,
            json!({}),
        )
        .await;
        assert_eq!(s, 204, "{index}: {body}");
    }

    let (s, first) = get(
        &app,
        "/api/v1/workspaces/activity/configuration-events?limit=1&offset=0",
        admin,
    )
    .await;
    assert_eq!(s, 200, "{first}");
    assert!(first["total"].as_u64().unwrap() >= 2, "{first}");
    assert_eq!(first["events"].as_array().unwrap().len(), 1);

    let (s, beyond) = get(
        &app,
        "/api/v1/workspaces/activity/configuration-events?limit=1&offset=100000",
        admin,
    )
    .await;
    assert_eq!(s, 200, "{beyond}");
    assert!(beyond["events"].as_array().unwrap().is_empty());

    let (s, invalid) = get(
        &app,
        "/api/v1/workspaces/activity/configuration-events?limit=0",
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
    let (app, _) = client_key_app().await;
    let admin = Some(ADMIN_SESSION);
    let _ = post(
        &app,
        "/api/v1/workspaces",
        admin,
        json!({"slug":"rev","display_name":"R"}),
    )
    .await;
    let _ = post(
        &app,
        "/api/v1/workspaces/rev/agents",
        admin,
        json!({"name":"Kimi"}),
    )
    .await;
    let (_, key_resp) = post(
        &app,
        "/api/v1/workspaces/rev/client-keys",
        admin,
        json!({"scopes":["mcp:access"],"max_session_ttl_minutes":30,"label":"k"}),
    )
    .await;
    let client_key = key_resp["client_key"].as_str().unwrap().to_string();
    let _ = post(
        &app,
        "/api/v1/workspaces/rev/capabilities",
        admin,
        json!({"tool_patterns":["customer.summary.read"],"ttl_minutes":60}),
    )
    .await;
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

    let (s, _) = post(
        &app,
        &format!("/api/v1/sessions/{session_id}/revoke"),
        admin,
        json!({}),
    )
    .await;
    assert_eq!(s, 204);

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
