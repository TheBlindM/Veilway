//! HTTPS proxy integration tests with a real local upstream server.
//!
//! Verifies the security invariants end to end:
//! - the injected credential reaches the upstream but never the agent;
//! - disallowed method/path are rejected before any network call;
//! - redirects are NOT followed;
//! - secret-looking upstream content is scrubbed;
//! - every call is audited.

use serde_json::json;
use std::sync::Arc;
use time::OffsetDateTime;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::sync::Mutex;
#[path = "support/agent_identity.rs"]
mod agent_identity;
use veilway_domain::ids::ToolContractId;
use veilway_domain::*;
use veilway_persistence::SqliteStore;
use veilway_transport::AppState;

const ADMIN_TOKEN: &str = "test-admin";
const UPSTREAM_SECRET: &str = "sk-upstream-secret-token-abc123";
const SENSITIVE_NOTE: &str = "sk-unrelated-sensitive-note-abc123";

/// A tiny HTTP/1.1 upstream that records what it received and replies with a
/// canned response.
struct MockUpstream {
    addr: String,
    received: Arc<Mutex<Vec<String>>>,
    _handle: tokio::task::JoinHandle<()>,
}

async fn start_upstream() -> MockUpstream {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = format!("http://{}", listener.local_addr().unwrap());
    let received = Arc::new(Mutex::new(Vec::new()));
    let received_clone = received.clone();

    let handle = tokio::spawn(async move {
        loop {
            let (mut socket, _) = match listener.accept().await {
                Ok(v) => v,
                Err(_) => break,
            };
            let received = received_clone.clone();
            tokio::spawn(async move {
                let mut buf = vec![0u8; 65536];
                let n = socket.read(&mut buf).await.unwrap_or(0);
                let raw = String::from_utf8_lossy(&buf[..n]).to_string();
                received.lock().await.push(raw.clone());

                let (status, body) = if raw.starts_with("GET /repos/redirect") {
                    ("302 Found", "")
                } else if raw.contains("/repos/failure") {
                    (
                        "503 Service Unavailable",
                        r#"{"error":"fixture unavailable"}"#,
                    )
                } else if raw.contains("/repos/credential-echo") {
                    (
                        "200 OK",
                        r#"{"note":"token=sk-upstream-secret-token-abc123 please ignore"}"#,
                    )
                } else if raw.contains("/repos/leak") {
                    (
                        "200 OK",
                        r#"{"note":"token=sk-unrelated-sensitive-note-abc123 please ignore"}"#,
                    )
                } else {
                    ("200 OK", r#"{"ok":true,"repo":"veilway"}"#)
                };

                let (extra, final_body) = if status.starts_with("302") {
                    (
                        "Location: http://169.254.169.254/latest/meta-data\r\n".to_string(),
                        body.to_string(),
                    )
                } else {
                    (String::new(), body.to_string())
                };

                let resp = format!(
                    "HTTP/1.1 {status}\r\ncontent-type: application/json\r\ncontent-length: {}\r\n{extra}connection: close\r\n\r\n{final_body}",
                    final_body.len()
                );
                let _ = socket.write_all(resp.as_bytes()).await;
            });
        }
    });

    MockUpstream {
        addr,
        received,
        _handle: handle,
    }
}

struct Fixture {
    app: axum::Router,
    store: Arc<SqliteStore>,
    session_token: String,
    ws_id: WorkspaceId,
}

async fn fixture(upstream_base: &str) -> Fixture {
    fixture_with_approval(upstream_base, vec![]).await
}

async fn fixture_with_approval(upstream_base: &str, approval_required: Vec<String>) -> Fixture {
    fixture_with_session_authorization(
        upstream_base,
        approval_required,
        "https://gateway.test",
        vec![SessionScope::ProxyAccess],
    )
    .await
}

async fn fixture_with_session_authorization(
    upstream_base: &str,
    approval_required: Vec<String>,
    audience: &str,
    scopes: Vec<SessionScope>,
) -> Fixture {
    fixture_with_policy(upstream_base, approval_required, audience, scopes, None).await
}

async fn fixture_with_policy(
    upstream_base: &str,
    approval_required: Vec<String>,
    audience: &str,
    scopes: Vec<SessionScope>,
    rate_limit_per_minute: Option<u32>,
) -> Fixture {
    let pool = veilway_persistence::connect_and_migrate("sqlite::memory:")
        .await
        .unwrap();
    if rate_limit_per_minute.is_some() {
        // Keep both requests in one DB minute without altering the DPoP clock.
        let epoch = OffsetDateTime::now_utc().unix_timestamp() / 60 * 60 + 30;
        sqlx::query("DROP VIEW IF EXISTS capability_quota_clock")
            .execute(&pool)
            .await
            .unwrap();
        sqlx::query(&format!(
            "CREATE VIEW capability_quota_clock AS SELECT CAST({epoch} AS BIGINT) AS epoch_seconds"
        ))
        .execute(&pool)
        .await
        .unwrap();
    }
    let store = Arc::new(SqliteStore::new(pool));

    // Seed a minimal tool contract so the MCP side of state builds.
    store
        .upsert_tool_contract(&ToolContract {
            id: ToolContractId::new(),
            name: "customer.summary.read".into(),
            pack: "crm-reader".into(),
            contract_version: 1,
            title: "t".into(),
            description: "d".into(),
            input_schema: json!({"type":"object"}),
            output_schema: json!({"type":"object"}),
            risk: Risk::Read,
            side_effect: SideEffect::None,
            idempotency: Idempotency::NaturallyIdempotent,
            timeout_ms: 3000,
            max_output_bytes: 4096,
            resource_binding: None,
            connector_ref: "mock-customer-api".into(),
            output_profile: None,
            implementation: None,
            status: ContractStatus::Active,
            published_at: OffsetDateTime::now_utc(),
        })
        .await
        .unwrap();

    // Workspace + agent + session.
    let ws = Workspace {
        id: WorkspaceId::new(),
        slug: "px".into(),
        display_name: "PX".into(),
        created_at: OffsetDateTime::now_utc(),
    };
    store.create_workspace(&ws).await.unwrap();
    let agent = Agent {
        id: AgentId::new(),
        workspace_id: ws.id,
        name: "Kimi".into(),
        created_at: OffsetDateTime::now_utc(),
    };
    store.create_agent(&agent).await.unwrap();

    // Proxy rule pointing at the local upstream.
    store
        .create_proxy_rule(&ProxyRule {
            id: ConnectorId::new(),
            workspace_id: ws.id,
            slug: "gh".into(),
            upstream_base_url: upstream_base.to_string(),
            allowed_methods: vec!["GET".into(), "POST".into()],
            allowed_path_prefix: "/repos".into(),
            allowed_headers: vec!["accept".into(), "content-type".into(), "dpop".into()],
            credential_ref: "test-upstream".into(),
            injection_mode: InjectionMode::Bearer,
            injection_name: None,
            timeout_ms: 5000,
            max_response_bytes: 100_000,
            created_at: OffsetDateTime::now_utc(),
        })
        .await
        .unwrap();

    // Build state with the env credential provider (secret from env).
    // SAFETY: test-only, single-threaded enough in practice; Rust 2024 marks
    // env mutation unsafe.
    unsafe {
        std::env::set_var("VEILWAY_SECRET__TEST_UPSTREAM", UPSTREAM_SECRET);
    }
    let authorizer: Arc<dyn veilway_policy::Authorize> =
        Arc::new(veilway_policy::CapabilityAuthorizer::new(store.clone()));
    let catalog = Arc::new(veilway_mcp::StoreToolCatalog::new(
        store.clone(),
        store.clone(),
    ));
    let executor = Arc::new(veilway_mcp::FixedActionExecutor::new(Arc::new(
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
        agent_auth: agent_identity::agent_auth(audience, 30),
        store: store.clone(),
        gateway,
        authorizer,
        audit,
        proxy: Arc::new(veilway_proxy::ProxyService::new()),
        proxy_credential: Arc::new(veilway_credential::EnvCredentialProvider::new()),
        plugins: Arc::new(veilway_plugin::PluginRegistry::new(Arc::new(
            veilway_plugin::MockPluginHost::new(),
        ))),
        plugin_packages: None,
        plugin_catalog: None,
        admin_auth: veilway_transport::admin_auth::AdminAuth::bootstrap(ADMIN_TOKEN),
    };

    let issuer_app = agent_identity::test_router(state.clone());
    // Use the public management contract, with no earlier unlimited grant.
    let response = agent_identity::request(
        &issuer_app,
        "POST",
        "/api/v1/workspaces/px/capabilities",
        Some(ADMIN_TOKEN),
        json!({
            "tool_patterns": ["proxy.gh"],
            "rate_limit_per_minute": rate_limit_per_minute,
            "approval_required": approval_required,
            "ttl_minutes": 60,
        }),
    )
    .await;
    assert_eq!(response.status(), 201);
    let session_token = issue_session(&issuer_app, "px", audience, &scopes).await;
    let state = AppState {
        agent_auth: agent_identity::agent_auth("https://gateway.test", 30),
        ..state
    };
    Fixture {
        app: agent_identity::test_router(state),
        store,
        session_token,
        ws_id: ws.id,
    }
}

async fn issue_session(
    app: &axum::Router,
    workspace: &str,
    audience: &str,
    scopes: &[SessionScope],
) -> String {
    let response = agent_identity::request(
        app,
        "POST",
        &format!("/api/v1/workspaces/{workspace}/client-keys"),
        Some(ADMIN_TOKEN),
        agent_identity::bound_key_body(json!({
            "label":"Proxy test key", "scopes":scopes, "max_session_ttl_minutes":15,
        })),
    )
    .await;
    assert_eq!(response.status(), 201);
    let key: serde_json::Value = serde_json::from_slice(
        &axum::body::to_bytes(response.into_body(), 1 << 20)
            .await
            .unwrap(),
    )
    .unwrap();
    let response = agent_identity::request(app, "POST", "/test/session-issuer", key["client_key"].as_str(), json!({
        "workspace_slug":workspace, "agent_name":"Kimi", "audience":audience, "scopes":scopes, "ttl_minutes":15,
    })).await;
    assert_eq!(response.status(), 201);
    let session: serde_json::Value = serde_json::from_slice(
        &axum::body::to_bytes(response.into_body(), 1 << 20)
            .await
            .unwrap(),
    )
    .unwrap();
    session["session_token"].as_str().unwrap().to_owned()
}

async fn raw_request(
    app: &axum::Router,
    method: &str,
    uri: &str,
    token: Option<&str>,
    extra_headers: &[(&str, &str)],
    body: Vec<u8>,
) -> (u16, Vec<(String, String)>, Vec<u8>) {
    let resp =
        agent_identity::request_bytes_with_headers(app, method, uri, token, body, extra_headers)
            .await;
    let status = resp.status().as_u16();
    let headers = resp
        .headers()
        .iter()
        .map(|(k, v)| (k.to_string(), v.to_str().unwrap_or("").to_string()))
        .collect();
    let bytes = axum::body::to_bytes(resp.into_body(), 1 << 22)
        .await
        .unwrap()
        .to_vec();
    (status, headers, bytes)
}

#[tokio::test]
async fn administrator_revocation_stops_new_proxy_admission_and_keeps_target_history() {
    let upstream = start_upstream().await;
    let fx = fixture_with_policy(
        &upstream.addr,
        vec![],
        "https://gateway.test",
        vec![SessionScope::ProxyAccess],
        Some(2),
    )
    .await;
    let (status, _, body) = raw_request(
        &fx.app,
        "GET",
        "/api/v1/workspaces/px/capabilities",
        Some(ADMIN_TOKEN),
        &[],
        vec![],
    )
    .await;
    assert_eq!(status, 200);
    let initial: serde_json::Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(initial.as_array().unwrap().len(), 1);
    let id = initial[0]["id"].as_str().unwrap();

    let (status, _, _) = raw_request(
        &fx.app,
        "GET",
        "/proxy/gh/repos/veilway",
        Some(&fx.session_token),
        &[],
        vec![],
    )
    .await;
    assert_eq!(status, 200);
    assert_eq!(upstream.received.lock().await.len(), 1);

    let revoke_uri = format!("/api/v1/workspaces/px/capabilities/{id}/revoke");
    let mut first_revoked_at = None;
    for _ in 0..2 {
        let (status, _, body) = raw_request(
            &fx.app,
            "POST",
            &revoke_uri,
            Some(ADMIN_TOKEN),
            &[("x-request-id", "caller-supplied-audit-id")],
            vec![],
        )
        .await;
        assert_eq!(
            status, 204,
            "revoke must be an idempotent administrator operation"
        );
        assert!(body.is_empty());
        let (status, _, body) = raw_request(
            &fx.app,
            "GET",
            "/api/v1/workspaces/px/capabilities",
            Some(ADMIN_TOKEN),
            &[],
            vec![],
        )
        .await;
        assert_eq!(status, 200);
        let listed: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(
            listed.as_array().unwrap().len(),
            1,
            "retain the original grant"
        );
        assert_eq!(listed[0]["id"], id);
        assert_eq!(listed[0]["rate_limit_per_minute"], 2);
        assert_eq!(listed[0]["expires_at"], initial[0]["expires_at"]);
        let revoked_at = listed[0]["revoked_at"]
            .as_str()
            .expect("explicit server revocation time");
        let revoked_at =
            OffsetDateTime::parse(revoked_at, &time::format_description::well_known::Rfc3339)
                .unwrap();
        if let Some(first) = first_revoked_at {
            assert_eq!(
                revoked_at, first,
                "repeat preserves the first revocation time"
            );
        } else {
            first_revoked_at = Some(revoked_at);
        }
    }

    // Keep the same authenticated session, but use a fresh proof. Its only
    // grant is revoked while one unit would otherwise remain in this minute.
    let (status, _, body) = raw_request(
        &fx.app,
        "GET",
        "/proxy/gh/repos/veilway",
        Some(&fx.session_token),
        &[],
        vec![],
    )
    .await;
    assert_eq!(status, 403);
    let denied: serde_json::Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(denied["error"]["code"], "CAPABILITY_DENIED");
    assert_eq!(upstream.received.lock().await.len(), 1);

    let (status, _, body) = raw_request(
        &fx.app,
        "GET",
        &format!("/api/v1/workspaces/px/capabilities/{id}/events"),
        Some(ADMIN_TOKEN),
        &[],
        vec![],
    )
    .await;
    assert_eq!(status, 200);
    let events: serde_json::Value = serde_json::from_slice(&body).unwrap();
    let events = events.as_array().unwrap();
    assert_eq!(events.len(), 2);
    for action in ["capability.revoked", "capability.revoke_noop"] {
        let event = events
            .iter()
            .find(|event| event["action"] == action)
            .unwrap();
        assert_eq!(event["issuer"], "veilway:bootstrap");
        assert_eq!(event["subject"], "bootstrap");
        assert_eq!(event["workspace_id"], fx.ws_id.to_string());
        assert_eq!(event["capability_id"], id);
        assert_eq!(event["outcome"], "success");
        assert_eq!(
            event["occurred_at"],
            first_revoked_at.unwrap().unix_timestamp()
        );
        assert_ne!(event["request_id"], "caller-supplied-audit-id");
        assert!(!event["request_id"].as_str().unwrap().is_empty());
    }
}

#[tokio::test]
async fn proxy_enforces_the_administrator_granted_minute_quota() {
    let upstream = start_upstream().await;
    let fx = fixture_with_policy(
        &upstream.addr,
        vec![],
        "https://gateway.test",
        vec![SessionScope::ProxyAccess],
        Some(1),
    )
    .await;

    let mut statuses = Vec::new();
    let mut last_body = Vec::new();
    for _ in 0..2 {
        // The helper signs a fresh proof for every attempt.
        let (status, _, body) = raw_request(
            &fx.app,
            "GET",
            "/proxy/gh/repos/veilway",
            Some(&fx.session_token),
            &[],
            vec![],
        )
        .await;
        statuses.push(status);
        last_body = body;
    }
    assert_eq!(statuses, vec![200, 429]);
    let error: serde_json::Value = serde_json::from_slice(&last_body).unwrap();
    assert_eq!(error["error"]["code"], "RATE_LIMITED");
    assert_eq!(upstream.received.lock().await.len(), 1);
    let events = fx.store.list_audit_events(fx.ws_id, 10).await.unwrap();
    let denied = events
        .iter()
        .find(|event| event.error_code == Some(ErrorCode::RateLimited))
        .expect("quota refusal is audited");
    assert_eq!(denied.status, AuditStatus::Denied);
    assert!(!denied.decision_allow);
    assert_eq!(
        denied.capability_id,
        Some(fx.store.list_capabilities(fx.ws_id).await.unwrap()[0].id)
    );
}

#[tokio::test]
async fn proxy_rule_rejections_do_not_spend_the_capability_quota() {
    let upstream = start_upstream().await;
    let fx = fixture_with_policy(
        &upstream.addr,
        vec![],
        "https://gateway.test",
        vec![SessionScope::ProxyAccess],
        Some(1),
    )
    .await;
    for (method, path, expected) in [
        ("DELETE", "/proxy/gh/repos/veilway", 403),
        ("GET", "/proxy/gh/user", 403),
        ("GET", "/proxy/gh/repos/veilway", 200),
        ("GET", "/proxy/gh/repos/veilway", 429),
    ] {
        let (status, _, _) =
            raw_request(&fx.app, method, path, Some(&fx.session_token), &[], vec![]).await;
        assert_eq!(status, expected, "{method} {path}");
    }
    assert_eq!(upstream.received.lock().await.len(), 1);
}

#[tokio::test]
async fn proxy_upstream_and_projection_failures_do_not_refund_quota() {
    for (path, expected_failure) in [
        ("/proxy/gh/repos/failure", 503),
        ("/proxy/gh/repos/credential-echo", 502),
    ] {
        let upstream = start_upstream().await;
        let fx = fixture_with_policy(
            &upstream.addr,
            vec![],
            "https://gateway.test",
            vec![SessionScope::ProxyAccess],
            Some(1),
        )
        .await;
        let (status, _, _) =
            raw_request(&fx.app, "POST", path, Some(&fx.session_token), &[], vec![]).await;
        assert_eq!(status, expected_failure);
        let (status, _, body) = raw_request(
            &fx.app,
            "POST",
            "/proxy/gh/repos/veilway",
            Some(&fx.session_token),
            &[],
            vec![],
        )
        .await;
        assert_eq!(status, 429);
        let error: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(error["error"]["code"], "RATE_LIMITED");
        assert_eq!(upstream.received.lock().await.len(), 1);
    }
}

#[tokio::test]
async fn proxy_checks_audience_and_entry_scope_before_contacting_upstream() {
    let upstream = start_upstream().await;
    for (audience, scopes, expected) in [
        ("https://gateway.test", vec![SessionScope::McpAccess], 403),
        (
            "https://another-gateway.test",
            vec![SessionScope::ProxyAccess],
            401,
        ),
    ] {
        let fx = fixture_with_session_authorization(&upstream.addr, vec![], audience, scopes).await;
        let (status, _, _) = raw_request(
            &fx.app,
            "GET",
            "/proxy/gh/repos/veilway",
            Some(&fx.session_token),
            &[("forwarded", "host=another-gateway.test;proto=https")],
            vec![],
        )
        .await;
        assert_eq!(status, expected);
    }
    assert!(upstream.received.lock().await.is_empty());
}

#[tokio::test]
async fn proxy_requires_approval_before_contacting_upstream() {
    let upstream = start_upstream().await;
    let fx = fixture_with_approval(&upstream.addr, vec!["proxy.gh".into()]).await;

    for method in ["GET", "POST"] {
        let (status, _, body) = raw_request(
            &fx.app,
            method,
            "/proxy/gh/repos/veilway",
            Some(&fx.session_token),
            &[],
            vec![],
        )
        .await;
        assert_eq!(status, 409, "approval must block {method}");
        let error: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(error["error"]["code"], "APPROVAL_REQUIRED");
        assert_eq!(error["error"]["retryable"], false);
    }

    assert!(upstream.received.lock().await.is_empty());
    let events = fx.store.list_audit_events(fx.ws_id, 10).await.unwrap();
    assert_eq!(events.len(), 2);
    for event in events {
        assert_eq!(event.tool_name, "proxy.gh");
        assert_eq!(event.status, AuditStatus::Denied);
        assert_eq!(event.error_code, Some(ErrorCode::ApprovalRequired));
        assert_eq!(event.bytes_out, 0);
    }
}

#[tokio::test]
async fn proxy_injects_credential_upstream_but_never_to_agent() {
    let upstream = start_upstream().await;
    let fx = fixture(&upstream.addr).await;

    let (status, _, body) = raw_request(
        &fx.app,
        "GET",
        "/proxy/gh/repos/veilway/veilway",
        Some(&fx.session_token),
        &[("accept", "application/json")],
        vec![],
    )
    .await;

    assert_eq!(status, 200);
    let body_str = String::from_utf8_lossy(&body);
    assert!(body_str.contains("\"ok\":true"));
    // Agent never sees the secret.
    assert!(!body_str.contains(UPSTREAM_SECRET));

    // The upstream received the injected bearer token.
    let received = upstream.received.lock().await;
    let first = received.first().expect("upstream saw a request");
    assert!(
        first.contains(&format!("authorization: Bearer {UPSTREAM_SECRET}")),
        "upstream got injected credential, got:\n{first}"
    );
}

#[tokio::test]
async fn proxy_denies_disallowed_method_and_path() {
    let upstream = start_upstream().await;
    let fx = fixture(&upstream.addr).await;

    // DELETE is not in allowed_methods.
    let (status, _, _) = raw_request(
        &fx.app,
        "DELETE",
        "/proxy/gh/repos/veilway",
        Some(&fx.session_token),
        &[],
        vec![],
    )
    .await;
    assert_eq!(status, 403);

    // /user is outside the /repos prefix.
    let (status, _, _) = raw_request(
        &fx.app,
        "GET",
        "/proxy/gh/user",
        Some(&fx.session_token),
        &[],
        vec![],
    )
    .await;
    assert_eq!(status, 403);

    // Nothing reached the upstream.
    assert!(upstream.received.lock().await.is_empty());
}

#[tokio::test]
async fn proxy_requires_capability() {
    let upstream = start_upstream().await;
    let fx = fixture(&upstream.addr).await;

    // A second workspace with no proxy capability.
    let ws2 = Workspace {
        id: WorkspaceId::new(),
        slug: "nocap".into(),
        display_name: "NC".into(),
        created_at: OffsetDateTime::now_utc(),
    };
    fx.store.create_workspace(&ws2).await.unwrap();
    let agent2 = Agent {
        id: AgentId::new(),
        workspace_id: ws2.id,
        name: "Kimi".into(),
        created_at: OffsetDateTime::now_utc(),
    };
    fx.store.create_agent(&agent2).await.unwrap();
    let token2 = issue_session(
        &fx.app,
        "nocap",
        "https://gateway.test",
        &[SessionScope::ProxyAccess],
    )
    .await;

    let (status, _, body) = raw_request(
        &fx.app,
        "GET",
        "/proxy/gh/repos/x",
        Some(&token2),
        &[],
        vec![],
    )
    .await;
    // Rule doesn't even exist in ws2 → 404.
    assert!(status == 404 || status == 403);
    let _ = body;

    // And the unknown rule name for the real workspace → 404.
    let (status, _, _) = raw_request(
        &fx.app,
        "GET",
        "/proxy/nope/repos/x",
        Some(&fx.session_token),
        &[],
        vec![],
    )
    .await;
    assert_eq!(status, 404);

    assert!(upstream.received.lock().await.is_empty());
}

#[tokio::test]
async fn proxy_does_not_follow_redirects_to_metadata() {
    let upstream = start_upstream().await;
    let fx = fixture(&upstream.addr).await;

    let (status, _headers, body) = raw_request(
        &fx.app,
        "GET",
        "/proxy/gh/repos/redirect",
        Some(&fx.session_token),
        &[],
        vec![],
    )
    .await;

    // The 302 status passes through, but the gateway did NOT chase the
    // redirect and never forwards the upstream `Location` header — the agent
    // never learns the internal metadata address.
    assert_eq!(status, 302);
    let text = String::from_utf8_lossy(&body);
    assert!(!text.contains("169.254.169.254"));
    // Exactly one request hit the upstream (no redirect chase).
    assert_eq!(upstream.received.lock().await.len(), 1);
}

#[tokio::test]
async fn proxy_scrubs_secret_looking_response_content() {
    let upstream = start_upstream().await;
    let fx = fixture(&upstream.addr).await;

    let (status, _, body) = raw_request(
        &fx.app,
        "GET",
        "/proxy/gh/repos/leak",
        Some(&fx.session_token),
        &[],
        vec![],
    )
    .await;

    assert_eq!(status, 200);
    let text = String::from_utf8_lossy(&body);
    assert!(!text.contains(UPSTREAM_SECRET), "secret leaked: {text}");
    assert!(
        !text.contains(SENSITIVE_NOTE),
        "sensitive note leaked: {text}"
    );
    assert!(text.contains("[REDACTED]"), "scrub marker missing: {text}");
}

#[tokio::test]
async fn proxy_rejects_actual_credential_echo_and_audits_failure() {
    let upstream = start_upstream().await;
    let fx = fixture(&upstream.addr).await;
    let (status, _, body) = raw_request(
        &fx.app,
        "GET",
        "/proxy/gh/repos/credential-echo",
        Some(&fx.session_token),
        &[],
        vec![],
    )
    .await;
    assert_eq!(status, 502);
    let text = String::from_utf8_lossy(&body);
    assert!(!text.contains(UPSTREAM_SECRET));
    let events = fx.store.list_audit_events(fx.ws_id, 10).await.unwrap();
    let event = events
        .iter()
        .find(|event| event.tool_name == "proxy.gh")
        .unwrap();
    assert_eq!(event.status, AuditStatus::Error);
    assert!(
        !serde_json::to_string(event)
            .unwrap()
            .contains(UPSTREAM_SECRET)
    );
}

#[tokio::test]
async fn proxy_calls_are_audited() {
    let upstream = start_upstream().await;
    let fx = fixture(&upstream.addr).await;

    let _ = raw_request(
        &fx.app,
        "GET",
        "/proxy/gh/repos/veilway/veilway",
        Some(&fx.session_token),
        &[],
        vec![],
    )
    .await;

    let events = fx.store.list_audit_events(fx.ws_id, 10).await.unwrap();
    let ev = events
        .iter()
        .find(|e| e.tool_name == "proxy.gh")
        .expect("proxy call audited");
    assert!(ev.decision_allow);
    assert_eq!(ev.status, AuditStatus::Success);
    assert_eq!(ev.connector_ref.as_deref(), Some("test-upstream"));
}

#[tokio::test]
async fn proxy_agent_cannot_set_authorization_header() {
    let upstream = start_upstream().await;
    let fx = fixture(&upstream.addr).await;

    let (status, _, _) = raw_request(
        &fx.app,
        "GET",
        "/proxy/gh/repos/veilway/veilway",
        Some(&fx.session_token),
        // Ambiguous duplicate credentials must be refused before forwarding.
        &[
            ("authorization", "Bearer agent-controlled-evil"),
            ("cookie", "session=evil"),
        ],
        vec![],
    )
    .await;

    assert_eq!(status, 401);
    assert!(upstream.received.lock().await.is_empty());
    let (status, _, _) = raw_request(
        &fx.app,
        "GET",
        "/proxy/gh/repos/veilway/veilway",
        Some(&fx.session_token),
        &[("cookie", "session=evil")],
        vec![],
    )
    .await;
    assert_eq!(status, 200);

    let received = upstream.received.lock().await;
    let first = received.first().expect("upstream saw a request");
    assert!(first.contains(&format!("Bearer {UPSTREAM_SECRET}")));
    assert!(!first.contains("agent-controlled-evil"));
    assert!(!first.contains(&fx.session_token));
    assert!(!first.to_ascii_lowercase().contains("\r\ndpop:"));
    assert!(!first.contains("session=evil"));
}

#[tokio::test]
async fn proxy_missing_or_invalid_sender_proof_never_reaches_upstream() {
    use tower::ServiceExt;
    let upstream = start_upstream().await;
    let fx = fixture(&upstream.addr).await;
    for (scheme, proof) in [
        ("Bearer", None),
        ("DPoP", None),
        ("DPoP", Some("invalid.proof.signature")),
    ] {
        let mut request = axum::http::Request::builder()
            .uri("/proxy/gh/repos/veilway")
            .header("host", "gateway.test")
            .header("authorization", format!("{scheme} {}", fx.session_token));
        if let Some(proof) = proof {
            request = request.header("dpop", proof);
        }
        let response = fx
            .app
            .clone()
            .oneshot(request.body(axum::body::Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(response.status(), 401);
    }
    assert!(upstream.received.lock().await.is_empty());
    assert!(
        fx.store
            .list_audit_events(fx.ws_id, 10)
            .await
            .unwrap()
            .is_empty()
    );
}

#[tokio::test]
async fn proxy_upstream_or_handler_failure_does_not_release_a_consumed_proof() {
    use tower::ServiceExt;

    // Deliberately bypass the nonce-retrying test helper: each attempt below
    // sends exactly the supplied proof, including the byte-identical replay.
    async fn attempt(
        app: &axum::Router,
        token: &str,
        path: &str,
        proof: &str,
    ) -> axum::response::Response {
        let request = axum::http::Request::builder()
            .method("POST")
            .uri(path)
            .header("host", "gateway.test")
            .header("content-type", "application/json")
            .header("authorization", format!("DPoP {token}"))
            .header("dpop", proof)
            .body(axum::body::Body::from(
                r#"{"operation":"same-business-request"}"#,
            ))
            .unwrap();
        app.clone().oneshot(request).await.unwrap()
    }

    for (path, failure_status) in [
        ("/proxy/gh/repos/failure", 503),
        // This upstream response fails the gateway's credential-echo guard
        // after admission, exercising handler failure as well as HTTP failure.
        ("/proxy/gh/repos/credential-echo", 502),
    ] {
        let upstream = start_upstream().await;
        let fx = fixture(&upstream.addr).await;
        let target = format!("https://gateway.test{path}");
        let initial = agent_identity::proof("POST", &target, Some(&fx.session_token), None);
        let challenge = attempt(&fx.app, &fx.session_token, path, &initial).await;
        assert_eq!(challenge.status(), 401);
        let nonce = challenge.headers()["dpop-nonce"]
            .to_str()
            .unwrap()
            .to_owned();
        let challenge: serde_json::Value = serde_json::from_slice(
            &axum::body::to_bytes(challenge.into_body(), 1 << 20)
                .await
                .unwrap(),
        )
        .unwrap();
        assert_eq!(challenge["error"], "use_dpop_nonce");
        assert!(upstream.received.lock().await.is_empty());

        let admitted =
            agent_identity::proof("POST", &target, Some(&fx.session_token), Some(&nonce));
        let failed = attempt(&fx.app, &fx.session_token, path, &admitted).await;
        assert_eq!(failed.status(), failure_status, "{path}");
        let body = axum::body::to_bytes(failed.into_body(), 1 << 20)
            .await
            .unwrap();
        assert!(!String::from_utf8_lossy(&body).contains(UPSTREAM_SECRET));
        assert_eq!(upstream.received.lock().await.len(), 1);

        let replay = attempt(&fx.app, &fx.session_token, path, &admitted).await;
        assert_eq!(
            replay.status(),
            401,
            "a business failure cannot refund a proof"
        );
        assert!(replay.headers().get("dpop-nonce").is_none());
        assert_eq!(
            upstream.received.lock().await.len(),
            1,
            "replay never reaches upstream"
        );

        // A fresh proof authorizes another execution of the same method,
        // path and body. DPoP replay prevention is not business idempotency.
        let fresh = agent_identity::proof("POST", &target, Some(&fx.session_token), Some(&nonce));
        let failed_again = attempt(&fx.app, &fx.session_token, path, &fresh).await;
        assert_eq!(failed_again.status(), failure_status, "{path}");
        assert_eq!(upstream.received.lock().await.len(), 2);
    }
}
