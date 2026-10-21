//! End-to-end tracer-bullet integration test.
//!
//! Covers the full closed loop without a network socket:
//!   admin token → workspace → agent → client key → session →
//!   capability → MCP initialize/tools.list/tools.call → audit events,
//! plus the security negative cases (deny-by-default, cross-workspace,
//! revoked session, schema violation, secret scrubbing).

#[path = "../../veilway-transport/tests/support/agent_identity.rs"]
mod agent_identity;

use serde_json::{Value, json};
use std::sync::Arc;
use time::OffsetDateTime;
use veilway_domain::{
    Agent, Capability, ClientKey, ContractStatus, Idempotency, Risk, SessionStatus, SideEffect,
    ToolContract, Workspace, hash_token, ids::*,
};
use veilway_mcp::McpGateway;
use veilway_persistence::SqliteStore;
use veilway_policy::CapabilityAuthorizer;
use veilway_transport::AppState;

const ADMIN_TOKEN: &str = "test-admin-token";

async fn test_state() -> (AppState, Arc<SqliteStore>) {
    let pool = veilway_persistence::connect_and_migrate("sqlite::memory:")
        .await
        .unwrap();
    let store = Arc::new(SqliteStore::new(pool));
    seed_contract(&store).await;

    let authorizer: Arc<dyn veilway_policy::Authorize> =
        Arc::new(CapabilityAuthorizer::new(store.clone()));
    let catalog = Arc::new(veilway_mcp::StoreToolCatalog::new(
        store.clone(),
        store.clone(),
    ));
    let provider = Arc::new(veilway_credential::MockCredentialProvider::new());
    let executor = Arc::new(veilway_mcp::FixedActionExecutor::new(provider));
    let audit: Arc<dyn veilway_domain::AuditSink> = store.clone();
    let gateway = Arc::new(McpGateway::new(
        catalog,
        authorizer.clone(),
        executor,
        audit.clone(),
    ));

    let state = AppState {
        agent_auth: agent_identity::agent_auth("https://gateway.test", 30),
        store: store.clone(),
        gateway,
        authorizer,
        audit,
        proxy: Arc::new(veilway_proxy::ProxyService::new()),
        proxy_credential: Arc::new(veilway_credential::MockCredentialProvider::new()),
        plugins: Arc::new(veilway_plugin::PluginRegistry::new(Arc::new(
            veilway_plugin::MockPluginHost::new(),
        ))),
        plugin_packages: None,
        plugin_catalog: None,
        admin_auth: veilway_transport::admin_auth::AdminAuth::bootstrap(ADMIN_TOKEN),
    };
    (state, store)
}

async fn seed_contract(store: &SqliteStore) {
    let contract = ToolContract {
        id: ToolContractId::new(),
        name: "customer.summary.read".into(),
        pack: "crm-reader".into(),
        contract_version: 1,
        title: "Read customer summary".into(),
        description: "Read the authorized summary for one customer.".into(),
        input_schema: json!({
            "type": "object",
            "required": ["customer_id"],
            "additionalProperties": false,
            "properties": { "customer_id": { "type": "string", "pattern": "^cust_[a-z0-9_]+$" } }
        }),
        output_schema: json!({
            "type": "object",
            "required": ["customer_id", "status"],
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
}

struct Fixture {
    ws: Workspace,
    #[allow(dead_code)]
    agent: Agent,
    #[allow(dead_code)]
    raw_client_key: String,
    raw_session_token: String,
}

async fn provision(store: &SqliteStore, slug: &str) -> Fixture {
    let ws = Workspace {
        id: WorkspaceId::new(),
        slug: slug.into(),
        display_name: slug.into(),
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

    let raw_client_key = format!("vwk_test_{slug}");
    store
        .create_client_key(&ClientKey {
            dpop_jkt: Some(agent_identity::jkt()),
            session_policy: Some(veilway_domain::ClientKeySessionPolicy {
                audience: "https://gateway.test".into(),
                scopes: vec![veilway_domain::SessionScope::McpAccess],
                max_session_ttl_minutes: 30,
            }),
            id: ClientKeyId::new(),
            workspace_id: ws.id,
            agent_id: Some(agent.id),
            label: "test key".into(),
            key_hash: hash_token(&raw_client_key),
            created_at: OffsetDateTime::now_utc(),
            revoked_at: None,
            last_used_at: None,
        })
        .await
        .unwrap();

    let raw_session_token = format!("vws_test_{slug}");
    store
        .create_session(&veilway_domain::AgentSession {
            audience: "https://gateway.test".into(),
            scopes: vec![veilway_domain::SessionScope::McpAccess],
            id: SessionId::new(),
            agent_id: agent.id,
            workspace_id: ws.id,
            run_id: Some("run-1".into()),
            token_hash: hash_token(&raw_session_token),
            status: SessionStatus::Active,
            expires_at: OffsetDateTime::now_utc() + time::Duration::minutes(15),
            created_at: OffsetDateTime::now_utc(),
            revoked_at: None,
        })
        .await
        .unwrap();

    Fixture {
        ws,
        agent,
        raw_client_key,
        raw_session_token,
    }
}

async fn grant(store: &SqliteStore, ws_id: WorkspaceId, patterns: Vec<&str>) {
    store
        .create_capability(&Capability {
            revoked_at: None,
            id: CapabilityId::new(),
            workspace_id: ws_id,
            agent_id: None,
            tool_patterns: patterns.into_iter().map(String::from).collect(),
            resource_constraints: Default::default(),
            rate_limit_per_minute: None,
            approval_required: vec![],
            expires_at: OffsetDateTime::now_utc() + time::Duration::minutes(15),
            created_at: OffsetDateTime::now_utc(),
        })
        .await
        .unwrap();
}

fn mcp_req(method: &str, params: Value) -> veilway_mcp::JsonRpcRequest {
    veilway_mcp::JsonRpcRequest {
        jsonrpc: "2.0".into(),
        id: Some(json!(1)),
        method: method.into(),
        params,
    }
}

#[tokio::test]
async fn initialize_returns_capabilities_without_secrets() {
    let (state, store) = test_state().await;
    let fx = provision(&store, "init-ws").await;
    let p = principal_for_async(&store, &fx.raw_session_token).await;

    let resp = state
        .gateway
        .handle(&p, mcp_req("initialize", initialize_params("2025-06-18")))
        .await
        .expect("initialize responds");
    let result = resp.result.expect("result present");
    assert_eq!(result["serverInfo"]["name"], "veilway");
    assert_eq!(result["capabilities"]["tools"]["listChanged"], true);
    let serialized = result.to_string();
    assert!(!serialized.contains(ADMIN_TOKEN));
    assert!(!serialized.contains("sk-"));
}

fn initialize_params(version: &str) -> Value {
    json!({
        "protocolVersion": version,
        "capabilities": {},
        "clientInfo": {"name": "Veilway test client", "version": "1.0"}
    })
}

#[tokio::test]
async fn initialize_negotiates_supported_versions_and_rejects_malformed_params() {
    let (state, store) = test_state().await;
    let fx = provision(&store, "negotiation-ws").await;
    let principal = principal_for_async(&store, &fx.raw_session_token).await;
    for (requested, expected) in [
        ("2025-06-18", "2025-06-18"),
        ("2025-03-26", "2025-03-26"),
        ("2099-01-01", "2025-06-18"),
        ("2024-11-05", "2025-06-18"),
    ] {
        let response = state
            .gateway
            .handle(
                &principal,
                mcp_req("initialize", initialize_params(requested)),
            )
            .await
            .unwrap();
        assert_eq!(response.result.unwrap()["protocolVersion"], expected);
    }
    let mut invalid = vec![Value::Null, json!({}), json!([])];
    for (field, value) in [
        ("protocolVersion", json!(42)),
        ("capabilities", json!([])),
        ("capabilities", json!({"roots":{"listChanged":"yes"}})),
        ("capabilities", json!({"sampling":true})),
        ("capabilities", json!({"experimental":{"example":true}})),
        ("clientInfo", json!({"name":"test"})),
        ("clientInfo", json!({"name": 7, "version":"1"})),
    ] {
        let mut params = initialize_params("2025-06-18");
        params[field] = value;
        invalid.push(params);
    }
    for params in invalid {
        let response = state
            .gateway
            .handle(&principal, mcp_req("initialize", params))
            .await
            .unwrap();
        assert_eq!(response.error.unwrap().code, -32602);
    }
}

#[tokio::test]
async fn tools_list_empty_without_capability() {
    let (state, store) = test_state().await;
    let fx = provision(&store, "list-empty-ws").await;
    let p = principal_for_async(&store, &fx.raw_session_token).await;

    let resp = state
        .gateway
        .handle(&p, mcp_req("tools/list", json!({})))
        .await
        .unwrap();
    let tools = resp.result.unwrap()["tools"].as_array().unwrap().clone();
    assert!(tools.is_empty(), "no capability ⇒ empty tool list");
}

#[tokio::test]
async fn tools_list_and_call_with_capability() {
    let (state, store) = test_state().await;
    let fx = provision(&store, "happy-ws").await;
    grant(&store, fx.ws.id, vec!["customer.summary.read"]).await;
    let p = principal_for_async(&store, &fx.raw_session_token).await;

    // tools/list shows the granted tool.
    let resp = state
        .gateway
        .handle(&p, mcp_req("tools/list", json!({})))
        .await
        .unwrap();
    let tools = resp.result.unwrap()["tools"].as_array().unwrap().clone();
    assert_eq!(tools.len(), 1);
    assert_eq!(tools[0]["name"], "customer.summary.read");

    // tools/call executes the fixed action.
    let resp = state
        .gateway
        .handle(
            &p,
            mcp_req(
                "tools/call",
                json!({"name": "customer.summary.read", "arguments": {"customer_id": "cust_001"}}),
            ),
        )
        .await
        .unwrap();
    let result = resp.result.unwrap();
    assert_eq!(result["isError"], false);
    let structured = &result["structuredContent"];
    assert_eq!(structured["customer_id"], "cust_001");
    assert_eq!(structured["status"], "active");

    // Projected output must not contain undeclared fields or secrets.
    let serialized = structured.to_string();
    assert!(!serialized.contains("internal_note"));
    assert!(!serialized.contains("api_key"));
    assert!(!serialized.contains("sk-should-never-leak"));
    assert!(!serialized.contains("hunter2"));

    // Audit event recorded.
    let events = store.list_audit_events(fx.ws.id, 10).await.unwrap();
    assert!(!events.is_empty());
    let ev = events
        .iter()
        .find(|e| e.tool_name == "customer.summary.read")
        .unwrap();
    assert!(ev.decision_allow);
    assert_eq!(ev.status, veilway_domain::AuditStatus::Success);
}

#[tokio::test]
async fn call_denied_without_capability_even_if_contract_exists() {
    let (state, store) = test_state().await;
    let fx = provision(&store, "deny-ws").await;
    let p = principal_for_async(&store, &fx.raw_session_token).await;

    let resp = state
        .gateway
        .handle(
            &p,
            mcp_req(
                "tools/call",
                json!({"name": "customer.summary.read", "arguments": {"customer_id": "cust_001"}}),
            ),
        )
        .await
        .unwrap();
    let result = resp.result.unwrap();
    assert_eq!(result["isError"], true);
    assert!(
        result["content"][0]["text"]
            .as_str()
            .unwrap()
            .contains("CAPABILITY_DENIED")
    );

    let events = store.list_audit_events(fx.ws.id, 10).await.unwrap();
    let ev = events
        .iter()
        .find(|e| e.tool_name == "customer.summary.read")
        .expect("deny is audited");
    assert!(!ev.decision_allow);
    assert_eq!(
        ev.error_code,
        Some(veilway_domain::ErrorCode::CapabilityDenied)
    );
}

#[tokio::test]
async fn cross_workspace_capability_does_not_leak() {
    let (state, store) = test_state().await;
    let fx_a = provision(&store, "ws-a").await;
    let fx_b = provision(&store, "ws-b").await;
    // Capability belongs to workspace B only.
    grant(&store, fx_b.ws.id, vec!["customer.summary.read"]).await;

    // Session of workspace A must not see or call the tool.
    let p_a = principal_for_async(&store, &fx_a.raw_session_token).await;
    let resp = state
        .gateway
        .handle(&p_a, mcp_req("tools/list", json!({})))
        .await
        .unwrap();
    assert!(resp.result.unwrap()["tools"].as_array().unwrap().is_empty());

    let resp = state
        .gateway
        .handle(
            &p_a,
            mcp_req(
                "tools/call",
                json!({"name": "customer.summary.read", "arguments": {"customer_id": "cust_001"}}),
            ),
        )
        .await
        .unwrap();
    assert_eq!(resp.result.unwrap()["isError"], true);
}

#[tokio::test]
async fn invalid_input_rejected_before_authorization() {
    let (state, store) = test_state().await;
    let fx = provision(&store, "schema-ws").await;
    grant(&store, fx.ws.id, vec!["customer.summary.read"]).await;
    let p = principal_for_async(&store, &fx.raw_session_token).await;

    // Unknown extra field is rejected by additionalProperties: false.
    let resp = state
        .gateway
        .handle(
            &p,
            mcp_req(
                "tools/call",
                json!({"name": "customer.summary.read",
                       "arguments": {"customer_id": "cust_001", "sql": "DROP TABLE users"}}),
            ),
        )
        .await
        .unwrap();
    let result = resp.result.unwrap();
    assert_eq!(result["isError"], true);
    assert!(
        result["content"][0]["text"]
            .as_str()
            .unwrap()
            .contains("VALIDATION_FAILED")
    );
}

#[tokio::test]
async fn resource_constraint_enforced_at_call_time() {
    let (state, store) = test_state().await;
    let fx = provision(&store, "constrain-ws").await;
    // Grant only cust_001.
    let mut constraints = std::collections::BTreeMap::new();
    constraints.insert("customer_id".to_string(), vec!["cust_001".to_string()]);
    store
        .create_capability(&Capability {
            revoked_at: None,
            id: CapabilityId::new(),
            workspace_id: fx.ws.id,
            agent_id: None,
            tool_patterns: vec!["customer.summary.read".into()],
            resource_constraints: constraints,
            rate_limit_per_minute: None,
            approval_required: vec![],
            expires_at: OffsetDateTime::now_utc() + time::Duration::minutes(15),
            created_at: OffsetDateTime::now_utc(),
        })
        .await
        .unwrap();
    let p = principal_for_async(&store, &fx.raw_session_token).await;

    // Allowed customer succeeds.
    let ok = state
        .gateway
        .handle(
            &p,
            mcp_req(
                "tools/call",
                json!({"name": "customer.summary.read", "arguments": {"customer_id": "cust_001"}}),
            ),
        )
        .await
        .unwrap();
    assert_eq!(ok.result.unwrap()["isError"], false);

    // A different customer is denied even though the tool pattern matches.
    let denied = state
        .gateway
        .handle(
            &p,
            mcp_req(
                "tools/call",
                json!({"name": "customer.summary.read", "arguments": {"customer_id": "cust_002"}}),
            ),
        )
        .await
        .unwrap();
    assert_eq!(denied.result.unwrap()["isError"], true);
}

#[tokio::test]
async fn revoked_session_cannot_call() {
    let (_state, store) = test_state().await;
    let fx = provision(&store, "revoke-ws").await;
    grant(&store, fx.ws.id, vec!["customer.summary.read"]).await;
    let p = principal_for_async(&store, &fx.raw_session_token).await;
    store.revoke_session(p.session_id).await.unwrap();

    // The session token no longer resolves to a principal.
    let err = store
        .validate_session_token(
            &hash_token(&fx.raw_session_token),
            &veilway_domain::SessionRequirement {
                expected_audience: "https://gateway.test",
                required_scope: veilway_domain::SessionScope::McpAccess,
            },
        )
        .await;
    assert!(matches!(
        err,
        Err(e) if e.code == veilway_domain::ErrorCode::SessionRevoked
    ));
}

async fn principal_for_async(store: &SqliteStore, raw_token: &str) -> veilway_domain::Principal {
    store
        .validate_session_token(
            &hash_token(raw_token),
            &veilway_domain::SessionRequirement {
                expected_audience: "https://gateway.test",
                required_scope: veilway_domain::SessionScope::McpAccess,
            },
        )
        .await
        .unwrap()
        .unwrap()
        .principal
}
