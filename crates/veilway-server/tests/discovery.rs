//! Discovery surface tests (docs/05-mcp-design.md §6):
//! search_actions / get_action_guide / execute_action, and the summary-only
//! shape of tools/list.

#[path = "../../veilway-transport/tests/support/agent_identity.rs"]
mod agent_identity;

use serde_json::{Value, json};
use std::sync::Arc;
use time::OffsetDateTime;
use veilway_domain::*;
use veilway_persistence::SqliteStore;
use veilway_transport::AppState;

const ADMIN_TOKEN: &str = "test-admin";

async fn test_state() -> (AppState, Arc<SqliteStore>) {
    let pool = veilway_persistence::connect_and_migrate("sqlite::memory:")
        .await
        .unwrap();
    let store = Arc::new(SqliteStore::new(pool));

    // Seed two contracts: a read and a write action.
    for (name, risk, desc) in [
        (
            "customer.summary.read",
            Risk::Read,
            "Read the authorized summary for one customer",
        ),
        (
            "deploy.image.pull",
            Risk::Write,
            "Pull a container image on a remote host via SSH",
        ),
    ] {
        store
            .upsert_tool_contract(&ToolContract {
                id: ids::ToolContractId::new(),
                name: name.into(),
                pack: name.split('.').next().unwrap_or("core").into(),
                contract_version: 1,
                title: name.into(),
                description: desc.into(),
                input_schema: json!({
                    "type": "object",
                    "properties": {"customer_id": {"type": "string"}},
                    "additionalProperties": false
                }),
                output_schema: json!({"type": "object"}),
                risk,
                side_effect: SideEffect::None,
                idempotency: Idempotency::NaturallyIdempotent,
                timeout_ms: 3000,
                max_output_bytes: 8192,
                resource_binding: None,
                connector_ref: "mock-customer-api".into(),
                output_profile: None,
                implementation: None,
                status: ContractStatus::Active,
                published_at: OffsetDateTime::now_utc(),
            })
            .await
            .unwrap();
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

async fn provision(store: &SqliteStore, slug: &str) -> (WorkspaceId, String) {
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
    let token = format!("vws_{slug}");
    store
        .create_session(&AgentSession {
            audience: "https://gateway.test".into(),
            scopes: vec![veilway_domain::SessionScope::McpAccess],
            id: SessionId::new(),
            agent_id: agent.id,
            workspace_id: ws.id,
            run_id: None,
            token_hash: hash_token(&token),
            status: SessionStatus::Active,
            expires_at: OffsetDateTime::now_utc() + time::Duration::minutes(15),
            created_at: OffsetDateTime::now_utc(),
            revoked_at: None,
        })
        .await
        .unwrap();
    (ws.id, token)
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

async fn principal(store: &SqliteStore, raw_token: &str) -> Principal {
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

#[tokio::test]
async fn tools_list_returns_mcp_schema_for_direct_tools() {
    let (state, store) = test_state().await;
    let (ws, token) = provision(&store, "sum-ws").await;
    grant(&store, ws, vec!["customer.summary.read"]).await;
    let p = principal(&store, &token).await;

    let resp = state
        .gateway
        .handle(&p, mcp_req("tools/list", json!({})))
        .await
        .unwrap();
    let tools = resp.result.unwrap()["tools"].as_array().unwrap().clone();
    assert_eq!(tools.len(), 1);
    assert_eq!(tools[0]["name"], "customer.summary.read");
    assert_eq!(tools[0]["risk"], "read");
    // Direct tools must be valid MCP definitions. Large catalogs use the
    // Discovery surface instead of dropping required schemas.
    assert!(tools[0].get("inputSchema").is_some());
    assert!(tools[0].get("outputSchema").is_some());
    assert_eq!(tools[0]["annotations"]["readOnlyHint"], true);
}

#[tokio::test]
async fn search_actions_scoped_to_capability() {
    let (state, store) = test_state().await;
    let (ws, token) = provision(&store, "search-ws").await;
    grant(&store, ws, vec!["customer.summary.read"]).await; // not deploy.*
    let p = principal(&store, &token).await;

    // Empty query returns all visible actions (only the granted one).
    let resp = state
        .gateway
        .handle(&p, mcp_req("search_actions", json!({"query": ""})))
        .await
        .unwrap();
    let actions = resp.result.unwrap()["actions"].as_array().unwrap().clone();
    assert_eq!(actions.len(), 1);
    assert_eq!(actions[0]["name"], "customer.summary.read");

    // Query for "deploy" finds nothing — deploy is uncapable for this
    // session, so it isn't even searchable.
    let resp = state
        .gateway
        .handle(&p, mcp_req("search_actions", json!({"query": "deploy"})))
        .await
        .unwrap();
    let actions = resp.result.unwrap()["actions"].as_array().unwrap().clone();
    assert!(
        actions.is_empty(),
        "uncapable actions must not be searchable"
    );

    // Query for "customer" matches.
    let resp = state
        .gateway
        .handle(&p, mcp_req("search_actions", json!({"query": "customer"})))
        .await
        .unwrap();
    let actions = resp.result.unwrap()["actions"].as_array().unwrap().clone();
    assert_eq!(actions.len(), 1);
}

#[tokio::test]
async fn get_action_guide_returns_full_contract() {
    let (state, store) = test_state().await;
    let (ws, token) = provision(&store, "guide-ws").await;
    grant(&store, ws, vec!["customer.summary.read"]).await;
    let p = principal(&store, &token).await;

    let resp = state
        .gateway
        .handle(
            &p,
            mcp_req(
                "get_action_guide",
                json!({"action": "customer.summary.read"}),
            ),
        )
        .await
        .unwrap();
    let guide = resp.result.unwrap();
    assert_eq!(guide["name"], "customer.summary.read");
    assert!(guide.get("inputSchema").is_some(), "guide has input schema");
    assert!(
        guide.get("outputSchema").is_some(),
        "guide has output schema"
    );
    assert_eq!(guide["risk"], "read");
    assert_eq!(guide["contractVersion"], 1);
    // No connector/credential detail leaks into the guide.
    let serialized = guide.to_string();
    assert!(!serialized.contains("connector_ref"));
    assert!(!serialized.contains("credential"));
}

#[tokio::test]
async fn get_action_guide_hides_uncapable_action_existence() {
    let (state, store) = test_state().await;
    let (ws, token) = provision(&store, "hide-ws").await;
    grant(&store, ws, vec!["customer.summary.read"]).await;
    let p = principal(&store, &token).await;

    // deploy.image.pull exists but is uncapable → same "not available"
    // response as a truly unknown action (no existence oracle).
    let resp = state
        .gateway
        .handle(
            &p,
            mcp_req("get_action_guide", json!({"action": "deploy.image.pull"})),
        )
        .await
        .unwrap();
    assert!(resp.error.is_some(), "uncapable guide must error");
}

#[tokio::test]
async fn execute_action_matches_tools_call_and_is_audited() {
    let (state, store) = test_state().await;
    let (ws, token) = provision(&store, "exec-ws").await;
    grant(&store, ws, vec!["customer.summary.read"]).await;
    let p = principal(&store, &token).await;

    // execute_action on a real action behaves like tools/call.
    let resp = state
        .gateway
        .handle(
            &p,
            mcp_req(
                "execute_action",
                json!({"action": "customer.summary.read", "arguments": {"customer_id": "cust_001"}}),
            ),
        )
        .await
        .unwrap();
    let result = resp.result.unwrap();
    assert_eq!(result["isError"], false);
    assert_eq!(result["structuredContent"]["customer_id"], "cust_001");

    // Audited under the real action name, not "execute_action".
    let events = store.list_audit_events(ws, 10).await.unwrap();
    let ev = events
        .iter()
        .find(|e| e.tool_name == "customer.summary.read")
        .expect("audited under real action name");
    assert!(ev.decision_allow);

    // execute_action on an uncapable action is deny-by-default.
    let (ws2, token2) = provision(&store, "exec-ws2").await;
    let _ = ws2;
    let p2 = principal(&store, &token2).await;
    let resp = state
        .gateway
        .handle(
            &p2,
            mcp_req(
                "execute_action",
                json!({"action": "customer.summary.read", "arguments": {"customer_id": "cust_001"}}),
            ),
        )
        .await
        .unwrap();
    let result = resp.result.unwrap();
    assert_eq!(result["isError"], true, "uncapable execute_action denied");
}

#[tokio::test]
async fn meta_tools_cannot_be_executed_as_actions() {
    let (state, store) = test_state().await;
    let (ws, token) = provision(&store, "meta-ws").await;
    grant(&store, ws, vec!["customer.summary.read"]).await;
    let p = principal(&store, &token).await;

    // execute_action targeting a meta-tool → protocol error, not recursion.
    let resp = state
        .gateway
        .handle(
            &p,
            mcp_req(
                "execute_action",
                json!({"action": "search_actions", "arguments": {}}),
            ),
        )
        .await
        .unwrap();
    assert!(resp.error.is_some());

    // tools/call targeting a meta-tool → rejected too.
    let resp = state
        .gateway
        .handle(
            &p,
            mcp_req(
                "tools/call",
                json!({"name": "execute_action", "arguments": {}}),
            ),
        )
        .await
        .unwrap();
    assert!(resp.error.is_some());
}
