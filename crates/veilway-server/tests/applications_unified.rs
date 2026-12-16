//! End-to-end integration tests for unified applications (Redis & MySQL) via MCP gateway.

#[path = "../../veilway-transport/tests/support/agent_identity.rs"]
mod agent_identity;

use serde_json::json;
use std::{collections::BTreeMap, sync::Arc};
use time::OffsetDateTime;
use veilway_domain::*;
use veilway_mcp::{
    ActionExecutor, FixedActionExecutor, McpGateway,
    applications::{ApplicationExecutor, application_contracts},
};
use veilway_persistence::{
    AdminMutationContext, DatabaseStore, device_enrollments::StartEnrollment,
};
use veilway_policy::CapabilityAuthorizer;

fn proof(nonce: Option<String>) -> DpopProofReceipt {
    DpopProofReceipt {
        jkt: "A".repeat(43),
        jti_hash: hash_token(&uuid::Uuid::new_v4().to_string()),
        issued_at: OffsetDateTime::now_utc().unix_timestamp(),
        nonce,
    }
}

#[tokio::test]
async fn retired_apps_cannot_be_discovered_or_invoked() {
    let pool = veilway_persistence::connect_and_migrate("sqlite::memory:")
        .await
        .unwrap();
    let store = Arc::new(DatabaseStore::with_master_key(
        pool,
        veilway_persistence::MasterKey::from_bytes([42; 32]),
    ));

    for contract in application_contracts() {
        store.upsert_tool_contract(&contract).await.unwrap();
    }

    let ws = Workspace {
        id: WorkspaceId::new(),
        slug: "corp".into(),
        display_name: "Corporate Workspace".into(),
        created_at: OffsetDateTime::now_utc(),
    };
    store.create_workspace(&ws).await.unwrap();

    let redis_target = RedisTarget {
        id: ConnectorId::new(),
        workspace_id: ws.id,
        name: "orders-cache".into(),
        connection: RedisConnection {
            endpoint: NetworkEndpoint {
                host: "redis.internal".into(),
                port: 6379,
            },
            key_prefix: "cache:".into(),
            database: 0,
            tls: false,
            tls_ca_ref: None,
            tls_client_identity_ref: None,
            route: ConnectionRoute::default(),
        },
        credential_ref: "redis-cred".into(),
        created_at: OffsetDateTime::now_utc(),
    };
    store.create_redis_target(&redis_target).await.unwrap();

    let retired_mysql = Application {
        id: ConnectorId::new(),
        workspace_id: ws.id,
        name: "analytics-db".into(),

        type_id: "mysql".into(),

        config_schema_version: 1,
        config: json!({}),
        credential_bindings: BTreeMap::new(),
        network_bindings: BTreeMap::new(),
        operations: vec!["mysql.exec".into()],
        policy: ApplicationPolicy {
            enabled: true,
            max_duration_seconds: 15,
        },
        config_version: 1,
        connection_state: ApplicationConnectionState::Connected {
            checked_config_version: 1,
            checked_at: OffsetDateTime::now_utc(),
            latency_ms: None,
            message: None,
        },
        legacy_kind: None,
        owner_user_id: None,
        created_by: None,
        created_at: OffsetDateTime::now_utc(),
        updated_at: OffsetDateTime::now_utc(),
    };
    store
        .create_application(&retired_mysql, None, None)
        .await
        .unwrap();

    store
        .set_application_policy(
            ws.id,
            redis_target.id,
            &ApplicationPolicy {
                enabled: true,
                max_duration_seconds: 10,
            },
            None,
        )
        .await
        .unwrap();

    let actor = AdminMutationContext {
        issuer: "test".into(),
        subject: "admin".into(),
        session_id: None,
        request_id: "req-1".into(),
        method: "POST".into(),
        route_template: "/device-enrollments/{id}/approve".into(),
    };
    let start = StartEnrollment {
        workspace: ws.clone(),
        registration_id: uuid::Uuid::new_v4().to_string(),
        device_name: "Agent computer".into(),
        client_name: "codex".into(),
        public_key_jwk: agent_identity::public_jwk(),
        device_code_hash: hash_token("fixture-device-code"),
        requested_user_id: None,
    };
    let replay = DpopReplayPolicy::default();
    let nonce = match store
        .start_device_enrollment(start.clone(), &proof(None), &replay)
        .await
        .unwrap()
    {
        DpopOutcome::UseNonce(n) => n.nonce,
        _ => panic!("nonce required"),
    };
    let request = match store
        .start_device_enrollment(start, &proof(Some(nonce)), &replay)
        .await
        .unwrap()
    {
        DpopOutcome::Granted(e) => e,
        _ => panic!("registered request expected"),
    };
    store
        .decide_device_enrollment(&request.id, request.version, true, None, &actor)
        .await
        .unwrap();
    let policy = ClientKeySessionPolicy {
        audience: "https://gateway.test".into(),
        scopes: vec![SessionScope::McpAccess],
        max_session_ttl_minutes: 5,
    };
    let nonce = match store
        .poll_device_enrollment(
            &request.id,
            &hash_token("fixture-device-code"),
            &proof(None),
            &replay,
            &policy,
        )
        .await
        .unwrap()
    {
        DpopOutcome::UseNonce(n) => n.nonce,
        _ => panic!("nonce required"),
    };
    let grant = match store
        .poll_device_enrollment(
            &request.id,
            &hash_token("fixture-device-code"),
            &proof(Some(nonce)),
            &replay,
            &policy,
        )
        .await
        .unwrap()
    {
        DpopOutcome::Granted(v) => v,
        _ => panic!("installation expected"),
    };
    let installation: Installation = serde_json::from_value(grant["installation"].clone()).unwrap();

    let principal = Principal {
        session_id: SessionId::new(),
        agent_id: installation.id,
        workspace_id: ws.id,
        run_id: None,
        session_expires_at: OffsetDateTime::now_utc() + time::Duration::minutes(5),
    };

    let authorizer: Arc<dyn veilway_policy::Authorize> =
        Arc::new(CapabilityAuthorizer::new(store.clone()));
    let catalog = Arc::new(veilway_mcp::StoreToolCatalog::new(
        store.clone(),
        store.clone(),
    ));
    let provider = Arc::new(veilway_credential::MockCredentialProvider::new());
    let core_executor: Arc<dyn ActionExecutor> =
        Arc::new(FixedActionExecutor::new(provider.clone()));
    let executor = Arc::new(ApplicationExecutor::new(core_executor, store.clone()));
    let audit: Arc<dyn veilway_domain::AuditSink> = store.clone();
    let gateway = Arc::new(McpGateway::new(catalog, authorizer, executor, audit));

    let mcp_call = |id: i64, name: &str, args: serde_json::Value| veilway_mcp::JsonRpcRequest {
        jsonrpc: "2.0".into(),
        id: Some(json!(id)),
        method: "tools/call".into(),
        params: json!({
            "name": name,
            "arguments": args,
        }),
    };

    // 1. applications.list
    let res = gateway
        .handle(&principal, mcp_call(1, "applications.list", json!({})))
        .await
        .unwrap();
    let val = res.result.unwrap();
    assert_eq!(val["isError"], false);
    let content = val["content"][0]["text"].as_str().unwrap();
    let apps_res: serde_json::Value = serde_json::from_str(content).unwrap();
    let apps = apps_res["applications"].as_array().unwrap();
    assert!(apps.is_empty());

    // A retired Redis operation is denied even when a row still exists.
    let res = gateway
        .handle(
            &principal,
            mcp_call(
                2,
                "applications.invoke",
                json!({
                    "application_id": redis_target.id.to_string(),
                    "operation": "redis.exec",
                    "input": {
                        "args": ["GET", "order:456"]
                    }
                }),
            ),
        )
        .await
        .unwrap();
    let val = res.result.unwrap();
    assert_eq!(val["isError"], true);

    // 3. The retired MySQL SQL operation cannot be invoked.
    let res = gateway
        .handle(
            &principal,
            mcp_call(
                3,
                "applications.invoke",
                json!({
                    "application_id": retired_mysql.id.to_string(),
                    "operation": "mysql.exec",
                    "input": {
                        "sql": "SELECT order_id, amount FROM orders"
                    }
                }),
            ),
        )
        .await
        .unwrap();
    let val = res.result.unwrap();
    assert_eq!(val["isError"], true);

    // 4. applications.invoke -> unauthorized application id
    let unknown_id = ConnectorId::new();
    let res = gateway
        .handle(
            &principal,
            mcp_call(
                4,
                "applications.invoke",
                json!({
                    "application_id": unknown_id.to_string(),
                    "operation": "redis.exec",
                    "input": {
                        "args": ["GET", "order:456"]
                    }
                }),
            ),
        )
        .await
        .unwrap();
    let val = res.result.unwrap();
    assert_eq!(val["isError"], true);
    let events = store.list_audit_events(ws.id, 10).await.unwrap();
    let retired_calls: Vec<_> = events
        .iter()
        .filter(|event| event.tool_name == "applications.invoke")
        .collect();
    assert_eq!(retired_calls.len(), 3);
    for event in retired_calls {
        assert!(
            store
                .execution_log(ws.id, event.id, None)
                .await
                .unwrap()
                .is_none()
        );
    }
}
