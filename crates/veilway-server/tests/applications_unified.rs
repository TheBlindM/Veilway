//! End-to-end integration tests for unified applications (Redis & MySQL) via MCP gateway.

#[path = "../../veilway-transport/tests/support/agent_identity.rs"]
mod agent_identity;

use async_trait::async_trait;
use serde_json::json;
use std::{collections::BTreeMap, sync::Arc};
use time::OffsetDateTime;
use veilway_domain::*;
use veilway_mcp::{
    ActionExecutor, FixedActionExecutor, McpGateway, MysqlRunner, RedisRunner,
    applications::{ApplicationExecutor, application_contracts},
};
use veilway_persistence::{
    AdminMutationContext, DatabaseStore, device_enrollments::StartEnrollment,
};
use veilway_policy::CapabilityAuthorizer;

struct TestRedisRunner;
#[async_trait]
impl RedisRunner for TestRedisRunner {
    async fn exec_command(
        &self,
        _principal: &Principal,
        target: &RedisTarget,
        args: &[String],
    ) -> Result<serde_json::Value, DomainError> {
        assert_eq!(target.name, "orders-cache");
        assert_eq!(args, &["GET", "order:456"]);
        Ok(json!({
            "command": "GET",
            "result": "{\"order_id\": 456, \"status\": \"shipped\"}"
        }))
    }
}

struct TestMysqlRunner;
#[async_trait]
impl MysqlRunner for TestMysqlRunner {
    async fn exec_sql(
        &self,
        _principal: &Principal,
        target: &MysqlTarget,
        sql: &str,
    ) -> Result<serde_json::Value, DomainError> {
        assert_eq!(target.name, "analytics-db");
        assert_eq!(sql, "SELECT order_id, amount FROM orders");
        Ok(json!({
            "rows": [
                {"order_id": 456, "amount": 99.50}
            ],
            "row_count": 1,
            "affected_rows": 0
        }))
    }
}

struct DummySsh;
#[async_trait]
impl veilway_mcp::SshRunner for DummySsh {
    async fn pull_image(
        &self,
        _target: &SshTarget,
        _ssh_secret: &str,
        _registry: &str,
        _acr_secret: &str,
        _image: &str,
    ) -> Result<serde_json::Value, DomainError> {
        Ok(json!({}))
    }
}

fn proof(nonce: Option<String>) -> DpopProofReceipt {
    DpopProofReceipt {
        jkt: "A".repeat(43),
        jti_hash: hash_token(&uuid::Uuid::new_v4().to_string()),
        issued_at: OffsetDateTime::now_utc().unix_timestamp(),
        nonce,
    }
}

#[tokio::test]
async fn unified_redis_and_mysql_applications_mcp_flow() {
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

    let mysql_target = MysqlTarget {
        id: ConnectorId::new(),
        workspace_id: ws.id,
        name: "analytics-db".into(),
        connection: MysqlConnection {
            endpoint: NetworkEndpoint {
                host: "mysql.internal".into(),
                port: 3306,
            },
            database: "analytics".into(),
            queries: BTreeMap::from([(
                "customer.orders".into(),
                MysqlReadQuery {
                    view: "orders".into(),
                    columns: vec!["order_id".into(), "amount".into()],
                    filters: BTreeMap::from([("customer_id".into(), "customer_id".into())]),
                    order_by: vec![],
                    max_rows: 50,
                },
            )]),
            tls: false,
            tls_ca_ref: None,
            tls_client_identity_ref: None,
            route: ConnectionRoute::default(),
        },
        credential_ref: "mysql-cred".into(),
        created_at: OffsetDateTime::now_utc(),
    };
    store.create_mysql_target(&mysql_target).await.unwrap();

    store
        .set_application_policy(
            ws.id,
            redis_target.id,
            &ApplicationPolicy {
                enabled: true,
                max_duration_seconds: 10,
            },
        )
        .await
        .unwrap();

    store
        .set_application_policy(
            ws.id,
            mysql_target.id,
            &ApplicationPolicy {
                enabled: true,
                max_duration_seconds: 15,
            },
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
        .decide_device_enrollment(
            &request.id,
            request.version,
            Some(vec![redis_target.id, mysql_target.id]),
            None,
            &actor,
        )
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
    let executor = Arc::new(
        ApplicationExecutor::new(core_executor, store.clone(), provider, Arc::new(DummySsh))
            .with_redis_runner(Arc::new(TestRedisRunner))
            .with_mysql_runner(Arc::new(TestMysqlRunner)),
    );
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
    assert_eq!(apps.len(), 2);
    assert_eq!(apps[0]["name"], "orders-cache");
    assert_eq!(apps[0]["type_id"], "redis");
    assert_eq!(apps[0]["operations"], json!(["redis.exec"]));
    assert_eq!(apps[1]["name"], "analytics-db");
    assert_eq!(apps[1]["type_id"], "mysql");
    assert_eq!(apps[1]["operations"], json!(["mysql.exec"]));

    // 2. applications.invoke -> redis.exec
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
    assert_eq!(val["isError"], false);
    let redis_out: serde_json::Value =
        serde_json::from_str(val["content"][0]["text"].as_str().unwrap()).unwrap();
    assert_eq!(redis_out["application_id"], redis_target.id.to_string());
    assert_eq!(redis_out["command"], "GET");
    assert!(redis_out["result"].as_str().unwrap().contains("order_id"));
    assert!(redis_out["config_version"].is_string());

    // 3. applications.invoke -> mysql.exec
    let res = gateway
        .handle(
            &principal,
            mcp_call(
                3,
                "applications.invoke",
                json!({
                    "application_id": mysql_target.id.to_string(),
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
    assert_eq!(val["isError"], false);
    let mysql_out: serde_json::Value =
        serde_json::from_str(val["content"][0]["text"].as_str().unwrap()).unwrap();
    assert_eq!(mysql_out["application_id"], mysql_target.id.to_string());
    let rows = mysql_out["rows"].as_array().unwrap();
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0]["order_id"], 456);
    assert!(mysql_out["config_version"].is_string());

    let events = store.list_audit_events(ws.id, 10).await.unwrap();
    let execution = events
        .iter()
        .find(|e| e.mcp_request_id.as_deref() == Some("3"))
        .unwrap();
    let content = store
        .execution_log(ws.id, execution.id, None)
        .await
        .unwrap()
        .unwrap();
    assert!(
        content
            .input
            .text
            .contains("SELECT order_id, amount FROM orders")
    );
    assert!(content.output.unwrap().text.contains("99.5"));
    assert!(
        mysql_out.get("sql").is_none(),
        "audit detail must not expand Agent output"
    );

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
}
