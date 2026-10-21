#![cfg(unix)]
//! Signed runtime to protocol fixtures; opt-in isolated real MySQL daemon mode.
#[path = "../../../crates/veilway-transport/tests/support/agent_identity.rs"]
mod agent_identity;

#[path = "support/database.rs"]
mod database;
#[path = "support/live_mysql.rs"]
mod live_mysql;
#[path = "../../../crates/veilway-server/src/plugin_broker.rs"]
mod plugin_broker;
#[path = "../../../crates/veilway-server/src/redis_protocol.rs"]
mod redis_protocol;
#[allow(dead_code)]
#[path = "../../../crates/veilway-server/tests/support/routed_ssh.rs"]
mod routed_ssh;
use async_trait::async_trait;
use base64::Engine;
use ed25519_dalek::{Signer, SigningKey};
use serde_json::{Value, json};
use std::{
    collections::BTreeMap,
    sync::{Arc, RwLock},
};
use tokio::net::TcpListener;
use tower::ServiceExt;
use veilway_credential::{CredentialProvider, CredentialRef, OutboundRequest, OutboundResponse};
use veilway_domain::*;
use veilway_mcp::{
    FixedActionExecutor, McpGateway, PluginAwareCatalog, PluginAwareExecutor, StoreToolCatalog,
};
use veilway_persistence::SqliteStore;
use veilway_plugin::*;
use veilway_transport::AppState;
#[derive(Default)]
struct Secrets {
    material: BTreeMap<String, String>,
    mysql_password: RwLock<String>,
}
#[async_trait]
impl CredentialProvider for Secrets {
    async fn execute_with_credential(
        &self,
        reference: &CredentialRef,
        request: OutboundRequest,
    ) -> Result<OutboundResponse, DomainError> {
        assert_eq!(request.operation, "resolve_secret");
        let secret = match reference.0.as_str() {
            "mysql-test" => format!("orders_reader:{}", self.mysql_password.read().unwrap()),
            "route-proxy-e2e" => "user:pass".into(),
            "ssh-prod-gpu-1" => "ssh-password-abc".into(),
            other => self
                .material
                .get(other)
                .cloned()
                .ok_or_else(|| DomainError::not_found("credential"))?,
        };
        Ok(OutboundResponse {
            status: 200,
            body: json!({"secret": secret}),
        })
    }
}
fn verified(manifest: PluginManifest, runtime: &[u8]) -> VerifiedPluginPackage {
    let sbom = br#"{"bomFormat":"CycloneDX","specVersion":"1.5"}"#;
    let digest = format!("sha256:{}", "3".repeat(64));
    let artifact = PluginArtifactDescriptor {
        reference: format!("oci://registry.example/plugins/mysql@{digest}"),
        artifact_digest: digest,
        manifest_digest: sha256_digest(&serde_json::to_vec(&manifest).unwrap()),
        runtime_digest: sha256_digest(runtime),
        sbom_digest: sha256_digest(sbom),
    };
    let key = SigningKey::from_bytes(&[9; 32]);
    let signature = key.sign(&package_signing_payload(&manifest, &artifact).unwrap());
    let envelope = PluginPackageEnvelope {
        manifest,
        artifact,
        signature: PluginSignature {
            key_id: "mysql-test".into(),
            algorithm: "ed25519".into(),
            value: base64::engine::general_purpose::STANDARD.encode(signature.to_bytes()),
        },
    };
    let mut trust = PluginTrustStore::new();
    trust
        .add_ed25519_key("mysql-test", key.verifying_key().as_bytes())
        .unwrap();
    verify_package(envelope, runtime, sbom, &trust).unwrap()
}

async fn host(provider: Arc<Secrets>) -> Arc<ProcessPluginHost> {
    let host = Arc::new(ProcessPluginHost::new().with_broker(Arc::new(
        plugin_broker::CredentialPluginBroker::new(provider),
    )));
    host.register(
        "com.veilway.mysql",
        ProcessPluginSpec::new(env!("CARGO_BIN_EXE_veilway-plugin-mysql")),
    )
    .await
    .unwrap();
    host
}

fn app(store: Arc<SqliteStore>, plugins: Arc<PluginRegistry>) -> axum::Router {
    let provider = Arc::new(Secrets::default());
    let authorizer: Arc<dyn veilway_policy::Authorize> =
        Arc::new(veilway_policy::CapabilityAuthorizer::new(store.clone()));
    let catalog = Arc::new(PluginAwareCatalog::new(
        Arc::new(StoreToolCatalog::new(store.clone(), store.clone())),
        plugins.clone(),
        store.clone(),
    ));
    let executor = Arc::new(PluginAwareExecutor::new(
        Arc::new(FixedActionExecutor::new(provider.clone())),
        plugins.clone(),
    ));
    let gateway = Arc::new(McpGateway::new(
        catalog,
        authorizer.clone(),
        executor,
        store.clone(),
    ));
    agent_identity::test_router(AppState {
        agent_auth: agent_identity::agent_auth("https://gateway.test", 30),
        store: store.clone(),
        gateway,
        authorizer,
        audit: store,
        plugins,
        proxy: Arc::new(veilway_proxy::ProxyService::new()),
        proxy_credential: provider,
        plugin_packages: None,
        plugin_catalog: None,
        admin_auth: veilway_transport::admin_auth::AdminAuth::bootstrap("admin"),
    })
}

async fn provision(store: &SqliteStore, slug: &str) -> WorkspaceId {
    let now = time::OffsetDateTime::now_utc();
    let workspace_id = WorkspaceId::new();
    let agent_id = AgentId::new();
    store
        .create_workspace(&Workspace {
            id: workspace_id,
            slug: slug.into(),
            display_name: slug.into(),
            created_at: now,
        })
        .await
        .unwrap();
    store
        .create_agent(&Agent {
            id: agent_id,
            workspace_id,
            name: "orders-agent".into(),
            created_at: now,
        })
        .await
        .unwrap();
    store
        .create_capability(&Capability {
            revoked_at: None,
            id: CapabilityId::new(),
            workspace_id,
            agent_id: Some(agent_id),
            tool_patterns: vec!["orders.recent.list".into()],
            resource_constraints: BTreeMap::from([("customer_id".into(), vec!["cust_1".into()])]),
            rate_limit_per_minute: None,
            approval_required: vec![],
            expires_at: now + time::Duration::minutes(10),
            created_at: now,
        })
        .await
        .unwrap();
    workspace_id
}

async fn http(app: &axum::Router, path: &str, token: &str, body: Value) -> (u16, Value) {
    let response = agent_identity::request(app, "POST", path, Some(token), body).await;
    let status = response.status().as_u16();
    let bytes = axum::body::to_bytes(response.into_body(), 1 << 20)
        .await
        .unwrap();
    (
        status,
        if bytes.is_empty() {
            Value::Null
        } else {
            serde_json::from_slice(&bytes).unwrap()
        },
    )
}
async fn mcp(app: &axum::Router, token: &str, method: &str, params: Value) -> Value {
    let (status, body) = http(
        app,
        "/mcp",
        token,
        json!({"jsonrpc": "2.0", "id": 1, "method": method, "params": params}),
    )
    .await;
    assert_eq!(status, 200, "{body}");
    body
}
async fn call(app: &axum::Router, token: &str, args: Value) -> Value {
    mcp(
        app,
        token,
        "tools/call",
        json!({"name": "orders.recent.list", "arguments": args}),
    )
    .await
}
fn result(body: &Value) -> Value {
    assert!(
        body.get("error").is_none() && body["result"]["isError"] != true,
        "{body}"
    );
    serde_json::from_str(body["result"]["content"][0]["text"].as_str().unwrap()).unwrap()
}
fn failed(body: &Value) -> bool {
    body.get("error").is_some() || body["result"]["isError"] == true
}

struct DatabaseFixture {
    endpoint: NetworkEndpoint,
    task: Option<tokio::task::JoinHandle<()>>,
    live: Option<live_mysql::LiveMysql>,
}
impl Drop for DatabaseFixture {
    fn drop(&mut self) {
        if let Some(task) = &self.task {
            task.abort();
        }
    }
}
async fn database_server(
    config: Arc<rustls_022::ServerConfig>,
    tls: &database::TlsSecrets,
) -> DatabaseFixture {
    if let Ok(image) = std::env::var("VEILWAY_TEST_MYSQL_IMAGE") {
        let live = live_mysql::LiveMysql::start(&image, tls).await;
        return DatabaseFixture {
            endpoint: live.endpoint.clone(),
            task: None,
            live: Some(live),
        };
    }
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let endpoint = NetworkEndpoint {
        host: "127.0.0.1".into(),
        port: listener.local_addr().unwrap().port(),
    };
    let task = tokio::spawn(async move {
        let mut clients = tokio::task::JoinSet::new();
        loop {
            let (stream, _) = listener.accept().await.unwrap();
            let config = config.clone();
            clients.spawn(async move {
                let (reader, mut writer) = stream.into_split();
                let mut db = database::Database::default();
                let Ok((ssl, init)) = opensrv_mysql::AsyncMysqlIntermediary::init_before_ssl(
                    &mut db,
                    reader,
                    &mut writer,
                    &Some(config.clone()),
                )
                .await
                else {
                    return;
                };
                assert!(ssl, "TLS downgrade is forbidden");
                let _ = opensrv_mysql::secure_run_with_options(
                    db,
                    writer,
                    opensrv_mysql::IntermediaryOptions::default(),
                    config,
                    init,
                )
                .await;
            });
        }
    });
    DatabaseFixture {
        endpoint,
        task: Some(task),
        live: None,
    }
}
#[tokio::test]
async fn mysql_agent_reads_via_http_proxy_ssh_and_mutual_tls() {
    exercise(ProxyProtocol::HttpConnect).await;
}
#[tokio::test]
async fn mysql_agent_reads_via_socks5_ssh_and_mutual_tls() {
    exercise(ProxyProtocol::Socks5).await;
}

#[tokio::test]
async fn mysql_agent_cancellation_releases_stalled_handshakes_and_recovers() {
    use tokio::io::AsyncReadExt;
    let timeout_seconds = if std::env::var_os("VEILWAY_TEST_MYSQL_IMAGE").is_some() {
        180
    } else {
        45
    };
    tokio::time::timeout(std::time::Duration::from_secs(timeout_seconds), async {
        for protocol in [ProxyProtocol::HttpConnect, ProxyProtocol::Socks5] {
            // The external TCP peer accepts the routed connection but withholds
            // its greeting. Observe real EOF, not just a dropped Rust future.
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let endpoint = NetworkEndpoint { host: "127.0.0.1".into(), port: listener.local_addr().unwrap().port() };
            let (entered, mut entries) = tokio::sync::mpsc::channel(1);
            let (closed, mut closures) = tokio::sync::mpsc::channel(1);
            let task = tokio::spawn(async move {
                for _ in 0..3 {
                    let (mut stream, _) = listener.accept().await.unwrap();
                    entered.send(()).await.unwrap();
                    assert_eq!(stream.read(&mut [0; 1]).await.unwrap(), 0, "cancelled handshake must close the routed upstream");
                    closed.send(()).await.unwrap();
                }
            });
            let stalled = DatabaseFixture { endpoint, task: Some(task), live: None };
            let stalled_route = routed_ssh::Network::route_to_with_proxy(stalled.endpoint.clone(), protocol).await;
            let (config, tls) = database::tls_identity();
            let healthy = database_server(config, &tls).await;
            let healthy_route = routed_ssh::Network::route_to_with_proxy(healthy.endpoint.clone(), protocol).await;
            let secrets = Arc::new(Secrets {
                material: BTreeMap::from([("mysql-ca".into(), tls.ca), ("mysql-identity".into(), tls.identity)]),
                mysql_password: RwLock::new("mysql-password".into()),
            });
            let store = Arc::new(SqliteStore::new(veilway_persistence::connect_and_migrate("sqlite::memory:").await.unwrap()));
            provision(&store, "ops").await;
            provision(&store, "other").await;
            let plugins = Arc::new(PluginRegistry::persistent(host(secrets).await, store.clone()));
            let manifest = serde_json::from_str(include_str!("../manifest.json")).unwrap();
            let runtime = std::fs::read(env!("CARGO_BIN_EXE_veilway-plugin-mysql")).unwrap();
            plugins.install_verified(verified(manifest, &runtime)).await.unwrap();
            plugins.enable("com.veilway.mysql").await.unwrap();
            let application = app(store, plugins.clone());
            let token = agent_identity::issue_session(&application, "admin", "ops", "orders-agent", None, &[SessionScope::McpAccess], 10).await;
            let other = agent_identity::issue_session(&application, "admin", "other", "orders-agent", None, &[SessionScope::McpAccess], 10).await;
            let mut healthy_binding = Value::Null;
            for (slug, endpoint, route) in [
                ("ops", &stalled.endpoint, &stalled_route.route),
                ("other", &healthy.endpoint, &healthy_route.route),
            ] {
                let binding = json!({
                    "packs":["orders-reader"], "credential_refs":{"orders":"mysql-test"},
                    "connections":{"orders":{"protocol":"mysql", "endpoint":endpoint,
                        "database":slug, "tls":true, "tls_ca_ref":"mysql-ca",
                        "tls_client_identity_ref":"mysql-identity", "route":route,
                        "queries":{"orders.recent.list":{"view":"recent_orders",
                            "columns":["order_id","status","created_at"],
                            "filters":{"customer_id":"customer_id"},
                            "order_by":[{"column":"created_at","direction":"desc"}],
                            "max_rows":50}}}}
                });
                let (status, body) = http(&application, &format!("/api/v1/workspaces/{slug}/plugin-bindings/com.veilway.mysql"), "admin", binding.clone()).await;
                assert_eq!(status, 204, "{body}");
                if slug == "other" { healthy_binding = binding; }
            }
            for _ in 0..3 {
                let mut pending = tokio::spawn({
                    let application = application.clone();
                    let token = token.clone();
                    async move { http(&application, "/mcp", &token, json!({
                        "jsonrpc":"2.0","id":"mysql-cancel","method":"tools/call",
                        "params":{"name":"orders.recent.list","arguments":{"customer_id":"cust_1"}}
                    })).await }
                });
                assert_eq!(tokio::time::timeout(std::time::Duration::from_secs(3), entries.recv()).await.unwrap(), Some(()));
                assert_eq!(http(&application, "/mcp", &token, json!({
                    "jsonrpc":"2.0","method":"notifications/cancelled",
                    "params":{"requestId":"mysql-cancel","reason":"untrusted mysql-password should not be logged"}
                })).await, (202, Value::Null));
                let outcome = tokio::time::timeout(std::time::Duration::from_secs(3), &mut pending).await;
                if outcome.is_err() { pending.abort(); let _ = pending.await; }
                assert_eq!(outcome.expect("MySQL invocation ignored cancellation").unwrap(), (202, Value::Null));
                assert_eq!(tokio::time::timeout(std::time::Duration::from_secs(3), closures.recv()).await.expect("proxy/jump route leaked after cancellation"), Some(()));
            }
            let response = application.clone().oneshot(axum::http::Request::builder()
                .uri("/api/v1/workspaces/ops/audit-events").header("authorization", "Bearer admin")
                .body(axum::body::Body::empty()).unwrap()).await.unwrap();
            assert_eq!(response.status(), 200);
            let bytes = axum::body::to_bytes(response.into_body(), 1 << 20).await.unwrap();
            let audit: Value = serde_json::from_slice(&bytes).unwrap();
            let events = audit["events"].as_array().unwrap();
            assert_eq!(events.len(), 3);
            assert!(events.iter().all(|event| event["status"] == "error"
                && event["error_code"] == "INVOCATION_CANCELLED"
                && event["mcp_request_id"] == "mysql-cancel"));
            for secret in ["mysql-password", "ssh-password-abc", "PRIVATE KEY"] {
                assert!(!audit.to_string().contains(secret));
            }
            assert_eq!(result(&call(&application, &other, json!({"customer_id":"cust_1"})).await)["orders"][0]["order_id"], "ord_other");
            healthy_binding["connections"]["orders"]["database"] = json!("ops");
            assert_eq!(http(&application, "/api/v1/workspaces/ops/plugin-bindings/com.veilway.mysql", "admin", healthy_binding).await.0, 204);
            assert_eq!(result(&call(&application, &token, json!({"customer_id":"cust_1"})).await)["orders"][0]["order_id"], "ord_100");
            tokio::time::timeout(std::time::Duration::from_secs(3), plugins.disable("com.veilway.mysql")).await.expect("cancelled invocations must not block plugin drain").unwrap();
            assert_eq!(mcp(&application, &token, "tools/list", json!({})).await["result"]["tools"], json!([]));
        }
    }).await.expect("routed MySQL cancellation suite timed out");
}

async fn exercise(protocol: ProxyProtocol) {
    let timeout_seconds = if std::env::var_os("VEILWAY_TEST_MYSQL_IMAGE").is_some() {
        180
    } else {
        45
    };
    tokio::time::timeout(std::time::Duration::from_secs(timeout_seconds), async {
        let (config, tls) = database::tls_identity();
        let database = database_server(config, &tls).await;
        let network = routed_ssh::Network::route_to_with_proxy(database.endpoint.clone(), protocol).await;
        let store = Arc::new(SqliteStore::new(veilway_persistence::connect_and_migrate("sqlite::memory:").await.unwrap()));
        let workspace = provision(&store, "ops").await;
        provision(&store, "other").await;
        let secrets = Arc::new(Secrets {material: BTreeMap::from([("mysql-ca".into(), tls.ca), ("mysql-identity".into(), tls.identity)]), mysql_password: RwLock::new("mysql-password".into())});
        let plugins = Arc::new(PluginRegistry::persistent(host(secrets.clone()).await, store.clone()));
        let manifest: PluginManifest = serde_json::from_str(include_str!("../manifest.json")).unwrap();
        let runtime = std::fs::read(env!("CARGO_BIN_EXE_veilway-plugin-mysql")).unwrap();
        plugins.install_verified(verified(manifest, &runtime)).await.unwrap();
        plugins.enable("com.veilway.mysql").await.unwrap();
        let application = app(store.clone(), plugins.clone());
        let token = agent_identity::issue_session(&application, "admin", "ops", "orders-agent", None, &[SessionScope::McpAccess], 10).await;
        let other = agent_identity::issue_session(&application, "admin", "other", "orders-agent", None, &[SessionScope::McpAccess], 10).await;
        assert_eq!(mcp(&application, &token, "tools/list", json!({})).await["result"]["tools"], json!([]));
        let mut binding = json!({
            "packs": ["orders-reader"], "credential_refs": {"orders": "mysql-test"},
            "connections": {"orders": {"protocol": "mysql", "endpoint": database.endpoint, "database": "ops", "tls": true,
                "tls_ca_ref": "mysql-ca", "tls_client_identity_ref": "mysql-identity", "route": network.route,
                "queries": {"orders.recent.list": {"view": "recent_orders", "columns": ["order_id", "status", "created_at"], "filters": {"customer_id": "customer_id"}, "order_by": [{"column": "created_at", "direction": "desc"}], "max_rows": 50}}
            }}
        });
        let path = "/api/v1/workspaces/ops/plugin-bindings/com.veilway.mysql";
        let (status, body) = http(&application, path, "admin", binding.clone()).await;
        assert_eq!(status, 204, "{body}");
        let listed = mcp(&application, &token, "tools/list", json!({})).await;
        assert_eq!(listed["result"]["tools"].as_array().unwrap().len(), 1);
        assert_eq!(listed["result"]["tools"][0]["name"], "orders.recent.list");
        for secret in ["credential_ref", "recent_orders", "mysql-identity", "mysql-ca", "PRIVATE KEY"] { assert!(!listed.to_string().contains(secret)); }
        let output = result(&call(&application, &token, json!({"customer_id": "cust_1"})).await);
        assert_eq!(output, json!({"orders": [{"order_id": "ord_100", "status": "shipped", "created_at": "2026-09-01 10:20:30"}]}));
        for (field, value) in [("sql", json!("SELECT * FROM secrets")), ("query", json!("DROP TABLE orders")), ("host", json!("evil.example")), ("database", json!("other")), ("route", json!({})), ("credential_ref", json!("other")), ("tls", json!(false)), ("tls_ca_ref", json!("evil-ca")), ("tls_client_identity_ref", json!("evil-key"))] {
            let mut args = json!({"customer_id": "cust_1"}); args[field] = value;
            assert!(failed(&call(&application, &token, args).await), "accepted Agent override {field}");
        }
        for args in [json!({"customer_id": "not-authorized"}), json!({"customer_id": "cust_1", "limit": 0}), json!({"customer_id": "cust_1", "limit": 51})] {
            assert!(failed(&call(&application, &token, args).await));
        }
        assert!(failed(&call(&application, &other, json!({"customer_id": "cust_1"})).await));
        let mut invalid = binding.clone();
        invalid["connections"]["orders"]["queries"]["orders.recent.list"]["view"] = json!("orders; DROP TABLE orders");
        assert_eq!(http(&application, path, "admin", invalid).await.0, 400);
        assert_eq!(result(&call(&application, &token, json!({"customer_id": "cust_1"})).await)["orders"][0]["order_id"], "ord_100");
        if database.live.is_some() {
            // Even an administrator-approved table name cannot exceed MySQL grants.
            let mut base_table = binding.clone();
            base_table["connections"]["orders"]["queries"]["orders.recent.list"]["view"] = json!("orders");
            assert_eq!(http(&application, path, "admin", base_table).await.0, 204);
            assert!(failed(&call(&application, &token, json!({"customer_id": "cust_1"})).await));
            assert_eq!(http(&application, path, "admin", binding.clone()).await.0, 204);
            let mut no_identity = binding.clone();
            no_identity["connections"]["orders"].as_object_mut().unwrap().remove("tls_client_identity_ref");
            assert_eq!(http(&application, path, "admin", no_identity).await.0, 204);
            assert!(failed(&call(&application, &token, json!({"customer_id": "cust_1"})).await));
            assert_eq!(http(&application, path, "admin", binding.clone()).await.0, 204);
        }
        binding["connections"]["orders"]["database"] = json!("other");
        assert_eq!(http(&application, "/api/v1/workspaces/other/plugin-bindings/com.veilway.mysql", "admin", binding).await.0, 204);
        assert_eq!(result(&call(&application, &other, json!({"customer_id": "cust_1"})).await)["orders"][0]["order_id"], "ord_other");
        let restored = Arc::new(PluginRegistry::persistent(host(secrets.clone()).await, store.clone()));
        restored.restore().await.unwrap();
        let after_restart = app(store.clone(), restored.clone());
        assert_eq!(result(&call(&after_restart, &token, json!({"customer_id": "cust_1"})).await)["orders"][0]["order_id"], "ord_100");
        assert_eq!(result(&call(&after_restart, &other, json!({"customer_id": "cust_1"})).await)["orders"][0]["order_id"], "ord_other");
        if let Some(live) = &database.live {
            live.root_sql("ALTER USER 'orders_reader'@'%' IDENTIFIED BY 'rotated-mysql-password';").await;
            assert!(failed(&call(&after_restart, &token, json!({"customer_id": "cust_1"})).await));
            *secrets.mysql_password.write().unwrap() = "rotated-mysql-password".into();
            assert_eq!(result(&call(&after_restart, &token, json!({"customer_id": "cust_1"})).await)["orders"][0]["order_id"], "ord_100");
            live.root_sql("REVOKE SELECT ON ops.recent_orders FROM 'orders_reader'@'%';").await;
            assert!(failed(&call(&after_restart, &token, json!({"customer_id": "cust_1"})).await));
            assert_eq!(result(&call(&after_restart, &other, json!({"customer_id": "cust_1"})).await)["orders"][0]["order_id"], "ord_other");
            live.root_sql("ALTER USER 'orders_reader'@'%' ACCOUNT LOCK;").await;
            assert!(failed(&call(&after_restart, &other, json!({"customer_id": "cust_1"})).await));
        }
        let audits = store.list_audit_events(workspace, 100).await.unwrap();
        assert!(audits.iter().any(|event| event.status == AuditStatus::Success && event.tool_name == "orders.recent.list"));
        let text = serde_json::to_string(&audits).unwrap();
        for secret in ["mysql-password", "ssh-password-abc", "PRIVATE KEY"] { assert!(!text.contains(secret)); }
        restored.disable("com.veilway.mysql").await.unwrap();
        assert!(failed(&call(&after_restart, &token, json!({"customer_id": "cust_1"})).await));
        assert_eq!(mcp(&after_restart, &token, "tools/list", json!({})).await["result"]["tools"], json!([]));
        plugins.disable("com.veilway.mysql").await.unwrap();
    }).await.unwrap();
}
