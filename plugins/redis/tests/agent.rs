//! Real Plugin RPC and TCP/SSH transports, with local protocol fixtures.
//! Redis and Docker daemons are not required; no production services are used.
#[path = "../../../crates/veilway-transport/tests/support/agent_identity.rs"]
mod agent_identity;

#[path = "support/infisical.rs"]
mod infisical;
#[path = "support/live_redis.rs"]
mod live_redis;
#[path = "../../../crates/veilway-server/src/plugin_broker.rs"]
mod plugin_broker;
#[path = "../../../crates/veilway-server/src/redis_protocol.rs"]
mod redis_protocol;
#[path = "support/rotating_redis.rs"]
mod rotating_redis;
#[allow(dead_code)]
#[path = "../../../crates/veilway-server/tests/support/routed_ssh.rs"]
mod routed_ssh;
#[path = "../../../crates/veilway-server/tests/support/redis_tls.rs"]
mod tls_fixture;

use async_trait::async_trait;
use base64::Engine;
use ed25519_dalek::{Signer, SigningKey};
use serde_json::{Value, json};
use std::{collections::BTreeMap, sync::Arc};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpListener,
};
use tower::ServiceExt;
use veilway_credential::{CredentialProvider, CredentialRef, OutboundRequest, OutboundResponse};
use veilway_domain::*;
use veilway_mcp::{
    FixedActionExecutor, McpGateway, PluginAwareCatalog, PluginAwareExecutor, StoreToolCatalog,
};
use veilway_persistence::SqliteStore;
use veilway_plugin::*;
use veilway_transport::AppState;

struct Secrets {
    redis_password: std::sync::RwLock<String>,
    material: BTreeMap<String, String>,
}
impl Default for Secrets {
    fn default() -> Self {
        Self {
            redis_password: std::sync::RwLock::new("redis-pass".into()),
            material: BTreeMap::new(),
        }
    }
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
            "redis-test" => format!("user:{}", self.redis_password.read().unwrap()),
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
        reference: format!("oci://registry.example/plugins/redis@{digest}"),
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
            key_id: "redis-test".into(),
            algorithm: "ed25519".into(),
            value: base64::engine::general_purpose::STANDARD.encode(signature.to_bytes()),
        },
    };
    let mut trust = PluginTrustStore::new();
    trust
        .add_ed25519_key("redis-test", key.verifying_key().as_bytes())
        .unwrap();
    verify_package(envelope, runtime, sbom, &trust).unwrap()
}

async fn host(provider: Arc<dyn CredentialProvider>) -> Arc<ProcessPluginHost> {
    let host = Arc::new(ProcessPluginHost::new().with_broker(Arc::new(
        plugin_broker::CredentialPluginBroker::new(provider),
    )));
    host.register(
        "com.veilway.redis",
        ProcessPluginSpec::new(env!("CARGO_BIN_EXE_veilway-plugin-redis")),
    )
    .await
    .unwrap();
    host
}

fn app(store: Arc<SqliteStore>, plugins: Arc<PluginRegistry>) -> axum::Router {
    app_with_provider(store, plugins, Arc::new(Secrets::default()))
}

fn app_with_provider(
    store: Arc<SqliteStore>,
    plugins: Arc<PluginRegistry>,
    provider: Arc<dyn CredentialProvider>,
) -> axum::Router {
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
            name: "cache-agent".into(),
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
            tool_patterns: vec!["project.cache.get".into()],
            resource_constraints: BTreeMap::from([("key".into(), vec!["build".into()])]),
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
        json!({"name": "project.cache.get", "arguments": args}),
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

struct RedisFixture {
    endpoint: NetworkEndpoint,
    task: Option<tokio::task::JoinHandle<()>>,
    live: Option<live_redis::LiveRedis>,
}
impl Drop for RedisFixture {
    fn drop(&mut self) {
        if let Some(task) = &self.task {
            task.abort();
        }
    }
}
async fn redis(tls: Option<&tls_fixture::Identity>) -> RedisFixture {
    if tls.is_none()
        && let Some(program) = std::env::var_os("VEILWAY_TEST_REDIS_SERVER")
    {
        let live = live_redis::LiveRedis::start(program.into()).await;
        return RedisFixture {
            endpoint: live.endpoint.clone(),
            live: Some(live),
            task: None,
        };
    }
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let endpoint = NetworkEndpoint {
        host: "127.0.0.1".into(),
        port: listener.local_addr().unwrap().port(),
    };
    let acceptor = tls.map(|identity| identity.server.clone());
    let task = tokio::spawn(async move {
        let mut connections = tokio::task::JoinSet::new();
        loop {
            let (stream, _) = listener.accept().await.unwrap();
            let acceptor = acceptor.clone();
            connections.spawn(async move {
                let mut stream: Box<dyn veilway_connect::ConnectionStream> =
                    if let Some(acceptor) = acceptor {
                        let Ok(stream) = acceptor.accept(stream).await else {
                            return;
                        };
                        Box::new(stream)
                    } else {
                        Box::new(stream)
                    };
                let expected = b"*3\r\n$4\r\nAUTH\r\n$4\r\nuser\r\n$10\r\nredis-pass\r\n";
                let mut auth = vec![0; expected.len()];
                stream.read_exact(&mut auth).await.unwrap();
                assert_eq!(auth, expected);
                stream.write_all(b"+OK\r\n").await.unwrap();
                let mut command = Vec::new();
                let mut lines = 0;
                while lines < 5 {
                    command.push(stream.read_u8().await.unwrap());
                    if command.ends_with(b"\r\n") {
                        lines += 1;
                    }
                    assert!(command.len() < 256);
                }
                let response: &[u8] = match command.as_slice() {
                    b"*2\r\n$3\r\nGET\r\n$9\r\nops:build\r\n" => b"$5\r\nready\r\n",
                    b"*2\r\n$3\r\nGET\r\n$11\r\nother:build\r\n" => b"$8\r\nisolated\r\n",
                    _ => panic!("unexpected Redis command: {command:?}"),
                };
                stream.write_all(response).await.unwrap();
            });
        }
    });
    RedisFixture {
        endpoint,
        task: Some(task),
        live: None,
    }
}

#[tokio::test]
async fn infisical_rotation_revocation_and_recovery_preserve_agent_secret_boundary() {
    tokio::time::timeout(std::time::Duration::from_secs(30), async {
        let backend = infisical::Infisical::start().await;
        let redis = rotating_redis::Redis::start(infisical::FIRST_PASSWORD).await;
        let provider = Arc::new(
            veilway_credential::InfisicalCredentialProvider::new_with_options(
                &backend.endpoint,
                infisical::CLIENT_ID,
                infisical::CLIENT_SECRET,
                infisical::PROJECT_ID,
                infisical::ENVIRONMENT,
                infisical::SECRET_PATH,
                true,
            )
            .unwrap(),
        );
        let store = Arc::new(SqliteStore::new(
            veilway_persistence::connect_and_migrate("sqlite::memory:")
                .await
                .unwrap(),
        ));
        provision(&store, "ops").await;
        provision(&store, "other").await;
        let plugins = Arc::new(PluginRegistry::persistent(
            host(provider.clone()).await,
            store.clone(),
        ));
        let manifest = serde_json::from_str(include_str!("../manifest.json")).unwrap();
        let runtime = std::fs::read(env!("CARGO_BIN_EXE_veilway-plugin-redis")).unwrap();
        plugins
            .install_verified(verified(manifest, &runtime))
            .await
            .unwrap();
        plugins.enable("com.veilway.redis").await.unwrap();
        let application = app_with_provider(store, plugins.clone(), provider);
        let token = agent_identity::issue_session(
            &application,
            "admin",
            "ops",
            "cache-agent",
            None,
            &[SessionScope::McpAccess],
            10,
        )
        .await;
        let other = agent_identity::issue_session(
            &application,
            "admin",
            "other",
            "cache-agent",
            None,
            &[SessionScope::McpAccess],
            10,
        )
        .await;
        let (status, body) = http(
            &application,
            "/api/v1/workspaces/ops/plugin-bindings/com.veilway.redis",
            "admin",
            json!({
                "packs": ["cache-reader"],
                "credential_refs": {"cache": infisical::REFERENCE},
                "connections": {"cache": {
                    "protocol": "redis", "endpoint": redis.endpoint,
                    "key_prefix": "ops:", "tls": false
                }}
            }),
        )
        .await;
        assert_eq!(status, 204, "{body}");

        let listed = mcp(&application, &token, "tools/list", json!({})).await;
        assert_eq!(listed["result"]["tools"].as_array().unwrap().len(), 1);
        assert!(!listed.to_string().contains("credential_ref"));
        assert_infisical_material_absent(&listed);
        let first = call(&application, &token, json!({"key": "build"})).await;
        assert_eq!(result(&first), json!({"found": true, "value": "ready"}));
        assert_infisical_material_absent(&first);

        // No rebinding or plugin restart: the very next invocation must use
        // the new value stored under the same opaque reference.
        redis.rotate(infisical::ROTATED_PASSWORD);
        backend.set_secret(infisical::SecretState::Available(
            infisical::ROTATED_PASSWORD,
        ));
        let rotated = call(&application, &token, json!({"key": "build"})).await;
        assert_eq!(result(&rotated), json!({"found": true, "value": "ready"}));
        assert_infisical_material_absent(&rotated);
        assert_eq!(
            redis.observed.lock().unwrap().passwords,
            vec![infisical::FIRST_PASSWORD, infisical::ROTATED_PASSWORD]
        );

        // Three backend errors must not quarantine the healthy plugin. A
        // cached secret would incorrectly continue to authenticate to Redis.
        for unavailable in [
            infisical::SecretState::Denied,
            infisical::SecretState::Deleted,
            infisical::SecretState::Denied,
        ] {
            backend.set_secret(unavailable);
            let reads_before = backend.reads();
            let connections_before = redis.connections();
            let denied = call(&application, &token, json!({"key": "build"})).await;
            assert!(failed(&denied), "unavailable backend must fail closed");
            assert_infisical_material_absent(&denied);
            assert_eq!(backend.reads(), reads_before + 1);
            assert_eq!(
                redis.connections(),
                connections_before,
                "a failed secret read must not open a Redis connection"
            );
        }

        backend.set_secret(infisical::SecretState::Available(
            infisical::ROTATED_PASSWORD,
        ));
        let recovered = call(&application, &token, json!({"key": "build"})).await;
        assert_eq!(result(&recovered), json!({"found": true, "value": "ready"}));
        assert_infisical_material_absent(&recovered);
        assert_eq!(
            redis.observed.lock().unwrap().passwords,
            vec![
                infisical::FIRST_PASSWORD,
                infisical::ROTATED_PASSWORD,
                infisical::ROTATED_PASSWORD
            ]
        );
        assert_eq!(redis.observed.lock().unwrap().commands.len(), 3);

        let reads_before = backend.reads();
        let connections_before = redis.connections();
        let other_list = mcp(&application, &other, "tools/list", json!({})).await;
        assert_eq!(other_list["result"]["tools"], json!([]));
        let cross_workspace = call(&application, &other, json!({"key": "build"})).await;
        assert!(failed(&cross_workspace));
        assert_infisical_material_absent(&other_list);
        assert_infisical_material_absent(&cross_workspace);
        assert_eq!(
            backend.reads(),
            reads_before,
            "an unbound workspace must never reach the secret backend"
        );
        assert_eq!(redis.connections(), connections_before);

        let response = application
            .clone()
            .oneshot(
                axum::http::Request::builder()
                    .uri("/api/v1/workspaces/ops/audit-events")
                    .header("authorization", "Bearer admin")
                    .body(axum::body::Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), 200);
        let bytes = axum::body::to_bytes(response.into_body(), 1 << 20)
            .await
            .unwrap();
        let audit: Value = serde_json::from_slice(&bytes).unwrap();
        assert_infisical_material_absent(&audit);
        let events = audit["events"].as_array().unwrap();
        assert_eq!(
            events
                .iter()
                .filter(|event| event["status"] == "success")
                .count(),
            3
        );
        assert_eq!(
            events
                .iter()
                .filter(|event| event["status"] == "error")
                .count(),
            3
        );
        assert_eq!(
            backend
                .observed
                .logins
                .load(std::sync::atomic::Ordering::SeqCst),
            1
        );
        plugins.disable("com.veilway.redis").await.unwrap();
    })
    .await
    .expect("Infisical Agent credential lifecycle timed out");
}

fn assert_infisical_material_absent(value: &Value) {
    let text = value.to_string();
    for secret in [
        infisical::CLIENT_SECRET,
        infisical::ACCESS_TOKEN,
        infisical::FIRST_PASSWORD,
        infisical::ROTATED_PASSWORD,
    ] {
        assert!(
            !text.contains(secret),
            "Infisical material crossed a public boundary"
        );
    }
}

#[tokio::test]
async fn cancelled_agent_calls_release_routed_upstreams_and_allow_other_workspaces() {
    exercise_cancelled_agent(false).await;
}

#[tokio::test]
async fn mcp_cancelled_agent_calls_release_routes_audit_and_recover_plugin() {
    exercise_cancelled_agent(true).await;
}

async fn exercise_cancelled_agent(notify: bool) {
    tokio::time::timeout(std::time::Duration::from_secs(45), async {
        for protocol in [ProxyProtocol::HttpConnect, ProxyProtocol::Socks5] {
            // Stall a real TCP peer after AUTH. Waiting for this peer's
            // notification proves cancellation happens inside broker I/O.
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let endpoint = NetworkEndpoint { host: "127.0.0.1".into(), port: listener.local_addr().unwrap().port() };
            let (entered, mut entries) = tokio::sync::mpsc::channel(1);
            let (closed, mut closures) = tokio::sync::mpsc::channel(1);
            let task = tokio::spawn(async move {
                for _ in 0..3 {
                    let (mut stream, _) = listener.accept().await.unwrap();
                    let expected = b"*3\r\n$4\r\nAUTH\r\n$4\r\nuser\r\n$10\r\nredis-pass\r\n";
                    let mut auth = vec![0; expected.len()];
                    stream.read_exact(&mut auth).await.unwrap();
                    assert_eq!(auth, expected);
                    entered.send(()).await.unwrap();
                    let count = stream.read(&mut [0; 1]).await.unwrap();
                    assert_eq!(count, 0, "cancelled request must close the routed upstream");
                    closed.send(()).await.unwrap();
                }
            });
            let stalled = RedisFixture { endpoint, task: Some(task), live: None };
            let stalled_route = routed_ssh::Network::route_to_with_proxy(stalled.endpoint.clone(), protocol).await;
            let healthy = redis(None).await;
            let healthy_route = routed_ssh::Network::route_to_with_proxy(healthy.endpoint.clone(), protocol).await;
            let store = Arc::new(SqliteStore::new(veilway_persistence::connect_and_migrate("sqlite::memory:").await.unwrap()));
            provision(&store, "ops").await;
            provision(&store, "other").await;
            let plugins = Arc::new(PluginRegistry::persistent(host(Arc::new(Secrets::default())).await, store.clone()));
            let manifest: PluginManifest = serde_json::from_str(include_str!("../manifest.json")).unwrap();
            let runtime = std::fs::read(env!("CARGO_BIN_EXE_veilway-plugin-redis")).unwrap();
            plugins.install_verified(verified(manifest, &runtime)).await.unwrap();
            plugins.enable("com.veilway.redis").await.unwrap();
            let application = app(store, plugins.clone());
            let token = agent_identity::issue_session(&application, "admin", "ops", "cache-agent", None, &[SessionScope::McpAccess], 10).await;
            let other = agent_identity::issue_session(&application, "admin", "other", "cache-agent", None, &[SessionScope::McpAccess], 10).await;
            for (slug, endpoint, route, prefix) in [
                ("ops", &stalled.endpoint, &stalled_route.route, "ops:"),
                ("other", &healthy.endpoint, &healthy_route.route, "other:"),
            ] {
                let binding = json!({
                    "packs": ["cache-reader"], "credential_refs": {"cache": "redis-test"},
                    "connections": {"cache": {"protocol": "redis", "endpoint": endpoint, "key_prefix": prefix, "tls": false, "route": route}}
                });
                let (status, body) = http(&application, &format!("/api/v1/workspaces/{slug}/plugin-bindings/com.veilway.redis"), "admin", binding).await;
                assert_eq!(status, 204, "{body}");
            }
            for _ in 0..3 {
                let mut request = tokio::spawn({
                    let application = application.clone();
                    let token = token.clone();
                    async move { http(&application, "/mcp", &token, json!({
                        "jsonrpc":"2.0","id":"redis-cancel","method":"tools/call",
                        "params":{"name":"project.cache.get","arguments":{"key":"build"}}
                    })).await }
                });
                assert_eq!(tokio::time::timeout(std::time::Duration::from_secs(3), entries.recv()).await.unwrap(), Some(()));
                if notify {
                    assert_eq!(http(&application, "/mcp", &token, json!({
                        "jsonrpc":"2.0","method":"notifications/cancelled",
                        "params":{"requestId":"redis-cancel","reason":"untrusted redis-pass must not be logged"}
                    })).await, (202, Value::Null));
                    let outcome = tokio::time::timeout(std::time::Duration::from_secs(3), &mut request).await;
                    if outcome.is_err() { request.abort(); let _ = request.await; }
                    assert_eq!(outcome.expect("Redis invocation ignored MCP cancellation").unwrap(), (202, Value::Null));
                } else {
                    request.abort();
                    assert!(request.await.unwrap_err().is_cancelled());
                }
                assert_eq!(tokio::time::timeout(std::time::Duration::from_secs(3), closures.recv()).await.expect("proxy/jump route must be released after cancellation"), Some(()));
            }
            if notify {
                let response = application.clone().oneshot(axum::http::Request::builder()
                    .uri("/api/v1/workspaces/ops/audit-events").header("authorization","Bearer admin")
                    .body(axum::body::Body::empty()).unwrap()).await.unwrap();
                assert_eq!(response.status(), 200);
                let bytes = axum::body::to_bytes(response.into_body(), 1 << 20).await.unwrap();
                let audit: Value = serde_json::from_slice(&bytes).unwrap();
                let events = audit["events"].as_array().unwrap();
                assert_eq!(events.len(), 3);
                assert!(events.iter().all(|event| event["status"] == "error"
                    && event["error_code"] == "INVOCATION_CANCELLED"
                    && event["mcp_request_id"] == "redis-cancel"));
                assert!(!audit.to_string().contains("redis-pass"));
                let binding = json!({
                    "packs":["cache-reader"],"credential_refs":{"cache":"redis-test"},
                    "connections":{"cache":{"protocol":"redis","endpoint":healthy.endpoint,
                        "key_prefix":"ops:","tls":false,"route":healthy_route.route}}
                });
                assert_eq!(http(&application, "/api/v1/workspaces/ops/plugin-bindings/com.veilway.redis", "admin", binding).await.0, 204);
                assert_eq!(result(&call(&application, &token, json!({"key":"build"})).await)["value"], "ready");
            }
            assert_eq!(result(&call(&application, &other, json!({"key": "build"})).await)["value"], "isolated");
            // Cancellation also releases the registry's in-flight guard:
            // disable must drain immediately rather than hanging forever.
            tokio::time::timeout(std::time::Duration::from_secs(3), plugins.disable("com.veilway.redis")).await.expect("cancelled invocation must not prevent runtime drain").unwrap();
            assert_eq!(mcp(&application, &other, "tools/list", json!({})).await["result"]["tools"], json!([]));
        }
    }).await.expect("routed Agent cancellation test timed out");
}

#[tokio::test]
async fn agent_reads_through_independent_plugin_proxy_jump_and_scoped_connection() {
    exercise_routed_agent(ProxyProtocol::HttpConnect, false, JumpCredential::Password).await;
}

#[tokio::test]
async fn agent_reads_through_socks5_and_ssh_jump() {
    exercise_routed_agent(ProxyProtocol::Socks5, false, JumpCredential::Password).await;
}

#[tokio::test]
async fn agent_reads_through_mutual_tls_socks5_and_ssh_jump() {
    exercise_routed_agent(ProxyProtocol::Socks5, true, JumpCredential::Password).await;
}

#[tokio::test]
async fn agent_reads_through_http_proxy_and_private_key_jump() {
    exercise_routed_agent(
        ProxyProtocol::HttpConnect,
        false,
        JumpCredential::PrivateKey,
    )
    .await;
}

#[tokio::test]
async fn agent_reads_through_socks5_and_private_key_jump() {
    exercise_routed_agent(ProxyProtocol::Socks5, false, JumpCredential::PrivateKey).await;
}

#[tokio::test]
async fn agent_reads_through_mutual_tls_and_private_key_jump() {
    exercise_routed_agent(ProxyProtocol::Socks5, true, JumpCredential::PrivateKey).await;
}

#[tokio::test]
async fn agent_reads_through_http_proxy_and_encrypted_key_jump() {
    exercise_routed_agent(
        ProxyProtocol::HttpConnect,
        false,
        JumpCredential::EncryptedPrivateKey,
    )
    .await;
}

#[tokio::test]
async fn agent_reads_through_socks5_and_encrypted_key_jump() {
    exercise_routed_agent(
        ProxyProtocol::Socks5,
        false,
        JumpCredential::EncryptedPrivateKey,
    )
    .await;
}

#[tokio::test]
async fn agent_reads_through_mutual_tls_and_encrypted_key_jump() {
    exercise_routed_agent(
        ProxyProtocol::Socks5,
        true,
        JumpCredential::EncryptedPrivateKey,
    )
    .await;
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum JumpCredential {
    Password,
    PrivateKey,
    EncryptedPrivateKey,
    Certificate,
}

#[tokio::test]
async fn agent_reads_through_http_proxy_and_certificate_jump() {
    exercise_routed_agent(
        ProxyProtocol::HttpConnect,
        false,
        JumpCredential::Certificate,
    )
    .await;
}

#[tokio::test]
async fn agent_reads_through_socks5_and_certificate_jump() {
    exercise_routed_agent(ProxyProtocol::Socks5, false, JumpCredential::Certificate).await;
}

#[tokio::test]
async fn agent_reads_through_mutual_tls_and_certificate_jump() {
    exercise_routed_agent(ProxyProtocol::Socks5, true, JumpCredential::Certificate).await;
}

async fn exercise_routed_agent(
    protocol: ProxyProtocol,
    mutual_tls: bool,
    authentication: JumpCredential,
) {
    tokio::time::timeout(std::time::Duration::from_secs(20), async {
        let tls = mutual_tls.then(|| tls_fixture::Identity::new(vec!["127.0.0.1".into()], true));
        let redis = redis(tls.as_ref()).await;
        let jump_key = (authentication != JumpCredential::Password).then(|| {
            russh::keys::PrivateKey::random(&mut rand_core::OsRng, russh::keys::Algorithm::Ed25519).unwrap()
        });
        let jump_ca = (authentication == JumpCredential::Certificate).then(|| {
            russh::keys::PrivateKey::random(&mut rand_core::OsRng, russh::keys::Algorithm::Ed25519).unwrap()
        });
        let network = if let Some(ca) = &jump_ca {
            routed_ssh::Network::route_to_with_certificate_authority(redis.endpoint.clone(), protocol, ca.public_key().clone()).await
        } else if let Some(key) = &jump_key {
            routed_ssh::Network::route_to_with_private_key(redis.endpoint.clone(), protocol, key.public_key().clone()).await
        } else {
            routed_ssh::Network::route_to_with_proxy(redis.endpoint.clone(), protocol).await
        };
        let store = Arc::new(SqliteStore::new(veilway_persistence::connect_and_migrate("sqlite::memory:").await.unwrap()));
        let workspace_id = provision(&store, "ops").await;
        provision(&store, "other").await;
        let mut material = tls.as_ref().map(|identity| BTreeMap::from([
                ("cache-ca".into(), identity.ca_pem.clone()),
                ("cache-identity".into(), identity.client_identity.clone()),
            ])).unwrap_or_default();
        if let Some(ca) = &jump_ca {
            use russh::keys::ssh_key::certificate::Builder;
            let key = jump_key.as_ref().unwrap();
            let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs();
            let mut builder = Builder::new_with_random_nonce(&mut rand_core::OsRng, key.public_key().key_data().clone(), now - 60, now + 3600).unwrap();
            builder.valid_principal("deploy").unwrap();
            let certificate = builder.sign(ca).unwrap().to_openssh().unwrap();
            let pem = key.encrypt(&mut rand_core::OsRng, "redis-certificate-key-passphrase").unwrap().to_openssh(Default::default()).unwrap();
            let mut bundle = json!({"private_key_pem": pem.as_str(), "certificate_openssh": certificate, "ca_key_sha256": ca.public_key().fingerprint(russh::keys::HashAlg::Sha256).to_string(), "passphrase": "redis-certificate-key-passphrase"});
            material.insert("ssh-jump-certificate-e2e".into(), bundle.to_string());
            bundle["ca_key_sha256"] = json!(key.public_key().fingerprint(russh::keys::HashAlg::Sha256).to_string());
            material.insert("ssh-jump-invalid-certificate".into(), bundle.to_string());
        } else if let Some(key) = &jump_key {
            let secret = if authentication == JumpCredential::EncryptedPrivateKey {
                let pem = key.encrypt(&mut rand_core::OsRng, "redis-jump-key-passphrase").unwrap().to_openssh(Default::default()).unwrap();
                material.insert("ssh-jump-wrong-phrase".into(), json!({"private_key_pem": pem.as_str(), "passphrase": "wrong-jump-phrase"}).to_string());
                json!({"private_key_pem": pem.as_str(), "passphrase": "redis-jump-key-passphrase"}).to_string()
            } else {
                key.to_openssh(Default::default()).unwrap().to_string()
            };
            material.insert("ssh-jump-key-e2e".into(), secret);
        }
        let secrets = Arc::new(Secrets {
            material,
            ..Secrets::default()
        });
        let host = host(secrets.clone()).await;
        let plugins = Arc::new(PluginRegistry::persistent(host, store.clone()));
        let manifest: PluginManifest = serde_json::from_str(include_str!("../manifest.json")).unwrap();
        let runtime = std::fs::read(env!("CARGO_BIN_EXE_veilway-plugin-redis")).unwrap();
        plugins.install_verified(verified(manifest, &runtime)).await.unwrap();
        plugins.enable("com.veilway.redis").await.unwrap();
        let application = app(store.clone(), plugins.clone());
        let token = agent_identity::issue_session(&application, "admin", "ops", "cache-agent", None, &[SessionScope::McpAccess], 10).await;
        let other = agent_identity::issue_session(&application, "admin", "other", "cache-agent", None, &[SessionScope::McpAccess], 10).await;
        assert_eq!(mcp(&application, &token, "tools/list", json!({})).await["result"]["tools"], json!([]));
        let mut binding = json!({
            "packs": ["cache-reader"], "credential_refs": {"cache": "redis-test"},
            "connections": {"cache": {"protocol": "redis", "endpoint": redis.endpoint, "key_prefix": "ops:", "tls": mutual_tls,
                "tls_ca_ref": mutual_tls.then_some("cache-ca"), "tls_client_identity_ref": mutual_tls.then_some("cache-identity"), "route": network.route}}
        });
        let (status, body) = http(&application, "/api/v1/workspaces/ops/plugin-bindings/com.veilway.redis", "admin", binding.clone()).await;
        assert_eq!(status, 204, "{body}");
        let listed = mcp(&application, &token, "tools/list", json!({})).await;
        assert_eq!(listed["result"]["tools"].as_array().unwrap().len(), 1);
        assert_eq!(listed["result"]["tools"][0]["name"], "project.cache.get");
        assert!(!listed.to_string().contains("credential_ref"));
        assert!(!listed.to_string().contains("cache-identity"));
        assert!(!listed.to_string().contains("PRIVATE KEY"));
        assert_eq!(result(&call(&application, &token, json!({"key": "build"})).await), json!({"found": true, "value": "ready"}));
        if authentication == JumpCredential::Certificate {
            let observed = network.jump_observed.lock().unwrap();
            assert_eq!(observed.cert_auth_count, 1);
            assert_eq!(observed.key_auth_count, 0);
            assert_eq!(observed.auth_count, 0);
        } else if authentication != JumpCredential::Password {
            let observed = network.jump_observed.lock().unwrap();
            assert_eq!(observed.key_auth_count, 1);
            assert_eq!(observed.auth_count, 0, "a private-key jump must never fall back to passwords");
        }
        if authentication == JumpCredential::EncryptedPrivateKey {
            for (mode, reference) in [("password", "ssh-jump-key-e2e"), ("private_key", "ssh-jump-wrong-phrase")] {
                let mut broken = binding.clone();
                let hop = &mut broken["connections"]["cache"]["route"]["jump_hosts"][0];
                hop["authentication"] = json!(mode);
                hop["credential_ref"] = json!(reference);
                assert_eq!(http(&application, "/api/v1/workspaces/ops/plugin-bindings/com.veilway.redis", "admin", broken).await.0, 204);
                let failure = call(&application, &token, json!({"key": "build"})).await;
                assert!(failed(&failure), "accepted invalid encrypted jump configuration");
                assert!(!failure.to_string().contains("redis-jump-key-passphrase"));
                assert!(!failure.to_string().contains("wrong-jump-phrase"));
                let observed = network.jump_observed.lock().unwrap();
                assert_eq!(observed.auth_count, 0, "bundle must never be transmitted as a password");
                assert_eq!(observed.key_auth_count, 1, "invalid bundle must fail before authentication");
            }
            assert_eq!(http(&application, "/api/v1/workspaces/ops/plugin-bindings/com.veilway.redis", "admin", binding.clone()).await.0, 204);
        }
        if authentication == JumpCredential::Certificate {
            for (mode, reference) in [("password", "ssh-jump-certificate-e2e"), ("private_key", "ssh-jump-certificate-e2e"), ("certificate", "ssh-jump-invalid-certificate")] {
                let mut broken = binding.clone();
                let hop = &mut broken["connections"]["cache"]["route"]["jump_hosts"][0];
                hop["authentication"] = json!(mode); hop["credential_ref"] = json!(reference);
                assert_eq!(http(&application, "/api/v1/workspaces/ops/plugin-bindings/com.veilway.redis", "admin", broken).await.0, 204);
                let failure = call(&application, &token, json!({"key": "build"})).await;
                assert!(failed(&failure), "accepted a misconfigured certificate credential");
                assert!(!failure.to_string().contains("circuit breaker"), "workspace credential errors must not quarantine a healthy shared runtime");
                assert!(!failure.to_string().contains("redis-certificate-key-passphrase"));
                let observed = network.jump_observed.lock().unwrap();
                assert_eq!(observed.cert_auth_count, 1);
                assert_eq!(observed.key_auth_count, 0);
                assert_eq!(observed.auth_count, 0);
            }
            assert_eq!(http(&application, "/api/v1/workspaces/ops/plugin-bindings/com.veilway.redis", "admin", binding.clone()).await.0, 204);
        }
        // Repair takes effect immediately even after three failed broker
        // operations; the shared runtime must also remain available to other.
        assert_eq!(result(&call(&application, &token, json!({"key": "build"})).await)["value"], "ready");
        for (field, value) in [("command", json!("FLUSHALL")), ("host", json!("attacker.example")), ("database", json!(1)), ("key_prefix", json!("other:")), ("route", json!({})), ("credential_ref", json!("other")), ("authentication", json!("password")), ("private_key_pem", json!("override")), ("passphrase", json!("override")), ("passphrase_ref", json!("override")), ("certificate_openssh", json!("override")), ("ca_key_sha256", json!("override")), ("tls", json!(false)), ("tls_ca_ref", json!("attacker-ca")), ("tls_client_identity_ref", json!("attacker-identity"))] {
            let mut args = json!({"key": "build"}); args[field] = value;
            assert!(failed(&call(&application, &token, args).await), "accepted Agent override {field}");
        }
        for key in ["other:build", "*", "../build", "not-authorized"] {
            assert!(failed(&call(&application, &token, json!({"key": key})).await));
        }
        assert!(failed(&call(&application, &other, json!({"key": "build"})).await));
        binding["connections"]["cache"]["key_prefix"] = json!("other:");
        assert_eq!(http(&application, "/api/v1/workspaces/other/plugin-bindings/com.veilway.redis", "admin", binding).await.0, 204);
        assert_eq!(result(&call(&application, &other, json!({"key": "build"})).await)["value"], "isolated");
        // A new runtime/registry must retain both routes and namespace separation.
        let restored = Arc::new(PluginRegistry::persistent(self::host(secrets.clone()).await, store.clone()));
        restored.restore().await.unwrap();
        let after_restart = app(store.clone(), restored.clone());
        assert_eq!(result(&call(&after_restart, &token, json!({"key": "build"})).await)["value"], "ready");
        assert_eq!(result(&call(&after_restart, &other, json!({"key": "build"})).await)["value"], "isolated");
        let audits = store.list_audit_events(workspace_id, 100).await.unwrap();
        assert!(audits.iter().any(|event| event.status == AuditStatus::Success && event.tool_name == "project.cache.get"));
        let audit_text = serde_json::to_string(&audits).unwrap();
        assert!(!audit_text.contains("redis-pass"));
        assert!(!audit_text.contains("ssh-password-abc"));
        assert!(!audit_text.contains("PRIVATE KEY"));
        assert!(!audit_text.contains("CERTIFICATE"));
        assert!(!audit_text.contains("redis-jump-key-passphrase"));
        assert!(!audit_text.contains("wrong-jump-phrase"));
        assert!(!audit_text.contains("redis-certificate-key-passphrase"));
        if let Some(live) = &redis.live {
            live.rotate_reader().await;
            assert!(failed(&call(&after_restart, &token, json!({"key": "build"})).await), "old credential must fail after rotation");
            *secrets.redis_password.write().unwrap() = "rotated-redis-pass".into();
            assert_eq!(result(&call(&after_restart, &token, json!({"key": "build"})).await)["value"], "ready");
            live.revoke_reader().await;
            assert!(failed(&call(&after_restart, &token, json!({"key": "build"})).await), "revoked Redis ACL must take effect immediately");
        }
        restored.disable("com.veilway.redis").await.unwrap();
        assert!(failed(&call(&after_restart, &token, json!({"key": "build"})).await));
        assert_eq!(mcp(&after_restart, &token, "tools/list", json!({})).await["result"]["tools"], json!([]));
        plugins.disable("com.veilway.redis").await.unwrap();
    }).await.expect("Redis Agent end-to-end test timed out");
}
