//! deploy.image.pull integration tests.
//!
//! Covers policy boundaries and a real MCP → proxy → SSH jump → target
//! roundtrip. The loopback target emulates Docker, without executing a shell.
//! Opt-in live_docker tests additionally execute the real Docker CLI against
//! an isolated authenticated registry; they never use production credentials.

#[path = "../../veilway-transport/tests/support/agent_identity.rs"]
mod agent_identity;

#[cfg(unix)]
#[path = "support/live_docker.rs"]
mod live_docker;
#[cfg(unix)]
#[path = "support/native_ssh.rs"]
mod native_ssh;

#[path = "support/routed_ssh.rs"]
mod routed_ssh;
#[path = "../src/ssh_adapter.rs"]
mod ssh_adapter;

#[path = "mcp/scoped_cancellation.rs"]
mod scoped_cancellation;

use russh::keys::ssh_key::rand_core::UnwrapErr;
use async_trait::async_trait;
use serde_json::{Value, json};
use std::sync::Arc;
use std::sync::Mutex;
use time::OffsetDateTime;
use tower::ServiceExt;
use veilway_domain::*;
use veilway_persistence::SqliteStore;
use veilway_transport::AppState;

const ADMIN_TOKEN: &str = "test-admin";

/// Captures the arguments the executor would have used — proves the secrets
/// were resolved through the trust domain and passed to the runner.
#[derive(Default)]
struct MockRunner {
    calls: Mutex<Vec<(String, String, String)>>, // (image, ssh_secret, acr_secret)
    should_fail: bool,
}

#[async_trait]
impl veilway_mcp::SshRunner for MockRunner {
    async fn pull_image(
        &self,
        _target: &SshTarget,
        ssh_secret: &str,
        _registry: &str,
        acr_secret: &str,
        image: &str,
    ) -> Result<Value, DomainError> {
        self.calls.lock().unwrap().push((
            image.to_string(),
            ssh_secret.to_string(),
            acr_secret.to_string(),
        ));
        if self.should_fail {
            return Err(DomainError::new(
                ErrorCode::UpstreamUnavailable,
                "cannot reach the target host",
            ));
        }
        Ok(json!({
            "step": "pull",
            "exit_ok": true,
            "stdout_tail": format!("v1.2.3: Pulling from alg/infer\nStatus: Image is up to date for {}", image),
        }))
    }
}

struct Fixture {
    app: axum::Router,
    store: Arc<SqliteStore>,
    session_token: String,
    ws_id: WorkspaceId,
    runner: Arc<MockRunner>,
}

async fn fixture() -> Fixture {
    fixture_with_runner(None).await
}

async fn fixture_with_runner(custom: Option<Arc<dyn veilway_mcp::SshRunner>>) -> Fixture {
    fixture_with_provider(
        custom,
        Arc::new(veilway_credential::CompositeCredentialProvider::new()),
    )
    .await
}

async fn fixture_with_provider(
    custom: Option<Arc<dyn veilway_mcp::SshRunner>>,
    provider: Arc<dyn veilway_credential::CredentialProvider>,
) -> Fixture {
    let pool = veilway_persistence::connect_and_migrate("sqlite::memory:")
        .await
        .unwrap();
    let store = Arc::new(SqliteStore::new(pool));

    // Seed the deploy contract (mirrors seed.rs).
    store
        .upsert_tool_contract(&ToolContract {
            id: ids::ToolContractId::new(),
            name: "deploy.image.pull".into(),
            pack: "deploy".into(),
            contract_version: 1,
            title: "Pull image".into(),
            description: "d".into(),
            input_schema: json!({
                "type": "object",
                "properties": {
                    "target": {"type": "string"},
                    "image": {"type": "string"},
                    "credential": {"type": "string"}
                },
                "required": ["target", "image"],
                "additionalProperties": false
            }),
            output_schema: json!({"type": "object"}),
            risk: Risk::Write,
            side_effect: SideEffect::External,
            idempotency: Idempotency::NaturallyIdempotent,
            timeout_ms: 120_000,
            max_output_bytes: 16_384,
            resource_binding: None,
            connector_ref: "ssh-executor".into(),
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
        slug: "ops".into(),
        display_name: "Ops".into(),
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

    // SSH target with a repo allowlist.
    store
        .create_ssh_target(&SshTarget {
            id: ConnectorId::new(),
            workspace_id: ws.id,
            name: "prod-gpu-1".into(),
            description: None,
            host: "10.0.0.5".into(),
            port: 22,
            user: "deploy".into(),
            credential_ref: "ssh-prod-gpu-1".into(),
            authentication: SshAuthentication::Password,
            host_key_sha256: format!("SHA256:{}", "A".repeat(43)),
            connection_route: ConnectionRoute::default(),
            image_repo_allowlist: vec!["registry.cn-hangzhou.aliyuncs.com/alg".into()],
            created_at: OffsetDateTime::now_utc(),
        })
        .await
        .unwrap();

    // ACR credential named "default".
    store
        .create_acr_credential(&AcrCredential {
            id: ConnectorId::new(),
            workspace_id: ws.id,
            name: "default".into(),
            registry: "registry.cn-hangzhou.aliyuncs.com".into(),
            credential_ref: "acr-personal".into(),
            created_at: OffsetDateTime::now_utc(),
        })
        .await
        .unwrap();

    // Capability for the deploy action.
    store
        .create_capability(&Capability {
            revoked_at: None,
            id: CapabilityId::new(),
            workspace_id: ws.id,
            agent_id: None,
            tool_patterns: vec!["deploy.image.pull".into()],
            resource_constraints: Default::default(),
            rate_limit_per_minute: None,
            approval_required: vec![],
            expires_at: OffsetDateTime::now_utc() + time::Duration::minutes(15),
            created_at: OffsetDateTime::now_utc(),
        })
        .await
        .unwrap();

    // Wire secrets via env provider (Composite routes resolve_secret there).
    unsafe {
        std::env::set_var("VEILWAY_SECRET__SSH_PROD_GPU_1", "ssh-password-abc");
        std::env::set_var("VEILWAY_SECRET__ACR_PERSONAL", "acr-user:acr-pass-xyz");
    }

    let authorizer: Arc<dyn veilway_policy::Authorize> =
        Arc::new(veilway_policy::CapabilityAuthorizer::new(store.clone()));
    let catalog = Arc::new(veilway_mcp::StoreToolCatalog::new(
        store.clone(),
        store.clone(),
    ));
    let runner = Arc::new(MockRunner::default());
    let executor = Arc::new(
        veilway_mcp::FixedActionExecutor::new(provider.clone())
            .with_deploy(store.clone())
            .with_ssh_runner(custom.unwrap_or_else(|| runner.clone())),
    );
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
        proxy_credential: provider,
        admin_auth: veilway_transport::admin_auth::AdminAuth::bootstrap(ADMIN_TOKEN),
    };

    let app = agent_identity::test_router(state);
    let session_token = agent_identity::issue_session(
        &app,
        ADMIN_TOKEN,
        "ops",
        "Kimi",
        None,
        &[SessionScope::McpAccess],
        15,
    )
    .await;
    Fixture {
        app,
        store,
        session_token,
        ws_id: ws.id,
        runner,
    }
}

/// Call an MCP tool over HTTP and return (is_error, result_json).
async fn call_tool(app: &axum::Router, token: &str, name: &str, args: Value) -> (bool, Value) {
    let body = json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "tools/call",
        "params": {"name": name, "arguments": args}
    });
    let resp = agent_identity::request(app, "POST", "/mcp", Some(token), body).await;
    let bytes = axum::body::to_bytes(resp.into_body(), 1 << 22)
        .await
        .unwrap();
    let v: Value = serde_json::from_slice(&bytes).unwrap();

    if let Some(err) = v.get("error") {
        return (true, err.clone());
    }
    // MCP content[0].text carries the JSON result.
    let content = v["result"]["content"][0]["text"]
        .as_str()
        .unwrap_or("")
        .to_string();
    let is_error = v["result"]["isError"].as_bool().unwrap_or(false);
    let parsed: Value = serde_json::from_str(&content).unwrap_or(json!({"raw": content}));
    (is_error, parsed)
}

#[tokio::test]
async fn happy_path_pulls_image_and_audits() {
    let fx = fixture().await;

    let (is_err, result) = call_tool(
        &fx.app,
        &fx.session_token,
        "deploy.image.pull",
        json!({
            "target": "prod-gpu-1",
            "image": "registry.cn-hangzhou.aliyuncs.com/alg/infer:v1.2.3"
        }),
    )
    .await;

    assert!(!is_err, "call failed: {result}");
    assert_eq!(result["status"], "pulled");
    assert_eq!(result["target"], "prod-gpu-1");

    // Runner received the real secrets resolved through the trust domain.
    {
        let calls = fx.runner.calls.lock().unwrap();
        assert_eq!(calls.len(), 1);
        assert_eq!(
            calls[0].0,
            "registry.cn-hangzhou.aliyuncs.com/alg/infer:v1.2.3"
        );
        assert_eq!(calls[0].1, "ssh-password-abc");
        assert_eq!(calls[0].2, "acr-user:acr-pass-xyz");
    }

    // Agent-visible result contains no secret material.
    let serialized = serde_json::to_string(&result).unwrap();
    assert!(!serialized.contains("ssh-password-abc"));
    assert!(!serialized.contains("acr-pass-xyz"));

    // Audit event recorded as success.
    let events = fx.store.list_audit_events(fx.ws_id, 10).await.unwrap();
    let ev = events
        .iter()
        .find(|e| e.tool_name == "deploy.image.pull")
        .expect("deploy call audited");
    assert!(ev.decision_allow);
    assert_eq!(ev.status, AuditStatus::Success);
}

#[cfg(unix)]
#[tokio::test]
#[ignore = "requires explicitly configured local Docker daemon and pinned registry image"]
async fn agent_really_pulls_from_authenticated_registry_through_http_proxy_and_ssh_jump() {
    let registry = live_docker::Registry::start().await;
    let target = live_docker::Target::start(&registry).await;
    let (fx, _network) = live_deploy_fixture(
        &registry,
        &target,
        ProxyProtocol::HttpConnect,
        &registry.password,
    )
    .await;
    let (error, result) = call_tool(
        &fx.app,
        &fx.session_token,
        "deploy.image.pull",
        json!({
            "target": "live-docker", "credential": "live-registry", "image": registry.image
        }),
    )
    .await;
    assert!(!error, "{result}");
    assert_eq!(result["status"], "pulled");
    registry.assert_pulled().await;
    target.assert_configs_removed();
    {
        let observed = target.observed.lock().unwrap();
        assert_eq!(observed.inputs, vec![registry.password.as_bytes().to_vec()]);
        assert!(!observed.commands.join("\n").contains(&registry.password));
    }
    assert!(!result.to_string().contains(&registry.password));
    assert!(!result.to_string().contains(&target.password));
    let (status, audit) = admin_request(
        &fx.app,
        "GET",
        "/api/v1/workspaces/ops/audit-events",
        Value::Null,
    )
    .await;
    assert_eq!(status, 200);
    assert_eq!(audit["events"][0]["status"], "success");
    assert!(!audit.to_string().contains(&registry.password));
    assert!(!audit.to_string().contains(&target.password));
}

#[cfg(unix)]
async fn live_deploy_fixture(
    registry: &live_docker::Registry,
    target: &live_docker::Target,
    protocol: ProxyProtocol,
    registry_password: &str,
) -> (Fixture, routed_ssh::Network) {
    let network = routed_ssh::Network::route_to_with_proxy(target.endpoint.clone(), protocol).await;
    let provider = Arc::new(live_docker::Secrets {
        ssh: target.password.clone(),
        registry: registry_password.to_owned(),
    });
    let executor =
        Arc::new(veilway_ssh::RusshExecutor::new().with_credential_provider(provider.clone()));
    let fx = fixture_with_provider(
        Some(Arc::new(ssh_adapter::RusshRunnerAdapter::new(executor))),
        provider,
    )
    .await;
    let (status, body) = admin_request(&fx.app, "POST", "/api/v1/workspaces/ops/ssh-targets", json!({
        "name": "live-docker", "host": target.endpoint.host, "port": target.endpoint.port, "user": "deploy",
        "credential_ref": "live-target", "host_key_sha256": target.pin, "connection_route": network.route,
        "image_repo_allowlist": [registry.image.rsplit_once(':').unwrap().0]
    })).await;
    assert_eq!(status, 201, "{body}");
    let (status, body) = admin_request(&fx.app, "POST", "/api/v1/workspaces/ops/acr-credentials", json!({
        "name": "live-registry", "registry": registry.authority, "credential_ref": "live-registry"
    })).await;
    assert_eq!(status, 201, "{body}");
    (fx, network)
}

#[cfg(unix)]
#[tokio::test]
#[ignore = "requires explicitly configured local Docker daemon and pinned registry image"]
async fn agent_really_reports_registry_authentication_failure_and_removes_credentials() {
    let registry = live_docker::Registry::start().await;
    let target = live_docker::Target::start(&registry).await;
    let wrong_password = format!("{}-invalid", registry.password);
    let (fx, _network) =
        live_deploy_fixture(&registry, &target, ProxyProtocol::Socks5, &wrong_password).await;
    let (error, result) = call_tool(
        &fx.app,
        &fx.session_token,
        "deploy.image.pull",
        json!({
            "target": "live-docker", "credential": "live-registry", "image": registry.image
        }),
    )
    .await;
    target.assert_configs_removed();
    registry.assert_not_pulled().await;
    assert!(
        error,
        "failed Docker login must be an MCP error, not a successful tool call: {result}"
    );
    assert_eq!(
        result["raw"],
        "UPSTREAM_UNAVAILABLE: registry login failed on SSH target"
    );
    assert!(!result.to_string().contains(&registry.password));
    assert!(!result.to_string().contains(&wrong_password));
    let (status, audit) = admin_request(
        &fx.app,
        "GET",
        "/api/v1/workspaces/ops/audit-events",
        Value::Null,
    )
    .await;
    assert_eq!(status, 200);
    assert_eq!(audit["events"][0]["status"], "error");
    assert!(!audit.to_string().contains(&registry.password));
    assert!(!audit.to_string().contains(&target.password));
}

#[cfg(unix)]
#[tokio::test]
#[ignore = "requires explicitly configured local Docker daemon and pinned registry image"]
async fn agent_really_recovers_after_missing_image_through_socks5_and_ssh_jump() {
    let registry = live_docker::Registry::start().await;
    let target = live_docker::Target::start(&registry).await;
    let (fx, _network) = live_deploy_fixture(
        &registry,
        &target,
        ProxyProtocol::Socks5,
        &registry.password,
    )
    .await;
    let missing = format!("{}:absent", registry.image.rsplit_once(':').unwrap().0);
    let (error, result) = call_tool(
        &fx.app,
        &fx.session_token,
        "deploy.image.pull",
        json!({
            "target": "live-docker", "credential": "live-registry", "image": missing
        }),
    )
    .await;
    assert!(error, "missing image must be an MCP tool error: {result}");
    assert_eq!(
        result["raw"],
        "UPSTREAM_UNAVAILABLE: image pull failed on SSH target"
    );
    target.assert_configs_removed();
    registry.assert_not_pulled().await;
    let (error, result) = call_tool(
        &fx.app,
        &fx.session_token,
        "deploy.image.pull",
        json!({
            "target": "live-docker", "credential": "live-registry", "image": registry.image
        }),
    )
    .await;
    assert!(!error, "fresh invocation must recover: {result}");
    assert_eq!(result["status"], "pulled");
    registry.assert_pulled().await;
    target.assert_configs_removed();
    let (status, audit) = admin_request(
        &fx.app,
        "GET",
        "/api/v1/workspaces/ops/audit-events",
        Value::Null,
    )
    .await;
    assert_eq!(status, 200);
    let events = audit["events"].as_array().unwrap();
    assert_eq!(events.len(), 2);
    assert_eq!(
        events
            .iter()
            .filter(
                |event| event["status"] == "error" && event["error_code"] == "UPSTREAM_UNAVAILABLE"
            )
            .count(),
        1
    );
    assert_eq!(
        events
            .iter()
            .filter(|event| event["status"] == "success")
            .count(),
        1
    );
    assert!(!audit.to_string().contains(&registry.password));
    assert!(!audit.to_string().contains(&target.password));
    assert!(!result.to_string().contains(&registry.password));
    assert!(!result.to_string().contains(&target.password));
}

#[tokio::test]
async fn administrator_can_register_a_private_registry_port_but_not_urls_or_invalid_authorities() {
    let fx = fixture().await;
    let path = "/api/v1/workspaces/ops/acr-credentials";
    for (index, registry) in [
        "registry.internal:5000",
        "127.0.0.1:5001",
        "registry.internal",
    ]
    .iter()
    .enumerate()
    {
        let (status, body) = admin_request(&fx.app, "POST", path, json!({
            "name": format!("registry-{index}"), "registry": registry, "credential_ref": "test-registry"
        })).await;
        assert_eq!(status, 201, "{registry}: {body}");
        assert_eq!(body["registry"], *registry);
    }
    for registry in [
        "https://registry.internal",
        "registry.internal/path",
        "user:pass@host",
        "host:0",
        "host:65536",
        "host:notaport",
        "host:",
        "host\n",
        "-badhost",
        "host?query",
        "host#fragment",
        "host;command",
    ] {
        let (status, _) = admin_request(
            &fx.app,
            "POST",
            path,
            json!({
                "name": "invalid-registry", "registry": registry, "credential_ref": "test-registry"
            }),
        )
        .await;
        assert_eq!(status, 400, "invalid registry accepted: {registry:?}");
    }
    let (status, body) = admin_request(&fx.app, "GET", path, Value::Null).await;
    assert_eq!(status, 200);
    assert!(
        body.as_array()
            .unwrap()
            .iter()
            .any(|entry| entry["registry"] == "registry.internal:5000")
    );
}

#[tokio::test]
async fn agent_audits_unsuccessful_remote_deployments_as_errors_not_successes() {
    let network = routed_ssh::Network::start().await;
    unsafe {
        std::env::set_var("VEILWAY_SECRET__ROUTE_PROXY_E2E", "user:pass");
    }
    let provider = Arc::new(veilway_credential::CompositeCredentialProvider::new());
    let executor = Arc::new(veilway_ssh::RusshExecutor::new().with_credential_provider(provider));
    let fx = fixture_with_runner(Some(Arc::new(ssh_adapter::RusshRunnerAdapter::new(
        executor,
    ))))
    .await;
    let (status, body) = admin_request(&fx.app, "POST", "/api/v1/workspaces/ops/ssh-targets", json!({
        "name": "failed-deployment", "host": network.target.host, "port": network.target.port, "user": "deploy",
        "credential_ref": "ssh-prod-gpu-1", "host_key_sha256": network.target_pin, "connection_route": network.route,
        "image_repo_allowlist": ["registry.cn-hangzhou.aliyuncs.com/alg"]
    })).await;
    assert_eq!(status, 201, "{body}");
    for (exit_status, message) in [
        (70, "registry login failed on SSH target"),
        (71, "image pull failed on SSH target"),
        (72, "deployment preparation failed on SSH target"),
    ] {
        // Fault injection is on the external SSH boundary, not an internal executor mock.
        network.observed.lock().unwrap().exit_status = exit_status;
        let (error, result) = call_tool(&fx.app, &fx.session_token, "deploy.image.pull", json!({
            "target": "failed-deployment", "image": "registry.cn-hangzhou.aliyuncs.com/alg/infer:v1"
        })).await;
        assert!(error, "nonzero SSH exit was reported as success: {result}");
        assert_eq!(result["raw"], format!("UPSTREAM_UNAVAILABLE: {message}"));
    }
    let (status, audit) = admin_request(
        &fx.app,
        "GET",
        "/api/v1/workspaces/ops/audit-events",
        Value::Null,
    )
    .await;
    assert_eq!(status, 200);
    let events = audit["events"].as_array().unwrap();
    assert_eq!(events.len(), 3);
    assert!(
        events.iter().all(
            |event| event["status"] == "error" && event["error_code"] == "UPSTREAM_UNAVAILABLE"
        )
    );
    assert!(!audit.to_string().contains("acr-pass-xyz"));
    assert!(!audit.to_string().contains("ssh-password-abc"));
}

#[tokio::test]
async fn cancelling_agent_deployment_signals_the_ssh_target_before_disconnect() {
    let network = routed_ssh::Network::start().await;
    network.observed.lock().unwrap().hold_command = true;
    unsafe {
        std::env::set_var("VEILWAY_SECRET__ROUTE_PROXY_E2E", "user:pass");
    }
    let provider = Arc::new(veilway_credential::CompositeCredentialProvider::new());
    let executor = Arc::new(veilway_ssh::RusshExecutor::new().with_credential_provider(provider));
    let fx = fixture_with_runner(Some(Arc::new(ssh_adapter::RusshRunnerAdapter::new(
        executor,
    ))))
    .await;
    let (status, body) = admin_request(&fx.app, "POST", "/api/v1/workspaces/ops/ssh-targets", json!({
        "name": "cancel-deployment", "host": network.target.host, "port": network.target.port, "user": "deploy",
        "credential_ref": "ssh-prod-gpu-1", "host_key_sha256": network.target_pin, "connection_route": network.route,
        "image_repo_allowlist": ["registry.cn-hangzhou.aliyuncs.com/alg"]
    })).await;
    assert_eq!(status, 201, "{body}");
    let request = tokio::spawn(async move {
        call_tool(&fx.app, &fx.session_token, "deploy.image.pull", json!({
            "target": "cancel-deployment", "image": "registry.cn-hangzhou.aliyuncs.com/alg/infer:v1"
        })).await
    });
    tokio::time::timeout(std::time::Duration::from_secs(5), async {
        loop {
            if network.observed.lock().unwrap().stdin == b"acr-pass-xyz" {
                break;
            }
            assert!(
                !request.is_finished(),
                "deployment ended before cancellation"
            );
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("real SSH command did not receive its input");
    request.abort();
    assert!(request.await.unwrap_err().is_cancelled());
    tokio::time::timeout(std::time::Duration::from_secs(3), async {
        loop {
            if network
                .observed
                .lock()
                .unwrap()
                .signals
                .iter()
                .any(|signal| signal == "TERM")
            {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("cancellation disconnected SSH without asking the target to terminate the command");
}

async fn mcp_request(app: &axum::Router, token: &str, body: Value) -> (u16, Value) {
    let response = agent_identity::request(app, "POST", "/mcp", Some(token), body).await;
    let status = response.status().as_u16();
    let body = axum::body::to_bytes(response.into_body(), 1 << 20)
        .await
        .unwrap();
    (
        status,
        if body.is_empty() {
            Value::Null
        } else {
            serde_json::from_slice(&body).unwrap()
        },
    )
}

#[tokio::test]
async fn agent_cancellation_notification_stops_ssh_and_records_cancelled_audit() {
    let network = routed_ssh::Network::start().await;
    network.observed.lock().unwrap().hold_command = true;
    unsafe {
        std::env::set_var("VEILWAY_SECRET__ROUTE_PROXY_E2E", "user:pass");
    }
    let provider = Arc::new(veilway_credential::CompositeCredentialProvider::new());
    let executor = Arc::new(veilway_ssh::RusshExecutor::new().with_credential_provider(provider));
    let fx = fixture_with_runner(Some(Arc::new(ssh_adapter::RusshRunnerAdapter::new(
        executor,
    ))))
    .await;
    let (status, body) = admin_request(&fx.app, "POST", "/api/v1/workspaces/ops/ssh-targets", json!({
        "name": "cancel-notification", "host": network.target.host, "port": network.target.port, "user": "deploy",
        "credential_ref": "ssh-prod-gpu-1", "host_key_sha256": network.target_pin, "connection_route": network.route,
        "image_repo_allowlist": ["registry.cn-hangzhou.aliyuncs.com/alg"]
    })).await;
    assert_eq!(status, 201, "{body}");
    let app = fx.app.clone();
    let token = fx.session_token.clone();
    let mut request = tokio::spawn(async move {
        mcp_request(&app, &token, json!({
            "jsonrpc":"2.0","id":"cancel-request-1","method":"tools/call",
            "params":{"name":"deploy.image.pull","arguments":{
                "target":"cancel-notification","image":"registry.cn-hangzhou.aliyuncs.com/alg/infer:v1"
            }}
        })).await
    });
    tokio::time::timeout(std::time::Duration::from_secs(5), async {
        while network.observed.lock().unwrap().stdin != b"acr-pass-xyz" {
            assert!(!request.is_finished());
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
    })
    .await
    .unwrap();
    assert_eq!(mcp_request(&fx.app, &fx.session_token, json!({
        "jsonrpc":"2.0", "method":"notifications/cancelled",
        "params":{"requestId":"cancel-request-1", "reason":"do not log this secret-like reason"}
    })).await, (202, Value::Null));
    let outcome = tokio::time::timeout(std::time::Duration::from_secs(2), &mut request).await;
    if outcome.is_err() {
        request.abort();
        let _ = request.await;
    }
    assert_eq!(
        outcome
            .expect("MCP cancellation notification did not stop deployment")
            .unwrap(),
        (202, Value::Null)
    );
    let (_, audit) = admin_request(
        &fx.app,
        "GET",
        "/api/v1/workspaces/ops/audit-events",
        Value::Null,
    )
    .await;
    let events = audit["events"].as_array().unwrap();
    assert_eq!(events.len(), 1);
    assert_eq!(events[0]["status"], "error");
    assert_eq!(events[0]["error_code"], "INVOCATION_CANCELLED");
    assert_eq!(events[0]["mcp_request_id"], "cancel-request-1");
    assert_eq!(events[0]["decision_allow"], true);
    assert!(!audit.to_string().contains("secret-like reason"));
    tokio::time::timeout(std::time::Duration::from_secs(3), async {
        while !network
            .observed
            .lock()
            .unwrap()
            .signals
            .contains(&"TERM".into())
        {
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("cancelled invocation must ask SSH target to terminate");
}

#[tokio::test]
async fn cancellation_is_scoped_to_session_and_exact_active_request_id() {
    let network = routed_ssh::Network::start().await;
    network.observed.lock().unwrap().hold_command = true;
    unsafe {
        std::env::set_var("VEILWAY_SECRET__ROUTE_PROXY_E2E", "user:pass");
    }
    let provider = Arc::new(veilway_credential::CompositeCredentialProvider::new());
    let executor = Arc::new(veilway_ssh::RusshExecutor::new().with_credential_provider(provider));
    let fx = fixture_with_runner(Some(Arc::new(ssh_adapter::RusshRunnerAdapter::new(
        executor,
    ))))
    .await;
    let other_token = agent_identity::issue_session(
        &fx.app,
        ADMIN_TOKEN,
        "ops",
        "Kimi",
        None,
        &[SessionScope::McpAccess],
        5,
    )
    .await;
    let (status, body) = admin_request(&fx.app, "POST", "/api/v1/workspaces/ops/ssh-targets", json!({
        "name": "cancel-isolation", "host": network.target.host, "port": network.target.port, "user": "deploy",
        "credential_ref": "ssh-prod-gpu-1", "host_key_sha256": network.target_pin, "connection_route": network.route,
        "image_repo_allowlist": ["registry.cn-hangzhou.aliyuncs.com/alg"]
    })).await;
    assert_eq!(status, 201, "{body}");
    let message = json!({
        "jsonrpc":"2.0","id":7,"method":"tools/call",
        "params":{"name":"execute_action","arguments":{"action":"deploy.image.pull","arguments":{
            "target":"cancel-isolation","image":"registry.cn-hangzhou.aliyuncs.com/alg/infer:v1"
        }}}
    });
    let app = fx.app.clone();
    let token = fx.session_token.clone();
    let request_message = message.clone();
    let mut request = tokio::spawn(async move { mcp_request(&app, &token, request_message).await });
    tokio::time::timeout(std::time::Duration::from_secs(5), async {
        while network.observed.lock().unwrap().stdin != b"acr-pass-xyz" {
            assert!(!request.is_finished());
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
    })
    .await
    .unwrap();
    for (token, params) in [
        (other_token.as_str(), json!({"requestId":7})),
        (fx.session_token.as_str(), json!({"requestId":"7"})),
        (
            fx.session_token.as_str(),
            json!({"requestId":7,"reason":false}),
        ),
        (fx.session_token.as_str(), json!({"requestId":{"id":7}})),
    ] {
        assert_eq!(
            mcp_request(
                &fx.app,
                token,
                json!({
                    "jsonrpc":"2.0","method":"notifications/cancelled","params":params
                })
            )
            .await,
            (202, Value::Null)
        );
    }
    let (_, duplicate) = mcp_request(&fx.app, &fx.session_token, message.clone()).await;
    assert_eq!(duplicate["error"]["code"], -32600);
    assert!(
        tokio::time::timeout(std::time::Duration::from_millis(100), &mut request)
            .await
            .is_err(),
        "another session or malformed cancellation affected the invocation"
    );
    let cancel =
        json!({"jsonrpc":"2.0","method":"notifications/cancelled","params":{"requestId":7}});
    assert_eq!(
        mcp_request(&fx.app, &fx.session_token, cancel.clone()).await,
        (202, Value::Null)
    );
    let outcome = tokio::time::timeout(std::time::Duration::from_secs(2), &mut request).await;
    if outcome.is_err() {
        request.abort();
        let _ = request.await;
    }
    assert_eq!(
        outcome.expect("matching cancellation was ignored").unwrap(),
        (202, Value::Null)
    );
    // A late notification must not poison a future request using the same id.
    assert_eq!(
        mcp_request(&fx.app, &fx.session_token, cancel).await,
        (202, Value::Null)
    );
    network.observed.lock().unwrap().hold_command = false;
    let (status, retry) = mcp_request(&fx.app, &fx.session_token, message).await;
    assert_eq!(status, 200);
    assert_eq!(retry["result"]["isError"], false, "{retry}");
    let (_, audit) = admin_request(
        &fx.app,
        "GET",
        "/api/v1/workspaces/ops/audit-events",
        Value::Null,
    )
    .await;
    let events = audit["events"].as_array().unwrap();
    assert_eq!(events.len(), 2);
    assert_eq!(
        events
            .iter()
            .filter(|e| e["error_code"] == "INVOCATION_CANCELLED")
            .count(),
        1
    );
    assert_eq!(
        events.iter().filter(|e| e["status"] == "success").count(),
        1
    );
}

#[cfg(unix)]
#[tokio::test]
#[ignore = "requires explicit VEILWAY_TEST_SSHD; launches disposable native OpenSSH"]
async fn agent_cancellation_stops_native_ssh_pull_and_removes_registry_credentials() {
    native_ssh_cancellation(ProxyProtocol::Socks5, false).await;
}

#[cfg(unix)]
#[tokio::test]
#[ignore = "requires explicit VEILWAY_TEST_SSHD; launches disposable native OpenSSH"]
async fn agent_mcp_notification_stops_native_ssh_pull_and_removes_registry_credentials() {
    native_ssh_cancellation(ProxyProtocol::HttpConnect, true).await;
}

#[cfg(unix)]
async fn native_ssh_cancellation(protocol: ProxyProtocol, notify: bool) {
    let target = native_ssh::Target::start().await;
    let network = routed_ssh::Network::route_to_with_proxy(target.endpoint.clone(), protocol).await;
    let provider = Arc::new(live_docker::Secrets {
        ssh: target.private_key.clone(),
        registry: "native-registry-test-password".into(),
    });
    let executor =
        Arc::new(veilway_ssh::RusshExecutor::new().with_credential_provider(provider.clone()));
    let fx = fixture_with_provider(
        Some(Arc::new(ssh_adapter::RusshRunnerAdapter::new(executor))),
        provider,
    )
    .await;
    let (status, body) = admin_request(&fx.app, "POST", "/api/v1/workspaces/ops/ssh-targets", json!({
        "name": "native-cancel", "host": target.endpoint.host, "port": target.endpoint.port, "user": target.user,
        "authentication": "private_key", "credential_ref": "live-target", "host_key_sha256": target.pin,
        "connection_route": network.route, "image_repo_allowlist": ["registry.example/test"]
    })).await;
    assert_eq!(status, 201, "{body}");
    let (status, body) = admin_request(&fx.app, "POST", "/api/v1/workspaces/ops/acr-credentials", json!({
        "name": "native-registry", "registry": "registry.example", "credential_ref": "live-registry"
    })).await;
    assert_eq!(status, 201, "{body}");
    let app = fx.app.clone();
    let token = fx.session_token.clone();
    let mut request = tokio::spawn(async move {
        mcp_request(&app, &token, json!({
            "jsonrpc":"2.0", "id":"native-cancel-1", "method":"tools/call",
            "params":{"name":"deploy.image.pull","arguments":{
                "target":"native-cancel","image":"registry.example/test/image:v1","credential":"native-registry"
            }}
        })).await
    });
    let ready = tokio::time::timeout(std::time::Duration::from_secs(10), async {
        loop {
            if let Some(pid) = target.pull_pid() {
                break Some(pid);
            }
            if request.is_finished() {
                break None;
            }
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
    })
    .await;
    let pid = match ready {
        Ok(Some(pid)) => pid,
        _ => {
            request.abort();
            let result = request.await;
            panic!(
                "native command did not reach blocking pull: {result:?}; {}",
                target.logs()
            );
        }
    };
    let config = target.config_path();
    assert!(
        config.join("config.json").exists(),
        "login never stored test credentials"
    );
    assert!(native_ssh::Target::process_running(pid).await);
    if notify {
        assert_eq!(mcp_request(&fx.app, &fx.session_token, json!({
            "jsonrpc":"2.0", "method":"notifications/cancelled", "params":{"requestId":"native-cancel-1"}
        })).await, (202, Value::Null));
        let outcome = tokio::time::timeout(std::time::Duration::from_secs(3), &mut request).await;
        if outcome.is_err() {
            request.abort();
            let _ = request.await;
        }
        assert_eq!(
            outcome
                .expect("native MCP invocation ignored cancellation")
                .unwrap(),
            (202, Value::Null)
        );
    } else {
        request.abort();
        assert!(request.await.unwrap_err().is_cancelled());
    }
    let cleaned = tokio::time::timeout(std::time::Duration::from_secs(5), async {
        loop {
            if !config.exists() && !native_ssh::Target::process_running(pid).await {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        }
    })
    .await;
    assert!(
        cleaned.is_ok(),
        "native pull/config survived cancellation: {}",
        target.logs()
    );
}

#[tokio::test]
async fn image_outside_allowlist_is_denied_before_ssh() {
    let fx = fixture().await;

    let (is_err, result) = call_tool(
        &fx.app,
        &fx.session_token,
        "deploy.image.pull",
        json!({
            "target": "prod-gpu-1",
            "image": "docker.io/library/alpine:latest"   // not in allowlist
        }),
    )
    .await;

    assert!(is_err, "expected error, got {result}");
    // Nothing reached the runner.
    assert!(fx.runner.calls.lock().unwrap().is_empty());
}

#[tokio::test]
async fn shell_injection_in_image_is_rejected_by_schema_or_validation() {
    let fx = fixture().await;

    let (is_err, _result) = call_tool(
        &fx.app,
        &fx.session_token,
        "deploy.image.pull",
        json!({
            "target": "prod-gpu-1",
            "image": "registry.cn-hangzhou.aliyuncs.com/alg/x;rm -rf /"
        }),
    )
    .await;

    assert!(is_err, "injection must be rejected");
    assert!(fx.runner.calls.lock().unwrap().is_empty());
}

#[tokio::test]
async fn unknown_target_is_not_found() {
    let fx = fixture().await;

    let (is_err, _) = call_tool(
        &fx.app,
        &fx.session_token,
        "deploy.image.pull",
        json!({
            "target": "nonexistent-host",
            "image": "registry.cn-hangzhou.aliyuncs.com/alg/infer:v1"
        }),
    )
    .await;

    assert!(is_err);
    assert!(fx.runner.calls.lock().unwrap().is_empty());
}

#[tokio::test]
async fn registry_mismatch_with_credential_is_rejected() {
    let fx = fixture().await;

    // The image registry is aliyuncs, but point at a credential whose
    // registry is different by creating a second ACR credential record.
    fx.store
        .create_acr_credential(&AcrCredential {
            id: ConnectorId::new(),
            workspace_id: fx.ws_id,
            name: "dockerhub".into(),
            registry: "index.docker.io".into(),
            credential_ref: "acr-docker".into(),
            created_at: OffsetDateTime::now_utc(),
        })
        .await
        .unwrap();

    let (is_err, _) = call_tool(
        &fx.app,
        &fx.session_token,
        "deploy.image.pull",
        json!({
            "target": "prod-gpu-1",
            "image": "registry.cn-hangzhou.aliyuncs.com/alg/infer:v1",
            "credential": "dockerhub"   // registry mismatch
        }),
    )
    .await;

    assert!(is_err, "registry mismatch must fail");
    assert!(fx.runner.calls.lock().unwrap().is_empty());
}

#[tokio::test]
async fn without_capability_the_call_is_denied() {
    let fx = fixture().await;

    // Second workspace with no capability.
    let ws2 = Workspace {
        id: WorkspaceId::new(),
        slug: "nocap2".into(),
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
    let token2 = agent_identity::issue_session(
        &fx.app,
        ADMIN_TOKEN,
        "nocap2",
        "Kimi",
        None,
        &[SessionScope::McpAccess],
        15,
    )
    .await;

    // tools/list should NOT show the deploy tool for this workspace.
    let body = json!({"jsonrpc":"2.0","id":1,"method":"tools/list","params":{}});
    let resp = agent_identity::request(&fx.app, "POST", "/mcp", Some(&token2), body).await;
    assert_eq!(
        resp.status(),
        200,
        "scope admission must succeed before tool filtering"
    );
    let bytes = axum::body::to_bytes(resp.into_body(), 1 << 22)
        .await
        .unwrap();
    let v: Value = serde_json::from_slice(&bytes).unwrap();
    let tools = v["result"]["tools"].as_array().cloned().unwrap_or_default();
    assert!(
        !tools.iter().any(|t| t["name"] == "deploy.image.pull"),
        "uncapable workspace must not see the deploy tool"
    );

    // Direct call denied at the authorizer.
    let (is_err, _) = call_tool(
        &fx.app,
        &token2,
        "deploy.image.pull",
        json!({
            "target": "prod-gpu-1",
            "image": "registry.cn-hangzhou.aliyuncs.com/alg/infer:v1"
        }),
    )
    .await;
    assert!(is_err);
    assert!(fx.runner.calls.lock().unwrap().is_empty());
}

async fn admin_request(app: &axum::Router, method: &str, path: &str, body: Value) -> (u16, Value) {
    let request = axum::http::Request::builder()
        .method(method)
        .uri(path)
        .header("authorization", format!("Bearer {ADMIN_TOKEN}"))
        .header("content-type", "application/json")
        .body(axum::body::Body::from(body.to_string()))
        .unwrap();
    let response = app.clone().oneshot(request).await.unwrap();
    let status = response.status().as_u16();
    let bytes = axum::body::to_bytes(response.into_body(), 1 << 20)
        .await
        .unwrap();
    (
        status,
        serde_json::from_slice(&bytes)
            .unwrap_or_else(|_| json!({"raw": String::from_utf8_lossy(&bytes)})),
    )
}

#[tokio::test]
async fn administrator_can_persist_and_update_workspace_scoped_ssh_routes() {
    let fx = fixture().await;
    let pin = format!("SHA256:{}", "B".repeat(43));
    let route = json!({
        "proxy": {"url": "socks5://proxy.internal:1080", "credential_ref": "proxy-prod"},
        "jump_hosts": [{"endpoint": {"host": "bastion.internal", "port": 22}, "user": "deploy", "credential_ref": "bastion-prod", "host_key_sha256": pin, "authentication": "password"}]
    });
    let (status, created) = admin_request(
        &fx.app,
        "POST",
        "/api/v1/workspaces/ops/ssh-targets",
        json!({
            "name": "routed", "host": "deploy.internal", "user": "deploy",
            "credential_ref": "ssh-routed", "host_key_sha256": pin,
            "connection_route": route, "image_repo_allowlist": ["registry.example/app"]
        }),
    )
    .await;
    assert_eq!(status, 201, "{created}");
    let (status, targets) = admin_request(
        &fx.app,
        "GET",
        "/api/v1/workspaces/ops/ssh-targets",
        Value::Null,
    )
    .await;
    assert_eq!(status, 200);
    let target = targets
        .as_array()
        .unwrap()
        .iter()
        .find(|t| t["name"] == "routed")
        .unwrap();
    assert_eq!(target["connection_route"], route);
    assert_eq!(target["host_key_sha256"], pin);

    let (status, other) = admin_request(
        &fx.app,
        "POST",
        "/api/v1/workspaces",
        json!({"slug": "other", "display_name": "Other"}),
    )
    .await;
    assert_eq!(status, 201, "{other}");
    let (status, _) = admin_request(
        &fx.app,
        "PUT",
        "/api/v1/workspaces/other/ssh-targets/routed/connection",
        json!({"host_key_sha256": pin}),
    )
    .await;
    assert_eq!(status, 404);
    let (status, targets) = admin_request(
        &fx.app,
        "GET",
        "/api/v1/workspaces/other/ssh-targets",
        Value::Null,
    )
    .await;
    assert_eq!(status, 200);
    assert_eq!(targets, json!([]));

    let updated_pin = format!("SHA256:{}", "C".repeat(43));
    let (status, updated) = admin_request(
        &fx.app,
        "PUT",
        "/api/v1/workspaces/ops/ssh-targets/routed/connection",
        json!({
            "host_key_sha256": updated_pin, "connection_route": {"proxy": null, "jump_hosts": []}
        }),
    )
    .await;
    assert_eq!(status, 200, "{updated}");
    let (_, targets) = admin_request(
        &fx.app,
        "GET",
        "/api/v1/workspaces/ops/ssh-targets",
        Value::Null,
    )
    .await;
    let target = targets
        .as_array()
        .unwrap()
        .iter()
        .find(|t| t["name"] == "routed")
        .unwrap();
    assert_eq!(target["host_key_sha256"], updated_pin);
    assert_eq!(
        target["connection_route"],
        json!({"proxy": null, "jump_hosts": []})
    );
}

#[tokio::test]
async fn agent_cannot_override_ssh_endpoints_pins_or_routes() {
    let fx = fixture().await;
    for (key, value) in [
        ("host", json!("attacker.example")),
        ("port", json!(2222)),
        (
            "host_key_sha256",
            json!(format!("SHA256:{}", "D".repeat(43))),
        ),
        ("credential_ref", json!("different-secret")),
        ("authentication", json!("password")),
        ("private_key_pem", json!("not-an-Agent-input")),
        ("passphrase", json!("not-an-Agent-input")),
        ("passphrase_ref", json!("not-an-Agent-reference")),
        ("certificate_openssh", json!("not-an-Agent-certificate")),
        ("ca_key_sha256", json!(format!("SHA256:{}", "A".repeat(43)))),
        (
            "proxy",
            json!({"endpoint": {"host": "attacker.example", "port": 8080}}),
        ),
        ("jump_hosts", json!([])),
        ("connection_route", json!({"proxy": null, "jump_hosts": []})),
        ("command", json!("whoami")),
    ] {
        let mut args = json!({"target": "prod-gpu-1", "image": "registry.cn-hangzhou.aliyuncs.com/alg/infer:v1"});
        args[key] = value;
        let (is_error, result) =
            call_tool(&fx.app, &fx.session_token, "deploy.image.pull", args).await;
        assert!(is_error, "Agent override {key} was accepted: {result}");
    }
    assert!(fx.runner.calls.lock().unwrap().is_empty());
}

#[tokio::test]
async fn administrator_rotates_ssh_authentication_without_legacy_update_downgrade() {
    let fx = fixture().await;
    let pin = format!("SHA256:{}", "B".repeat(43));
    let path = "/api/v1/workspaces/ops/ssh-targets/prod-gpu-1/connection";
    let (status, updated) = admin_request(&fx.app, "PUT", path, json!({
        "host_key_sha256": pin, "authentication": "private_key", "credential_ref": "ssh-rotated-key"
    })).await;
    assert_eq!(status, 200, "{updated}");
    assert_eq!(updated["authentication"], "private_key");
    assert_eq!(updated["credential_ref"], "ssh-rotated-key");
    let (status, legacy) =
        admin_request(&fx.app, "PUT", path, json!({"host_key_sha256": pin})).await;
    assert_eq!(status, 200, "{legacy}");
    assert_eq!(legacy["authentication"], "private_key");
    assert_eq!(legacy["credential_ref"], "ssh-rotated-key");
    for invalid in [
        json!({"host_key_sha256": pin, "authentication": "automatic"}),
        json!({"host_key_sha256": pin, "credential_ref": "invalid reference"}),
    ] {
        assert!(admin_request(&fx.app, "PUT", path, invalid).await.0 >= 400);
    }
    let (_, targets) = admin_request(
        &fx.app,
        "GET",
        "/api/v1/workspaces/ops/ssh-targets",
        Value::Null,
    )
    .await;
    assert_eq!(targets[0]["authentication"], "private_key");
    assert_eq!(targets[0]["credential_ref"], "ssh-rotated-key");
}

#[tokio::test]
async fn agent_deploys_through_proxy_and_jump_and_rejects_changed_target_key() {
    tokio::time::timeout(std::time::Duration::from_secs(15), async {
        let network = routed_ssh::Network::start().await;
        unsafe { std::env::set_var("VEILWAY_SECRET__ROUTE_PROXY_E2E", "user:pass"); }
        let provider = Arc::new(veilway_credential::CompositeCredentialProvider::new());
        let executor = Arc::new(veilway_ssh::RusshExecutor::new().with_credential_provider(provider));
        let fx = fixture_with_runner(Some(Arc::new(ssh_adapter::RusshRunnerAdapter::new(executor)))).await;
        let (status, target) = admin_request(&fx.app, "POST", "/api/v1/workspaces/ops/ssh-targets", json!({
            "name": "routed-live", "host": network.target.host, "port": network.target.port, "user": "deploy",
            "credential_ref": "ssh-prod-gpu-1", "host_key_sha256": network.target_pin,
            "connection_route": network.route, "image_repo_allowlist": ["registry.cn-hangzhou.aliyuncs.com/alg"]
        })).await;
        assert_eq!(status, 201, "{target}");
        let args = json!({"target": "routed-live", "image": "registry.cn-hangzhou.aliyuncs.com/alg/infer:v1"});
        let (is_error, result) = call_tool(&fx.app, &fx.session_token, "deploy.image.pull", args.clone()).await;
        assert!(!is_error, "{result}");
        assert_eq!(result["status"], "pulled");
        {
            let observed = network.observed.lock().unwrap();
            assert_eq!(observed.auth_count, 1);
            assert_eq!(observed.stdin, b"acr-pass-xyz");
            assert!(observed.command.contains("--password-stdin"));
            assert!(!observed.command.contains("acr-pass-xyz"));
        }
        assert!(!result.to_string().contains("acr-pass-xyz"));
        assert!(!result.to_string().contains("ssh-password-abc"));
        let (status, _) = admin_request(&fx.app, "PUT", "/api/v1/workspaces/ops/ssh-targets/routed-live/connection", json!({
            "host_key_sha256": format!("SHA256:{}", "A".repeat(43)), "connection_route": network.route
        })).await;
        assert_eq!(status, 200);
        let (is_error, _) = call_tool(&fx.app, &fx.session_token, "deploy.image.pull", args).await;
        assert!(is_error, "changed target key must fail closed");
        assert_eq!(network.observed.lock().unwrap().auth_count, 1, "password must not be sent to a changed host");
    }).await.expect("MCP routed SSH test timed out");
}

#[tokio::test]
async fn agent_deploys_to_a_key_only_ssh_target_without_exposing_private_material() {
    tokio::time::timeout(std::time::Duration::from_secs(15), async {
        let key = russh::keys::PrivateKey::random(&mut UnwrapErr(getrandom::SysRng), russh::keys::Algorithm::Ed25519).unwrap();
        let private = key.to_openssh(Default::default()).unwrap();
        let network = routed_ssh::Network::start_with_private_key(key.public_key().clone()).await;
        unsafe {
            std::env::set_var("VEILWAY_SECRET__SSH_PRIVATE_E2E", private.as_str());
            std::env::set_var("VEILWAY_SECRET__ROUTE_PROXY_E2E", "user:pass");
        }
        let provider = Arc::new(veilway_credential::CompositeCredentialProvider::new());
        let executor = Arc::new(veilway_ssh::RusshExecutor::new().with_credential_provider(provider));
        let fx = fixture_with_runner(Some(Arc::new(ssh_adapter::RusshRunnerAdapter::new(executor)))).await;
        let (status, target) = admin_request(&fx.app, "POST", "/api/v1/workspaces/ops/ssh-targets", json!({
            "name": "key-live", "host": network.target.host, "port": network.target.port, "user": "deploy",
            "authentication": "private_key", "credential_ref": "ssh-private-e2e", "host_key_sha256": network.target_pin,
            "connection_route": network.route, "image_repo_allowlist": ["registry.cn-hangzhou.aliyuncs.com/alg"]
        })).await;
        assert_eq!(status, 201, "{target}");
        let (is_error, result) = call_tool(&fx.app, &fx.session_token, "deploy.image.pull", json!({
            "target": "key-live", "image": "registry.cn-hangzhou.aliyuncs.com/alg/infer:v1"
        })).await;
        assert!(!is_error, "{result}");
        assert_eq!(result["status"], "pulled");
        let observed = network.observed.lock().unwrap();
        assert_eq!(observed.key_auth_count, 1);
        assert_eq!(observed.auth_count, 0, "configured private key must never be sent as an SSH password");
        assert!(!observed.command.contains("PRIVATE KEY"));
        assert_eq!(observed.stdin, b"acr-pass-xyz");
        assert!(!result.to_string().contains(private.as_str()));
        assert!(!target.to_string().contains("PRIVATE KEY"));
    }).await.expect("key-authenticated Agent deployment timed out");
}

#[tokio::test]
async fn agent_deploys_with_separate_private_keys_on_target_and_jump() {
    tokio::time::timeout(std::time::Duration::from_secs(15), async {
        let target_key = russh::keys::PrivateKey::random(&mut UnwrapErr(getrandom::SysRng), russh::keys::Algorithm::Ed25519).unwrap();
        let jump_key = russh::keys::PrivateKey::random(&mut UnwrapErr(getrandom::SysRng), russh::keys::Algorithm::Ed25519).unwrap();
        let network = routed_ssh::Network::start_with_target_and_jump_keys(target_key.public_key().clone(), jump_key.public_key().clone()).await;
        unsafe {
            std::env::set_var("VEILWAY_SECRET__SSH_KEY_TARGET_VIA_JUMP", target_key.to_openssh(Default::default()).unwrap().as_str());
            std::env::set_var("VEILWAY_SECRET__SSH_JUMP_KEY_E2E", jump_key.to_openssh(Default::default()).unwrap().as_str());
            std::env::set_var("VEILWAY_SECRET__ROUTE_PROXY_E2E", "user:pass");
        }
        let provider = Arc::new(veilway_credential::CompositeCredentialProvider::new());
        let executor = Arc::new(veilway_ssh::RusshExecutor::new().with_credential_provider(provider));
        let fx = fixture_with_runner(Some(Arc::new(ssh_adapter::RusshRunnerAdapter::new(executor)))).await;
        let mut route = serde_json::to_value(&network.route).unwrap();
        route["jump_hosts"][0]["authentication"] = json!("private_key");
        let (status, target) = admin_request(&fx.app, "POST", "/api/v1/workspaces/ops/ssh-targets", json!({
            "name": "all-keys", "host": network.target.host, "port": network.target.port, "user": "deploy",
            "authentication": "private_key", "credential_ref": "ssh-key-target-via-jump", "host_key_sha256": network.target_pin,
            "connection_route": route, "image_repo_allowlist": ["registry.cn-hangzhou.aliyuncs.com/alg"]
        })).await;
        assert_eq!(status, 201, "{target}");
        let args = json!({"target": "all-keys", "image": "registry.cn-hangzhou.aliyuncs.com/alg/infer:v1"});
        let (error, result) = call_tool(&fx.app, &fx.session_token, "deploy.image.pull", args.clone()).await;
        assert!(!error, "{result}");
        assert_eq!(network.observed.lock().unwrap().key_auth_count, 1);
        assert_eq!(network.jump_observed.lock().unwrap().key_auth_count, 1);
        assert_eq!(network.jump_observed.lock().unwrap().auth_count, 0);
        route["jump_hosts"][0]["host_key_sha256"] = json!(format!("SHA256:{}", "Z".repeat(43)));
        assert_eq!(admin_request(&fx.app, "PUT", "/api/v1/workspaces/ops/ssh-targets/all-keys/connection", json!({
            "host_key_sha256": network.target_pin, "connection_route": route
        })).await.0, 200);
        assert!(call_tool(&fx.app, &fx.session_token, "deploy.image.pull", args).await.0);
        assert_eq!(network.observed.lock().unwrap().key_auth_count, 1, "wrong jump pin must prevent reaching the target");
        assert_eq!(network.jump_observed.lock().unwrap().key_auth_count, 1, "wrong jump pin must fail before key authentication");
    }).await.expect("private-key jump Agent test timed out");
}

#[tokio::test]
async fn agent_never_sends_a_private_key_as_a_misconfigured_password() {
    tokio::time::timeout(std::time::Duration::from_secs(15), async {
        let key = russh::keys::PrivateKey::random(&mut UnwrapErr(getrandom::SysRng), russh::keys::Algorithm::Ed25519).unwrap();
        let private = key.to_openssh(Default::default()).unwrap();
        let network = routed_ssh::Network::start_with_private_key(key.public_key().clone()).await;
        unsafe {
            std::env::set_var("VEILWAY_SECRET__SSH_MISCONFIGURED_KEY", private.as_str());
            std::env::set_var("VEILWAY_SECRET__ROUTE_PROXY_E2E", "user:pass");
        }
        let provider = Arc::new(veilway_credential::CompositeCredentialProvider::new());
        let executor = Arc::new(veilway_ssh::RusshExecutor::new().with_credential_provider(provider));
        let fx = fixture_with_runner(Some(Arc::new(ssh_adapter::RusshRunnerAdapter::new(executor)))).await;
        assert_eq!(admin_request(&fx.app, "POST", "/api/v1/workspaces/ops/ssh-targets", json!({
            "name": "mismatched-secret", "host": network.target.host, "port": network.target.port, "user": "deploy",
            "authentication": "password", "credential_ref": "ssh-misconfigured-key", "host_key_sha256": network.target_pin,
            "connection_route": network.route, "image_repo_allowlist": ["registry.cn-hangzhou.aliyuncs.com/alg"]
        })).await.0, 201);
        let (error, result) = call_tool(&fx.app, &fx.session_token, "deploy.image.pull", json!({
            "target": "mismatched-secret", "image": "registry.cn-hangzhou.aliyuncs.com/alg/infer:v1"
        })).await;
        assert!(error);
        assert!(!result.to_string().contains(private.as_str()));
        let observed = network.observed.lock().unwrap();
        assert_eq!(observed.auth_count, 0, "private key material must never be transmitted as a password, even after an operator mode mismatch");
        assert_eq!(observed.key_auth_count, 0);
    }).await.expect("misconfigured private-key test timed out");
}

#[tokio::test]
async fn agent_rejects_invalid_private_keys_without_password_fallback() {
    tokio::time::timeout(std::time::Duration::from_secs(20), async {
        let key = russh::keys::PrivateKey::random(&mut UnwrapErr(getrandom::SysRng), russh::keys::Algorithm::Ed25519).unwrap();
        let wrong_key = russh::keys::PrivateKey::random(&mut UnwrapErr(getrandom::SysRng), russh::keys::Algorithm::Ed25519).unwrap();
        let encrypted = key.encrypt(&mut UnwrapErr(getrandom::SysRng), "test-only-passphrase").unwrap();
        let network = routed_ssh::Network::start_with_private_key(key.public_key().clone()).await;
        let executor = Arc::new(veilway_ssh::RusshExecutor::new());
        let fx = fixture_with_runner(Some(Arc::new(ssh_adapter::RusshRunnerAdapter::new(executor)))).await;
        assert_eq!(admin_request(&fx.app, "POST", "/api/v1/workspaces/ops/ssh-targets", json!({
            "name": "invalid-key", "host": network.target.host, "port": network.target.port, "user": "deploy",
            "authentication": "private_key", "credential_ref": "ssh-key-negative", "host_key_sha256": network.target_pin,
            "image_repo_allowlist": ["registry.cn-hangzhou.aliyuncs.com/alg"]
        })).await.0, 201);
        let cases = [
            ("wrong public key", wrong_key.to_openssh(Default::default()).unwrap().to_string()),
            ("encrypted key", encrypted.to_openssh(Default::default()).unwrap().to_string()),
            ("password in key mode", "ssh-password-abc".into()),
            ("empty key", String::new()),
            ("oversized key", "x".repeat(65_537)),
        ];
        for (label, material) in cases {
            // Rotate material under the same reference. Changing the application
            // reference is a configuration review, not a key parsing test.
            let reference = "ssh-key-negative";
            unsafe { std::env::set_var("VEILWAY_SECRET__SSH_KEY_NEGATIVE", &material); }
            assert_eq!(admin_request(&fx.app, "PUT", "/api/v1/workspaces/ops/ssh-targets/invalid-key/connection", json!({
                "host_key_sha256": network.target_pin, "credential_ref": reference
            })).await.0, 200);
            let (error, result) = call_tool(&fx.app, &fx.session_token, "deploy.image.pull", json!({
                "target": "invalid-key", "image": "registry.cn-hangzhou.aliyuncs.com/alg/infer:v1"
            })).await;
            assert!(error, "accepted {label}: {result}");
            if !material.is_empty() { assert!(!result.to_string().contains(&material)); }
            assert_eq!(network.observed.lock().unwrap().auth_count, 0, "{label} fell back to password");
        }
        let observed = network.observed.lock().unwrap();
        assert_eq!(observed.key_auth_count, 1, "malformed or encrypted material must fail before authentication");
        assert!(observed.command.is_empty());
        assert!(observed.stdin.is_empty());
    }).await.expect("negative key-authentication test timed out");
}

#[tokio::test]
async fn agent_deploys_with_encrypted_private_keys_on_target_and_jump() {
    tokio::time::timeout(std::time::Duration::from_secs(20), async {
        let target_key = russh::keys::PrivateKey::random(&mut UnwrapErr(getrandom::SysRng), russh::keys::Algorithm::Ed25519).unwrap();
        let jump_key = russh::keys::PrivateKey::random(&mut UnwrapErr(getrandom::SysRng), russh::keys::Algorithm::Ed25519).unwrap();
        let target_phrase = "target-encrypted-test-passphrase";
        let jump_phrase = "jump-encrypted-test-passphrase";
        let target_bundle = json!({
            "private_key_pem": target_key.encrypt(&mut UnwrapErr(getrandom::SysRng), target_phrase).unwrap().to_openssh(Default::default()).unwrap().as_str(),
            "passphrase": target_phrase
        }).to_string();
        let jump_bundle = json!({
            "private_key_pem": jump_key.encrypt(&mut UnwrapErr(getrandom::SysRng), jump_phrase).unwrap().to_openssh(Default::default()).unwrap().as_str(),
            "passphrase": jump_phrase
        }).to_string();
        let network = routed_ssh::Network::start_with_target_and_jump_keys(target_key.public_key().clone(), jump_key.public_key().clone()).await;
        let mut route = network.route.clone();
        route.jump_hosts[0].credential_ref = "ssh-encrypted-jump".into();
        unsafe {
            std::env::set_var("VEILWAY_SECRET__SSH_ENCRYPTED_TARGET", &target_bundle);
            std::env::set_var("VEILWAY_SECRET__SSH_ENCRYPTED_JUMP", &jump_bundle);
            std::env::set_var("VEILWAY_SECRET__ROUTE_PROXY_E2E", "user:pass");
        }
        let provider = Arc::new(veilway_credential::CompositeCredentialProvider::new());
        let executor = Arc::new(veilway_ssh::RusshExecutor::new().with_credential_provider(provider));
        let fx = fixture_with_runner(Some(Arc::new(ssh_adapter::RusshRunnerAdapter::new(executor)))).await;
        let (status, target) = admin_request(&fx.app, "POST", "/api/v1/workspaces/ops/ssh-targets", json!({
            "name": "encrypted-keys", "host": network.target.host, "port": network.target.port, "user": "deploy",
            "authentication": "private_key", "credential_ref": "ssh-encrypted-target", "host_key_sha256": network.target_pin,
            "connection_route": route, "image_repo_allowlist": ["registry.cn-hangzhou.aliyuncs.com/alg"]
        })).await;
        assert_eq!(status, 201, "{target}");
        let (error, result) = call_tool(&fx.app, &fx.session_token, "deploy.image.pull", json!({
            "target": "encrypted-keys", "image": "registry.cn-hangzhou.aliyuncs.com/alg/infer:v1"
        })).await;
        assert!(!error, "{result}");
        assert_eq!(result["status"], "pulled");
        for secret in [&target_bundle, &jump_bundle, target_phrase, jump_phrase] {
            assert!(!result.to_string().contains(secret));
            assert!(!target.to_string().contains(secret));
        }
        let observed = network.observed.lock().unwrap();
        assert_eq!(observed.key_auth_count, 1);
        assert_eq!(observed.auth_count, 0);
        assert_eq!(observed.stdin, b"acr-pass-xyz");
        assert!(!observed.command.contains(target_phrase));
        assert!(!observed.command.contains("PRIVATE KEY"));
        let jump = network.jump_observed.lock().unwrap();
        assert_eq!(jump.key_auth_count, 1);
        assert_eq!(jump.auth_count, 0);
    }).await.expect("encrypted private-key Agent test timed out");
}

#[tokio::test]
async fn agent_never_sends_encrypted_key_bundles_as_passwords() {
    tokio::time::timeout(std::time::Duration::from_secs(15), async {
        let key = russh::keys::PrivateKey::random(&mut UnwrapErr(getrandom::SysRng), russh::keys::Algorithm::Ed25519).unwrap();
        let phrase = "bundle-misconfiguration-passphrase";
        let bundle = json!({
            "private_key_pem": key.encrypt(&mut UnwrapErr(getrandom::SysRng), phrase).unwrap().to_openssh(Default::default()).unwrap().as_str(),
            "passphrase": phrase
        }).to_string();
        let network = routed_ssh::Network::start_with_private_key(key.public_key().clone()).await;
        let executor = Arc::new(veilway_ssh::RusshExecutor::new());
        let fx = fixture_with_runner(Some(Arc::new(ssh_adapter::RusshRunnerAdapter::new(executor)))).await;
        for (index, material) in [bundle.clone(), bundle.replace('-', r"\u002d")].into_iter().enumerate() {
            let name = format!("misconfigured-bundle-{index}");
            let reference = format!("ssh-misconfigured-bundle-{index}");
            unsafe { std::env::set_var(format!("VEILWAY_SECRET__SSH_MISCONFIGURED_BUNDLE_{index}"), &material); }
            assert_eq!(admin_request(&fx.app, "POST", "/api/v1/workspaces/ops/ssh-targets", json!({
                "name": name, "host": network.target.host, "port": network.target.port, "user": "deploy",
                "authentication": "password", "credential_ref": reference, "host_key_sha256": network.target_pin,
                "image_repo_allowlist": ["registry.cn-hangzhou.aliyuncs.com/alg"]
            })).await.0, 201);
            let (error, result) = call_tool(&fx.app, &fx.session_token, "deploy.image.pull", json!({
                "target": name, "image": "registry.cn-hangzhou.aliyuncs.com/alg/infer:v1"
            })).await;
            assert!(error);
            assert!(!result.to_string().contains(phrase));
            assert_eq!(network.observed.lock().unwrap().auth_count, 0, "credential bundle was transmitted as a password");
        }
    }).await.expect("misconfigured encrypted-key bundle test timed out");
}

#[tokio::test]
async fn agent_scrubs_encrypted_key_components_from_ssh_output() {
    tokio::time::timeout(std::time::Duration::from_secs(15), async {
        let key = russh::keys::PrivateKey::random(&mut UnwrapErr(getrandom::SysRng), russh::keys::Algorithm::Ed25519).unwrap();
        let phrase = "encrypted-key-output-passphrase";
        let pem = key.encrypt(&mut UnwrapErr(getrandom::SysRng), phrase).unwrap().to_openssh(Default::default()).unwrap();
        let bundle = json!({"private_key_pem": pem.as_str(), "passphrase": phrase}).to_string();
        let network = routed_ssh::Network::start_with_private_key_and_output(
            key.public_key().clone(), format!("\n{phrase}\n{}\n{bundle}\nfinished", pem.as_str()).into_bytes()
        ).await;
        unsafe { std::env::set_var("VEILWAY_SECRET__SSH_ENCRYPTED_ECHO", &bundle); }
        let executor = Arc::new(veilway_ssh::RusshExecutor::new());
        let fx = fixture_with_runner(Some(Arc::new(ssh_adapter::RusshRunnerAdapter::new(executor)))).await;
        assert_eq!(admin_request(&fx.app, "POST", "/api/v1/workspaces/ops/ssh-targets", json!({
            "name": "encrypted-echo", "host": network.target.host, "port": network.target.port, "user": "deploy",
            "authentication": "private_key", "credential_ref": "ssh-encrypted-echo", "host_key_sha256": network.target_pin,
            "image_repo_allowlist": ["registry.cn-hangzhou.aliyuncs.com/alg"]
        })).await.0, 201);
        let (error, result) = call_tool(&fx.app, &fx.session_token, "deploy.image.pull", json!({
            "target": "encrypted-echo", "image": "registry.cn-hangzhou.aliyuncs.com/alg/infer:v1"
        })).await;
        assert!(!error, "{result}");
        let output = result["output_tail"].as_str().unwrap();
        assert!(output.contains("finished"));
        assert!(output.contains("[REDACTED]"));
        assert!(!output.contains(phrase), "passphrase component leaked to Agent");
        assert!(!output.contains(pem.as_str()), "key component leaked to Agent");
        assert!(!output.contains(&bundle));
    }).await.expect("encrypted-key output redaction test timed out");
}

#[tokio::test]
async fn agent_rejects_invalid_encrypted_key_bundles_before_authentication() {
    tokio::time::timeout(std::time::Duration::from_secs(20), async {
        use russh::keys::ssh_key::{Cipher, Kdf};
        let key = russh::keys::PrivateKey::random(&mut UnwrapErr(getrandom::SysRng), russh::keys::Algorithm::Ed25519).unwrap();
        let phrase = "strict-key-bundle-passphrase";
        let pem = key.encrypt(&mut UnwrapErr(getrandom::SysRng), phrase).unwrap().to_openssh(Default::default()).unwrap();
        // Valid but intentionally disallowed KDF parameters. These would
        // authenticate successfully if validation silently accepted them.
        let excessive_rounds = key.encrypt_with(Cipher::Aes256Ctr, Kdf::Bcrypt { salt: vec![42; 16], rounds: 65 }, 19, phrase).unwrap().to_openssh(Default::default()).unwrap();
        let excessive_salt = key.encrypt_with(Cipher::Aes256Ctr, Kdf::Bcrypt { salt: vec![42; 65], rounds: 1 }, 20, phrase).unwrap().to_openssh(Default::default()).unwrap();
        let network = routed_ssh::Network::start_with_private_key(key.public_key().clone()).await;
        let executor = Arc::new(veilway_ssh::RusshExecutor::new());
        let fx = fixture_with_runner(Some(Arc::new(ssh_adapter::RusshRunnerAdapter::new(executor)))).await;
        assert_eq!(admin_request(&fx.app, "POST", "/api/v1/workspaces/ops/ssh-targets", json!({
            "name": "strict-key-bundle", "host": network.target.host, "port": network.target.port, "user": "deploy",
            "authentication": "private_key", "credential_ref": "ssh-bundle-negative", "host_key_sha256": network.target_pin,
            "image_repo_allowlist": ["registry.cn-hangzhou.aliyuncs.com/alg"]
        })).await.0, 201);
        let cases = [
            ("wrong phrase", json!({"private_key_pem": pem.as_str(), "passphrase": "wrong-strict-phrase"}).to_string()),
            ("empty phrase", json!({"private_key_pem": pem.as_str(), "passphrase": ""}).to_string()),
            ("oversized phrase", json!({"private_key_pem": pem.as_str(), "passphrase": "x".repeat(1025)}).to_string()),
            ("missing phrase", json!({"private_key_pem": pem.as_str()}).to_string()),
            ("unknown field", json!({"private_key_pem": pem.as_str(), "passphrase": phrase, "command": "ignored?"}).to_string()),
            ("duplicate phrase", format!("{{\"private_key_pem\":{},\"passphrase\":{},\"passphrase\":{}}}", json!(pem.as_str()), json!(phrase), json!(phrase))),
            ("unencrypted bundle", json!({"private_key_pem": key.to_openssh(Default::default()).unwrap().as_str(), "passphrase": phrase}).to_string()),
            ("excessive KDF rounds", json!({"private_key_pem": excessive_rounds.as_str(), "passphrase": phrase}).to_string()),
            ("excessive KDF salt", json!({"private_key_pem": excessive_salt.as_str(), "passphrase": phrase}).to_string()),
        ];
        for (index, (label, material)) in cases.into_iter().enumerate() {
            let reference = format!("ssh-bundle-negative-{index}");
            unsafe { std::env::set_var(format!("VEILWAY_SECRET__SSH_BUNDLE_NEGATIVE_{index}"), &material); }
            assert_eq!(admin_request(&fx.app, "PUT", "/api/v1/workspaces/ops/ssh-targets/strict-key-bundle/connection", json!({
                "host_key_sha256": network.target_pin, "credential_ref": reference
            })).await.0, 200);
            let (error, result) = call_tool(&fx.app, &fx.session_token, "deploy.image.pull", json!({
                "target": "strict-key-bundle", "image": "registry.cn-hangzhou.aliyuncs.com/alg/infer:v1"
            })).await;
            assert!(error, "accepted {label}: {result}");
            let result = result.to_string();
            assert!(!result.contains(phrase));
            assert!(!result.contains("wrong-strict-phrase"));
            assert!(!result.contains("PRIVATE KEY"));
            let observed = network.observed.lock().unwrap();
            assert_eq!(observed.auth_count, 0, "{label} used password fallback");
            assert_eq!(observed.key_auth_count, 0, "{label} reached key authentication");
            assert!(observed.command.is_empty());
        }
    }).await.expect("strict encrypted-key bundle test timed out");
}

#[tokio::test]
async fn agent_deploys_to_a_certificate_only_ssh_target() {
    tokio::time::timeout(std::time::Duration::from_secs(15), async {
        use russh::keys::{Algorithm, HashAlg, PrivateKey, ssh_key::certificate::{Builder, CertType}};
        let ca = PrivateKey::random(&mut UnwrapErr(getrandom::SysRng), Algorithm::Ed25519).unwrap();
        let key = PrivateKey::random(&mut UnwrapErr(getrandom::SysRng), Algorithm::Ed25519).unwrap();
        let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs();
        let mut builder = Builder::new_with_random_nonce(&mut UnwrapErr(getrandom::SysRng), key.public_key().key_data().clone(), now - 60, now + 3600).unwrap();
        builder.cert_type(CertType::User).unwrap().valid_principal("deploy").unwrap().key_id("agent-target-test").unwrap();
        let certificate = builder.sign(&ca).unwrap().to_openssh().unwrap();
        let bundle = json!({
            "private_key_pem": key.to_openssh(Default::default()).unwrap().as_str(),
            "certificate_openssh": certificate,
            "ca_key_sha256": ca.public_key().fingerprint(HashAlg::Sha256).to_string()
        }).to_string();
        let network = routed_ssh::Network::start_with_certificate_authority(ca.public_key().clone()).await;
        unsafe {
            std::env::set_var("VEILWAY_SECRET__SSH_CERT_TARGET_E2E", &bundle);
            std::env::set_var("VEILWAY_SECRET__ROUTE_PROXY_E2E", "user:pass");
        }
        let provider = Arc::new(veilway_credential::CompositeCredentialProvider::new());
        let executor = Arc::new(veilway_ssh::RusshExecutor::new().with_credential_provider(provider));
        let fx = fixture_with_runner(Some(Arc::new(ssh_adapter::RusshRunnerAdapter::new(executor)))).await;
        let (status, target) = admin_request(&fx.app, "POST", "/api/v1/workspaces/ops/ssh-targets", json!({
            "name": "certificate-target", "host": network.target.host, "port": network.target.port, "user": "deploy",
            "authentication": "certificate", "credential_ref": "ssh-cert-target-e2e", "host_key_sha256": network.target_pin,
            "connection_route": network.route, "image_repo_allowlist": ["registry.cn-hangzhou.aliyuncs.com/alg"]
        })).await;
        assert_eq!(status, 201, "{target}");
        let (error, result) = call_tool(&fx.app, &fx.session_token, "deploy.image.pull", json!({
            "target": "certificate-target", "image": "registry.cn-hangzhou.aliyuncs.com/alg/infer:v1"
        })).await;
        assert!(!error, "{result}");
        assert_eq!(result["status"], "pulled");
        assert!(!result.to_string().contains("PRIVATE KEY"));
        assert!(!result.to_string().contains(&certificate));
        {
            let observed = network.observed.lock().unwrap();
            assert_eq!(observed.cert_auth_count, 1);
            assert_eq!(observed.key_auth_count, 0);
            assert_eq!(observed.auth_count, 0);
            assert_eq!(observed.stdin, b"acr-pass-xyz");
        }
        let encrypted_bundle = json!({
            "private_key_pem": key.encrypt(&mut UnwrapErr(getrandom::SysRng), "target-certificate-passphrase").unwrap().to_openssh(Default::default()).unwrap().as_str(),
            "certificate_openssh": certificate, "ca_key_sha256": ca.public_key().fingerprint(HashAlg::Sha256).to_string(),
            "passphrase": "target-certificate-passphrase"
        });
        unsafe { std::env::set_var("VEILWAY_SECRET__SSH_CERT_TARGET_E2E", encrypted_bundle.to_string()); }
        let (status, updated) = admin_request(&fx.app, "PUT", "/api/v1/workspaces/ops/ssh-targets/certificate-target/connection", json!({
            "host_key_sha256": network.target_pin, "connection_route": network.route, "credential_ref": "ssh-cert-target-e2e"
        })).await;
        assert_eq!(status, 200);
        assert_eq!(updated["authentication"], "certificate", "material rotation must not downgrade authentication");
        let (error, result) = call_tool(&fx.app, &fx.session_token, "deploy.image.pull", json!({
            "target": "certificate-target", "image": "registry.cn-hangzhou.aliyuncs.com/alg/infer:v1"
        })).await;
        assert!(!error, "{result}");
        assert!(!result.to_string().contains("target-certificate-passphrase"));
        assert!(!result.to_string().contains("PRIVATE KEY"));
        {
            let observed = network.observed.lock().unwrap();
            assert_eq!(observed.cert_auth_count, 2);
            assert_eq!(observed.key_auth_count, 0);
            assert_eq!(observed.auth_count, 0);
        }
        // Final target and jump have distinct certificate authorities/keys.
        let jump_ca = PrivateKey::random(&mut UnwrapErr(getrandom::SysRng), Algorithm::Ed25519).unwrap();
        let jump_key = PrivateKey::random(&mut UnwrapErr(getrandom::SysRng), Algorithm::Ed25519).unwrap();
        let mut builder = Builder::new_with_random_nonce(&mut UnwrapErr(getrandom::SysRng), jump_key.public_key().key_data().clone(), now - 60, now + 3600).unwrap();
        builder.cert_type(CertType::User).unwrap().valid_principal("deploy").unwrap();
        let jump_bundle = json!({
            "private_key_pem": jump_key.to_openssh(Default::default()).unwrap().as_str(),
            "certificate_openssh": builder.sign(&jump_ca).unwrap().to_openssh().unwrap(),
            "ca_key_sha256": jump_ca.public_key().fingerprint(HashAlg::Sha256).to_string()
        });
        unsafe { std::env::set_var("VEILWAY_SECRET__SSH_CERT_DEPLOY_JUMP_E2E", jump_bundle.to_string()); }
        let mut routed = routed_ssh::Network::route_to_with_certificate_authority(
            network.target.clone(), veilway_domain::ProxyProtocol::Socks5, jump_ca.public_key().clone()
        ).await;
        routed.route.jump_hosts[0].credential_ref = "ssh-cert-deploy-jump-e2e".into();
        let mut bad_jump = routed.route.clone();
        bad_jump.jump_hosts[0].host_key_sha256 = network.target_pin.clone();
        assert_eq!(admin_request(&fx.app, "PUT", "/api/v1/workspaces/ops/ssh-targets/certificate-target/connection", json!({
            "host_key_sha256": network.target_pin, "connection_route": bad_jump
        })).await.0, 200);
        let (status, checked) = admin_request(&fx.app, "POST", "/api/v1/workspaces/ops/ssh-targets/certificate-target/check", json!({})).await;
        assert_eq!(status, 200);
        assert_eq!(checked["check_status"], "failed", "bad jump pin must fail the real connection check");
        assert!(call_tool(&fx.app, &fx.session_token, "deploy.image.pull", json!({"target": "certificate-target", "image": "registry.cn-hangzhou.aliyuncs.com/alg/infer:v1"})).await.0);
        assert_eq!(routed.jump_observed.lock().unwrap().cert_auth_count, 0, "jump pin must be checked before certificate authentication");
        assert_eq!(admin_request(&fx.app, "PUT", "/api/v1/workspaces/ops/ssh-targets/certificate-target/connection", json!({
            "host_key_sha256": network.target_pin, "connection_route": routed.route
        })).await.0, 200);
        // A route change pauses access. Perform the actual login check and
        // explicit administrator restore before invoking the existing grant.
        let (status, checked) = admin_request(&fx.app, "POST", "/api/v1/workspaces/ops/ssh-targets/certificate-target/check", json!({})).await;
        assert_eq!(status, 200);
        assert_eq!(checked["check_status"], "passed", "{checked}");
        assert_eq!(admin_request(&fx.app, "POST", "/api/v1/workspaces/ops/ssh-targets/certificate-target/restore-access", json!({"expected_version":checked["version"]})).await.0,200);
        let (error, result) = call_tool(&fx.app, &fx.session_token, "deploy.image.pull", json!({"target": "certificate-target", "image": "registry.cn-hangzhou.aliyuncs.com/alg/infer:v1"})).await;
        assert!(!error, "{result}");
        assert_eq!(result["status"], "pulled");
        assert_eq!(routed.jump_observed.lock().unwrap().cert_auth_count, 2, "one login check and one tool invocation");
        assert_eq!(admin_request(&fx.app, "PUT", "/api/v1/workspaces/ops/ssh-targets/certificate-target/connection", json!({
            "host_key_sha256": ca.public_key().fingerprint(HashAlg::Sha256).to_string(), "connection_route": routed.route
        })).await.0, 200);
        let (status, checked) = admin_request(&fx.app, "POST", "/api/v1/workspaces/ops/ssh-targets/certificate-target/check", json!({})).await;
        assert_eq!(status, 200);
        assert_eq!(checked["check_status"], "failed", "bad target pin must fail before target authentication");
        assert!(call_tool(&fx.app, &fx.session_token, "deploy.image.pull", json!({"target": "certificate-target", "image": "registry.cn-hangzhou.aliyuncs.com/alg/infer:v1"})).await.0);
        let jump_observed = routed.jump_observed.lock().unwrap();
        assert_eq!(jump_observed.cert_auth_count, 3, "valid check, invocation, then failed target-pin check");
        assert_eq!(jump_observed.key_auth_count, 0);
        assert_eq!(jump_observed.auth_count, 0);
        let observed = network.observed.lock().unwrap();
        assert_eq!(observed.cert_auth_count, 4, "three invocations and one successful check; failed target pin never authenticates");
        assert_eq!(observed.key_auth_count, 0);
        assert_eq!(observed.auth_count, 0);
    }).await.expect("certificate target Agent test timed out");
}

#[tokio::test]
async fn agent_rejects_invalid_certificates_without_authentication_fallback() {
    tokio::time::timeout(std::time::Duration::from_secs(20), async {
        use russh::keys::{Algorithm, HashAlg, PrivateKey, ssh_key::certificate::{Builder, CertType}};
        let ca = PrivateKey::random(&mut UnwrapErr(getrandom::SysRng), Algorithm::Ed25519).unwrap();
        let other_ca = PrivateKey::random(&mut UnwrapErr(getrandom::SysRng), Algorithm::Ed25519).unwrap();
        let key = PrivateKey::random(&mut UnwrapErr(getrandom::SysRng), Algorithm::Ed25519).unwrap();
        let other_key = PrivateKey::random(&mut UnwrapErr(getrandom::SysRng), Algorithm::Ed25519).unwrap();
        let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs();
        let cert = |issuer: &PrivateKey, subject: &PrivateKey, principal: &str, kind: CertType, after, before| {
            let mut builder = Builder::new_with_random_nonce(&mut UnwrapErr(getrandom::SysRng), subject.public_key().key_data().clone(), after, before).unwrap();
            builder.cert_type(kind).unwrap().valid_principal(principal).unwrap();
            builder.sign(issuer).unwrap().to_openssh().unwrap()
        };
        let valid = cert(&ca, &key, "deploy", CertType::User, now - 60, now + 3600);
        let mut tampered = russh::keys::Certificate::from_openssh(&valid).unwrap().to_bytes().unwrap();
        *tampered.last_mut().unwrap() ^= 1;
        let tampered = russh::keys::Certificate::from_bytes(&tampered).unwrap().to_openssh().unwrap();
        let bundle = json!({"private_key_pem": key.to_openssh(Default::default()).unwrap().as_str(), "certificate_openssh": valid, "ca_key_sha256": ca.public_key().fingerprint(HashAlg::Sha256).to_string()});
        let network = routed_ssh::Network::start_with_certificate_authority(ca.public_key().clone()).await;
        let executor = Arc::new(veilway_ssh::RusshExecutor::new());
        let fx = fixture_with_runner(Some(Arc::new(ssh_adapter::RusshRunnerAdapter::new(executor)))).await;
        assert_eq!(admin_request(&fx.app, "POST", "/api/v1/workspaces/ops/ssh-targets", json!({
            "name": "negative-cert", "host": network.target.host, "port": network.target.port, "user": "deploy",
            "authentication": "certificate", "credential_ref": "ssh-cert-negative", "host_key_sha256": network.target_pin,
            "image_repo_allowlist": ["registry.cn-hangzhou.aliyuncs.com/alg"]
        })).await.0, 201);
        let cases = [
            ("tampered signature", "certificate_openssh", json!(tampered)),
            ("expired", "certificate_openssh", json!(cert(&ca, &key, "deploy", CertType::User, now - 120, now - 60))),
            ("future", "certificate_openssh", json!(cert(&ca, &key, "deploy", CertType::User, now + 3600, now + 7200))),
            ("wrong principal", "certificate_openssh", json!(cert(&ca, &key, "root", CertType::User, now - 60, now + 3600))),
            ("host certificate", "certificate_openssh", json!(cert(&ca, &key, "deploy", CertType::Host, now - 60, now + 3600))),
            ("wrong CA", "certificate_openssh", json!(cert(&other_ca, &key, "deploy", CertType::User, now - 60, now + 3600))),
            ("key mismatch", "certificate_openssh", json!(cert(&ca, &other_key, "deploy", CertType::User, now - 60, now + 3600))),
            ("malformed cert", "certificate_openssh", json!("not-a-certificate")),
            ("invalid CA pin", "ca_key_sha256", json!("SHA256:invalid")),
            ("wrong CA pin", "ca_key_sha256", json!(other_ca.public_key().fingerprint(HashAlg::Sha256).to_string())),
            ("unknown field", "command", json!("forbidden")),
            ("ignored passphrase", "passphrase", json!("cert-phrase-must-not-be-ignored")),
        ];
        for (label, field, value) in cases {
            let mut material = bundle.clone(); material[field] = value;
            let reference = "ssh-cert-negative";
            unsafe { std::env::set_var("VEILWAY_SECRET__SSH_CERT_NEGATIVE", material.to_string()); }
            assert_eq!(admin_request(&fx.app, "PUT", "/api/v1/workspaces/ops/ssh-targets/negative-cert/connection", json!({
                "host_key_sha256": network.target_pin, "credential_ref": reference
            })).await.0, 200);
            let (error, result) = call_tool(&fx.app, &fx.session_token, "deploy.image.pull", json!({
                "target": "negative-cert", "image": "registry.cn-hangzhou.aliyuncs.com/alg/infer:v1"
            })).await;
            assert!(error, "accepted {label}: {result}");
            assert!(!result.to_string().contains("PRIVATE KEY"));
            assert!(!result.to_string().contains("cert-phrase-must-not-be-ignored"));
            let observed = network.observed.lock().unwrap();
            assert_eq!(observed.auth_count, 0, "{label} fell back to password");
            assert_eq!(observed.key_auth_count, 0, "{label} fell back to raw key");
            assert_eq!(observed.cert_auth_count, 0, "{label} reached upstream authentication");
        }
        // A certificate trusted locally but not by the upstream CA must also
        // fail; the gateway cannot replace the server's issuer authorization.
        let foreign = json!({"private_key_pem": key.to_openssh(Default::default()).unwrap().as_str(), "certificate_openssh": cert(&other_ca, &key, "deploy", CertType::User, now - 60, now + 3600), "ca_key_sha256": other_ca.public_key().fingerprint(HashAlg::Sha256).to_string()});
        unsafe { std::env::set_var("VEILWAY_SECRET__SSH_CERT_NEGATIVE", foreign.to_string()); }
        assert_eq!(admin_request(&fx.app, "PUT", "/api/v1/workspaces/ops/ssh-targets/negative-cert/connection", json!({
            "host_key_sha256": network.target_pin, "credential_ref": "ssh-cert-negative"
        })).await.0, 200);
        assert!(call_tool(&fx.app, &fx.session_token, "deploy.image.pull", json!({"target": "negative-cert", "image": "registry.cn-hangzhou.aliyuncs.com/alg/infer:v1"})).await.0);
        assert_eq!(network.observed.lock().unwrap().cert_auth_count, 1);
        // Local trust must not strip critical options or bypass an upstream
        // server which rejects an unrecognized certificate restriction.
        let mut builder = Builder::new_with_random_nonce(&mut UnwrapErr(getrandom::SysRng), key.public_key().key_data().clone(), now - 60, now + 3600).unwrap();
        builder.cert_type(CertType::User).unwrap().valid_principal("deploy").unwrap().critical_option("unknown-policy@veilway.test", "deny").unwrap();
        let mut restricted = bundle.clone();
        restricted["certificate_openssh"] = json!(builder.sign(&ca).unwrap().to_openssh().unwrap());
        unsafe { std::env::set_var("VEILWAY_SECRET__SSH_CERT_NEGATIVE", restricted.to_string()); }
        assert_eq!(admin_request(&fx.app, "PUT", "/api/v1/workspaces/ops/ssh-targets/negative-cert/connection", json!({
            "host_key_sha256": network.target_pin, "credential_ref": "ssh-cert-negative"
        })).await.0, 200);
        assert!(call_tool(&fx.app, &fx.session_token, "deploy.image.pull", json!({"target": "negative-cert", "image": "registry.cn-hangzhou.aliyuncs.com/alg/infer:v1"})).await.0);
        let observed = network.observed.lock().unwrap();
        assert_eq!(observed.cert_auth_count, 2);
        assert_eq!(observed.key_auth_count, 0);
        assert_eq!(observed.auth_count, 0);
        assert!(observed.command.is_empty());
    }).await.expect("invalid certificate Agent test timed out");
}
