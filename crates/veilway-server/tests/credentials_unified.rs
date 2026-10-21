//! Unified end-to-end integration tests for Workspace Credentials, Agent MCP enrollment,
//! and protocol execution resolution.

#[path = "../../veilway-transport/tests/support/agent_identity.rs"]
mod agent_identity;

use async_trait::async_trait;
use serde_json::{Value, json};
use std::sync::Arc;
use std::sync::Mutex;
use time::OffsetDateTime;
use tower::ServiceExt;
use veilway_domain::*;
use veilway_persistence::DatabaseStore;
use veilway_transport::AppState;

const ADMIN_TOKEN: &str = "test-admin";

#[derive(Default)]
struct CapturingRunner {
    calls: Mutex<Vec<(String, String, String)>>, // (image, ssh_secret, acr_secret)
}

#[async_trait]
impl veilway_mcp::SshRunner for CapturingRunner {
    async fn exec_command(
        &self,
        target: &SshTarget,
        secret: &str,
        command: &str,
        timeout_seconds: u32,
    ) -> Result<Value, DomainError> {
        veilway_ssh::RusshExecutor::new()
            .run_command(target, secret, command, timeout_seconds)
            .await
    }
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
        Ok(json!({
            "step": "pull",
            "exit_ok": true,
            "stdout_tail": format!("Status: Image is up to date for {}", image),
        }))
    }
}

struct Fixture {
    app: axum::Router,
    store: Arc<DatabaseStore>,
    session_token: String,
    ws_id: WorkspaceId,
    runner: Arc<CapturingRunner>,
    pool: sqlx::Pool<sqlx::Any>,
}

async fn fixture() -> Fixture {
    let pool = veilway_persistence::connect_and_migrate("sqlite::memory:")
        .await
        .unwrap();
    let store = Arc::new(DatabaseStore::with_master_key(
        pool.clone(),
        veilway_persistence::MasterKey::from_bytes([42; 32]),
    ));

    // Seed contracts
    for contract in veilway_mcp::credentials::credential_contracts() {
        store.upsert_tool_contract(&contract).await.unwrap();
    }
    for contract in veilway_mcp::applications::application_contracts() {
        store.upsert_tool_contract(&contract).await.unwrap();
    }

    // deploy.image.pull contract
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

    // Workspace + agent
    let ws = Workspace {
        id: WorkspaceId::new(),
        slug: "ops".into(),
        display_name: "Ops Workspace".into(),
        created_at: OffsetDateTime::now_utc(),
    };
    store.create_workspace(&ws).await.unwrap();

    let agent = Agent {
        id: AgentId::new(),
        workspace_id: ws.id,
        name: "DevAgent".into(),
        created_at: OffsetDateTime::now_utc(),
    };
    store.create_agent(&agent).await.unwrap();

    // ACR credential named "default"
    store
        .create_acr_credential(&AcrCredential {
            id: ConnectorId::new(),
            workspace_id: ws.id,
            name: "default".into(),
            registry: "registry.example.com".into(),
            credential_ref: "acr-secret-ref".into(),
            created_at: OffsetDateTime::now_utc(),
        })
        .await
        .unwrap();

    // Capability granting credentials.* and deploy.*
    store
        .create_capability(&Capability {
            revoked_at: None,
            id: CapabilityId::new(),
            workspace_id: ws.id,
            agent_id: None,
            tool_patterns: vec!["credentials.*".into(), "deploy.*".into()],
            resource_constraints: Default::default(),
            rate_limit_per_minute: None,
            approval_required: vec![],
            expires_at: OffsetDateTime::now_utc() + time::Duration::minutes(30),
            created_at: OffsetDateTime::now_utc(),
        })
        .await
        .unwrap();

    // Set fallback env secret for ACR
    unsafe {
        std::env::set_var("VEILWAY_SECRET__ACR_SECRET_REF", "acr-user:acr-pass-xyz");
    }

    let runner = Arc::new(CapturingRunner::default());
    let provider = Arc::new(
        veilway_credential::CompositeCredentialProvider::new().with_vault_resolver(store.clone()),
    );

    let authorizer: Arc<dyn veilway_policy::Authorize> =
        Arc::new(veilway_policy::CapabilityAuthorizer::new(store.clone()));
    let catalog = Arc::new(veilway_mcp::StoreToolCatalog::new(
        store.clone(),
        store.clone(),
    ));

    let core_executor = Arc::new(
        veilway_mcp::FixedActionExecutor::new(provider.clone())
            .with_deploy(store.clone())
            .with_ssh_runner(runner.clone()),
    );
    let app_executor = Arc::new(veilway_mcp::applications::ApplicationExecutor::new(
        core_executor,
        store.clone(),
        provider.clone(),
        runner.clone(),
    ));
    let cred_executor = Arc::new(veilway_mcp::credentials::CredentialExecutor::new(
        app_executor,
        store.clone(),
    ));
    let audit: Arc<dyn veilway_domain::AuditSink> = store.clone();
    let gateway = Arc::new(veilway_mcp::McpGateway::new(
        catalog,
        authorizer.clone(),
        cred_executor,
        audit.clone(),
    ));

    let state = AppState {
        agent_auth: agent_identity::agent_auth("https://gateway.test", 30),
        store: store.clone(),
        gateway,
        authorizer,
        audit,
        proxy: Arc::new(veilway_proxy::ProxyService::new()),
        proxy_credential: provider.clone(),
        plugins: Arc::new(veilway_plugin::PluginRegistry::new(Arc::new(
            veilway_plugin::MockPluginHost::new(),
        ))),
        plugin_packages: None,
        plugin_catalog: None,
        admin_auth: veilway_transport::admin_auth::AdminAuth::bootstrap(ADMIN_TOKEN),
    };

    let app = agent_identity::test_router(state);
    let session_token = agent_identity::issue_session(
        &app,
        ADMIN_TOKEN,
        "ops",
        "DevAgent",
        None,
        &[SessionScope::McpAccess],
        30,
    )
    .await;

    Fixture {
        app,
        store,
        session_token,
        ws_id: ws.id,
        runner,
        pool,
    }
}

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
    let content = v["result"]["content"][0]["text"]
        .as_str()
        .unwrap_or("")
        .to_string();
    let is_error = v["result"]["isError"].as_bool().unwrap_or(false);
    let parsed: Value = serde_json::from_str(&content).unwrap_or(json!({"raw": content}));
    (is_error, parsed)
}

async fn list_tools(app: &axum::Router, token: &str) -> Value {
    let body = json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "tools/list",
        "params": {}
    });
    let resp = agent_identity::request(app, "POST", "/mcp", Some(token), body).await;
    let bytes = axum::body::to_bytes(resp.into_body(), 1 << 22)
        .await
        .unwrap();
    serde_json::from_slice(&bytes).unwrap()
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
        serde_json::from_slice(&bytes).unwrap_or(json!({"raw": String::from_utf8_lossy(&bytes)})),
    )
}

async fn pair_console_device(app: &axum::Router, ids: &[&str]) -> (String, String) {
    let (status,start)=device_request(app,"/api/v1/device-enrollments",json!({"workspace":"ops","device_name":"SSH test device","client_name":"codex","registration_id":uuid::Uuid::new_v4().to_string(),"public_key_jwk":agent_identity::public_jwk()}),None).await;
    assert_eq!(status, 201);
    let (_, preview) = admin_request(
        app,
        "POST",
        "/api/v1/device-enrollments/lookup",
        json!({"user_code":start["user_code"]}),
    )
    .await;
    let (status, _) = admin_request(
        app,
        "POST",
        &format!(
            "/api/v1/device-enrollments/{}/approve",
            start["enrollment_id"].as_str().unwrap()
        ),
        json!({"expected_version":preview["version"],"application_ids":ids}),
    )
    .await;
    assert_eq!(status, 200);
    let (_, enrolled) = device_request(
        app,
        "/api/v1/device-enrollments/token",
        json!({"enrollment_id":start["enrollment_id"]}),
        start["device_code"].as_str(),
    )
    .await;
    let id = enrolled["installation"]["id"].as_str().unwrap().to_owned();
    let (status, session) = device_request(
        app,
        "/api/v1/auth/token",
        json!({"installation_id":id,"client_type":"codex"}),
        None,
    )
    .await;
    assert_eq!(status, 201);
    (id, session["session_token"].as_str().unwrap().to_owned())
}

#[tokio::test]
async fn credentials_unified_end_to_end_flow() {
    let fx = fixture().await;

    // 1. Tool listing exposes credentials.list and credentials.create, but NEVER any reveal/get_secret!
    let tools_res = list_tools(&fx.app, &fx.session_token).await;
    let tool_names: Vec<String> = tools_res["result"]["tools"]
        .as_array()
        .unwrap()
        .iter()
        .map(|t| t["name"].as_str().unwrap().to_string())
        .collect();
    assert!(tool_names.contains(&"credentials.list".to_string()));
    assert!(tool_names.contains(&"credentials.create".to_string()));
    assert!(
        !tool_names
            .iter()
            .any(|n| n.contains("reveal") || n.contains("secret")),
        "Agent tool catalogue must NEVER include reveal or get_secret!"
    );

    // 2. Agent calls credentials.list -> initially empty
    let (is_err, list_res) =
        call_tool(&fx.app, &fx.session_token, "credentials.list", json!({})).await;
    assert!(!is_err);
    assert_eq!(list_res["credentials"].as_array().unwrap().len(), 0);

    // 3. Agent blindly enrolls a new Keypair credential via credentials.create
    let private_key_pem = "-----BEGIN OPENSSH PRIVATE KEY-----\nsecret-key-material\n-----END OPENSSH PRIVATE KEY-----";
    let (is_err, create_res) = call_tool(
        &fx.app,
        &fx.session_token,
        "credentials.create",
        json!({
            "name": "cluster-ssh-key",
            "kind": "keypair",
            "description": "Shared cluster SSH key",
            "data": {
                "private_key": private_key_pem,
                "public_key": "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5..."
            }
        }),
    )
    .await;
    assert!(!is_err, "credentials.create failed: {create_res}");
    let cred_ref = create_res["credential_id"].as_str().unwrap().to_string();
    assert!(
        cred_ref.starts_with("cred_"),
        "credential_id must start with cred_ prefix"
    );
    assert_eq!(create_res["name"], "cluster-ssh-key");
    assert_eq!(create_res["kind"], "keypair");
    assert!(create_res.get("private_key").is_none());

    // 4. Agent calls credentials.list again -> sees metadata, no secret bytes
    let (is_err, list_res2) =
        call_tool(&fx.app, &fx.session_token, "credentials.list", json!({})).await;
    assert!(!is_err);
    let creds = list_res2["credentials"].as_array().unwrap();
    assert_eq!(creds.len(), 1);
    assert_eq!(creds[0]["name"], "cluster-ssh-key");
    assert_eq!(creds[0]["kind"], "keypair");
    assert_eq!(creds[0]["description"], "Shared cluster SSH key");
    assert!(creds[0].get("private_key").is_none());

    // 5. Agent attempts to create duplicate credential name -> 409 Conflict rejection
    let (is_err, dup_err) = call_tool(
        &fx.app,
        &fx.session_token,
        "credentials.create",
        json!({
            "name": "cluster-ssh-key",
            "kind": "password",
            "data": { "password": "other-secret" }
        }),
    )
    .await;
    assert!(is_err);
    let err_str = dup_err.to_string();
    assert!(
        err_str.contains("CONFLICT") || err_str.contains("already exists"),
        "duplicate creation must fail with CONFLICT: {dup_err}"
    );

    // 6. Admin binds an SSH target using this credential_ref
    let (status, target) = admin_request(
        &fx.app,
        "POST",
        "/api/v1/workspaces/ops/ssh-targets",
        json!({
            "name": "prod-node-1",
            "host": "10.0.0.10",
            "port": 22,
            "user": "ubuntu",
            "credential_ref": cred_ref,
            "authentication": "private_key",
            "host_key_sha256": format!("SHA256:{}", "B".repeat(43)),
            "connection_route": {"proxy": null, "jump_hosts": []},
            "image_repo_allowlist": ["registry.example.com/app/infer"]
        }),
    )
    .await;
    assert_eq!(status, 201, "SSH target creation failed: {target}");

    // 7. Agent triggers deploy.image.pull on that target
    // Protocol resolution: CompositeCredentialProvider resolves cred_ -> decrypts -> passes to runner
    let (is_err, pull_res) = call_tool(
        &fx.app,
        &fx.session_token,
        "deploy.image.pull",
        json!({
            "target": "prod-node-1",
            "image": "registry.example.com/app/infer:v1"
        }),
    )
    .await;
    assert!(!is_err, "deploy.image.pull failed: {pull_res}");
    assert_eq!(pull_res["step"], "pull");
    assert_eq!(pull_res["status"], "pulled");

    // Verify CapturingRunner received the exact decrypted private key inside trust domain!
    {
        let calls = fx.runner.calls.lock().unwrap();
        assert_eq!(calls.len(), 1);
        assert_eq!(calls[0].0, "registry.example.com/app/infer:v1");
        assert_eq!(
            calls[0].1, private_key_pem,
            "runner must receive decrypted private key"
        );
        assert_eq!(calls[0].2, "acr-user:acr-pass-xyz");
    }

    // 8. Admin reveals secret via REST API and verifies audit event
    let cred_uuid = cred_ref.trim_start_matches("cred_");
    let (status, revealed) = admin_request(
        &fx.app,
        "POST",
        &format!("/api/v1/workspaces/ops/credentials/{cred_uuid}/reveal"),
        json!({}),
    )
    .await;
    assert_eq!(status, 200);
    assert_eq!(revealed["type"], "keypair");
    assert_eq!(revealed["private_key"], private_key_pem);

    let audit_events = fx
        .store
        .list_admin_auth_events(None, None, 10)
        .await
        .unwrap();
    assert!(
        audit_events
            .iter()
            .any(|e| e.action == "credential.reveal" && e.outcome == "success"),
        "audit log must contain credential.reveal event"
    );

    // 9. Deleting the credential while referenced by SSH target is rejected with 409 Conflict
    let (status, del_err) = admin_request(
        &fx.app,
        "DELETE",
        &format!("/api/v1/workspaces/ops/credentials/{cred_uuid}"),
        json!({}),
    )
    .await;
    assert_eq!(
        status, 409,
        "deleting referenced credential must be 409: {del_err}"
    );

    // 10. Delete the SSH target, then delete credential succeeds
    fx.store
        .delete_ssh_target(fx.ws_id, "prod-node-1")
        .await
        .unwrap();
    let (status, _) = admin_request(
        &fx.app,
        "DELETE",
        &format!("/api/v1/workspaces/ops/credentials/{cred_uuid}"),
        json!({}),
    )
    .await;
    assert_eq!(status, 204);
}

#[tokio::test]
async fn admin_crud_rotates_material_and_summaries_never_contain_secrets() {
    let fx = fixture().await;
    let base = "/api/v1/workspaces/ops/credentials";
    for (kind, data) in [
        (
            "password",
            json!({"password":"password-canary","username":"db-user"}),
        ),
        (
            "keypair",
            json!({"private_key":"private-key-canary","passphrase":"passphrase-canary"}),
        ),
        ("token", json!({"secret":"token-canary"})),
        (
            "certificate",
            json!({"client_cert":"client-cert-canary","private_key":"cert-key-canary","ca_cert":"ca-canary"}),
        ),
    ] {
        let (status, summary) = admin_request(
            &fx.app,
            "POST",
            base,
            json!({"name":kind,"kind":kind,"data":data}),
        )
        .await;
        assert_eq!(status, 201);
        let id = summary["id"].as_str().unwrap();
        let path = format!("{base}/{id}");
        let (status, listed) = admin_request(&fx.app, "GET", base, json!({})).await;
        assert_eq!(status, 200);
        assert!(!listed.to_string().contains("canary"));
        let (status, details) = admin_request(&fx.app, "GET", &path, json!({})).await;
        assert_eq!(status, 200);
        assert!(!details.to_string().contains("canary"));
        let (status, updated) = admin_request(
            &fx.app,
            "PUT",
            &path,
            json!({"name":format!("renamed-{kind}"),"description":"Updated"}),
        )
        .await;
        assert_eq!(status, 200);
        assert_eq!(updated["id"], summary["id"]);
        assert_eq!(updated["created_by"], summary["created_by"]);
        let (status, revealed) =
            admin_request(&fx.app, "POST", &format!("{path}/reveal"), json!({})).await;
        assert_eq!(status, 200);
        assert_eq!(revealed["type"], kind);
        for (key, value) in data.as_object().unwrap() {
            assert_eq!(&revealed[key], value);
        }
        let (status, _) = admin_request(&fx.app, "DELETE", &path, json!({})).await;
        assert_eq!(status, 204);
        assert_eq!(admin_request(&fx.app, "GET", &path, json!({})).await.0, 404);
    }
    let events = fx
        .store
        .list_admin_auth_events(None, None, 100)
        .await
        .unwrap();
    assert_eq!(
        events
            .iter()
            .filter(|e| e.action == "credential.reveal")
            .count(),
        4
    );
    assert!(!serde_json::to_string(&events).unwrap().contains("canary"));
}

#[tokio::test]
async fn credentials_enforce_workspace_capability_and_admin_boundaries() {
    let fx = fixture().await;
    let (status, created) = admin_request(
        &fx.app,
        "POST",
        "/api/v1/workspaces/ops/credentials",
        json!({"name":"local","kind":"token","data":{"secret":"stored-secret-canary"}}),
    )
    .await;
    assert_eq!(status, 201);
    let id = created["id"].as_str().unwrap();
    assert_eq!(
        admin_request(
            &fx.app,
            "POST",
            "/api/v1/workspaces",
            json!({"slug":"other","display_name":"Other"})
        )
        .await
        .0,
        201
    );
    for (method, suffix, body) in [
        ("GET", "", json!({})),
        ("POST", "/reveal", json!({})),
        ("PUT", "", json!({"name":"stolen"})),
        ("DELETE", "", json!({})),
    ] {
        let (status, response) = admin_request(
            &fx.app,
            method,
            &format!("/api/v1/workspaces/other/credentials/{id}{suffix}"),
            body,
        )
        .await;
        assert_eq!(status, 404);
        assert!(!response.to_string().contains("stored-secret-canary"));
    }
    let response = agent_identity::request(
        &fx.app,
        "POST",
        &format!("/api/v1/workspaces/ops/credentials/{id}/reveal"),
        Some(&fx.session_token),
        json!({}),
    )
    .await;
    assert_eq!(response.status(), 401);
    for name in [
        "credentials.reveal",
        "credentials.get_secret",
        "credentials.delete",
        "credentials.update",
    ] {
        let (error, response) = call_tool(&fx.app, &fx.session_token, name, json!({"id":id})).await;
        assert!(error);
        assert!(!response.to_string().contains("stored-secret-canary"));
    }
    let (error, response) = call_tool(&fx.app,&fx.session_token,"credentials.create",json!({"name":"invalid","kind":"token","data":{"secret":"input-secret-canary","extra":"must-reject"}})).await;
    assert!(error);
    assert!(!response.to_string().contains("input-secret-canary"));
    let capabilities = fx.store.list_capabilities(fx.ws_id).await.unwrap();
    assert_eq!(
        admin_request(
            &fx.app,
            "POST",
            &format!(
                "/api/v1/workspaces/ops/capabilities/{}/revoke",
                capabilities[0].id
            ),
            json!({})
        )
        .await
        .0,
        204
    );
    let tools = list_tools(&fx.app, &fx.session_token).await;
    assert_eq!(tools["result"]["tools"].as_array().unwrap().len(), 0);
    assert!(
        call_tool(&fx.app, &fx.session_token, "credentials.list", json!({}))
            .await
            .0
    );
    assert!(
        call_tool(
            &fx.app,
            &fx.session_token,
            "credentials.create",
            json!({"name":"denied","kind":"token","data":{"secret":"new-canary"}})
        )
        .await
        .0
    );
    assert_eq!(fx.store.list_credentials(fx.ws_id).await.unwrap().len(), 1);
}

#[tokio::test]
async fn reveal_fails_closed_when_audit_storage_is_unavailable() {
    let fx = fixture().await;
    let (status, created) = admin_request(
        &fx.app,
        "POST",
        "/api/v1/workspaces/ops/credentials",
        json!({"name":"audited","kind":"token","data":{"secret":"audit-secret-canary"}}),
    )
    .await;
    assert_eq!(status, 201);
    sqlx::query("DROP TABLE admin_auth_events")
        .execute(&fx.pool)
        .await
        .unwrap();
    let (status, response) = admin_request(
        &fx.app,
        "POST",
        &format!(
            "/api/v1/workspaces/ops/credentials/{}/reveal",
            created["id"].as_str().unwrap()
        ),
        json!({}),
    )
    .await;
    assert_eq!(status, 500);
    assert!(!response.to_string().contains("audit-secret-canary"));
}

#[tokio::test]
async fn local_credential_http_executes_upstream_and_never_returns_credential_material() {
    use veilway_credential::{CredentialProvider, CredentialRef, OutboundRequest};
    let fx = fixture().await;
    let (status, created) = admin_request(
        &fx.app,
        "POST",
        "/api/v1/workspaces/ops/credentials",
        json!({"name":"http","kind":"token","data":{"secret":"http-secret-canary"}}),
    )
    .await;
    assert_eq!(status, 201);
    let provider = veilway_credential::CompositeCredentialProvider::new()
        .with_vault_resolver(fx.store.clone());
    let reference = CredentialRef::new(format!("cred_{}", created["id"].as_str().unwrap()));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let upstream = tokio::spawn(async move {
        axum::serve(
            listener,
            axum::Router::new().route(
                "/",
                axum::routing::get(|headers: axum::http::HeaderMap| async move {
                    assert_eq!(headers["authorization"], "Bearer http-secret-canary");
                    axum::Json(json!({"upstream":"called"}))
                }),
            ),
        )
        .await
        .unwrap();
    });
    let operation = |ws| OutboundRequest {
        workspace_id: ws,
        operation: "http".into(),
        target: format!("http://{address}/"),
        params: Default::default(),
    };
    assert!(
        provider
            .execute_with_credential(&reference, operation(None))
            .await
            .is_err()
    );
    assert!(
        provider
            .execute_with_credential(&reference, operation(Some(WorkspaceId::new())))
            .await
            .is_err()
    );
    let result = provider
        .execute_with_credential(&reference, operation(Some(fx.ws_id)))
        .await
        .unwrap();
    assert_eq!(result.status, 200);
    assert!(result.body.get("secret").is_none());
    assert!(!result.body.to_string().contains("http-secret-canary"));
    use base64::Engine;
    let body = base64::engine::general_purpose::STANDARD
        .decode(result.body["body_b64"].as_str().unwrap())
        .unwrap();
    assert_eq!(
        serde_json::from_slice::<Value>(&body).unwrap(),
        json!({"upstream":"called"})
    );
    upstream.abort();
}

#[tokio::test]
async fn local_credentials_preserve_protocol_material_and_rotation() {
    use veilway_credential::{CredentialProvider, CredentialRef, OutboundRequest};
    let fx = fixture().await;
    let provider = veilway_credential::CompositeCredentialProvider::new()
        .with_vault_resolver(fx.store.clone());
    for (kind, data, format, expected) in [
        ("password",json!({"username":"db-user","password":"password-canary"}),"ssh","password-canary".to_owned()),
        ("password",json!({"username":"db-user","password":"password-canary"}),"raw","db-user:password-canary".to_owned()),
        ("keypair",json!({"private_key":"private-key-canary","passphrase":"passphrase-canary"}),"ssh",json!({"private_key_pem":"private-key-canary","passphrase":"passphrase-canary"}).to_string()),
        ("certificate",json!({"client_cert":"client-cert-canary","private_key":"cert-key-canary","ca_cert":"ca-canary"}),"tls_ca","ca-canary".to_owned()),
        ("certificate",json!({"client_cert":"client-cert-canary","private_key":"cert-key-canary"}),"tls_identity",json!({"certificate_chain_pem":"client-cert-canary","private_key_pem":"cert-key-canary"}).to_string()),
    ] {
        let (status, created) = admin_request(&fx.app,"POST","/api/v1/workspaces/ops/credentials",json!({"name":format!("{kind}-{format}"),"kind":kind,"data":data})).await;
        assert_eq!(status, 201);
        let id = created["id"].as_str().unwrap();
        let reference = CredentialRef::new(format!("cred_{id}"));
        let operation = || OutboundRequest { workspace_id:Some(fx.ws_id), operation:"resolve_secret".into(), target:String::new(), params: std::collections::BTreeMap::from([("credential_format".into(),format.into())]) };
        let result = provider.execute_with_credential(&reference,operation()).await.unwrap();
        assert_eq!(result.body["secret"],expected);
        if kind == "password" {
            assert_eq!(admin_request(&fx.app,"PUT",&format!("/api/v1/workspaces/ops/credentials/{id}"),json!({"data":{"password":"rotated-canary"}})).await.0,200);
            assert_eq!(provider.execute_with_credential(&reference,operation()).await.unwrap().body["secret"],"rotated-canary");
        }
    }
}

#[path = "support/routed_ssh.rs"]
#[allow(dead_code)]
mod routed_ssh;

#[tokio::test]
async fn ssh_console_saves_a_draft_and_detects_a_real_host_before_authorization() {
    let fx = fixture().await;
    let network = routed_ssh::Network::start().await;
    let (status, credential) = admin_request(
        &fx.app,
        "POST",
        "/api/v1/workspaces/ops/credentials",
        json!({"name":"console-password","kind":"password","data":{"password":"ssh-password-abc"}}),
    )
    .await;
    assert_eq!(status, 201);
    let reference = format!("cred_{}", credential["id"].as_str().unwrap());
    let (status, target) = admin_request(&fx.app, "POST", "/api/v1/workspaces/ops/ssh-targets", json!({"name":"console-host","host":network.target.host,"port":network.target.port,"user":"deploy","credential_ref":reference,"authentication":"password","host_key_sha256":""})).await;
    assert_eq!(
        status, 201,
        "a new console application can be saved without a host pin"
    );
    let id = target["id"].as_str().unwrap();
    assert_eq!(
        admin_request(
            &fx.app,
            "PUT",
            &format!("/api/v1/workspaces/ops/applications/{id}/policy"),
            json!({"enabled":true,"max_duration_seconds":30})
        )
        .await
        .0,
        409,
        "a draft cannot be enabled through the legacy policy API"
    );
    let (status, checked) = admin_request(
        &fx.app,
        "POST",
        "/api/v1/workspaces/ops/ssh-targets/console-host/check",
        json!({}),
    )
    .await;
    assert_eq!(status, 200);
    assert_eq!(checked["check_status"], "passed");
    assert_eq!(checked["phase"], "ready");
    assert_eq!(checked["fingerprint"], network.target_pin);
    assert!(!checked.to_string().contains("ssh-password-abc"));
    assert_eq!(network.observed.lock().unwrap().auth_count, 1);
    assert!(
        network.observed.lock().unwrap().command.is_empty(),
        "connection checks never execute a command"
    );
    assert_eq!(
        admin_request(
            &fx.app,
            "PUT",
            &format!("/api/v1/workspaces/ops/applications/{id}/policy"),
            json!({"enabled":true,"max_duration_seconds":30})
        )
        .await
        .0,
        204
    );
    let (_, token) = pair_console_device(&fx.app, &[id]).await;
    let token = token.as_str();
    let (failed, outcome) = call_tool(&fx.app, token, "applications.invoke", json!({"application_id":id,"operation":"ssh.exec","input":{"command":"printf ssh-console-live"}})).await;
    assert!(
        !failed,
        "an enrolled Agent can invoke its checked application"
    );
    assert_eq!(outcome["exit_code"], 0);
    assert!(!outcome.to_string().contains("ssh-password-abc"));
    assert_eq!(
        network.observed.lock().unwrap().command,
        "printf ssh-console-live"
    );
    assert_eq!(
        admin_request(
            &fx.app,
            "PUT",
            "/api/v1/workspaces/ops/ssh-targets/console-host",
            json!({"user":"other-account"})
        )
        .await
        .0,
        200
    );
    assert_eq!(
        admin_request(
            &fx.app,
            "PUT",
            &format!("/api/v1/workspaces/ops/applications/{id}/policy"),
            json!({"enabled":true,"max_duration_seconds":30})
        )
        .await
        .0,
        409,
        "a changed account cannot bypass review by enabling its policy"
    );
    let calls = network.observed.lock().unwrap().auth_count;
    assert!(call_tool(&fx.app, token, "applications.invoke", json!({"application_id":id,"operation":"ssh.exec","input":{"command":"printf must-not-run"}})).await.0);
    assert_eq!(
        network.observed.lock().unwrap().auth_count,
        calls,
        "review blocks execution before SSH authentication"
    );
    assert_eq!(
        admin_request(
            &fx.app,
            "PUT",
            "/api/v1/workspaces/ops/ssh-targets/console-host",
            json!({"user":"deploy"})
        )
        .await
        .0,
        200
    );
    let (_, checked) = admin_request(
        &fx.app,
        "POST",
        "/api/v1/workspaces/ops/ssh-targets/console-host/check",
        json!({}),
    )
    .await;
    assert_eq!(checked["phase"], "review");
    assert_eq!(checked["check_status"], "passed");
    assert!(call_tool(&fx.app, token, "applications.invoke", json!({"application_id":id,"operation":"ssh.exec","input":{"command":"printf still-paused"}})).await.0);
    assert_eq!(
        admin_request(
            &fx.app,
            "POST",
            "/api/v1/workspaces/ops/ssh-targets/console-host/restore-access",
            json!({"expected_version":checked["version"]})
        )
        .await
        .0,
        200
    );
    assert!(!call_tool(&fx.app, token, "applications.invoke", json!({"application_id":id,"operation":"ssh.exec","input":{"command":"printf restored"}})).await.0);
    assert_eq!(
        admin_request(
            &fx.app,
            "PUT",
            "/api/v1/workspaces/ops/ssh-targets/console-host",
            json!({"host_key_sha256":network.route.jump_hosts[0].host_key_sha256})
        )
        .await
        .0,
        200
    );
    let calls = network.observed.lock().unwrap().auth_count;
    let (_, rejected) = admin_request(
        &fx.app,
        "POST",
        "/api/v1/workspaces/ops/ssh-targets/console-host/check",
        json!({}),
    )
    .await;
    assert_eq!(rejected["check_status"], "failed");
    assert_eq!(
        network.observed.lock().unwrap().auth_count,
        calls,
        "an unexpected host never receives credentials"
    );
    let (_, trusted) = admin_request(
        &fx.app,
        "POST",
        "/api/v1/workspaces/ops/ssh-targets/console-host/check",
        json!({"replace_host_trust":true,"expected_version":rejected["version"]}),
    )
    .await;
    assert_eq!(trusted["fingerprint"], network.target_pin);
    assert_eq!(trusted["check_status"], "passed");
    assert_eq!(trusted["phase"], "review");
}

#[tokio::test]
async fn stored_credential_authenticates_a_real_ssh_connection() {
    use veilway_credential::{CredentialProvider, CredentialRef, OutboundRequest};
    let fx = fixture().await;
    let network = routed_ssh::Network::start().await;
    let (status, created) = admin_request(&fx.app,"POST","/api/v1/workspaces/ops/credentials",json!({"name":"ssh-wire","kind":"password","data":{"username":"deploy","password":"ssh-password-abc"}})).await;
    assert_eq!(status, 201);
    let reference = format!("cred_{}", created["id"].as_str().unwrap());
    let (status, _) = admin_request(&fx.app,"POST","/api/v1/workspaces/ops/ssh-targets",json!({"name":"ssh-wire","host":network.target.host,"port":network.target.port,"user":"deploy","credential_ref":reference,"authentication":"password","host_key_sha256":network.target_pin})).await;
    assert_eq!(status, 201);
    let target = fx
        .store
        .get_ssh_target(fx.ws_id, "ssh-wire")
        .await
        .unwrap()
        .unwrap();
    let provider = Arc::new(
        veilway_credential::CompositeCredentialProvider::new()
            .with_vault_resolver(fx.store.clone()),
    );
    let resolved = provider
        .execute_with_credential(
            &CredentialRef::new(&reference),
            OutboundRequest {
                workspace_id: Some(fx.ws_id),
                operation: "resolve_secret".into(),
                target: String::new(),
                params: std::collections::BTreeMap::from([(
                    "credential_format".into(),
                    "ssh".into(),
                )]),
            },
        )
        .await
        .unwrap();
    let result = veilway_ssh::RusshExecutor::new()
        .with_credential_provider(provider)
        .run_command(
            &target,
            resolved.body["secret"].as_str().unwrap(),
            "printf credential-integration",
            10,
        )
        .await
        .unwrap();
    assert_eq!(result["exit_code"], 0);
    assert!(!result.to_string().contains("ssh-password-abc"));
    assert_eq!(network.observed.lock().unwrap().auth_count, 1);
    assert_eq!(
        network.observed.lock().unwrap().command,
        "printf credential-integration"
    );
}

async fn device_request(
    app: &axum::Router,
    path: &str,
    body: Value,
    credential: Option<&str>,
) -> (u16, Value) {
    let mut nonce = None;
    for _ in 0..2 {
        let proof = agent_identity::proof(
            "POST",
            &format!("https://gateway.test{path}"),
            credential,
            nonce.as_deref(),
        );
        let mut req = axum::http::Request::builder()
            .method("POST")
            .uri(path)
            .header("host", "gateway.test")
            .header("content-type", "application/json")
            .header("DPoP", proof);
        if let Some(code) = credential {
            req = req.header("authorization", format!("DPoP {code}"));
        }
        let response = app
            .clone()
            .oneshot(req.body(axum::body::Body::from(body.to_string())).unwrap())
            .await
            .unwrap();
        let status = response.status().as_u16();
        nonce = response
            .headers()
            .get("dpop-nonce")
            .and_then(|v| v.to_str().ok())
            .map(str::to_owned);
        let bytes = axum::body::to_bytes(response.into_body(), 65536)
            .await
            .unwrap();
        let value = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
        if nonce.is_none() {
            return (status, value);
        }
    }
    panic!("device request exceeded nonce challenge limit");
}

#[tokio::test]
async fn a_new_device_requires_explicit_browser_approval_before_receiving_an_identity() {
    let f = fixture().await;
    let (status, request) = device_request(&f.app, "/api/v1/device-enrollments", json!({
        "workspace":"ops", "device_name":"Test computer", "client_name":"codex",
        "registration_id": uuid::Uuid::new_v4().to_string(), "public_key_jwk":agent_identity::public_jwk()
    }), None).await;
    assert_eq!(
        status, 201,
        "a device can request browser pairing: {request}"
    );
    assert!(
        request["verification_uri"]
            .as_str()
            .unwrap()
            .ends_with("/device")
    );
    let (status, pending) = device_request(
        &f.app,
        "/api/v1/device-enrollments/token",
        json!({
            "enrollment_id":request["enrollment_id"]
        }),
        request["device_code"].as_str(),
    )
    .await;
    assert_eq!(status, 200);
    assert_eq!(pending["status"], "pending");
    assert!(pending.get("installation").is_none());
    assert!(pending.get("session_token").is_none());
    let (status, devices) = admin_request(
        &f.app,
        "GET",
        "/api/v1/workspaces/ops/installations",
        Value::Null,
    )
    .await;
    assert_eq!(status, 200);
    assert_eq!(
        devices,
        json!([]),
        "pending requests are not registered devices"
    );
}

#[tokio::test]
async fn approved_device_executes_real_ssh_and_revocation_rejects_its_existing_token() {
    let f = fixture().await;
    let network = routed_ssh::Network::start().await;
    let (_, credential) = admin_request(
        &f.app,
        "POST",
        "/api/v1/workspaces/ops/credentials",
        json!({"name":"device-password","kind":"password","data":{"password":"ssh-password-abc"}}),
    )
    .await;
    let (status,target)=admin_request(&f.app,"POST","/api/v1/workspaces/ops/ssh-targets",json!({"name":"device-host","host":network.target.host,"port":network.target.port,"user":"deploy","credential_ref":format!("cred_{}",credential["id"].as_str().unwrap()),"authentication":"password","managed":true})).await;
    assert_eq!(status, 201);
    assert_eq!(
        admin_request(
            &f.app,
            "POST",
            "/api/v1/workspaces/ops/ssh-targets/device-host/check",
            json!({})
        )
        .await
        .1["phase"],
        "ready"
    );
    let id = target["id"].as_str().unwrap();
    assert_eq!(
        admin_request(
            &f.app,
            "PUT",
            &format!("/api/v1/workspaces/ops/applications/{id}/policy"),
            json!({"enabled":true,"max_duration_seconds":30})
        )
        .await
        .0,
        204
    );
    let (_,request)=device_request(&f.app,"/api/v1/device-enrollments",json!({"workspace":"ops","device_name":"Independent computer","client_name":"codex","registration_id":uuid::Uuid::new_v4().to_string(),"public_key_jwk":agent_identity::public_jwk()}),None).await;
    let (status, preview) = admin_request(
        &f.app,
        "POST",
        "/api/v1/device-enrollments/lookup",
        json!({"user_code":request["user_code"]}),
    )
    .await;
    assert_eq!(
        status, 200,
        "an authenticated administrator can inspect a pairing request"
    );
    assert_eq!(preview["status"], "pending");
    let (status, approved) = admin_request(
        &f.app,
        "POST",
        &format!(
            "/api/v1/device-enrollments/{}/approve",
            request["enrollment_id"].as_str().unwrap()
        ),
        json!({"expected_version":preview["version"],"application_ids":[id]}),
    )
    .await;
    assert_eq!(status, 200);
    assert_eq!(approved["status"], "approved");
    let (status, enrolled) = device_request(
        &f.app,
        "/api/v1/device-enrollments/token",
        json!({"enrollment_id":request["enrollment_id"]}),
        request["device_code"].as_str(),
    )
    .await;
    assert_eq!(status, 200);
    assert_eq!(enrolled["status"], "approved");
    let installation_id = enrolled["installation"]["id"].as_str().unwrap();
    assert!(enrolled.get("client_key").is_none());
    let (status, session) = device_request(
        &f.app,
        "/api/v1/auth/token",
        json!({"installation_id":installation_id,"client_type":"codex"}),
        None,
    )
    .await;
    assert_eq!(
        status, 201,
        "registered sender can obtain a short-lived token"
    );
    let token = session["session_token"].as_str().unwrap();
    let catalog = list_tools(&f.app, token).await;
    assert!(
        !catalog.to_string().contains("credentials.create"),
        "new devices cannot inherit unbound workspace-wide grants"
    );

    assert!(session["runtime_session_id"].is_string());
    let (failed,outcome)=call_tool(&f.app,token,"applications.invoke",json!({"application_id":id,"operation":"ssh.exec","input":{"command":"printf device-pairing-live"}})).await;
    assert!(
        !failed,
        "approved device can execute its checked SSH application"
    );
    assert_eq!(outcome["exit_code"], 0);
    assert_eq!(
        network.observed.lock().unwrap().command,
        "printf device-pairing-live"
    );
    assert!(!outcome.to_string().contains("ssh-password-abc"));
    let (_, history) = admin_request(
        &f.app,
        "GET",
        "/api/v1/workspaces/ops/audit-events",
        json!(null),
    )
    .await;
    let invocation = history["events"]
        .as_array()
        .unwrap()
        .iter()
        .find(|event| event["tool_name"] == "applications.invoke")
        .unwrap();
    let (status, content) = admin_request(
        &f.app,
        "GET",
        &format!(
            "/api/v1/workspaces/ops/audit-events/{}/content",
            invocation["id"].as_str().unwrap()
        ),
        json!(null),
    )
    .await;
    assert_eq!(status, 200);
    assert!(
        content["content"]["input"]["text"]
            .as_str()
            .unwrap()
            .contains("printf device-pairing-live")
    );
    let output: Value =
        serde_json::from_str(content["content"]["output"]["text"].as_str().unwrap()).unwrap();
    assert_eq!(output["exit_code"], 0);
    assert!(!content.to_string().contains("ssh-password-abc"));
    assert!(!history.to_string().contains("printf device-pairing-live"));
    let (_, revoked) = admin_request(
        &f.app,
        "POST",
        &format!("/api/v1/workspaces/ops/installations/{installation_id}/revoke"),
        json!({}),
    )
    .await;
    assert_eq!(revoked["status"], "revoked");
    let response=agent_identity::request(&f.app,"POST","/mcp",Some(token),json!({"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"test","version":"1"}}})).await;
    assert_eq!(
        response.status(),
        401,
        "revocation rejects an existing token immediately"
    );
    assert_eq!(
        device_request(
            &f.app,
            "/api/v1/auth/token",
            json!({"installation_id":installation_id,"client_type":"codex"}),
            None
        )
        .await
        .0,
        401
    );
}
