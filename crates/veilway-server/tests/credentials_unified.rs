//! Unified end-to-end integration tests for Workspace Credentials, Device MCP enrollment,
//! and protocol execution resolution.

#[path = "../../veilway-transport/tests/support/agent_identity.rs"]
mod agent_identity;

#[path = "support/routed_ssh.rs"]
#[allow(dead_code)]
mod routed_ssh;

use serde_json::{Value, json};
use std::collections::BTreeMap;
use std::sync::Arc;
use time::OffsetDateTime;
use tower::ServiceExt;
use veilway_domain::*;
use veilway_persistence::DatabaseStore;
use veilway_transport::AppState;

const ADMIN_SESSION: &str = agent_identity::ADMIN_SESSION_TOKEN;

struct Fixture {
    app: axum::Router,
    store: Arc<DatabaseStore>,
    admin_user_id: UserId,
    ws_id: WorkspaceId,
}

async fn fixture() -> Fixture {
    fixture_with_origins("https://gateway.test", false).await
}

async fn fixture_with_origins(origin: &str, loopback_development: bool) -> Fixture {
    let pool = veilway_persistence::connect_and_migrate("sqlite::memory:")
        .await
        .unwrap();
    let store = Arc::new(DatabaseStore::with_master_key(
        pool,
        veilway_persistence::MasterKey::from_bytes([42; 32]),
    ));

    for contract in veilway_mcp::applications::application_contracts() {
        store.upsert_tool_contract(&contract).await.unwrap();
    }

    let ws = Workspace {
        id: WorkspaceId::new(),
        slug: "ops".into(),
        display_name: "Ops Workspace".into(),
        created_at: OffsetDateTime::now_utc(),
    };
    store.create_workspace(&ws).await.unwrap();

    let provider = Arc::new(
        veilway_credential::CompositeCredentialProvider::new().with_vault_resolver(store.clone()),
    );

    let authorizer: Arc<dyn veilway_policy::Authorize> =
        Arc::new(veilway_policy::CapabilityAuthorizer::new(store.clone()));
    let catalog = Arc::new(veilway_mcp::StoreToolCatalog::new(
        store.clone(),
        store.clone(),
    ));
    let app_executor = Arc::new(veilway_mcp::applications::ApplicationExecutor::new(
        store.clone(),
    ));
    let audit: Arc<dyn veilway_domain::AuditSink> = store.clone();
    let gateway = Arc::new(veilway_mcp::McpGateway::new(
        catalog,
        authorizer.clone(),
        app_executor,
        audit.clone(),
    ));

    let user = agent_identity::seed_local_admin(&store).await;
    let admin_auth =
        veilway_transport::admin_auth::AdminAuth::local(origin, loopback_development).unwrap();
    let agent_origin = origin.replacen("http://", "https://", 1);
    let state = AppState {
        agent_auth: veilway_transport::agent_auth::AgentAuth::new(
            agent_identity::token_service(&agent_origin),
            agent_origin,
            30,
            veilway_domain::DpopReplayPolicy::default(),
        )
        .unwrap(),
        store: store.clone(),
        gateway,
        authorizer,
        audit,
        proxy_credential: provider,
        admin_auth,
        ssh_challenges: Default::default(),
        approval: veilway_transport::experimental_approval::ApprovalRuntime::lazy_in_memory(
            store.cloned_keyring(),
            Some(store.live_feed_hub()),
        ),
    };

    let app = agent_identity::test_router(state);

    Fixture {
        app,
        store,
        admin_user_id: user.id,
        ws_id: ws.id,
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
    let response = agent_identity::request(app, method, path, Some(ADMIN_SESSION), body).await;
    let status = response.status().as_u16();
    let bytes = axum::body::to_bytes(response.into_body(), 1 << 20)
        .await
        .unwrap();
    (
        status,
        serde_json::from_slice(&bytes).unwrap_or(json!({"raw": String::from_utf8_lossy(&bytes)})),
    )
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
        let (status, refused) =
            admin_request(&fx.app, "POST", &format!("{path}/reveal"), json!({})).await;
        assert_eq!(status, 404);
        assert!(!refused.to_string().contains("canary"));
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
        0
    );
    assert!(!serde_json::to_string(&events).unwrap().contains("canary"));
}

async fn enroll_device_token(fx: &Fixture) -> String {
    let (status, request) = device_request(
        &fx.app,
        "/api/v1/device-enrollments",
        json!({
            "user_id": fx.admin_user_id,
            "device_name": "Boundary Device",
            "client_name": "codex",
            "registration_id": uuid::Uuid::new_v4().to_string(),
            "public_key_jwk": agent_identity::public_jwk()
        }),
        None,
    )
    .await;
    assert_eq!(status, 201, "{request}");
    let (status, preview) = admin_request(
        &fx.app,
        "POST",
        "/api/v1/device-enrollments/lookup",
        json!({ "user_code": request["user_code"] }),
    )
    .await;
    assert_eq!(status, 200, "{preview}");
    let (status, _) = admin_request(
        &fx.app,
        "POST",
        &format!(
            "/api/v1/device-enrollments/{}/approve",
            request["enrollment_id"].as_str().unwrap()
        ),
        json!({ "expected_version": preview["version"] }),
    )
    .await;
    assert_eq!(status, 200);
    let (status, enrolled) = device_request(
        &fx.app,
        "/api/v1/device-enrollments/token",
        json!({ "enrollment_id": request["enrollment_id"] }),
        request["device_code"].as_str(),
    )
    .await;
    assert_eq!(status, 200, "{enrolled}");
    let (status, session) = device_request(
        &fx.app,
        "/api/v1/auth/token",
        json!({
            "installation_id": enrolled["installation"]["id"],
            "user_id": fx.admin_user_id,
            "client_type": "codex"
        }),
        None,
    )
    .await;
    assert_eq!(status, 201, "{session}");
    session["session_token"].as_str().unwrap().to_owned()
}

#[tokio::test]
async fn credentials_enforce_workspace_and_mcp_boundaries() {
    let fx = fixture().await;
    let session_token = enroll_device_token(&fx).await;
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
        "GET",
        "/api/v1/workspaces/ops/credentials",
        Some(&session_token),
        Value::Null,
    )
    .await;
    assert_eq!(response.status(), 401);
    for name in [
        "credentials.list",
        "credentials.create",
        "credentials.reveal",
        "credentials.get_secret",
        "credentials.delete",
        "credentials.update",
        "deploy.image.pull",
    ] {
        let (error, response) = call_tool(&fx.app, &session_token, name, json!({"id":id})).await;
        assert!(error, "retired or secret MCP tool {name} must fail");
        assert!(!response.to_string().contains("stored-secret-canary"));
    }
    assert_eq!(fx.store.list_credentials(fx.ws_id).await.unwrap().len(), 1);
}

#[tokio::test]
async fn local_credentials_enforce_workspace_scope_and_reject_retired_operations() {
    use veilway_credential::{CredentialProvider, CredentialRef, OutboundRequest};
    let fx = fixture().await;
    let (status, created) = admin_request(
        &fx.app,
        "POST",
        "/api/v1/workspaces/ops/credentials",
        json!({"name":"scoped-token","kind":"token","data":{"secret":"http-secret-canary"}}),
    )
    .await;
    assert_eq!(status, 201);
    let provider = veilway_credential::CompositeCredentialProvider::new()
        .with_vault_resolver(fx.store.clone());
    let reference = CredentialRef::new(format!("cred_{}", created["id"].as_str().unwrap()));
    let operation = |ws, op: &str| OutboundRequest {
        workspace_id: ws,
        operation: op.into(),
        target: String::new(),
        params: Default::default(),
    };
    let missing_ws = provider
        .execute_with_credential(&reference, operation(None, "resolve_secret"))
        .await
        .unwrap_err();
    assert_eq!(missing_ws.code, ErrorCode::CapabilityDenied);
    assert!(!missing_ws.to_string().contains("http-secret-canary"));

    let wrong_ws = provider
        .execute_with_credential(
            &reference,
            operation(Some(WorkspaceId::new()), "resolve_secret"),
        )
        .await
        .unwrap_err();
    assert_eq!(wrong_ws.code, ErrorCode::ResourceNotFound);
    assert!(!wrong_ws.to_string().contains("http-secret-canary"));

    let retired_http = provider
        .execute_with_credential(&reference, operation(Some(fx.ws_id), "http"))
        .await
        .unwrap_err();
    assert_eq!(retired_http.code, ErrorCode::CapabilityDenied);
    assert!(!retired_http.to_string().contains("http-secret-canary"));

    let bare_ref = provider
        .execute_with_credential(
            &CredentialRef::new("github"),
            operation(Some(fx.ws_id), "resolve_secret"),
        )
        .await
        .unwrap_err();
    assert_eq!(bare_ref.code, ErrorCode::ValidationFailed);

    let resolved = provider
        .execute_with_credential(&reference, operation(Some(fx.ws_id), "resolve_secret"))
        .await
        .unwrap();
    assert_eq!(resolved.status, 200);
    assert_eq!(resolved.body["secret"], "http-secret-canary");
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

#[tokio::test]
async fn native_ssh_tunnel_application_authenticates_stored_credential() {
    let f = fixture_with_origins("https://127.0.0.1:8088", true).await;
    let loopback_admin = |method: &str, path: &str, body: Value| {
        let app = f.app.clone();
        let method = method.to_owned();
        let path = path.to_owned();
        async move {
            let req = axum::http::Request::builder()
                .method(method.as_str())
                .uri(path)
                .header("host", "127.0.0.1:8088")
                .header("origin", "https://127.0.0.1:8088")
                .header("content-type", "application/json")
                .header("cookie", format!("__Host-veilway_admin={ADMIN_SESSION}"))
                .header(
                    "x-csrf-token",
                    agent_identity::admin_csrf_token(ADMIN_SESSION),
                )
                .body(axum::body::Body::from(body.to_string()))
                .unwrap();
            let resp = app.oneshot(req).await.unwrap();
            let status = resp.status().as_u16();
            let bytes = axum::body::to_bytes(resp.into_body(), 1 << 20)
                .await
                .unwrap();
            (
                status,
                serde_json::from_slice::<Value>(&bytes).unwrap_or(Value::Null),
            )
        }
    };
    let personal_slug = format!("ws-{}", f.admin_user_id);
    let network = routed_ssh::Network::start().await;
    let (status, created) = loopback_admin(
        "POST",
        &format!("/api/v1/workspaces/{personal_slug}/credentials"),
        json!({"name":"ssh-wire","kind":"password","data":{"username":"deploy","password":"ssh-password-abc"}}),
    )
    .await;
    assert_eq!(status, 201);
    let reference = format!("cred_{}", created["id"].as_str().unwrap());
    let (status, ssh_app) = loopback_admin(
        "POST",
        &format!("/api/v1/workspaces/{personal_slug}/applications"),
        json!({
            "name": "ssh-wire",
            "type_id": "ssh-tunnel",
            "config": {
                "host": network.target.host,
                "port": network.target.port,
                "user": "deploy",
                "authentication": "password",
                "host_key_sha256": network.target_pin
            },
            "credential_bindings": {
                "primary": reference
            },
            "policy": {
                "enabled": true,
                "max_duration_seconds": 30
            }
        }),
    )
    .await;
    assert_eq!(status, 201, "{ssh_app}");
    let app_id = ssh_app["id"].as_str().unwrap();
    let (status, checked) = loopback_admin(
        "POST",
        &format!("/api/v1/workspaces/{personal_slug}/applications/{app_id}/check"),
        json!({}),
    )
    .await;
    assert_eq!(status, 200, "{checked}");
    assert_eq!(checked["connection_state"]["state"], "connected");
    assert!(!checked.to_string().contains("ssh-password-abc"));
    assert_eq!(network.observed.lock().unwrap().auth_count, 1);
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
    let user_id = f.admin_user_id;
    let personal_slug = format!("ws-{user_id}");
    let (status, request) = device_request(&f.app, "/api/v1/device-enrollments", json!({
        "user_id": user_id, "device_name":"Test computer", "client_name":"codex",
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
        &format!("/api/v1/workspaces/{personal_slug}/installations"),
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
async fn approved_device_exposes_only_application_discovery_and_revocation_rejects_its_token() {
    let f = fixture().await;
    let user_id = f.admin_user_id;
    let personal_slug = format!("ws-{user_id}");
    let network = routed_ssh::Network::start().await;
    let (_, credential) = admin_request(
        &f.app,
        "POST",
        &format!("/api/v1/workspaces/{personal_slug}/credentials"),
        json!({"name":"device-password","kind":"password","data":{"password":"ssh-password-abc"}}),
    )
    .await;
    let personal_ws = f.store.get_workspace_by_slug(&personal_slug).await.unwrap();
    let target_id = ConnectorId::new();
    let now = OffsetDateTime::now_utc();
    f.store
        .create_application(
            &Application {
                id: target_id,
                workspace_id: personal_ws.id,
                name: "device-host".into(),
                type_id: "ssh".into(),
                config_schema_version: 1,
                config: json!({
                    "host": network.target.host,
                    "port": network.target.port,
                    "user": "deploy",
                    "authentication": "password",
                    "host_key_sha256": network.target_pin
                }),
                credential_bindings: BTreeMap::from([(
                    "primary".into(),
                    format!("cred_{}", credential["id"].as_str().unwrap()),
                )]),
                network_bindings: BTreeMap::new(),
                operations: vec!["ssh.exec".into()],
                policy: ApplicationPolicy {
                    enabled: true,
                    max_duration_seconds: 30,
                },
                config_version: 1,
                connection_state: ApplicationConnectionState::Connected {
                    checked_config_version: 1,
                    checked_at: now,
                    latency_ms: None,
                    message: None,
                },
                legacy_kind: Some("ssh".into()),
                owner_user_id: Some(user_id),
                created_by: Some(user_id),
                created_at: now,
                updated_at: now,
            },
            Some(user_id),
            None,
        )
        .await
        .unwrap();
    let id = target_id.to_string();
    let (_, request) = device_request(
        &f.app,
        "/api/v1/device-enrollments",
        json!({
            "user_id": user_id,
            "device_name": "Independent computer",
            "client_name": "codex",
            "registration_id": uuid::Uuid::new_v4().to_string(),
            "public_key_jwk": agent_identity::public_jwk()
        }),
        None,
    )
    .await;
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
        json!({"expected_version":preview["version"]}),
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
        json!({"installation_id":installation_id,"user_id":user_id,"client_type":"codex"}),
        None,
    )
    .await;
    assert_eq!(
        status, 201,
        "registered sender can obtain a short-lived token"
    );
    let token = session["session_token"].as_str().unwrap();
    let catalog = list_tools(&f.app, token).await;
    let mut tool_names: Vec<String> = catalog["result"]["tools"]
        .as_array()
        .unwrap()
        .iter()
        .map(|t| t["name"].as_str().unwrap().to_owned())
        .collect();
    tool_names.sort();
    assert_eq!(
        tool_names,
        vec![
            "applications.describe".to_owned(),
            "applications.list".to_owned(),
        ]
    );

    assert!(session["runtime_session_id"].is_string());
    let (failed, outcome) = call_tool(
        &f.app,
        token,
        "applications.invoke",
        json!({"application_id":id,"operation":"ssh.exec","input":{"command":"printf device-pairing-live"}}),
    )
    .await;
    assert!(
        failed,
        "Pairing cannot authorize retired SSH application execution"
    );
    assert!(!outcome.to_string().contains("ssh-password-abc"));
    let (_, revoked) = admin_request(
        &f.app,
        "POST",
        &format!("/api/v1/workspaces/{personal_slug}/installations/{installation_id}/revoke"),
        json!({}),
    )
    .await;
    assert_eq!(revoked["status"], "revoked");
    let response = agent_identity::request(
        &f.app,
        "POST",
        "/mcp",
        Some(token),
        json!({"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"test","version":"1"}}}),
    )
    .await;
    assert_eq!(
        response.status(),
        401,
        "revocation rejects an existing token immediately"
    );
    assert_eq!(
        device_request(
            &f.app,
            "/api/v1/auth/token",
            json!({"installation_id":installation_id,"user_id":user_id,"client_type":"codex"}),
            None
        )
        .await
        .0,
        401
    );
}
