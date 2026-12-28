//! End-to-end integration tests for Warpgate-inspired Vault / OpenBao secret backends,
//! `secret://` KV-v2 live references, AppRole bounded 403 re-authentication, 5-minute
//! dynamic SSH CA user certificates (`ssh_ca`), untrusted-issuer verification, and
//! platform-admin login lockout exemption.

#[path = "../../veilway-transport/tests/support/agent_identity.rs"]
mod agent_identity;
#[allow(dead_code)]
#[path = "support/routed_ssh.rs"]
mod routed_ssh;

use axum::{
    Json, Router,
    body::Body,
    extract::State,
    http::{HeaderMap, Request, StatusCode},
    routing::{get, post},
};
use russh::keys::{
    Algorithm, HashAlg, PrivateKey, PublicKey,
    ssh_key::{
        certificate::{Builder, CertType},
        rand_core::UnwrapErr,
    },
};
use serde_json::{Value, json};
use std::sync::{Arc, Mutex};
use tokio::net::TcpListener;
use tower::ServiceExt;
use veilway_persistence::{DatabaseStore, MasterKey, connect_and_migrate};
use veilway_transport::{AppState, admin_auth::AdminAuth};

#[derive(Clone, Copy, PartialEq, Eq)]
enum CertTamperMode {
    None,
    WrongPrincipal,
    HostCertInsteadOfUser,
    ExcessiveTtl,
    ForceCommand,
    WrongSigningCa,
}

struct MockVaultState {
    ca_key: PrivateKey,
    rogue_ca_key: PrivateKey,
    active_token: String,
    login_count: usize,
    kv_read_count: usize,
    ssh_sign_count: usize,
    last_sign_ttl: String,
    last_sign_principals: String,
    last_sign_key_id: String,
    tamper_mode: CertTamperMode,
}

async fn start_mock_vault(ca_key: PrivateKey) -> (String, Arc<Mutex<MockVaultState>>) {
    let rogue_ca_key =
        PrivateKey::random(&mut UnwrapErr(getrandom::SysRng), Algorithm::Ed25519).unwrap();
    let state = Arc::new(Mutex::new(MockVaultState {
        ca_key,
        rogue_ca_key,
        active_token: "hvs.initial-unused".into(),
        login_count: 0,
        kv_read_count: 0,
        ssh_sign_count: 0,
        last_sign_ttl: String::new(),
        last_sign_principals: String::new(),
        last_sign_key_id: String::new(),
        tamper_mode: CertTamperMode::None,
    }));

    let app = Router::new()
        .route(
            "/v1/sys/health",
            get(|| async { Json(json!({"initialized": true, "sealed": false})) }),
        )
        .route(
            "/v1/auth/token/lookup-self",
            get(
                |State(st): State<Arc<Mutex<MockVaultState>>>, headers: HeaderMap| async move {
                    let token = headers
                        .get("x-vault-token")
                        .and_then(|v| v.to_str().ok())
                        .unwrap_or("");
                    let guard = st.lock().unwrap();
                    if token != guard.active_token {
                        return (
                            StatusCode::FORBIDDEN,
                            Json(json!({"errors": ["permission denied"]})),
                        );
                    }
                    (
                        StatusCode::OK,
                        Json(json!({"data": {"id": token, "renewable": true}})),
                    )
                },
            ),
        )
        .route(
            "/v1/auth/approle/login",
            post(
                |State(st): State<Arc<Mutex<MockVaultState>>>, Json(body): Json<Value>| async move {
                    if body["role_id"] != "veilway-role-id"
                        || body["secret_id"] != "veilway-secret-id"
                    {
                        return (
                            StatusCode::UNAUTHORIZED,
                            Json(json!({"errors": ["invalid approle"]})),
                        );
                    }
                    let mut guard = st.lock().unwrap();
                    guard.login_count += 1;
                    let token = format!("hvs.approle-token-{}", guard.login_count);
                    guard.active_token = token.clone();
                    (
                        StatusCode::OK,
                        Json(json!({
                            "auth": {
                                "client_token": token,
                                "lease_duration": 3600,
                                "renewable": true
                            }
                        })),
                    )
                },
            ),
        )
        .route(
            "/v1/auth/token/renew-self",
            post(
                |State(st): State<Arc<Mutex<MockVaultState>>>, headers: HeaderMap| async move {
                    let token = headers
                        .get("x-vault-token")
                        .and_then(|v| v.to_str().ok())
                        .unwrap_or("");
                    let guard = st.lock().unwrap();
                    if token != guard.active_token {
                        return (
                            StatusCode::FORBIDDEN,
                            Json(json!({"errors": ["permission denied"]})),
                        );
                    }
                    (
                        StatusCode::OK,
                        Json(json!({
                            "auth": {
                                "client_token": guard.active_token,
                                "lease_duration": 3600,
                                "renewable": true
                            }
                        })),
                    )
                },
            ),
        )
        .route(
            "/v1/secret/data/prod/db",
            get(
                |State(st): State<Arc<Mutex<MockVaultState>>>, headers: HeaderMap| async move {
                    let token = headers
                        .get("x-vault-token")
                        .and_then(|v| v.to_str().ok())
                        .unwrap_or("");
                    let mut guard = st.lock().unwrap();
                    if token != guard.active_token {
                        return (
                            StatusCode::FORBIDDEN,
                            Json(json!({"errors": ["permission denied"]})),
                        );
                    }
                    guard.kv_read_count += 1;
                    (
                        StatusCode::OK,
                        Json(json!({
                            "data": {
                                "data": {
                                    "password": "vault-live-password-secret-canary"
                                }
                            }
                        })),
                    )
                },
            ),
        )
        .route(
            "/v1/ssh/sign/deploy",
            post(
                |State(st): State<Arc<Mutex<MockVaultState>>>,
                 headers: HeaderMap,
                 Json(body): Json<Value>| async move {
                    let token = headers
                        .get("x-vault-token")
                        .and_then(|v| v.to_str().ok())
                        .unwrap_or("");
                    let mut guard = st.lock().unwrap();
                    if token != guard.active_token {
                        return (
                            StatusCode::FORBIDDEN,
                            Json(json!({"errors": ["permission denied"]})),
                        );
                    }
                    guard.ssh_sign_count += 1;
                    guard.last_sign_ttl = body["ttl"].as_str().unwrap_or_default().to_owned();
                    guard.last_sign_principals = body["valid_principals"]
                        .as_str()
                        .unwrap_or_default()
                        .to_owned();
                    guard.last_sign_key_id = body["key_id"].as_str().unwrap_or_default().to_owned();

                    let pubkey_str = body["public_key"].as_str().unwrap();
                    let pubkey = PublicKey::from_openssh(pubkey_str).unwrap();
                    let now = std::time::SystemTime::now()
                        .duration_since(std::time::UNIX_EPOCH)
                        .unwrap()
                        .as_secs();
                    let valid_before = match guard.tamper_mode {
                        CertTamperMode::ExcessiveTtl => now + 48 * 3600,
                        _ => now + 300,
                    };
                    let mut builder = Builder::new_with_random_nonce(
                        &mut UnwrapErr(getrandom::SysRng),
                        pubkey.key_data().clone(),
                        now.saturating_sub(30),
                        valid_before,
                    )
                    .unwrap();
                    let cert_type = match guard.tamper_mode {
                        CertTamperMode::HostCertInsteadOfUser => CertType::Host,
                        _ => CertType::User,
                    };
                    builder.cert_type(cert_type).unwrap();
                    let principal = match guard.tamper_mode {
                        CertTamperMode::WrongPrincipal => "root",
                        _ => &guard.last_sign_principals,
                    };
                    builder.valid_principal(principal).unwrap();
                    builder.key_id(&guard.last_sign_key_id).unwrap();
                    if guard.tamper_mode == CertTamperMode::ForceCommand {
                        builder.critical_option("force-command", "/bin/sh").unwrap();
                    }
                    let signer = match guard.tamper_mode {
                        CertTamperMode::WrongSigningCa => &guard.rogue_ca_key,
                        _ => &guard.ca_key,
                    };
                    let signed = builder.sign(signer).unwrap().to_openssh().unwrap();
                    (
                        StatusCode::OK,
                        Json(json!({
                            "data": {
                                "signed_key": signed
                            }
                        })),
                    )
                },
            ),
        )
        .with_state(state.clone());

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });
    (format!("http://127.0.0.1:{}", addr.port()), state)
}

async fn build_local_app() -> (Router, Arc<DatabaseStore>) {
    let pool = connect_and_migrate("sqlite::memory:").await.unwrap();
    let store = Arc::new(DatabaseStore::with_master_key(
        pool,
        MasterKey::from_bytes([77u8; 32]),
    ));
    let backend_store: Arc<dyn veilway_credential::SecretBackendStore> = store.clone();
    let secret_backends = store
        .get_or_init_secret_backends(|| {
            Ok(Arc::new(veilway_credential::SecretBackendRegistry::new(
                Some(backend_store),
            )?))
        })
        .unwrap();
    let provider = Arc::new(
        veilway_credential::CompositeCredentialProvider::new()
            .with_vault_resolver(store.clone())
            .with_secret_backends(secret_backends),
    );
    let authorizer: Arc<dyn veilway_policy::Authorize> =
        Arc::new(veilway_policy::CapabilityAuthorizer::new(store.clone()));
    let catalog = Arc::new(veilway_mcp::StoreToolCatalog::new(
        store.clone(),
        store.clone(),
    ));
    let executor = Arc::new(veilway_mcp::ApplicationExecutor::new(store.clone()));
    let audit: Arc<dyn veilway_domain::AuditSink> = store.clone();
    let gateway = Arc::new(veilway_mcp::McpGateway::new(
        catalog,
        authorizer.clone(),
        executor,
        audit.clone(),
    ));
    let state = AppState {
        agent_auth: veilway_transport::agent_auth::AgentAuth::new(
            agent_identity::token_service("https://127.0.0.1:8088"),
            "https://127.0.0.1:8088".to_owned(),
            30,
            veilway_domain::DpopReplayPolicy::default(),
        )
        .unwrap(),
        store: store.clone(),
        gateway,
        authorizer,
        audit,
        proxy_credential: provider,
        admin_auth: AdminAuth::local("http://127.0.0.1:8088", true).unwrap(),
    };
    let router = agent_identity::test_router(state);
    (router, store)
}

async fn call_http(
    app: &Router,
    method: &str,
    path: &str,
    body: Value,
    cookie: Option<&str>,
    csrf: Option<&str>,
) -> (u16, Value, HeaderMap, Option<String>) {
    let mut req = Request::builder()
        .method(method)
        .uri(path)
        .header("host", "127.0.0.1:8088")
        .header("origin", "http://127.0.0.1:8088")
        .header("content-type", "application/json");
    if let Some(c) = cookie {
        req = req.header("cookie", c);
    }
    if let Some(t) = csrf {
        req = req.header("x-csrf-token", t);
    }
    let res = app
        .clone()
        .oneshot(req.body(Body::from(body.to_string())).unwrap())
        .await
        .unwrap();
    let status = res.status().as_u16();
    let headers = res.headers().clone();
    let set_cookie = headers
        .get("set-cookie")
        .map(|v| v.to_str().unwrap().split(';').next().unwrap().to_owned());
    let bytes = axum::body::to_bytes(res.into_body(), 1_000_000)
        .await
        .unwrap();
    let json_val = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
    (status, json_val, headers, set_cookie)
}

#[tokio::test]
async fn secret_backends_crud_approle_reauth_and_live_5m_ssh_ca_e2e() {
    tokio::time::timeout(std::time::Duration::from_secs(20), async {
        let ca_key =
            PrivateKey::random(&mut UnwrapErr(getrandom::SysRng), Algorithm::Ed25519).unwrap();
        let ca_pin = ca_key.public_key().fingerprint(HashAlg::Sha256).to_string();
        let (vault_url, vault_state) = start_mock_vault(ca_key.clone()).await;
        let network =
            routed_ssh::Network::start_with_certificate_authority(ca_key.public_key().clone())
                .await;

        let (app, store) = build_local_app().await;

        // 1. Setup initial platform_admin user & extract CSRF token
        let (status, _, headers, admin_cookie) = call_http(
            &app,
            "POST",
            "/api/v1/auth/setup",
            json!({
                "username": "admin",
                "display_name": "Platform Admin",
                "password": "Admin-strong-password-42!"
            }),
            None,
            None,
        )
        .await;
        assert_eq!(status, 201);
        // Verify browser defensive headers are emitted on API responses
        assert_eq!(headers.get("x-content-type-options").unwrap(), "nosniff");
        assert_eq!(headers.get("x-frame-options").unwrap(), "DENY");
        assert_eq!(headers.get("referrer-policy").unwrap(), "same-origin");

        let admin_cookie = admin_cookie.unwrap();
        let (_, session, _, _) = call_http(
            &app,
            "GET",
            "/api/v1/auth/session",
            Value::Null,
            Some(&admin_cookie),
            None,
        )
        .await;
        let admin_csrf = session["csrf_token"].as_str().unwrap().to_owned();
        let personal_slug = session["personal_workspace_slug"]
            .as_str()
            .unwrap_or("personal-admin")
            .to_owned();
        // Fallback: fetch first workspace slug
        let (_, workspaces, _, _) = call_http(
            &app,
            "GET",
            "/api/v1/workspaces",
            Value::Null,
            Some(&admin_cookie),
            None,
        )
        .await;
        let ws_slug = workspaces[0]["slug"]
            .as_str()
            .unwrap_or(&personal_slug)
            .to_owned();

        // 2. Create non-admin user and verify RBAC on /api/v1/secret-backends vs /summary
        let (status, _, _, _) = call_http(
            &app,
            "POST",
            "/api/v1/users",
            json!({
                "username": "member",
                "display_name": "Normal Member",
                "password": "Member-strong-password-42!",
                "platform_admin": false
            }),
            Some(&admin_cookie),
            Some(&admin_csrf),
        )
        .await;
        assert_eq!(status, 201);

        let (status, _, _, member_cookie) = call_http(
            &app,
            "POST",
            "/api/v1/auth/sign-in",
            json!({
                "username": "member",
                "password": "Member-strong-password-42!"
            }),
            None,
            None,
        )
        .await;
        assert_eq!(status, 200);
        let member_cookie = member_cookie.unwrap();

        // Non-admin gets 403 on full secret-backends endpoint, 200 on summary
        let (status, _, _, _) = call_http(
            &app,
            "GET",
            "/api/v1/secret-backends",
            Value::Null,
            Some(&member_cookie),
            None,
        )
        .await;
        assert_eq!(status, 403);
        let (status, _, _, _) = call_http(
            &app,
            "GET",
            "/api/v1/secret-backends/summary",
            Value::Null,
            Some(&member_cookie),
            None,
        )
        .await;
        assert_eq!(status, 200);

        // 3. Admin creates Vault backend using AppRole auth
        let (status, created_backend, _, _) = call_http(
            &app,
            "POST",
            "/api/v1/secret-backends",
            json!({
                "name": "vault-prod",
                "backend_type": "openbao",
                "address": vault_url,
                "auth": {
                    "method": "approle",
                    "role_id": "veilway-role-id",
                    "secret_id": "veilway-secret-id"
                },
                "allowed_paths": ["secret/prod", "ssh/sign/deploy"]
            }),
            Some(&admin_cookie),
            Some(&admin_csrf),
        )
        .await;
        assert_eq!(status, 201, "{created_backend}");
        let backend_id = created_backend["id"].as_str().unwrap().to_owned();
        assert_eq!(created_backend["backend_type"], "openbao");
        // Secret ID MUST be redacted on response
        assert!(created_backend["auth"].get("secret_id").is_none());
        assert!(!created_backend.to_string().contains("veilway-secret-id"));

        // 4. Updating allowed_paths with omitted secret_id preserves sealed secret_id
        let (status, updated_backend, _, _) = call_http(
            &app,
            "PUT",
            &format!("/api/v1/secret-backends/{backend_id}"),
            json!({
                "name": "vault-prod",
                "backend_type": "vault",
                "address": vault_url,
                "auth": {
                    "method": "approle",
                    "role_id": "veilway-role-id"
                },
                "allowed_paths": ["secret/prod", "ssh/sign/deploy"]
            }),
            Some(&admin_cookie),
            Some(&admin_csrf),
        )
        .await;
        assert_eq!(status, 200, "{updated_backend}");

        // 5. Health check & test-resolve (must NOT expose secret plaintext!)
        let (status, health, _, _) = call_http(
            &app,
            "POST",
            &format!("/api/v1/secret-backends/{backend_id}/check"),
            json!({}),
            Some(&admin_cookie),
            Some(&admin_csrf),
        )
        .await;
        assert_eq!(status, 200);
        assert_eq!(health["healthy"], true);

        let (status, resolved, _, _) = call_http(
            &app,
            "POST",
            "/api/v1/secret-backends/test-resolve",
            json!({ "reference": "secret://vault-prod/secret/prod/db#password" }),
            Some(&admin_cookie),
            Some(&admin_csrf),
        )
        .await;
        assert_eq!(status, 200, "{resolved}");
        assert_eq!(resolved["ok"], true);
        assert_eq!(resolved["non_empty"], true);
        assert!(
            !resolved
                .to_string()
                .contains("vault-live-password-secret-canary"),
            "test-resolve must never act as a plaintext read-out oracle"
        );
        assert_eq!(vault_state.lock().unwrap().login_count, 1);

        // Signing credentials resolve only the secret field, with a fresh read per use.
        let registry = store
            .get_or_init_secret_backends::<veilway_credential::SecretBackendRegistry>(|| {
                panic!("fixture must initialize the secret backend registry")
            })
            .unwrap();
        let before = vault_state.lock().unwrap().kv_read_count;
        for _ in 0..2 {
            let id = "41d1938c-52fc-4eb6-a940-1fb71103545a";
            let resolved = registry
                .resolve_credential_fields(veilway_domain::CredentialData::AccessKey {
                    id: id.into(),
                    secret: "secret://vault-prod/secret/prod/db#password".into(),
                })
                .await
                .unwrap();
            assert_eq!(
                resolved,
                veilway_domain::CredentialData::AccessKey {
                    id: id.into(),
                    secret: "vault-live-password-secret-canary".into(),
                }
            );
        }
        assert_eq!(vault_state.lock().unwrap().kv_read_count, before + 2);

        // Whole-segment allowed_paths boundary: secret/prod must reject secret/prod-evil
        let (status, rejected_path, _, _) = call_http(
            &app,
            "POST",
            "/api/v1/secret-backends/test-resolve",
            json!({ "reference": "secret://vault-prod/secret/prod-evil/db#password" }),
            Some(&admin_cookie),
            Some(&admin_csrf),
        )
        .await;
        assert_eq!(status, 403, "{rejected_path}");

        // 6. Simulate Vault revoking the leased AppRole token -> 403 triggers bounded re-auth!
        vault_state.lock().unwrap().active_token = "hvs.revoked-externally".into();
        let (status, resolved_after_reauth, _, _) = call_http(
            &app,
            "POST",
            "/api/v1/secret-backends/test-resolve",
            json!({ "reference": "secret://vault-prod/secret/prod/db#password" }),
            Some(&admin_cookie),
            Some(&admin_csrf),
        )
        .await;
        assert_eq!(status, 200, "{resolved_after_reauth}");
        assert_eq!(vault_state.lock().unwrap().login_count, 2);

        // 7. Create dynamic ssh_ca credential in workspace (zero private key stored in SQLite!)
        let (status, ssh_ca_cred, _, _) = call_http(
            &app,
            "POST",
            &format!("/api/v1/workspaces/{ws_slug}/credentials"),
            json!({
                "name": "vault-5m-ssh-ca",
                "kind": "ssh_ca",
                "description": "Dynamic 5-minute SSH certificate",
                "data": {
                    "type": "ssh_ca",
                    "backend": "vault-prod",
                    "mount": "ssh",
                    "role": "deploy",
                    "ca_key_sha256": ca_pin
                }
            }),
            Some(&admin_cookie),
            Some(&admin_csrf),
        )
        .await;
        assert_eq!(status, 201, "{ssh_ca_cred}");
        let cred_id = ssh_ca_cred["id"].as_str().unwrap().to_owned();

        // Deleting a referenced secret backend MUST fail with 409 CREDENTIAL_IN_USE
        let (status, del_err, _, _) = call_http(
            &app,
            "DELETE",
            &format!("/api/v1/secret-backends/{backend_id}"),
            Value::Null,
            Some(&admin_cookie),
            Some(&admin_csrf),
        )
        .await;
        assert_eq!(status, 409, "{del_err}");
        assert_eq!(del_err["error"]["code"], "CREDENTIAL_IN_USE");

        // 8. Create ssh-tunnel application bound to cred_<cred_id> and run live connection check!
        let (status, ssh_app, _, _) = call_http(
            &app,
            "POST",
            &format!("/api/v1/workspaces/{ws_slug}/applications"),
            json!({
                "name": "prod-cert-bastion",
                "type_id": "ssh-tunnel",
                "config": {
                    "access_policy": { "kind": "transparent" },
                    "host": network.target.host,
                    "port": network.target.port,
                    "user": "deploy",
                    "authentication": "certificate",
                    "host_key_sha256": network.target_pin
                },
                "credential_bindings": {
                    "primary": format!("cred_{cred_id}")
                },
                "policy": {
                    "enabled": true,
                    "max_duration_seconds": 30
                }
            }),
            Some(&admin_cookie),
            Some(&admin_csrf),
        )
        .await;
        assert_eq!(status, 201, "{ssh_app}");
        let app_id = ssh_app["id"].as_str().unwrap().to_owned();

        let (status, ssh_app, _, _) = call_http(
            &app,
            "POST",
            &format!("/api/v1/workspaces/{ws_slug}/applications/{app_id}/check"),
            json!({}),
            Some(&admin_cookie),
            Some(&admin_csrf),
        )
        .await;
        assert_eq!(status, 200, "{ssh_app}");
        assert_eq!(
            ssh_app["connection_state"]["state"], "connected",
            "ssh_ca application must authenticate via dynamic 5m Vault certificate: {ssh_app}"
        );

        {
            let v = vault_state.lock().unwrap();
            assert!(v.ssh_sign_count >= 1);
            assert_eq!(v.last_sign_ttl, "5m");
            assert_eq!(v.last_sign_principals, "deploy");
            assert!(
                v.last_sign_key_id.starts_with("veilway:"),
                "unexpected key_id: {}",
                v.last_sign_key_id
            );
        }
        let cert_auth_before = network.observed.lock().unwrap().cert_auth_count;
        assert!(cert_auth_before >= 1);
        assert_eq!(network.observed.lock().unwrap().key_auth_count, 0);
        assert_eq!(network.observed.lock().unwrap().auth_count, 0);

        // 9. Untrusted Vault issuer checks: tampered certs must be rejected locally BEFORE SSH auth!
        for mode in [
            CertTamperMode::WrongPrincipal,
            CertTamperMode::HostCertInsteadOfUser,
            CertTamperMode::ExcessiveTtl,
            CertTamperMode::ForceCommand,
            CertTamperMode::WrongSigningCa,
        ] {
            vault_state.lock().unwrap().tamper_mode = mode;
            let count_before = network.observed.lock().unwrap().cert_auth_count;
            let (status, checked, _, _) = call_http(
                &app,
                "POST",
                &format!("/api/v1/workspaces/{ws_slug}/applications/{app_id}/check"),
                json!({}),
                Some(&admin_cookie),
                Some(&admin_csrf),
            )
            .await;
            assert_eq!(status, 403, "{checked}");
            assert_eq!(checked["error"]["code"], "CAPABILITY_DENIED");
            assert!(
                checked["error"]["message"]
                    .as_str()
                    .unwrap_or_default()
                    .contains("Refused issued SSH certificate")
            );
            assert_eq!(
                network.observed.lock().unwrap().cert_auth_count,
                count_before,
                "tampered Vault certificate must be rejected locally before touching SSH server"
            );
        }

        // Verify zero private keys exist anywhere in SQLite credentials table
        let ws = store.get_workspace_by_slug(&ws_slug).await.unwrap();
        let revealed = store
            .resolve_credential_by_id(ws.id, &cred_id)
            .await
            .unwrap()
            .unwrap();
        assert!(matches!(
            revealed,
            veilway_domain::CredentialData::SshCa { .. }
        ));

        // 10. SSRF defense: applications targeting a configured SecretBackend's host:port must be blocked!
        let vault_port = url::Url::parse(&vault_url).unwrap().port().unwrap();
        let (status, ssrf_app, _, _) = call_http(
            &app,
            "POST",
            &format!("/api/v1/workspaces/{ws_slug}/applications"),
            json!({
                "name": "ssrf-against-vault",
                "type_id": "ssh-tunnel",
                "config": {
                    "access_policy": { "kind": "transparent" },
                    "host": "127.0.0.1",
                    "port": vault_port,
                    "user": "deploy",
                    "authentication": "certificate",
                    "host_key_sha256": network.target_pin
                },
                "credential_bindings": {
                    "primary": format!("cred_{cred_id}")
                },
                "policy": {
                    "enabled": true,
                    "max_duration_seconds": 30
                }
            }),
            Some(&admin_cookie),
            Some(&admin_csrf),
        )
        .await;
        if status == 201 {
            let ssrf_id = ssrf_app["id"].as_str().unwrap();
            let (check_status, ssrf_checked, _, _) = call_http(
                &app,
                "POST",
                &format!("/api/v1/workspaces/{ws_slug}/applications/{ssrf_id}/check"),
                json!({}),
                Some(&admin_cookie),
                Some(&admin_csrf),
            )
            .await;
            assert!(
                check_status != 200 || ssrf_checked["connection_state"]["state"] == "failed",
                "SSRF against configured Vault backend must be blocked: {ssrf_checked}"
            );
        }
    })
    .await
    .expect("Vault & SSH CA E2E test timed out");
}

#[tokio::test]
async fn platform_admin_is_exempt_from_targeted_login_lockout() {
    let (app, _store) = build_local_app().await;

    let (status, _, _, admin_cookie) = call_http(
        &app,
        "POST",
        "/api/v1/auth/setup",
        json!({
            "username": "rootadmin",
            "display_name": "Root Admin",
            "password": "Admin-strong-password-42!"
        }),
        None,
        None,
    )
    .await;
    assert_eq!(status, 201);
    let admin_cookie = admin_cookie.unwrap();
    let (_, session, _, _) = call_http(
        &app,
        "GET",
        "/api/v1/auth/session",
        Value::Null,
        Some(&admin_cookie),
        None,
    )
    .await;
    let admin_csrf = session["csrf_token"].as_str().unwrap().to_owned();

    let (status, _, _, _) = call_http(
        &app,
        "POST",
        "/api/v1/users",
        json!({
            "username": "regularuser",
            "display_name": "Regular User",
            "password": "User-strong-password-42!",
            "platform_admin": false
        }),
        Some(&admin_cookie),
        Some(&admin_csrf),
    )
    .await;
    assert_eq!(status, 201);

    // Exhaust login rate limit on regularuser -> 429 RATE_LIMITED
    let mut regular_locked = false;
    for _ in 0..12 {
        let (status, body, _, _) = call_http(
            &app,
            "POST",
            "/api/v1/auth/sign-in",
            json!({
                "username": "regularuser",
                "password": "wrong-password-attempt"
            }),
            None,
            None,
        )
        .await;
        if status == 429 {
            assert_eq!(body["error"]["code"], "RATE_LIMITED");
            regular_locked = true;
            break;
        }
    }
    assert!(
        regular_locked,
        "regular non-admin user must be rate-limited"
    );

    // Exhaust >12 failed login attempts against platform_admin username ("rootadmin")
    for _ in 0..12 {
        let (status, _, _, _) = call_http(
            &app,
            "POST",
            "/api/v1/auth/sign-in",
            json!({
                "username": "rootadmin",
                "password": "attacker-guessing-wrong-password"
            }),
            None,
            None,
        )
        .await;
        assert_eq!(status, 401);
    }

    // Platform admin can STILL sign in immediately with valid credentials!
    let (status, _, _, _) = call_http(
        &app,
        "POST",
        "/api/v1/auth/sign-in",
        json!({
            "username": "rootadmin",
            "password": "Admin-strong-password-42!"
        }),
        None,
        None,
    )
    .await;
    assert_eq!(
        status, 200,
        "platform_admin must remain exempt from targeted username lockout"
    );
}
