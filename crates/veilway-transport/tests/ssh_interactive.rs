//! End-to-end transport tests for vendor-neutral SSH `keyboard-interactive`
//! checks and live Agent tunnels across `local` (personal + shared space) AND
//! `oidc` `(issuer, subject)` isolation, with zero recording leakage (`ADR-0032`).

#[path = "support/agent_identity.rs"]
mod agent_identity;
#[allow(dead_code)]
#[path = "../../veilway-identity/tests/support/mod.rs"]
mod oidc_provider;

use std::{
    borrow::Cow,
    collections::BTreeMap,
    sync::Arc,
    time::{Duration, Instant},
};

use axum::response::Response;
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use p256::ecdsa::{Signature, SigningKey, signature::Signer};
use russh::{
    Channel, ChannelId, MethodKind, MethodSet, client,
    keys::{Algorithm, HashAlg, PrivateKey, ssh_key::rand_core::UnwrapErr},
    server,
};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use tempfile::tempdir;
use time::OffsetDateTime;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
};
use veilway_domain::*;
use veilway_persistence::{
    AdminMutationContext, AdminSession, MasterKey, SqliteStore, connect_and_migrate,
    device_enrollments::StartEnrollment,
};
use veilway_transport::{
    AppState, SshHostKey,
    admin_auth::{AdminAuth, OidcAdminSettings},
};

const PUBLIC_ORIGIN: &str = "https://127.0.0.1:8443";
const HOST_HEADER: &str = "127.0.0.1:8443";
const BOB_SESSION_TOKEN: &str = "CCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCC";

#[derive(Clone)]
struct PurePamOtpServer {
    expected_password: String,
    expected_otp: String,
    step: usize,
}

impl server::Handler for PurePamOtpServer {
    type Error = russh::Error;

    async fn auth_password(
        &mut self,
        _user: &str,
        _password: &str,
    ) -> Result<server::Auth, Self::Error> {
        Ok(server::Auth::Reject {
            proceed_with_methods: Some(MethodSet::from(&[MethodKind::KeyboardInteractive][..])),
            partial_success: false,
        })
    }

    async fn auth_keyboard_interactive<'a>(
        &'a mut self,
        _user: &str,
        _submethods: &str,
        response: Option<server::Response<'a>>,
    ) -> Result<server::Auth, Self::Error> {
        match (self.step, response) {
            (0, None) => {
                self.step = 1;
                Ok(server::Auth::Partial {
                    name: Cow::Borrowed("PAM"),
                    instructions: Cow::Borrowed(""),
                    prompts: Cow::Owned(vec![(Cow::Borrowed("Password: "), false)]),
                })
            }
            (1, Some(mut resp)) => {
                let pw = resp
                    .next()
                    .and_then(|b| std::str::from_utf8(&b).ok().map(str::to_owned))
                    .unwrap_or_default();
                if pw != self.expected_password {
                    return Ok(server::Auth::Reject {
                        proceed_with_methods: None,
                        partial_success: false,
                    });
                }
                self.step = 2;
                Ok(server::Auth::Partial {
                    name: Cow::Borrowed("PAM 2FA"),
                    instructions: Cow::Borrowed("SECRET_PROMPT_MARKER"),
                    prompts: Cow::Owned(vec![(Cow::Borrowed("Verification code: "), false)]),
                })
            }
            (2, Some(mut resp)) => {
                let otp = resp
                    .next()
                    .and_then(|b| std::str::from_utf8(&b).ok().map(str::to_owned))
                    .unwrap_or_default();
                if otp == self.expected_otp {
                    Ok(server::Auth::Accept)
                } else {
                    Ok(server::Auth::Reject {
                        proceed_with_methods: None,
                        partial_success: false,
                    })
                }
            }
            _ => Ok(server::Auth::Reject {
                proceed_with_methods: None,
                partial_success: false,
            }),
        }
    }

    async fn channel_open_session(
        &mut self,
        _channel: Channel<server::Msg>,
        reply: server::ChannelOpenHandle,
        _session: &mut server::Session,
    ) -> Result<(), Self::Error> {
        reply.accept().await;
        Ok(())
    }

    async fn exec_request(
        &mut self,
        channel: ChannelId,
        data: &[u8],
        session: &mut server::Session,
    ) -> Result<(), Self::Error> {
        session.channel_success(channel)?;
        let out = format!("EXEC_OK:{}", String::from_utf8_lossy(data));
        session.data(channel, out.into_bytes())?;
        session.exit_status_request(channel, 0)?;
        session.eof(channel)?;
        session.close(channel)?;
        Ok(())
    }
}

async fn spawn_pam_ssh(password: &str, otp: &str) -> (u16, String) {
    let key = PrivateKey::random(&mut UnwrapErr(getrandom::SysRng), Algorithm::Ed25519).unwrap();
    let pin = key.public_key().fingerprint(HashAlg::Sha256).to_string();
    let cfg = Arc::new(server::Config {
        keys: vec![key],
        auth_rejection_time: Duration::ZERO,
        auth_rejection_time_initial: Some(Duration::ZERO),
        ..Default::default()
    });
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let pw = password.to_owned();
    let code = otp.to_owned();
    tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            let cfg = cfg.clone();
            let handler = PurePamOtpServer {
                expected_password: pw.clone(),
                expected_otp: code.clone(),
                step: 0,
            };
            tokio::spawn(async move {
                let _ = server::run_stream(cfg, stream, handler).await;
            });
        }
    });
    (port, pin)
}

async fn start_gateway_with_auth(
    admin_auth: AdminAuth,
) -> (
    std::net::SocketAddr,
    axum::Router,
    Arc<SqliteStore>,
    SshHostKey,
    tempfile::TempDir,
) {
    let dir = tempdir().unwrap();
    let pool = connect_and_migrate("sqlite::memory:").await.unwrap();
    let store = Arc::new(
        SqliteStore::with_master_key(pool, MasterKey::from_bytes([66; 32]))
            .with_recording_dir(dir.path().join("recordings")),
    );
    for contract in veilway_mcp::applications::application_contracts() {
        store.upsert_tool_contract(&contract).await.unwrap();
    }
    let authorizer: Arc<dyn veilway_policy::Authorize> =
        Arc::new(veilway_policy::CapabilityAuthorizer::new(store.clone()));
    let catalog: Arc<dyn veilway_mcp::ToolCatalog> = Arc::new(veilway_mcp::StoreToolCatalog::new(
        store.clone(),
        store.clone(),
    ));
    let executor: Arc<dyn veilway_mcp::ActionExecutor> =
        Arc::new(veilway_mcp::ApplicationExecutor::new(store.clone()));
    let audit: Arc<dyn veilway_domain::AuditSink> = store.clone();
    let gateway = Arc::new(veilway_mcp::McpGateway::new(
        catalog,
        authorizer.clone(),
        executor,
        audit.clone(),
    ));
    let backend_store: Arc<dyn veilway_credential::SecretBackendStore> = store.clone();
    let secret_backends = store
        .get_or_init_secret_backends(|| {
            Ok(Arc::new(veilway_credential::SecretBackendRegistry::new(
                Some(backend_store),
            )?))
        })
        .unwrap();
    let proxy_credential = Arc::new(
        veilway_credential::CompositeCredentialProvider::new()
            .with_vault_resolver(store.clone())
            .with_secret_backends(secret_backends),
    );
    let agent_auth = veilway_transport::agent_auth::AgentAuth::new(
        agent_identity::token_service(agent_identity::AUDIENCE),
        PUBLIC_ORIGIN.to_owned(),
        30,
        DpopReplayPolicy::default(),
    )
    .unwrap();
    let state = AppState {
        agent_auth,
        store: store.clone(),
        gateway,
        authorizer,
        audit,
        proxy_credential,
        admin_auth,
        ssh_challenges: Default::default(),
        approval: veilway_transport::experimental_approval::ApprovalRuntime::lazy_in_memory(
            store.cloned_keyring(),
            Some(store.live_feed_hub()),
        ),
    };
    let ssh_host_key = SshHostKey::load(dir.path()).unwrap();
    let router = veilway_transport::build_router_with_web(state, None)
        .layer(axum::Extension(ssh_host_key.clone()));
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let served = router.clone();
    tokio::spawn(async move {
        let _ = axum::serve(listener, served).await;
    });
    (addr, router, store, ssh_host_key, dir)
}

async fn json_body(resp: Response) -> (u16, Value) {
    let status = resp.status().as_u16();
    let bytes = axum::body::to_bytes(resp.into_body(), 1 << 20)
        .await
        .unwrap();
    (
        status,
        serde_json::from_slice(&bytes).unwrap_or(Value::Null),
    )
}

async fn local_req(
    app: &axum::Router,
    method: &str,
    uri: &str,
    token: &str,
    body: Value,
) -> Response {
    use axum::{body::Body, http::Request};
    use tower::ServiceExt;

    let mut req = Request::builder()
        .method(method)
        .uri(uri)
        .header("host", HOST_HEADER)
        .header("cookie", format!("__Host-veilway_admin={token}"));
    let payload = if matches!(method, "GET" | "HEAD" | "OPTIONS") && body.is_null() {
        Vec::new()
    } else {
        req = req
            .header("origin", PUBLIC_ORIGIN)
            .header("x-csrf-token", agent_identity::admin_csrf_token(token))
            .header("content-type", "application/json");
        if body.is_null() {
            Vec::new()
        } else {
            body.to_string().into_bytes()
        }
    };
    app.clone()
        .oneshot(req.body(Body::from(payload)).unwrap())
        .await
        .unwrap()
}

/// Bridge a `TcpStream` over Veilway's `[0x00, data...]` / `[0x01]` binary WebSocket frames
/// so a real `russh::client` can speak SSH directly to the gateway's `ssh::serve` tunnel!
async fn open_ws_duplex_bridge(
    mut ws_tcp: TcpStream,
    prebuffer: Vec<u8>,
) -> tokio::io::DuplexStream {
    let (local, mut bridge) = tokio::io::duplex(64 * 1024);
    tokio::spawn(async move {
        let (mut tcp_r, mut tcp_w) = ws_tcp.split();
        let (mut dup_r, mut dup_w) = tokio::io::split(&mut bridge);
        let mut buf = prebuffer;

        let ws_to_dup = async {
            loop {
                while buf.len() < 2 {
                    let mut tmp = [0u8; 4096];
                    let Ok(n) = tcp_r.read(&mut tmp).await else {
                        return;
                    };
                    if n == 0 {
                        return;
                    }
                    buf.extend_from_slice(&tmp[..n]);
                }
                let opcode = buf[0] & 0x0f;
                let masked = (buf[1] & 0x80) != 0;
                let len_code = (buf[1] & 0x7f) as usize;
                let (mut off, plen) = if len_code == 126 {
                    while buf.len() < 4 {
                        let mut tmp = [0u8; 4096];
                        let Ok(n) = tcp_r.read(&mut tmp).await else {
                            return;
                        };
                        if n == 0 {
                            return;
                        }
                        buf.extend_from_slice(&tmp[..n]);
                    }
                    (4, u16::from_be_bytes([buf[2], buf[3]]) as usize)
                } else {
                    (2, len_code)
                };
                if masked {
                    off += 4;
                }
                while buf.len() < off + plen {
                    let mut tmp = [0u8; 4096];
                    let Ok(n) = tcp_r.read(&mut tmp).await else {
                        return;
                    };
                    if n == 0 {
                        return;
                    }
                    buf.extend_from_slice(&tmp[..n]);
                }
                let payload = buf[off..off + plen].to_vec();
                buf.drain(..off + plen);
                if opcode == 0x8 {
                    let _ = dup_w.shutdown().await;
                    return;
                }
                if opcode == 0x2 {
                    if payload == [1] {
                        let _ = dup_w.shutdown().await;
                        return;
                    } else if payload.first() == Some(&0)
                        && payload.len() > 1
                        && dup_w.write_all(&payload[1..]).await.is_err()
                    {
                        return;
                    }
                }
            }
        };

        let dup_to_ws = async {
            let mask = [0x21, 0x43, 0x65, 0x87];
            let mut chunk = [0u8; 8192];
            while let Ok(n) = dup_r.read(&mut chunk).await {
                if n == 0 {
                    let mut eof_frame = vec![0x82, 0x80 | 1];
                    eof_frame.extend_from_slice(&mask);
                    eof_frame.push(1 ^ mask[0]);
                    let _ = tcp_w.write_all(&eof_frame).await;
                    break;
                }
                let plen = n + 1;
                let mut frame = Vec::with_capacity(14 + plen);
                frame.push(0x82);
                if plen < 126 {
                    frame.push(0x80 | (plen as u8));
                } else {
                    frame.push(0x80 | 126);
                    frame.extend_from_slice(&(plen as u16).to_be_bytes());
                }
                frame.extend_from_slice(&mask);
                frame.push(mask[0]);
                for (i, &b) in chunk[..n].iter().enumerate() {
                    frame.push(b ^ mask[(i + 1) % 4]);
                }
                if tcp_w.write_all(&frame).await.is_err() {
                    break;
                }
            }
        };

        let _ = tokio::join!(ws_to_dup, dup_to_ws);
    });
    local
}

struct AcceptAllGatewayKey;
impl client::Handler for AcceptAllGatewayKey {
    type Error = russh::Error;
    async fn check_server_key(
        &mut self,
        _key: &russh::keys::PublicKeyOrCertificate,
    ) -> Result<bool, Self::Error> {
        Ok(true)
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn local_and_shared_space_interactive_ssh_routes_challenges_to_initiator_with_zero_recording_leak()
 {
    let (ssh_port, ssh_pin) = spawn_pam_ssh("pam-primary-pw", "842913").await;
    let (addr, router, store, _host_key, _dir) =
        start_gateway_with_auth(AdminAuth::local(PUBLIC_ORIGIN, true).unwrap()).await;

    let alice = agent_identity::seed_local_admin(&store).await;
    let alice_ws = store
        .get_workspace_by_slug(&format!("ws-{}", alice.id))
        .await
        .unwrap();

    // Seed Shared Space `team-ssh` and second user Bob (`Member`).
    let team = Workspace {
        id: WorkspaceId::new(),
        slug: "team-ssh".into(),
        display_name: "Team SSH".into(),
        created_at: OffsetDateTime::now_utc(),
    };
    store.create_user_workspace(&team, alice.id).await.unwrap();
    let js = store
        .workspace_join_settings(team.id, alice.id)
        .await
        .unwrap();
    store
        .update_workspace_join_settings(
            team.id,
            alice.id,
            JoinSettingsUpdate {
                require_approval: false,
                discoverable: false,
                member_limit: 0,
                link_ttl_seconds: 3600,
                invite_role: WorkspaceRole::Member,
                version: js.version,
            },
        )
        .await
        .unwrap();
    store
        .rotate_workspace_invite_code(team.id, alice.id, "cdcdcdcd34343434")
        .await
        .unwrap();
    let (bob, _) = store
        .register_with_join_code("cdcdcdcd34343434", "bob", "Bob Member", "$argon2id$fixture")
        .await
        .unwrap();
    let bob_ws = store
        .get_workspace_by_slug(&format!("ws-{}", bob.id))
        .await
        .unwrap();
    let now_ts = OffsetDateTime::now_utc().unix_timestamp();
    store
        .create_admin_session(
            &AdminSession {
                id: uuid::Uuid::now_v7().to_string(),
                token_hash: hash_token(BOB_SESSION_TOKEN),
                issuer: "veilway:local".into(),
                subject: bob.id.to_string(),
                display_name: Some(bob.display_name.clone()),
                created_at: now_ts,
                expires_at: now_ts + 3600,
                revoked_at: None,
            },
            None,
        )
        .await
        .unwrap();

    // Alice creates an `ssh-tunnel` application with `interactive_auth = "require_input"` (omitting `ssh_reuse` -> defaults to true!).
    let now = OffsetDateTime::now_utc();
    let cred = Credential {
        id: CredentialId::new(),
        workspace_id: alice_ws.id,
        name: "pam-pw".into(),
        kind: CredentialKind::Password,
        enabled: true,
        description: None,
        created_by: alice.id.to_string(),
        created_at: now,
        updated_at: now,
    };
    store
        .create_credential(
            &cred,
            &CredentialData::Password {
                username: None,
                password: "pam-primary-pw".into(),
            },
        )
        .await
        .unwrap();
    let app = Application {
        id: ConnectorId::new(),
        workspace_id: alice_ws.id,
        name: "pam-linux-prod".into(),
        type_id: "ssh-tunnel".into(),
        config_schema_version: 1,
        config: json!({
            "host": "127.0.0.1",
            "port": ssh_port,
            "user": "ubuntu",
            "host_key_sha256": ssh_pin,
            "authentication": "password",
            "interactive_auth": "require_input",
            "interactive_timeout_seconds": 60
        }),
        credential_bindings: BTreeMap::from([("primary".into(), format!("cred_{}", cred.id))]),
        network_bindings: BTreeMap::from([(
            "database".into(),
            NetworkBinding {
                transport: NetworkTransport::Tcp,
                host: "127.0.0.1".into(),
                port: ssh_port,
            },
        )]),
        operations: vec!["ssh.connect".into()],
        policy: ApplicationPolicy {
            enabled: true,
            max_duration_seconds: 300,
        },
        config_version: 1,
        connection_state: ApplicationConnectionState::Draft,
        legacy_kind: None,
        owner_user_id: Some(alice.id),
        created_by: Some(alice.id),
        created_at: now,
        updated_at: now,
    };
    store
        .create_application(&app, Some(alice.id), None)
        .await
        .unwrap();

    // 1. Alice runs interactive SSH connection check; Bob cannot see or answer Alice's check.
    let (start_st, start_body) = json_body(
        local_req(
            &router,
            "POST",
            &format!(
                "/api/v1/workspaces/{}/applications/{}/ssh-checks",
                alice_ws.slug, app.id
            ),
            agent_identity::ADMIN_SESSION_TOKEN,
            json!({}),
        )
        .await,
    )
    .await;
    assert_eq!(start_st, 202);
    let check_id = start_body["check_id"].as_str().unwrap().to_owned();

    // Wait for PAM password auto-fill + Round 2 OTP challenge to enter `waiting`.
    let deadline = Instant::now() + Duration::from_secs(3);
    loop {
        let (st, poll_body) = json_body(
            local_req(
                &router,
                "GET",
                &format!(
                    "/api/v1/workspaces/{}/applications/{}/ssh-checks/{check_id}",
                    alice_ws.slug, app.id
                ),
                agent_identity::ADMIN_SESSION_TOKEN,
                Value::Null,
            )
            .await,
        )
        .await;
        assert_eq!(st, 200);
        if poll_body["challenge_id"].as_str() == Some(check_id.as_str()) {
            break;
        }
        assert!(
            Instant::now() < deadline,
            "timed out waiting for check challenge: {poll_body}"
        );
        tokio::time::sleep(Duration::from_millis(15)).await;
    }

    // Bob sees zero challenges and receives 404 when probing Alice's challenge_id.
    let (_, bob_list) = json_body(
        local_req(
            &router,
            "GET",
            "/api/v1/account/ssh-challenges",
            BOB_SESSION_TOKEN,
            Value::Null,
        )
        .await,
    )
    .await;
    assert_eq!(bob_list["challenges"].as_array().unwrap().len(), 0);
    let (bob_probe, _) = json_body(
        local_req(
            &router,
            "GET",
            &format!("/api/v1/account/ssh-challenges/{check_id}"),
            BOB_SESSION_TOKEN,
            Value::Null,
        )
        .await,
    )
    .await;
    assert_eq!(bob_probe, 404);

    // Alice inspects challenge detail (Round 2 `Verification code: `, never Round 1 `Password: `) and answers.
    let (det_st, det_body) = json_body(
        local_req(
            &router,
            "GET",
            &format!("/api/v1/account/ssh-challenges/{check_id}"),
            agent_identity::ADMIN_SESSION_TOKEN,
            Value::Null,
        )
        .await,
    )
    .await;
    assert_eq!(det_st, 200);
    assert_eq!(det_body["round"], 2);
    assert_eq!(det_body["prompts"][0]["text"], "Verification code: ");

    let ans_resp = local_req(
        &router,
        "POST",
        &format!("/api/v1/account/ssh-challenges/{check_id}/answer"),
        agent_identity::ADMIN_SESSION_TOKEN,
        json!({ "round": 2, "answers": ["842913"] }),
    )
    .await;
    assert_eq!(ans_resp.status().as_u16(), 204);

    let deadline = Instant::now() + Duration::from_secs(3);
    loop {
        let (_, poll_body) = json_body(
            local_req(
                &router,
                "GET",
                &format!(
                    "/api/v1/workspaces/{}/applications/{}/ssh-checks/{check_id}",
                    alice_ws.slug, app.id
                ),
                agent_identity::ADMIN_SESSION_TOKEN,
                Value::Null,
            )
            .await,
        )
        .await;
        if poll_body["status"] == "succeeded" {
            break;
        }
        assert!(
            Instant::now() < deadline,
            "check did not succeed: {poll_body}"
        );
        tokio::time::sleep(Duration::from_millis(15)).await;
    }

    // 2. Alice shares the connected interactive SSH application into `team-ssh`.
    let share = store
        .create_application_share(app.id, team.id, alice.id)
        .await
        .unwrap();

    // Enroll Bob's device and verify `/connection` defaults `ssh_reuse = true` and rejects DPoP on `/account/ssh-challenges`.
    let signing_key = loop {
        let mut raw = [0u8; 32];
        getrandom::fill(&mut raw).unwrap();
        if let Ok(k) = SigningKey::from_slice(&raw) {
            break k;
        }
    };
    let point = signing_key.verifying_key().to_encoded_point(false);
    let x = URL_SAFE_NO_PAD.encode(point.x().unwrap());
    let y = URL_SAFE_NO_PAD.encode(point.y().unwrap());
    let canonical = format!(r#"{{"crv":"P-256","kty":"EC","x":"{x}","y":"{y}"}}"#);
    let jkt = URL_SAFE_NO_PAD.encode(Sha256::digest(canonical.as_bytes()));
    let public_jwk = json!({"kty": "EC", "crv": "P-256", "x": x, "y": y});
    let poll_hash = hash_token(&uuid::Uuid::new_v4().to_string());
    let enroll_in = StartEnrollment {
        workspace: bob_ws.clone(),
        registration_id: uuid::Uuid::new_v4().to_string(),
        device_name: "BobMacBook".into(),
        client_name: "codex".into(),
        public_key_jwk: public_jwk.clone(),
        device_code_hash: poll_hash.clone(),
        requested_user_id: Some(bob.id),
    };
    let receipt = |nonce: Option<String>| DpopProofReceipt {
        jkt: jkt.clone(),
        jti_hash: hash_token(&uuid::Uuid::new_v4().to_string()),
        issued_at: OffsetDateTime::now_utc().unix_timestamp(),
        nonce,
    };
    let DpopOutcome::UseNonce(n1) = store
        .start_device_enrollment(
            enroll_in.clone(),
            &receipt(None),
            &DpopReplayPolicy::default(),
        )
        .await
        .unwrap()
    else {
        panic!("nonce");
    };
    let DpopOutcome::Granted(enrollment) = store
        .start_device_enrollment(
            enroll_in,
            &receipt(Some(n1.nonce)),
            &DpopReplayPolicy::default(),
        )
        .await
        .unwrap()
    else {
        panic!("enrollment");
    };
    store
        .decide_device_enrollment(
            &enrollment.id,
            enrollment.version,
            true,
            None,
            &AdminMutationContext {
                issuer: "veilway:local".into(),
                subject: bob.id.to_string(),
                session_id: None,
                request_id: uuid::Uuid::new_v4().to_string(),
                method: "POST".into(),
                route_template: "/api/v1/test".into(),
            },
        )
        .await
        .unwrap();
    let sess_policy = ClientKeySessionPolicy {
        audience: agent_identity::AUDIENCE.into(),
        scopes: vec![SessionScope::McpAccess],
        max_session_ttl_minutes: 15,
    };
    let DpopOutcome::UseNonce(n2) = store
        .poll_device_enrollment(
            &enrollment.id,
            &poll_hash,
            &receipt(None),
            &DpopReplayPolicy::default(),
            &sess_policy,
        )
        .await
        .unwrap()
    else {
        panic!("poll nonce");
    };
    let DpopOutcome::Granted(granted) = store
        .poll_device_enrollment(
            &enrollment.id,
            &poll_hash,
            &receipt(Some(n2.nonce)),
            &DpopReplayPolicy::default(),
            &sess_policy,
        )
        .await
        .unwrap()
    else {
        panic!("granted");
    };
    let installation_id: AgentId = granted["installation"]["id"]
        .as_str()
        .unwrap()
        .parse()
        .unwrap();

    let sign_dpop = |method: &str, htu: &str, token: Option<&str>, nonce: Option<&str>| -> String {
        let header = json!({"alg": "ES256", "typ": "dpop+jwt", "jwk": public_jwk});
        let mut claims = json!({
            "htm": method,
            "htu": htu,
            "iat": OffsetDateTime::now_utc().unix_timestamp(),
            "jti": uuid::Uuid::new_v4().to_string(),
        });
        if let Some(t) = token {
            claims["ath"] = Value::String(URL_SAFE_NO_PAD.encode(Sha256::digest(t.as_bytes())));
        }
        if let Some(n) = nonce {
            claims["nonce"] = Value::String(n.to_owned());
        }
        let input = format!(
            "{}.{}",
            URL_SAFE_NO_PAD.encode(serde_json::to_vec(&header).unwrap()),
            URL_SAFE_NO_PAD.encode(serde_json::to_vec(&claims).unwrap())
        );
        let sig: Signature = signing_key.sign(input.as_bytes());
        format!("{input}.{}", URL_SAFE_NO_PAD.encode(sig.to_bytes()))
    };

    let bob_dpop_token = {
        use axum::{body::Body, http::Request};
        use tower::ServiceExt;
        let uri = "/api/v1/auth/token";
        let htu = format!("{PUBLIC_ORIGIN}{uri}");
        let body = json!({
            "installation_id": installation_id,
            "user_id": bob.id,
            "client_type": "codex",
        })
        .to_string();
        let mut nonce: Option<String> = None;
        let mut tok = None;
        for _ in 0..2 {
            let dpop = sign_dpop("POST", &htu, None, nonce.as_deref());
            let req = Request::builder()
                .method("POST")
                .uri(uri)
                .header("host", HOST_HEADER)
                .header("content-type", "application/json")
                .header("dpop", dpop)
                .body(Body::from(body.clone()))
                .unwrap();
            let resp = router.clone().oneshot(req).await.unwrap();
            if resp.status().as_u16() == 400
                && let Some(c) = resp
                    .headers()
                    .get("dpop-nonce")
                    .and_then(|v| v.to_str().ok())
            {
                nonce = Some(c.to_owned());
                continue;
            }
            assert_eq!(resp.status().as_u16(), 201);
            let (_, v) = json_body(resp).await;
            tok = Some(v["session_token"].as_str().unwrap().to_owned());
            break;
        }
        tok.unwrap()
    };

    // Device DPoP token cannot read `/api/v1/account/ssh-challenges` (strictly 401!).
    {
        use axum::{body::Body, http::Request};
        use tower::ServiceExt;
        let uri = "/api/v1/account/ssh-challenges";
        let dpop = sign_dpop(
            "GET",
            &format!("{PUBLIC_ORIGIN}{uri}"),
            Some(&bob_dpop_token),
            None,
        );
        let req = Request::builder()
            .method("GET")
            .uri(uri)
            .header("host", HOST_HEADER)
            .header("authorization", format!("DPoP {bob_dpop_token}"))
            .header("dpop", dpop)
            .body(Body::empty())
            .unwrap();
        let resp = router.clone().oneshot(req).await.unwrap();
        assert_eq!(resp.status().as_u16(), 401);
    }

    // `/connection` metadata includes `interactive_auth`, `interactive_timeout_seconds`, and default `ssh_reuse = true`.
    {
        use axum::{body::Body, http::Request};
        use tower::ServiceExt;
        let path_only = format!("/api/v1/applications/{}/connection", app.id);
        let uri = format!("{path_only}?share={}", share.id);
        let htu = format!("{PUBLIC_ORIGIN}{path_only}");
        let mut nonce: Option<String> = None;
        for _ in 0..2 {
            let dpop = sign_dpop("GET", &htu, Some(&bob_dpop_token), nonce.as_deref());
            let req = Request::builder()
                .method("GET")
                .uri(&uri)
                .header("host", HOST_HEADER)
                .header("authorization", format!("DPoP {bob_dpop_token}"))
                .header("dpop", dpop)
                .body(Body::empty())
                .unwrap();
            let resp = router.clone().oneshot(req).await.unwrap();
            if resp.status().as_u16() == 401
                && let Some(c) = resp
                    .headers()
                    .get("dpop-nonce")
                    .and_then(|v| v.to_str().ok())
            {
                nonce = Some(c.to_owned());
                continue;
            }
            let (st, meta) = json_body(resp).await;
            assert_eq!(st, 200);
            assert_eq!(meta["parameters"]["interactive_auth"], "require_input");
            assert_eq!(meta["parameters"]["interactive_timeout_seconds"], 60);
            assert_eq!(meta["parameters"]["ssh_reuse"], true);
            break;
        }
    }

    // 3. Bob opens a live SSH WebSocket tunnel on the shared application (`?share=...`),
    //    authenticates local SSH key, and verifies the challenge routes to BOB (not Alice!).
    let tunnel_key =
        PrivateKey::random(&mut UnwrapErr(getrandom::SysRng), Algorithm::Ed25519).unwrap();
    let mut tunnel_pub = tunnel_key.public_key().clone();
    tunnel_pub.set_comment("");
    let tunnel_pub_openssh = tunnel_pub.to_openssh().unwrap();

    let path_only = format!("/api/v1/applications/{}/tunnel", app.id);
    let uri = format!("{path_only}?share={}", share.id);
    let htu = format!("{PUBLIC_ORIGIN}{path_only}");
    let mut nonce: Option<String> = None;
    let (ws_tcp, prebuf, conn_id, saw_interactive_hdr) = loop {
        let mut stream = TcpStream::connect(addr).await.unwrap();
        let dpop = sign_dpop("GET", &htu, Some(&bob_dpop_token), nonce.as_deref());
        let req = format!(
            "GET {uri} HTTP/1.1\r\n\
             Host: {HOST_HEADER}\r\n\
             Upgrade: websocket\r\n\
             Connection: Upgrade\r\n\
             Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\
             Sec-WebSocket-Version: 13\r\n\
             Authorization: DPoP {bob_dpop_token}\r\n\
             DPoP: {dpop}\r\n\
             Veilway-SSH-Public-Key: {tunnel_pub_openssh}\r\n\r\n"
        );
        stream.write_all(req.as_bytes()).await.unwrap();
        let mut buf = Vec::new();
        let header_end = loop {
            let mut chunk = [0u8; 1024];
            let n = stream.read(&mut chunk).await.unwrap();
            assert!(n > 0);
            buf.extend_from_slice(&chunk[..n]);
            if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                break pos + 4;
            }
        };
        let head_str = String::from_utf8_lossy(&buf[..header_end]).into_owned();
        if head_str.contains(" 401 ") {
            for line in head_str.split("\r\n") {
                if let Some((k, v)) = line.split_once(':')
                    && k.trim().eq_ignore_ascii_case("dpop-nonce")
                {
                    nonce = Some(v.trim().to_owned());
                }
            }
            if nonce.is_some() {
                continue;
            }
        }
        assert!(head_str.contains(" 101 "), "got: {head_str}");
        let mut cid = None;
        let mut interactive_hdr = false;
        for line in head_str.split("\r\n") {
            if let Some((k, v)) = line.split_once(':') {
                if k.trim().eq_ignore_ascii_case("veilway-connection-id") {
                    cid = Some(v.trim().parse::<uuid::Uuid>().unwrap());
                }
                if k.trim().eq_ignore_ascii_case("veilway-ssh-interactive") && v.trim() == "1" {
                    interactive_hdr = true;
                }
            }
        }
        let rest = buf.split_off(header_end);
        break (stream, rest, cid.unwrap(), interactive_hdr);
    };
    assert!(
        saw_interactive_hdr,
        "expected veilway-ssh-interactive: 1 header"
    );

    let ssh_duplex = open_ws_duplex_bridge(ws_tcp, prebuf).await;
    let mut ssh_client = client::connect_stream(
        Arc::new(client::Config::default()),
        ssh_duplex,
        AcceptAllGatewayKey,
    )
    .await
    .unwrap();
    let local_auth = ssh_client
        .authenticate_publickey(
            "veilway",
            russh::keys::PrivateKeyWithHashAlg::new(Arc::new(tunnel_key), None),
        )
        .await
        .unwrap();
    assert!(matches!(local_auth, client::AuthResult::Success));

    // Spawn channel open (which awaits upstream interactive verification completion) while Bob answers in browser!
    let exec_task = tokio::spawn(async move {
        let mut ch = ssh_client.channel_open_session().await.unwrap();
        ch.exec(true, b"whoami".as_slice()).await.unwrap();
        let mut out = Vec::new();
        while let Some(msg) = ch.wait().await {
            if let russh::ChannelMsg::Data { data } = msg {
                out.extend_from_slice(&data);
            }
        }
        let _ = ssh_client
            .disconnect(russh::Disconnect::ByApplication, "", "")
            .await;
        String::from_utf8(out).unwrap()
    });

    // Wait for challenge `conn_id` to appear in BOB's pending list (while Alice sees NONE!).
    let deadline = Instant::now() + Duration::from_secs(3);
    loop {
        let (_, bob_list) = json_body(
            local_req(
                &router,
                "GET",
                "/api/v1/account/ssh-challenges",
                BOB_SESSION_TOKEN,
                Value::Null,
            )
            .await,
        )
        .await;
        if bob_list["challenges"]
            .as_array()
            .unwrap()
            .iter()
            .any(|c| c["id"] == conn_id.to_string())
        {
            break;
        }
        assert!(
            Instant::now() < deadline,
            "timed out waiting for Bob's tunnel challenge"
        );
        tokio::time::sleep(Duration::from_millis(15)).await;
    }

    let (alice_probe, _) = json_body(
        local_req(
            &router,
            "GET",
            &format!("/api/v1/account/ssh-challenges/{conn_id}"),
            agent_identity::ADMIN_SESSION_TOKEN,
            Value::Null,
        )
        .await,
    )
    .await;
    assert_eq!(
        alice_probe, 404,
        "resource owner Alice must not see initiating member Bob's challenge"
    );

    let bob_ans = local_req(
        &router,
        "POST",
        &format!("/api/v1/account/ssh-challenges/{conn_id}/answer"),
        BOB_SESSION_TOKEN,
        json!({ "round": 2, "answers": ["842913"] }),
    )
    .await;
    assert_eq!(bob_ans.status().as_u16(), 204);

    let cmd_out = tokio::time::timeout(Duration::from_secs(4), exec_task)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(cmd_out, "EXEC_OK:whoami");

    // Verify ZERO interactive prompt text (`SECRET_PROMPT_MARKER`, `Verification code`) or OTP answer (`842913`)
    // ever leaked into `.vwrec` session activities or `live-feed`!
    tokio::time::sleep(Duration::from_millis(50)).await;
    let acts = store
        .read_session_activities(team.id, conn_id, Some(alice.id), 0, 50)
        .await
        .unwrap();
    let acts_json = serde_json::to_string(&acts).unwrap();
    assert!(!acts_json.contains("842913"));
    assert!(!acts_json.contains("SECRET_PROMPT_MARKER"));
    assert!(!acts_json.contains("Verification code"));

    let (_, feed_body) = json_body(
        local_req(
            &router,
            "GET",
            "/api/v1/workspaces/team-ssh/live-feed",
            agent_identity::ADMIN_SESSION_TOKEN,
            Value::Null,
        )
        .await,
    )
    .await;
    let feed_json = serde_json::to_string(&feed_body).unwrap();
    assert!(!feed_json.contains("842913"));
    assert!(!feed_json.contains("SECRET_PROMPT_MARKER"));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn oidc_mode_isolates_interactive_ssh_challenges_by_issuer_and_subject() {
    const OIDC_ORIGIN: &str = "http://127.0.0.1:43199";
    const OIDC_HOST: &str = "127.0.0.1:43199";
    const SUB_1_TOKEN: &str = "DDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDD";
    const SUB_2_TOKEN: &str = "EEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEE";

    let oidc_fixture = oidc_provider::Fixture::start().await;
    let mut cfg = oidc_fixture.config();
    cfg.redirect_uri = format!("{OIDC_ORIGIN}/api/v1/auth/callback");
    let admin_auth = AdminAuth::oidc(
        veilway_identity::OidcProvider::new(cfg).unwrap(),
        OidcAdminSettings {
            public_origin: OIDC_ORIGIN.into(),
            allowed_subjects: vec!["oidc-sub-alice".into(), "oidc-sub-bob".into()],
            session_ttl_seconds: 3600,
            allow_insecure_loopback: true,
        },
    )
    .unwrap();

    let (ssh_port, ssh_pin) = spawn_pam_ssh("oidc-pam-pw", "771122").await;
    let (_addr, router, store, _host_key, _dir) = start_gateway_with_auth(admin_auth).await;

    let now_ts = OffsetDateTime::now_utc().unix_timestamp();
    for (token, sub) in [
        (SUB_1_TOKEN, "oidc-sub-alice"),
        (SUB_2_TOKEN, "oidc-sub-bob"),
    ] {
        store
            .create_admin_session(
                &AdminSession {
                    id: uuid::Uuid::now_v7().to_string(),
                    token_hash: hash_token(token),
                    issuer: oidc_fixture.issuer.clone(),
                    subject: sub.into(),
                    display_name: Some(sub.into()),
                    created_at: now_ts,
                    expires_at: now_ts + 3600,
                    revoked_at: None,
                },
                None,
            )
            .await
            .unwrap();
    }

    let oidc_req = |method: &str, path: &str, token: &str, csrf: Option<&str>, body: Value| {
        let router = router.clone();
        let path = path.to_owned();
        let method = method.to_owned();
        let cookie = format!("veilway_admin={token}");
        let csrf = csrf.map(str::to_owned);
        async move {
            use axum::{body::Body, http::Request};
            use tower::ServiceExt;
            let mut b = Request::builder()
                .method(method.as_str())
                .uri(&path)
                .header("host", OIDC_HOST)
                .header("cookie", cookie);
            if let Some(c) = csrf {
                b = b
                    .header("origin", OIDC_ORIGIN)
                    .header("x-csrf-token", c)
                    .header("content-type", "application/json");
            }
            let req = if body.is_null() {
                b.body(Body::empty()).unwrap()
            } else {
                b.body(Body::from(body.to_string())).unwrap()
            };
            json_body(router.oneshot(req).await.unwrap()).await
        }
    };

    let (s1, sess_1) = oidc_req(
        "GET",
        "/api/v1/auth/session",
        SUB_1_TOKEN,
        None,
        Value::Null,
    )
    .await;
    assert_eq!(s1, 200);
    let csrf_1 = sess_1["csrf_token"].as_str().unwrap().to_owned();
    let (_, sess_2) = oidc_req(
        "GET",
        "/api/v1/auth/session",
        SUB_2_TOKEN,
        None,
        Value::Null,
    )
    .await;
    let csrf_2 = sess_2["csrf_token"].as_str().unwrap().to_owned();

    let ws = Workspace {
        id: WorkspaceId::new(),
        slug: "oidc-prod".into(),
        display_name: "OIDC Prod".into(),
        created_at: OffsetDateTime::now_utc(),
    };
    store.create_workspace(&ws).await.unwrap();
    let now = OffsetDateTime::now_utc();
    let cred = Credential {
        id: CredentialId::new(),
        workspace_id: ws.id,
        name: "oidc-ssh-pw".into(),
        kind: CredentialKind::Password,
        enabled: true,
        description: None,
        created_by: "oidc-sub-alice".into(),
        created_at: now,
        updated_at: now,
    };
    store
        .create_credential(
            &cred,
            &CredentialData::Password {
                username: None,
                password: "oidc-pam-pw".into(),
            },
        )
        .await
        .unwrap();
    let app = Application {
        id: ConnectorId::new(),
        workspace_id: ws.id,
        name: "oidc-bastion".into(),
        type_id: "ssh-tunnel".into(),
        config_schema_version: 1,
        config: json!({
            "host": "127.0.0.1",
            "port": ssh_port,
            "user": "ops",
            "host_key_sha256": ssh_pin,
            "authentication": "password",
            "interactive_auth": "require_input",
            "interactive_timeout_seconds": 60
        }),
        credential_bindings: BTreeMap::from([("primary".into(), format!("cred_{}", cred.id))]),
        network_bindings: BTreeMap::from([(
            "database".into(),
            NetworkBinding {
                transport: NetworkTransport::Tcp,
                host: "127.0.0.1".into(),
                port: ssh_port,
            },
        )]),
        operations: vec!["ssh.connect".into()],
        policy: ApplicationPolicy {
            enabled: true,
            max_duration_seconds: 300,
        },
        config_version: 1,
        connection_state: ApplicationConnectionState::Draft,
        legacy_kind: None,
        owner_user_id: None,
        created_by: None,
        created_at: now,
        updated_at: now,
    };
    store.create_application(&app, None, None).await.unwrap();

    // `oidc-sub-alice` initiates an interactive SSH check.
    let (st, started) = oidc_req(
        "POST",
        &format!(
            "/api/v1/workspaces/oidc-prod/applications/{}/ssh-checks",
            app.id
        ),
        SUB_1_TOKEN,
        Some(&csrf_1),
        json!({}),
    )
    .await;
    assert_eq!(st, 202);
    let check_id = started["check_id"].as_str().unwrap().to_owned();

    let deadline = Instant::now() + Duration::from_secs(3);
    loop {
        let (_, list_1) = oidc_req(
            "GET",
            "/api/v1/account/ssh-challenges",
            SUB_1_TOKEN,
            None,
            Value::Null,
        )
        .await;
        if list_1["challenges"]
            .as_array()
            .unwrap()
            .iter()
            .any(|c| c["id"] == check_id)
        {
            break;
        }
        assert!(
            Instant::now() < deadline,
            "timed out waiting for OIDC challenge"
        );
        tokio::time::sleep(Duration::from_millis(15)).await;
    }

    // `oidc-sub-bob` under the same OIDC issuer cannot see or answer `oidc-sub-alice`'s challenge!
    let (_, list_2) = oidc_req(
        "GET",
        "/api/v1/account/ssh-challenges",
        SUB_2_TOKEN,
        None,
        Value::Null,
    )
    .await;
    assert_eq!(list_2["challenges"].as_array().unwrap().len(), 0);
    let (hijack_st, _) = oidc_req(
        "POST",
        &format!("/api/v1/account/ssh-challenges/{check_id}/answer"),
        SUB_2_TOKEN,
        Some(&csrf_2),
        json!({ "round": 2, "answers": ["771122"] }),
    )
    .await;
    assert_eq!(hijack_st, 404);

    // `oidc-sub-alice` answers Round 2 and brings the application to `Connected`!
    let (ans_st, _) = oidc_req(
        "POST",
        &format!("/api/v1/account/ssh-challenges/{check_id}/answer"),
        SUB_1_TOKEN,
        Some(&csrf_1),
        json!({ "round": 2, "answers": ["771122"] }),
    )
    .await;
    assert_eq!(ans_st, 204);

    let deadline = Instant::now() + Duration::from_secs(3);
    loop {
        let (_, poll) = oidc_req(
            "GET",
            &format!(
                "/api/v1/workspaces/oidc-prod/applications/{}/ssh-checks/{check_id}",
                app.id
            ),
            SUB_1_TOKEN,
            None,
            Value::Null,
        )
        .await;
        if poll["status"] == "succeeded" {
            break;
        }
        assert!(
            Instant::now() < deadline,
            "OIDC check did not succeed: {poll}"
        );
        tokio::time::sleep(Duration::from_millis(15)).await;
    }

    let updated = store.get_application(ws.id, app.id).await.unwrap().unwrap();
    assert!(updated.connection_state.permits_execution(1));
}
