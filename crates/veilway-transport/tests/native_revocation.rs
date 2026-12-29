//! End-to-end live WebSocket tunnel revocation tests across all eight
//! post-commit revocation events and slow SSH channel cleanup (ADR-0031).

#[path = "support/agent_identity.rs"]
mod agent_identity;

use std::{
    collections::BTreeMap,
    sync::Arc,
    time::{Duration, Instant},
};

use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use p256::ecdsa::{Signature, SigningKey, signature::Signer};
use russh::{
    Channel, ChannelId, MethodKind, MethodSet,
    client::{self, Handle as ClientHandle},
    keys::{
        Algorithm, HashAlg, PrivateKey, PrivateKeyWithHashAlg, PublicKeyOrCertificate,
        ssh_key::rand_core::UnwrapErr,
    },
    server,
};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use time::OffsetDateTime;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    sync::mpsc,
};
use veilway_domain::*;
use veilway_persistence::{
    AdminMutationContext, MasterKey, SqliteStore, connect_and_migrate,
    connection_audit::ConnectionAuditFilter, device_enrollments::StartEnrollment,
};
use veilway_transport::{AppState, SshHostKey};

const TEST_PUBLIC_ORIGIN: &str = "https://127.0.0.1:8443";
const TEST_HOST_HEADER: &str = "127.0.0.1:8443";

fn local_actor(user: UserId) -> AdminMutationContext {
    AdminMutationContext {
        issuer: "veilway:local".into(),
        subject: user.to_string(),
        session_id: None,
        request_id: uuid::Uuid::new_v4().to_string(),
        method: "POST".into(),
        route_template: "/api/v1/test".into(),
    }
}

struct EnrolledDevice {
    installation_id: AgentId,
    user_id: UserId,
    signing_key: SigningKey,
    public_jwk: Value,
    jkt: String,
}

impl EnrolledDevice {
    async fn enroll(store: &SqliteStore, personal: &Workspace, user: UserId) -> Self {
        let signing_key = loop {
            let mut raw = [0_u8; 32];
            getrandom::fill(&mut raw).expect("OS RNG");
            if let Ok(key) = SigningKey::from_slice(&raw) {
                break key;
            }
        };
        let point = signing_key.verifying_key().to_encoded_point(false);
        let x = URL_SAFE_NO_PAD.encode(point.x().expect("P-256 x"));
        let y = URL_SAFE_NO_PAD.encode(point.y().expect("P-256 y"));
        let canonical = format!(r#"{{"crv":"P-256","kty":"EC","x":"{x}","y":"{y}"}}"#);
        let jkt = URL_SAFE_NO_PAD.encode(Sha256::digest(canonical.as_bytes()));
        let public_jwk = json!({"kty": "EC", "crv": "P-256", "x": x, "y": y});
        let poll_hash = hash_token(&uuid::Uuid::new_v4().to_string());
        let input = StartEnrollment {
            workspace: personal.clone(),
            registration_id: uuid::Uuid::new_v4().to_string(),
            device_name: "Workstation".into(),
            client_name: "codex".into(),
            public_key_jwk: public_jwk.clone(),
            device_code_hash: poll_hash.clone(),
            requested_user_id: Some(user),
        };
        let receipt = |nonce: Option<String>| DpopProofReceipt {
            jkt: jkt.clone(),
            jti_hash: hash_token(&uuid::Uuid::new_v4().to_string()),
            issued_at: OffsetDateTime::now_utc().unix_timestamp(),
            nonce,
        };
        let nonce = match store
            .start_device_enrollment(input.clone(), &receipt(None), &DpopReplayPolicy::default())
            .await
            .unwrap()
        {
            DpopOutcome::UseNonce(n) => n.nonce,
            _ => panic!("expected start nonce"),
        };
        let enrollment = match store
            .start_device_enrollment(input, &receipt(Some(nonce)), &DpopReplayPolicy::default())
            .await
            .unwrap()
        {
            DpopOutcome::Granted(e) => e,
            _ => panic!("expected enrollment"),
        };
        store
            .decide_device_enrollment(
                &enrollment.id,
                enrollment.version,
                true,
                None,
                &local_actor(user),
            )
            .await
            .unwrap();
        let policy = ClientKeySessionPolicy {
            audience: agent_identity::AUDIENCE.into(),
            scopes: vec![SessionScope::McpAccess],
            max_session_ttl_minutes: 15,
        };
        let poll_nonce = match store
            .poll_device_enrollment(
                &enrollment.id,
                &poll_hash,
                &receipt(None),
                &DpopReplayPolicy::default(),
                &policy,
            )
            .await
            .unwrap()
        {
            DpopOutcome::UseNonce(n) => n.nonce,
            _ => panic!("expected poll nonce"),
        };
        let granted = match store
            .poll_device_enrollment(
                &enrollment.id,
                &poll_hash,
                &receipt(Some(poll_nonce)),
                &DpopReplayPolicy::default(),
                &policy,
            )
            .await
            .unwrap()
        {
            DpopOutcome::Granted(v) => v,
            _ => panic!("expected installation"),
        };
        let installation_id: AgentId = granted["installation"]["id"]
            .as_str()
            .unwrap()
            .parse()
            .unwrap();
        Self {
            installation_id,
            user_id: user,
            signing_key,
            public_jwk,
            jkt,
        }
    }

    fn sign_dpop(
        &self,
        method: &str,
        htu: &str,
        access_token: Option<&str>,
        nonce: Option<&str>,
    ) -> String {
        let header = json!({"alg": "ES256", "typ": "dpop+jwt", "jwk": self.public_jwk});
        let mut claims = json!({
            "htm": method,
            "htu": htu,
            "iat": OffsetDateTime::now_utc().unix_timestamp(),
            "jti": uuid::Uuid::new_v4().to_string(),
        });
        if let Some(token) = access_token {
            claims["ath"] = Value::String(URL_SAFE_NO_PAD.encode(Sha256::digest(token.as_bytes())));
        }
        if let Some(nonce) = nonce {
            claims["nonce"] = Value::String(nonce.to_owned());
        }
        let signing_input = format!(
            "{}.{}",
            URL_SAFE_NO_PAD.encode(serde_json::to_vec(&header).unwrap()),
            URL_SAFE_NO_PAD.encode(serde_json::to_vec(&claims).unwrap())
        );
        let sig: Signature = self.signing_key.sign(signing_input.as_bytes());
        format!("{signing_input}.{}", URL_SAFE_NO_PAD.encode(sig.to_bytes()))
    }

    async fn issue_token(&self, router: &axum::Router) -> String {
        use axum::{body::Body, http::Request};
        use tower::ServiceExt;

        let uri = "/api/v1/auth/token";
        let htu = format!("{TEST_PUBLIC_ORIGIN}{uri}");
        let body = json!({
            "installation_id": self.installation_id,
            "user_id": self.user_id,
            "client_type": "codex",
        })
        .to_string();
        let mut nonce: Option<String> = None;
        for _ in 0..2 {
            let dpop = self.sign_dpop("POST", &htu, None, nonce.as_deref());
            let req = Request::builder()
                .method("POST")
                .uri(uri)
                .header("host", TEST_HOST_HEADER)
                .header("content-type", "application/json")
                .header("dpop", dpop)
                .body(Body::from(body.clone()))
                .unwrap();
            let resp = router.clone().oneshot(req).await.unwrap();
            if resp.status().as_u16() == 400
                && let Some(challenge) = resp
                    .headers()
                    .get("dpop-nonce")
                    .and_then(|v| v.to_str().ok())
            {
                nonce = Some(challenge.to_owned());
                continue;
            }
            assert_eq!(resp.status().as_u16(), 201, "issue token for {}", self.jkt);
            let bytes = axum::body::to_bytes(resp.into_body(), 1 << 20)
                .await
                .unwrap();
            let parsed: Value = serde_json::from_slice(&bytes).unwrap();
            return parsed["session_token"].as_str().unwrap().to_owned();
        }
        panic!("token issuance did not complete after nonce retry");
    }
}

async fn start_gateway() -> (
    std::net::SocketAddr,
    axum::Router,
    Arc<SqliteStore>,
    tempfile::TempDir,
) {
    let dir = tempfile::tempdir().unwrap();
    let pool = connect_and_migrate("sqlite::memory:").await.unwrap();
    let store = Arc::new(SqliteStore::with_master_key(
        pool,
        MasterKey::from_bytes([42; 32]),
    ));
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
        TEST_PUBLIC_ORIGIN.to_owned(),
        30,
        DpopReplayPolicy::default(),
    )
    .expect("test AgentAuth on IP literal");
    let state = AppState {
        agent_auth,
        store: store.clone(),
        gateway,
        authorizer,
        audit,
        proxy_credential,
        admin_auth: veilway_transport::admin_auth::AdminAuth::local("http://127.0.0.1:8080", true)
            .expect("loopback local admin auth"),
        ssh_challenges: Default::default(),
        approval: veilway_transport::experimental_approval::ApprovalRuntime::lazy_in_memory(
            store.cloned_keyring(),
            Some(store.live_feed_hub()),
        ),
    };
    let ssh_host_key = SshHostKey::load(dir.path()).unwrap();
    let router =
        veilway_transport::build_router_with_web(state, None).layer(axum::Extension(ssh_host_key));
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let served = router.clone();
    tokio::spawn(async move {
        let _ = axum::serve(listener, served).await;
    });
    (addr, router, store, dir)
}

/// Minimal RFC 6455 client over raw TcpStream for testing WebSocket tunnel
/// upgrades, binary frames, and close frames without external dev-dependencies.
struct RawWsClient {
    stream: TcpStream,
    buf: Vec<u8>,
    connection_id: uuid::Uuid,
}

impl RawWsClient {
    async fn connect(
        addr: std::net::SocketAddr,
        device: &EnrolledDevice,
        token: &str,
        app_id: ConnectorId,
        share: Option<ApplicationShareId>,
        extra_header: (&str, &str),
    ) -> Self {
        let path_only = format!("/api/v1/applications/{app_id}/tunnel");
        let uri = match share {
            Some(s) => format!("{path_only}?share={s}"),
            None => path_only.clone(),
        };
        let htu = format!("{TEST_PUBLIC_ORIGIN}{path_only}");
        let mut nonce: Option<String> = None;
        for _ in 0..2 {
            let mut stream = TcpStream::connect(addr).await.unwrap();
            let dpop = device.sign_dpop("GET", &htu, Some(token), nonce.as_deref());
            let req = format!(
                "GET {uri} HTTP/1.1\r\n\
                 Host: {TEST_HOST_HEADER}\r\n\
                 Upgrade: websocket\r\n\
                 Connection: Upgrade\r\n\
                 Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\
                 Sec-WebSocket-Version: 13\r\n\
                 Authorization: DPoP {token}\r\n\
                 DPoP: {dpop}\r\n\
                 {}: {}\r\n\r\n",
                extra_header.0, extra_header.1
            );
            stream.write_all(req.as_bytes()).await.unwrap();
            let mut buf = Vec::with_capacity(4096);
            let header_end = loop {
                let mut chunk = [0_u8; 1024];
                let n = stream.read(&mut chunk).await.unwrap();
                assert!(n > 0, "unexpected EOF reading WS upgrade headers");
                buf.extend_from_slice(&chunk[..n]);
                if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                    break pos + 4;
                }
            };
            let head_str = String::from_utf8_lossy(&buf[..header_end]).into_owned();
            let lines: Vec<&str> = head_str.split("\r\n").collect();
            let status_line = lines[0];
            if status_line.contains(" 401 ") {
                for &line in &lines[1..] {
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
            assert!(
                status_line.contains(" 101 "),
                "expected 101 Switching Protocols, got: {head_str}"
            );
            let mut connection_id = None;
            for &line in &lines[1..] {
                if let Some((k, v)) = line.split_once(':')
                    && k.trim().eq_ignore_ascii_case("veilway-connection-id")
                {
                    connection_id = Some(v.trim().parse::<uuid::Uuid>().unwrap());
                }
            }
            let remaining = buf.split_off(header_end);
            return Self {
                stream,
                buf: remaining,
                connection_id: connection_id.expect("veilway-connection-id header"),
            };
        }
        panic!("WebSocket upgrade did not succeed after DPoP nonce retry");
    }

    async fn ensure(&mut self, needed: usize) {
        let cur = self.buf.len();
        while self.buf.len() < needed {
            let mut tmp = [0_u8; 4096];
            let n = self.stream.read(&mut tmp).await.unwrap();
            assert!(
                n > 0,
                "unexpected EOF waiting for {needed} WS bytes (had {cur})"
            );
            self.buf.extend_from_slice(&tmp[..n]);
        }
    }

    async fn read_next_frame(&mut self) -> (u8, Vec<u8>) {
        self.ensure(2).await;
        let opcode = self.buf[0] & 0x0f;
        let masked = (self.buf[1] & 0x80) != 0;
        let len_code = (self.buf[1] & 0x7f) as usize;
        let (mut offset, payload_len) = if len_code == 126 {
            self.ensure(4).await;
            (4, u16::from_be_bytes([self.buf[2], self.buf[3]]) as usize)
        } else if len_code == 127 {
            self.ensure(10).await;
            let mut bytes = [0_u8; 8];
            bytes.copy_from_slice(&self.buf[2..10]);
            (10, u64::from_be_bytes(bytes) as usize)
        } else {
            (2, len_code)
        };
        let mask = if masked {
            self.ensure(offset + 4).await;
            let m = [
                self.buf[offset],
                self.buf[offset + 1],
                self.buf[offset + 2],
                self.buf[offset + 3],
            ];
            offset += 4;
            Some(m)
        } else {
            None
        };
        self.ensure(offset + payload_len).await;
        let mut payload = self.buf[offset..offset + payload_len].to_vec();
        if let Some(m) = mask {
            for (i, b) in payload.iter_mut().enumerate() {
                *b ^= m[i % 4];
            }
        }
        self.buf.drain(..offset + payload_len);
        (opcode, payload)
    }

    async fn send_masked_binary(&mut self, payload: &[u8]) -> std::io::Result<()> {
        let mask = [0x12, 0x34, 0x56, 0x78];
        let mut frame = Vec::with_capacity(14 + payload.len());
        frame.push(0x82); // FIN + Binary
        if payload.len() < 126 {
            frame.push(0x80 | (payload.len() as u8));
        } else if payload.len() <= u16::MAX as usize {
            frame.push(0x80 | 126);
            frame.extend_from_slice(&(payload.len() as u16).to_be_bytes());
        } else {
            frame.push(0x80 | 127);
            frame.extend_from_slice(&(payload.len() as u64).to_be_bytes());
        }
        frame.extend_from_slice(&mask);
        for (i, b) in payload.iter().enumerate() {
            frame.push(*b ^ mask[i % 4]);
        }
        self.stream.write_all(&frame).await
    }

    async fn wait_for_close(&mut self) -> (u16, String) {
        loop {
            let (opcode, payload) = self.read_next_frame().await;
            if opcode == 0x8 {
                assert!(payload.len() >= 2, "expected status code in WS Close frame");
                let code = u16::from_be_bytes([payload[0], payload[1]]);
                let reason = String::from_utf8_lossy(&payload[2..]).into_owned();
                return (code, reason);
            }
        }
    }
}

async fn wait_established(store: &SqliteStore, workspace: WorkspaceId, session_id: uuid::Uuid) {
    let deadline = Instant::now() + Duration::from_secs(2);
    loop {
        if let Some(record) = store
            .connection_audit(
                workspace,
                &ConnectionAuditFilter::default(),
                Some(session_id),
            )
            .await
            .unwrap()
            .into_iter()
            .next()
        {
            if let Some(reason) = &record.close_reason {
                panic!("session {session_id} closed before establish: {reason}");
            }
            if record.established_at.is_some() {
                return;
            }
        }
        assert!(
            Instant::now() < deadline,
            "timed out waiting for connection session {session_id} to establish"
        );
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
}

async fn wait_recorded_close_reason(
    store: &SqliteStore,
    workspace: WorkspaceId,
    session_id: uuid::Uuid,
) -> String {
    let deadline = Instant::now() + Duration::from_secs(4);
    loop {
        if let Some(record) = store
            .connection_audit(
                workspace,
                &ConnectionAuditFilter::default(),
                Some(session_id),
            )
            .await
            .unwrap()
            .into_iter()
            .next()
            && let Some(reason) = record.close_reason
        {
            return reason;
        }
        assert!(
            Instant::now() < deadline,
            "timed out waiting for connection session {session_id} close_reason"
        );
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
}

async fn open_live(
    addr: std::net::SocketAddr,
    router: &axum::Router,
    store: &SqliteStore,
    dev: &EnrolledDevice,
    app_id: ConnectorId,
    share: Option<ApplicationShareId>,
    ws: WorkspaceId,
) -> RawWsClient {
    let verifier = tunnel_verifier();
    let token = dev.issue_token(router).await;
    let client = RawWsClient::connect(
        addr,
        dev,
        &token,
        app_id,
        share,
        ("Veilway-Tunnel-Verifier", &verifier),
    )
    .await;
    wait_established(store, ws, client.connection_id).await;
    client
}

fn tunnel_verifier() -> String {
    let h = Sha256::digest(b"tunnel-client-secret");
    URL_SAFE_NO_PAD.encode(Sha256::digest(h))
}

fn make_http_app(workspace_id: WorkspaceId, owner: UserId, cred: CredentialId) -> Application {
    let now = OffsetDateTime::now_utc();
    let mut credential_bindings = BTreeMap::new();
    credential_bindings.insert("primary".into(), format!("cred_{cred}"));
    Application {
        id: ConnectorId::new(),
        workspace_id,
        name: "orders-http".into(),
        type_id: "http-tunnel".into(),
        config_schema_version: 1,
        config: json!({
            "host": "127.0.0.1",
            "port": 18080,
            "scheme": "http",
            "authentication": "bearer",
            "allowed_path_prefix": "/",
        }),
        credential_bindings,
        network_bindings: BTreeMap::from([(
            "database".into(),
            NetworkBinding {
                transport: NetworkTransport::Tcp,
                host: "127.0.0.1".into(),
                port: 18080,
            },
        )]),
        operations: vec!["http.connect".into()],
        policy: ApplicationPolicy {
            enabled: true,
            max_duration_seconds: 30,
        },
        config_version: 1,
        connection_state: ApplicationConnectionState::Connected {
            checked_config_version: 1,
            checked_at: now,
            latency_ms: Some(1),
            message: None,
        },
        legacy_kind: None,
        owner_user_id: Some(owner),
        created_by: Some(owner),
        created_at: now,
        updated_at: now,
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn all_eight_revocations_disconnect_live_native_tunnels_post_commit_under_200ms() {
    let (addr, router, store, _dir) = start_gateway().await;
    let owner = agent_identity::seed_local_admin(&store).await;
    let owner_personal = store
        .get_workspace_by_slug(&format!("ws-{}", owner.id))
        .await
        .unwrap();

    let team = Workspace {
        id: WorkspaceId::new(),
        slug: "team-ops".into(),
        display_name: "Team Ops".into(),
        created_at: OffsetDateTime::now_utc(),
    };
    store.create_user_workspace(&team, owner.id).await.unwrap();
    let js = store
        .workspace_join_settings(team.id, owner.id)
        .await
        .unwrap();
    store
        .update_workspace_join_settings(
            team.id,
            owner.id,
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
        .rotate_workspace_invite_code(team.id, owner.id, "1234567890abcdef")
        .await
        .unwrap();
    let (alice, _) = store
        .register_with_join_code("1234567890abcdef", "alice", "Alice", "$argon2id$fixture")
        .await
        .unwrap();
    let alice_personal = store
        .get_workspace_by_slug(&format!("ws-{}", alice.id))
        .await
        .unwrap();

    let owner_dev1 = EnrolledDevice::enroll(&store, &owner_personal, owner.id).await;
    let owner_dev2 = EnrolledDevice::enroll(&store, &owner_personal, owner.id).await;
    let alice_dev = EnrolledDevice::enroll(&store, &alice_personal, alice.id).await;

    let now = OffsetDateTime::now_utc();
    let cred = Credential {
        id: CredentialId::new(),
        workspace_id: owner_personal.id,
        name: "api-token".into(),
        kind: CredentialKind::Token,
        description: None,
        enabled: true,
        created_by: format!("user:{}", owner.id),
        created_at: now,
        updated_at: now,
    };
    store
        .create_credential(
            &cred,
            &CredentialData::Token {
                secret: "initial-secret-token".into(),
            },
        )
        .await
        .unwrap();

    let mut app = make_http_app(owner_personal.id, owner.id, cred.id);
    store
        .create_application(&app, Some(owner.id), None)
        .await
        .unwrap();
    let share1 = store
        .create_application_share(app.id, team.id, owner.id)
        .await
        .unwrap();

    // 1. Application disable (+ immediate re-enable!) via HTTP management PUT ->
    //    "application_disabled" under 200ms even though watch::channel coalesces re-enable.
    let mut ws1 = open_live(
        addr,
        &router,
        &store,
        &owner_dev1,
        app.id,
        None,
        owner_personal.id,
    )
    .await;
    let t0 = Instant::now();
    for enabled in [false, true] {
        use axum::{body::Body, http::Request};
        use tower::ServiceExt;
        let csrf = agent_identity::admin_csrf_token(agent_identity::ADMIN_SESSION_TOKEN);
        let req = Request::builder()
            .method("PUT")
            .uri(format!(
                "/api/v1/workspaces/{}/applications/{}/policy",
                owner_personal.slug, app.id
            ))
            .header("host", "127.0.0.1:8080")
            .header("origin", "http://127.0.0.1:8080")
            .header(
                "cookie",
                format!("veilway_admin={}", agent_identity::ADMIN_SESSION_TOKEN),
            )
            .header("x-csrf-token", csrf)
            .header("content-type", "application/json")
            .body(Body::from(
                json!({"enabled": enabled, "max_duration_seconds": 30}).to_string(),
            ))
            .unwrap();
        let resp = router.clone().oneshot(req).await.unwrap();
        assert_eq!(resp.status().as_u16(), 204);
    }
    let (code, reason) = tokio::time::timeout(Duration::from_millis(200), ws1.wait_for_close())
        .await
        .expect("disable must close WebSocket post-commit well before 1s poll");
    assert_eq!((code, reason.as_str()), (1011, "application_disabled"));
    assert!(t0.elapsed() < Duration::from_millis(200));
    assert_eq!(
        wait_recorded_close_reason(&store, owner_personal.id, ws1.connection_id).await,
        "application_disabled"
    );

    // 2. Application config modification -> "application_changed" under 200ms.
    let mut ws2 = open_live(
        addr,
        &router,
        &store,
        &owner_dev1,
        app.id,
        None,
        owner_personal.id,
    )
    .await;
    app.config["port"] = json!(18081);
    app = store.update_application(&app, Some(1), None).await.unwrap();
    let (code, reason) = tokio::time::timeout(Duration::from_millis(200), ws2.wait_for_close())
        .await
        .expect("config update must close WebSocket post-commit under 200ms");
    assert_eq!((code, reason.as_str()), (1011, "application_changed"));
    assert_eq!(
        wait_recorded_close_reason(&store, owner_personal.id, ws2.connection_id).await,
        "application_changed"
    );
    store
        .set_application_connection_state(
            owner_personal.id,
            app.id,
            app.config_version,
            ApplicationConnectionState::Connected {
                checked_config_version: app.config_version,
                checked_at: OffsetDateTime::now_utc(),
                latency_ms: Some(1),
                message: None,
            },
        )
        .await
        .unwrap();

    // 3. Delete application share -> "access_revoked" under 200ms.
    let mut ws3 = open_live(
        addr,
        &router,
        &store,
        &alice_dev,
        app.id,
        Some(share1.id),
        team.id,
    )
    .await;
    store
        .delete_application_share(app.id, team.id, share1.id, owner.id)
        .await
        .unwrap();
    let (code, reason) = tokio::time::timeout(Duration::from_millis(200), ws3.wait_for_close())
        .await
        .expect("unshare must close WebSocket post-commit under 200ms");
    assert_eq!((code, reason.as_str()), (1011, "access_revoked"));
    assert_eq!(
        wait_recorded_close_reason(&store, team.id, ws3.connection_id).await,
        "access_revoked"
    );

    // Re-share for member removal test.
    let share2 = store
        .create_application_share(app.id, team.id, owner.id)
        .await
        .unwrap();

    // 4. Remove shared space member -> "access_revoked" under 200ms.
    let mut ws4 = open_live(
        addr,
        &router,
        &store,
        &alice_dev,
        app.id,
        Some(share2.id),
        team.id,
    )
    .await;
    let members = store.list_workspace_members(team.id).await.unwrap();
    let alice_m = members.iter().find(|m| m.user.id == alice.id).unwrap();
    store
        .update_workspace_member(
            team.id,
            owner.id,
            alice.id,
            alice_m.version,
            WorkspaceRole::Member,
            false,
        )
        .await
        .unwrap();
    let (code, reason) = tokio::time::timeout(Duration::from_millis(200), ws4.wait_for_close())
        .await
        .expect("member removal must close WebSocket post-commit under 200ms");
    assert_eq!((code, reason.as_str()), (1011, "access_revoked"));
    assert_eq!(
        wait_recorded_close_reason(&store, team.id, ws4.connection_id).await,
        "access_revoked"
    );

    // 5. Rotate bound credential -> "credentials_changed" under 200ms.
    let mut ws5 = open_live(
        addr,
        &router,
        &store,
        &owner_dev1,
        app.id,
        None,
        owner_personal.id,
    )
    .await;
    store
        .update_user_credential(
            &cred,
            Some(&CredentialData::Token {
                secret: "rotated-secret-token".into(),
            }),
            owner.id,
        )
        .await
        .unwrap();
    let (code, reason) = tokio::time::timeout(Duration::from_millis(200), ws5.wait_for_close())
        .await
        .expect("credential rotation must close WebSocket post-commit under 200ms");
    assert_eq!((code, reason.as_str()), (1011, "credentials_changed"));
    assert_eq!(
        wait_recorded_close_reason(&store, owner_personal.id, ws5.connection_id).await,
        "credentials_changed"
    );

    // 6. Disable bound credential -> "credentials_unavailable" under 200ms.
    let mut ws6 = open_live(
        addr,
        &router,
        &store,
        &owner_dev1,
        app.id,
        None,
        owner_personal.id,
    )
    .await;
    store
        .set_credential_enabled(owner_personal.id, cred.id, Some(owner.id), false)
        .await
        .unwrap();
    let (code, reason) = tokio::time::timeout(Duration::from_millis(200), ws6.wait_for_close())
        .await
        .expect("credential disable must close WebSocket post-commit under 200ms");
    assert_eq!((code, reason.as_str()), (1011, "credentials_unavailable"));
    assert_eq!(
        wait_recorded_close_reason(&store, owner_personal.id, ws6.connection_id).await,
        "credentials_unavailable"
    );
    store
        .set_credential_enabled(owner_personal.id, cred.id, Some(owner.id), true)
        .await
        .unwrap();

    // 7. Revoke device installation -> "device_revoked" under 200ms.
    let mut ws7 = open_live(
        addr,
        &router,
        &store,
        &owner_dev2,
        app.id,
        None,
        owner_personal.id,
    )
    .await;
    store
        .revoke_installation(
            owner_personal.id,
            owner_dev2.installation_id,
            &local_actor(owner.id),
        )
        .await
        .unwrap();
    let (code, reason) = tokio::time::timeout(Duration::from_millis(200), ws7.wait_for_close())
        .await
        .expect("device revocation must close WebSocket post-commit under 200ms");
    assert_eq!((code, reason.as_str()), (1011, "device_revoked"));
    assert_eq!(
        wait_recorded_close_reason(&store, owner_personal.id, ws7.connection_id).await,
        "device_revoked"
    );

    // 8a. Deactivate local user account -> "device_revoked" under 200ms.
    let alice_cred = Credential {
        id: CredentialId::new(),
        workspace_id: alice_personal.id,
        name: "alice-token".into(),
        kind: CredentialKind::Token,
        description: None,
        enabled: true,
        created_by: format!("user:{}", alice.id),
        created_at: now,
        updated_at: now,
    };
    store
        .create_credential(
            &alice_cred,
            &CredentialData::Token {
                secret: "alice-secret".into(),
            },
        )
        .await
        .unwrap();
    let alice_app = make_http_app(alice_personal.id, alice.id, alice_cred.id);
    store
        .create_application(&alice_app, Some(alice.id), None)
        .await
        .unwrap();
    let mut ws8a = open_live(
        addr,
        &router,
        &store,
        &alice_dev,
        alice_app.id,
        None,
        alice_personal.id,
    )
    .await;
    store
        .update_user_profile(alice.id, None, Some(false), None)
        .await
        .unwrap();
    let (code, reason) = tokio::time::timeout(Duration::from_millis(200), ws8a.wait_for_close())
        .await
        .expect("user deactivation must close WebSocket post-commit under 200ms");
    assert_eq!((code, reason.as_str()), (1011, "device_revoked"));
    assert_eq!(
        wait_recorded_close_reason(&store, alice_personal.id, ws8a.connection_id).await,
        "device_revoked"
    );

    // 8b. Delete application -> "application_removed" under 200ms.
    let mut ws8b = open_live(
        addr,
        &router,
        &store,
        &owner_dev1,
        app.id,
        None,
        owner_personal.id,
    )
    .await;
    store
        .delete_application(owner_personal.id, app.id, None)
        .await
        .unwrap();
    let (code, reason) = tokio::time::timeout(Duration::from_millis(200), ws8b.wait_for_close())
        .await
        .expect("application delete must close WebSocket post-commit under 200ms");
    assert_eq!((code, reason.as_str()), (1011, "application_removed"));
    assert_eq!(
        wait_recorded_close_reason(&store, owner_personal.id, ws8b.connection_id).await,
        "application_removed"
    );
}

struct SlowUpstreamSsh;

impl server::Handler for SlowUpstreamSsh {
    type Error = russh::Error;

    async fn auth_password(
        &mut self,
        user: &str,
        password: &str,
    ) -> Result<server::Auth, Self::Error> {
        if user == "deploy" && password == "ssh-secret-1" {
            Ok(server::Auth::Accept)
        } else {
            Ok(server::Auth::reject())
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
        _data: &[u8],
        session: &mut server::Session,
    ) -> Result<(), Self::Error> {
        session.channel_success(channel)?;
        session.data(channel, b"running\n".to_vec())?;
        Ok(())
    }

    async fn signal(
        &mut self,
        channel: ChannelId,
        _signal: russh::Sig,
        session: &mut server::Session,
    ) -> Result<(), Self::Error> {
        // Simulate a slow remote process taking 1.2s to terminate on SIGTERM so
        // sequential cleanup would stall WebSocket disconnection past 1.2s.
        let handle = session.handle();
        tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(1200)).await;
            let _ = handle.exit_status_request(channel, 0).await;
            let _ = handle.close(channel).await;
        });
        Ok(())
    }
}

struct AcceptAnyGatewayHostKey;

impl client::Handler for AcceptAnyGatewayHostKey {
    type Error = russh::Error;

    async fn check_server_key(
        &mut self,
        _key: &PublicKeyOrCertificate,
    ) -> Result<bool, Self::Error> {
        Ok(true)
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn urgent_ssh_revocation_closes_client_websocket_concurrently_with_slow_upstream_cleanup() {
    let (addr, router, store, _dir) = start_gateway().await;
    let owner = agent_identity::seed_local_admin(&store).await;
    let owner_personal = store
        .get_workspace_by_slug(&format!("ws-{}", owner.id))
        .await
        .unwrap();
    let owner_dev = EnrolledDevice::enroll(&store, &owner_personal, owner.id).await;

    // Start a real local upstream SSH server whose running command takes 1.2s to close on SIGTERM.
    let upstream_key =
        PrivateKey::random(&mut UnwrapErr(getrandom::SysRng), Algorithm::Ed25519).unwrap();
    let upstream_pin = upstream_key
        .public_key()
        .fingerprint(HashAlg::Sha256)
        .to_string();
    let upstream_cfg = Arc::new(server::Config {
        keys: vec![upstream_key],
        methods: MethodSet::from(&[MethodKind::Password][..]),
        auth_rejection_time_initial: Some(Duration::ZERO),
        auth_rejection_time: Duration::ZERO,
        ..Default::default()
    });
    let upstream_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let upstream_port = upstream_listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        while let Ok((socket, _)) = upstream_listener.accept().await {
            let cfg = upstream_cfg.clone();
            tokio::spawn(async move {
                if let Ok(session) = server::run_stream(cfg, socket, SlowUpstreamSsh).await {
                    let _ = session.await;
                }
            });
        }
    });

    let now = OffsetDateTime::now_utc();
    let cred = Credential {
        id: CredentialId::new(),
        workspace_id: owner_personal.id,
        name: "ssh-pass".into(),
        kind: CredentialKind::Password,
        description: None,
        enabled: true,
        created_by: format!("user:{}", owner.id),
        created_at: now,
        updated_at: now,
    };
    store
        .create_credential(
            &cred,
            &CredentialData::Password {
                username: Some("deploy".into()),
                password: "ssh-secret-1".into(),
            },
        )
        .await
        .unwrap();
    let mut credential_bindings = BTreeMap::new();
    credential_bindings.insert("primary".into(), format!("cred_{}", cred.id));
    let ssh_app = Application {
        id: ConnectorId::new(),
        workspace_id: owner_personal.id,
        name: "prod-ssh".into(),
        type_id: "ssh-tunnel".into(),
        config_schema_version: 1,
        config: json!({
            "host": "127.0.0.1",
            "port": upstream_port,
            "user": "deploy",
            "authentication": "password",
            "host_key_sha256": upstream_pin,
        }),
        credential_bindings,
        network_bindings: BTreeMap::from([(
            "database".into(),
            NetworkBinding {
                transport: NetworkTransport::Tcp,
                host: "127.0.0.1".into(),
                port: upstream_port,
            },
        )]),
        operations: vec!["ssh.connect".into()],
        policy: ApplicationPolicy {
            enabled: true,
            max_duration_seconds: 60,
        },
        config_version: 1,
        connection_state: ApplicationConnectionState::Connected {
            checked_config_version: 1,
            checked_at: now,
            latency_ms: Some(1),
            message: None,
        },
        legacy_kind: None,
        owner_user_id: Some(owner.id),
        created_by: Some(owner.id),
        created_at: now,
        updated_at: now,
    };
    store
        .create_application(&ssh_app, Some(owner.id), None)
        .await
        .unwrap();

    let client_ssh_key =
        PrivateKey::random(&mut UnwrapErr(getrandom::SysRng), Algorithm::Ed25519).unwrap();
    let mut pubkey = client_ssh_key.public_key().clone();
    pubkey.set_comment("");
    let pubkey_openssh = pubkey.to_openssh().unwrap();

    let token = owner_dev.issue_token(&router).await;
    let mut ws = RawWsClient::connect(
        addr,
        &owner_dev,
        &token,
        ssh_app.id,
        None,
        ("Veilway-SSH-Public-Key", &pubkey_openssh),
    )
    .await;
    let connection_id = ws.connection_id;

    // Bridge the WebSocket binary frames ([0, bytes...]) to a DuplexStream for russh::client,
    // and report the exact instant the WebSocket CloseFrame arrives.
    let (ssh_io, bridge_io) = tokio::io::duplex(64 * 1024);
    let (close_tx, close_rx) = tokio::sync::oneshot::channel::<(u16, String)>();
    let (out_tx, mut out_rx) = mpsc::unbounded_channel::<Vec<u8>>();
    let (mut bridge_read, mut bridge_write) = tokio::io::split(bridge_io);
    tokio::spawn(async move {
        let mut buf = [0_u8; 8192];
        while let Ok(n) = bridge_read.read(&mut buf).await {
            if n == 0 {
                break;
            }
            let mut framed = Vec::with_capacity(n + 1);
            framed.push(0);
            framed.extend_from_slice(&buf[..n]);
            if out_tx.send(framed).is_err() {
                break;
            }
        }
    });
    tokio::spawn(async move {
        let mut close_tx = Some(close_tx);
        loop {
            tokio::select! {
                Some(framed) = out_rx.recv() => {
                    if ws.send_masked_binary(&framed).await.is_err() {
                        break;
                    }
                }
                frame = ws.read_next_frame() => {
                    match frame {
                        (0x2, payload) => {
                            if let Some((&0, data)) = payload.split_first() {
                                let _ = bridge_write.write_all(data).await;
                            } else if payload == [1] {
                                let _ = bridge_write.shutdown().await;
                            }
                        }
                        (0x8, payload) => {
                            let code = u16::from_be_bytes([payload[0], payload[1]]);
                            let reason = String::from_utf8_lossy(&payload[2..]).into_owned();
                            if let Some(tx) = close_tx.take() {
                                let _ = tx.send((code, reason));
                            }
                            break;
                        }
                        _ => {}
                    }
                }
            }
        }
    });

    let mut ssh_client: ClientHandle<AcceptAnyGatewayHostKey> = client::connect_stream(
        Arc::new(client::Config::default()),
        ssh_io,
        AcceptAnyGatewayHostKey,
    )
    .await
    .unwrap();
    let auth = ssh_client
        .authenticate_publickey(
            "veilway",
            PrivateKeyWithHashAlg::new(Arc::new(client_ssh_key), None),
        )
        .await
        .unwrap();
    assert!(matches!(auth, client::AuthResult::Success));
    wait_established(&store, owner_personal.id, connection_id).await;

    let mut channel = ssh_client.channel_open_session().await.unwrap();
    channel.exec(true, &b"sleep 30"[..]).await.unwrap();
    // Wait until upstream actually starts executing and streams "running\n".
    loop {
        match channel.wait().await {
            Some(russh::ChannelMsg::Data { data }) if data.as_ref() == b"running\n" => break,
            Some(_) => continue,
            None => panic!("SSH channel closed unexpectedly before revocation"),
        }
    }

    // Revoke by disabling the bound credential -> "credentials_unavailable".
    // Upstream takes 1200ms to exit on SIGTERM, yet the client WebSocket MUST
    // receive CloseFrame(1011, "credentials_unavailable") in under 300ms!
    let t0 = Instant::now();
    store
        .set_credential_enabled(owner_personal.id, cred.id, Some(owner.id), false)
        .await
        .unwrap();
    let (code, reason) = tokio::time::timeout(Duration::from_millis(300), close_rx)
        .await
        .expect(
            "SSH client WebSocket must close concurrently without waiting 1.2s for remote SIGTERM",
        )
        .unwrap();
    assert_eq!((code, reason.as_str()), (1011, "credentials_unavailable"));
    assert!(t0.elapsed() < Duration::from_millis(300));

    assert_eq!(
        wait_recorded_close_reason(&store, owner_personal.id, connection_id).await,
        "credentials_unavailable"
    );
}
