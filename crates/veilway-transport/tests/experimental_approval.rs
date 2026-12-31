#![cfg(feature = "experimental-approval")]
//! End-to-end transport & tunnel seam tests for Batch 4 Isolated Experimental Operation Guard
//! & Online Approval (`ADR-0034`):
//! - Zero main-DB trigger & zero main-DB experimental table invariant;
//! - Fast-path transparent relay, opt-out without lock-in, and global Beta OFF -> Fail-Closed;
//! - Sidecar `experimental_approval.db` exclusive write lock & AI 500 not blocking main `DatabaseStore`;
//! - Loopback non-TLS MySQL `8.0.35-rds`, Redis, HTTP, and SSH controlled command tunnels;
//! - Anti-self-approval online queue + `LiveFeedHub` notifications across both `local` and `oidc`.

#[path = "support/agent_identity.rs"]
mod agent_identity;

use std::{
    pin::Pin,
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
    task::{Context, Poll},
    time::Duration,
};

use axum::{
    Json, Router,
    body::Body,
    http::Request,
    routing::{delete, get},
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
use sqlx::{Connection, Executor, sqlite::SqliteConnection};
use time::OffsetDateTime;
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf},
    net::{TcpListener, TcpStream},
    sync::{Mutex, mpsc},
};
use tower::ServiceExt;
use uuid::Uuid;
use veilway_approval::{
    ApprovalPrincipal, ApprovalRuntime, ConnectionScopeKind, ControlledShellPolicy,
    EnqueueApprovalRequest, ExperimentalApprovalConfig, GuardPolicy, HttpGuardPolicy,
    HttpRouteRule, PermissionRules, SshGuardPolicy,
};
use veilway_domain::*;
use veilway_persistence::{
    AdminMutationContext, AdminSession, MasterKey, SqliteStore, connect_and_migrate,
    device_enrollments::StartEnrollment,
};
use veilway_transport::{AppState, SshHostKey, admin_auth::AdminAuth};

const TEST_PUBLIC_ORIGIN: &str = "https://127.0.0.1:8443";
const TEST_HOST_HEADER: &str = "127.0.0.1:8443";
const ADMIN_HOST_HEADER: &str = "127.0.0.1:8080";
const ADMIN_ORIGIN_HEADER: &str = "http://127.0.0.1:8080";

fn tunnel_verifier_header(secret: &[u8]) -> String {
    URL_SAFE_NO_PAD.encode(Sha256::digest(Sha256::digest(secret)))
}

fn actor_ctx(issuer: &str, subject: &str) -> AdminMutationContext {
    AdminMutationContext {
        issuer: issuer.into(),
        subject: subject.into(),
        session_id: None,
        request_id: Uuid::new_v4().to_string(),
        method: "POST".into(),
        route_template: "/api/v1/test".into(),
    }
}

struct EnrolledDevice {
    installation_id: AgentId,
    user_id: UserId,
    signing_key: SigningKey,
    public_jwk: Value,
}

impl EnrolledDevice {
    async fn enroll_with_approver(
        store: &SqliteStore,
        workspace: &Workspace,
        requested_user: Option<UserId>,
        token_user: UserId,
        approver: &AdminMutationContext,
    ) -> Self {
        let signing_key = loop {
            let mut raw = [0_u8; 32];
            getrandom::fill(&mut raw).expect("OS RNG");
            if let Ok(key) = SigningKey::from_slice(&raw) {
                break key;
            }
        };
        let point = signing_key.verifying_key().to_encoded_point(false);
        let x = URL_SAFE_NO_PAD.encode(point.x().unwrap());
        let y = URL_SAFE_NO_PAD.encode(point.y().unwrap());
        let canonical = format!(r#"{{"crv":"P-256","kty":"EC","x":"{x}","y":"{y}"}}"#);
        let jkt = URL_SAFE_NO_PAD.encode(Sha256::digest(canonical.as_bytes()));
        let public_jwk = json!({"kty": "EC", "crv": "P-256", "x": x, "y": y});
        let poll_hash = hash_token(&Uuid::new_v4().to_string());
        let input = StartEnrollment {
            workspace: workspace.clone(),
            registration_id: Uuid::new_v4().to_string(),
            device_name: "TestWorkstation".into(),
            client_name: "codex".into(),
            public_key_jwk: public_jwk.clone(),
            device_code_hash: poll_hash.clone(),
            requested_user_id: requested_user,
        };
        let receipt = |nonce: Option<String>| DpopProofReceipt {
            jkt: jkt.clone(),
            jti_hash: hash_token(&Uuid::new_v4().to_string()),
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
            .decide_device_enrollment(&enrollment.id, enrollment.version, true, None, approver)
            .await
            .unwrap();
        let policy = ClientKeySessionPolicy {
            audience: TEST_PUBLIC_ORIGIN.into(),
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
            user_id: token_user,
            signing_key,
            public_jwk,
        }
    }

    async fn enroll_local(store: &SqliteStore, personal: &Workspace, user: UserId) -> Self {
        Self::enroll_with_approver(
            store,
            personal,
            Some(user),
            user,
            &actor_ctx("veilway:local", &user.to_string()),
        )
        .await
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
            "jti": Uuid::new_v4().to_string(),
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

    async fn issue_token(&self, router: &Router, include_user_id: bool) -> String {
        let uri = "/api/v1/auth/token";
        let htu = format!("{TEST_PUBLIC_ORIGIN}{uri}");
        let mut payload = json!({
            "installation_id": self.installation_id,
            "client_type": "codex",
        });
        if include_user_id {
            payload["user_id"] = json!(self.user_id);
        }
        let body = payload.to_string();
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
            assert_eq!(resp.status().as_u16(), 201);
            let bytes = axum::body::to_bytes(resp.into_body(), 1 << 20)
                .await
                .unwrap();
            let parsed: Value = serde_json::from_slice(&bytes).unwrap();
            return parsed["session_token"].as_str().unwrap().to_owned();
        }
        panic!("token issuance failed");
    }
}

struct GatewayHarness {
    addr: std::net::SocketAddr,
    router: Router,
    store: Arc<SqliteStore>,
    approval: Arc<ApprovalRuntime>,
    main_db_url: String,
    sidecar_db_url: String,
    _dir: tempfile::TempDir,
}

async fn start_gateway_with_auth(admin_auth: AdminAuth) -> GatewayHarness {
    let dir = tempfile::tempdir().unwrap();
    let main_db_path = dir.path().join("veilway.db");
    let sidecar_db_path = dir.path().join("experimental_approval.db");
    let main_db_url = format!("sqlite://{}?mode=rwc", main_db_path.display());
    let sidecar_db_url = format!("sqlite://{}?mode=rwc", sidecar_db_path.display());

    let pool = connect_and_migrate(&main_db_url).await.unwrap();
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
        agent_identity::token_service(TEST_PUBLIC_ORIGIN),
        TEST_PUBLIC_ORIGIN.to_owned(),
        30,
        DpopReplayPolicy::default(),
    )
    .unwrap();
    let approval = ApprovalRuntime::open(
        &sidecar_db_url,
        store.cloned_keyring(),
        Some(store.live_feed_hub()),
    )
    .await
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
        approval: approval.clone(),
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

    GatewayHarness {
        addr,
        router,
        store,
        approval,
        main_db_url,
        sidecar_db_url,
        _dir: dir,
    }
}

async fn seed_session_cookie(
    store: &SqliteStore,
    cookie_name: &str,
    issuer: &str,
    subject: &str,
) -> (String, String) {
    let raw_token = format!(
        "{:<43}",
        Uuid::new_v4().simple().to_string() + "ABCDEFGHIJK"
    )[..43]
        .to_owned();
    let now = OffsetDateTime::now_utc().unix_timestamp();
    store
        .create_admin_session(
            &AdminSession {
                id: Uuid::now_v7().to_string(),
                token_hash: hash_token(&raw_token),
                issuer: issuer.into(),
                subject: subject.into(),
                display_name: Some(subject.into()),
                created_at: now,
                expires_at: now + 3600,
                revoked_at: None,
            },
            None,
        )
        .await
        .unwrap();
    let cookie = format!("{cookie_name}={raw_token}");
    let csrf = agent_identity::admin_csrf_token(&raw_token);
    (cookie, csrf)
}

async fn admin_http(
    router: &Router,
    method: &str,
    uri: &str,
    cookie: &str,
    csrf: &str,
    body: Option<Value>,
) -> (u16, Value) {
    let mut builder = Request::builder()
        .method(method)
        .uri(uri)
        .header("host", ADMIN_HOST_HEADER)
        .header("origin", ADMIN_ORIGIN_HEADER)
        .header("cookie", cookie);
    if !matches!(method, "GET" | "HEAD") {
        builder = builder.header("x-csrf-token", csrf);
    }
    let req_body = if let Some(v) = body {
        builder = builder.header("content-type", "application/json");
        Body::from(v.to_string())
    } else {
        Body::empty()
    };
    let resp = router
        .clone()
        .oneshot(builder.body(req_body).unwrap())
        .await
        .unwrap();
    let status = resp.status().as_u16();
    let bytes = axum::body::to_bytes(resp.into_body(), 1 << 20)
        .await
        .unwrap();
    let json_val = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
    (status, json_val)
}

/// Raw WebSocket tunnel client supporting HTTP upgrade error inspection and binary data framing.
struct RawWsClient {
    stream: TcpStream,
    buf: Vec<u8>,
}

impl RawWsClient {
    async fn try_connect(
        addr: std::net::SocketAddr,
        device: &EnrolledDevice,
        token: &str,
        app_id: ConnectorId,
        share: Option<ApplicationShareId>,
        extra_header: (&str, &str),
    ) -> Result<Self, (u16, String)> {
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
                assert!(n > 0);
                buf.extend_from_slice(&chunk[..n]);
                if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                    break pos + 4;
                }
            };
            let head_str = String::from_utf8_lossy(&buf[..header_end]).into_owned();
            let lines: Vec<&str> = head_str.split("\r\n").collect();
            let status_code: u16 = lines[0].split_whitespace().nth(1).unwrap().parse().unwrap();
            if status_code == 401 {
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
            if status_code != 101 {
                let mut body_bytes = buf[header_end..].to_vec();
                let mut extra = [0u8; 2048];
                if let Ok(Ok(n)) =
                    tokio::time::timeout(Duration::from_millis(100), stream.read(&mut extra)).await
                {
                    body_bytes.extend_from_slice(&extra[..n]);
                }
                return Err((
                    status_code,
                    String::from_utf8_lossy(&body_bytes).into_owned(),
                ));
            }
            let remaining = buf.split_off(header_end);
            return Ok(Self {
                stream,
                buf: remaining,
            });
        }
        panic!("WS upgrade nonce retry exhausted");
    }

    async fn ensure(&mut self, needed: usize) {
        while self.buf.len() < needed {
            let mut tmp = [0_u8; 4096];
            let n = self.stream.read(&mut tmp).await.unwrap();
            assert!(n > 0, "unexpected EOF on WS stream");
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

    async fn send_tunnel_data(&mut self, data: &[u8]) {
        let mut payload = Vec::with_capacity(1 + data.len());
        payload.push(0);
        payload.extend_from_slice(data);
        let mask = [0x12, 0x34, 0x56, 0x78];
        let mut frame = Vec::with_capacity(14 + payload.len());
        frame.push(0x82);
        if payload.len() < 126 {
            frame.push(0x80 | (payload.len() as u8));
        } else {
            frame.push(0x80 | 126);
            frame.extend_from_slice(&(payload.len() as u16).to_be_bytes());
        }
        frame.extend_from_slice(&mask);
        for (i, b) in payload.iter().enumerate() {
            frame.push(*b ^ mask[i % 4]);
        }
        self.stream.write_all(&frame).await.unwrap();
    }

    async fn recv_tunnel_data(&mut self) -> Vec<u8> {
        loop {
            let (opcode, payload) = self.read_next_frame().await;
            if opcode == 0x2 && payload.first() == Some(&0) {
                return payload[1..].to_vec();
            }
            if opcode == 0x8 {
                let reason = if payload.len() >= 2 {
                    String::from_utf8_lossy(&payload[2..]).into_owned()
                } else {
                    String::new()
                };
                panic!("tunnel closed unexpectedly: {reason}");
            }
        }
    }
}

/// AsyncRead + AsyncWrite adapter over RawWsClient so `russh::client::connect_stream` can run over WS tunnel.
struct WsDuplexBridge {
    rx: mpsc::UnboundedReceiver<Vec<u8>>,
    pending_read: Vec<u8>,
    tx: mpsc::UnboundedSender<Vec<u8>>,
}

impl WsDuplexBridge {
    fn spawn(mut ws: RawWsClient) -> Self {
        let (in_tx, in_rx) = mpsc::unbounded_channel::<Vec<u8>>();
        let (out_tx, mut out_rx) = mpsc::unbounded_channel::<Vec<u8>>();
        tokio::spawn(async move {
            loop {
                tokio::select! {
                    Some(outbound) = out_rx.recv() => {
                        if outbound.is_empty() {
                            break;
                        }
                        ws.send_tunnel_data(&outbound).await;
                    }
                    frame = ws.read_next_frame() => {
                        let (opcode, payload) = frame;
                        if opcode == 0x2 {
                            if payload.first() == Some(&0) {
                                let _ = in_tx.send(payload[1..].to_vec());
                            } else if payload == [1] {
                                break;
                            }
                        } else if opcode == 0x8 {
                            break;
                        }
                    }
                }
            }
        });
        Self {
            rx: in_rx,
            pending_read: Vec::new(),
            tx: out_tx,
        }
    }
}

impl AsyncRead for WsDuplexBridge {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        if self.pending_read.is_empty() {
            match Pin::new(&mut self.rx).poll_recv(cx) {
                Poll::Ready(Some(chunk)) => self.pending_read = chunk,
                Poll::Ready(None) => return Poll::Ready(Ok(())),
                Poll::Pending => return Poll::Pending,
            }
        }
        let n = buf.remaining().min(self.pending_read.len());
        buf.put_slice(&self.pending_read[..n]);
        self.pending_read.drain(..n);
        Poll::Ready(Ok(()))
    }
}

impl AsyncWrite for WsDuplexBridge {
    fn poll_write(
        self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        if data.is_empty() {
            return Poll::Ready(Ok(0));
        }
        self.tx
            .send(data.to_vec())
            .map_err(|_| std::io::Error::new(std::io::ErrorKind::BrokenPipe, "ws closed"))?;
        Poll::Ready(Ok(data.len()))
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        let _ = self.tx.send(Vec::new());
        Poll::Ready(Ok(()))
    }
}

#[tokio::test]
async fn zero_main_db_triggers_fast_path_fail_closed_and_sidecar_lock_isolation() {
    let harness =
        start_gateway_with_auth(AdminAuth::local(ADMIN_ORIGIN_HEADER, true).unwrap()).await;

    // 1. Assert ZERO experimental tables in main `veilway.db` and ZERO TRIGGERs in migrations!
    let mut main_conn = SqliteConnection::connect(&harness.main_db_url)
        .await
        .unwrap();
    let main_tables: Vec<String> =
        sqlx::query_scalar("SELECT name FROM sqlite_master WHERE type = 'table'")
            .fetch_all(&mut main_conn)
            .await
            .unwrap();
    for forbidden in [
        "approval_settings",
        "policy_versions",
        "permission_templates",
        "permission_template_versions",
        "operation_decisions",
        "operation_outcomes",
    ] {
        assert!(
            !main_tables.iter().any(|t| t == forbidden),
            "experimental table {forbidden} MUST NOT exist in main veilway.db"
        );
    }
    let main_triggers: Vec<String> = sqlx::query_scalar(
        "SELECT name FROM sqlite_master WHERE type = 'trigger' AND tbl_name IN ('applications', 'credentials', 'workspaces')",
    )
    .fetch_all(&mut main_conn)
    .await
    .unwrap();
    assert!(
        main_triggers.is_empty(),
        "main veilway.db core tables must have ZERO triggers: {main_triggers:?}"
    );
    let migrations_dir =
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../veilway-persistence/migrations");
    for entry in std::fs::read_dir(&migrations_dir).unwrap() {
        let path = entry.unwrap().path();
        if path.extension().and_then(|s| s.to_str()) == Some("sql") {
            let sql_text = std::fs::read_to_string(&path).unwrap().to_ascii_uppercase();
            assert!(
                !sql_text.contains("OPERATION_DECISIONS")
                    && !sql_text.contains("PERMISSION_TEMPLATES"),
                "persistence migration {:?} must not reference experimental tables",
                path
            );
        }
    }

    // 2. Seed platform admin & verify `/api/v1/auth/config` and `/api/v1/auth/session` report `experimental_approval_enabled: false`.
    let admin = agent_identity::seed_local_admin(&harness.store).await;
    let (admin_cookie, admin_csrf) = seed_session_cookie(
        &harness.store,
        "veilway_admin",
        "veilway:local",
        &admin.id.to_string(),
    )
    .await;
    let (st_cfg, auth_cfg) = admin_http(
        &harness.router,
        "GET",
        "/api/v1/auth/config",
        &admin_cookie,
        &admin_csrf,
        None,
    )
    .await;
    assert_eq!(st_cfg, 200);
    assert!(
        auth_cfg.get("experimental_approval_enabled").is_none(),
        "unauthenticated /api/v1/auth/config must not expose experimental_approval_enabled"
    );

    let (_, anon_sess) =
        admin_http(&harness.router, "GET", "/api/v1/auth/session", "", "", None).await;
    assert!(
        anon_sess.get("experimental_approval_enabled").is_none(),
        "anonymous /api/v1/auth/session must not expose experimental_approval_enabled"
    );

    let (_, auth_sess) = admin_http(
        &harness.router,
        "GET",
        "/api/v1/auth/session",
        &admin_cookie,
        &admin_csrf,
        None,
    )
    .await;
    assert_eq!(auth_sess["experimental_approval_enabled"], json!(false));

    // 3. Spin up a plain upstream HTTP server counting incoming hits.
    let upstream_hits = Arc::new(AtomicUsize::new(0));
    let hits_clone = upstream_hits.clone();
    let up_router = Router::new().route(
        "/v1/ping",
        get(move || {
            let hits = hits_clone.clone();
            async move {
                hits.fetch_add(1, Ordering::SeqCst);
                Json(json!({"pong": true, "secret_field": "raw"}))
            }
        }),
    );
    let up_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let up_port = up_listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        let _ = axum::serve(up_listener, up_router).await;
    });

    let personal_slug = format!("ws-{}", admin.id);
    let personal_ws = harness
        .store
        .get_workspace_by_slug(&personal_slug)
        .await
        .unwrap();

    // Create a NORMAL unguarded HTTP application while global Beta toggle is OFF -> 100% transparent fast path!
    let (st_create_normal, normal_app_json) = admin_http(
        &harness.router,
        "POST",
        &format!("/api/v1/workspaces/{personal_slug}/applications"),
        &admin_cookie,
        &admin_csrf,
        Some(json!({
            "name": "Normal HTTP",
            "type_id": "http-tunnel",
            "config": {
                "scheme": "http",
                "host": "127.0.0.1",
                "port": up_port,
                "allowed_path_prefix": "/v1"
            },
            "policy": { "enabled": true, "max_duration_seconds": 30 }
        })),
    )
    .await;
    assert_eq!(st_create_normal, 201);
    let normal_app_id: ConnectorId = normal_app_json["id"].as_str().unwrap().parse().unwrap();
    let (st_check_normal, _) = admin_http(
        &harness.router,
        "POST",
        &format!("/api/v1/workspaces/{personal_slug}/applications/{normal_app_id}/check"),
        &admin_cookie,
        &admin_csrf,
        None,
    )
    .await;
    assert_eq!(st_check_normal, 200);
    assert_eq!(upstream_hits.load(Ordering::SeqCst), 0); // check hits `/v1` HEAD, not `/v1/ping` GET

    // Create a GUARDED HTTP application while global Beta toggle is OFF.
    let guarded_exp = ExperimentalApprovalConfig {
        enabled: true,
        policy: Some(GuardPolicy::HttpRoutes(HttpGuardPolicy {
            routes: vec![HttpRouteRule {
                method: "GET".into(),
                path: "/v1/ping".into(),
                query_fields: vec![],
                request_fields: vec![],
                response_fields: vec!["pong".into()],
            }],
        })),
        rules: PermissionRules::default(),
        template_binding: None,
        owner: None,
    };
    let (st_create_guarded, guarded_app_json) = admin_http(
        &harness.router,
        "POST",
        &format!("/api/v1/workspaces/{personal_slug}/applications"),
        &admin_cookie,
        &admin_csrf,
        Some(json!({
            "name": "Guarded HTTP",
            "type_id": "http-tunnel",
            "config": {
                "scheme": "http",
                "host": "127.0.0.1",
                "port": up_port,
                "allowed_path_prefix": "/v1",
                "experimental_approval": guarded_exp
            },
            "policy": { "enabled": true, "max_duration_seconds": 30 }
        })),
    )
    .await;
    assert_eq!(st_create_guarded, 201);
    let guarded_app_id: ConnectorId = guarded_app_json["id"].as_str().unwrap().parse().unwrap();

    // While global Beta toggle is OFF, connection check on guarded app FAILS CLOSED immediately (`403` `experimental_feature_disabled`)!
    let (st_check_disabled, check_disabled_json) = admin_http(
        &harness.router,
        "POST",
        &format!("/api/v1/workspaces/{personal_slug}/applications/{guarded_app_id}/check"),
        &admin_cookie,
        &admin_csrf,
        None,
    )
    .await;
    assert_eq!(st_check_disabled, 403);
    assert!(
        check_disabled_json
            .to_string()
            .contains("experimental_feature_disabled"),
        "expected experimental_feature_disabled on check, got {check_disabled_json}"
    );

    // Temporarily enable global Beta toggle to complete connection check (`Connected`), then turn global Beta toggle OFF again
    // to verify an already-Connected guarded app ALSO Fail-Closes on `GET /api/v1/applications/{id}/tunnel`!
    let (st_tmp_on, _) = admin_http(
        &harness.router,
        "PUT",
        "/api/v1/system-settings/experimental-approval",
        &admin_cookie,
        &admin_csrf,
        Some(json!({ "enabled": true })),
    )
    .await;
    assert_eq!(st_tmp_on, 200);
    let (st_check_guarded_ok, _) = admin_http(
        &harness.router,
        "POST",
        &format!("/api/v1/workspaces/{personal_slug}/applications/{guarded_app_id}/check"),
        &admin_cookie,
        &admin_csrf,
        None,
    )
    .await;
    assert_eq!(st_check_guarded_ok, 200);
    let (st_tmp_off, _) = admin_http(
        &harness.router,
        "PUT",
        "/api/v1/system-settings/experimental-approval",
        &admin_cookie,
        &admin_csrf,
        Some(json!({ "enabled": false })),
    )
    .await;
    assert_eq!(st_tmp_off, 200);

    // Enroll device and verify:
    // - Normal app tunnel succeeds on fast path even while sidecar `experimental_approval.db` is exclusively write-locked!
    // - Guarded app tunnel FAILS CLOSED immediately (`403` `experimental_feature_disabled`) before dialing upstream!
    let device = EnrolledDevice::enroll_local(&harness.store, &personal_ws, admin.id).await;
    let token = device.issue_token(&harness.router, true).await;
    let client_secret = b"tunnel-secret-1";
    let verifier_hdr = tunnel_verifier_header(client_secret);

    let err = RawWsClient::try_connect(
        harness.addr,
        &device,
        &token,
        guarded_app_id,
        None,
        ("veilway-tunnel-verifier", &verifier_hdr),
    )
    .await
    .err()
    .expect("guarded app must fail-closed when global Beta toggle is OFF");
    assert_eq!(err.0, 403);
    assert!(
        err.1.contains("experimental_feature_disabled"),
        "expected experimental_feature_disabled, got {}",
        err.1
    );
    assert_eq!(
        upstream_hits.load(Ordering::SeqCst),
        0,
        "Fail-Closed must happen before dialing upstream"
    );

    // Hold an exclusive BEGIN IMMEDIATE write lock on sidecar `experimental_approval.db`!
    let mut sidecar_lock_conn = SqliteConnection::connect(&harness.sidecar_db_url)
        .await
        .unwrap();
    sidecar_lock_conn.execute("BEGIN IMMEDIATE").await.unwrap();

    // Main DatabaseStore reads/writes AND normal unguarded native tunnels MUST remain 100% unaffected!
    let (st_list_ws, _) = admin_http(
        &harness.router,
        "GET",
        "/api/v1/workspaces",
        &admin_cookie,
        &admin_csrf,
        None,
    )
    .await;
    assert_eq!(st_list_ws, 200);

    let mut normal_ws = RawWsClient::try_connect(
        harness.addr,
        &device,
        &token,
        normal_app_id,
        None,
        ("veilway-tunnel-verifier", &verifier_hdr),
    )
    .await
    .expect("normal app fast-path tunnel must succeed even when sidecar DB is write-locked");
    let http_req = format!(
        "GET /v1/ping HTTP/1.1\r\nHost: 127.0.0.1\r\nAuthorization: Bearer {}\r\nConnection: close\r\n\r\n",
        std::str::from_utf8(client_secret).unwrap()
    );
    normal_ws.send_tunnel_data(http_req.as_bytes()).await;
    let resp_bytes = normal_ws.recv_tunnel_data().await;
    let resp_text = String::from_utf8_lossy(&resp_bytes);
    assert!(resp_text.contains("\"secret_field\":\"raw\""));
    assert_eq!(upstream_hits.load(Ordering::SeqCst), 1);

    sidecar_lock_conn.execute("ROLLBACK").await.unwrap();

    // 4. Opt-out without lock-in: owner unchecks `experimental_approval.enabled = false` while global toggle is still OFF -> immediately works as transparent relay!
    let (_, latest_guarded) = admin_http(
        &harness.router,
        "GET",
        &format!("/api/v1/workspaces/{personal_slug}/applications/{guarded_app_id}"),
        &admin_cookie,
        &admin_csrf,
        None,
    )
    .await;
    let current_ver = latest_guarded["config_version"].as_u64().unwrap();
    let (st_opt_out, _) = admin_http(
        &harness.router,
        "PATCH",
        &format!("/api/v1/workspaces/{personal_slug}/applications/{guarded_app_id}"),
        &admin_cookie,
        &admin_csrf,
        Some(json!({
            "config": {
                "scheme": "http",
                "host": "127.0.0.1",
                "port": up_port,
                "allowed_path_prefix": "/v1",
                "experimental_approval": { "enabled": false }
            },
            "expected_config_version": current_ver
        })),
    )
    .await;
    assert_eq!(st_opt_out, 200);
    let (st_recheck, _) = admin_http(
        &harness.router,
        "POST",
        &format!("/api/v1/workspaces/{personal_slug}/applications/{guarded_app_id}/check"),
        &admin_cookie,
        &admin_csrf,
        None,
    )
    .await;
    assert_eq!(st_recheck, 200);

    let mut opted_out_ws = RawWsClient::try_connect(
        harness.addr,
        &device,
        &token,
        guarded_app_id,
        None,
        ("veilway-tunnel-verifier", &verifier_hdr),
    )
    .await
    .expect("opted-out application must immediately work in standard transparent mode");
    opted_out_ws.send_tunnel_data(http_req.as_bytes()).await;
    let opted_out_resp =
        String::from_utf8_lossy(&opted_out_ws.recv_tunnel_data().await).into_owned();
    assert!(opted_out_resp.contains("\"secret_field\":\"raw\""));
}

// --- End-to-End Guarded MySQL 8.0.35-rds (non-TLS), Redis (non-TLS), HTTP & Controlled SSH ---

async fn mysql_read_pkt(stream: &mut TcpStream) -> Option<(u8, Vec<u8>)> {
    let mut hdr = [0u8; 4];
    stream.read_exact(&mut hdr).await.ok()?;
    let len = u32::from_le_bytes([hdr[0], hdr[1], hdr[2], 0]) as usize;
    let mut body = vec![0u8; len];
    stream.read_exact(&mut body).await.ok()?;
    Some((hdr[3], body))
}

async fn mysql_write_pkt(stream: &mut TcpStream, seq: u8, body: &[u8]) {
    let mut hdr = (body.len() as u32).to_le_bytes();
    hdr[3] = seq;
    stream.write_all(&hdr).await.unwrap();
    stream.write_all(body).await.unwrap();
    stream.flush().await.unwrap();
}

fn mysql_col_def(name: &str) -> Vec<u8> {
    let mut p = vec![3, b'd', b'e', b'f', 0, 0, 0, name.len() as u8];
    p.extend_from_slice(name.as_bytes());
    p.extend_from_slice(&[0, 0x0c, 45, 0, 64, 0, 0, 0, 253, 0, 0, 0, 0, 0]);
    p
}

async fn mysql_send_rs(stream: &mut TcpStream, cols: &[&str], rows: &[Vec<&str>]) {
    let mut seq = 1u8;
    mysql_write_pkt(stream, seq, &[cols.len() as u8]).await;
    seq += 1;
    for c in cols {
        mysql_write_pkt(stream, seq, &mysql_col_def(c)).await;
        seq += 1;
    }
    let eof = [0xfe, 0, 0, 2, 0];
    mysql_write_pkt(stream, seq, &eof).await;
    seq += 1;
    for r in rows {
        let mut pkt = Vec::new();
        for cell in r {
            pkt.push(cell.len() as u8);
            pkt.extend_from_slice(cell.as_bytes());
        }
        mysql_write_pkt(stream, seq, &pkt).await;
        seq += 1;
    }
    mysql_write_pkt(stream, seq, &eof).await;
}

#[tokio::test]
async fn end_to_end_guarded_mysql_8_0_rds_redis_http_and_ssh_tunnels() {
    let harness =
        start_gateway_with_auth(AdminAuth::local(ADMIN_ORIGIN_HEADER, true).unwrap()).await;
    let admin = agent_identity::seed_local_admin(&harness.store).await;
    let (cookie, csrf) = seed_session_cookie(
        &harness.store,
        "veilway_admin",
        "veilway:local",
        &admin.id.to_string(),
    )
    .await;

    // Enable global Beta switch via `/api/v1/system-settings/experimental-approval`.
    let (st_en, en_json) = admin_http(
        &harness.router,
        "PUT",
        "/api/v1/system-settings/experimental-approval",
        &cookie,
        &csrf,
        Some(json!({
            "enabled": true,
            "ai_enabled": false,
            "api_key": "sk-never-echoed"
        })),
    )
    .await;
    assert_eq!(st_en, 200);
    assert_eq!(en_json["enabled"], json!(true));
    assert_eq!(en_json["has_api_key"], json!(true));
    assert!(!en_json.to_string().contains("sk-never-echoed"));

    let personal_slug = format!("ws-{}", admin.id);
    let personal_ws = harness
        .store
        .get_workspace_by_slug(&personal_slug)
        .await
        .unwrap();
    let device = EnrolledDevice::enroll_local(&harness.store, &personal_ws, admin.id).await;
    let token = device.issue_token(&harness.router, true).await;
    let client_secret = b"client-tunnel-pwd";
    let verifier_hdr = tunnel_verifier_header(client_secret);

    // --- 1. Non-TLS Loopback MySQL 8.0.35-rds Tunnel ---
    let mysql_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let mysql_port = mysql_listener.local_addr().unwrap().port();
    let mysql_upstream_queries = Arc::new(Mutex::new(Vec::<String>::new()));
    let mysql_q_clone = mysql_upstream_queries.clone();
    tokio::spawn(async move {
        while let Ok((mut sock, _)) = mysql_listener.accept().await {
            let mysql_q_inner = mysql_q_clone.clone();
            tokio::spawn(async move {
                // Send MySQL 10 Handshake (mysql_native_password, classic capabilities)
                let nonce = [1u8; 20];
                let caps: u32 = 0x0000_0200
                    | 0x0000_8000
                    | 0x0008_0000
                    | 0x0000_0008
                    | 0x0000_2000
                    | 0x0000_0001
                    | 0x0000_0004;
                let cap_bytes = caps.to_le_bytes();
                let mut greeting = b"\x0a8.0.35-rds\0".to_vec();
                greeting.extend_from_slice(&1u32.to_le_bytes());
                greeting.extend_from_slice(&nonce[..8]);
                greeting.push(0);
                greeting.extend_from_slice(&cap_bytes[..2]);
                greeting.extend_from_slice(&[45, 2, 0]);
                greeting.extend_from_slice(&cap_bytes[2..]);
                greeting.extend_from_slice(&[21, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
                greeting.extend_from_slice(&nonce[8..]);
                greeting.extend_from_slice(b"\0mysql_native_password\0");
                mysql_write_pkt(&mut sock, 0, &greeting).await;
                let Some(_login) = mysql_read_pkt(&mut sock).await else {
                    return;
                };
                mysql_write_pkt(&mut sock, 2, &[0x00, 0, 0, 2, 0, 0, 0]).await;

                while let Some((_, pkt)) = mysql_read_pkt(&mut sock).await {
                    if pkt.first() == Some(&0x01) {
                        break;
                    }
                    if pkt.first() == Some(&0x03) {
                        let sql = String::from_utf8_lossy(&pkt[1..]).into_owned();
                        mysql_q_inner.lock().await.push(sql.clone());
                        if sql.starts_with("USE ") || sql.starts_with("SET ") {
                            mysql_write_pkt(&mut sock, 1, &[0x00, 0, 0, 2, 0, 0, 0]).await;
                        } else if sql.contains("@@version") {
                            mysql_send_rs(
                                &mut sock,
                                &["v", "c", "db", "ro", "c1", "c2", "c3"],
                                &[vec![
                                    "8.0.35-rds",
                                    "Source distribution",
                                    "billing",
                                    "1",
                                    "utf8mb4",
                                    "utf8mb4",
                                    "utf8mb4",
                                ]],
                            )
                            .await;
                        } else if sql.contains("information_schema.columns") {
                            mysql_send_rs(
                                &mut sock,
                                &["t", "c", "dt", "ct"],
                                &[
                                    vec!["invoices", "id", "int", "int"],
                                    vec!["invoices", "amount", "int", "int"],
                                    vec!["invoices", "secret_note", "varchar", "varchar(64)"],
                                ],
                            )
                            .await;
                        } else {
                            mysql_send_rs(&mut sock, &["id", "amount"], &[vec!["101", "500"]])
                                .await;
                        }
                    }
                }
            });
        }
    });

    let (st_mysql_app, mysql_app) = admin_http(
        &harness.router,
        "POST",
        &format!("/api/v1/workspaces/{personal_slug}/applications"),
        &cookie,
        &csrf,
        Some(json!({
            "name": "RDS MySQL Guarded",
            "type_id": "mysql-tunnel",
            "config": {
                "host": "127.0.0.1",
                "port": mysql_port,
                "database": "billing",
                "tls": false,
                "experimental_approval": {
                    "enabled": true,
                    "policy": {
                        "kind": "mysql_query_only",
                        "database": "billing",
                        "tables": [{"name": "invoices", "columns": ["id", "amount"]}]
                    }
                }
            },
            "inline_credentials": {
                "primary": {
                    "type": "password",
                    "username": "readonly",
                    "password": "db-password"
                }
            },
            "policy": { "enabled": true, "max_duration_seconds": 30 }
        })),
    )
    .await;
    assert_eq!(st_mysql_app, 201);
    let mysql_app_id: ConnectorId = mysql_app["id"].as_str().unwrap().parse().unwrap();
    let (st_mysql_chk, _) = admin_http(
        &harness.router,
        "POST",
        &format!("/api/v1/workspaces/{personal_slug}/applications/{mysql_app_id}/check"),
        &cookie,
        &csrf,
        None,
    )
    .await;
    assert_eq!(st_mysql_chk, 200);
    let (st_mysql_cat, mysql_cat) = admin_http(
        &harness.router,
        "POST",
        &format!("/api/v1/experimental/approval/workspaces/{personal_slug}/applications/{mysql_app_id}/catalog"),
        &cookie,
        &csrf,
        None,
    )
    .await;
    assert_eq!(st_mysql_cat, 200);
    assert_eq!(mysql_cat["database"], json!("billing"));
    assert_eq!(mysql_cat["tables"][0]["name"], json!("invoices"));

    let mut mysql_ws = RawWsClient::try_connect(
        harness.addr,
        &device,
        &token,
        mysql_app_id,
        None,
        ("veilway-tunnel-verifier", &verifier_hdr),
    )
    .await
    .unwrap();
    // Complete local MySQL client handshake against Veilway's local greeting.
    let greeting_frame = mysql_ws.recv_tunnel_data().await;
    let greeting_body = &greeting_frame[4..];
    let mut nonce = [0u8; 20];
    // protocol(1) + "8.4.0-Veilway\0"(14) + conn_id(4) = offset 19 for auth_plugin_data_part_1 (8 bytes)
    let nul_pos = greeting_body[1..].iter().position(|&b| b == 0).unwrap() + 1;
    let part1_start = nul_pos + 1 + 4;
    nonce[..8].copy_from_slice(&greeting_body[part1_start..part1_start + 8]);
    let part2_start = part1_start + 8 + 1 + 2 + 3 + 2 + 11;
    nonce[8..].copy_from_slice(&greeting_body[part2_start..part2_start + 12]);
    let verifier_bytes = Sha256::digest(Sha256::digest(client_secret));
    let mask = Sha256::new()
        .chain_update(verifier_bytes)
        .chain_update(nonce)
        .finalize();
    let pwd_hash = Sha256::digest(client_secret);
    let scramble: Vec<u8> = (0..32).map(|i| pwd_hash[i] ^ mask[i]).collect();

    let client_caps: u32 = 0x0000_0200 | 0x0000_8000 | 0x0008_0000;
    let mut login_body = Vec::new();
    login_body.extend_from_slice(&client_caps.to_le_bytes());
    login_body.extend_from_slice(&(16 * 1024 * 1024u32).to_le_bytes());
    login_body.push(45);
    login_body.extend_from_slice(&[0u8; 23]);
    login_body.extend_from_slice(b"veilway\0");
    login_body.push(32);
    login_body.extend_from_slice(&scramble);
    login_body.extend_from_slice(b"caching_sha2_password\0");
    let mut login_pkt = (login_body.len() as u32).to_le_bytes().to_vec();
    login_pkt[3] = 1;
    login_pkt.extend_from_slice(&login_body);
    mysql_ws.send_tunnel_data(&login_pkt).await;

    // Drain fast-auth (0x01 0x03) + OK (0x00 ...)
    let mut auth_bytes = Vec::new();
    while auth_bytes.len() < 11 {
        auth_bytes.extend_from_slice(&mysql_ws.recv_tunnel_data().await);
    }

    // Send denied column query over MySQL tunnel -> must get VW_RESOURCE_DENIED with zero bytes reaching upstream!
    let bad_sql = b"\x03SELECT secret_note FROM invoices";
    let mut q_pkt = (bad_sql.len() as u32).to_le_bytes().to_vec();
    q_pkt[3] = 0;
    q_pkt.extend_from_slice(bad_sql);
    mysql_ws.send_tunnel_data(&q_pkt).await;
    let err_reply = mysql_ws.recv_tunnel_data().await;
    let err_text = String::from_utf8_lossy(&err_reply);
    assert!(
        err_text.contains("VW_RESOURCE_DENIED"),
        "expected VW_RESOURCE_DENIED, got {err_text}"
    );
    assert!(
        !mysql_upstream_queries
            .lock()
            .await
            .iter()
            .any(|q| q.contains("secret_note")),
        "zero bytes of denied MySQL query may reach upstream"
    );

    // --- 2. Non-TLS Loopback Redis Tunnel ---
    let redis_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let redis_port = redis_listener.local_addr().unwrap().port();
    let redis_upstream_cmds = Arc::new(Mutex::new(Vec::<String>::new()));
    let redis_c_clone = redis_upstream_cmds.clone();
    tokio::spawn(async move {
        while let Ok((mut sock, _)) = redis_listener.accept().await {
            let rc = redis_c_clone.clone();
            tokio::spawn(async move {
                let mut buf = [0u8; 512];
                while let Ok(n) = sock.read(&mut buf).await {
                    if n == 0 {
                        break;
                    }
                    let txt = String::from_utf8_lossy(&buf[..n]).into_owned();
                    rc.lock().await.push(txt.clone());
                    if txt.contains("SELECT") {
                        sock.write_all(b"+OK\r\n").await.unwrap();
                    } else {
                        sock.write_all(b"$5\r\nvalue\r\n").await.unwrap();
                    }
                }
            });
        }
    });

    let (_, redis_app) = admin_http(
        &harness.router,
        "POST",
        &format!("/api/v1/workspaces/{personal_slug}/applications"),
        &cookie,
        &csrf,
        Some(json!({
            "name": "Redis Guarded",
            "type_id": "redis-tunnel",
            "config": {
                "host": "127.0.0.1",
                "port": redis_port,
                "tls": false,
                "experimental_approval": {
                    "enabled": true,
                    "policy": {
                        "kind": "redis_query_only",
                        "database": 0,
                        "commands": ["GET"],
                        "key_prefixes": ["cache:pub:"]
                    }
                }
            },
            "policy": { "enabled": true, "max_duration_seconds": 30 }
        })),
    )
    .await;
    let redis_app_id: ConnectorId = redis_app["id"].as_str().unwrap().parse().unwrap();
    let (st_redis_chk, _) = admin_http(
        &harness.router,
        "POST",
        &format!("/api/v1/workspaces/{personal_slug}/applications/{redis_app_id}/check"),
        &cookie,
        &csrf,
        None,
    )
    .await;
    assert_eq!(st_redis_chk, 200);
    let mut redis_ws = RawWsClient::try_connect(
        harness.addr,
        &device,
        &token,
        redis_app_id,
        None,
        ("veilway-tunnel-verifier", &verifier_hdr),
    )
    .await
    .unwrap();
    let auth_cmd = format!(
        "*2\r\n$4\r\nAUTH\r\n${}\r\n{}\r\n",
        client_secret.len(),
        std::str::from_utf8(client_secret).unwrap()
    );
    redis_ws.send_tunnel_data(auth_cmd.as_bytes()).await;
    assert_eq!(redis_ws.recv_tunnel_data().await, b"+OK\r\n");

    redis_ws
        .send_tunnel_data(b"*2\r\n$3\r\nGET\r\n$11\r\ncache:pub:1\r\n")
        .await;
    assert_eq!(redis_ws.recv_tunnel_data().await, b"$5\r\nvalue\r\n");

    redis_ws
        .send_tunnel_data(b"*2\r\n$3\r\nGET\r\n$12\r\nvault:priv:1\r\n")
        .await;
    let denied_redis = String::from_utf8_lossy(&redis_ws.recv_tunnel_data().await).into_owned();
    assert!(denied_redis.starts_with("-ERR VW_RESOURCE_DENIED"));
    assert!(
        !redis_upstream_cmds
            .lock()
            .await
            .iter()
            .any(|c| c.contains("vault:priv:1"))
    );

    // --- 3. Loopback HTTP Route & Flat JSON Response Filtering Tunnel ---
    let http_upstream_hits = Arc::new(AtomicUsize::new(0));
    let http_hits_clone = http_upstream_hits.clone();
    let http_up_router = Router::new()
        .route(
            "/v1/items/{id}",
            get(move || {
                let h = http_hits_clone.clone();
                async move {
                    h.fetch_add(1, Ordering::SeqCst);
                    Json(json!({"id": "item_1", "title": "Widget", "internal_cost": 12}))
                }
            }),
        )
        .route(
            "/v1/items/{id}",
            delete(|| async { Json(json!({"deleted": true})) }),
        );
    let http_up_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let http_up_port = http_up_listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        let _ = axum::serve(http_up_listener, http_up_router).await;
    });

    let (_, http_app) = admin_http(
        &harness.router,
        "POST",
        &format!("/api/v1/workspaces/{personal_slug}/applications"),
        &cookie,
        &csrf,
        Some(json!({
            "name": "HTTP Guarded",
            "type_id": "http-tunnel",
            "config": {
                "scheme": "http",
                "host": "127.0.0.1",
                "port": http_up_port,
                "allowed_path_prefix": "/v1",
                "experimental_approval": {
                    "enabled": true,
                    "policy": {
                        "kind": "http_routes",
                        "routes": [{
                            "method": "GET",
                            "path": "/v1/items/{id}",
                            "response_fields": ["id", "title"]
                        }]
                    }
                }
            },
            "policy": { "enabled": true, "max_duration_seconds": 30 }
        })),
    )
    .await;
    let http_app_id: ConnectorId = http_app["id"].as_str().unwrap().parse().unwrap();
    let (st_http_chk, _) = admin_http(
        &harness.router,
        "POST",
        &format!("/api/v1/workspaces/{personal_slug}/applications/{http_app_id}/check"),
        &cookie,
        &csrf,
        None,
    )
    .await;
    assert_eq!(st_http_chk, 200);
    let mut http_ws = RawWsClient::try_connect(
        harness.addr,
        &device,
        &token,
        http_app_id,
        None,
        ("veilway-tunnel-verifier", &verifier_hdr),
    )
    .await
    .unwrap();

    let get_req = format!(
        "GET /v1/items/item_1 HTTP/1.1\r\nHost: 127.0.0.1\r\nAuthorization: Bearer {}\r\n\r\n",
        std::str::from_utf8(client_secret).unwrap()
    );
    http_ws.send_tunnel_data(get_req.as_bytes()).await;
    let get_resp = String::from_utf8_lossy(&http_ws.recv_tunnel_data().await).into_owned();
    assert!(get_resp.contains("\"title\":\"Widget\""));
    assert!(
        !get_resp.contains("internal_cost"),
        "unapproved JSON field must be stripped: {get_resp}"
    );
    assert_eq!(http_upstream_hits.load(Ordering::SeqCst), 1);

    let del_req = format!(
        "DELETE /v1/items/item_1 HTTP/1.1\r\nHost: 127.0.0.1\r\nAuthorization: Bearer {}\r\nConnection: close\r\n\r\n",
        std::str::from_utf8(client_secret).unwrap()
    );
    http_ws.send_tunnel_data(del_req.as_bytes()).await;
    let del_resp = String::from_utf8_lossy(&http_ws.recv_tunnel_data().await).into_owned();
    assert!(del_resp.starts_with("HTTP/1.1 403"));
    assert!(del_resp.contains("VW_RESOURCE_DENIED"));
    assert_eq!(
        http_upstream_hits.load(Ordering::SeqCst),
        1,
        "denied HTTP route must not touch upstream"
    );

    // --- 4. Loopback Guarded SSH Fixed/Controlled Exec Tunnel ---
    let ssh_server_key =
        PrivateKey::random(&mut UnwrapErr(getrandom::SysRng), Algorithm::Ed25519).unwrap();
    let ssh_pin = ssh_server_key
        .public_key()
        .fingerprint(HashAlg::Sha256)
        .to_string();
    let ssh_upstream_execs = Arc::new(Mutex::new(Vec::<String>::new()));

    #[derive(Clone)]
    struct TestSshUpstream {
        execs: Arc<Mutex<Vec<String>>>,
    }
    impl server::Handler for TestSshUpstream {
        type Error = russh::Error;
        async fn auth_password(
            &mut self,
            user: &str,
            pwd: &str,
        ) -> Result<server::Auth, Self::Error> {
            if user == "ops" && pwd == "ssh-secret" {
                Ok(server::Auth::Accept)
            } else {
                Ok(server::Auth::reject())
            }
        }
        async fn channel_open_session(
            &mut self,
            _ch: Channel<server::Msg>,
            reply: server::ChannelOpenHandle,
            _session: &mut server::Session,
        ) -> Result<(), Self::Error> {
            reply.accept().await;
            Ok(())
        }
        async fn exec_request(
            &mut self,
            ch: ChannelId,
            data: &[u8],
            session: &mut server::Session,
        ) -> Result<(), Self::Error> {
            let cmd = String::from_utf8_lossy(data).into_owned();
            self.execs.lock().await.push(cmd.clone());
            session.channel_success(ch)?;
            session.data(ch, format!("ran:{cmd}\n").into_bytes())?;
            session.exit_status_request(ch, 0)?;
            session.eof(ch)?;
            session.close(ch)?;
            Ok(())
        }
    }

    let ssh_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let ssh_port = ssh_listener.local_addr().unwrap().port();
    let ssh_srv_cfg = Arc::new(server::Config {
        keys: vec![ssh_server_key],
        methods: MethodSet::from(&[MethodKind::Password][..]),
        ..Default::default()
    });
    let ssh_execs_clone = ssh_upstream_execs.clone();
    tokio::spawn(async move {
        while let Ok((sock, _)) = ssh_listener.accept().await {
            let cfg = ssh_srv_cfg.clone();
            let h = TestSshUpstream {
                execs: ssh_execs_clone.clone(),
            };
            tokio::spawn(async move {
                let _ = server::run_stream(cfg, sock, h).await;
            });
        }
    });

    let ssh_exp = ExperimentalApprovalConfig {
        enabled: true,
        policy: Some(GuardPolicy::SshRestricted(SshGuardPolicy {
            mode: "controlled".into(),
            commands: vec![],
            controlled: Some(ControlledShellPolicy {
                template: "diagnostic".into(),
                services: vec![],
                deny: vec![],
                approve: vec![],
                ai: false,
                allow_patterns: vec![],
            }),
        })),
        rules: PermissionRules::default(),
        template_binding: None,
        owner: None,
    };
    let (st_ssh_app, ssh_app) = admin_http(
        &harness.router,
        "POST",
        &format!("/api/v1/workspaces/{personal_slug}/applications"),
        &cookie,
        &csrf,
        Some(json!({
            "name": "SSH Controlled",
            "type_id": "ssh-tunnel",
            "config": {
                "host": "127.0.0.1",
                "port": ssh_port,
                "user": "ops",
                "host_key_sha256": ssh_pin,
                "authentication": "password",
                "experimental_approval": ssh_exp
            },
            "inline_credentials": {
                "primary": {
                    "type": "password",
                    "password": "ssh-secret"
                }
            },
            "policy": { "enabled": true, "max_duration_seconds": 30 }
        })),
    )
    .await;
    assert_eq!(st_ssh_app, 201);
    let ssh_app_id: ConnectorId = ssh_app["id"].as_str().unwrap().parse().unwrap();
    let (st_ssh_chk, _) = admin_http(
        &harness.router,
        "POST",
        &format!("/api/v1/workspaces/{personal_slug}/applications/{ssh_app_id}/check"),
        &cookie,
        &csrf,
        None,
    )
    .await;
    assert_eq!(st_ssh_chk, 200);

    let client_ssh_key =
        PrivateKey::random(&mut UnwrapErr(getrandom::SysRng), Algorithm::Ed25519).unwrap();
    let mut client_pub = client_ssh_key.public_key().clone();
    client_pub.set_comment("");
    let client_pub_openssh = client_pub.to_openssh().unwrap();

    struct TrustAnyClient;
    impl client::Handler for TrustAnyClient {
        type Error = russh::Error;
        async fn check_server_key(
            &mut self,
            _: &PublicKeyOrCertificate,
        ) -> Result<bool, Self::Error> {
            Ok(true)
        }
    }

    let ssh_ws = RawWsClient::try_connect(
        harness.addr,
        &device,
        &token,
        ssh_app_id,
        None,
        ("veilway-ssh-public-key", &client_pub_openssh),
    )
    .await
    .unwrap();
    let ws_bridge = WsDuplexBridge::spawn(ssh_ws);
    let mut ssh_handle: ClientHandle<TrustAnyClient> = client::connect_stream(
        Arc::new(client::Config::default()),
        ws_bridge,
        TrustAnyClient,
    )
    .await
    .unwrap();
    let auth_res = ssh_handle
        .authenticate_publickey(
            "veilway",
            PrivateKeyWithHashAlg::new(Arc::new(client_ssh_key), None),
        )
        .await
        .unwrap();
    assert!(matches!(auth_res, client::AuthResult::Success));

    // Allowed command: `whoami`
    let mut ch_ok = ssh_handle.channel_open_session().await.unwrap();
    ch_ok.exec(true, "whoami").await.unwrap();
    let mut stdout_ok = Vec::new();
    while let Some(msg) = ch_ok.wait().await {
        if let russh::ChannelMsg::Data { data } = msg {
            stdout_ok.extend_from_slice(&data);
        }
    }
    assert_eq!(String::from_utf8_lossy(&stdout_ok), "ran:whoami\n");

    // Denied command: `rm -rf /` -> blocked locally before upstream exec!
    let mut ch_bad = ssh_handle.channel_open_session().await.unwrap();
    ch_bad.exec(true, "rm -rf /").await.unwrap();
    let mut stderr_bad = Vec::new();
    while let Some(msg) = ch_bad.wait().await {
        if let russh::ChannelMsg::ExtendedData { data, .. } = msg {
            stderr_bad.extend_from_slice(&data);
        }
    }
    assert!(String::from_utf8_lossy(&stderr_bad).contains("VW_COMMAND_DENIED"));
    assert_eq!(
        *ssh_upstream_execs.lock().await,
        vec!["whoami".to_string()],
        "denied SSH command must never execute on upstream"
    );
}

#[tokio::test]
async fn anti_self_approval_online_queue_and_sse_across_local_and_oidc() {
    // === Part A: `local` mode shared-space anti-self-approval + LiveFeedHub SSE ===
    let harness =
        start_gateway_with_auth(AdminAuth::local(ADMIN_ORIGIN_HEADER, true).unwrap()).await;

    // App Owner Alice
    let alice = agent_identity::seed_local_admin(&harness.store).await;
    harness.store.set_registration_allowed(true).await.unwrap();
    // Space Owner Carol, Space Member Bob, Space Editor Dave
    let carol = harness
        .store
        .register_open_user(
            "carol",
            "Carol SpaceOwner",
            "$argon2id$v=19$m=19456,t=2,p=1$f$f",
        )
        .await
        .unwrap();
    let bob = harness
        .store
        .register_open_user("bob", "Bob Member", "$argon2id$v=19$m=19456,t=2,p=1$f$f")
        .await
        .unwrap();
    let dave = harness
        .store
        .register_open_user("dave", "Dave Editor", "$argon2id$v=19$m=19456,t=2,p=1$f$f")
        .await
        .unwrap();

    let (alice_cookie, alice_csrf) = seed_session_cookie(
        &harness.store,
        "veilway_admin",
        "veilway:local",
        &alice.id.to_string(),
    )
    .await;
    let (carol_cookie, carol_csrf) = seed_session_cookie(
        &harness.store,
        "veilway_admin",
        "veilway:local",
        &carol.id.to_string(),
    )
    .await;
    let (bob_cookie, bob_csrf) = seed_session_cookie(
        &harness.store,
        "veilway_admin",
        "veilway:local",
        &bob.id.to_string(),
    )
    .await;
    let (dave_cookie, dave_csrf) = seed_session_cookie(
        &harness.store,
        "veilway_admin",
        "veilway:local",
        &dave.id.to_string(),
    )
    .await;

    // Enable global Beta switch as platform admin Alice.
    let (st_en, _) = admin_http(
        &harness.router,
        "PUT",
        "/api/v1/system-settings/experimental-approval",
        &alice_cookie,
        &alice_csrf,
        Some(json!({ "enabled": true })),
    )
    .await;
    assert_eq!(st_en, 200);

    // Non-admin Bob cannot update global Beta settings (`403`).
    let (st_bob_settings, _) = admin_http(
        &harness.router,
        "PUT",
        "/api/v1/system-settings/experimental-approval",
        &bob_cookie,
        &bob_csrf,
        Some(json!({ "enabled": false })),
    )
    .await;
    assert_eq!(st_bob_settings, 403);

    // Carol creates a shared workspace `ops-team` and adds Alice (Editor so Alice can share into it), Bob (Member), Dave (Editor).
    let (st_ws, shared_ws_json) = admin_http(
        &harness.router,
        "POST",
        "/api/v1/workspaces",
        &carol_cookie,
        &carol_csrf,
        Some(json!({ "slug": "ops-team", "display_name": "Ops Team" })),
    )
    .await;
    assert_eq!(st_ws, 201);
    let shared_ws_id: WorkspaceId = shared_ws_json["id"].as_str().unwrap().parse().unwrap();
    let js = harness
        .store
        .workspace_join_settings(shared_ws_id, carol.id)
        .await
        .unwrap();
    harness
        .store
        .update_workspace_join_settings(
            shared_ws_id,
            carol.id,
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
    let (_, invite_json) = admin_http(
        &harness.router,
        "POST",
        "/api/v1/workspaces/ops-team/invite-code",
        &carol_cookie,
        &carol_csrf,
        None,
    )
    .await;
    let invite_code = invite_json["invite_code"].as_str().unwrap().to_owned();
    for (c, cs) in [
        (&alice_cookie, &alice_csrf),
        (&bob_cookie, &bob_csrf),
        (&dave_cookie, &dave_csrf),
    ] {
        let (st_join, _) = admin_http(
            &harness.router,
            "POST",
            "/api/v1/workspaces/ops-team/join",
            c,
            cs,
            Some(json!({ "code": invite_code })),
        )
        .await;
        assert_eq!(st_join, 200);
    }
    let members = harness
        .store
        .list_workspace_members(shared_ws_id)
        .await
        .unwrap();
    for (uid, role) in [
        (alice.id, WorkspaceRole::Editor),
        (dave.id, WorkspaceRole::Editor),
    ] {
        let ver = members.iter().find(|m| m.user.id == uid).unwrap().version;
        harness
            .store
            .update_workspace_member(shared_ws_id, carol.id, uid, ver, role, true)
            .await
            .unwrap();
    }

    // Upstream HTTP API
    let up_router = Router::new().route(
        "/v1/status",
        get(|| async { Json(json!({"status": "healthy"})) }),
    );
    let up_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let up_port = up_listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        let _ = axum::serve(up_listener, up_router).await;
    });

    // Alice creates a guarded HTTP application requiring online human approval on `"read"` and shares it into `ops-team`!
    let alice_slug = format!("ws-{}", alice.id);
    let (st_app, app_json) = admin_http(
        &harness.router,
        "POST",
        &format!("/api/v1/workspaces/{alice_slug}/applications"),
        &alice_cookie,
        &alice_csrf,
        Some(json!({
            "name": "Prod Payments HTTP",
            "type_id": "http-tunnel",
            "config": {
                "scheme": "http",
                "host": "127.0.0.1",
                "port": up_port,
                "allowed_path_prefix": "/v1",
                "experimental_approval": {
                    "enabled": true,
                    "policy": {
                        "kind": "http_routes",
                        "routes": [{"method": "GET", "path": "/v1/status"}]
                    },
                    "rules": {
                        "deny": [],
                        "approve": ["read"],
                        "ai": false
                    }
                }
            },
            "policy": { "enabled": true, "max_duration_seconds": 30 }
        })),
    )
    .await;
    assert_eq!(st_app, 201);
    let app_id: ConnectorId = app_json["id"].as_str().unwrap().parse().unwrap();
    let (st_app_chk, _) = admin_http(
        &harness.router,
        "POST",
        &format!("/api/v1/workspaces/{alice_slug}/applications/{app_id}/check"),
        &alice_cookie,
        &alice_csrf,
        None,
    )
    .await;
    assert_eq!(st_app_chk, 200);

    let (st_share, share_json) = admin_http(
        &harness.router,
        "POST",
        &format!("/api/v1/workspaces/ops-team/applications/{app_id}/shares"),
        &alice_cookie,
        &alice_csrf,
        Some(json!({})),
    )
    .await;
    assert_eq!(st_share, 201);
    let share_id: ApplicationShareId = share_json["id"].as_str().unwrap().parse().unwrap();

    // Subscribe to LiveFeedHub on `shared_ws_id` so we verify SSE activity emission!
    let mut feed_rx = harness.store.live_feed_hub().subscribe();

    // Bob (`Member`) enrolls his device and connects through `share_id`!
    let bob_personal = harness
        .store
        .get_workspace_by_slug(&format!("ws-{}", bob.id))
        .await
        .unwrap();
    let bob_device = EnrolledDevice::enroll_local(&harness.store, &bob_personal, bob.id).await;
    let bob_token = bob_device.issue_token(&harness.router, true).await;
    let secret = b"shared-http-secret";
    let verifier = tunnel_verifier_header(secret);

    let mut bob_ws = RawWsClient::try_connect(
        harness.addr,
        &bob_device,
        &bob_token,
        app_id,
        Some(share_id),
        ("veilway-tunnel-verifier", &verifier),
    )
    .await
    .unwrap();

    let req_bytes = format!(
        "GET /v1/status HTTP/1.1\r\nHost: 127.0.0.1\r\nAuthorization: Bearer {}\r\n\r\n",
        std::str::from_utf8(secret).unwrap()
    )
    .into_bytes();
    bob_ws.send_tunnel_data(&req_bytes).await;

    // Wait for LiveFeedHub notification (`experimental_approval_pending`)!
    let pending_feed_item = tokio::time::timeout(Duration::from_secs(3), async {
        loop {
            let item = feed_rx.recv().await.unwrap();
            if item.operation_kind == "experimental_approval_pending" {
                return item;
            }
        }
    })
    .await
    .expect("expected LiveFeedHub experimental_approval_pending event");
    let approval_uuid: Uuid = pending_feed_item
        .audit_event_id
        .as_deref()
        .unwrap()
        .parse()
        .unwrap();

    // 1. Bob (`Member`, connection initiator) lists pending -> empty; attempts to self-approve -> 403!
    let (_, bob_pending) = admin_http(
        &harness.router,
        "GET",
        "/api/v1/experimental/approval/pending",
        &bob_cookie,
        &bob_csrf,
        None,
    )
    .await;
    assert_eq!(bob_pending["items"].as_array().unwrap().len(), 0);

    let (st_bob_self, _) = admin_http(
        &harness.router,
        "POST",
        &format!("/api/v1/experimental/approval/pending/{approval_uuid}/decide"),
        &bob_cookie,
        &bob_csrf,
        Some(json!({ "decision": "allow_once" })),
    )
    .await;
    assert_eq!(
        st_bob_self, 403,
        "shared-space member MUST NOT self-approve"
    );

    // 2. Dave (`Editor`, neither app owner nor space owner) attempts to approve -> 403!
    let (st_dave, _) = admin_http(
        &harness.router,
        "POST",
        &format!("/api/v1/experimental/approval/pending/{approval_uuid}/decide"),
        &dave_cookie,
        &dave_csrf,
        Some(json!({ "decision": "allow_once" })),
    )
    .await;
    assert_eq!(
        st_dave, 403,
        "shared-space editor who is neither app owner nor space owner MUST NOT approve"
    );

    // 3. Carol (Shared Space `Owner`) sees the pending item and approves `"allow_once"` -> 200!
    let (_, carol_pending) = admin_http(
        &harness.router,
        "GET",
        "/api/v1/experimental/approval/pending",
        &carol_cookie,
        &carol_csrf,
        None,
    )
    .await;
    assert_eq!(carol_pending["items"].as_array().unwrap().len(), 1);

    let (st_carol_ok, _) = admin_http(
        &harness.router,
        "POST",
        &format!("/api/v1/experimental/approval/pending/{approval_uuid}/decide"),
        &carol_cookie,
        &carol_csrf,
        Some(json!({ "decision": "allow_once" })),
    )
    .await;
    assert_eq!(st_carol_ok, 200);

    let bob_resp1 = String::from_utf8_lossy(&bob_ws.recv_tunnel_data().await).into_owned();
    assert!(bob_resp1.contains("\"status\":\"healthy\""));

    // 4. Second request from Bob -> Application Owner Alice approves `"allow_once"` -> 200!
    bob_ws.send_tunnel_data(&req_bytes).await;
    let second_uuid = tokio::time::timeout(Duration::from_secs(3), async {
        loop {
            let (_, alice_pending) = admin_http(
                &harness.router,
                "GET",
                "/api/v1/experimental/approval/pending",
                &alice_cookie,
                &alice_csrf,
                None,
            )
            .await;
            if let Some(first) = alice_pending["items"].as_array().and_then(|a| a.first()) {
                return first["id"].as_str().unwrap().to_owned();
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .unwrap();
    let (st_alice_ok, _) = admin_http(
        &harness.router,
        "POST",
        &format!("/api/v1/experimental/approval/pending/{second_uuid}/decide"),
        &alice_cookie,
        &alice_csrf,
        Some(json!({ "decision": "allow_once" })),
    )
    .await;
    assert_eq!(st_alice_ok, 200);
    let bob_resp2 = String::from_utf8_lossy(&bob_ws.recv_tunnel_data().await).into_owned();
    assert!(bob_resp2.contains("\"status\":\"healthy\""));

    // === Part B: `oidc` mode template isolation & HTTP online approval anti-self-approval ===
    let oidc_issuer = "https://idp.gateway.test";
    let provider = veilway_identity::OidcProvider::new(veilway_identity::OidcConfig {
        issuer: oidc_issuer.into(),
        client_id: "test-console".into(),
        client_secret: None,
        redirect_uri: format!("{ADMIN_ORIGIN_HEADER}/api/v1/auth/callback"),
        allow_insecure_loopback: true,
    })
    .unwrap();
    let oidc_auth = AdminAuth::oidc(
        provider,
        veilway_transport::admin_auth::OidcAdminSettings {
            public_origin: ADMIN_ORIGIN_HEADER.into(),
            allowed_subjects: vec!["alice-oidc".into(), "bob-oidc".into()],
            session_ttl_seconds: 3600,
            allow_insecure_loopback: true,
        },
    )
    .unwrap();
    let oidc_harness = start_gateway_with_auth(oidc_auth).await;
    let (alice_oidc_cookie, alice_oidc_csrf) = seed_session_cookie(
        &oidc_harness.store,
        "veilway_admin",
        oidc_issuer,
        "alice-oidc",
    )
    .await;
    let (bob_oidc_cookie, bob_oidc_csrf) = seed_session_cookie(
        &oidc_harness.store,
        "veilway_admin",
        oidc_issuer,
        "bob-oidc",
    )
    .await;

    let (st_oidc_en, _) = admin_http(
        &oidc_harness.router,
        "PUT",
        "/api/v1/system-settings/experimental-approval",
        &alice_oidc_cookie,
        &alice_oidc_csrf,
        Some(json!({ "enabled": true })),
    )
    .await;
    assert_eq!(st_oidc_en, 200);

    let (_, oidc_sess) = admin_http(
        &oidc_harness.router,
        "GET",
        "/api/v1/auth/session",
        &alice_oidc_cookie,
        &alice_oidc_csrf,
        None,
    )
    .await;
    assert_eq!(oidc_sess["mode"], json!("oidc"));
    assert_eq!(oidc_sess["experimental_approval_enabled"], json!(true));

    // OIDC template isolation by `(issuer, subject)`
    let (st_tpl_alice, tpl_alice) = admin_http(
        &oidc_harness.router,
        "POST",
        "/api/v1/experimental/approval/templates",
        &alice_oidc_cookie,
        &alice_oidc_csrf,
        Some(json!({
            "name": "Alice OIDC SQL Guard",
            "family": "sql",
            "rules": { "deny": ["catalog"], "approve": ["select"], "ai": false }
        })),
    )
    .await;
    assert_eq!(st_tpl_alice, 201);
    let alice_tpl_id = tpl_alice["id"].as_str().unwrap().to_owned();

    let (_, bob_tpl_list) = admin_http(
        &oidc_harness.router,
        "GET",
        "/api/v1/experimental/approval/templates",
        &bob_oidc_cookie,
        &bob_oidc_csrf,
        None,
    )
    .await;
    assert!(
        !bob_tpl_list["templates"]
            .as_array()
            .unwrap()
            .iter()
            .any(|t| t["id"] == alice_tpl_id),
        "OIDC templates must be isolated per (issuer, subject)"
    );

    let oidc_scope = Workspace {
        id: WorkspaceId::new(),
        slug: "oidc-team".into(),
        display_name: "OIDC team".into(),
        created_at: OffsetDateTime::now_utc(),
    };
    oidc_harness
        .store
        .create_workspace(&oidc_scope)
        .await
        .unwrap();
    let folder = oidc_harness
        .store
        .create_application_group(oidc_scope.id, "Data")
        .await
        .unwrap();
    let folder_url = format!(
        "/api/v1/experimental/approval/workspaces/oidc-team/application-groups/{}/templates",
        folder.id
    );
    let (status, _) = admin_http(
        &oidc_harness.router,
        "PUT",
        &folder_url,
        &alice_oidc_cookie,
        &alice_oidc_csrf,
        Some(json!({
            "expected_revision": 0,
            "bindings": {"sql": {"template_id": alice_tpl_id, "version": 1}}
        })),
    )
    .await;
    assert_eq!(status, 200);
    for (method, body) in [
        ("GET", None),
        ("PUT", Some(json!({"bindings":{}, "expected_revision":1}))),
    ] {
        let (status, _) = admin_http(
            &oidc_harness.router,
            method,
            &folder_url,
            &bob_oidc_cookie,
            &bob_oidc_csrf,
            body,
        )
        .await;
        assert_eq!(
            status, 403,
            "A different OIDC administrator cannot read or reset the folder owner's settings"
        );
    }

    // OIDC online approval queue: `bob-oidc` initiates a shared-scope operation on `alice-oidc`'s guarded resource
    let oidc_ws_id = WorkspaceId::new();
    let oidc_shared_ws_id = WorkspaceId::new();
    let queue_approval = oidc_harness.approval.clone();
    let oidc_wait_task = tokio::spawn(async move {
        queue_approval
            .queue()
            .wait_for_approval(EnqueueApprovalRequest {
                session_id: Uuid::new_v4(),
                workspace_id: oidc_shared_ws_id,
                owner_workspace_id: oidc_ws_id,
                application_id: ConnectorId::new(),
                application_name: "OIDC Guarded HTTP".into(),
                protocol: "http".into(),
                operation_group: "read".into(),
                summary: "GET /v1/status".into(),
                ai_risk: "medium".into(),
                reusable: false,
                app_owner: ApprovalPrincipal::new(oidc_issuer, "alice-oidc"),
                initiator: ApprovalPrincipal::new(oidc_issuer, "bob-oidc"),
                device_id: "oidc-dev-1".into(),
                scope_kind: ConnectionScopeKind::Shared {
                    shared_workspace_id: oidc_shared_ws_id,
                },
            })
            .await
    });

    let oidc_approval_id = tokio::time::timeout(Duration::from_secs(3), async {
        loop {
            let (_, alice_list) = admin_http(
                &oidc_harness.router,
                "GET",
                "/api/v1/experimental/approval/pending",
                &alice_oidc_cookie,
                &alice_oidc_csrf,
                None,
            )
            .await;
            if let Some(item) = alice_list["items"].as_array().and_then(|a| a.first()) {
                return item["id"].as_str().unwrap().to_owned();
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .unwrap();

    // `bob-oidc` (initiator) sees 0 items and is strictly rejected (`403`) on self-approval!
    let (_, bob_oidc_list) = admin_http(
        &oidc_harness.router,
        "GET",
        "/api/v1/experimental/approval/pending",
        &bob_oidc_cookie,
        &bob_oidc_csrf,
        None,
    )
    .await;
    assert_eq!(bob_oidc_list["items"].as_array().unwrap().len(), 0);

    let (st_bob_oidc, _) = admin_http(
        &oidc_harness.router,
        "POST",
        &format!("/api/v1/experimental/approval/pending/{oidc_approval_id}/decide"),
        &bob_oidc_cookie,
        &bob_oidc_csrf,
        Some(json!({ "decision": "allow_once" })),
    )
    .await;
    assert_eq!(
        st_bob_oidc, 403,
        "OIDC non-owner initiator must not self-approve"
    );

    // `alice-oidc` (application owner) approves -> 200!
    let (st_alice_oidc, _) = admin_http(
        &oidc_harness.router,
        "POST",
        &format!("/api/v1/experimental/approval/pending/{oidc_approval_id}/decide"),
        &alice_oidc_cookie,
        &alice_oidc_csrf,
        Some(json!({ "decision": "allow_once" })),
    )
    .await;
    assert_eq!(st_alice_oidc, 200);
    let resolved_oidc = oidc_wait_task.await.unwrap();
    assert!(resolved_oidc.allowed);
    assert_eq!(
        resolved_oidc.reviewer,
        Some(ApprovalPrincipal::new(oidc_issuer, "alice-oidc"))
    );
}

#[tokio::test]
async fn folder_templates_require_owner_and_match_protocol_and_ssh_preset() {
    let harness =
        start_gateway_with_auth(AdminAuth::local(ADMIN_ORIGIN_HEADER, true).unwrap()).await;
    let owner = agent_identity::seed_local_admin(&harness.store).await;
    let (cookie, csrf) = seed_session_cookie(
        &harness.store,
        "veilway_admin",
        "veilway:local",
        &owner.id.to_string(),
    )
    .await;
    let request = async |method: &str, path: &str, body: Option<Value>| {
        admin_http(&harness.router, method, path, &cookie, &csrf, body).await
    };
    let ws = harness
        .store
        .get_workspace_by_slug(&format!("ws-{}", owner.id))
        .await
        .unwrap();
    let root = harness
        .store
        .create_application_group(ws.id, "Prod")
        .await
        .unwrap();
    let child = harness
        .store
        .create_application_group_with_parent(ws.id, "Orders", Some(root.id))
        .await
        .unwrap();
    let path = |id| {
        format!(
            "/api/v1/experimental/approval/workspaces/{}/application-groups/{id}/templates",
            ws.slug
        )
    };
    let root_path = path(root.id);
    let child_path = path(child.id);
    assert_eq!(request("GET", &root_path, None).await.0, 403);
    assert_eq!(
        request(
            "PUT",
            "/api/v1/system-settings/experimental-approval",
            Some(json!({"enabled":true}))
        )
        .await
        .0,
        200
    );

    let binding =
        |template: &str| json!({"template_id":template,"version":1,"follow_latest":false});
    let policy = json!({"mode":"controlled","controlled":{"template":"operations","services":["payments.service"]}});
    for invalid in [
        json!({"bindings":{"http":binding("shell-strict")},"expected_revision":0}),
        json!({"bindings":{"sql":{"template_id":"sql-read","version":5}},"expected_revision":0}),
        json!({"bindings":{"fixed":binding("ssh-fixed")},"ssh_policy":policy,"expected_revision":0}),
        json!({"bindings":{"fixed":binding("ssh-fixed")},"ssh_policy":{"mode":"fixed","commands":[]},"expected_revision":0}),
    ] {
        assert_eq!(request("PUT", &root_path, Some(invalid)).await.0, 400);
    }
    let body = json!({"bindings":{"shell":binding("shell-operations"), "http":binding("http-review")},
                      "ssh_policy":policy,"expected_revision":0});
    let (status, saved) = request("PUT", &root_path, Some(body.clone())).await;
    assert_eq!(status, 200, "{saved}");
    assert_eq!(saved["revision"], 1);
    assert_eq!(request("PUT", &root_path, Some(body)).await.0, 409);
    let (status, inherited) = request("GET", &child_path, None).await;
    assert_eq!(status, 200);
    assert_eq!(inherited["bindings"], json!({}));
    assert_eq!(
        inherited["inherited_ssh_policy"]["controlled"]["template"],
        "operations"
    );
    assert_eq!(
        inherited["effective"]["shell"]["rules"]["approve"],
        json!(["restart"])
    );
    // Presets always require a matching local binding even if the ancestor has one.
    assert_eq!(
        request(
            "PUT",
            &child_path,
            Some(json!({"bindings":{}, "ssh_policy":policy, "expected_revision":0}))
        )
        .await
        .0,
        400
    );
    let (status, tightened) = request(
        "PUT",
        &child_path,
        Some(json!({
            "bindings":{"shell":binding("shell-diagnostic")},"expected_revision":0,
        })),
    )
    .await;
    assert_eq!(status, 200);
    let shell = &tightened["effective"]["shell"];
    assert_eq!(shell["rules"]["deny"], json!(["restart"]));
    assert_eq!(shell["rules"]["approve"], json!([]));
    assert_eq!(shell["sources"][0]["group_name"], "Prod");
    assert_eq!(shell["sources"][1]["group_id"], child.id.to_string());
    let (status, restored) = request(
        "PUT",
        &child_path,
        Some(json!({"bindings":{},"expected_revision":1})),
    )
    .await;
    assert_eq!(status, 200);
    assert_eq!(restored["effective"], inherited["effective"]);
    assert!(
        harness
            .store
            .group_guard_chain(ws.id, child.id)
            .await
            .unwrap()[1]
            .config
            .is_none()
    );

    harness.store.set_registration_allowed(true).await.unwrap();
    let other = harness
        .store
        .register_open_user("other", "Other", "$argon2id$v=19$m=19456,t=2,p=1$f$f")
        .await
        .unwrap();
    let (other_cookie, other_csrf) = seed_session_cookie(
        &harness.store,
        "veilway_admin",
        "veilway:local",
        &other.id.to_string(),
    )
    .await;
    for (method, body) in [
        ("GET", None),
        ("PUT", Some(json!({"bindings":{},"expected_revision":1}))),
    ] {
        assert_eq!(
            admin_http(
                &harness.router,
                method,
                &root_path,
                &other_cookie,
                &other_csrf,
                body
            )
            .await
            .0,
            403
        );
    }
}

#[tokio::test]
async fn folder_denials_reach_the_tunnel_and_folder_updates_revoke_existing_access() {
    let harness =
        start_gateway_with_auth(AdminAuth::local(ADMIN_ORIGIN_HEADER, true).unwrap()).await;
    let owner = agent_identity::seed_local_admin(&harness.store).await;
    let (cookie, csrf) = seed_session_cookie(
        &harness.store,
        "veilway_admin",
        "veilway:local",
        &owner.id.to_string(),
    )
    .await;
    let request = async |method: &str, path: &str, body: Option<Value>| {
        admin_http(&harness.router, method, path, &cookie, &csrf, body).await
    };
    assert_eq!(
        request(
            "PUT",
            "/api/v1/system-settings/experimental-approval",
            Some(json!({"enabled":true}))
        )
        .await
        .0,
        200
    );
    let ws = harness
        .store
        .get_workspace_by_slug(&format!("ws-{}", owner.id))
        .await
        .unwrap();
    let root = harness
        .store
        .create_application_group(ws.id, "Root")
        .await
        .unwrap();
    let child = harness
        .store
        .create_application_group_with_parent(ws.id, "Child", Some(root.id))
        .await
        .unwrap();
    let base = format!("/api/v1/experimental/approval/workspaces/{}", ws.slug);
    let group_url = format!("{base}/application-groups/{}/templates", root.id);
    let app_url = format!("/api/v1/workspaces/{}/applications", ws.slug);
    let upstream_hits = Arc::new(AtomicUsize::new(0));
    let hits = upstream_hits.clone();
    let upstream = Router::new().route(
        "/v1/ping",
        get(move || {
            hits.fetch_add(1, Ordering::SeqCst);
            async { Json(json!({"pong":true})) }
        }),
    );
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        let _ = axum::serve(listener, upstream).await;
    });
    let (status, app) = request("POST", &app_url, Some(json!({
        "name":"Guarded API", "type_id":"http-tunnel",
        "config":{"scheme":"http","host":"127.0.0.1","port":port,"allowed_path_prefix":"/v1",
            "experimental_approval":{"enabled":true, "template_binding":{"template_id":"http-routes","version":1},
            "policy":{"kind":"http_routes","routes":[{"method":"GET","path":"/v1/ping","response_fields":["pong"]}]}}},
        "policy":{"enabled":true,"max_duration_seconds":30}
    }))).await;
    assert_eq!(status, 201, "{app}");
    let id: ConnectorId = app["id"].as_str().unwrap().parse().unwrap();
    harness
        .store
        .set_application_group(ws.id, id, Some(child.id))
        .await
        .unwrap();
    assert_eq!(
        request("POST", &format!("{app_url}/{id}/check"), None)
            .await
            .0,
        200
    );
    let device = EnrolledDevice::enroll_local(&harness.store, &ws, owner.id).await;
    let token = device.issue_token(&harness.router, true).await;
    let verifier = tunnel_verifier_header(b"test-secret");
    let connect = async || {
        RawWsClient::try_connect(
            harness.addr,
            &device,
            &token,
            id,
            None,
            ("veilway-tunnel-verifier", &verifier),
        )
        .await
        .unwrap()
    };
    let mut live = connect().await;
    let http =
        b"GET /v1/ping HTTP/1.1\r\nHost: 127.0.0.1\r\nAuthorization: Bearer test-secret\r\n\r\n";
    live.send_tunnel_data(http).await;
    assert!(String::from_utf8_lossy(&live.recv_tunnel_data().await).contains("pong"));
    let (status, template) = request(
        "POST",
        "/api/v1/experimental/approval/templates",
        Some(json!({
            "name":"Deny reads","family":"http","rules":{"deny":["read"]}
        })),
    )
    .await;
    assert_eq!(status, 201);
    let (status, saved) = request(
        "PUT",
        &group_url,
        Some(json!({
            "bindings":{"http":{"template_id":template["id"],"version":1,"follow_latest":true}},
            "expected_revision":0
        })),
    )
    .await;
    assert_eq!(status, 200, "{saved}");
    tokio::time::timeout(Duration::from_secs(3), async {
        while live.read_next_frame().await.0 != 8 {}
    })
    .await
    .expect("a new inherited template must revoke the old tunnel");
    let (status, view) = request(
        "GET",
        &format!("{base}/applications/{id}/effective-rules"),
        None,
    )
    .await;
    assert_eq!(status, 200, "{view}");
    assert_eq!(view["effective"]["rules"]["deny"], json!(["read"]));
    assert_eq!(
        view["effective"]["sources"][0]["group_id"],
        root.id.to_string()
    );
    assert_eq!(
        view["effective"]["sources"][1]["template_id"],
        "http-routes"
    );
    let mut restricted = connect().await;
    restricted.send_tunnel_data(http).await;
    let denied = String::from_utf8_lossy(&restricted.recv_tunnel_data().await).into_owned();
    assert!(denied.contains("VW_TEMPLATE_DENIED"), "{denied}");
    assert_eq!(upstream_hits.load(Ordering::SeqCst), 1);
    let (status, _) = request("POST","/api/v1/experimental/approval/templates",Some(json!({
        "template_id":template["id"], "name":"Review reads","family":"http","rules":{"approve":["read"]}
    }))).await;
    assert_eq!(status, 201);
    tokio::time::timeout(Duration::from_secs(3), async {
        while restricted.read_next_frame().await.0 != 8 {}
    })
    .await
    .expect("a followed template update must revoke the old tunnel");

    // The new version requires review. Tightening a parent while the request is
    // pending must end the session and discard the approval before it can be used.
    let mut awaiting_review = connect().await;
    let mut events = harness.store.live_feed_hub().subscribe();
    awaiting_review.send_tunnel_data(http).await;
    let approval = tokio::time::timeout(Duration::from_secs(3), async {
        loop {
            let event = events.recv().await.unwrap();
            if event.operation_kind == "experimental_approval_pending" {
                break event.audit_event_id.unwrap();
            }
        }
    })
    .await
    .expect("an inherited review rule must enqueue approval");
    let (status, _) = request(
        "PUT",
        &group_url,
        Some(json!({
            "bindings":{"http":{"template_id":template["id"],"version":1,"follow_latest":false}},
            "expected_revision":1
        })),
    )
    .await;
    assert_eq!(status, 200);
    tokio::time::timeout(Duration::from_secs(3), async {
        while awaiting_review.read_next_frame().await.0 != 8 {}
    })
    .await
    .expect("superseded approvals must not keep a tunnel open");
    let (status, _) = request(
        "POST",
        &format!("/api/v1/experimental/approval/pending/{approval}/decide"),
        Some(json!({"decision":"allow_once"})),
    )
    .await;
    assert_eq!(status, 404);
    assert_eq!(upstream_hits.load(Ordering::SeqCst), 1);
}
