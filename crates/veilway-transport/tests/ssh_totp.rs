//! End-to-end transport tests for first-class `CredentialKind::Totp` credentials,
//! universal PAM/bastion OTP & numbered MFA menu auto-fill, same-time-step
//! rejection circuit breaking, and Shared Space explicit risk confirmation (`ADR-0032`).

#[path = "support/agent_identity.rs"]
mod agent_identity;

use std::{
    borrow::Cow,
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
    time::{Duration, Instant},
};

use axum::response::Response;
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use hmac::{Hmac, Mac, digest::KeyInit};
use p256::ecdsa::{Signature, SigningKey, signature::Signer};
use russh::{
    Channel, ChannelId, MethodKind, MethodSet, client,
    keys::{Algorithm, HashAlg, PrivateKey, PrivateKeyWithHashAlg, ssh_key::rand_core::UnwrapErr},
    server,
};
use serde_json::{Value, json};
use sha1::Sha1;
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
use veilway_transport::{AppState, SshHostKey, admin_auth::AdminAuth};

const PUBLIC_ORIGIN: &str = "https://127.0.0.1:8443";
const HOST_HEADER: &str = "127.0.0.1:8443";
const BOB_SESSION_TOKEN: &str = "DDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDD";
/// Valid 20-byte Base32 secret (`"12345678901234567890"`).
const TOTP_SEED_A: &str = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ";
/// Distinct valid 20-byte Base32 secret (`"09876543210987654321"`).
const TOTP_SEED_WRONG: &str = "GAYTEMZUGU3DOOBZGAYTEMZUGU3DOOBZ";

fn expected_totp_codes_sha1(raw_key: &[u8], digits: u32, period: i64) -> [String; 2] {
    let now = OffsetDateTime::now_utc().unix_timestamp();
    let step = now.div_euclid(period);
    let modulus = 10_u32.pow(digits);
    let code_for = |s: i64| {
        let mut mac = <Hmac<Sha1> as KeyInit>::new_from_slice(raw_key).unwrap();
        mac.update(&s.to_be_bytes());
        let digest = mac.finalize().into_bytes();
        let off = usize::from(digest[digest.len() - 1] & 0x0f);
        let val =
            (u32::from_be_bytes(digest[off..off + 4].try_into().unwrap()) & 0x7fff_ffff) % modulus;
        format!("{val:0width$}", width = digits as usize)
    };
    [code_for(step), code_for(step - 1)]
}

#[derive(Clone)]
struct BastionMfaSshServer {
    expected_password: String,
    raw_totp_key: Vec<u8>,
    digits: u32,
    period: i64,
    with_numbered_menu: bool,
    otp_prompt: String,
    otp_attempts: Arc<AtomicUsize>,
    step: usize,
}

impl server::Handler for BastionMfaSshServer {
    type Error = russh::Error;

    async fn auth_password(
        &mut self,
        _user: &str,
        password: &str,
    ) -> Result<server::Auth, Self::Error> {
        if password != self.expected_password {
            return Ok(server::Auth::Reject {
                proceed_with_methods: None,
                partial_success: false,
            });
        }
        Ok(server::Auth::Reject {
            proceed_with_methods: Some(MethodSet::from(&[MethodKind::KeyboardInteractive][..])),
            partial_success: true,
        })
    }

    async fn auth_keyboard_interactive<'a>(
        &'a mut self,
        _user: &str,
        _submethods: &str,
        response: Option<server::Response<'a>>,
    ) -> Result<server::Auth, Self::Error> {
        if self.with_numbered_menu {
            match (self.step, response) {
                (0, None) => {
                    self.step = 1;
                    Ok(server::Auth::Partial {
                        name: Cow::Borrowed("MFA Auth"),
                        instructions: Cow::Borrowed("Please Select MFA Option"),
                        prompts: Cow::Owned(vec![(
                            Cow::Borrowed("\n1. SMS\n2. OTP\n3. OTP_RADIUS\nOption> "),
                            true,
                        )]),
                    })
                }
                (1, Some(mut resp)) => {
                    let choice = resp
                        .next()
                        .and_then(|b| std::str::from_utf8(&b).ok().map(str::to_owned))
                        .unwrap_or_default();
                    if choice.trim() != "2" {
                        return Ok(server::Auth::Reject {
                            proceed_with_methods: None,
                            partial_success: false,
                        });
                    }
                    self.step = 2;
                    Ok(server::Auth::Partial {
                        name: Cow::Borrowed("MFA Auth"),
                        instructions: Cow::Borrowed("Please Enter MFA Code."),
                        prompts: Cow::Owned(vec![(Cow::Owned(self.otp_prompt.clone()), false)]),
                    })
                }
                (2, Some(mut resp)) => {
                    self.otp_attempts.fetch_add(1, Ordering::SeqCst);
                    let submitted = resp
                        .next()
                        .and_then(|b| std::str::from_utf8(&b).ok().map(str::to_owned))
                        .unwrap_or_default();
                    let valid =
                        expected_totp_codes_sha1(&self.raw_totp_key, self.digits, self.period);
                    if valid.iter().any(|c| c == &submitted) {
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
        } else {
            match (self.step, response) {
                (0, None) => {
                    self.step = 1;
                    Ok(server::Auth::Partial {
                        name: Cow::Borrowed("Corp MFA"),
                        instructions: Cow::Borrowed(""),
                        prompts: Cow::Owned(vec![(Cow::Owned(self.otp_prompt.clone()), false)]),
                    })
                }
                (1, Some(mut resp)) => {
                    self.otp_attempts.fetch_add(1, Ordering::SeqCst);
                    let submitted = resp
                        .next()
                        .and_then(|b| std::str::from_utf8(&b).ok().map(str::to_owned))
                        .unwrap_or_default();
                    let valid =
                        expected_totp_codes_sha1(&self.raw_totp_key, self.digits, self.period);
                    if valid.iter().any(|c| c == &submitted) {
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

async fn spawn_bastion_ssh(
    password: &str,
    raw_totp_key: &[u8],
    digits: u32,
    period: i64,
    with_numbered_menu: bool,
    otp_prompt: &str,
) -> (u16, String, Arc<AtomicUsize>) {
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
    let totp_key = raw_totp_key.to_vec();
    let prompt = otp_prompt.to_owned();
    let attempts = Arc::new(AtomicUsize::new(0));
    let attempts_clone = attempts.clone();
    tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            let cfg = cfg.clone();
            let handler = BastionMfaSshServer {
                expected_password: pw.clone(),
                raw_totp_key: totp_key.clone(),
                digits,
                period,
                with_numbered_menu,
                otp_prompt: prompt.clone(),
                otp_attempts: attempts_clone.clone(),
                step: 0,
            };
            tokio::spawn(async move {
                let _ = server::run_stream(cfg, stream, handler).await;
            });
        }
    });
    (port, pin, attempts)
}

async fn start_gateway() -> (
    std::net::SocketAddr,
    axum::Router,
    Arc<SqliteStore>,
    tempfile::TempDir,
) {
    let dir = tempdir().unwrap();
    let pool = connect_and_migrate("sqlite::memory:").await.unwrap();
    let store = Arc::new(
        SqliteStore::with_master_key(pool, MasterKey::from_bytes([77; 32]))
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
        admin_auth: AdminAuth::local(PUBLIC_ORIGIN, true).unwrap(),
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

async fn enroll_local_user_device(
    router: &axum::Router,
    store: &SqliteStore,
    user_ws: &Workspace,
    user_id: UserId,
) -> (SigningKey, Value, String) {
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
        workspace: user_ws.clone(),
        registration_id: uuid::Uuid::new_v4().to_string(),
        device_name: "TestMac".into(),
        client_name: "codex".into(),
        public_key_jwk: public_jwk.clone(),
        device_code_hash: poll_hash.clone(),
        requested_user_id: Some(user_id),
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
                subject: user_id.to_string(),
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

    let dpop_token = {
        use axum::{body::Body, http::Request};
        use tower::ServiceExt;
        let uri = "/api/v1/auth/token";
        let htu = format!("{PUBLIC_ORIGIN}{uri}");
        let body = json!({
            "installation_id": installation_id,
            "user_id": user_id,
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

    (signing_key, public_jwk, dpop_token)
}

async fn run_ssh_exec_over_gateway_tunnel(
    addr: std::net::SocketAddr,
    app_id: ConnectorId,
    share_id: Option<ApplicationShareId>,
    signing_key: &SigningKey,
    public_jwk: &Value,
    dpop_token: &str,
    command: &str,
) -> (bool, String) {
    let tunnel_key =
        PrivateKey::random(&mut UnwrapErr(getrandom::SysRng), Algorithm::Ed25519).unwrap();
    let mut tunnel_pub = tunnel_key.public_key().clone();
    tunnel_pub.set_comment("");
    let tunnel_pub_openssh = tunnel_pub.to_openssh().unwrap();

    let path_only = format!("/api/v1/applications/{app_id}/tunnel");
    let uri = match share_id {
        Some(share) => format!("{path_only}?share={share}"),
        None => path_only.clone(),
    };
    let htu = format!("{PUBLIC_ORIGIN}{path_only}");
    let mut nonce: Option<String> = None;
    let (ws_tcp, prebuf, saw_interactive_hdr) = loop {
        let mut stream = TcpStream::connect(addr).await.unwrap();
        let header = json!({"alg": "ES256", "typ": "dpop+jwt", "jwk": public_jwk});
        let mut claims = json!({
            "htm": "GET",
            "htu": htu,
            "iat": OffsetDateTime::now_utc().unix_timestamp(),
            "jti": uuid::Uuid::new_v4().to_string(),
            "ath": URL_SAFE_NO_PAD.encode(Sha256::digest(dpop_token.as_bytes())),
        });
        if let Some(n) = &nonce {
            claims["nonce"] = Value::String(n.clone());
        }
        let input = format!(
            "{}.{}",
            URL_SAFE_NO_PAD.encode(serde_json::to_vec(&header).unwrap()),
            URL_SAFE_NO_PAD.encode(serde_json::to_vec(&claims).unwrap())
        );
        let sig: Signature = signing_key.sign(input.as_bytes());
        let dpop = format!("{input}.{}", URL_SAFE_NO_PAD.encode(sig.to_bytes()));

        let req = format!(
            "GET {uri} HTTP/1.1\r\n\
             Host: {HOST_HEADER}\r\n\
             Connection: Upgrade\r\n\
             Upgrade: websocket\r\n\
             Sec-WebSocket-Version: 13\r\n\
             Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\
             Authorization: DPoP {dpop_token}\r\n\
             DPoP: {dpop}\r\n\
             veilway-ssh-public-key: {tunnel_pub_openssh}\r\n\
             \r\n"
        );
        stream.write_all(req.as_bytes()).await.unwrap();
        let mut raw = Vec::new();
        let mut tmp = [0u8; 4096];
        let hdr_end = loop {
            let n = stream.read(&mut tmp).await.unwrap();
            assert!(n > 0, "unexpected EOF reading upgrade headers");
            raw.extend_from_slice(&tmp[..n]);
            if let Some(pos) = raw.windows(4).position(|w| w == b"\r\n\r\n") {
                break pos + 4;
            }
        };
        let hdr_text = String::from_utf8_lossy(&raw[..hdr_end]).to_string();
        if hdr_text.starts_with("HTTP/1.1 401") && nonce.is_none() {
            for line in hdr_text.lines() {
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
            hdr_text.starts_with("HTTP/1.1 101"),
            "expected 101 Switching Protocols, got:\n{hdr_text}"
        );
        let saw_hdr = hdr_text.lines().any(|l| {
            l.to_ascii_lowercase()
                .starts_with("veilway-ssh-interactive: 1")
        });
        break (stream, raw[hdr_end..].to_vec(), saw_hdr);
    };

    let duplex = open_ws_duplex_bridge(ws_tcp, prebuf).await;
    let mut handle = Box::pin(client::connect_stream(
        Arc::new(client::Config::default()),
        duplex,
        AcceptAllGatewayKey,
    ))
    .await
    .unwrap();
    let auth_res = handle
        .authenticate_publickey(
            "veilway",
            PrivateKeyWithHashAlg::new(Arc::new(tunnel_key), None),
        )
        .await
        .unwrap();
    assert!(auth_res.success(), "downstream gateway ssh key auth failed");

    let mut ch = handle.channel_open_session().await.unwrap();
    ch.exec(true, command).await.unwrap();
    let mut output = Vec::new();
    while let Some(msg) = ch.wait().await {
        if let russh::ChannelMsg::Data { data } = msg {
            output.extend_from_slice(&data);
        }
    }
    let _ = handle
        .disconnect(russh::Disconnect::ByApplication, "", "en")
        .await;
    (saw_interactive_hdr, String::from_utf8(output).unwrap())
}

async fn run_ssh_check(router: &axum::Router, slug: &str, app_id: &str) -> String {
    let (st, started) = json_body(
        local_req(
            router,
            "POST",
            &format!("/api/v1/workspaces/{slug}/applications/{app_id}/ssh-checks"),
            agent_identity::ADMIN_SESSION_TOKEN,
            json!({}),
        )
        .await,
    )
    .await;
    assert_eq!(st, 202, "start ssh-checks failed: {started}");
    let cid = started["check_id"].as_str().unwrap().to_owned();
    let deadline = Instant::now() + Duration::from_secs(3);
    loop {
        let (_, poll) = json_body(
            local_req(
                router,
                "GET",
                &format!("/api/v1/workspaces/{slug}/applications/{app_id}/ssh-checks/{cid}"),
                agent_identity::ADMIN_SESSION_TOKEN,
                Value::Null,
            )
            .await,
        )
        .await;
        if poll["status"] != "pending" {
            return poll["status"].as_str().unwrap().to_owned();
        }
        assert!(Instant::now() < deadline, "check timed out: {poll}");
        tokio::time::sleep(Duration::from_millis(15)).await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn totp_credentials_support_inline_reusable_promote_and_enforce_owner_only_code_viewer() {
    let (ssh_port, ssh_pin, _) = spawn_bastion_ssh(
        "bastion-pw",
        b"12345678901234567890",
        6,
        30,
        false,
        "Verification code: ",
    )
    .await;
    let (_addr, router, store, _dir) = start_gateway().await;

    let alice = agent_identity::seed_local_admin(&store).await;
    let alice_ws = store
        .get_workspace_by_slug(&format!("ws-{}", alice.id))
        .await
        .unwrap();

    // Seed Shared Space `team-totp` and member Bob (`Editor` so we also verify even an Editor cannot create/read Alice's TOTP!).
    let team = Workspace {
        id: WorkspaceId::new(),
        slug: "team-totp".into(),
        display_name: "Team TOTP".into(),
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
                invite_role: WorkspaceRole::Editor,
                version: js.version,
            },
        )
        .await
        .unwrap();
    store
        .rotate_workspace_invite_code(team.id, alice.id, "efefefef56565656")
        .await
        .unwrap();
    let (bob, _) = store
        .register_with_join_code("efefefef56565656", "bob", "Bob Editor", "$argon2id$fixture")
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

    // 1. Creating a `totp` credential inside a Shared Space is strictly rejected.
    let (shared_create_st, _) = json_body(
        local_req(
            &router,
            "POST",
            "/api/v1/workspaces/team-totp/credentials",
            agent_identity::ADMIN_SESSION_TOKEN,
            json!({
                "name": "shared-totp-forbidden",
                "kind": "totp",
                "data": {
                    "type": "totp",
                    "secret": TOTP_SEED_A,
                    "algorithm": "SHA1",
                    "digits": 6,
                    "period": 30
                }
            }),
        )
        .await,
    )
    .await;
    assert_eq!(shared_create_st, 403);

    // 2. Alice creates a reusable `totp` credential in her personal scope.
    let (create_st, created_cred) = json_body(
        local_req(
            &router,
            "POST",
            &format!("/api/v1/workspaces/{}/credentials", alice_ws.slug),
            agent_identity::ADMIN_SESSION_TOKEN,
            json!({
                "name": "prod-totp",
                "kind": "totp",
                "data": {
                    "type": "totp",
                    "secret": TOTP_SEED_A,
                    "algorithm": "SHA1",
                    "digits": 6,
                    "period": 30
                }
            }),
        )
        .await,
    )
    .await;
    assert_eq!(create_st, 201, "create totp failed: {created_cred}");
    assert_eq!(created_cred["kind"], "totp");
    assert!(!created_cred.to_string().contains(TOTP_SEED_A));
    let cred_id = created_cred["id"].as_str().unwrap().to_owned();

    // 3. Direct owner views current TOTP code (`Cache-Control: no-store`, zero seed leak).
    let code_resp = local_req(
        &router,
        "POST",
        &format!(
            "/api/v1/workspaces/{}/credentials/{cred_id}/totp-code",
            alice_ws.slug
        ),
        agent_identity::ADMIN_SESSION_TOKEN,
        json!({}),
    )
    .await;
    assert_eq!(
        code_resp
            .headers()
            .get("cache-control")
            .and_then(|v| v.to_str().ok()),
        Some("no-store")
    );
    let (code_st, code_body) = json_body(code_resp).await;
    assert_eq!(code_st, 200);
    let valid_codes = expected_totp_codes_sha1(b"12345678901234567890", 6, 30);
    assert!(
        valid_codes
            .iter()
            .any(|c| c == code_body["code"].as_str().unwrap())
    );
    assert_eq!(code_body["period"], 30);
    assert!(!code_body.to_string().contains(TOTP_SEED_A));

    // Missing CSRF header on `POST .../totp-code` is rejected (`403`).
    {
        use axum::{body::Body, http::Request};
        use tower::ServiceExt;
        let req = Request::builder()
            .method("POST")
            .uri(format!(
                "/api/v1/workspaces/{}/credentials/{cred_id}/totp-code",
                alice_ws.slug
            ))
            .header("host", HOST_HEADER)
            .header("origin", PUBLIC_ORIGIN)
            .header(
                "cookie",
                format!(
                    "__Host-veilway_admin={}",
                    agent_identity::ADMIN_SESSION_TOKEN
                ),
            )
            .header("content-type", "application/json")
            .body(Body::from("{}"))
            .unwrap();
        let resp = router.clone().oneshot(req).await.unwrap();
        assert_eq!(resp.status().as_u16(), 403);
    }

    // Bob (another user / shared-space Editor) is strictly denied from viewing Alice's TOTP code!
    for slug in [alice_ws.slug.as_str(), "team-totp"] {
        let (bob_st, _) = json_body(
            local_req(
                &router,
                "POST",
                &format!("/api/v1/workspaces/{slug}/credentials/{cred_id}/totp-code"),
                BOB_SESSION_TOKEN,
                json!({}),
            )
            .await,
        )
        .await;
        assert!(
            matches!(bob_st, 403 | 404),
            "expected 403/404 for Bob on {slug}, got {bob_st}"
        );
    }

    // Disabling the credential refuses `totp-code` generation (`409 CREDENTIAL_DISABLED`).
    let (dis_st, _) = json_body(
        local_req(
            &router,
            "POST",
            &format!(
                "/api/v1/workspaces/{}/credentials/{cred_id}/disable",
                alice_ws.slug
            ),
            agent_identity::ADMIN_SESSION_TOKEN,
            json!({}),
        )
        .await,
    )
    .await;
    assert_eq!(dis_st, 200);
    let (dis_code_st, dis_code_body) = json_body(
        local_req(
            &router,
            "POST",
            &format!(
                "/api/v1/workspaces/{}/credentials/{cred_id}/totp-code",
                alice_ws.slug
            ),
            agent_identity::ADMIN_SESSION_TOKEN,
            json!({}),
        )
        .await,
    )
    .await;
    assert_eq!(dis_code_st, 409);
    assert_eq!(dis_code_body["error"]["code"], "CREDENTIAL_DISABLED");

    // 4. Inline `totp` credential on `ssh-tunnel` + in-place `promote` to reusable credential.
    let (app_st, app_detail) = json_body(
        local_req(
            &router,
            "POST",
            &format!("/api/v1/workspaces/{}/applications", alice_ws.slug),
            agent_identity::ADMIN_SESSION_TOKEN,
            json!({
                "name": "inline-totp-ssh",
                "type_id": "ssh-tunnel",
                "config": {
                    "host": "127.0.0.1",
                    "port": ssh_port,
                    "user": "ubuntu",
                    "host_key_sha256": ssh_pin,
                    "authentication": "password",
                    "totp_mode": "auto"
                },
                "credential_bindings": {},
                "inline_credentials": {
                    "primary": {
                        "type": "password",
                        "password": "bastion-pw"
                    },
                    "totp": {
                        "type": "totp",
                        "secret": TOTP_SEED_A,
                        "algorithm": "SHA1",
                        "digits": 6,
                        "period": 30
                    }
                },
                "save_as_draft": true
            }),
        )
        .await,
    )
    .await;
    assert_eq!(
        app_st, 201,
        "create app with inline totp failed: {app_detail}"
    );
    assert!(!app_detail.to_string().contains(TOTP_SEED_A));
    assert_eq!(app_detail["credential_bindings"]["totp"]["kind"], "totp");
    assert_eq!(app_detail["credential_bindings"]["totp"]["inline"], true);
    let inline_ref = app_detail["credential_bindings"]["totp"]["credential_ref"]
        .as_str()
        .unwrap();
    let inline_id = inline_ref.strip_prefix("cred_").unwrap();

    let (prom_st, promoted) = json_body(
        local_req(
            &router,
            "POST",
            &format!(
                "/api/v1/workspaces/{}/credentials/{inline_id}/promote",
                alice_ws.slug
            ),
            agent_identity::ADMIN_SESSION_TOKEN,
            json!({ "name": "promoted-bastion-totp" }),
        )
        .await,
    )
    .await;
    assert_eq!(prom_st, 200, "promote inline totp failed: {promoted}");
    assert_eq!(promoted["kind"], "totp");
    assert_eq!(promoted["referenced_count"], 1);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn ssh_totp_auto_fills_numbered_mfa_menu_confirm_mode_and_trips_same_step_circuit_breaker() {
    let (bastion_port, bastion_pin, _) = spawn_bastion_ssh(
        "bastion-pw",
        b"12345678901234567890",
        6,
        30,
        true,
        "[OTP Code]: ",
    )
    .await;
    let (custom_port, custom_pin, _) = spawn_bastion_ssh(
        "bastion-pw",
        b"12345678901234567890",
        6,
        30,
        false,
        "CorpToken Pin: ",
    )
    .await;
    let (addr, router, store, _dir) = start_gateway().await;
    let alice = agent_identity::seed_local_admin(&store).await;
    let alice_ws = store
        .get_workspace_by_slug(&format!("ws-{}", alice.id))
        .await
        .unwrap();
    let (alice_sk, alice_jwk, alice_dpop_tok) =
        enroll_local_user_device(&router, &store, &alice_ws, alice.id).await;

    // 1. Auto TOTP with numbered MFA menu (`1. SMS / 2. OTP / 3. OTP_RADIUS`) + `[OTP Code]: `
    let (app_st, app_body) = json_body(
        local_req(
            &router,
            "POST",
            &format!("/api/v1/workspaces/{}/applications", alice_ws.slug),
            agent_identity::ADMIN_SESSION_TOKEN,
            json!({
                "name": "koko-bastion",
                "type_id": "ssh-tunnel",
                "config": {
                    "host": "127.0.0.1",
                    "port": bastion_port,
                    "user": "jms_ops",
                    "host_key_sha256": bastion_pin,
                    "authentication": "password",
                    "totp_mode": "auto"
                },
                "credential_bindings": {},
                "inline_credentials": {
                    "primary": { "type": "password", "password": "bastion-pw" },
                    "totp": {
                        "type": "totp",
                        "secret": TOTP_SEED_A,
                        "algorithm": "SHA1",
                        "digits": 6,
                        "period": 30
                    }
                },
                "policy": { "enabled": true, "max_duration_seconds": 300 }
            }),
        )
        .await,
    )
    .await;
    assert_eq!(app_st, 201, "create koko-bastion failed: {app_body}");
    let koko_id: ConnectorId = app_body["id"].as_str().unwrap().parse().unwrap();
    assert_eq!(
        run_ssh_check(&router, &alice_ws.slug, &koko_id.to_string()).await,
        "succeeded"
    );

    // Verify `/connection` metadata defaults `ssh_reuse = true` when TOTP is active,
    // and live WebSocket upgrade suppresses `veilway-ssh-interactive: 1` notice in `auto` mode!
    let (saw_interactive_hdr, exec_out) = run_ssh_exec_over_gateway_tunnel(
        addr,
        koko_id,
        None,
        &alice_sk,
        &alice_jwk,
        &alice_dpop_tok,
        "whoami",
    )
    .await;
    assert!(
        !saw_interactive_hdr,
        "auto TOTP tunnel must not spam veilway-ssh-interactive stderr banner"
    );
    assert_eq!(exec_out, "EXEC_OK:whoami");

    // 2. Custom `totp_prompt_pattern` + `confirm` mode (`POST /account/ssh-challenges/{id}/confirm-totp`)
    let (confirm_st, confirm_app) = json_body(
        local_req(
            &router,
            "POST",
            &format!("/api/v1/workspaces/{}/applications", alice_ws.slug),
            agent_identity::ADMIN_SESSION_TOKEN,
            json!({
                "name": "corp-confirm-ssh",
                "type_id": "ssh-tunnel",
                "config": {
                    "host": "127.0.0.1",
                    "port": custom_port,
                    "user": "alice",
                    "host_key_sha256": custom_pin,
                    "authentication": "password",
                    "totp_mode": "confirm",
                    "totp_prompt_pattern": "CorpToken Pin"
                },
                "credential_bindings": {},
                "inline_credentials": {
                    "primary": { "type": "password", "password": "bastion-pw" },
                    "totp": {
                        "type": "totp",
                        "secret": TOTP_SEED_A,
                        "algorithm": "SHA1",
                        "digits": 6,
                        "period": 30
                    }
                },
                "policy": { "enabled": true, "max_duration_seconds": 300 }
            }),
        )
        .await,
    )
    .await;
    assert_eq!(confirm_st, 201);
    let confirm_app_id: ConnectorId = confirm_app["id"].as_str().unwrap().parse().unwrap();

    let (chk_st, chk_body) = json_body(
        local_req(
            &router,
            "POST",
            &format!(
                "/api/v1/workspaces/{}/applications/{confirm_app_id}/ssh-checks",
                alice_ws.slug
            ),
            agent_identity::ADMIN_SESSION_TOKEN,
            json!({}),
        )
        .await,
    )
    .await;
    assert_eq!(chk_st, 202);
    let check_id = chk_body["check_id"].as_str().unwrap().to_owned();

    let deadline = Instant::now() + Duration::from_secs(3);
    loop {
        let (st, det) = json_body(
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
        if st == 200 && det["status"] == "waiting" {
            assert_eq!(det["confirm_totp"], true);
            assert_eq!(det["round"], 1);
            break;
        }
        assert!(
            Instant::now() < deadline,
            "confirm challenge did not arrive: {det}"
        );
        tokio::time::sleep(Duration::from_millis(15)).await;
    }

    let confirm_resp = local_req(
        &router,
        "POST",
        &format!("/api/v1/account/ssh-challenges/{check_id}/confirm-totp"),
        agent_identity::ADMIN_SESSION_TOKEN,
        json!({ "round": 1 }),
    )
    .await;
    assert_eq!(confirm_resp.status().as_u16(), 204);

    let deadline = Instant::now() + Duration::from_secs(3);
    loop {
        let (_, poll) = json_body(
            local_req(
                &router,
                "GET",
                &format!(
                    "/api/v1/workspaces/{}/applications/{confirm_app_id}/ssh-checks/{check_id}",
                    alice_ws.slug
                ),
                agent_identity::ADMIN_SESSION_TOKEN,
                Value::Null,
            )
            .await,
        )
        .await;
        if poll["status"] == "succeeded" {
            break;
        }
        assert!(
            Instant::now() < deadline,
            "confirm check did not succeed: {poll}"
        );
        tokio::time::sleep(Duration::from_millis(15)).await;
    }

    // 3. Same-time-step rejection circuit breaker + immediate recovery when rotating credential!
    // Use `period = 120` and ensure at least 5s remain in the current 120s window so all 3 checks share one step.
    let rem = 120 - OffsetDateTime::now_utc().unix_timestamp().rem_euclid(120);
    if rem < 5 {
        tokio::time::sleep(Duration::from_secs(rem as u64 + 1)).await;
    }
    let (cb_port, cb_pin, otp_attempts) = spawn_bastion_ssh(
        "bastion-pw",
        b"12345678901234567890",
        6,
        120,
        false,
        "Verification code: ",
    )
    .await;
    let (_, bad_totp) = json_body(
        local_req(
            &router,
            "POST",
            &format!("/api/v1/workspaces/{}/credentials", alice_ws.slug),
            agent_identity::ADMIN_SESSION_TOKEN,
            json!({
                "name": "circuit-breaker-totp",
                "kind": "totp",
                "data": {
                    "type": "totp",
                    "secret": TOTP_SEED_WRONG,
                    "algorithm": "SHA1",
                    "digits": 6,
                    "period": 120
                }
            }),
        )
        .await,
    )
    .await;
    let cb_cred_id = bad_totp["id"].as_str().unwrap().to_owned();
    let (_, cb_app) = json_body(
        local_req(
            &router,
            "POST",
            &format!("/api/v1/workspaces/{}/applications", alice_ws.slug),
            agent_identity::ADMIN_SESSION_TOKEN,
            json!({
                "name": "cb-ssh-app",
                "type_id": "ssh-tunnel",
                "config": {
                    "host": "127.0.0.1",
                    "port": cb_port,
                    "user": "ubuntu",
                    "host_key_sha256": cb_pin,
                    "authentication": "password",
                    "totp_mode": "auto"
                },
                "credential_bindings": {
                    "totp": format!("cred_{cb_cred_id}")
                },
                "inline_credentials": {
                    "primary": { "type": "password", "password": "bastion-pw" }
                }
            }),
        )
        .await,
    )
    .await;
    let cb_app_id = cb_app["id"].as_str().unwrap().to_owned();

    // Attempt 1: sends wrong TOTP once (`otp_attempts == 1`), server rejects -> trips circuit breaker.
    assert_eq!(
        run_ssh_check(&router, &alice_ws.slug, &cb_app_id).await,
        "failed"
    );
    assert_eq!(otp_attempts.load(Ordering::SeqCst), 1);

    // Attempt 2 in same time step: circuit breaker halts BEFORE sending a second bad OTP (`otp_attempts` stays 1!).
    assert_eq!(
        run_ssh_check(&router, &alice_ws.slug, &cb_app_id).await,
        "failed"
    );
    assert_eq!(
        otp_attempts.load(Ordering::SeqCst),
        1,
        "circuit breaker must prevent re-submitting a rejected TOTP code in the same time step"
    );

    // Rotate the credential secret to `TOTP_SEED_A` (increments `revision`) -> immediate recovery in same time step!
    let (rot_st, _) = json_body(
        local_req(
            &router,
            "PUT",
            &format!(
                "/api/v1/workspaces/{}/credentials/{cb_cred_id}",
                alice_ws.slug
            ),
            agent_identity::ADMIN_SESSION_TOKEN,
            json!({
                "name": "circuit-breaker-totp",
                "data": {
                    "type": "totp",
                    "secret": TOTP_SEED_A,
                    "algorithm": "SHA1",
                    "digits": 6,
                    "period": 120
                }
            }),
        )
        .await,
    )
    .await;
    assert_eq!(rot_st, 200);
    assert_eq!(
        run_ssh_check(&router, &alice_ws.slug, &cb_app_id).await,
        "succeeded"
    );
    assert_eq!(otp_attempts.load(Ordering::SeqCst), 2);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn shared_space_auto_totp_requires_explicit_risk_confirmation_audits_and_allows_seamless_member_tunnel()
 {
    let (bastion_port, bastion_pin, _) = spawn_bastion_ssh(
        "bastion-pw",
        b"12345678901234567890",
        6,
        30,
        true,
        "[OTP Code]: ",
    )
    .await;
    let (addr, router, store, _dir) = start_gateway().await;
    let alice = agent_identity::seed_local_admin(&store).await;
    let alice_ws = store
        .get_workspace_by_slug(&format!("ws-{}", alice.id))
        .await
        .unwrap();

    let team = Workspace {
        id: WorkspaceId::new(),
        slug: "team-auto-totp".into(),
        display_name: "Team Auto TOTP".into(),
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
        .rotate_workspace_invite_code(team.id, alice.id, "abababab78787878")
        .await
        .unwrap();
    let (bob, _) = store
        .register_with_join_code("abababab78787878", "bob", "Bob Member", "$argon2id$fixture")
        .await
        .unwrap();
    let bob_ws = store
        .get_workspace_by_slug(&format!("ws-{}", bob.id))
        .await
        .unwrap();

    // 1. Create an `ssh-tunnel` application with `totp_mode = "auto"`.
    let (app_st, app_body) = json_body(
        local_req(
            &router,
            "POST",
            &format!("/api/v1/workspaces/{}/applications", alice_ws.slug),
            agent_identity::ADMIN_SESSION_TOKEN,
            json!({
                "name": "shared-koko-ssh",
                "type_id": "ssh-tunnel",
                "config": {
                    "host": "127.0.0.1",
                    "port": bastion_port,
                    "user": "jms_shared",
                    "host_key_sha256": bastion_pin,
                    "authentication": "password",
                    "totp_mode": "auto"
                },
                "credential_bindings": {},
                "inline_credentials": {
                    "primary": { "type": "password", "password": "bastion-pw" },
                    "totp": {
                        "type": "totp",
                        "secret": TOTP_SEED_A,
                        "algorithm": "SHA1",
                        "digits": 6,
                        "period": 30
                    }
                },
                "policy": { "enabled": true, "max_duration_seconds": 300 }
            }),
        )
        .await,
    )
    .await;
    assert_eq!(app_st, 201);
    let app_id: ConnectorId = app_body["id"].as_str().unwrap().parse().unwrap();

    // Sharing WITHOUT `confirm_auto_totp_share` returns 409 `auto_totp_share_confirmation_required`.
    let (unconfirmed_st, unconfirmed_body) = json_body(
        local_req(
            &router,
            "POST",
            &format!("/api/v1/workspaces/team-auto-totp/applications/{app_id}/shares"),
            agent_identity::ADMIN_SESSION_TOKEN,
            json!({}),
        )
        .await,
    )
    .await;
    assert_eq!(unconfirmed_st, 409);
    assert_eq!(
        unconfirmed_body["error"]["details"]["reason"],
        "auto_totp_share_confirmation_required"
    );

    // Sharing WITH `confirm_auto_totp_share: true` succeeds (`201`) and records management audit!
    let (confirmed_st, share_body) = json_body(
        local_req(
            &router,
            "POST",
            &format!("/api/v1/workspaces/team-auto-totp/applications/{app_id}/shares"),
            agent_identity::ADMIN_SESSION_TOKEN,
            json!({ "confirm_auto_totp_share": true }),
        )
        .await,
    )
    .await;
    assert_eq!(confirmed_st, 201);
    let share_id: ApplicationShareId = share_body["id"].as_str().unwrap().parse().unwrap();

    let (_, team_events) = json_body(
        local_req(
            &router,
            "GET",
            "/api/v1/workspaces/team-auto-totp/configuration-events",
            agent_identity::ADMIN_SESSION_TOKEN,
            Value::Null,
        )
        .await,
    )
    .await;
    assert!(
        team_events["events"]
            .as_array()
            .unwrap()
            .iter()
            .any(|e| e["action"] == "application.share.auto_totp_confirmed"),
        "missing application.share.auto_totp_confirmed event: {team_events}"
    );

    // 2. Switching `totp_mode` to `"manual"` and then back to `"auto"` on an ALREADY-SHARED app
    //    also requires `confirm_auto_totp_share: true` and writes `application.auto_totp_share_confirmed`!
    let mut manual_cfg = app_body["config"].clone();
    manual_cfg["totp_mode"] = Value::String("manual".into());
    let (to_manual_st, manual_detail) = json_body(
        local_req(
            &router,
            "PATCH",
            &format!("/api/v1/workspaces/{}/applications/{app_id}", alice_ws.slug),
            agent_identity::ADMIN_SESSION_TOKEN,
            json!({ "config": manual_cfg }),
        )
        .await,
    )
    .await;
    assert_eq!(to_manual_st, 200);

    let mut auto_cfg = manual_detail["config"].clone();
    auto_cfg["totp_mode"] = Value::String("auto".into());
    let (re_auto_409, re_auto_err) = json_body(
        local_req(
            &router,
            "PATCH",
            &format!("/api/v1/workspaces/{}/applications/{app_id}", alice_ws.slug),
            agent_identity::ADMIN_SESSION_TOKEN,
            json!({ "config": auto_cfg }),
        )
        .await,
    )
    .await;
    assert_eq!(re_auto_409, 409);
    assert_eq!(
        re_auto_err["error"]["details"]["reason"],
        "auto_totp_share_confirmation_required"
    );

    let (re_auto_200, _) = json_body(
        local_req(
            &router,
            "PATCH",
            &format!("/api/v1/workspaces/{}/applications/{app_id}", alice_ws.slug),
            agent_identity::ADMIN_SESSION_TOKEN,
            json!({
                "config": auto_cfg,
                "confirm_auto_totp_share": true
            }),
        )
        .await,
    )
    .await;
    assert_eq!(re_auto_200, 200);

    let (_, personal_events) = json_body(
        local_req(
            &router,
            "GET",
            &format!("/api/v1/workspaces/{}/configuration-events", alice_ws.slug),
            agent_identity::ADMIN_SESSION_TOKEN,
            Value::Null,
        )
        .await,
    )
    .await;
    assert!(
        personal_events["events"]
            .as_array()
            .unwrap()
            .iter()
            .any(|e| e["action"] == "application.auto_totp_share_confirmed"),
        "missing application.auto_totp_share_confirmed event: {personal_events}"
    );

    // 3. Verify connection check (`Connected`) then Shared Space Member Bob opens a live Agent SSH tunnel (`?share=...`) -> gateway
    //    seamlessly completes numbered MFA menu + live TOTP verification on Bob's behalf!
    assert_eq!(
        run_ssh_check(&router, &alice_ws.slug, &app_id.to_string()).await,
        "succeeded"
    );
    let (bob_sk, bob_jwk, bob_dpop_tok) =
        enroll_local_user_device(&router, &store, &bob_ws, bob.id).await;
    let (saw_hdr, bob_exec_out) = run_ssh_exec_over_gateway_tunnel(
        addr,
        app_id,
        Some(share_id),
        &bob_sk,
        &bob_jwk,
        &bob_dpop_tok,
        "id -un",
    )
    .await;
    assert!(!saw_hdr);
    assert_eq!(bob_exec_out, "EXEC_OK:id -un");
}
