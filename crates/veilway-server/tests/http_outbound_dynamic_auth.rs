//! End-to-end live TLS integration tests for HTTP Outbound Dynamic Token Exchange,
//! Multi-Dialect Request Signing, Signed Webhooks, and Native S3/Cloud SDK Re-Signing (`ADR-0036`).

#[path = "../../veilway-transport/tests/support/agent_identity.rs"]
mod agent_identity;

#[path = "support/redis_tls.rs"]
#[allow(dead_code)]
mod redis_tls;

use std::{
    sync::{
        Arc, Mutex,
        atomic::{AtomicUsize, Ordering},
    },
    time::Duration,
};

use axum::{Router, body::Body, http::Request};
use base64::{
    Engine,
    engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD},
};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use time::OffsetDateTime;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
};
use tower::ServiceExt;
use veilway_domain::*;
use veilway_persistence::{
    AdminMutationContext, DatabaseStore, MasterKey, connect_and_migrate,
    device_enrollments::StartEnrollment,
};
use veilway_transport::{AppState, SshHostKey, admin_auth::AdminAuth};

const TEST_ORIGIN: &str = "https://127.0.0.1:18443";
const TEST_AGENT_ORIGIN: &str = "https://127.0.0.1:18443";
const TEST_HOST_HEADER: &str = "127.0.0.1:18443";
const ADMIN_SESSION: &str = agent_identity::ADMIN_SESSION_TOKEN;

fn actor_ctx(user: UserId) -> AdminMutationContext {
    AdminMutationContext {
        issuer: "veilway:local".into(),
        subject: user.to_string(),
        session_id: None,
        request_id: uuid::Uuid::new_v4().to_string(),
        method: "POST".into(),
        route_template: "/api/v1/test".into(),
    }
}

struct LiveGateway {
    addr: std::net::SocketAddr,
    router: Router,
    store: Arc<DatabaseStore>,
    owner: UserId,
    personal_ws: Workspace,
    _dir: tempfile::TempDir,
}

async fn start_live_gateway() -> LiveGateway {
    let dir = tempfile::tempdir().unwrap();
    let db_path = dir.path().join("veilway.db");
    let pool = connect_and_migrate(&format!("sqlite://{}?mode=rwc", db_path.display()))
        .await
        .unwrap();
    let store = Arc::new(DatabaseStore::with_master_key(
        pool,
        MasterKey::from_bytes([77; 32]),
    ));
    for contract in veilway_mcp::applications::application_contracts() {
        store.upsert_tool_contract(&contract).await.unwrap();
    }
    let owner_rec = agent_identity::seed_local_admin(&store).await;
    let personal_ws = store
        .get_workspace_by_slug(&format!("ws-{}", owner_rec.id))
        .await
        .unwrap();

    let authorizer: Arc<dyn veilway_policy::Authorize> =
        Arc::new(veilway_policy::CapabilityAuthorizer::new(store.clone()));
    let catalog = Arc::new(veilway_mcp::StoreToolCatalog::new(
        store.clone(),
        store.clone(),
    ));
    let executor = Arc::new(veilway_mcp::ApplicationExecutor::new(store.clone()));
    let audit: Arc<dyn AuditSink> = store.clone();
    let gateway = Arc::new(veilway_mcp::McpGateway::new(
        catalog,
        authorizer.clone(),
        executor,
        audit.clone(),
    ));
    let proxy_credential = Arc::new(
        veilway_credential::CompositeCredentialProvider::new().with_vault_resolver(store.clone()),
    );
    let admin_auth = AdminAuth::local(TEST_ORIGIN, true).unwrap();
    let agent_auth = veilway_transport::agent_auth::AgentAuth::new(
        agent_identity::token_service(TEST_AGENT_ORIGIN),
        TEST_AGENT_ORIGIN.into(),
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
        approval: Default::default(),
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
    LiveGateway {
        addr,
        router,
        store,
        owner: owner_rec.id,
        personal_ws,
        _dir: dir,
    }
}

async fn admin_json(router: &Router, method: &str, uri: &str, body: Value) -> (u16, Value) {
    let csrf = agent_identity::admin_csrf_token(ADMIN_SESSION);
    let cookie = format!("__Host-veilway_admin={ADMIN_SESSION}; veilway_admin={ADMIN_SESSION}");
    let req_body = if method == "GET" && body.is_null() {
        Body::empty()
    } else {
        Body::from(body.to_string())
    };
    let req = Request::builder()
        .method(method)
        .uri(uri)
        .header("host", TEST_HOST_HEADER)
        .header("origin", TEST_ORIGIN)
        .header("cookie", cookie)
        .header("x-csrf-token", csrf)
        .header("content-type", "application/json")
        .body(req_body)
        .unwrap();
    let resp = router.clone().oneshot(req).await.unwrap();
    let status = resp.status().as_u16();
    let bytes = axum::body::to_bytes(resp.into_body(), 1 << 20)
        .await
        .unwrap();
    (
        status,
        serde_json::from_slice(&bytes).unwrap_or(Value::Null),
    )
}

const OTHER_EC_PRIVATE: &[u8] =
    include_bytes!("../../veilway-transport/tests/fixtures/other-agent-private.pem");
const OTHER_EC_PUBLIC_JWK: &[u8] =
    include_bytes!("../../veilway-transport/tests/fixtures/other-agent-public.jwk");

#[derive(Clone)]
struct EnrolledDevice {
    installation_id: AgentId,
    user_id: UserId,
    ec_private_pem: &'static [u8],
    public_jwk: Value,
}

impl EnrolledDevice {
    async fn enroll(
        store: &DatabaseStore,
        personal: &Workspace,
        user: UserId,
        use_other_key: bool,
    ) -> Self {
        let (ec_private_pem, public_jwk): (&'static [u8], Value) = if use_other_key {
            (
                OTHER_EC_PRIVATE,
                serde_json::from_slice(OTHER_EC_PUBLIC_JWK).unwrap(),
            )
        } else {
            (agent_identity::EC_PRIVATE, agent_identity::public_jwk())
        };
        let x = public_jwk["x"].as_str().unwrap();
        let y = public_jwk["y"].as_str().unwrap();
        let canonical = format!(r#"{{"crv":"P-256","kty":"EC","x":"{x}","y":"{y}"}}"#);
        let jkt = URL_SAFE_NO_PAD.encode(Sha256::digest(canonical.as_bytes()));
        let input = StartEnrollment {
            workspace: personal.clone(),
            registration_id: uuid::Uuid::new_v4().to_string(),
            device_name: "Test Agent".into(),
            client_name: "codex".into(),
            public_key_jwk: public_jwk.clone(),
            device_code_hash: hash_token(&uuid::Uuid::new_v4().to_string()),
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
            _ => panic!("expected nonce"),
        };
        let enrollment = match store
            .start_device_enrollment(
                input.clone(),
                &receipt(Some(nonce)),
                &DpopReplayPolicy::default(),
            )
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
                &actor_ctx(user),
            )
            .await
            .unwrap();
        let policy = ClientKeySessionPolicy {
            audience: TEST_AGENT_ORIGIN.into(),
            scopes: vec![SessionScope::McpAccess],
            max_session_ttl_minutes: 15,
        };
        let poll_nonce = match store
            .poll_device_enrollment(
                &enrollment.id,
                &input.device_code_hash,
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
                &input.device_code_hash,
                &receipt(Some(poll_nonce)),
                &DpopReplayPolicy::default(),
                &policy,
            )
            .await
            .unwrap()
        {
            DpopOutcome::Granted(v) => v,
            _ => panic!("expected granted"),
        };
        let installation_id = granted["installation"]["id"]
            .as_str()
            .unwrap()
            .parse()
            .unwrap();
        Self {
            installation_id,
            user_id: user,
            ec_private_pem,
            public_jwk,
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
        if let Some(tok) = access_token {
            claims["ath"] = Value::String(URL_SAFE_NO_PAD.encode(Sha256::digest(tok.as_bytes())));
        }
        if let Some(n) = nonce {
            claims["nonce"] = Value::String(n.to_owned());
        }
        let input = format!(
            "{}.{}",
            URL_SAFE_NO_PAD.encode(serde_json::to_vec(&header).unwrap()),
            URL_SAFE_NO_PAD.encode(serde_json::to_vec(&claims).unwrap())
        );
        let key = jsonwebtoken::EncodingKey::from_ec_pem(self.ec_private_pem).unwrap();
        let sig =
            jsonwebtoken::crypto::sign(input.as_bytes(), &key, jsonwebtoken::Algorithm::ES256)
                .unwrap();
        format!("{input}.{sig}")
    }

    async fn issue_token(&self, router: &Router) -> String {
        let uri = "/api/v1/auth/token";
        let htu = format!("{TEST_AGENT_ORIGIN}{uri}");
        let body = json!({
            "installation_id": self.installation_id,
            "user_id": self.user_id,
            "client_type": "codex"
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
                && let Some(ch) = resp
                    .headers()
                    .get("dpop-nonce")
                    .and_then(|v| v.to_str().ok())
            {
                nonce = Some(ch.to_owned());
                continue;
            }
            assert_eq!(resp.status().as_u16(), 201);
            let bytes = axum::body::to_bytes(resp.into_body(), 1 << 20)
                .await
                .unwrap();
            let parsed: Value = serde_json::from_slice(&bytes).unwrap();
            return parsed["session_token"].as_str().unwrap().to_owned();
        }
        panic!("token exchange failed");
    }
}

fn verifier_for(secret: &[u8]) -> String {
    URL_SAFE_NO_PAD.encode(Sha256::digest(Sha256::digest(secret)))
}

async fn send_http_over_ws_tunnel(
    addr: std::net::SocketAddr,
    device: &EnrolledDevice,
    session_token: &str,
    app_id: ConnectorId,
    share: Option<ApplicationShareId>,
    tunnel_secret: &[u8],
    raw_http_request: &[u8],
) -> String {
    let path_only = format!("/api/v1/applications/{app_id}/tunnel");
    let uri = match share {
        Some(s) => format!("{path_only}?share={s}"),
        None => path_only.clone(),
    };
    let htu = format!("{TEST_AGENT_ORIGIN}{path_only}");
    let verifier = verifier_for(tunnel_secret);
    let mut nonce: Option<String> = None;
    let (mut stream, mut buf) = loop {
        let mut s = TcpStream::connect(addr).await.unwrap();
        let dpop = device.sign_dpop("GET", &htu, Some(session_token), nonce.as_deref());
        let upgrade = format!(
            "GET {uri} HTTP/1.1\r\n\
             Host: {TEST_HOST_HEADER}\r\n\
             Upgrade: websocket\r\n\
             Connection: Upgrade\r\n\
             Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\
             Sec-WebSocket-Version: 13\r\n\
             Authorization: DPoP {session_token}\r\n\
             DPoP: {dpop}\r\n\
             Veilway-Tunnel-Verifier: {verifier}\r\n\r\n"
        );
        s.write_all(upgrade.as_bytes()).await.unwrap();
        let mut b = Vec::with_capacity(2048);
        let hdr_end = loop {
            let mut tmp = [0_u8; 1024];
            let n = s.read(&mut tmp).await.unwrap();
            assert!(n > 0);
            b.extend_from_slice(&tmp[..n]);
            if let Some(p) = b.windows(4).position(|w| w == b"\r\n\r\n") {
                break p + 4;
            }
        };
        let head = String::from_utf8_lossy(&b[..hdr_end]).into_owned();
        let code: u16 = head
            .lines()
            .next()
            .unwrap()
            .split_whitespace()
            .nth(1)
            .unwrap()
            .parse()
            .unwrap();
        if code == 401 && nonce.is_none() {
            for line in head.lines().skip(1) {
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
        assert_eq!(code, 101, "expected WS 101 upgrade, got: {head}");
        let rest = b.split_off(hdr_end);
        break (s, rest);
    };

    // Send masked binary frame: [0, raw_http_request...]
    let mut payload = Vec::with_capacity(1 + raw_http_request.len());
    payload.push(0);
    payload.extend_from_slice(raw_http_request);
    let mask = [0x11, 0x22, 0x33, 0x44];
    let mut frame = Vec::with_capacity(14 + payload.len());
    frame.push(0x82);
    if payload.len() < 126 {
        frame.push(0x80 | (payload.len() as u8));
    } else {
        frame.push(0x80 | 126);
        frame.extend_from_slice(&(payload.len() as u16).to_be_bytes());
    }
    frame.extend_from_slice(&mask);
    for (i, &byte) in payload.iter().enumerate() {
        frame.push(byte ^ mask[i % 4]);
    }
    stream.write_all(&frame).await.unwrap();

    // Read binary frames until tunnel EOF ([1]) or close frame (opcode 8)
    let mut out = Vec::new();
    loop {
        while buf.len() < 2 {
            let mut tmp = [0_u8; 4096];
            let n = stream.read(&mut tmp).await.unwrap();
            if n == 0 {
                return String::from_utf8_lossy(&out).into_owned();
            }
            buf.extend_from_slice(&tmp[..n]);
        }
        let opcode = buf[0] & 0x0f;
        let len_code = (buf[1] & 0x7f) as usize;
        let (offset, plen) = if len_code == 126 {
            while buf.len() < 4 {
                let mut tmp = [0_u8; 4096];
                let n = stream.read(&mut tmp).await.unwrap();
                buf.extend_from_slice(&tmp[..n]);
            }
            (4, u16::from_be_bytes([buf[2], buf[3]]) as usize)
        } else {
            (2, len_code)
        };
        while buf.len() < offset + plen {
            let mut tmp = [0_u8; 4096];
            let n = stream.read(&mut tmp).await.unwrap();
            buf.extend_from_slice(&tmp[..n]);
        }
        let frame_data = buf[offset..offset + plen].to_vec();
        buf.drain(..offset + plen);
        if opcode == 8 {
            break;
        }
        if opcode == 2 {
            if frame_data.as_slice() == [1] {
                break;
            }
            if frame_data.first() == Some(&0) {
                out.extend_from_slice(&frame_data[1..]);
            }
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

async fn read_raw_http1_request(
    stream: &mut tokio_rustls::server::TlsStream<TcpStream>,
) -> (String, Vec<u8>) {
    let mut buf = Vec::with_capacity(4096);
    let hdr_end = loop {
        let mut tmp = [0_u8; 2048];
        let n = match stream.read(&mut tmp).await {
            Ok(0) | Err(_) => return (String::new(), Vec::new()),
            Ok(n) => n,
        };
        buf.extend_from_slice(&tmp[..n]);
        if let Some(p) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            break p + 4;
        }
    };
    let head = String::from_utf8_lossy(&buf[..hdr_end]).into_owned();
    let content_len = head
        .lines()
        .find_map(|line| {
            let (k, v) = line.split_once(':')?;
            k.trim()
                .eq_ignore_ascii_case("content-length")
                .then(|| v.trim().parse::<usize>().ok())
                .flatten()
        })
        .unwrap_or(0);
    while buf.len() < hdr_end + content_len {
        let mut tmp = [0_u8; 2048];
        let n = stream.read(&mut tmp).await.unwrap();
        if n == 0 {
            break;
        }
        buf.extend_from_slice(&tmp[..n]);
    }
    (head, buf[hdr_end..hdr_end + content_len].to_vec())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn token_exchange_singleflight_shared_space_cache_and_revocation_over_live_tls() {
    let gw = start_live_gateway().await;
    let personal_slug = gw.personal_ws.slug.clone();
    let tls = redis_tls::Identity::new(vec!["127.0.0.1".into()], false);

    // 1. Cross-origin TLS SSO server (counts exchange calls, sleeps 60ms to overlap concurrent requests)
    let sso_hits = Arc::new(AtomicUsize::new(0));
    let sso_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let sso_port = sso_listener.local_addr().unwrap().port();
    let sso_acceptor = tls.server.clone();
    let sso_hits_srv = sso_hits.clone();
    tokio::spawn(async move {
        while let Ok((tcp, _)) = sso_listener.accept().await {
            let acceptor = sso_acceptor.clone();
            let hits = sso_hits_srv.clone();
            tokio::spawn(async move {
                let Ok(mut tls_stream) = acceptor.accept(tcp).await else {
                    return;
                };
                let (head, body) = read_raw_http1_request(&mut tls_stream).await;
                if head.is_empty() {
                    return;
                }
                // Verify RFC 6749 form-urlencoded Basic Auth (`id+1` -> `id%2B1`, `sec/2` -> `sec%2F2`)
                let expected_basic = STANDARD.encode("id%2B1:sec%2F2");
                assert!(
                    head.contains(&format!("Basic {expected_basic}")),
                    "expected RFC 6749 Basic Auth header, got: {head}"
                );
                assert_eq!(
                    std::str::from_utf8(&body).unwrap(),
                    "grant_type=client_credentials"
                );
                tokio::time::sleep(Duration::from_millis(60)).await;
                let seq = hits.fetch_add(1, Ordering::SeqCst) + 1;
                let payload =
                    format!(r#"{{"access_token":"short_lived_tok_{seq}","expires_in":3600}}"#);
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{payload}",
                    payload.len()
                );
                let _ = tls_stream.write_all(resp.as_bytes()).await;
            });
        }
    });

    // 2. Primary TLS API server (records injected short-lived Bearer token server-side without echoing secrets!)
    let api_hits = Arc::new(AtomicUsize::new(0));
    let seen_tokens: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
    let api_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let api_port = api_listener.local_addr().unwrap().port();
    let api_acceptor = tls.server.clone();
    let api_hits_srv = api_hits.clone();
    let seen_tokens_srv = seen_tokens.clone();
    tokio::spawn(async move {
        while let Ok((tcp, _)) = api_listener.accept().await {
            let acceptor = api_acceptor.clone();
            let hits = api_hits_srv.clone();
            let seen = seen_tokens_srv.clone();
            tokio::spawn(async move {
                let Ok(mut tls_stream) = acceptor.accept(tcp).await else {
                    return;
                };
                let (head, _) = read_raw_http1_request(&mut tls_stream).await;
                if head.is_empty() {
                    // Pure TLS handshake probe during `/check` sends 0 HTTP bytes!
                    return;
                }
                hits.fetch_add(1, Ordering::SeqCst);
                let tok = head
                    .lines()
                    .find_map(|l| {
                        let (k, v) = l.split_once(':')?;
                        k.trim()
                            .eq_ignore_ascii_case("authorization")
                            .then(|| v.trim().to_owned())
                    })
                    .unwrap_or_default();
                seen.lock().unwrap().push(tok);
                let payload = r#"{"orders":[1,2]}"#;
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{payload}",
                    payload.len()
                );
                let _ = tls_stream.write_all(resp.as_bytes()).await;
            });
        }
    });

    // 3. Create AccessKey credential; verify non-HTTP app rejects AccessKey while http-tunnel accepts 600s duration!
    let (st_cred, cred_json) = admin_json(
        &gw.router,
        "POST",
        &format!("/api/v1/workspaces/{personal_slug}/credentials"),
        json!({
            "name": "oauth-client-creds",
            "kind": "access_key",
            "data": {
                "access_key_id": "id+1",
                "secret_access_key": "sec/2"
            }
        }),
    )
    .await;
    assert_eq!(st_cred, 201, "{cred_json}");
    let cred_id = cred_json["id"].as_str().unwrap().to_owned();

    let (st_mysql_reject, _) = admin_json(
        &gw.router,
        "POST",
        &format!("/api/v1/workspaces/{personal_slug}/applications"),
        json!({
            "name": "bad-mysql-ak",
            "type_id": "mysql-tunnel",
            "config": {"host": "127.0.0.1", "port": 3306},
            "credential_bindings": {"primary": format!("cred_{cred_id}")},
            "save_as_draft": true
        }),
    )
    .await;
    assert_eq!(
        st_mysql_reject, 400,
        "mysql-tunnel must reject AccessKey binding"
    );

    // 4. Create cross-origin `token_exchange` http-tunnel application & run `/check`
    let (st_app, app_json) = admin_json(
        &gw.router,
        "POST",
        &format!("/api/v1/workspaces/{personal_slug}/applications"),
        json!({
            "name": "Orders OAuth2 API",
            "type_id": "http-tunnel",
            "config": {
                "scheme": "https",
                "host": "127.0.0.1",
                "port": api_port,
                "allowed_path_prefix": "/v1",
                "tls_ca_pem": tls.ca_pem,
                "authentication": "token_exchange",
                "token_exchange": {
                    "preset": "oauth2_client_credentials",
                    "host": "127.0.0.1",
                    "port": sso_port,
                    "path": "/oauth/token",
                    "credential_encoding": "basic_auth",
                    "token_pointer": "/access_token",
                    "expires_in_pointer": "/expires_in",
                    "injection_mode": "bearer"
                }
            },
            "credential_bindings": {"primary": format!("cred_{cred_id}")},
            "policy": {"enabled": true, "max_duration_seconds": 600}
        }),
    )
    .await;
    assert_eq!(st_app, 201, "{app_json}");
    assert_eq!(
        app_json["network_bindings"]["token_endpoint"]["port"],
        sso_port
    );
    let app_id: ConnectorId = app_json["id"].as_str().unwrap().parse().unwrap();

    let (st_check, checked_json) = admin_json(
        &gw.router,
        "POST",
        &format!("/api/v1/workspaces/{personal_slug}/applications/{app_id}/check"),
        json!({}),
    )
    .await;
    assert_eq!(st_check, 200, "{checked_json}");
    assert_eq!(checked_json["connection_state"]["state"], "connected");
    // `/check` performed 1 real exchange and 0 HTTP probes on primary API!
    assert_eq!(sso_hits.load(Ordering::SeqCst), 1);
    assert_eq!(api_hits.load(Ordering::SeqCst), 0);

    // 5. Share to a Shared Space with member Alice; evict warm cache first so 4 concurrent personal + shared
    //    requests race cold and prove Singleflight + cross-workspace cache sharing!
    let shared_ws = Workspace {
        id: WorkspaceId::new(),
        slug: "team-shared".into(),
        display_name: "Team Shared".into(),
        created_at: OffsetDateTime::now_utc(),
    };
    gw.store
        .create_user_workspace(&shared_ws, gw.owner)
        .await
        .unwrap();
    let js = gw
        .store
        .workspace_join_settings(shared_ws.id, gw.owner)
        .await
        .unwrap();
    gw.store
        .update_workspace_join_settings(
            shared_ws.id,
            gw.owner,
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
    gw.store
        .rotate_workspace_invite_code(shared_ws.id, gw.owner, "1234567890abcdef")
        .await
        .unwrap();
    let (alice, _) = gw
        .store
        .register_with_join_code("1234567890abcdef", "alice", "Alice", "$argon2id$fixture")
        .await
        .unwrap();
    let alice_personal = gw
        .store
        .get_workspace_by_slug(&format!("ws-{}", alice.id))
        .await
        .unwrap();

    let (st_share, share_json) = admin_json(
        &gw.router,
        "POST",
        &format!("/api/v1/workspaces/team-shared/applications/{app_id}/shares"),
        json!({}),
    )
    .await;
    assert_eq!(st_share, 201, "{share_json}");
    let share_id: ApplicationShareId = share_json["id"].as_str().unwrap().parse().unwrap();

    // Disable and re-enable credential via REST API to verify instant post-commit TokenExchangeBroker cache eviction -> next 4 concurrent calls coalesce into 1 exchange (#2)!
    let (st_dis, _) = admin_json(
        &gw.router,
        "POST",
        &format!("/api/v1/workspaces/{personal_slug}/credentials/{cred_id}/disable"),
        json!({}),
    )
    .await;
    assert_eq!(st_dis, 200);
    let (st_en, _) = admin_json(
        &gw.router,
        "POST",
        &format!("/api/v1/workspaces/{personal_slug}/credentials/{cred_id}/enable"),
        json!({}),
    )
    .await;
    assert_eq!(st_en, 200);

    let owner_dev = EnrolledDevice::enroll(&gw.store, &gw.personal_ws, gw.owner, false).await;
    let alice_dev = EnrolledDevice::enroll(&gw.store, &alice_personal, alice.id, true).await;

    let mut handles = Vec::new();
    for idx in 0..4 {
        let addr = gw.addr;
        let router = gw.router.clone();
        let is_shared = idx % 2 == 1;
        let dev = if is_shared { &alice_dev } else { &owner_dev };
        let tok = dev.issue_token(&router).await;
        let signing_clone = dev.clone();
        handles.push(tokio::spawn(async move {
            let secret = b"local-tunnel-ephemeral-secret";
            let raw_req = b"GET /v1/orders HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\nAuthorization: Bearer local-tunnel-ephemeral-secret\r\n\r\n";
            send_http_over_ws_tunnel(
                addr,
                &signing_clone,
                &tok,
                app_id,
                is_shared.then_some(share_id),
                secret,
                raw_req,
            )
            .await
        }));
    }
    for h in handles {
        let resp = h.await.unwrap();
        assert!(
            resp.contains(r#"{"orders":[1,2]}"#),
            "expected clean 200 response across personal & shared tunnels, got: {resp}"
        );
    }
    assert_eq!(
        seen_tokens.lock().unwrap().as_slice(),
        &[
            "Bearer short_lived_tok_2",
            "Bearer short_lived_tok_2",
            "Bearer short_lived_tok_2",
            "Bearer short_lived_tok_2"
        ]
    );
    // 1 from `/check` + 1 singleflight coalesced across all 4 concurrent personal & shared requests = 2 total!
    assert_eq!(sso_hits.load(Ordering::SeqCst), 2);
    assert_eq!(api_hits.load(Ordering::SeqCst), 4);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn live_tls_s3_sdk_aws_chunked_resigning_bucket_alignment_and_feishu_zero_spam_check() {
    let gw = start_live_gateway().await;
    let personal_slug = gw.personal_ws.slug.clone();
    let tls = redis_tls::Identity::new(vec!["127.0.0.1".into()], false);

    type CapturedRequests = Arc<Mutex<Vec<(String, Vec<u8>)>>>;
    let captured: CapturedRequests = Arc::new(Mutex::new(Vec::new()));
    let up_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let up_port = up_listener.local_addr().unwrap().port();
    let up_acceptor = tls.server.clone();
    let captured_srv = captured.clone();
    tokio::spawn(async move {
        while let Ok((tcp, _)) = up_listener.accept().await {
            let acceptor = up_acceptor.clone();
            let cap = captured_srv.clone();
            tokio::spawn(async move {
                let Ok(mut tls_stream) = acceptor.accept(tcp).await else {
                    return;
                };
                let (head, body) = read_raw_http1_request(&mut tls_stream).await;
                if head.is_empty() {
                    return;
                }
                cap.lock().unwrap().push((head, body));
                let _ = tls_stream
                    .write_all(b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 11\r\n\r\n{\"code\": 0}")
                    .await;
            });
        }
    });

    // 1. Feishu signed bot webhook: `/check` succeeds with 0 HTTP requests sent to group chat!
    let (st_bot, bot_json) = admin_json(
        &gw.router,
        "POST",
        &format!("/api/v1/workspaces/{personal_slug}/applications"),
        json!({
            "name": "Feishu Alert Bot",
            "type_id": "http-tunnel",
            "config": {
                "scheme": "https",
                "host": "127.0.0.1",
                "port": up_port,
                "allowed_path_prefix": "/open-apis/bot/v2/hook/abc",
                "allowed_methods": "POST",
                "tls_ca_pem": tls.ca_pem,
                "authentication": "request_signing",
                "request_signing": {
                    "dialect": "feishu_bot_sign"
                }
            },
            "inline_credentials": {
                "primary": {
                    "type": "token",
                    "secret": "feishu_bot_secret_live"
                }
            },
            "policy": {"enabled": true, "max_duration_seconds": 60}
        }),
    )
    .await;
    assert_eq!(st_bot, 201, "{bot_json}");
    let bot_id: ConnectorId = bot_json["id"].as_str().unwrap().parse().unwrap();
    let (st_bot_check, bot_checked) = admin_json(
        &gw.router,
        "POST",
        &format!("/api/v1/workspaces/{personal_slug}/applications/{bot_id}/check"),
        json!({}),
    )
    .await;
    assert_eq!(st_bot_check, 200, "{bot_checked}");
    assert_eq!(bot_checked["connection_state"]["state"], "connected");
    assert_eq!(
        captured.lock().unwrap().len(),
        0,
        "Feishu bot connection check must send zero HTTP requests upstream"
    );

    let owner_dev = EnrolledDevice::enroll(&gw.store, &gw.personal_ws, gw.owner, false).await;
    let tok = owner_dev.issue_token(&gw.router).await;
    let bot_tunnel_secret = b"bot-tunnel-token-secret";
    let bot_resp = send_http_over_ws_tunnel(
        gw.addr,
        &owner_dev,
        &tok,
        bot_id,
        None,
        bot_tunnel_secret,
        b"POST /open-apis/bot/v2/hook/abc HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\nVeilway-Tunnel-Token: bot-tunnel-token-secret\r\nContent-Type: application/json\r\nContent-Length: 31\r\n\r\n{\"msg_type\":\"text\",\"text\":\"ok\"}",
    )
    .await;
    assert!(bot_resp.starts_with("HTTP/1.1 200 OK"), "{bot_resp}");
    {
        let items = captured.lock().unwrap();
        assert_eq!(items.len(), 1);
        let sent: Value = serde_json::from_slice(&items[0].1).unwrap();
        assert!(sent["timestamp"].as_str().is_some());
        assert!(sent["sign"].as_str().is_some());
        assert_eq!(sent["msg_type"], "text");
    }

    // 2. S3 single-bucket (`geo-bucket`) with unmodified SDK `Credential=<tunnel_secret>/...` + `aws-chunked` streaming upload
    captured.lock().unwrap().clear();
    let (st_s3, s3_json) = admin_json(
        &gw.router,
        "POST",
        &format!("/api/v1/workspaces/{personal_slug}/applications"),
        json!({
            "name": "S3 Single Bucket",
            "type_id": "http-tunnel",
            "config": {
                "scheme": "https",
                "host": "127.0.0.1",
                "port": up_port,
                "allowed_path_prefix": "/uploads",
                "tls_ca_pem": tls.ca_pem,
                "authentication": "request_signing",
                "request_signing": {
                    "dialect": "s3_sigv4",
                    "region": "us-east-1",
                    "payload_signing": "unsigned_payload",
                    "virtual_hosted_bucket": "geo-bucket"
                }
            },
            "inline_credentials": {
                "primary": {
                    "type": "access_key",
                    "access_key_id": "AKIA_UPSTREAM_REAL",
                    "secret_access_key": "SK_UPSTREAM_REAL_SECRET",
                    "session_token": "STS_UPSTREAM_SESSION_99"
                }
            },
            "policy": {"enabled": true, "max_duration_seconds": 600}
        }),
    )
    .await;
    assert_eq!(st_s3, 201, "{s3_json}");
    let s3_id: ConnectorId = s3_json["id"].as_str().unwrap().parse().unwrap();
    let (st_s3_check, s3_checked) = admin_json(
        &gw.router,
        "POST",
        &format!("/api/v1/workspaces/{personal_slug}/applications/{s3_id}/check"),
        json!({}),
    )
    .await;
    assert_eq!(st_s3_check, 200, "{s3_checked}");
    captured.lock().unwrap().clear();

    let s3_tunnel_secret = "sdk_ephemeral_ak_token_12345";
    let chunked_body = concat!(
        "b;chunk-signature=0000000000000000000000000000000000000000000000000000000000000000\r\n",
        "hello-s3-ok\r\n",
        "0;chunk-signature=1111111111111111111111111111111111111111111111111111111111111111\r\n\r\n"
    );
    let sdk_put = format!(
        "PUT /geo-bucket/uploads/data.bin HTTP/1.1\r\n\
         Host: 127.0.0.1\r\n\
         Connection: close\r\n\
         Authorization: AWS4-HMAC-SHA256 Credential={s3_tunnel_secret}/20261229/us-east-1/s3/aws4_request, SignedHeaders=host;x-amz-date, Signature=fakesig\r\n\
         Content-Encoding: aws-chunked\r\n\
         x-amz-date: 20200101T000000Z\r\n\
         x-amz-content-sha256: STREAMING-AWS4-HMAC-SHA256-PAYLOAD\r\n\
         x-amz-decoded-content-length: 11\r\n\
         Content-Length: {}\r\n\r\n{chunked_body}",
        chunked_body.len()
    );
    let tok2 = owner_dev.issue_token(&gw.router).await;
    let put_resp = send_http_over_ws_tunnel(
        gw.addr,
        &owner_dev,
        &tok2,
        s3_id,
        None,
        s3_tunnel_secret.as_bytes(),
        sdk_put.as_bytes(),
    )
    .await;
    assert!(put_resp.starts_with("HTTP/1.1 200 OK"), "{put_resp}");
    {
        let items = captured.lock().unwrap();
        assert_eq!(items.len(), 1);
        let (up_head, up_body) = &items[0];
        assert!(
            up_head.starts_with("PUT /uploads/data.bin HTTP/1.1\r\n"),
            "{up_head}"
        );
        assert!(
            up_head.contains("AWS4-HMAC-SHA256 Credential=AKIA_UPSTREAM_REAL/"),
            "{up_head}"
        );
        assert!(
            up_head
                .to_ascii_lowercase()
                .contains("x-amz-content-sha256: unsigned-payload\r\n"),
            "{up_head}"
        );
        assert!(
            up_head
                .to_ascii_lowercase()
                .contains("x-amz-security-token: sts_upstream_session_99\r\n"),
            "{up_head}"
        );
        assert!(
            !up_head.to_ascii_lowercase().contains("aws-chunked"),
            "{up_head}"
        );
        assert_eq!(up_body, b"hello-s3-ok");
    }

    // 3. Cross-bucket SDK request is blocked locally with 403 CapabilityDenied (zero upstream hits)!
    captured.lock().unwrap().clear();
    let tok3 = owner_dev.issue_token(&gw.router).await;
    let cross_bucket = format!(
        "GET /other-bucket/uploads/data.bin HTTP/1.1\r\n\
         Host: 127.0.0.1\r\n\
         Connection: close\r\n\
         Authorization: AWS4-HMAC-SHA256 Credential={s3_tunnel_secret}/20261229/us-east-1/s3/aws4_request, SignedHeaders=host;x-amz-date, Signature=fakesig\r\n\r\n"
    );
    let deny_resp = send_http_over_ws_tunnel(
        gw.addr,
        &owner_dev,
        &tok3,
        s3_id,
        None,
        s3_tunnel_secret.as_bytes(),
        cross_bucket.as_bytes(),
    )
    .await;
    assert!(
        deny_resp.starts_with("HTTP/1.1 403 Forbidden"),
        "{deny_resp}"
    );
    assert_eq!(captured.lock().unwrap().len(), 0);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn secret_backend_refs_401_cooldown_without_replay_and_64mib_buffer_short_circuit() {
    use axum::{Json, http::HeaderMap, http::StatusCode, routing::get};

    let gw = start_live_gateway().await;
    let personal_slug = gw.personal_ws.slug.clone();
    let tls = redis_tls::Identity::new(vec!["127.0.0.1".into()], false);

    // 1. Start mock Vault KV-v2 server & register SecretBackend for `secret://` AccessKey resolution
    let vault_app = Router::new()
        .route(
            "/v1/sys/health",
            get(|| async { Json(json!({"initialized": true, "sealed": false})) }),
        )
        .route(
            "/v1/auth/token/lookup-self",
            get(|headers: HeaderMap| async move {
                if headers.get("x-vault-token").and_then(|v| v.to_str().ok())
                    == Some("hvs.cloud-tok")
                {
                    (
                        StatusCode::OK,
                        Json(json!({"data": {"id": "hvs.cloud-tok"}})),
                    )
                } else {
                    (StatusCode::FORBIDDEN, Json(json!({"errors": ["denied"]})))
                }
            }),
        )
        .route(
            "/v1/secret/data/cloud/s3",
            get(|headers: HeaderMap| async move {
                if headers.get("x-vault-token").and_then(|v| v.to_str().ok())
                    != Some("hvs.cloud-tok")
                {
                    return (StatusCode::FORBIDDEN, Json(json!({"errors": ["denied"]})));
                }
                (
                    StatusCode::OK,
                    Json(json!({
                        "data": {
                            "data": {
                                "ak": "AKIA_FROM_VAULT_KV",
                                "sk": "SK_FROM_VAULT_KV_SECRET",
                                "sts": "STS_FROM_VAULT_KV_TOKEN"
                            }
                        }
                    })),
                )
            }),
        );
    let vault_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let vault_url = format!(
        "http://127.0.0.1:{}",
        vault_listener.local_addr().unwrap().port()
    );
    tokio::spawn(async move {
        let _ = axum::serve(vault_listener, vault_app).await;
    });

    let (st_vb, vb_json) = admin_json(
        &gw.router,
        "POST",
        "/api/v1/secret-backends",
        json!({
            "name": "vault-cloud",
            "backend_type": "openbao",
            "address": vault_url,
            "auth": {
                "method": "token",
                "token": "hvs.cloud-tok"
            },
            "allowed_paths": ["secret/cloud"]
        }),
    )
    .await;
    assert_eq!(st_vb, 201, "{vb_json}");

    // Upstream TLS server handling S3 HEAD, 401 API responses, and counting hits
    let up_hits = Arc::new(AtomicUsize::new(0));
    let last_up_head = Arc::new(Mutex::new(String::new()));
    let up_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let up_port = up_listener.local_addr().unwrap().port();
    let up_acceptor = tls.server.clone();
    let up_hits_srv = up_hits.clone();
    let last_head_srv = last_up_head.clone();
    tokio::spawn(async move {
        while let Ok((tcp, _)) = up_listener.accept().await {
            let acceptor = up_acceptor.clone();
            let hits = up_hits_srv.clone();
            let seen_head = last_head_srv.clone();
            tokio::spawn(async move {
                let Ok(mut tls_stream) = acceptor.accept(tcp).await else {
                    return;
                };
                let (head, _) = read_raw_http1_request(&mut tls_stream).await;
                if head.is_empty() {
                    return;
                }
                hits.fetch_add(1, Ordering::SeqCst);
                *seen_head.lock().unwrap() = head.clone();
                if head.contains("/v1/always-401") {
                    let _ = tls_stream
                        .write_all(
                            b"HTTP/1.1 401 Unauthorized\r\nContent-Length: 12\r\n\r\nunauthorized",
                        )
                        .await;
                } else {
                    let _ = tls_stream
                        .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n")
                        .await;
                }
            });
        }
    });

    // Bind `AccessKey` with `secret://` references for all 3 fields (ak, sk, sts)!
    let (st_s3, s3_json) = admin_json(
        &gw.router,
        "POST",
        &format!("/api/v1/workspaces/{personal_slug}/applications"),
        json!({
            "name": "Vault-Backed S3",
            "type_id": "http-tunnel",
            "config": {
                "scheme": "https",
                "host": "127.0.0.1",
                "port": up_port,
                "allowed_path_prefix": "/",
                "tls_ca_pem": tls.ca_pem,
                "authentication": "request_signing",
                "request_signing": {
                    "dialect": "s3_sigv4",
                    "region": "us-east-1",
                    "payload_signing": "unsigned_payload"
                }
            },
            "inline_credentials": {
                "primary": {
                    "type": "access_key",
                    "access_key_id": "secret://vault-cloud/secret/cloud/s3#ak",
                    "secret_access_key": "secret://vault-cloud/secret/cloud/s3#sk",
                    "session_token": "secret://vault-cloud/secret/cloud/s3#sts"
                }
            },
            "policy": {"enabled": true, "max_duration_seconds": 60}
        }),
    )
    .await;
    assert_eq!(st_s3, 201, "{s3_json}");
    let s3_id: ConnectorId = s3_json["id"].as_str().unwrap().parse().unwrap();
    let (st_s3_chk, _) = admin_json(
        &gw.router,
        "POST",
        &format!("/api/v1/workspaces/{personal_slug}/applications/{s3_id}/check"),
        json!({}),
    )
    .await;
    assert_eq!(st_s3_chk, 200);
    {
        let head = last_up_head.lock().unwrap().clone();
        assert!(head.starts_with("HEAD / HTTP/1.1\r\n"), "{head}");
        assert!(head.contains("Credential=AKIA_FROM_VAULT_KV/"), "{head}");
        assert!(
            head.to_ascii_lowercase()
                .contains("x-amz-security-token: sts_from_vault_kv_token\r\n"),
            "{head}"
        );
    }

    // 2. Downstream `401 Unauthorized` on `token_exchange`: zero request replay + 30s refresh cooldown!
    let sso_hits = Arc::new(AtomicUsize::new(0));
    let sso_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let sso_port = sso_listener.local_addr().unwrap().port();
    let sso_acceptor = tls.server.clone();
    let sso_hits_srv = sso_hits.clone();
    tokio::spawn(async move {
        while let Ok((tcp, _)) = sso_listener.accept().await {
            let acceptor = sso_acceptor.clone();
            let hits = sso_hits_srv.clone();
            tokio::spawn(async move {
                let Ok(mut tls_stream) = acceptor.accept(tcp).await else {
                    return;
                };
                let (head, _) = read_raw_http1_request(&mut tls_stream).await;
                if head.is_empty() {
                    return;
                }
                let n = hits.fetch_add(1, Ordering::SeqCst) + 1;
                let payload = format!(r#"{{"access_token":"cooldown_tok_{n}","expires_in":3600}}"#);
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{payload}",
                    payload.len()
                );
                let _ = tls_stream.write_all(resp.as_bytes()).await;
            });
        }
    });

    let (st_te, te_json) = admin_json(
        &gw.router,
        "POST",
        &format!("/api/v1/workspaces/{personal_slug}/applications"),
        json!({
            "name": "Cooldown OAuth App",
            "type_id": "http-tunnel",
            "config": {
                "scheme": "https",
                "host": "127.0.0.1",
                "port": up_port,
                "allowed_path_prefix": "/v1",
                "tls_ca_pem": tls.ca_pem,
                "authentication": "token_exchange",
                "token_exchange": {
                    "preset": "oauth2_client_credentials",
                    "host": "127.0.0.1",
                    "port": sso_port,
                    "path": "/oauth/token",
                    "token_pointer": "/access_token",
                    "injection_mode": "bearer"
                }
            },
            "inline_credentials": {
                "primary": {
                    "type": "access_key",
                    "access_key_id": "cid",
                    "secret_access_key": "csec"
                }
            },
            "policy": {"enabled": true, "max_duration_seconds": 60}
        }),
    )
    .await;
    assert_eq!(st_te, 201, "{te_json}");
    let te_id: ConnectorId = te_json["id"].as_str().unwrap().parse().unwrap();
    let (st_te_chk, _) = admin_json(
        &gw.router,
        "POST",
        &format!("/api/v1/workspaces/{personal_slug}/applications/{te_id}/check"),
        json!({}),
    )
    .await;
    assert_eq!(st_te_chk, 200);
    assert_eq!(sso_hits.load(Ordering::SeqCst), 1);
    up_hits.store(0, Ordering::SeqCst);

    let owner_dev = EnrolledDevice::enroll(&gw.store, &gw.personal_ws, gw.owner, false).await;
    for expected_up_hits in [1_usize, 2_usize] {
        let tok = owner_dev.issue_token(&gw.router).await;
        let r401 = send_http_over_ws_tunnel(
            gw.addr,
            &owner_dev,
            &tok,
            te_id,
            None,
            b"te-secret",
            b"POST /v1/always-401 HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\nAuthorization: Bearer te-secret\r\nContent-Length: 0\r\n\r\n",
        )
        .await;
        assert!(r401.starts_with("HTTP/1.1 401 Unauthorized"), "{r401}");
        assert_eq!(up_hits.load(Ordering::SeqCst), expected_up_hits);
        assert_eq!(sso_hits.load(Ordering::SeqCst), 1);
    }

    // 3. Buffered signing mode (`hmac_sha256_header` with `max_request_bytes = 128 MiB`) enforces
    //    hard `64 MiB` RAM cap locally (`413 Payload Too Large`, 0 upstream hits)!
    let (st_hmac, hmac_json) = admin_json(
        &gw.router,
        "POST",
        &format!("/api/v1/workspaces/{personal_slug}/applications"),
        json!({
            "name": "HMAC 64MiB Cap Webhook",
            "type_id": "http-tunnel",
            "config": {
                "scheme": "https",
                "host": "127.0.0.1",
                "port": up_port,
                "allowed_path_prefix": "/hook",
                "max_request_bytes": 134_217_728,
                "tls_ca_pem": tls.ca_pem,
                "authentication": "request_signing",
                "request_signing": {
                    "dialect": "hmac_sha256_header",
                    "signature_header": "X-Hub-Signature-256"
                }
            },
            "inline_credentials": {
                "primary": {
                    "type": "token",
                    "secret": "whsec_cap_test"
                }
            },
            "policy": {"enabled": true, "max_duration_seconds": 60}
        }),
    )
    .await;
    assert_eq!(st_hmac, 201, "{hmac_json}");
    let hmac_id: ConnectorId = hmac_json["id"].as_str().unwrap().parse().unwrap();
    let (st_hmac_chk, _) = admin_json(
        &gw.router,
        "POST",
        &format!("/api/v1/workspaces/{personal_slug}/applications/{hmac_id}/check"),
        json!({}),
    )
    .await;
    assert_eq!(st_hmac_chk, 200);
    up_hits.store(0, Ordering::SeqCst);

    let tok_big = owner_dev.issue_token(&gw.router).await;
    let path_only = format!("/api/v1/applications/{hmac_id}/tunnel");
    let htu = format!("{TEST_AGENT_ORIGIN}{path_only}");
    let verifier = verifier_for(b"big-secret");
    let mut nonce: Option<String> = None;
    let (mut ws_stream, mut ws_buf) = loop {
        let mut s = TcpStream::connect(gw.addr).await.unwrap();
        let dpop = owner_dev.sign_dpop("GET", &htu, Some(&tok_big), nonce.as_deref());
        let upg = format!(
            "GET {path_only} HTTP/1.1\r\nHost: {TEST_HOST_HEADER}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\nAuthorization: DPoP {tok_big}\r\nDPoP: {dpop}\r\nVeilway-Tunnel-Verifier: {verifier}\r\n\r\n"
        );
        s.write_all(upg.as_bytes()).await.unwrap();
        let mut b = Vec::with_capacity(1024);
        let end = loop {
            let mut tmp = [0u8; 512];
            let n = s.read(&mut tmp).await.unwrap();
            b.extend_from_slice(&tmp[..n]);
            if let Some(p) = b.windows(4).position(|w| w == b"\r\n\r\n") {
                break p + 4;
            }
        };
        let head = String::from_utf8_lossy(&b[..end]).into_owned();
        if head.contains(" 401 ") && nonce.is_none() {
            for line in head.lines().skip(1) {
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
        assert!(head.contains(" 101 "), "{head}");
        let rest = b.split_off(end);
        break (s, rest);
    };

    let over_64_mib = (64 * 1024 * 1024) + 4096;
    let req_head = format!(
        "POST /hook HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\nAuthorization: Bearer big-secret\r\nContent-Length: {over_64_mib}\r\n\r\n"
    );
    let send_ws_chunk = |data: &[u8]| {
        let mut payload = Vec::with_capacity(1 + data.len());
        payload.push(0);
        payload.extend_from_slice(data);
        let mask = [0xaa, 0xbb, 0xcc, 0xdd];
        let mut f = Vec::with_capacity(10 + payload.len());
        f.push(0x82);
        if payload.len() < 126 {
            f.push(0x80 | (payload.len() as u8));
        } else {
            f.push(0x80 | 126);
            f.extend_from_slice(&(payload.len() as u16).to_be_bytes());
        }
        f.extend_from_slice(&mask);
        for (i, &byte) in payload.iter().enumerate() {
            f.push(byte ^ mask[i % 4]);
        }
        f
    };
    ws_stream
        .write_all(&send_ws_chunk(req_head.as_bytes()))
        .await
        .unwrap();
    let chunk_frame = send_ws_chunk(&vec![b'x'; 16 * 1024]);
    let mut sent = 0usize;
    while sent < over_64_mib {
        if ws_stream.write_all(&chunk_frame).await.is_err() {
            break;
        }
        sent += 16 * 1024;
        let mut probe = [0u8; 2048];
        if let Ok(Ok(n)) =
            tokio::time::timeout(Duration::from_nanos(1), ws_stream.read(&mut probe)).await
            && n > 0
        {
            ws_buf.extend_from_slice(&probe[..n]);
            break;
        }
    }
    while ws_buf.len() < 64 {
        let mut tmp = [0u8; 2048];
        match tokio::time::timeout(Duration::from_secs(5), ws_stream.read(&mut tmp)).await {
            Ok(Ok(0)) | Ok(Err(_)) | Err(_) => break,
            Ok(Ok(n)) => ws_buf.extend_from_slice(&tmp[..n]),
        }
    }
    let mut http_413 = Vec::new();
    let mut pos = 0;
    while pos + 2 <= ws_buf.len() {
        let opcode = ws_buf[pos] & 0x0f;
        let lcode = (ws_buf[pos + 1] & 0x7f) as usize;
        let (off, plen) = if lcode == 126 {
            if pos + 4 > ws_buf.len() {
                break;
            }
            (
                4,
                u16::from_be_bytes([ws_buf[pos + 2], ws_buf[pos + 3]]) as usize,
            )
        } else {
            (2, lcode)
        };
        if pos + off + plen > ws_buf.len() {
            break;
        }
        if opcode == 2 && plen > 1 && ws_buf[pos + off] == 0 {
            http_413.extend_from_slice(&ws_buf[pos + off + 1..pos + off + plen]);
        }
        pos += off + plen;
    }
    let resp_413_str = String::from_utf8_lossy(&http_413);
    assert!(
        resp_413_str.starts_with("HTTP/1.1 413 Payload Too Large"),
        "expected local 413 Payload Too Large, got: {resp_413_str}"
    );
    assert_eq!(
        up_hits.load(Ordering::SeqCst),
        0,
        "> 64 MiB buffered request must never dial upstream"
    );
}
