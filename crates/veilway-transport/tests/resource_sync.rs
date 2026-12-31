//! Comprehensive end-to-end integration tests for Generic Resource Sync Sources,
//! `CredentialKind::AccessKey` (including Vault KV-v2 `secret://` resolution),
//! 128-character composite SSH usernames, built-in JumpServer v4.10+ provider,
//! 8-level folder synchronization, post-commit live SSH tunnel revocation, and
//! 300-second lease-governed background scheduling (`ADR-0033`).

#[path = "support/agent_identity.rs"]
mod agent_identity;

use std::{
    borrow::Cow,
    collections::HashMap,
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, AtomicUsize, Ordering},
    },
    time::{Duration, Instant},
};

use axum::{
    Json, Router,
    extract::{OriginalUri, Path, State},
    http::{HeaderMap, StatusCode, header},
    response::{IntoResponse, Response},
    routing::{get, post},
};
use base64::{
    Engine,
    engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD},
};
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
use veilway_credential::{CompositeCredentialProvider, CredentialRef, OutboundRequest};
use veilway_domain::*;
use veilway_persistence::{
    AdminMutationContext, AdminSession, MasterKey, SqliteStore, connect_and_migrate,
    device_enrollments::StartEnrollment,
    resource_sync::{CommitResourceSyncInput, SyncedApplicationCandidate},
};
use veilway_transport::{AppState, SshHostKey, admin_auth::AdminAuth, run_due_resource_syncs_once};

const PUBLIC_ORIGIN: &str = "https://127.0.0.1:8443";
const HOST_HEADER: &str = "127.0.0.1:8443";
const BOB_SESSION_TOKEN: &str = "DDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDD";
/// Valid 20-byte Base32 secret (`"12345678901234567890"`).
const TOTP_SEED_A: &str = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ";
const RAW_TOTP_KEY_A: &[u8] = b"12345678901234567890";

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

// ============================================================================
// Mock KoKo SSH Gateway (`russh::server`)
// ============================================================================

#[derive(Clone)]
struct MockKokoSshServer {
    expected_password: String,
    require_totp: bool,
    authenticated_user: Option<String>,
    last_user_sink: Arc<Mutex<Option<String>>>,
    step: usize,
}

impl server::Handler for MockKokoSshServer {
    type Error = russh::Error;

    async fn auth_password(
        &mut self,
        user: &str,
        password: &str,
    ) -> Result<server::Auth, Self::Error> {
        if password != self.expected_password {
            return Ok(server::Auth::Reject {
                proceed_with_methods: None,
                partial_success: false,
            });
        }
        self.authenticated_user = Some(user.to_owned());
        if !self.require_totp {
            *self.last_user_sink.lock().unwrap() = Some(user.to_owned());
            return Ok(server::Auth::Accept);
        }
        Ok(server::Auth::Reject {
            proceed_with_methods: Some(MethodSet::from(&[MethodKind::KeyboardInteractive][..])),
            partial_success: true,
        })
    }

    async fn auth_keyboard_interactive<'a>(
        &'a mut self,
        user: &str,
        _submethods: &str,
        response: Option<server::Response<'a>>,
    ) -> Result<server::Auth, Self::Error> {
        match (self.step, response) {
            (0, None) => {
                self.step = 1;
                Ok(server::Auth::Partial {
                    name: Cow::Borrowed("MFA Auth"),
                    instructions: Cow::Borrowed("Please Select MFA Option"),
                    prompts: Cow::Owned(vec![(Cow::Borrowed("\n1. SMS\n2. OTP\nOption> "), true)]),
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
                    prompts: Cow::Owned(vec![(Cow::Borrowed("[OTP]: "), false)]),
                })
            }
            (2, Some(mut resp)) => {
                let submitted = resp
                    .next()
                    .and_then(|b| std::str::from_utf8(&b).ok().map(str::to_owned))
                    .unwrap_or_default();
                let valid = expected_totp_codes_sha1(RAW_TOTP_KEY_A, 6, 30);
                if valid.iter().any(|c| c == &submitted) {
                    *self.last_user_sink.lock().unwrap() = Some(user.to_owned());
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

    async fn pty_request(
        &mut self,
        channel: ChannelId,
        _term: &str,
        _col_width: u32,
        _row_height: u32,
        _pix_width: u32,
        _pix_height: u32,
        _modes: &[(russh::Pty, u32)],
        session: &mut server::Session,
    ) -> Result<(), Self::Error> {
        session.channel_success(channel)?;
        Ok(())
    }

    async fn shell_request(
        &mut self,
        channel: ChannelId,
        session: &mut server::Session,
    ) -> Result<(), Self::Error> {
        session.channel_success(channel)?;
        session.data(channel, b"KOKO_SHELL_READY\n".to_vec())?;
        Ok(())
    }

    async fn data(
        &mut self,
        channel: ChannelId,
        data: &[u8],
        session: &mut server::Session,
    ) -> Result<(), Self::Error> {
        let mut echo = b"ECHO:".to_vec();
        echo.extend_from_slice(data);
        session.data(channel, echo)?;
        Ok(())
    }

    async fn exec_request(
        &mut self,
        channel: ChannelId,
        data: &[u8],
        session: &mut server::Session,
    ) -> Result<(), Self::Error> {
        session.channel_success(channel)?;
        let user = self.authenticated_user.as_deref().unwrap_or("unknown");
        let out = format!("KOKO_OK:{user}:{}", String::from_utf8_lossy(data));
        session.data(channel, out.into_bytes())?;
        session.exit_status_request(channel, 0)?;
        session.eof(channel)?;
        session.close(channel)?;
        Ok(())
    }
}

struct MockKokoHandle {
    port: u16,
    fingerprint: String,
    connections_accepted: Arc<AtomicUsize>,
    last_authenticated_user: Arc<Mutex<Option<String>>>,
}

async fn spawn_mock_koko(password: &str, require_totp: bool) -> MockKokoHandle {
    let key = PrivateKey::random(&mut UnwrapErr(getrandom::SysRng), Algorithm::Ed25519).unwrap();
    let fingerprint = key.public_key().fingerprint(HashAlg::Sha256).to_string();
    let cfg = Arc::new(server::Config {
        keys: vec![key],
        auth_rejection_time: Duration::ZERO,
        auth_rejection_time_initial: Some(Duration::ZERO),
        ..Default::default()
    });
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let connections_accepted = Arc::new(AtomicUsize::new(0));
    let conn_counter = connections_accepted.clone();
    let last_authenticated_user = Arc::new(Mutex::new(None));
    let user_sink = last_authenticated_user.clone();
    let pw = password.to_owned();

    tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            conn_counter.fetch_add(1, Ordering::SeqCst);
            let cfg = cfg.clone();
            let handler = MockKokoSshServer {
                expected_password: pw.clone(),
                require_totp,
                authenticated_user: None,
                last_user_sink: user_sink.clone(),
                step: 0,
            };
            tokio::spawn(async move {
                let _ = server::run_stream(cfg, stream, handler).await;
            });
        }
    });

    MockKokoHandle {
        port,
        fingerprint,
        connections_accepted,
        last_authenticated_user,
    }
}

// ============================================================================
// Mock JumpServer v4.10+ HTTP API (`axum`)
// ============================================================================

struct MockJumpServerData {
    jms_username: String,
    web_password: String,
    require_web_mfa: bool,
    bearer_token: String,
    access_key_id: String,
    access_key_secret: String,
    orgs: Vec<Value>,
    nodes_by_org: HashMap<String, Vec<Value>>,
    assets_by_org: HashMap<String, Vec<Value>>,
    verified_sessions: HashMap<String, bool>,
}

struct MockJumpServerState {
    data: Mutex<MockJumpServerData>,
    force_unauthorized: AtomicBool,
    fail_second_asset_page: AtomicBool,
    signed_requests_verified: AtomicUsize,
}

impl MockJumpServerState {
    fn new(jms_username: &str, access_key_id: &str, access_key_secret: &str) -> Arc<Self> {
        let default_org = "00000000-0000-0000-0000-000000000002";
        Arc::new(Self {
            data: Mutex::new(MockJumpServerData {
                jms_username: jms_username.into(),
                web_password: "jms-web-password".into(),
                require_web_mfa: true,
                bearer_token: "jms-personal-bearer-tok".into(),
                access_key_id: access_key_id.into(),
                access_key_secret: access_key_secret.into(),
                orgs: vec![json!({"id": default_org, "name": "Default"})],
                nodes_by_org: HashMap::new(),
                assets_by_org: HashMap::new(),
                verified_sessions: HashMap::new(),
            }),
            force_unauthorized: AtomicBool::new(false),
            fail_second_asset_page: AtomicBool::new(false),
            signed_requests_verified: AtomicUsize::new(0),
        })
    }

    fn verify_request_auth(
        &self,
        headers: &HeaderMap,
        path_and_query: &str,
    ) -> Result<(), StatusCode> {
        if self.force_unauthorized.load(Ordering::SeqCst) {
            return Err(StatusCode::UNAUTHORIZED);
        }
        let Some(auth_raw) = headers
            .get(header::AUTHORIZATION)
            .and_then(|v| v.to_str().ok())
        else {
            return Err(StatusCode::UNAUTHORIZED);
        };
        let guard = self.data.lock().unwrap();
        if let Some(tok) = auth_raw.strip_prefix("Bearer ") {
            if tok == guard.bearer_token || tok == "ephemeral-web-session-token" {
                return Ok(());
            }
            return Err(StatusCode::UNAUTHORIZED);
        }
        if let Some(rest) = auth_raw.strip_prefix("Signature ") {
            // Parse keyId="...",algorithm="hmac-sha256",headers="...",signature="..."
            let mut fields: HashMap<&str, &str> = HashMap::new();
            for part in rest.split(',') {
                if let Some((k, v)) = part.split_once('=') {
                    fields.insert(k.trim(), v.trim().trim_matches('"'));
                }
            }
            if fields.get("keyId") != Some(&guard.access_key_id.as_str())
                || fields.get("algorithm") != Some(&"hmac-sha256")
            {
                return Err(StatusCode::UNAUTHORIZED);
            }
            let accept = headers
                .get(header::ACCEPT)
                .and_then(|v| v.to_str().ok())
                .ok_or(StatusCode::UNAUTHORIZED)?;
            let date = headers
                .get(header::DATE)
                .and_then(|v| v.to_str().ok())
                .ok_or(StatusCode::UNAUTHORIZED)?;

            let mut msg =
                format!("(request-target): get {path_and_query}\naccept: {accept}\ndate: {date}");
            let expected_hdrs = if let Some(org) = headers.get("x-jms-org") {
                let org_str = org.to_str().map_err(|_| StatusCode::UNAUTHORIZED)?;
                msg.push_str("\nx-jms-org: ");
                msg.push_str(org_str);
                "(request-target) accept date x-jms-org"
            } else {
                "(request-target) accept date"
            };
            if fields.get("headers") != Some(&expected_hdrs) {
                return Err(StatusCode::UNAUTHORIZED);
            }
            let mut mac =
                <Hmac<Sha256> as KeyInit>::new_from_slice(guard.access_key_secret.as_bytes())
                    .unwrap();
            mac.update(msg.as_bytes());
            let expected_sig = STANDARD.encode(mac.finalize().into_bytes());
            if fields.get("signature") != Some(&expected_sig.as_str()) {
                return Err(StatusCode::UNAUTHORIZED);
            }
            self.signed_requests_verified.fetch_add(1, Ordering::SeqCst);
            return Ok(());
        }
        Err(StatusCode::UNAUTHORIZED)
    }
}

async fn spawn_mock_jumpserver(state: Arc<MockJumpServerState>) -> u16 {
    let app = Router::new()
        .route(
            "/api/v1/authentication/tokens/",
            post(
                |State(st): State<Arc<MockJumpServerState>>,
                 headers: HeaderMap,
                 Json(body): Json<Value>| async move {
                    let cookie_sid = headers
                        .get(header::COOKIE)
                        .and_then(|v| v.to_str().ok())
                        .and_then(|c| c.strip_prefix("jms_sessionid="))
                        .map(str::to_owned);
                    let mut guard = st.data.lock().unwrap();
                    if let Some(sid) = cookie_sid
                        && guard.verified_sessions.get(&sid) == Some(&true)
                    {
                        guard.verified_sessions.remove(&sid);
                        return (
                            StatusCode::OK,
                            HeaderMap::new(),
                            Json(json!({"keyword": "Bearer", "token": "ephemeral-web-session-token"})),
                        )
                            .into_response();
                    }

                    let u = body.get("username").and_then(Value::as_str).unwrap_or_default();
                    let p = body.get("password").and_then(Value::as_str).unwrap_or_default();
                    if u != guard.jms_username || p != guard.web_password {
                        return (
                            StatusCode::UNAUTHORIZED,
                            Json(json!({"error": "invalid_credentials"})),
                        )
                            .into_response();
                    }
                    if guard.require_web_mfa {
                        let sid = uuid::Uuid::new_v4().to_string();
                        guard.verified_sessions.insert(sid.clone(), false);
                        let mut resp_headers = HeaderMap::new();
                        resp_headers.insert(
                            header::SET_COOKIE,
                            format!("jms_sessionid={sid}; Path=/; HttpOnly")
                                .parse()
                                .unwrap(),
                        );
                        return (
                            StatusCode::OK,
                            resp_headers,
                            Json(json!({
                                "error": "mfa_required",
                                "data": { "choices": ["otp", "sms"] }
                            })),
                        )
                            .into_response();
                    }
                    (
                        StatusCode::OK,
                        Json(json!({"keyword": "Bearer", "token": "ephemeral-web-session-token"})),
                    )
                        .into_response()
                },
            ),
        )
        .route(
            "/api/v1/authentication/mfa/challenge/",
            post(
                |State(st): State<Arc<MockJumpServerState>>,
                 headers: HeaderMap,
                 Json(body): Json<Value>| async move {
                    let Some(sid) = headers
                        .get(header::COOKIE)
                        .and_then(|v| v.to_str().ok())
                        .and_then(|c| c.strip_prefix("jms_sessionid="))
                        .map(str::to_owned)
                    else {
                        return (StatusCode::UNAUTHORIZED, Json(json!({"error": "no_session"})))
                            .into_response();
                    };
                    let code = body.get("code").and_then(Value::as_str).unwrap_or_default();
                    let valid_totp = expected_totp_codes_sha1(RAW_TOTP_KEY_A, 6, 30);
                    let ok = code == "654321" || valid_totp.iter().any(|c| c == code);
                    if !ok {
                        return (StatusCode::BAD_REQUEST, Json(json!({"error": "mfa_failed"})))
                            .into_response();
                    }
                    let mut guard = st.data.lock().unwrap();
                    if !guard.verified_sessions.contains_key(&sid) {
                        return (StatusCode::UNAUTHORIZED, Json(json!({"error": "unknown_session"})))
                            .into_response();
                    }
                    guard.verified_sessions.insert(sid, true);
                    (StatusCode::OK, Json(json!({"msg": "ok"}))).into_response()
                },
            ),
        )
        .route(
            "/api/v1/users/profile/",
            get(
                |State(st): State<Arc<MockJumpServerState>>,
                 OriginalUri(uri): OriginalUri,
                 headers: HeaderMap| async move {
                    let pq = uri.path_and_query().map(|p| p.as_str()).unwrap_or(uri.path());
                    if let Err(code) = st.verify_request_auth(&headers, pq) {
                        return (code, Json(json!({"detail": "unauthorized"}))).into_response();
                    }
                    let guard = st.data.lock().unwrap();
                    (
                        StatusCode::OK,
                        Json(json!({
                            "id": "11111111-1111-1111-1111-111111111111",
                            "username": guard.jms_username,
                            "is_active": true
                        })),
                    )
                        .into_response()
                },
            ),
        )
        .route(
            "/api/v1/users/profile/permissions/",
            get(
                |State(st): State<Arc<MockJumpServerState>>,
                 OriginalUri(uri): OriginalUri,
                 headers: HeaderMap| async move {
                    let pq = uri.path_and_query().map(|p| p.as_str()).unwrap_or(uri.path());
                    if let Err(code) = st.verify_request_auth(&headers, pq) {
                        return (code, Json(json!({"detail": "unauthorized"}))).into_response();
                    }
                    let guard = st.data.lock().unwrap();
                    (
                        StatusCode::OK,
                        Json(json!({
                            "id": "11111111-1111-1111-1111-111111111111",
                            "username": guard.jms_username,
                            "workbench_orgs": guard.orgs
                        })),
                    )
                        .into_response()
                },
            ),
        )
        .route(
            "/api/v1/orgs/orgs/current/",
            get(
                |State(st): State<Arc<MockJumpServerState>>,
                 OriginalUri(uri): OriginalUri,
                 headers: HeaderMap| async move {
                    let pq = uri.path_and_query().map(|p| p.as_str()).unwrap_or(uri.path());
                    if let Err(code) = st.verify_request_auth(&headers, pq) {
                        return (code, Json(json!({"detail": "unauthorized"}))).into_response();
                    }
                    let org_hdr = headers
                        .get("x-jms-org")
                        .and_then(|v| v.to_str().ok())
                        .unwrap_or("00000000-0000-0000-0000-000000000002");
                    let guard = st.data.lock().unwrap();
                    let Some(org) = guard
                        .orgs
                        .iter()
                        .find(|o| o.get("id").and_then(Value::as_str) == Some(org_hdr))
                    else {
                        return (StatusCode::FORBIDDEN, Json(json!({"detail": "forbidden"})))
                            .into_response();
                    };
                    (StatusCode::OK, Json(org.clone())).into_response()
                },
            ),
        )
        .route(
            "/api/v1/perms/users/self/nodes/",
            get(
                |State(st): State<Arc<MockJumpServerState>>,
                 OriginalUri(uri): OriginalUri,
                 headers: HeaderMap| async move {
                    let pq = uri.path_and_query().map(|p| p.as_str()).unwrap_or(uri.path());
                    if let Err(code) = st.verify_request_auth(&headers, pq) {
                        return (code, Json(json!({"detail": "unauthorized"}))).into_response();
                    }
                    let org_id = headers
                        .get("x-jms-org")
                        .and_then(|v| v.to_str().ok())
                        .unwrap_or("00000000-0000-0000-0000-000000000002");
                    let guard = st.data.lock().unwrap();
                    let nodes = guard.nodes_by_org.get(org_id).cloned().unwrap_or_default();
                    (
                        StatusCode::OK,
                        Json(json!({
                            "count": nodes.len(),
                            "next": null,
                            "results": nodes
                        })),
                    )
                        .into_response()
                },
            ),
        )
        .route(
            "/api/v1/perms/users/self/assets/",
            get(
                |State(st): State<Arc<MockJumpServerState>>,
                 OriginalUri(uri): OriginalUri,
                 headers: HeaderMap| async move {
                    let pq = uri.path_and_query().map(|p| p.as_str()).unwrap_or(uri.path());
                    if let Err(code) = st.verify_request_auth(&headers, pq) {
                        return (code, Json(json!({"detail": "unauthorized"}))).into_response();
                    }
                    let mut offset = 0usize;
                    let mut limit = 100usize;
                    if let Some(q) = uri.query() {
                        for kv in q.split('&') {
                            if let Some((k, v)) = kv.split_once('=') {
                                if k == "offset" {
                                    offset = v.parse().unwrap_or(0);
                                } else if k == "limit" {
                                    limit = v.parse().unwrap_or(100);
                                }
                            }
                        }
                    }
                    if st.fail_second_asset_page.load(Ordering::SeqCst) {
                        if offset == 0 {
                            let guard = st.data.lock().unwrap();
                            let org_id = headers
                                .get("x-jms-org")
                                .and_then(|v| v.to_str().ok())
                                .unwrap_or("00000000-0000-0000-0000-000000000002");
                            let first = guard
                                .assets_by_org
                                .get(org_id)
                                .and_then(|a| a.first())
                                .cloned()
                                .unwrap_or_else(|| json!({"id": "550e8400-e29b-41d4-a716-446655440000", "name": "broken", "is_active": true}));
                            return (
                                StatusCode::OK,
                                Json(json!({
                                    "count": 2,
                                    "next": "http://jms/page2",
                                    "results": [first]
                                })),
                            )
                                .into_response();
                        } else {
                            return (
                                StatusCode::INTERNAL_SERVER_ERROR,
                                Json(json!({"detail": "upstream_db_crash"})),
                            )
                                .into_response();
                        }
                    }

                    let org_id = headers
                        .get("x-jms-org")
                        .and_then(|v| v.to_str().ok())
                        .unwrap_or("00000000-0000-0000-0000-000000000002");
                    let guard = st.data.lock().unwrap();
                    let all = guard.assets_by_org.get(org_id).cloned().unwrap_or_default();
                    let total = all.len();
                    let page: Vec<Value> = all.into_iter().skip(offset).take(limit).collect();
                    let next = if offset + page.len() < total {
                        Value::String("http://jms/next".into())
                    } else {
                        Value::Null
                    };
                    (
                        StatusCode::OK,
                        Json(json!({
                            "count": total,
                            "next": next,
                            "results": page
                        })),
                    )
                        .into_response()
                },
            ),
        )
        .route(
            "/api/v1/perms/users/self/assets/{id}/",
            get(
                |State(st): State<Arc<MockJumpServerState>>,
                 Path(id): Path<String>,
                 OriginalUri(uri): OriginalUri,
                 headers: HeaderMap| async move {
                    let pq = uri.path_and_query().map(|p| p.as_str()).unwrap_or(uri.path());
                    if let Err(code) = st.verify_request_auth(&headers, pq) {
                        return (code, Json(json!({"detail": "unauthorized"}))).into_response();
                    }
                    let org_id = headers
                        .get("x-jms-org")
                        .and_then(|v| v.to_str().ok())
                        .unwrap_or("00000000-0000-0000-0000-000000000002");
                    let guard = st.data.lock().unwrap();
                    let found = guard
                        .assets_by_org
                        .get(org_id)
                        .and_then(|arr| {
                            arr.iter()
                                .find(|a| a.get("id").and_then(Value::as_str) == Some(id.as_str()))
                        })
                        .cloned();
                    match found {
                        Some(asset) => (
                            StatusCode::OK,
                            Json(
                                asset
                                    .get("detail")
                                    .cloned()
                                    .unwrap_or(asset),
                            ),
                        )
                            .into_response(),
                        None => (StatusCode::NOT_FOUND, Json(json!({"detail": "not_found"})))
                            .into_response(),
                    }
                },
            ),
        )
        .with_state(state);

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    port
}

// ============================================================================
// Gateway & DPoP Tunnel Harness
// ============================================================================

struct GatewayHarness {
    addr: std::net::SocketAddr,
    router: axum::Router,
    state: AppState,
    store: Arc<SqliteStore>,
    _dir: tempfile::TempDir,
}

async fn start_gateway() -> GatewayHarness {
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
        CompositeCredentialProvider::new()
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
    let router = veilway_transport::build_router_with_web(state.clone(), None)
        .layer(axum::Extension(ssh_host_key));
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let served = router.clone();
    tokio::spawn(async move {
        let _ = axum::serve(listener, served).await;
    });
    GatewayHarness {
        addr,
        router,
        state,
        store,
        _dir: dir,
    }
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
                        let _ = dup_w.shutdown().await;
                        return;
                    };
                    if n == 0 {
                        let _ = dup_w.shutdown().await;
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
                            let _ = dup_w.shutdown().await;
                            return;
                        };
                        if n == 0 {
                            let _ = dup_w.shutdown().await;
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
                        let _ = dup_w.shutdown().await;
                        return;
                    };
                    if n == 0 {
                        let _ = dup_w.shutdown().await;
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
        device_name: "SyncTestMac".into(),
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

async fn call_mcp_applications_list(
    router: &axum::Router,
    signing_key: &SigningKey,
    public_jwk: &Value,
    dpop_token: &str,
    args: Value,
) -> Value {
    use axum::{body::Body, http::Request};
    use tower::ServiceExt;

    let uri = "/mcp";
    let htu = format!("{PUBLIC_ORIGIN}{uri}");
    let body = json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "tools/call",
        "params": {
            "name": "applications.list",
            "arguments": args
        }
    })
    .to_string();

    let mut nonce: Option<String> = None;
    for _ in 0..2 {
        let header = json!({"alg": "ES256", "typ": "dpop+jwt", "jwk": public_jwk});
        let mut claims = json!({
            "htm": "POST",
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

        let req = Request::builder()
            .method("POST")
            .uri(uri)
            .header("host", HOST_HEADER)
            .header("content-type", "application/json")
            .header("authorization", format!("DPoP {dpop_token}"))
            .header("dpop", dpop)
            .body(Body::from(body.clone()))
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
        assert_eq!(resp.status().as_u16(), 200);
        let (_, v) = json_body(resp).await;
        let text = v["result"]["content"][0]["text"].as_str().unwrap();
        return serde_json::from_str(text).unwrap();
    }
    panic!("MCP call failed after DPoP retry");
}

async fn connect_gateway_ssh_handle(
    addr: std::net::SocketAddr,
    app_id: ConnectorId,
    share_id: Option<ApplicationShareId>,
    signing_key: &SigningKey,
    public_jwk: &Value,
    dpop_token: &str,
) -> client::Handle<AcceptAllGatewayKey> {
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
    let (ws_tcp, prebuf) = loop {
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
        break (stream, raw[hdr_end..].to_vec());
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
    handle
}

async fn run_ssh_exec_over_gateway_tunnel(
    addr: std::net::SocketAddr,
    app_id: ConnectorId,
    share_id: Option<ApplicationShareId>,
    signing_key: &SigningKey,
    public_jwk: &Value,
    dpop_token: &str,
    command: &str,
) -> String {
    let handle =
        connect_gateway_ssh_handle(addr, app_id, share_id, signing_key, public_jwk, dpop_token)
            .await;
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
    String::from_utf8(output).unwrap()
}

fn jms_account(username: &str) -> Value {
    json!({
        "username": username,
        "alias": username,
        "has_username": true,
        "has_secret": true,
        "secret_type": "ssh_key",
        "actions": [{"value": "connect"}]
    })
}

// ============================================================================
// Test 1: `AccessKey` credential lifecycle, `secret://` resolution, delete-block,
// and 128-char composite username SSH tunnel execution with auto-TOTP over KoKo
// ============================================================================

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn access_key_lifecycle_secret_ref_and_128_char_composite_username_tunnel_with_totp() {
    let koko = spawn_mock_koko("koko-ssh-pw", true).await;
    let harness = start_gateway().await;
    let alice = agent_identity::seed_local_admin(&harness.store).await;
    let alice_slug = format!("ws-{}", alice.id);
    let alice_ws = harness
        .store
        .get_workspace_by_slug(&alice_slug)
        .await
        .unwrap();

    // Create a Shared Space and verify creating `access_key` inside Shared Space is blocked (403).
    let team = Workspace {
        id: WorkspaceId::new(),
        slug: "team-sync-1".into(),
        display_name: "Team Sync 1".into(),
        created_at: OffsetDateTime::now_utc(),
    };
    harness
        .store
        .create_user_workspace(&team, alice.id)
        .await
        .unwrap();

    let (shared_st, _) = json_body(
        local_req(
            &harness.router,
            "POST",
            "/api/v1/workspaces/team-sync-1/credentials",
            agent_identity::ADMIN_SESSION_TOKEN,
            json!({
                "name": "forbidden-shared-ak",
                "kind": "access_key",
                "data": {
                    "access_key_id": "ak-shared",
                    "secret_access_key": "sk-shared"
                }
            }),
        )
        .await,
    )
    .await;
    assert_eq!(shared_st, 403);

    // Spawn a minimal local mock Vault KV-v2 HTTP server to verify `secret://` resolution on AccessKey!
    let vault_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let vault_port = vault_listener.local_addr().unwrap().port();
    let vault_app = Router::new().route(
        "/v1/kv/data/jms/sync",
        get(|headers: HeaderMap| async move {
            if headers.get("x-vault-token").and_then(|v| v.to_str().ok()) != Some("vault-root-tok")
            {
                return (StatusCode::FORBIDDEN, Json(json!({}))).into_response();
            }
            (
                StatusCode::OK,
                Json(json!({
                    "data": {
                        "data": {
                            "ak_id": "81ffe42f-3485-433b-a799-ad66133b0a20",
                            "ak_secret": "vault-resolved-hmac-secret-999"
                        }
                    }
                })),
            )
                .into_response()
        }),
    );
    tokio::spawn(async move {
        let _ = axum::serve(vault_listener, vault_app).await;
    });

    let now_dt = OffsetDateTime::now_utc();
    harness
        .store
        .create_secret_backend(
            &SecretBackend {
                id: SecretBackendId::new(),
                name: "corp-vault".into(),
                backend_type: SecretBackendType::Vault,
                address: format!("http://127.0.0.1:{vault_port}"),
                namespace: None,
                auth: VaultAuthConfig::Token {
                    token: Some("vault-root-tok".into()),
                },
                ca_cert_pem: None,
                tls_skip_verify: false,
                allowed_paths: vec!["kv/jms".into()],
                created_at: now_dt,
                updated_at: now_dt,
            },
            true,
        )
        .await
        .unwrap();

    // Create SSH password, TOTP, and `secret://`-backed AccessKey credentials in Alice's personal scope.
    let (st_pw, pw_cred) = json_body(
        local_req(
            &harness.router,
            "POST",
            &format!("/api/v1/workspaces/{alice_slug}/credentials"),
            agent_identity::ADMIN_SESSION_TOKEN,
            json!({
                "name": "koko-ssh-login",
                "kind": "password",
                "data": { "password": "koko-ssh-pw" }
            }),
        )
        .await,
    )
    .await;
    assert_eq!(st_pw, 201);
    let pw_id = pw_cred["id"].as_str().unwrap().to_owned();

    let (st_totp, totp_cred) = json_body(
        local_req(
            &harness.router,
            "POST",
            &format!("/api/v1/workspaces/{alice_slug}/credentials"),
            agent_identity::ADMIN_SESSION_TOKEN,
            json!({
                "name": "koko-totp",
                "kind": "totp",
                "data": { "secret": TOTP_SEED_A }
            }),
        )
        .await,
    )
    .await;
    assert_eq!(st_totp, 201);
    let totp_id = totp_cred["id"].as_str().unwrap().to_owned();

    let (st_ak, ak_cred) = json_body(
        local_req(
            &harness.router,
            "POST",
            &format!("/api/v1/workspaces/{alice_slug}/credentials"),
            agent_identity::ADMIN_SESSION_TOKEN,
            json!({
                "name": "jms-vault-access-key",
                "kind": "access_key",
                "data": {
                    "access_key_id": "secret://corp-vault/kv/jms/sync#ak_id",
                    "secret_access_key": "secret://corp-vault/kv/jms/sync#ak_secret"
                }
            }),
        )
        .await,
    )
    .await;
    assert_eq!(st_ak, 201, "create access_key failed: {ak_cred}");
    assert_eq!(ak_cred["kind"], "access_key");
    let ak_id = ak_cred["id"].as_str().unwrap().to_owned();

    // Verify `access_key` is blocked from data-plane `CompositeCredentialProvider` injection
    // AND blocked from `ssh-tunnel` application credential slots!
    let inject_err = harness
        .state
        .proxy_credential
        .execute_with_credential(
            &CredentialRef::new(format!("cred_{ak_id}")),
            OutboundRequest {
                workspace_id: Some(alice_ws.id),
                operation: "resolve_secret".into(),
                target: String::new(),
                params: Default::default(),
            },
        )
        .await
        .unwrap_err();
    assert_eq!(inject_err.code, ErrorCode::ValidationFailed);

    let (bind_slot_st, _) = json_body(
        local_req(
            &harness.router,
            "POST",
            &format!("/api/v1/workspaces/{alice_slug}/applications"),
            agent_identity::ADMIN_SESSION_TOKEN,
            json!({
                "name": "bad-ak-ssh",
                "type_id": "ssh-tunnel",
                "config": {
                    "host": "127.0.0.1",
                    "port": koko.port,
                    "user": "alice",
                    "host_key_sha256": koko.fingerprint
                },
                "credential_bindings": {
                    "primary": format!("cred_{ak_id}")
                }
            }),
        )
        .await,
    )
    .await;
    assert_eq!(bind_slot_st, 400);

    // Build an exact 128-byte composite JumpServer username:
    // jms_user (45 bytes) + '#' (1) + account (45 bytes) + '#' (1) + uuid (36 bytes) = 128 bytes!
    let jms_user_45 = format!("alice_{}", "x".repeat(39));
    let account_45 = format!("deploy_{}", "y".repeat(38));
    let asset_uuid = "550e8400-e29b-41d4-a716-446655440000";
    let expected_128_user = format!("{jms_user_45}#{account_45}#{asset_uuid}");
    assert_eq!(expected_128_user.len(), 128);

    let jms_state = MockJumpServerState::new(
        &jms_user_45,
        "81ffe42f-3485-433b-a799-ad66133b0a20",
        "vault-resolved-hmac-secret-999",
    );
    {
        let mut g = jms_state.data.lock().unwrap();
        g.assets_by_org.insert(
            "00000000-0000-0000-0000-000000000002".into(),
            vec![json!({
                "id": asset_uuid,
                "name": "core-bastion-target",
                "address": "10.20.30.40",
                "is_active": true,
                "permed_protocols": [{"name": "ssh", "port": 22}],
                "permed_accounts": [jms_account(&account_45)]
            })],
        );
    }
    let jms_port = spawn_mock_jumpserver(jms_state.clone()).await;

    // Create sync source bound to `pw_id`, `totp_id`, and `ak_id`.
    let (create_src_st, created_src) = json_body(
        local_req(
            &harness.router,
            "POST",
            &format!("/api/v1/workspaces/{alice_slug}/resource-sync-sources"),
            agent_identity::ADMIN_SESSION_TOKEN,
            json!({
                "name": "Corp JumpServer",
                "provider_kind": "jumpserver",
                "api_base_url": format!("http://127.0.0.1:{jms_port}"),
                "allow_insecure_http": true,
                "confirm_insecure_http_risk": true,
                "gateway_host": "127.0.0.1",
                "gateway_port": koko.port,
                "ssh_credential_id": pw_id,
                "totp_credential_id": totp_id,
                "access_key_credential_id": ak_id
            }),
        )
        .await,
    )
    .await;
    assert_eq!(create_src_st, 201, "create source failed: {created_src}");
    let src_id = created_src["id"].as_str().unwrap().to_owned();
    assert_eq!(created_src["gateway_host_key_sha256"], koko.fingerprint);

    // Check credential usage & deletion protection (`CREDENTIAL_IN_USE`) for bound `access_key`!
    let (usage_st, usage) = json_body(
        local_req(
            &harness.router,
            "GET",
            &format!("/api/v1/workspaces/{alice_slug}/credentials/{ak_id}/usage"),
            agent_identity::ADMIN_SESSION_TOKEN,
            Value::Null,
        )
        .await,
    )
    .await;
    assert_eq!(usage_st, 200);
    assert_eq!(usage["other_reference_count"], 1);
    assert_eq!(usage["total_references"], 1);

    let (del_ak_st, del_ak_err) = json_body(
        local_req(
            &harness.router,
            "DELETE",
            &format!("/api/v1/workspaces/{alice_slug}/credentials/{ak_id}"),
            agent_identity::ADMIN_SESSION_TOKEN,
            Value::Null,
        )
        .await,
    )
    .await;
    assert_eq!(del_ak_st, 409);
    assert_eq!(del_ak_err["error"]["code"], "CREDENTIAL_IN_USE");

    // Trigger sync via bound Vault-resolved `access_key`!
    let (sync_st, sync_res) = json_body(
        local_req(
            &harness.router,
            "POST",
            &format!("/api/v1/workspaces/{alice_slug}/resource-sync-sources/{src_id}/sync"),
            agent_identity::ADMIN_SESSION_TOKEN,
            json!({ "auth": { "mode": "access_key" } }),
        )
        .await,
    )
    .await;
    assert_eq!(sync_st, 200, "sync failed: {sync_res}");
    assert_eq!(sync_res["created_count"], 1);
    assert!(jms_state.signed_requests_verified.load(Ordering::SeqCst) >= 2);

    // Verify synced app is disabled by default (`enabled == false`), enable it, and execute
    // a real SSH command through the mock KoKo gateway using the 128-char composite username + TOTP!
    let (_, apps) = json_body(
        local_req(
            &harness.router,
            "GET",
            &format!("/api/v1/workspaces/{alice_slug}/applications"),
            agent_identity::ADMIN_SESSION_TOKEN,
            Value::Null,
        )
        .await,
    )
    .await;
    let app_arr = apps.as_array().unwrap();
    assert_eq!(app_arr.len(), 1);
    assert_eq!(app_arr[0]["policy"]["enabled"], false);
    assert_eq!(app_arr[0]["connection_state"], "connected");
    assert_eq!(app_arr[0]["sync_source_id"], src_id);
    assert_eq!(app_arr[0]["sync_provider_kind"], "jumpserver");
    let synced_app_id: ConnectorId = app_arr[0]["id"].as_str().unwrap().parse().unwrap();

    let enable_resp = local_req(
        &harness.router,
        "PUT",
        &format!("/api/v1/workspaces/{alice_slug}/applications/{synced_app_id}/policy"),
        agent_identity::ADMIN_SESSION_TOKEN,
        json!({ "enabled": true, "max_duration_seconds": 300 }),
    )
    .await;
    assert_eq!(enable_resp.status().as_u16(), 204);

    let (sk, jwk, dpop_tok) =
        enroll_local_user_device(&harness.router, &harness.store, &alice_ws, alice.id).await;
    let exec_out = run_ssh_exec_over_gateway_tunnel(
        harness.addr,
        synced_app_id,
        None,
        &sk,
        &jwk,
        &dpop_tok,
        "whoami",
    )
    .await;
    assert_eq!(exec_out, format!("KOKO_OK:{expected_128_user}:whoami"));
    assert_eq!(
        koko.last_authenticated_user.lock().unwrap().as_deref(),
        Some(expected_128_user.as_str())
    );
}

// ============================================================================
// Test 2: Plain HTTP public-IP rejection vs private/loopback 409 risk confirmation
// + single KoKo SSH host-key TOFU discovery
// ============================================================================

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn http_risk_policy_and_single_gateway_host_key_tofu_discovery() {
    let koko = spawn_mock_koko("pw", false).await;
    let harness = start_gateway().await;
    let alice = agent_identity::seed_local_admin(&harness.store).await;
    let alice_slug = format!("ws-{}", alice.id);

    let (_, pw_cred) = json_body(
        local_req(
            &harness.router,
            "POST",
            &format!("/api/v1/workspaces/{alice_slug}/credentials"),
            agent_identity::ADMIN_SESSION_TOKEN,
            json!({
                "name": "ssh-pw",
                "kind": "password",
                "data": { "password": "pw" }
            }),
        )
        .await,
    )
    .await;
    let pw_id = pw_cred["id"].as_str().unwrap();

    // 1. Public IP over plain `http://` MUST be rejected with 400 VALIDATION_FAILED,
    // even when both `allow_insecure_http` and `confirm_insecure_http_risk` are true!
    let (pub_http_st, pub_http_err) = json_body(
        local_req(
            &harness.router,
            "POST",
            &format!("/api/v1/workspaces/{alice_slug}/resource-sync-sources"),
            agent_identity::ADMIN_SESSION_TOKEN,
            json!({
                "name": "public-http-rejected",
                "provider_kind": "jumpserver",
                "api_base_url": "http://93.184.216.34:8080",
                "allow_insecure_http": true,
                "confirm_insecure_http_risk": true,
                "gateway_host": "127.0.0.1",
                "gateway_port": koko.port,
                "ssh_credential_id": pw_id
            }),
        )
        .await,
    )
    .await;
    assert_eq!(pub_http_st, 400, "public HTTP must be 400: {pub_http_err}");
    assert_eq!(koko.connections_accepted.load(Ordering::SeqCst), 0);

    // 2. Private/loopback `http://` without `allow_insecure_http: true` -> 400.
    let (no_flag_st, _) = json_body(
        local_req(
            &harness.router,
            "POST",
            &format!("/api/v1/workspaces/{alice_slug}/resource-sync-sources"),
            agent_identity::ADMIN_SESSION_TOKEN,
            json!({
                "name": "private-http-no-flag",
                "provider_kind": "jumpserver",
                "api_base_url": "http://127.0.0.1:18080",
                "allow_insecure_http": false,
                "gateway_host": "127.0.0.1",
                "gateway_port": koko.port,
                "ssh_credential_id": pw_id
            }),
        )
        .await,
    )
    .await;
    assert_eq!(no_flag_st, 400);

    // 3. Private/loopback `http://` with `allow_insecure_http: true` but without
    // `confirm_insecure_http_risk: true` -> 409 `insecure_http_risk_confirmation_required`!
    let (unconfirmed_st, unconfirmed_err) = json_body(
        local_req(
            &harness.router,
            "POST",
            &format!("/api/v1/workspaces/{alice_slug}/resource-sync-sources"),
            agent_identity::ADMIN_SESSION_TOKEN,
            json!({
                "name": "private-http-needs-confirm",
                "provider_kind": "jumpserver",
                "api_base_url": "http://127.0.0.1:18080",
                "allow_insecure_http": true,
                "confirm_insecure_http_risk": false,
                "gateway_host": "127.0.0.1",
                "gateway_port": koko.port,
                "ssh_credential_id": pw_id
            }),
        )
        .await,
    )
    .await;
    assert_eq!(unconfirmed_st, 409);
    assert_eq!(
        unconfirmed_err["error"]["details"]["reason"],
        "insecure_http_risk_confirmation_required"
    );
    assert_eq!(koko.connections_accepted.load(Ordering::SeqCst), 0);

    // 4. Wrong explicit `gateway_host_key_sha256` pin -> 502 UPSTREAM_UNAVAILABLE.
    let wrong_pin = "SHA256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
    let (bad_pin_st, _) = json_body(
        local_req(
            &harness.router,
            "POST",
            &format!("/api/v1/workspaces/{alice_slug}/resource-sync-sources"),
            agent_identity::ADMIN_SESSION_TOKEN,
            json!({
                "name": "wrong-koko-pin",
                "provider_kind": "jumpserver",
                "api_base_url": "http://127.0.0.1:18080",
                "allow_insecure_http": true,
                "confirm_insecure_http_risk": true,
                "gateway_host": "127.0.0.1",
                "gateway_port": koko.port,
                "gateway_host_key_sha256": wrong_pin,
                "ssh_credential_id": pw_id
            }),
        )
        .await,
    )
    .await;
    assert_eq!(bad_pin_st, 502);
    assert_eq!(koko.connections_accepted.load(Ordering::SeqCst), 1);

    // 5. Confirmed creation with omitted `gateway_host_key_sha256` dials KoKo ONCE and pins TOFU!
    let (ok_st, created) = json_body(
        local_req(
            &harness.router,
            "POST",
            &format!("/api/v1/workspaces/{alice_slug}/resource-sync-sources"),
            agent_identity::ADMIN_SESSION_TOKEN,
            json!({
                "name": "confirmed-private-http",
                "provider_kind": "jumpserver",
                "api_base_url": "http://127.0.0.1:18080/",
                "allow_insecure_http": true,
                "confirm_insecure_http_risk": true,
                "gateway_host": "127.0.0.1",
                "gateway_port": koko.port,
                "ssh_credential_id": pw_id
            }),
        )
        .await,
    )
    .await;
    assert_eq!(ok_st, 201, "confirmed creation failed: {created}");
    assert_eq!(created["api_base_url"], "http://127.0.0.1:18080");
    assert_eq!(created["allow_insecure_http"], true);
    assert_eq!(created["gateway_host_key_sha256"], koko.fingerprint);
    assert_eq!(koko.connections_accepted.load(Ordering::SeqCst), 2);
}

// ============================================================================
// Test 3: Web password + MFA/bound-TOTP + multi-org discovery/selection,
// Bearer token sync, and `access_key` HMAC-SHA256 verification
// ============================================================================

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn web_password_mfa_bound_totp_multi_org_bearer_and_access_key_hmac_sync() {
    let koko = spawn_mock_koko("pw", false).await;
    let harness = start_gateway().await;
    let alice = agent_identity::seed_local_admin(&harness.store).await;
    let alice_slug = format!("ws-{}", alice.id);

    let jms_state = MockJumpServerState::new(
        "alice",
        "81ffe42f-3485-433b-a799-ad66133b0a20",
        "hmac-secret-key-xyz",
    );
    let org_prod = "00000000-0000-0000-0000-000000000011";
    let org_stage = "00000000-0000-0000-0000-000000000022";
    {
        let mut g = jms_state.data.lock().unwrap();
        g.orgs = vec![
            json!({"id": "00000000-0000-0000-0000-000000000000", "name": "ROOT", "is_root": true}),
            json!({"id": org_prod, "name": "Production"}),
            json!({"id": org_stage, "name": "Staging"}),
        ];
        g.assets_by_org.insert(
            org_prod.into(),
            vec![json!({
                "id": "550e8400-e29b-41d4-a716-446655440001",
                "name": "prod-api-01",
                "address": "10.0.1.10",
                "is_active": true,
                "permed_protocols": [{"name": "ssh", "port": 22}],
                "permed_accounts": [jms_account("root")]
            })],
        );
        g.assets_by_org.insert(
            org_stage.into(),
            vec![json!({
                "id": "550e8400-e29b-41d4-a716-446655440002",
                "name": "stage-api-01",
                "address": "10.0.2.10",
                "is_active": true,
                "permed_protocols": [{"name": "ssh", "port": 22}],
                "permed_accounts": [jms_account("ubuntu")]
            })],
        );
    }
    let jms_port = spawn_mock_jumpserver(jms_state.clone()).await;

    let (_, pw_cred) = json_body(
        local_req(
            &harness.router,
            "POST",
            &format!("/api/v1/workspaces/{alice_slug}/credentials"),
            agent_identity::ADMIN_SESSION_TOKEN,
            json!({"name": "ssh-pw", "kind": "password", "data": {"password": "pw"}}),
        )
        .await,
    )
    .await;
    let (_, totp_cred) = json_body(
        local_req(
            &harness.router,
            "POST",
            &format!("/api/v1/workspaces/{alice_slug}/credentials"),
            agent_identity::ADMIN_SESSION_TOKEN,
            json!({"name": "jms-totp", "kind": "totp", "data": {"secret": TOTP_SEED_A}}),
        )
        .await,
    )
    .await;
    let (_, ak_cred) = json_body(
        local_req(
            &harness.router,
            "POST",
            &format!("/api/v1/workspaces/{alice_slug}/credentials"),
            agent_identity::ADMIN_SESSION_TOKEN,
            json!({
                "name": "jms-ak",
                "kind": "access_key",
                "data": {
                    "access_key_id": "81ffe42f-3485-433b-a799-ad66133b0a20",
                    "secret_access_key": "hmac-secret-key-xyz"
                }
            }),
        )
        .await,
    )
    .await;

    let (st_src, src) = json_body(
        local_req(
            &harness.router,
            "POST",
            &format!("/api/v1/workspaces/{alice_slug}/resource-sync-sources"),
            agent_identity::ADMIN_SESSION_TOKEN,
            json!({
                "name": "Multi-Org JumpServer",
                "provider_kind": "jumpserver",
                "api_base_url": format!("http://127.0.0.1:{jms_port}"),
                "allow_insecure_http": true,
                "confirm_insecure_http_risk": true,
                "gateway_host": "127.0.0.1",
                "gateway_port": koko.port,
                "ssh_credential_id": pw_cred["id"],
                "totp_credential_id": totp_cred["id"],
                "access_key_credential_id": ak_cred["id"]
            }),
        )
        .await,
    )
    .await;
    assert_eq!(st_src, 201);
    let src_id = src["id"].as_str().unwrap();

    // 1. `web_password` without `otp_code` or `use_bound_totp` -> 409 `upstream_mfa_required`!
    let (mfa_st, mfa_err) = json_body(
        local_req(
            &harness.router,
            "POST",
            &format!("/api/v1/workspaces/{alice_slug}/resource-sync-sources/{src_id}/sync"),
            agent_identity::ADMIN_SESSION_TOKEN,
            json!({
                "auth": {
                    "mode": "web_password",
                    "username": "alice",
                    "password": "jms-web-password"
                }
            }),
        )
        .await,
    )
    .await;
    assert_eq!(mfa_st, 409);
    assert_eq!(
        mfa_err["error"]["details"]["reason"],
        "upstream_mfa_required"
    );
    assert_eq!(
        mfa_err["error"]["details"]["mfa_types"],
        json!(["otp", "sms"])
    );

    // 2. Discover organizations using `web_password` + `use_bound_totp: true` -> filters ROOT org!
    let (orgs_st, orgs_res) = json_body(
        local_req(
            &harness.router,
            "POST",
            &format!(
                "/api/v1/workspaces/{alice_slug}/resource-sync-sources/{src_id}/organizations"
            ),
            agent_identity::ADMIN_SESSION_TOKEN,
            json!({
                "auth": {
                    "mode": "web_password",
                    "username": "alice",
                    "password": "jms-web-password",
                    "use_bound_totp": true
                }
            }),
        )
        .await,
    )
    .await;
    assert_eq!(orgs_st, 200, "discover orgs failed: {orgs_res}");
    assert_eq!(
        orgs_res["organizations"],
        json!([
            {"id": org_prod, "name": "Production"},
            {"id": org_stage, "name": "Staging"}
        ])
    );

    // 3. `sync` without `organization_id` when 2 orgs exist -> 409 `organization_selection_required`!
    let (need_org_st, need_org_err) = json_body(
        local_req(
            &harness.router,
            "POST",
            &format!("/api/v1/workspaces/{alice_slug}/resource-sync-sources/{src_id}/sync"),
            agent_identity::ADMIN_SESSION_TOKEN,
            json!({
                "auth": {
                    "mode": "web_password",
                    "username": "alice",
                    "password": "jms-web-password",
                    "use_bound_totp": true
                }
            }),
        )
        .await,
    )
    .await;
    assert_eq!(need_org_st, 409);
    assert_eq!(
        need_org_err["error"]["details"]["reason"],
        "organization_selection_required"
    );
    assert_eq!(
        need_org_err["error"]["details"]["organizations"]
            .as_array()
            .unwrap()
            .len(),
        2
    );

    // 4. `sync` with explicit `otp_code` + selected `organization_id: org_prod` -> 200 & saves org!
    let (web_sync_st, web_sync_res) = json_body(
        local_req(
            &harness.router,
            "POST",
            &format!("/api/v1/workspaces/{alice_slug}/resource-sync-sources/{src_id}/sync"),
            agent_identity::ADMIN_SESSION_TOKEN,
            json!({
                "auth": {
                    "mode": "web_password",
                    "username": "alice",
                    "password": "jms-web-password",
                    "otp_code": "654321"
                },
                "organization_id": org_prod
            }),
        )
        .await,
    )
    .await;
    assert_eq!(web_sync_st, 200, "web sync failed: {web_sync_res}");
    assert_eq!(web_sync_res["created_count"], 1);
    assert_eq!(web_sync_res["source"]["organization_id"], org_prod);
    assert_eq!(web_sync_res["source"]["organization_name"], "Production");

    // 5. `sync` with `bearer_token` (uses saved `organization_id: org_prod` automatically!).
    let (bearer_st, bearer_res) = json_body(
        local_req(
            &harness.router,
            "POST",
            &format!("/api/v1/workspaces/{alice_slug}/resource-sync-sources/{src_id}/sync"),
            agent_identity::ADMIN_SESSION_TOKEN,
            json!({
                "auth": {
                    "mode": "bearer_token",
                    "token": "jms-personal-bearer-tok"
                }
            }),
        )
        .await,
    )
    .await;
    assert_eq!(bearer_st, 200);
    assert_eq!(bearer_res["unchanged_count"], 1);

    // 6. `sync` with `access_key` HMAC-SHA256 signature verification!
    let before_signed = jms_state.signed_requests_verified.load(Ordering::SeqCst);
    let (ak_sync_st, ak_sync_res) = json_body(
        local_req(
            &harness.router,
            "POST",
            &format!("/api/v1/workspaces/{alice_slug}/resource-sync-sources/{src_id}/sync"),
            agent_identity::ADMIN_SESSION_TOKEN,
            json!({ "auth": { "mode": "access_key" } }),
        )
        .await,
    )
    .await;
    assert_eq!(ak_sync_st, 200);
    assert_eq!(ak_sync_res["unchanged_count"], 1);
    assert!(jms_state.signed_requests_verified.load(Ordering::SeqCst) > before_signed);
}

// ============================================================================
// Test 4: 8-level folder tree, preserving local enabled + Shared Space + manual_override=1,
// MCP extra_paths query, vanished target live SSH tunnel revocation within milliseconds,
// no silent re-enable on restore, and 409 blocking manual enable while unavailable
// ============================================================================

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn folder_tree_preservation_extra_paths_mcp_query_and_vanished_target_live_ssh_revocation() {
    let koko = spawn_mock_koko("koko-pw", false).await;
    let harness = start_gateway().await;
    let alice = agent_identity::seed_local_admin(&harness.store).await;
    let alice_slug = format!("ws-{}", alice.id);
    let alice_ws = harness
        .store
        .get_workspace_by_slug(&alice_slug)
        .await
        .unwrap();

    // Seed Shared Space `team-sync-4` and Bob (`Editor`).
    let team = Workspace {
        id: WorkspaceId::new(),
        slug: "team-sync-4".into(),
        display_name: "Team Sync 4".into(),
        created_at: OffsetDateTime::now_utc(),
    };
    harness
        .store
        .create_user_workspace(&team, alice.id)
        .await
        .unwrap();
    let js = harness
        .store
        .workspace_join_settings(team.id, alice.id)
        .await
        .unwrap();
    harness
        .store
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
    harness
        .store
        .rotate_workspace_invite_code(team.id, alice.id, "abababab12121212")
        .await
        .unwrap();
    let (bob, _) = harness
        .store
        .register_with_join_code("abababab12121212", "bob", "Bob", "$argon2id$fixture")
        .await
        .unwrap();
    let now_ts = OffsetDateTime::now_utc().unix_timestamp();
    harness
        .store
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

    let default_org = "00000000-0000-0000-0000-000000000002";
    let node_deep = "22222222-2222-2222-2222-222222222201";
    let node_extra = "22222222-2222-2222-2222-222222222202";
    let node_b_v1 = "22222222-2222-2222-2222-222222222203";
    let node_b_v2 = "22222222-2222-2222-2222-222222222204";
    let asset_a = "550e8400-e29b-41d4-a716-446655440010";
    let asset_b = "550e8400-e29b-41d4-a716-446655440020";

    let jms_state = MockJumpServerState::new(
        "alice",
        "81ffe42f-3485-433b-a799-ad66133b0a20",
        "hmac-secret-4",
    );
    {
        let mut g = jms_state.data.lock().unwrap();
        // 8 raw segments + `root_group_name = "JMS"` = 9 segments -> capped at 8 levels!
        // Also includes `/` inside individual node value `"Core/GW"` via `key` hierarchy!
        g.nodes_by_org.insert(
            default_org.into(),
            vec![
                json!({"id": "n1", "key": "1", "value": "A1"}),
                json!({"id": "n2", "key": "1:0", "value": "A2"}),
                json!({"id": "n3", "key": "1:0:0", "value": "Core/GW"}),
                json!({"id": "n4", "key": "1:0:0:0", "value": "A4"}),
                json!({"id": "n5", "key": "1:0:0:0:0", "value": "A5"}),
                json!({"id": "n6", "key": "1:0:0:0:0:0", "value": "A6"}),
                json!({"id": "n7", "key": "1:0:0:0:0:0:0", "value": "A7"}),
                json!({"id": node_deep, "key": "1:0:0:0:0:0:0:0", "value": "A8"}),
                json!({"id": node_extra, "full_value": "/ZZZ-Extra/extra-tag-dr"}),
                json!({"id": node_b_v1, "full_value": "/Orders/Primary"}),
                json!({"id": node_b_v2, "full_value": "/Orders/Migrated"}),
            ],
        );
        g.assets_by_org.insert(
            default_org.into(),
            vec![
                json!({
                    "id": asset_a,
                    "name": "order-db",
                    "address": "10.1.1.1",
                    "is_active": true,
                    "nodes": [node_deep, node_extra],
                    "permed_protocols": [{"name": "ssh", "port": 22}],
                    "permed_accounts": [
                        jms_account("root"),
                        {"alias": "@INPUT", "username": "@INPUT", "has_username": false, "has_secret": false},
                        {"alias": "@ANON", "username": "@ANON", "has_username": false, "has_secret": false},
                        {"alias": "@USER", "username": "@USER", "has_username": true, "has_secret": false}
                    ]
                }),
                json!({
                    "id": asset_b,
                    "name": "payment-worker",
                    "address": "10.1.1.2",
                    "is_active": true,
                    "nodes": [node_b_v1],
                    "permed_protocols": [{"name": "ssh", "port": 22}],
                    "permed_accounts": [jms_account("deploy")]
                }),
            ],
        );
    }
    let jms_port = spawn_mock_jumpserver(jms_state.clone()).await;

    let (_, pw_cred) = json_body(
        local_req(
            &harness.router,
            "POST",
            &format!("/api/v1/workspaces/{alice_slug}/credentials"),
            agent_identity::ADMIN_SESSION_TOKEN,
            json!({"name": "ssh-pw", "kind": "password", "data": {"password": "koko-pw"}}),
        )
        .await,
    )
    .await;
    let (_, ak_cred) = json_body(
        local_req(
            &harness.router,
            "POST",
            &format!("/api/v1/workspaces/{alice_slug}/credentials"),
            agent_identity::ADMIN_SESSION_TOKEN,
            json!({
                "name": "jms-ak-4",
                "kind": "access_key",
                "data": {
                    "access_key_id": "81ffe42f-3485-433b-a799-ad66133b0a20",
                    "secret_access_key": "hmac-secret-4"
                }
            }),
        )
        .await,
    )
    .await;

    let (_, src) = json_body(
        local_req(
            &harness.router,
            "POST",
            &format!("/api/v1/workspaces/{alice_slug}/resource-sync-sources"),
            agent_identity::ADMIN_SESSION_TOKEN,
            json!({
                "name": "Prod Bastion",
                "provider_kind": "jumpserver",
                "api_base_url": format!("http://127.0.0.1:{jms_port}"),
                "allow_insecure_http": true,
                "confirm_insecure_http_risk": true,
                "gateway_host": "127.0.0.1",
                "gateway_port": koko.port,
                "ssh_credential_id": pw_cred["id"],
                "access_key_credential_id": ak_cred["id"],
                "root_group_name": "JMS"
            }),
        )
        .await,
    )
    .await;
    let src_id = src["id"].as_str().unwrap();

    // Run initial sync!
    let (sync1_st, sync1) = json_body(
        local_req(
            &harness.router,
            "POST",
            &format!("/api/v1/workspaces/{alice_slug}/resource-sync-sources/{src_id}/sync"),
            agent_identity::ADMIN_SESSION_TOKEN,
            json!({}),
        )
        .await,
    )
    .await;
    assert_eq!(sync1_st, 200, "sync1 failed: {sync1}");
    assert_eq!(sync1["created_count"], 2);
    assert_eq!(sync1["skipped_count"], 3); // @INPUT, @ANON, @USER skipped!

    let (_, apps1) = json_body(
        local_req(
            &harness.router,
            "GET",
            &format!("/api/v1/workspaces/{alice_slug}/applications"),
            agent_identity::ADMIN_SESSION_TOKEN,
            Value::Null,
        )
        .await,
    )
    .await;
    let arr1 = apps1.as_array().unwrap();
    let app_a = arr1
        .iter()
        .find(|a| a["name"] == "order-db (root)")
        .unwrap();
    let app_b = arr1
        .iter()
        .find(|a| a["name"] == "payment-worker (deploy)")
        .unwrap();
    assert_eq!(app_a["group_path"], "JMS/A1/A2/Core·GW/A4/A5/A6/A7 - A8");
    assert_eq!(app_b["group_path"], "JMS/Orders/Primary");
    assert_eq!(app_a["policy"]["enabled"], false);
    assert_eq!(app_b["policy"]["enabled"], false);

    let app_a_id: ConnectorId = app_a["id"].as_str().unwrap().parse().unwrap();
    let app_b_id: ConnectorId = app_b["id"].as_str().unwrap().parse().unwrap();

    // Enable both apps, share `app_a` into `team-sync-4`, and manually move `app_a` to a custom folder!
    for id in [app_a_id, app_b_id] {
        let r = local_req(
            &harness.router,
            "PUT",
            &format!("/api/v1/workspaces/{alice_slug}/applications/{id}/policy"),
            agent_identity::ADMIN_SESSION_TOKEN,
            json!({"enabled": true, "max_duration_seconds": 300}),
        )
        .await;
        assert_eq!(r.status().as_u16(), 204);
    }

    let (share_st, _) = json_body(
        local_req(
            &harness.router,
            "POST",
            &format!("/api/v1/workspaces/team-sync-4/applications/{app_a_id}/shares"),
            agent_identity::ADMIN_SESSION_TOKEN,
            json!({}),
        )
        .await,
    )
    .await;
    assert_eq!(share_st, 201);

    // Verify Shared Space listing & detail NEVER leak `sync_source_id`, `sync_source_name`, or `sync_provider_kind`!
    let (_, shared_list) = json_body(
        local_req(
            &harness.router,
            "GET",
            "/api/v1/workspaces/team-sync-4/applications",
            BOB_SESSION_TOKEN,
            Value::Null,
        )
        .await,
    )
    .await;
    let shared_entry = &shared_list.as_array().unwrap()[0];
    assert!(shared_entry.get("sync_source_id").is_none());
    assert!(shared_entry.get("sync_source_name").is_none());
    assert!(shared_entry.get("sync_provider_kind").is_none());

    let (_, shared_detail) = json_body(
        local_req(
            &harness.router,
            "GET",
            &format!("/api/v1/workspaces/team-sync-4/applications/{app_a_id}"),
            BOB_SESSION_TOKEN,
            Value::Null,
        )
        .await,
    )
    .await;
    assert!(shared_detail.get("sync_source_id").is_none());

    // Verify MCP `applications.list(query="extra-tag-dr")` matches `app_a` in Alice's personal scope
    // via `extra_paths_json`, while Bob's personal scope (accessing `app_a` via Shared Space) does NOT!
    let (alice_sk, alice_jwk, alice_dpop) =
        enroll_local_user_device(&harness.router, &harness.store, &alice_ws, alice.id).await;
    let alice_mcp = call_mcp_applications_list(
        &harness.router,
        &alice_sk,
        &alice_jwk,
        &alice_dpop,
        json!({"query": "extra-tag-dr"}),
    )
    .await;
    assert_eq!(alice_mcp["applications"].as_array().unwrap().len(), 1);
    assert_eq!(alice_mcp["applications"][0]["id"], app_a_id.to_string());

    let bob_ws = harness
        .store
        .get_workspace_by_slug(&format!("ws-{}", bob.id))
        .await
        .unwrap();
    let (bob_sk, bob_jwk, bob_dpop) =
        enroll_local_user_device(&harness.router, &harness.store, &bob_ws, bob.id).await;
    let bob_mcp = call_mcp_applications_list(
        &harness.router,
        &bob_sk,
        &bob_jwk,
        &bob_dpop,
        json!({"query": "extra-tag-dr"}),
    )
    .await;
    assert_eq!(bob_mcp["applications"].as_array().unwrap().len(), 0);

    // Manually move `app_a` into a custom folder `"MyPinned"` (`manual_override = 1`).
    let (_, custom_grp) = json_body(
        local_req(
            &harness.router,
            "POST",
            &format!("/api/v1/workspaces/{alice_slug}/application-groups"),
            agent_identity::ADMIN_SESSION_TOKEN,
            json!({"name": "MyPinned"}),
        )
        .await,
    )
    .await;
    let custom_gid = custom_grp["id"].as_str().unwrap().to_owned();
    let move_r = local_req(
        &harness.router,
        "PUT",
        &format!("/api/v1/workspaces/{alice_slug}/applications/{app_a_id}/group"),
        agent_identity::ADMIN_SESSION_TOKEN,
        json!({"group_id": custom_gid}),
    )
    .await;
    assert_eq!(move_r.status().as_u16(), 204);

    // Update upstream node assignment: move BOTH `asset_a` and `asset_b` to `node_b_v2` (`/Orders/Migrated`),
    // then re-sync: `app_a` MUST stay in `"MyPinned"` (`manual_override = 1`), keep `enabled = true`,
    // and keep its Shared Space share; `app_b` (`manual_override = 0`) MUST move to `"JMS/Orders/Migrated"`!
    {
        let mut g = jms_state.data.lock().unwrap();
        let list = g.assets_by_org.get_mut(default_org).unwrap();
        list[0]["nodes"] = json!([node_b_v2]);
        list[1]["nodes"] = json!([node_b_v2]);
    }
    let (sync2_st, _) = json_body(
        local_req(
            &harness.router,
            "POST",
            &format!("/api/v1/workspaces/{alice_slug}/resource-sync-sources/{src_id}/sync"),
            agent_identity::ADMIN_SESSION_TOKEN,
            json!({}),
        )
        .await,
    )
    .await;
    assert_eq!(sync2_st, 200);

    let (_, apps2) = json_body(
        local_req(
            &harness.router,
            "GET",
            &format!("/api/v1/workspaces/{alice_slug}/applications"),
            agent_identity::ADMIN_SESSION_TOKEN,
            Value::Null,
        )
        .await,
    )
    .await;
    let arr2 = apps2.as_array().unwrap();
    let app_a2 = arr2
        .iter()
        .find(|a| a["id"] == app_a_id.to_string())
        .unwrap();
    let app_b2 = arr2
        .iter()
        .find(|a| a["id"] == app_b_id.to_string())
        .unwrap();
    assert_eq!(app_a2["group_path"], "MyPinned");
    assert_eq!(app_a2["policy"]["enabled"], true);
    assert_eq!(app_b2["group_path"], "JMS/Orders/Migrated");
    assert_eq!(app_b2["policy"]["enabled"], true);
    assert_eq!(
        harness
            .store
            .list_application_shares(app_a_id)
            .await
            .unwrap()
            .len(),
        1
    );
    let migrated_group_id = app_b2["group_id"].as_str().unwrap().to_owned();

    // Open a LIVE interactive SSH shell session to `app_b`!
    let live_handle = connect_gateway_ssh_handle(
        harness.addr,
        app_b_id,
        None,
        &alice_sk,
        &alice_jwk,
        &alice_dpop,
    )
    .await;
    let mut live_ch = live_handle.channel_open_session().await.unwrap();
    live_ch.request_shell(true).await.unwrap();
    let first_msg = tokio::time::timeout(Duration::from_secs(2), live_ch.wait())
        .await
        .unwrap();
    assert!(first_msg.is_some(), "expected live shell banner");

    // Remove `asset_b` from upstream JumpServer snapshot and sync!
    let saved_asset_b = {
        let mut g = jms_state.data.lock().unwrap();
        let list = g.assets_by_org.get_mut(default_org).unwrap();
        list.pop().unwrap()
    };
    let revoke_started = Instant::now();
    let (sync3_st, sync3) = json_body(
        local_req(
            &harness.router,
            "POST",
            &format!("/api/v1/workspaces/{alice_slug}/resource-sync-sources/{src_id}/sync"),
            agent_identity::ADMIN_SESSION_TOKEN,
            json!({}),
        )
        .await,
    )
    .await;
    assert_eq!(sync3_st, 200);
    assert_eq!(sync3["deactivated_count"], 1);
    assert_eq!(sync3["source"]["unavailable_application_count"], 1);

    // Live SSH channel MUST terminate within milliseconds!
    tokio::time::timeout(Duration::from_millis(750), async {
        while live_ch.wait().await.is_some() {}
    })
    .await
    .expect("live SSH tunnel on vanished asset must revoke within milliseconds");
    assert!(revoke_started.elapsed() < Duration::from_secs(1));

    // Verify `app_b` has `upstream_unavailable == true`, `enabled == false`,
    // rejects manual `PUT /policy` (`enabled: true`) with 409 CONFLICT,
    // and is skipped by folder bulk-enable `POST /application-groups/{gid}/policy`!
    let (re_enable_st, re_enable_err) = json_body(
        local_req(
            &harness.router,
            "PUT",
            &format!("/api/v1/workspaces/{alice_slug}/applications/{app_b_id}/policy"),
            agent_identity::ADMIN_SESSION_TOKEN,
            json!({"enabled": true, "max_duration_seconds": 300}),
        )
        .await,
    )
    .await;
    assert_eq!(re_enable_st, 409);
    assert_eq!(
        re_enable_err["error"]["message"],
        "This synced target is currently unavailable upstream; re-sync after upstream access is restored"
    );

    let (bulk_st, bulk_res) = json_body(
        local_req(
            &harness.router,
            "POST",
            &format!(
                "/api/v1/workspaces/{alice_slug}/application-groups/{migrated_group_id}/policy"
            ),
            agent_identity::ADMIN_SESSION_TOKEN,
            json!({"enabled": true}),
        )
        .await,
    )
    .await;
    assert_eq!(bulk_st, 200);
    assert_eq!(bulk_res["updated_count"], 0);

    // Restore `asset_b` upstream and re-sync: clears `upstream_unavailable` WITHOUT silent re-enable!
    {
        let mut g = jms_state.data.lock().unwrap();
        g.assets_by_org
            .get_mut(default_org)
            .unwrap()
            .push(saved_asset_b);
    }
    let (sync4_st, sync4) = json_body(
        local_req(
            &harness.router,
            "POST",
            &format!("/api/v1/workspaces/{alice_slug}/resource-sync-sources/{src_id}/sync"),
            agent_identity::ADMIN_SESSION_TOKEN,
            json!({}),
        )
        .await,
    )
    .await;
    assert_eq!(sync4_st, 200);
    assert_eq!(sync4["restored_count"], 1);
    assert_eq!(sync4["source"]["unavailable_application_count"], 0);

    let (_, app_b_detail) = json_body(
        local_req(
            &harness.router,
            "GET",
            &format!("/api/v1/workspaces/{alice_slug}/applications/{app_b_id}"),
            agent_identity::ADMIN_SESSION_TOKEN,
            Value::Null,
        )
        .await,
    )
    .await;
    assert_eq!(app_b_detail["policy"]["enabled"], false);
    assert!(app_b_detail.get("upstream_unavailable").is_none());

    // Now manual re-enable succeeds (204)!
    let manual_ok = local_req(
        &harness.router,
        "PUT",
        &format!("/api/v1/workspaces/{alice_slug}/applications/{app_b_id}/policy"),
        agent_identity::ADMIN_SESSION_TOKEN,
        json!({"enabled": true, "max_duration_seconds": 300}),
    )
    .await;
    assert_eq!(manual_ok.status().as_u16(), 204);
}

// ============================================================================
// Test 5: Scheduled sync 300s lease mutual exclusion, stale-lease rejection,
// mid-pagination atomic rollback, auto-pause (credential disable / config change / 401),
// and `DELETE ?mode=detach` vs `DELETE ?mode=delete_applications`
// ============================================================================

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn scheduled_sync_lease_exclusivity_auto_pause_atomic_rollback_and_delete_modes() {
    let koko = spawn_mock_koko("pw", false).await;
    let harness = start_gateway().await;
    let alice = agent_identity::seed_local_admin(&harness.store).await;
    let alice_slug = format!("ws-{}", alice.id);
    let alice_ws = harness
        .store
        .get_workspace_by_slug(&alice_slug)
        .await
        .unwrap();

    let default_org = "00000000-0000-0000-0000-000000000002";
    let jms_state = MockJumpServerState::new(
        "alice",
        "81ffe42f-3485-433b-a799-ad66133b0a20",
        "sched-hmac-secret",
    );
    {
        let mut g = jms_state.data.lock().unwrap();
        g.assets_by_org.insert(
            default_org.into(),
            vec![json!({
                "id": "550e8400-e29b-41d4-a716-446655440099",
                "name": "sched-host-01",
                "address": "10.9.9.1",
                "is_active": true,
                "permed_protocols": [{"name": "ssh", "port": 22}],
                "permed_accounts": [jms_account("root")]
            })],
        );
    }
    let jms_port = spawn_mock_jumpserver(jms_state.clone()).await;

    let (_, pw_cred) = json_body(
        local_req(
            &harness.router,
            "POST",
            &format!("/api/v1/workspaces/{alice_slug}/credentials"),
            agent_identity::ADMIN_SESSION_TOKEN,
            json!({"name": "ssh-pw", "kind": "password", "data": {"password": "pw"}}),
        )
        .await,
    )
    .await;
    let (_, ak_cred) = json_body(
        local_req(
            &harness.router,
            "POST",
            &format!("/api/v1/workspaces/{alice_slug}/credentials"),
            agent_identity::ADMIN_SESSION_TOKEN,
            json!({
                "name": "sched-ak",
                "kind": "access_key",
                "data": {
                    "access_key_id": "81ffe42f-3485-433b-a799-ad66133b0a20",
                    "secret_access_key": "sched-hmac-secret"
                }
            }),
        )
        .await,
    )
    .await;
    let ak_id = ak_cred["id"].as_str().unwrap().to_owned();

    // Reject invalid schedule config (out-of-range interval or missing access_key).
    let (bad_sched_st, _) = json_body(
        local_req(
            &harness.router,
            "POST",
            &format!("/api/v1/workspaces/{alice_slug}/resource-sync-sources"),
            agent_identity::ADMIN_SESSION_TOKEN,
            json!({
                "name": "bad-schedule",
                "provider_kind": "jumpserver",
                "api_base_url": format!("http://127.0.0.1:{jms_port}"),
                "allow_insecure_http": true,
                "confirm_insecure_http_risk": true,
                "gateway_host": "127.0.0.1",
                "gateway_port": koko.port,
                "ssh_credential_id": pw_cred["id"],
                "access_key_credential_id": ak_id,
                "schedule_enabled": true,
                "schedule_interval_minutes": 2
            }),
        )
        .await,
    )
    .await;
    assert_eq!(bad_sched_st, 400);

    // Create scheduled sync source (`schedule_interval_minutes = 5`).
    let (st_src, src) = json_body(
        local_req(
            &harness.router,
            "POST",
            &format!("/api/v1/workspaces/{alice_slug}/resource-sync-sources"),
            agent_identity::ADMIN_SESSION_TOKEN,
            json!({
                "name": "Scheduled JumpServer",
                "provider_kind": "jumpserver",
                "api_base_url": format!("http://127.0.0.1:{jms_port}"),
                "allow_insecure_http": true,
                "confirm_insecure_http_risk": true,
                "gateway_host": "127.0.0.1",
                "gateway_port": koko.port,
                "ssh_credential_id": pw_cred["id"],
                "access_key_credential_id": ak_id,
                "schedule_enabled": true,
                "schedule_interval_minutes": 5
            }),
        )
        .await,
    )
    .await;
    assert_eq!(st_src, 201);
    assert_eq!(src["schedule_enabled"], true);
    assert!(src["next_run_at"].as_str().is_some());
    let src_id: ResourceSyncSourceId = src["id"].as_str().unwrap().parse().unwrap();

    // 1. 300s Lease mutual exclusion + stale lease rejection:
    let now_epoch = OffsetDateTime::now_utc().unix_timestamp();
    let (_, held_lease) = harness
        .store
        .acquire_resource_sync_lease(alice_ws.id, src_id, now_epoch, 300)
        .await
        .unwrap();

    // While lease is held, `GET` reports `sync_in_progress == true`, manual `POST /sync`
    // rejects with `409 sync_in_progress`, and `run_due_resource_syncs_once` skips it!
    let (_, in_prog) = json_body(
        local_req(
            &harness.router,
            "GET",
            &format!("/api/v1/workspaces/{alice_slug}/resource-sync-sources/{src_id}"),
            agent_identity::ADMIN_SESSION_TOKEN,
            Value::Null,
        )
        .await,
    )
    .await;
    assert_eq!(in_prog["sync_in_progress"], true);

    let (busy_st, busy_err) = json_body(
        local_req(
            &harness.router,
            "POST",
            &format!("/api/v1/workspaces/{alice_slug}/resource-sync-sources/{src_id}/sync"),
            agent_identity::ADMIN_SESSION_TOKEN,
            json!({}),
        )
        .await,
    )
    .await;
    assert_eq!(busy_st, 409);
    assert_eq!(busy_err["error"]["details"]["reason"], "sync_in_progress");
    assert_eq!(run_due_resource_syncs_once(&harness.state).await, 0);

    // A stale lease token cannot commit results!
    let stale_err = harness
        .store
        .commit_resource_sync_snapshot(CommitResourceSyncInput {
            workspace_id: alice_ws.id,
            source_id: src_id,
            lease_token: "stale-wrong-lease-token",
            organization_id: None,
            organization_name: None,
            save_organization: false,
            folders: &[],
            folder_mappings: None,
            preview: false,
            candidates: &[SyncedApplicationCandidate {
                node_ids: vec![],
                external_id: "fake:root".into(),
                display_name: "fake".into(),
                target_host: None,
                target_port: None,
                ssh_user: "alice#root#fake".into(),
                primary_folder_segments: vec![],
                extra_paths: vec![],
                description: None,
                metadata: json!({}),
            }],
            skipped_count: 0,
            now_epoch,
            audit: None,
        })
        .await
        .unwrap_err();
    assert_eq!(stale_err.code, ErrorCode::Conflict);

    harness
        .store
        .release_resource_sync_lease(alice_ws.id, src_id, &held_lease)
        .await
        .unwrap();

    // 2. Make scheduled sync due (`next_run_at = now - 10`) and run background scheduler pass!
    // Trigger initial manual sync first, or wind back `next_run_at` via fail/reschedule:
    // Actually let's run manual sync to create `sched-host-01 (root)`, then test mid-pagination & due runs!
    let (manual_st, _) = json_body(
        local_req(
            &harness.router,
            "POST",
            &format!("/api/v1/workspaces/{alice_slug}/resource-sync-sources/{src_id}/sync"),
            agent_identity::ADMIN_SESSION_TOKEN,
            json!({}),
        )
        .await,
    )
    .await;
    assert_eq!(manual_st, 200);

    // Simulate due time by claiming & failing with `now_epoch - 400` so `next_run_at` is in the past:
    let past = OffsetDateTime::now_utc().unix_timestamp() - 400;
    let (_, tmp_lease) = harness
        .store
        .acquire_resource_sync_lease(alice_ws.id, src_id, past, 300)
        .await
        .unwrap();
    harness
        .store
        .fail_resource_sync_lease(
            alice_ws.id,
            src_id,
            &tmp_lease,
            "upstream_unreachable",
            "simulated prior transient error",
            false,
            true,
            past,
        )
        .await
        .unwrap();

    // Run due scheduled sync once -> succeeds, clears `last_error_code`, advances `next_run_at`!
    assert_eq!(run_due_resource_syncs_once(&harness.state).await, 1);
    let (_, after_sched) = json_body(
        local_req(
            &harness.router,
            "GET",
            &format!("/api/v1/workspaces/{alice_slug}/resource-sync-sources/{src_id}"),
            agent_identity::ADMIN_SESSION_TOKEN,
            Value::Null,
        )
        .await,
    )
    .await;
    assert_eq!(after_sched["schedule_enabled"], true);
    assert!(after_sched["last_error_code"].is_null());
    assert_eq!(after_sched["synced_application_count"], 1);

    // 3. Mid-pagination failure (page 2 returns HTTP 500) -> atomic rollback, zero partial app changes,
    // keeps `schedule_enabled == true` with `last_error_code == "upstream_unreachable"`!
    jms_state
        .fail_second_asset_page
        .store(true, Ordering::SeqCst);
    let (_, tmp_lease2) = harness
        .store
        .acquire_resource_sync_lease(alice_ws.id, src_id, past, 300)
        .await
        .unwrap();
    harness
        .store
        .fail_resource_sync_lease(
            alice_ws.id,
            src_id,
            &tmp_lease2,
            "upstream_unreachable",
            "wind clock",
            false,
            true,
            past,
        )
        .await
        .unwrap();
    assert_eq!(run_due_resource_syncs_once(&harness.state).await, 1);
    jms_state
        .fail_second_asset_page
        .store(false, Ordering::SeqCst);

    let (_, after_mid_fail) = json_body(
        local_req(
            &harness.router,
            "GET",
            &format!("/api/v1/workspaces/{alice_slug}/resource-sync-sources/{src_id}"),
            agent_identity::ADMIN_SESSION_TOKEN,
            Value::Null,
        )
        .await,
    )
    .await;
    assert_eq!(after_mid_fail["schedule_enabled"], true);
    assert_eq!(after_mid_fail["last_error_code"], "upstream_unreachable");
    assert_eq!(after_mid_fail["synced_application_count"], 1);
    assert_eq!(after_mid_fail["unavailable_application_count"], 0);

    // 4a. Auto-pause when bound `access_key` credential is disabled!
    let dis_resp = local_req(
        &harness.router,
        "POST",
        &format!("/api/v1/workspaces/{alice_slug}/credentials/{ak_id}/disable"),
        agent_identity::ADMIN_SESSION_TOKEN,
        json!({}),
    )
    .await;
    assert_eq!(dis_resp.status().as_u16(), 200);

    let (_, paused_cred) = json_body(
        local_req(
            &harness.router,
            "GET",
            &format!("/api/v1/workspaces/{alice_slug}/resource-sync-sources/{src_id}"),
            agent_identity::ADMIN_SESSION_TOKEN,
            Value::Null,
        )
        .await,
    )
    .await;
    assert_eq!(paused_cred["schedule_enabled"], false);
    assert!(paused_cred["next_run_at"].is_null());
    assert_eq!(paused_cred["last_error_code"], "credential_disabled");

    // Re-enable credential and resume schedule via PATCH.
    let en_resp = local_req(
        &harness.router,
        "POST",
        &format!("/api/v1/workspaces/{alice_slug}/credentials/{ak_id}/enable"),
        agent_identity::ADMIN_SESSION_TOKEN,
        json!({}),
    )
    .await;
    assert_eq!(en_resp.status().as_u16(), 200);
    let (resumed_st, resumed) = json_body(
        local_req(
            &harness.router,
            "PATCH",
            &format!("/api/v1/workspaces/{alice_slug}/resource-sync-sources/{src_id}"),
            agent_identity::ADMIN_SESSION_TOKEN,
            json!({"schedule_enabled": true}),
        )
        .await,
    )
    .await;
    assert_eq!(resumed_st, 200);
    assert_eq!(resumed["schedule_enabled"], true);
    assert!(resumed["last_error_code"].is_null());

    // 4b. Auto-pause on connection config change (`PATCH` changing `organization_id` to a new org)!
    let (cfg_chg_st, cfg_chg) = json_body(
        local_req(
            &harness.router,
            "PATCH",
            &format!("/api/v1/workspaces/{alice_slug}/resource-sync-sources/{src_id}"),
            agent_identity::ADMIN_SESSION_TOKEN,
            json!({"organization_id": "00000000-0000-0000-0000-000000000077"}),
        )
        .await,
    )
    .await;
    assert_eq!(cfg_chg_st, 200);
    assert_eq!(cfg_chg["schedule_enabled"], false);
    assert!(cfg_chg["next_run_at"].is_null());
    assert_eq!(cfg_chg["last_error_code"], "config_changed");

    // Restore org and resume schedule, then test 4c: auto-pause on upstream 401 `auth_failed` during scheduled run!
    let _ = local_req(
        &harness.router,
        "PATCH",
        &format!("/api/v1/workspaces/{alice_slug}/resource-sync-sources/{src_id}"),
        agent_identity::ADMIN_SESSION_TOKEN,
        json!({"organization_id": default_org, "schedule_enabled": true}),
    )
    .await;
    let (_, tmp_lease3) = harness
        .store
        .acquire_resource_sync_lease(alice_ws.id, src_id, past, 300)
        .await
        .unwrap();
    harness
        .store
        .fail_resource_sync_lease(
            alice_ws.id,
            src_id,
            &tmp_lease3,
            "upstream_unreachable",
            "wind clock",
            false,
            true,
            past,
        )
        .await
        .unwrap();

    jms_state.force_unauthorized.store(true, Ordering::SeqCst);
    assert_eq!(run_due_resource_syncs_once(&harness.state).await, 1);
    jms_state.force_unauthorized.store(false, Ordering::SeqCst);

    let (_, paused_401) = json_body(
        local_req(
            &harness.router,
            "GET",
            &format!("/api/v1/workspaces/{alice_slug}/resource-sync-sources/{src_id}"),
            agent_identity::ADMIN_SESSION_TOKEN,
            Value::Null,
        )
        .await,
    )
    .await;
    assert_eq!(paused_401["schedule_enabled"], false);
    assert!(paused_401["next_run_at"].is_null());
    assert_eq!(paused_401["last_error_code"], "auth_failed");

    // 5a. `DELETE ?mode=detach` preserves synced applications as standalone `ssh-tunnel` apps!
    let detach_resp = local_req(
        &harness.router,
        "DELETE",
        &format!("/api/v1/workspaces/{alice_slug}/resource-sync-sources/{src_id}?mode=detach"),
        agent_identity::ADMIN_SESSION_TOKEN,
        Value::Null,
    )
    .await;
    assert_eq!(detach_resp.status().as_u16(), 204);

    let (_, apps_after_detach) = json_body(
        local_req(
            &harness.router,
            "GET",
            &format!("/api/v1/workspaces/{alice_slug}/applications"),
            agent_identity::ADMIN_SESSION_TOKEN,
            Value::Null,
        )
        .await,
    )
    .await;
    let detached_arr = apps_after_detach.as_array().unwrap();
    assert_eq!(detached_arr.len(), 1);
    assert!(detached_arr[0].get("sync_source_id").is_none());

    // 5b. Create a second source, sync a new asset, and `DELETE ?mode=delete_applications`!
    {
        let mut g = jms_state.data.lock().unwrap();
        g.assets_by_org.insert(
            default_org.into(),
            vec![json!({
                "id": "550e8400-e29b-41d4-a716-4466554400aa",
                "name": "ephemeral-host-02",
                "address": "10.9.9.2",
                "is_active": true,
                "permed_protocols": [{"name": "ssh", "port": 22}],
                "permed_accounts": [jms_account("ubuntu")]
            })],
        );
    }
    let (_, src2) = json_body(
        local_req(
            &harness.router,
            "POST",
            &format!("/api/v1/workspaces/{alice_slug}/resource-sync-sources"),
            agent_identity::ADMIN_SESSION_TOKEN,
            json!({
                "name": "Disposable JumpServer",
                "provider_kind": "jumpserver",
                "api_base_url": format!("http://127.0.0.1:{jms_port}"),
                "allow_insecure_http": true,
                "confirm_insecure_http_risk": true,
                "gateway_host": "127.0.0.1",
                "gateway_port": koko.port,
                "ssh_credential_id": pw_cred["id"],
                "access_key_credential_id": ak_id
            }),
        )
        .await,
    )
    .await;
    let src2_id = src2["id"].as_str().unwrap();
    let (s2_st, _) = json_body(
        local_req(
            &harness.router,
            "POST",
            &format!("/api/v1/workspaces/{alice_slug}/resource-sync-sources/{src2_id}/sync"),
            agent_identity::ADMIN_SESSION_TOKEN,
            json!({}),
        )
        .await,
    )
    .await;
    assert_eq!(s2_st, 200);

    let (_, apps_before_cascade) = json_body(
        local_req(
            &harness.router,
            "GET",
            &format!("/api/v1/workspaces/{alice_slug}/applications"),
            agent_identity::ADMIN_SESSION_TOKEN,
            Value::Null,
        )
        .await,
    )
    .await;
    assert_eq!(apps_before_cascade.as_array().unwrap().len(), 2);

    let del_apps_resp = local_req(
        &harness.router,
        "DELETE",
        &format!(
            "/api/v1/workspaces/{alice_slug}/resource-sync-sources/{src2_id}?mode=delete_applications"
        ),
        agent_identity::ADMIN_SESSION_TOKEN,
        Value::Null,
    )
    .await;
    assert_eq!(del_apps_resp.status().as_u16(), 204);

    let (_, apps_after_cascade) = json_body(
        local_req(
            &harness.router,
            "GET",
            &format!("/api/v1/workspaces/{alice_slug}/applications"),
            agent_identity::ADMIN_SESSION_TOKEN,
            Value::Null,
        )
        .await,
    )
    .await;
    let surviving = apps_after_cascade.as_array().unwrap();
    assert_eq!(surviving.len(), 1);
    assert_eq!(surviving[0]["name"], "sched-host-01 (root)");
}

// ============================================================================
// Test 6: OIDC ownerless compatibility (`owner_user_id == None`), display-name
// collision disambiguation, and `org_forbidden` scheduled auto-pause
// ============================================================================

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn oidc_ownerless_compatibility_name_disambiguation_and_org_forbidden_auto_pause() {
    let harness = start_gateway().await;
    let ws = Workspace {
        id: WorkspaceId::new(),
        slug: "oidc-prod".into(),
        display_name: "OIDC Prod".into(),
        created_at: OffsetDateTime::now_utc(),
    };
    harness.store.create_workspace(&ws).await.unwrap();

    let now_dt = OffsetDateTime::now_utc();
    let now_epoch = now_dt.unix_timestamp();
    let ssh_cred_id = CredentialId::new();
    harness
        .store
        .create_credential(
            &Credential {
                id: ssh_cred_id,
                workspace_id: ws.id,
                name: "oidc-ssh".into(),
                kind: CredentialKind::Password,
                enabled: true,
                description: None,
                created_by: "user:oidc-sub-001".into(),
                created_at: now_dt,
                updated_at: now_dt,
            },
            &CredentialData::Password {
                username: None,
                password: "pw".into(),
            },
        )
        .await
        .unwrap();

    let ak_cred_id = CredentialId::new();
    harness
        .store
        .create_credential(
            &Credential {
                id: ak_cred_id,
                workspace_id: ws.id,
                name: "oidc-ak".into(),
                kind: CredentialKind::AccessKey,
                enabled: true,
                description: None,
                created_by: "user:oidc-sub-001".into(),
                created_at: now_dt,
                updated_at: now_dt,
            },
            &CredentialData::AccessKey {
                access_key_id: "81ffe42f-3485-433b-a799-ad66133b0a20".into(),
                secret_access_key: "oidc-hmac-secret".into(),
                session_token: None,
            },
        )
        .await
        .unwrap();

    let org_1 = "00000000-0000-0000-0000-000000000002";
    let jms_state = MockJumpServerState::new(
        "oidc_ops",
        "81ffe42f-3485-433b-a799-ad66133b0a20",
        "oidc-hmac-secret",
    );
    {
        let mut g = jms_state.data.lock().unwrap();
        // Two distinct assets sharing the exact same name `"web-01"` and account `"root"`.
        g.assets_by_org.insert(
            org_1.into(),
            vec![
                json!({
                    "id": "550e8400-e29b-41d4-a716-446655440000",
                    "name": "web-01",
                    "address": "10.0.0.1",
                    "is_active": true,
                    "permed_protocols": [{"name": "ssh", "port": 22}],
                    "permed_accounts": [jms_account("root")]
                }),
                json!({
                    "id": "661f9511-e29b-41d4-a716-446655440000",
                    "name": "web-01",
                    "address": "10.0.0.2",
                    "is_active": true,
                    "permed_protocols": [{"name": "ssh", "port": 22}],
                    "permed_accounts": [jms_account("root")]
                }),
            ],
        );
    }
    let jms_port = spawn_mock_jumpserver(jms_state.clone()).await;

    let src_id = ResourceSyncSourceId::new();
    let created = harness
        .store
        .create_resource_sync_source(
            &veilway_persistence::resource_sync::NewResourceSyncSource {
                id: src_id,
                workspace_id: ws.id,
                owner_user_id: None, // OIDC subject without a `local_users` row!
                created_by: "user:oidc-sub-001".into(),
                name: "OIDC JumpServer".into(),
                provider_kind: "jumpserver".into(),
                api_base_url: format!("http://127.0.0.1:{jms_port}"),
                allow_insecure_http: true,
                tls_ca_pem: None,
                gateway_host: "127.0.0.1".into(),
                gateway_port: 2222,
                gateway_host_key_sha256: "SHA256:BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB"
                    .into(),
                ssh_credential_id: ssh_cred_id,
                totp_credential_id: None,
                access_key_credential_id: Some(ak_cred_id),
                organization_id: Some(org_1.into()),
                organization_name: Some("Default".into()),
                root_group_name: None,
                default_enabled: false,
                schedule_enabled: true,
                schedule_interval_minutes: Some(5),
                now_epoch: now_epoch - 600,
            },
            None,
        )
        .await
        .unwrap();
    assert!(created.owner_user_id.is_none());

    // Execute due scheduled sync: both identically-named `"web-01"` assets materialize cleanly!
    assert_eq!(run_due_resource_syncs_once(&harness.state).await, 1);
    let apps = harness.store.list_applications(ws.id).await.unwrap();
    assert_eq!(apps.len(), 2);
    assert_ne!(apps[0].name, apps[1].name);
    assert!(apps.iter().any(|a| a.name == "web-01 (root)"));
    assert!(apps.iter().any(|a| a.name == "web-01 (root) [661f9511]"));

    // Now revoke `org_1` upstream and make schedule due -> auto-pauses with `org_forbidden`!
    {
        let mut g = jms_state.data.lock().unwrap();
        g.orgs = vec![json!({"id": "00000000-0000-0000-0000-000000000099", "name": "OtherOrg"})];
    }
    let past = now_epoch - 600;
    let (_, tmp_lease) = harness
        .store
        .acquire_resource_sync_lease(ws.id, src_id, past, 300)
        .await
        .unwrap();
    harness
        .store
        .fail_resource_sync_lease(
            ws.id,
            src_id,
            &tmp_lease,
            "upstream_unreachable",
            "wind clock",
            false,
            true,
            past,
        )
        .await
        .unwrap();

    assert_eq!(run_due_resource_syncs_once(&harness.state).await, 1);
    let after_forbidden = harness
        .store
        .get_resource_sync_source(ws.id, src_id)
        .await
        .unwrap()
        .unwrap();
    assert!(!after_forbidden.schedule_enabled);
    assert!(after_forbidden.next_run_at.is_none());
    assert_eq!(
        after_forbidden.last_error_code.as_deref(),
        Some("org_forbidden")
    );
}

// Explicit mappings must use the same snapshot and authentication paths as
// legacy sources, including when running on the background scheduler.
const MAPPING_ORG: &str = "00000000-0000-0000-0000-000000000002";

struct MappingTest {
    harness: GatewayHarness,
    upstream: Arc<MockJumpServerState>,
    workspace: Workspace,
    source: ResourceSyncSourceId,
    destination: String,
}

fn mapped_asset(id: &str, nodes: &[&str]) -> Value {
    json!({
        "id": id, "name": id, "address": "10.1.1.1", "nodes": nodes,
        "permed_protocols": [{"name":"ssh", "port":22}],
        "permed_accounts": [jms_account("root")],
    })
}

impl MappingTest {
    async fn start() -> Self {
        let harness = start_gateway().await;
        let user = agent_identity::seed_local_admin(&harness.store).await;
        let slug = format!("ws-{}", user.id);
        let workspace = harness.store.get_workspace_by_slug(&slug).await.unwrap();
        let koko = spawn_mock_koko("koko-pw", false).await;
        let key = "81ffe42f-3485-433b-a799-ad66133b0a20";
        let upstream = MockJumpServerState::new("alice", key, "mapping-secret");
        {
            let mut state = upstream.data.lock().unwrap();
            state.nodes_by_org.insert(
                MAPPING_ORG.into(),
                vec![
                    json!({"id":"region", "key":"1", "value":"Region"}),
                    json!({"id":"prod", "key":"1:2", "value":"Production"}),
                    json!({"id":"web", "key":"1:2:4", "value":"Web"}),
                    json!({"id":"empty", "key":"1:2:6", "value":"Empty"}),
                    json!({"id":"backup", "full_value":"/Other/Backup"}),
                    json!({"id":"dev", "key":"1:20", "value":"Development"}),
                ],
            );
            state.assets_by_org.insert(
                MAPPING_ORG.into(),
                vec![
                    mapped_asset("a", &["dev", "web"]),
                    mapped_asset("b", &["backup"]),
                    mapped_asset("c", &["dev"]),
                ],
            );
        }
        let port = spawn_mock_jumpserver(upstream.clone()).await;
        let create = async |path: &str, body: Value| {
            let (status, result) = json_body(
                local_req(
                    &harness.router,
                    "POST",
                    &format!("/api/v1/workspaces/{slug}/{path}"),
                    agent_identity::ADMIN_SESSION_TOKEN,
                    body,
                )
                .await,
            )
            .await;
            assert_eq!(status, 201, "create {path}: {result}");
            result["id"].as_str().unwrap().to_owned()
        };
        let destination = create("application-groups", json!({"name":"Ops"})).await;
        let ssh = create(
            "credentials",
            json!({
                "name":"mapping-ssh", "kind":"password", "data":{"password":"koko-pw"}
            }),
        )
        .await;
        let ak = create(
            "credentials",
            json!({
                "name":"mapping-ak", "kind":"access_key",
                "data":{"access_key_id":key, "secret_access_key":"mapping-secret"}
            }),
        )
        .await;
        let source = create(
            "resource-sync-sources",
            json!({
                "name":"Mapped", "api_base_url":format!("http://127.0.0.1:{port}"),
                "allow_insecure_http":true, "confirm_insecure_http_risk":true,
                "gateway_host":"127.0.0.1", "gateway_port":koko.port,
                "ssh_credential_id":ssh, "access_key_credential_id":ak,
                "schedule_enabled":true, "schedule_interval_minutes":5,
                "root_group_name":"Legacy"
            }),
        )
        .await
        .parse()
        .unwrap();
        Self {
            harness,
            upstream,
            workspace,
            source,
            destination,
        }
    }

    async fn request(&self, method: &str, path: &str, body: Value, expected: u16) -> Value {
        let (status, result) = json_body(
            local_req(
                &self.harness.router,
                method,
                path,
                agent_identity::ADMIN_SESSION_TOKEN,
                body,
            )
            .await,
        )
        .await;
        assert_eq!(status, expected, "{method} {path}: {result}");
        result
    }

    async fn run(&self, step: &str, body: Value, expected: u16) -> Value {
        self.request(
            "POST",
            &format!(
                "/api/v1/workspaces/{}/resource-sync-sources/{}/{step}",
                self.workspace.slug, self.source
            ),
            body,
            expected,
        )
        .await
    }

    async fn list(&self, what: &str) -> Vec<Value> {
        self.request(
            "GET",
            &format!("/api/v1/workspaces/{}/{what}", self.workspace.slug),
            Value::Null,
            200,
        )
        .await
        .as_array()
        .unwrap()
        .clone()
    }

    fn mapping(&self) -> Value {
        json!({"source_node_id":"prod", "destination_group_id":self.destination})
    }

    async fn schedule(&self) {
        let past = OffsetDateTime::now_utc().unix_timestamp() - 600;
        let store = &self.harness.store;
        let (_, lease) = store
            .acquire_resource_sync_lease(self.workspace.id, self.source, past, 300)
            .await
            .unwrap();
        store
            .fail_resource_sync_lease(
                self.workspace.id,
                self.source,
                &lease,
                "upstream_unreachable",
                "wind clock",
                false,
                true,
                past,
            )
            .await
            .unwrap();
        assert_eq!(run_due_resource_syncs_once(&self.harness.state).await, 1);
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn mapped_subtrees_preview_persist_rename_and_distinguish_scope_from_revocation() {
    let f = MappingTest::start().await;
    let directory = f
        .run(
            "folders",
            json!({"auth":{
                "mode":"bearer_token","token":"jms-personal-bearer-tok"
            }}),
            200,
        )
        .await;
    assert_eq!(directory["organization"]["id"], MAPPING_ORG);
    assert!(
        directory["folders"]
            .as_array()
            .unwrap()
            .iter()
            .any(|node| node["parent_id"] == "prod" && node["path"] == "Region/Production/Empty")
    );
    assert!(!directory.to_string().contains("jms-personal-bearer-tok"));
    let mut request = json!({"folder_mappings":[f.mapping(),
        {"source_node_id":"web","destination_group_id":f.destination},
        {"source_node_id":"backup","destination_group_id":null}],
        "auth":{"mode":"continuation","token":directory["continuation_token"]}
    });
    let preview = f.run("preview", request.clone(), 200).await;
    assert_eq!(preview["matched_count"], 2);
    assert_eq!(preview["groups_created_count"], 4);
    assert_eq!(preview["created_count"], 2);
    assert_eq!(f.list("application-groups").await.len(), 1);
    assert!(f.list("applications").await.is_empty());
    assert_eq!(
        f.list("resource-sync-sources").await[0]["folder_mappings"],
        json!([])
    );
    request["auth"]["token"] = preview["continuation_token"].clone();
    let applied = f.run("sync", request.clone(), 200).await;
    assert_eq!(
        applied["source"]["folder_mappings"]
            .as_array()
            .unwrap()
            .len(),
        2
    );
    let groups = f.list("application-groups").await;
    assert_eq!(groups.len(), 5);
    let empty = groups
        .iter()
        .find(|g| g["path"] == "Ops/Production/Empty")
        .unwrap();
    let apps = f.list("applications").await;
    let a = apps
        .iter()
        .find(|a| a["group_path"] == "Ops/Production/Web")
        .unwrap();
    let b = apps.iter().find(|a| a["group_path"] == "Backup").unwrap();
    let b_id = b["id"].as_str().unwrap();
    let policy = format!(
        "/api/v1/workspaces/{}/applications/{b_id}/policy",
        f.workspace.slug
    );
    let enable = json!({"enabled":true,"max_duration_seconds":300});
    f.request("PUT", &policy, enable.clone(), 204).await;
    {
        let mut state = f.upstream.data.lock().unwrap();
        state.nodes_by_org.get_mut(MAPPING_ORG).unwrap()[1]["value"] = json!("Live");
    }
    f.schedule().await;
    assert!(
        f.list("application-groups")
            .await
            .iter()
            .any(|g| g["id"] == empty["id"] && g["path"] == "Ops/Live/Empty")
    );
    assert!(
        f.list("applications")
            .await
            .iter()
            .any(|app| app["id"] == a["id"] && app["group_path"] == "Ops/Live/Web")
    );
    // Moving the selected root preserves all existing group IDs and application IDs.
    let remap = json!({"folder_mappings":[f.mapping(),
        {"source_node_id":"backup","destination_group_id":f.destination}]});
    let preview = f.run("preview", remap.clone(), 200).await;
    assert_eq!(preview["moved_count"], 1);
    assert_eq!(preview["groups_created_count"], 0);
    assert!(
        f.list("applications")
            .await
            .iter()
            .any(|app| app["id"] == b_id && app["group_path"] == "Backup")
    );
    f.run("sync", remap, 200).await;
    assert!(
        f.list("applications")
            .await
            .iter()
            .any(|app| app["id"] == b_id && app["group_path"] == "Ops/Backup")
    );
    f.request(
        "PATCH",
        &format!(
            "/api/v1/workspaces/{}/resource-sync-sources/{}",
            f.workspace.slug, f.source
        ),
        json!({"organization_id":"other"}),
        409,
    )
    .await;
    f.request(
        "DELETE",
        &format!(
            "/api/v1/workspaces/{}/application-groups/{}",
            f.workspace.slug, f.destination
        ),
        Value::Null,
        409,
    )
    .await;
    let narrowed = json!({"folder_mappings":[f.mapping()]});
    let preview = f.run("preview", narrowed.clone(), 200).await;
    assert_eq!(preview["out_of_scope_count"], 1);
    assert_eq!(preview["deactivated_count"], 0);
    assert!(
        f.list("applications")
            .await
            .iter()
            .any(|app| app["id"] == b_id && app["policy"]["enabled"] == true)
    );
    let applied = f.run("sync", narrowed.clone(), 200).await;
    assert_eq!(applied["out_of_scope_count"], 1);
    assert_eq!(applied["source"]["unavailable_application_count"], 0);
    let apps = f.list("applications").await;
    let excluded = apps.iter().find(|app| app["id"] == b_id).unwrap();
    assert_eq!(excluded["out_of_scope"], true);
    assert_eq!(excluded["policy"]["enabled"], false);
    f.request("PUT", &policy, enable, 409).await;
    let backup = groups
        .iter()
        .find(|group| group["path"] == "Backup")
        .unwrap()["id"]
        .as_str()
        .unwrap();
    let bulk = f
        .request(
            "POST",
            &format!(
                "/api/v1/workspaces/{}/application-groups/{backup}/policy",
                f.workspace.slug
            ),
            json!({"enabled":true}),
            200,
        )
        .await;
    assert_eq!(bulk["updated_count"], 0);
    let restored = f
        .run(
            "sync",
            json!({"folder_mappings":request["folder_mappings"]}),
            200,
        )
        .await;
    assert_eq!(restored["restored_count"], 1);
    assert!(
        f.list("applications")
            .await
            .iter()
            .any(|app| app["id"] == b_id
                && app["policy"]["enabled"] == false
                && app["out_of_scope"] != true)
    );
    f.run("sync", narrowed, 200).await;

    // Upstream actually revokes the out-of-scope account. A future scope
    // expansion must not clear the revocation or re-enable the application.
    f.upstream
        .data
        .lock()
        .unwrap()
        .assets_by_org
        .get_mut(MAPPING_ORG)
        .unwrap()
        .remove(1);
    let result = f.run("sync", json!({}), 200).await;
    assert_eq!(result["deactivated_count"], 1);
    assert_eq!(result["source"]["unavailable_application_count"], 1);
    let legacy = f.run("sync", json!({"folder_mappings":[]}), 200).await;
    assert_eq!(legacy["source"]["folder_mappings"], json!([]));
    assert_eq!(legacy["source"]["unavailable_application_count"], 1);
    assert!(
        f.list("applications")
            .await
            .iter()
            .any(|app| app["group_path"] == "Legacy/Region/Development")
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn mapping_conflicts_roll_back_and_pinned_applications_stay_in_place() {
    let f = MappingTest::start().await;
    f.run("preview",json!({"folder_mappings":[f.mapping(),{"source_node_id":"web","destination_group_id":null}]}),409).await;
    f.run("preview",json!({"folder_mappings":[{"source_node_id":"prod","destination_group_id":uuid::Uuid::new_v4()}]}),400).await;
    f.run(
        "sync",
        json!({"folder_mappings":[{"source_node_id":"missing","destination_group_id":null}]}),
        409,
    )
    .await;
    let request = json!({"folder_mappings":[f.mapping()]});
    // Name collisions with manually owned folders cannot merge their policies.
    let groups_path = format!("/api/v1/workspaces/{}/application-groups", f.workspace.slug);
    let collision = f
        .request(
            "POST",
            &groups_path,
            json!({"name":"Production","parent_id":f.destination}),
            201,
        )
        .await;
    f.run("preview", request.clone(), 409).await;
    f.request(
        "DELETE",
        &format!("{groups_path}/{}", collision["id"].as_str().unwrap()),
        Value::Null,
        204,
    )
    .await;
    {
        let mut state = f.upstream.data.lock().unwrap();
        let tree = state.nodes_by_org.get_mut(MAPPING_ORG).unwrap();
        tree.push(json!({"id":"duplicate","key":"1:2:5","value":"Web"}));
    }
    f.run("sync", request.clone(), 409).await;
    {
        let mut state = f.upstream.data.lock().unwrap();
        let tree = state.nodes_by_org.get_mut(MAPPING_ORG).unwrap();
        tree.pop();
        for depth in 1..=7 {
            tree.push(json!({"id":format!("deep{depth}"),"key":format!("1:2{}",":9".repeat(depth)),"value":"More"}));
        }
    }
    f.run("sync", request.clone(), 409).await;
    assert_eq!(f.list("application-groups").await.len(), 1);
    assert!(f.list("applications").await.is_empty());
    {
        let mut state = f.upstream.data.lock().unwrap();
        state.nodes_by_org.get_mut(MAPPING_ORG).unwrap().truncate(6);
        state.assets_by_org.get_mut(MAPPING_ORG).unwrap()[0]["nodes"] = json!(["prod", "web"]);
    }
    f.run("sync", request, 200).await;
    let apps = f.list("applications").await;
    assert_eq!(apps.len(), 1);
    let id = apps[0]["id"].as_str().unwrap();
    f.request(
        "PUT",
        &format!(
            "/api/v1/workspaces/{}/applications/{id}/group",
            f.workspace.slug
        ),
        json!({"group_id":f.destination}),
        204,
    )
    .await;
    assert_eq!(
        f.run("preview", json!({}), 200).await["manual_override_count"],
        1
    );
    f.run("sync", json!({}), 200).await;
    assert_eq!(f.list("applications").await[0]["group_path"], "Ops");
    {
        let mut state = f.upstream.data.lock().unwrap();
        state.nodes_by_org.get_mut(MAPPING_ORG).unwrap().remove(1);
        state.assets_by_org.get_mut(MAPPING_ORG).unwrap().remove(0);
    }
    f.schedule().await;
    let source = &f.list("resource-sync-sources").await[0];
    assert_eq!(source["schedule_enabled"], false);
    assert_eq!(source["last_error_code"], "config_changed");
    assert_eq!(source["unavailable_application_count"], 1);
    assert_eq!(f.list("applications").await[0]["group_path"], "Ops");
}

#[cfg(feature = "experimental-approval")]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn mapped_new_ssh_accounts_receive_guard_before_first_use_including_scheduled_sync() {
    let f = MappingTest::start().await;
    let base = format!(
        "/api/v1/experimental/approval/workspaces/{}",
        f.workspace.slug
    );
    f.request(
        "PUT",
        "/api/v1/system-settings/experimental-approval",
        json!({"enabled":true}),
        200,
    )
    .await;
    let template=f.request("POST","/api/v1/experimental/approval/templates",json!({
        "name":"Production exec", "family":"fixed", "rules":{"approve":["exec"],"deny":[],"ai":false}
    }),201).await;
    f.request("PUT",&format!("{base}/application-groups/{}/templates",f.destination),json!({
        "expected_revision":0, "bindings":{"fixed":{"template_id":template["id"],"version":1,"follow_latest":false}},
        "ssh_policy":{"mode":"fixed","commands":["uptime"]}
    }),200).await;
    let mapping = json!({"folder_mappings":[f.mapping()]});
    assert_eq!(
        f.run("preview", mapping.clone(), 200).await["guarded_count"],
        1
    );
    f.run("sync", mapping, 200).await;
    let applications = f.list("applications").await;
    assert_eq!(applications.len(), 1);
    let verify = async |app: &Value| {
        let id = app["id"].as_str().unwrap();
        assert_eq!(app["policy"]["enabled"], false);
        let detail = f
            .request(
                "GET",
                &format!("/api/v1/workspaces/{}/applications/{id}", f.workspace.slug),
                Value::Null,
                200,
            )
            .await;
        assert_eq!(
            detail["config"]["experimental_approval"]["policy"]["commands"],
            json!(["uptime"])
        );
        let guard = f
            .request(
                "GET",
                &format!("{base}/applications/{id}/effective-rules"),
                Value::Null,
                200,
            )
            .await;
        assert_eq!(guard["enabled"], true);
        assert_eq!(guard["effective"]["rules"]["approve"], json!(["exec"]));
        assert_eq!(guard["effective"]["sources"][0]["group_id"], f.destination);
    };
    verify(&applications[0]).await;
    // Reparenting this subtree would otherwise silently drop the Ops restrictions.
    f.run(
        "preview",
        json!({"folder_mappings":[{"source_node_id":"prod","destination_group_id":null}]}),
        409,
    )
    .await;
    // A second path with no equivalent template must not select a weaker policy.
    f.run("preview", json!({"folder_mappings":[f.mapping(), {"source_node_id":"dev","destination_group_id":null}]}),409).await;
    f.upstream
        .data
        .lock()
        .unwrap()
        .assets_by_org
        .get_mut(MAPPING_ORG)
        .unwrap()
        .push(mapped_asset("fresh", &["empty"]));
    f.schedule().await;
    let apps = f.list("applications").await;
    assert_eq!(apps.len(), 2);
    for app in &apps {
        verify(app).await;
    }
}

#[cfg(feature = "experimental-approval")]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn mapped_ssh_uses_nearest_preset_fails_closed_and_preserves_opt_out() {
    let f = MappingTest::start().await;
    let api = format!("/api/v1/workspaces/{}", f.workspace.slug);
    let beta = "/api/v1/system-settings/experimental-approval";
    let approvals = "/api/v1/experimental/approval";
    f.request(
        "PATCH",
        &format!("{api}/resource-sync-sources/{}", f.source),
        json!({"default_enabled":true}),
        200,
    )
    .await;
    f.request("PUT", beta, json!({"enabled":true}), 200).await;
    let template = f.request("POST", &format!("{approvals}/templates"), json!({
        "name":"Ops SSH", "family":"fixed", "rules":{"approve":["exec"],"deny":[],"ai":false}
    }), 201).await;
    let child = f
        .request(
            "POST",
            &format!("{api}/application-groups"),
            json!({"name":"Child","parent_id":f.destination}),
            201,
        )
        .await;
    let child_id = child["id"].as_str().unwrap();
    for (folder, command) in [(f.destination.as_str(), "uptime"), (child_id, "whoami")] {
        f.request("PUT", &format!("{approvals}/workspaces/{}/application-groups/{folder}/templates", f.workspace.slug),
            json!({
                "expected_revision":0, "bindings":{"fixed":{"template_id":template["id"],"version":1,"follow_latest":false}},
                "ssh_policy":{"mode":"fixed","commands":[command]}
            }), 200).await;
    }
    // A scheduled import can run while the global switch is off. Its guard
    // must be in place even when the source enables new applications.
    f.request("PUT", beta, json!({"enabled":false}), 200).await;
    let mapping =
        json!({"folder_mappings":[{"source_node_id":"prod","destination_group_id":child_id}]});
    f.run("sync", mapping, 200).await;
    let apps = f.list("applications").await;
    assert_eq!(apps.len(), 1);
    assert_eq!(apps[0]["policy"]["enabled"], true);
    let path = format!("{api}/applications/{}", apps[0]["id"].as_str().unwrap());
    let mut config = f.request("GET", &path, Value::Null, 200).await["config"].clone();
    assert_eq!(
        config["experimental_approval"]["policy"]["commands"],
        json!(["whoami"])
    );
    let denied = f
        .request("POST", &format!("{path}/check"), Value::Null, 403)
        .await;
    assert!(denied.to_string().contains("experimental_feature_disabled"));

    f.request("PUT", beta, json!({"enabled":true}), 200).await;
    config["experimental_approval"]["enabled"] = json!(false);
    f.request("PATCH", &path, json!({"config":config}), 200)
        .await;
    f.schedule().await;
    let after = f.request("GET", &path, Value::Null, 200).await;
    assert_eq!(after["config"]["experimental_approval"]["enabled"], false);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn mapped_sync_fetches_membership_from_detail_and_refuses_incomplete_snapshots() {
    let f = MappingTest::start().await;
    {
        let mut state = f.upstream.data.lock().unwrap();
        let asset = &mut state.assets_by_org.get_mut(MAPPING_ORG).unwrap()[0];
        asset.as_object_mut().unwrap().remove("nodes");
        asset["detail"] = json!({"nodes":[{"id":"web"}]});
    }
    let result = f
        .run("sync", json!({"folder_mappings":[f.mapping()]}), 200)
        .await;
    assert_eq!(result["created_count"], 1);
    let app = &f.list("applications").await[0];
    let id = app["id"].as_str().unwrap();
    f.request(
        "PUT",
        &format!(
            "/api/v1/workspaces/{}/applications/{id}/policy",
            f.workspace.slug
        ),
        json!({"enabled":true,"max_duration_seconds":300}),
        204,
    )
    .await;
    for invalid in [
        json!({}),
        json!({"nodes":null}),
        json!({"nodes":[{}]}),
        json!({"nodes":["unknown"]}),
    ] {
        f.upstream
            .data
            .lock()
            .unwrap()
            .assets_by_org
            .get_mut(MAPPING_ORG)
            .unwrap()[0]["detail"] = invalid;
        f.run("sync", json!({}), 502).await;
        assert_eq!(f.list("applications").await[0]["policy"]["enabled"], true);
    }
    f.upstream
        .data
        .lock()
        .unwrap()
        .assets_by_org
        .get_mut(MAPPING_ORG)
        .unwrap()[0]["detail"] = json!({"nodes":[]});
    assert_eq!(f.run("sync", json!({}), 200).await["out_of_scope_count"], 1);
    assert_eq!(f.list("applications").await[0]["policy"]["enabled"], false);
}

#[cfg(feature = "experimental-approval")]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn conflicting_paths_do_not_cancel_a_verified_revocation_of_another_host() {
    let f = MappingTest::start().await;
    let mapping = json!({"folder_mappings":[f.mapping(),
        {"source_node_id":"backup","destination_group_id":null}]});
    f.run("sync", mapping, 200).await;
    let apps = f.list("applications").await;
    let backup = apps
        .iter()
        .find(|app| app["group_path"] == "Backup")
        .unwrap();
    let id = backup["id"].as_str().unwrap();
    f.request(
        "PUT",
        &format!(
            "/api/v1/workspaces/{}/applications/{id}/policy",
            f.workspace.slug
        ),
        json!({"enabled":true,"max_duration_seconds":300}),
        204,
    )
    .await;
    f.request(
        "PUT",
        "/api/v1/system-settings/experimental-approval",
        json!({"enabled":true}),
        200,
    )
    .await;
    let template = f
        .request(
            "POST",
            "/api/v1/experimental/approval/templates",
            json!({
                "name":"Ops exec","family":"fixed","rules":{"approve":["exec"],"deny":[],"ai":false}
            }),
            201,
        )
        .await;
    f.request("PUT", &format!("/api/v1/experimental/approval/workspaces/{}/application-groups/{}/templates", f.workspace.slug, f.destination), json!({
        "expected_revision":0, "bindings":{"fixed":{"template_id":template["id"],"version":1,"follow_latest":false}}
    }),200).await;
    {
        let mut data = f.upstream.data.lock().unwrap();
        data.nodes_by_org.get_mut(MAPPING_ORG).unwrap()[1]["value"] = json!("Renamed");
        let assets = data.assets_by_org.get_mut(MAPPING_ORG).unwrap();
        assets.remove(1);
        assets[0]["nodes"] = json!(["web", "backup"]);
    }
    f.run("preview", json!({}), 409).await;
    let lookup = async || {
        f.list("applications")
            .await
            .into_iter()
            .find(|app| app["id"] == id)
            .unwrap()
    };
    assert_eq!(lookup().await["policy"]["enabled"], true);
    f.schedule().await;
    let revoked = lookup().await;
    assert_eq!(revoked["upstream_unavailable"], true);
    assert_eq!(revoked["policy"]["enabled"], false);
    assert!(
        f.list("application-groups")
            .await
            .iter()
            .any(|group| group["path"] == "Ops/Production")
    );
    let events = f
        .harness
        .store
        .list_admin_auth_events(None, None, 50)
        .await
        .unwrap();
    assert!(
        events
            .iter()
            .any(|ev| ev.action == "resource_sync_source.conflict_revoked"),
        "fallback conflict revocation must record an admin_auth_events audit trail: {events:?}"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn sibling_rename_swaps_org_switch_after_clearing_mappings_and_malformed_accounts_stay_safe()
{
    let f = MappingTest::start().await;
    let initial_mapping = json!({"folder_mappings": [f.mapping()]});
    f.run("sync", initial_mapping, 200).await;

    let groups_before = f.list("application-groups").await;
    let web_group_id = groups_before
        .iter()
        .find(|g| g["path"] == "Ops/Production/Web")
        .unwrap()["id"]
        .as_str()
        .unwrap()
        .to_owned();
    let empty_group_id = groups_before
        .iter()
        .find(|g| g["path"] == "Ops/Production/Empty")
        .unwrap()["id"]
        .as_str()
        .unwrap()
        .to_owned();
    let app_id = f.list("applications").await[0]["id"]
        .as_str()
        .unwrap()
        .to_owned();
    f.request(
        "PUT",
        &format!(
            "/api/v1/workspaces/{}/applications/{app_id}/policy",
            f.workspace.slug
        ),
        json!({"enabled": true, "max_duration_seconds": 300}),
        204,
    )
    .await;

    // 1. Swap sibling folder names (`Web` <-> `Empty`) in a single snapshot:
    // both local `ApplicationGroupId`s must survive without hitting a transient UNIQUE conflict.
    {
        let mut data = f.upstream.data.lock().unwrap();
        let nodes = data.nodes_by_org.get_mut(MAPPING_ORG).unwrap();
        for node in nodes.iter_mut() {
            if node["id"] == "web" {
                node["value"] = json!("Empty");
            } else if node["id"] == "empty" {
                node["value"] = json!("Web");
            }
        }
    }
    f.run("sync", json!({}), 200).await;
    let groups_swapped = f.list("application-groups").await;
    assert_eq!(
        groups_swapped
            .iter()
            .find(|g| g["id"] == web_group_id)
            .unwrap()["path"],
        "Ops/Production/Empty"
    );
    assert_eq!(
        groups_swapped
            .iter()
            .find(|g| g["id"] == empty_group_id)
            .unwrap()["path"],
        "Ops/Production/Web"
    );

    // 1b. Move existing bound folder `web` (currently at `Ops/Production/Empty`) under a
    // brand-new parent folder `new-sub` (`Ops/Production/NewSub/Empty`) while another
    // brand-new folder `fresh-empty` takes `Ops/Production/Empty` in the SAME snapshot!
    {
        let mut data = f.upstream.data.lock().unwrap();
        let nodes = data.nodes_by_org.get_mut(MAPPING_ORG).unwrap();
        for node in nodes.iter_mut() {
            if node["id"] == "web" {
                node["key"] = json!("1:2:9:4");
                node["value"] = json!("Empty");
            }
        }
        nodes.push(json!({"id": "new-sub", "key": "1:2:9", "value": "NewSub"}));
        nodes.push(json!({"id": "fresh-empty", "key": "1:2:8", "value": "Empty"}));
    }
    f.run("sync", json!({}), 200).await;
    let groups_reparented = f.list("application-groups").await;
    assert_eq!(
        groups_reparented
            .iter()
            .find(|g| g["id"] == web_group_id)
            .unwrap()["path"],
        "Ops/Production/NewSub/Empty"
    );
    assert!(
        groups_reparented
            .iter()
            .any(|g| g["path"] == "Ops/Production/Empty" && g["id"] != web_group_id)
    );

    // 2. Malformed upstream asset with missing/null `permed_accounts` must fail with 502
    // rather than silently skipping the asset and deactivating the bound application.
    {
        let mut data = f.upstream.data.lock().unwrap();
        let asset = &mut data.assets_by_org.get_mut(MAPPING_ORG).unwrap()[0];
        asset.as_object_mut().unwrap().remove("permed_accounts");
        asset["detail"] = json!({"id": "a", "nodes": [{"id": "web"}], "permed_accounts": null});
    }
    f.run("sync", json!({}), 502).await;
    assert_eq!(f.list("applications").await[0]["policy"]["enabled"], true);

    // Restore valid accounts, clear `folder_mappings: []`, and switch to a second organization.
    let second_org = "00000000-0000-0000-0000-000000000099";
    {
        let mut data = f.upstream.data.lock().unwrap();
        let asset = &mut data.assets_by_org.get_mut(MAPPING_ORG).unwrap()[0];
        asset.as_object_mut().unwrap().remove("detail");
        asset["permed_accounts"] = json!([jms_account("root")]);
        data.orgs
            .push(json!({"id": second_org, "name": "Second Org"}));
        data.nodes_by_org.insert(
            second_org.into(),
            vec![json!({"id": "org2-prod", "key": "1", "value": "Org2Prod"})],
        );
        data.assets_by_org.insert(
            second_org.into(),
            vec![mapped_asset("org2-host", &["org2-prod"])],
        );
    }
    f.run(
        "sync",
        json!({
            "organization_id": MAPPING_ORG,
            "save_organization": true,
            "folder_mappings": []
        }),
        200,
    )
    .await;
    let org2_sync = f
        .run(
            "sync",
            json!({
                "organization_id": second_org,
                "organization_name": "Second Org",
                "save_organization": true,
                "folder_mappings": [{"source_node_id": "org2-prod", "destination_group_id": f.destination}]
            }),
            200,
        )
        .await;
    assert_eq!(org2_sync["created_count"], 1);
}
