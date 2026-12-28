//! Real keyboard-interactive exchanges with a temporary, pinned SSH peer,
//! driven via the same cookie and CSRF protected routes as the browser.
use super::*;
use axum::{Router, body::Body, http::Request};
use russh::{
    Channel, ChannelId, MethodKind, MethodSet,
    keys::{Algorithm, HashAlg, PrivateKey, ssh_key::rand_core::UnwrapErr},
    server::{self, Auth},
};
use tokio::{
    net::TcpListener,
    time::{sleep, timeout},
};
use veilway_domain::{DpopReplayPolicy, hash_token};
use veilway_transport::{admin_auth::AdminAuth, agent_auth::AgentAuth};

pub(super) const HOST: &str = "127.0.0.1:8088";
pub(super) const ORIGIN: &str = "http://127.0.0.1:8088";
const BASE: &str = "/api/v1/account/ssh-challenges";
const SECOND: &str = "BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB";
const OTHER: &str = "CCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCC";
const CODE: &str = "otp-canary-615321";

pub(super) async fn call(
    app: &Router,
    method: &str,
    path: &str,
    token: &str,
    body: Value,
) -> (u16, Value) {
    let mut request = Request::builder()
        .method(method)
        .uri(path)
        .header("host", HOST)
        .header("origin", ORIGIN)
        .header("content-type", "application/json");
    if !token.is_empty() {
        request = request
            .header("cookie", format!("veilway_admin={token}"))
            .header("x-csrf-token", agent_identity::admin_csrf_token(token));
    }
    let response = app
        .clone()
        .oneshot(request.body(Body::from(body.to_string())).unwrap())
        .await
        .unwrap();
    let status = response.status().as_u16();
    assert_eq!(response.headers()["cache-control"], "no-store");
    let bytes = axum::body::to_bytes(response.into_body(), 1 << 20)
        .await
        .unwrap();
    assert!(!String::from_utf8_lossy(&bytes).contains(CODE));
    let data = if bytes.is_empty() {
        Value::Null
    } else {
        serde_json::from_slice(&bytes)
            .unwrap_or_else(|_| panic!("unexpected {status}: {}", String::from_utf8_lossy(&bytes)))
    };
    (status, data)
}

const ASSET: &str = "4405ae64-2a21-43d6-89df-a13f35182bb9";
#[derive(Default)]
struct Peer {
    direct: bool,
}
impl server::Handler for Peer {
    type Error = russh::Error;
    async fn auth_password(&mut self, user: &str, password: &str) -> Result<Auth, Self::Error> {
        self.direct = user == format!("owner#deploy#{ASSET}");
        if (!self.direct && user != "owner") || password != "fixture-password" {
            return Ok(Auth::reject());
        }
        Ok(Auth::Reject {
            proceed_with_methods: Some(MethodSet::from(&[MethodKind::KeyboardInteractive][..])),
            partial_success: true,
        })
    }

    async fn auth_keyboard_interactive(
        &mut self,
        _: &str,
        _: &str,
        response: Option<server::Response<'_>>,
    ) -> Result<Auth, Self::Error> {
        let answers = response.map(|items| items.collect::<Vec<_>>());
        Ok(match answers.as_deref() {
            None => Auth::Partial {
                name: "test".into(),
                instructions: "prompt-canary\u{202e}\x1b[2J".into(),
                prompts: vec![("Method?".into(), true), ("".into(), false)].into(),
            },
            Some(a) if a == ["app", ""] => Auth::Partial {
                name: "test".into(),
                instructions: "".into(),
                prompts: vec![("Code?".into(), false)].into(),
            },
            Some(a) if a == [CODE] => Auth::Accept,
            _ => Auth::reject(),
        })
    }

    async fn channel_open_session(
        &mut self,
        _: Channel<server::Msg>,
        reply: server::ChannelOpenHandle,
        _: &mut server::Session,
    ) -> Result<(), Self::Error> {
        reply.accept().await;
        Ok(())
    }
    async fn pty_request(
        &mut self,
        id: ChannelId,
        term: &str,
        _: u32,
        _: u32,
        _: u32,
        _: u32,
        _: &[(russh::Pty, u32)],
        s: &mut server::Session,
    ) -> Result<(), Self::Error> {
        assert_eq!(term, "xterm-256color");
        s.channel_success(id)
    }
    async fn shell_request(
        &mut self,
        id: ChannelId,
        s: &mut server::Session,
    ) -> Result<(), Self::Error> {
        s.data(
            id,
            if self.direct {
                b"asset: fixture-".to_vec()
            } else {
                b"menu: fixture-".to_vec()
            },
        )?;
        s.channel_success(id)?;
        s.data(id, b"password\r\n".to_vec())
    }
    async fn data(
        &mut self,
        id: ChannelId,
        data: &[u8],
        s: &mut server::Session,
    ) -> Result<(), Self::Error> {
        s.data(id, data.to_vec())
    }
}

struct Fixture {
    app: Router,
    store: Arc<SqliteStore>,
    pool: sqlx::AnyPool,
    path: String,
    peer: tokio::task::JoinHandle<()>,
}
impl Drop for Fixture {
    fn drop(&mut self) {
        self.peer.abort();
    }
}

impl Fixture {
    async fn new(menu: bool) -> Self {
        Self::with_mode(if menu { "menu" } else { "standard" }).await
    }

    async fn with_mode(mode: &str) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let key =
            PrivateKey::random(&mut UnwrapErr(getrandom::SysRng), Algorithm::Ed25519).unwrap();
        let pin = key.public_key().fingerprint(HashAlg::Sha256).to_string();
        let peer = tokio::spawn(async move {
            let config = Arc::new(server::Config {
                keys: vec![key],
                auth_rejection_time: Duration::ZERO,
                ..Default::default()
            });
            loop {
                let (stream, _) = listener.accept().await.unwrap();
                let running = server::run_stream(config.clone(), stream, Peer::default())
                    .await
                    .unwrap();
                tokio::spawn(async move {
                    let _ = running.await;
                });
            }
        });
        let pool = veilway_persistence::connect_and_migrate("sqlite::memory:")
            .await
            .unwrap();
        let store = Arc::new(SqliteStore::with_master_key(
            pool.clone(),
            veilway_persistence::MasterKey::from_bytes([42; 32]),
        ));
        let auth = AgentAuth::new(
            agent_identity::token_service(agent_identity::AUDIENCE),
            ORIGIN.into(),
            30,
            DpopReplayPolicy::default(),
        )
        .unwrap();
        let (app, store) =
            app_with_agent_auth(None, AdminAuth::local(ORIGIN, true).unwrap(), store, auth).await;
        let user = agent_identity::seed_local_admin(&store).await;
        let other = store
            .create_local_user(
                "second",
                "Second",
                "$argon2id$v=19$m=19456,t=2,p=1$fixture$fixture",
                false,
            )
            .await
            .unwrap();
        for (subject, token) in [(user.id, SECOND), (other.id, OTHER)] {
            let now = OffsetDateTime::now_utc().unix_timestamp();
            store
                .create_admin_session(
                    &veilway_persistence::AdminSession {
                        id: uuid::Uuid::now_v7().to_string(),
                        token_hash: hash_token(token),
                        issuer: "veilway:local".into(),
                        subject: subject.to_string(),
                        display_name: None,
                        created_at: now,
                        expires_at: now + 3600,
                        revoked_at: None,
                    },
                    None,
                )
                .await
                .unwrap();
        }
        let path = format!("/api/v1/workspaces/ws-{}/applications", user.id);
        let mut cfg = json!({"host":"127.0.0.1","user":"owner","port":port,"authentication":"password",
            "host_key_sha256":pin,"interactive_auth":"require_input","profile":"standard",
            "connect_timeout_seconds":1,"interactive_timeout_seconds":15});
        if mode != "standard" {
            cfg["profile"] = json!("jumpserver");
            cfg["jumpserver"] = json!({"mode":mode});
        }
        if mode != "menu" {
            cfg["access_policy"] = json!({"kind":"transparent"});
        }
        let (status,created) = call(&app,"POST",&path,ADMIN_SESSION,json!({
            "type_id":"ssh-tunnel","name":"SSH fixture","config":cfg,
            "inline_credentials":{"primary":{"type":"password","username":"owner","password":"fixture-password"}},
            "policy":{"enabled":true,"max_duration_seconds":30}
        })).await;
        assert_eq!(status, 201, "{created}");
        let path = format!("{path}/{}", created["id"].as_str().unwrap());
        Self {
            app,
            store,
            pool,
            path,
            peer,
        }
    }

    async fn req(&self, method: &str, path: &str, body: Value, status: u16) -> Value {
        let (code, response) = call(&self.app, method, path, ADMIN_SESSION, body).await;
        assert_eq!(code, status, "{method} {path}: {response}");
        response
    }
    async fn check(&self) -> String {
        self.req("POST", &format!("{}/ssh-checks", self.path), json!({}), 202)
            .await["check_id"]
            .as_str()
            .unwrap()
            .into()
    }
    async fn wait(&self, path: &str, status: &str, round: Option<usize>) -> Value {
        timeout(Duration::from_secs(5), async {
            loop {
                let (code, body) = call(&self.app, "GET", path, ADMIN_SESSION, Value::Null).await;
                if code == 200
                    && body["status"] == status
                    && round.is_none_or(|r| body["round"] == r)
                {
                    return body;
                }
                if matches!(
                    body["status"].as_str(),
                    Some("failed" | "cancelled" | "succeeded")
                ) {
                    panic!("Unexpected SSH result {body}");
                }
                sleep(Duration::from_millis(30)).await;
            }
        })
        .await
        .expect("SSH interaction did not progress")
    }

    async fn complete(&self, id: &str) {
        let path = format!("{BASE}/{id}");
        let first = self.wait(&path, "waiting", Some(1)).await;
        assert_eq!(first["prompts"][0]["echo"], true);
        assert!(
            !first["instructions"]
                .as_str()
                .unwrap()
                .contains(['\u{202e}', '\x1b'])
        );
        let list = self.req("GET", BASE, Value::Null, 200).await;
        assert_eq!(list["challenges"][0]["id"], id);
        assert!(!list.to_string().contains("prompt-canary"));
        let answer = format!("{path}/answer");
        let choice = json!({"round":1,"answers":["app",""]});
        self.req("POST", &answer, json!({"round":1,"answers":["app"]}), 400)
            .await;
        let (one, two) = tokio::join!(
            call(&self.app, "POST", &answer, ADMIN_SESSION, choice.clone()),
            call(&self.app, "POST", &answer, ADMIN_SESSION, choice)
        );
        assert!(matches!((one.0, two.0), (204, 409) | (409, 204)));
        let second = self.wait(&path, "waiting", Some(2)).await;
        assert_eq!(second["prompts"][0]["text"], "Code?");
        assert!(!second.to_string().contains("Method?"));
        self.req("POST", &answer, json!({"round":2,"answers":[CODE]}), 204)
            .await;
        let done = self.wait(&path, "succeeded", None).await;
        assert!(done.get("prompts").is_none());
    }
}

#[tokio::test]
async fn check_survives_initial_deadline_and_never_replays_answers() {
    let f = Fixture::new(false).await;
    f.req("POST", &format!("{}/check", f.path), json!({}), 409)
        .await;
    let id = f.check().await;
    let checks = format!("{}/ssh-checks", f.path);
    f.req("POST", &checks, json!({}), 409).await;
    let path = format!("{BASE}/{id}");
    f.wait(&path, "waiting", Some(1)).await;
    assert_eq!(call(&f.app, "GET", &path, "", Value::Null).await.0, 401);
    assert_eq!(call(&f.app, "GET", &path, OTHER, Value::Null).await.0, 404);
    assert_eq!(
        call(&f.app, "POST", &format!("{path}/reject"), SECOND, json!({}))
            .await
            .0,
        409
    );
    sleep(Duration::from_millis(1100)).await;
    f.complete(&id).await;
    f.wait(&format!("{checks}/{id}"), "succeeded", None).await;
    let app = f.req("GET", &f.path, Value::Null, 200).await;
    assert_eq!(app["connection_state"]["state"], "connected", "{app}");
    let events = f
        .store
        .list_admin_auth_events(None, None, 200)
        .await
        .unwrap();
    let audit = format!("{events:?}");
    for secret in [CODE, "prompt-canary", "fixture-password"] {
        assert!(!audit.contains(secret));
    }
}

#[tokio::test]
async fn cancellation_configuration_change_and_logout_end_pending_requests() {
    let f = Fixture::new(false).await;
    let id = f.check().await;
    let path = format!("{BASE}/{id}");
    f.wait(&path, "waiting", Some(1)).await;
    let cancelled = f
        .req(
            "DELETE",
            &format!("{}/ssh-checks/{id}", f.path),
            Value::Null,
            200,
        )
        .await;
    assert_eq!(cancelled["status"], "cancelled");
    f.req(
        "POST",
        &format!("{path}/answer"),
        json!({"round":1,"answers":["app",""]}),
        409,
    )
    .await;
    let id = f.check().await;
    let path = format!("{BASE}/{id}");
    f.wait(&path, "waiting", Some(1)).await;
    let app = f.req("GET", &f.path, Value::Null, 200).await;
    let mut cfg = app["config"].clone();
    cfg["user"] = json!("changed");
    let update = json!({"config":cfg,"expected_config_version":app["config_version"]});
    f.req("PATCH", &f.path, update, 200).await;
    f.wait(&path, "failed", None).await;
    let f = Fixture::new(false).await;
    let id = f.check().await;
    f.wait(&format!("{BASE}/{id}"), "waiting", Some(1)).await;
    f.store
        .revoke_admin_session(&hash_token(ADMIN_SESSION))
        .await
        .unwrap();
    sleep(Duration::from_millis(1500)).await;
    // Only the verified management session can see the terminal status.
    let other = call(&f.app, "GET", BASE, SECOND, Value::Null).await;
    assert_eq!(other.1["challenges"], json!([]));
    // The first check must have released the application slot on logout.
    let next = call(
        &f.app,
        "POST",
        &format!("{}/ssh-checks", f.path),
        SECOND,
        json!({}),
    )
    .await;
    assert_eq!(next.0, 202);
    let path = format!(
        "{}/ssh-checks/{}",
        f.path,
        next.1["check_id"].as_str().unwrap()
    );
    assert_eq!(
        call(&f.app, "DELETE", &path, SECOND, Value::Null).await.0,
        200
    );
}

#[tokio::test]
async fn inventory_requires_ownership_and_separate_grant_action() {
    let f = Fixture::with_mode("inventory").await;
    let path = format!("{}/assets", f.path);
    let asset = json!({"asset_id":ASSET,"account":"deploy","name":"app-01"});
    let mut bad = asset.clone();
    bad["agent_allowed"] = json!(true);
    f.req("POST", &path, json!({"assets":[bad]}), 400).await;
    f.req("POST", &path, json!({"assets":[asset]}), 204).await;
    let rows = f.req("GET", &path, Value::Null, 200).await;
    let row = &rows["assets"][0];
    assert_eq!(row["agent_allowed"], false);
    assert!(row.get("grant_id").is_none());
    let id = &row["id"];
    assert_ne!(id, ASSET);
    for (method, body) in [
        ("GET", Value::Null),
        ("PATCH", json!({"ids":[id],"agent_allowed":true})),
        ("DELETE", json!({"ids":[id]})),
    ] {
        let (code, data) = call(&f.app, method, &path, OTHER, body).await;
        assert!(matches!(code, 403 | 404));
        assert!(!data.to_string().contains(ASSET));
    }
    f.req(
        "PATCH",
        &path,
        json!({"ids":[id],"agent_allowed":true,"favorite":true}),
        400,
    )
    .await;
    f.req("PATCH", &path, json!({"ids":[id],"favorite":true}), 204)
        .await;
    f.req("PATCH", &path, json!({"ids":[id],"group":"dev"}), 204)
        .await;
    let rows = f.req("GET", &path, Value::Null, 200).await;
    assert_eq!(rows["assets"][0]["favorite"], true);
    assert_eq!(rows["assets"][0]["group"], "dev");
    assert_eq!(rows["assets"][0]["agent_allowed"], false);
    let legacy = Fixture::new(true).await;
    legacy
        .req("GET", &format!("{}/assets", legacy.path), Value::Null, 404)
        .await;
}

#[tokio::test]
async fn menu_requires_a_consumed_same_origin_ticket_and_new_login() {
    personal_terminal("menu", false).await;
}

#[tokio::test]
async fn inventory_can_open_personal_menu_without_an_asset_or_grant() {
    personal_terminal("inventory", false).await;
}

#[tokio::test]
async fn selected_personal_terminal_binds_target_until_deletion_without_agent_grant() {
    personal_terminal("inventory", true).await;
}

async fn personal_terminal(mode: &str, selected: bool) {
    use futures_util::SinkExt;
    use tokio_tungstenite::{
        connect_async,
        tungstenite::{Message, client::IntoClientRequest},
    };
    let f = Fixture::with_mode(mode).await;
    let menu = format!("{}/ssh-menu", f.path);
    f.req("POST", &menu, json!({}), 409).await;
    let check = f.check().await;
    f.complete(&check).await;
    let assets = format!("{}/assets", f.path);
    let mut dest = json!({});
    if selected {
        f.req("POST", &menu, json!({"asset":null}), 400).await;
        f.req("POST", &menu, json!({"asset":ASSET,"account":"other"}), 400)
            .await;
        f.req(
            "POST",
            &assets,
            json!({"assets":[{"asset_id":ASSET,"name":"app-01","account":"deploy"}]}),
            204,
        )
        .await;
        f.req("POST", &menu, json!({"asset":ASSET}), 404).await;
        dest["asset"] = f.req("GET", &assets, Value::Null, 200).await["assets"][0]["id"].clone();
    }
    let ticket = f.req("POST", &menu, dest.clone(), 200).await;
    let id = ticket["connection_id"].as_str().unwrap();
    assert_ne!(id, check);
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!(
        "ws://{}/api/v1/account/ssh-menu/{id}",
        listener.local_addr().unwrap()
    );
    let router = f.app.clone();
    let http = tokio::spawn(async move { axum::serve(listener, router).await.unwrap() });
    let connect = |origin: &str, token: &str| {
        let mut req = url.clone().into_client_request().unwrap();
        req.headers_mut().insert("host", HOST.parse().unwrap());
        req.headers_mut().insert("origin", origin.parse().unwrap());
        req.headers_mut()
            .insert("cookie", format!("veilway_admin={token}").parse().unwrap());
        connect_async(req)
    };
    assert!(connect("https://wrong.test", ADMIN_SESSION).await.is_err());
    assert!(connect(ORIGIN, SECOND).await.is_err());
    let (mut socket, _) = connect(ORIGIN, ADMIN_SESSION).await.unwrap();
    assert!(connect(ORIGIN, ADMIN_SESSION).await.is_err());
    let details = f.wait(&format!("{BASE}/{id}"), "waiting", Some(1)).await;
    if selected {
        assert_eq!(details["asset_id"], ASSET);
        assert_eq!(details["account"], "deploy");
        assert_eq!(details["asset_name"], "app-01");
    } else {
        assert!(details.get("asset_id").is_none());
    }
    f.complete(id).await;
    timeout(Duration::from_secs(5), async {
        let mut output = Vec::new();
        loop {
            match socket.next().await.unwrap().unwrap() {
                Message::Text(msg) if msg.contains("ready") => {
                    socket
                        .send(Message::Text(r#"{"cols":120,"rows":31}"#.into()))
                        .await
                        .unwrap();
                    socket
                        .send(Message::Binary(b"asset-1\r".to_vec().into()))
                        .await
                        .unwrap();
                }
                Message::Binary(bytes) => {
                    output.extend_from_slice(&bytes);
                    if output.ends_with(b"asset-1\r") {
                        break;
                    }
                }
                Message::Close(_) => panic!("terminal closed before echo"),
                _ => {}
            }
        }
        if selected {
            assert_eq!(output, b"asset: [REDACTED]\r\nasset-1\r");
            let rows = f.req("GET", &assets, Value::Null, 200).await;
            assert!(rows["assets"][0]["last_used_at"].is_number());
            assert_eq!(rows["assets"][0]["agent_allowed"], false);
            f.req("DELETE", &assets, json!({"ids":[dest["asset"]]}), 204)
                .await;
        } else {
            assert_eq!(output, b"menu: [REDACTED]\r\nasset-1\r");
            f.store
                .revoke_admin_session(&hash_token(ADMIN_SESSION))
                .await
                .unwrap();
        }
        while let Some(Ok(msg)) = socket.next().await {
            if msg.is_close() {
                break;
            }
        }
    })
    .await
    .unwrap();
    let events = f
        .store
        .list_admin_auth_events(None, None, 200)
        .await
        .unwrap();
    for action in ["ssh.menu.opened", "ssh.menu.closed"] {
        assert!(
            events
                .iter()
                .any(|event| event.action == action && event.request_id == id)
        );
    }
    assert!(!format!("{events:?}").contains("asset-1"));
    http.abort();
}

#[tokio::test]
async fn unanswered_round_expires_and_replaces_previous_success() {
    let f = Fixture::new(false).await;
    f.complete(&f.check().await).await;
    let id = f.check().await;
    let challenge = format!("{BASE}/{id}");
    f.wait(&challenge, "waiting", Some(1)).await;
    sleep(Duration::from_secs(15)).await;
    let state = f
        .wait(&format!("{}/ssh-checks/{id}", f.path), "failed", None)
        .await;
    assert_eq!(state["message"], "SSH interaction timed out");
    f.req(
        "POST",
        &format!("{challenge}/answer"),
        json!({"round":1,"answers":["app",""]}),
        409,
    )
    .await;
    let app = f.req("GET", &f.path, Value::Null, 200).await;
    assert_eq!(app["connection_state"]["state"], "failed");
}

#[path = "jump_sync.rs"]
mod jump_sync;
