//! A real signed WebSocket and a real SSH session on each side of the gateway.
//! The loopback peer models KoKo's fixed-asset login and never runs commands.
use super::{
    ssh_browser::{HOST, ORIGIN, call},
    *,
};
use futures_util::SinkExt;
use russh::{
    Channel, ChannelMsg, MethodKind, MethodSet, client,
    keys::{
        Algorithm, HashAlg, PrivateKey, PrivateKeyWithHashAlg, PublicKey, PublicKeyOrCertificate,
        ssh_key::rand_core::UnwrapErr,
    },
    server::{self, Auth},
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt, DuplexStream, duplex},
    net::{TcpListener, TcpStream},
    time::{sleep, timeout},
};
use tokio_tungstenite::{
    WebSocketStream, client_async,
    tungstenite::{Error, Message, client::IntoClientRequest},
};
use veilway_domain::{ApplicationConnectionState, DpopReplayPolicy};
use veilway_transport::{SshHostKey, admin_auth::AdminAuth, agent_auth::AgentAuth};

#[path = "ssh_interactive_tunnel/restricted.rs"]
mod restricted;

const ASSET: &str = "4405ae64-2a21-43d6-89df-a13f35182bb9";
const OTP: &str = "otp-canary-615321";
const TEST_KEY: &str = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ";

fn key() -> PrivateKey {
    PrivateKey::random(&mut UnwrapErr(getrandom::SysRng), Algorithm::Ed25519).unwrap()
}

struct Peer {
    events: tokio::sync::mpsc::UnboundedSender<String>,
    outcome: Outcome,
    checking: bool,
    held: Option<russh::ChannelId>,
}

impl server::Handler for Peer {
    type Error = russh::Error;

    async fn auth_password(&mut self, user: &str, password: &str) -> Result<Auth, Self::Error> {
        if self.outcome == Outcome::ControlledSsh
            || (self.checking
                && matches!(
                    self.outcome,
                    Outcome::RestrictedInventory | Outcome::ControlledJump
                ))
        {
            // Checking the inventory validates KoKo without selecting an asset.
            assert_eq!(user, "alice");
        } else {
            assert_eq!(user, format!("alice#deploy#{ASSET}"));
        }
        assert_eq!(password, "fixture-password");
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
        if self.outcome.generated() {
            // Match KoKo v4.10.16, including its echo=true flag and option numbering.
            let answers = response.map(|items| items.collect::<Vec<_>>());
            return Ok(match answers.as_deref() {
                None if self.outcome == Outcome::Auto => Auth::Partial {
                    name: "alice".into(),
                    instructions: "Please Select MFA Option".into(),
                    prompts: vec![("\n1. SMS\n2. OTP\nOption> ".into(), true)].into(),
                },
                a if a.is_none() || a.is_some_and(|v| v == ["2"]) => Auth::Partial {
                    name: "alice".into(),
                    instructions: "Please Enter MFA Code.".into(),
                    prompts: vec![("[OTP Code]: ".into(), true)].into(),
                },
                Some([value])
                    if veilway_transport::totp::verify_code(
                        TEST_KEY,
                        std::str::from_utf8(value).unwrap(),
                        OffsetDateTime::now_utc().unix_timestamp(),
                    )
                    .unwrap()
                    .is_some() =>
                {
                    self.events.send("answered".into()).unwrap();
                    Auth::Accept
                }
                _ => Auth::reject(),
            });
        }
        match response {
            None => Ok(Auth::Partial {
                name: "test".into(),
                instructions: "prompt-canary".into(),
                prompts: vec![("Code?".into(), true)].into(),
            }),
            Some(items) => {
                self.events.send("answered".into()).unwrap();
                assert_eq!(items.collect::<Vec<_>>(), [OTP]);
                Ok(Auth::Accept)
            }
        }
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

    async fn exec_request(
        &mut self,
        id: russh::ChannelId,
        command: &[u8],
        session: &mut server::Session,
    ) -> Result<(), Self::Error> {
        self.events
            .send(String::from_utf8(command.to_vec()).unwrap())
            .unwrap();
        session.channel_success(id)?;
        if command == b"hold"
            || (self.outcome == Outcome::RestrictedInventory && command == b"uname -a")
        {
            // Keep an active command open until the owner revokes this target.
            self.held = Some(id);
            return Ok(());
        }
        session.data(id, command.to_vec())?;
        session.exit_status_request(
            id,
            if self.outcome.restricted() {
                0
            } else if command == b"first" {
                7
            } else {
                8
            },
        )?;
        session.close(id)
    }

    async fn channel_eof(
        &mut self,
        id: russh::ChannelId,
        _: &mut server::Session,
    ) -> Result<(), Self::Error> {
        if self.outcome.restricted() && self.held == Some(id) {
            self.events.send("stdin closed".into()).unwrap();
        }
        Ok(())
    }

    async fn data(
        &mut self,
        _: russh::ChannelId,
        _: &[u8],
        _: &mut server::Session,
    ) -> Result<(), Self::Error> {
        self.events.send("unexpected stdin".into()).unwrap();
        Ok(())
    }

    async fn shell_request(
        &mut self,
        id: russh::ChannelId,
        s: &mut server::Session,
    ) -> Result<(), Self::Error> {
        self.events.send("unexpected shell".into()).unwrap();
        s.channel_success(id)
    }

    async fn subsystem_request(
        &mut self,
        id: russh::ChannelId,
        _: &str,
        s: &mut server::Session,
    ) -> Result<(), Self::Error> {
        self.events.send("unexpected subsystem".into()).unwrap();
        s.channel_success(id)
    }

    async fn pty_request(
        &mut self,
        id: russh::ChannelId,
        _: &str,
        _: u32,
        _: u32,
        _: u32,
        _: u32,
        _: &[(russh::Pty, u32)],
        s: &mut server::Session,
    ) -> Result<(), Self::Error> {
        self.events.send("unexpected PTY".into()).unwrap();
        s.channel_success(id)
    }
}

struct GatewayKey(PublicKey);
impl client::Handler for GatewayKey {
    type Error = russh::Error;
    async fn check_server_key(
        &mut self,
        key: &PublicKeyOrCertificate,
    ) -> Result<bool, Self::Error> {
        Ok(
            matches!(key, PublicKeyOrCertificate::PublicKey { key, .. } if key.key_data() == self.0.key_data()),
        )
    }
}

// Mirror the Agent's binary data and EOF framing. The verification text belongs
// exclusively to the browser and cannot appear in this byte stream.
async fn bridge(mut socket: WebSocketStream<TcpStream>, mut stream: DuplexStream) {
    let mut buffer = [0; 16385];
    let mut eof = false;
    loop {
        tokio::select! {
            read = stream.read(&mut buffer[1..]), if !eof => {
                let n = read.unwrap();
                eof = n == 0;
                buffer[0] = u8::from(eof);
                if socket.send(Message::Binary(buffer[..=n].to_vec().into())).await.is_err() { break; }
            }
            msg = socket.next() => match msg {
                Some(Ok(Message::Binary(data))) => match data.as_ref() {
                    [0, bytes @ ..] => if stream.write_all(bytes).await.is_err() { break; },
                    [1] => { let _ = stream.shutdown().await; },
                    _ => panic!("unexpected frame"),
                },
                Some(Ok(Message::Ping(_))) => { let _ = socket.flush().await; }
                Some(Ok(Message::Text(_))) => panic!("unexpected text on SSH transport"),
                _ => break,
            }
        }
    }
}

struct Agent<'a> {
    app: &'a axum::Router,
    endpoint: std::net::SocketAddr,
    id: &'a str,
    token: &'a str,
    identity: Arc<PrivateKey>,
}

impl Agent<'_> {
    async fn get(&self, resource: &str) -> (u16, Value) {
        device_request(
            self.app,
            ORIGIN,
            "GET",
            &format!("/api/v1/applications/{}/{resource}", self.id),
            Some(self.token),
            Value::Null,
        )
        .await
    }

    async fn open(&self, asset: Option<&str>) -> Result<(String, WebSocketStream<TcpStream>), u16> {
        let path = format!("/api/v1/applications/{}/tunnel", self.id);
        let query = asset.map(|id| format!("?asset={id}")).unwrap_or_default();
        let mut nonce = None;
        for attempt in 0..2 {
            let mut request = format!("ws://{HOST}{path}{query}")
                .into_client_request()
                .unwrap();
            let proof = agent_identity::proof(
                "GET",
                &format!("{ORIGIN}{path}"),
                Some(self.token),
                nonce.as_deref(),
            );
            let headers = request.headers_mut();
            headers.insert(
                "authorization",
                format!("DPoP {}", self.token).parse().unwrap(),
            );
            headers.insert("dpop", proof.parse().unwrap());
            headers.insert(
                "veilway-ssh-public-key",
                self.identity
                    .public_key()
                    .to_openssh()
                    .unwrap()
                    .parse()
                    .unwrap(),
            );
            let tcp = TcpStream::connect(self.endpoint).await.unwrap();
            match client_async(request, tcp).await {
                Ok((socket, response)) => {
                    assert_eq!(response.headers()["veilway-ssh-interactive"], "1");
                    let connection = response.headers()["veilway-connection-id"]
                        .to_str()
                        .unwrap();
                    return Ok((connection.to_owned(), socket));
                }
                Err(Error::Http(response)) if attempt == 0 && response.status() == 401 => {
                    nonce = Some(
                        response.headers()["dpop-nonce"]
                            .to_str()
                            .unwrap()
                            .to_owned(),
                    );
                }
                Err(Error::Http(response)) => return Err(response.status().as_u16()),
                Err(error) => panic!("SSH upgrade failed {error}"),
            }
        }
        unreachable!()
    }

    async fn assert_denied(&self, asset: &str) {
        let (status, body) = self.get(&format!("connection?asset={asset}")).await;
        assert_eq!(status, 403, "{body}");
        assert_eq!(self.open(Some(asset)).await.unwrap_err(), 403);
    }

    async fn assert_discovery(&self, mode: Option<&str>) {
        for tool in ["applications.list", "applications.describe"] {
            let arguments = if tool == "applications.list" {
                json!({})
            } else {
                json!({"application_id": self.id})
            };
            let (status, response) = device_request(
                self.app,
                ORIGIN,
                "POST",
                "/mcp",
                Some(self.token),
                json!({"jsonrpc":"2.0","id":uuid::Uuid::new_v4(),"method":"tools/call",
                    "params":{"name":tool,"arguments":arguments}}),
            )
            .await;
            assert_eq!(status, 200, "{response}");
            for secret in [ASSET, "fixture-password", "hidden"] {
                assert!(!response.to_string().contains(secret));
            }
            let result = &response["result"];
            if mode.is_none() && tool == "applications.describe" {
                assert_eq!(result["isError"], true, "{response}");
                continue;
            }
            let text = result["content"][0]["text"].as_str().unwrap();
            let body: Value = serde_json::from_str(text).unwrap();
            let entry = if tool == "applications.list" {
                let rows = body["applications"].as_array().unwrap();
                if mode.is_none() {
                    assert!(rows.is_empty());
                    continue;
                }
                assert_eq!(rows.len(), 1);
                assert_eq!(rows[0]["id"], self.id);
                &rows[0]
            } else {
                assert_eq!(body["application_id"], self.id);
                &body
            };
            assert_eq!(entry["jumpserver_mode"].as_str(), mode, "{response}");
        }
    }
}

async fn grant_inventory(agent: &Agent<'_>, path: &str) -> String {
    let admin =
        async |method: &str, body: Value| call(agent.app, method, path, ADMIN_SESSION, body).await;
    let row = json!({"asset_id": ASSET, "name":"web-1", "address":"192.0.2.1", "account":"deploy", "group":"A"});
    // Each account is authorized separately, even on the same KoKo asset.
    let mut hidden = row.clone();
    hidden["account"] = json!("hidden");
    let mut other = row.clone();
    other["asset_id"] = json!(uuid::Uuid::new_v4());
    other["name"] = json!("db-2");
    other["account"] = json!("backup");
    let mut invalid = row.clone();
    invalid["account"] = json!("deploy#override");
    assert_eq!(admin("POST", json!({"assets":[invalid]})).await.0, 400);
    let (status, body) = admin("POST", json!({"assets":[row,hidden,other]})).await;
    assert_eq!(status, 204, "{body}");
    let (status, body) = admin("GET", Value::Null).await;
    assert_eq!(status, 200, "{body}");
    let rows = body["assets"].as_array().unwrap();
    assert_eq!(rows.len(), 3);
    assert!(
        rows.iter()
            .all(|row| row["agent_allowed"] == false && row.get("grant_id").is_none())
    );
    let local = |account: &str| {
        rows.iter().find(|row| row["account"] == account).unwrap()["id"]
            .as_str()
            .unwrap()
    };
    let selected = local("deploy");
    assert_ne!(selected, ASSET);
    agent.assert_discovery(None).await;
    agent.assert_denied(selected).await;
    let (status, body) = admin(
        "PATCH",
        json!({"ids":[selected,local("backup")],"agent_allowed":true}),
    )
    .await;
    assert_eq!(status, 204, "{body}");
    agent.assert_discovery(Some("inventory")).await;
    let (status, page) = agent.get("assets?q=DePloY&offset=0&limit=1").await;
    assert_eq!(status, 200, "{page}");
    assert_eq!(
        page,
        json!({"assets":[{"id":selected, "name":"web-1", "address":"192.0.2.1", "account":"deploy", "group":"A"}],"total":1})
    );
    let (status, page) = agent.get("assets?offset=1&limit=1").await;
    assert_eq!(status, 200, "{page}");
    assert_eq!(page["assets"].as_array().unwrap().len(), 1);
    assert_eq!(page["total"], 2);
    assert_eq!(
        agent.get("assets?q=hidden").await.1,
        json!({"assets":[],"total":0})
    );
    assert_eq!(agent.get("assets?limit=101").await.0, 400);
    let (status, description) = agent.get("connection").await;
    assert_eq!(status, 200, "{description}");
    assert_eq!(description["parameters"]["asset_required"], true);
    assert_eq!(agent.open(None).await.unwrap_err(), 403);
    agent.assert_denied(local("hidden")).await;
    agent.assert_denied(ASSET).await;
    selected.to_owned()
}

async fn command(mut channel: Channel<client::Msg>, command: &str, expected_exit: u32) {
    channel.exec(true, command).await.unwrap();
    let mut data = Vec::new();
    let mut exit = None;
    while let Some(message) = channel.wait().await {
        match message {
            ChannelMsg::Data { data: bytes } => data.extend_from_slice(&bytes),
            ChannelMsg::ExitStatus { exit_status } => exit = Some(exit_status),
            _ => {}
        }
    }
    assert_eq!(data, command.as_bytes());
    assert_eq!(exit, Some(expected_exit));
}

#[derive(Clone, Copy, PartialEq)]
enum Outcome {
    Answer,
    Confirm,
    Auto,
    Disable,
    Revoke,
    Disconnect,
    Expire,
    Menu,
    Inventory,
    Regrant,
    ControlledSsh,
    ControlledJump,
    RestrictedDirect,
    RestrictedInventory,
}

impl Outcome {
    fn controlled(self) -> bool {
        matches!(self, Self::ControlledSsh | Self::ControlledJump)
    }
    fn restricted(self) -> bool {
        self.controlled() || matches!(self, Self::RestrictedDirect | Self::RestrictedInventory)
    }

    fn generated(self) -> bool {
        matches!(self, Self::Confirm | Self::Auto | Self::Disable)
    }
}

async fn exercise(outcome: Outcome) {
    let inventory = matches!(
        outcome,
        Outcome::Inventory
            | Outcome::Regrant
            | Outcome::RestrictedInventory
            | Outcome::ControlledJump
    );
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let host = key();
    let pin = host.public_key().fingerprint(HashAlg::Sha256).to_string();
    let (events, mut received) = tokio::sync::mpsc::unbounded_channel();
    let peer = tokio::spawn(async move {
        let cfg = server::Config {
            keys: vec![host],
            auth_rejection_time: Duration::ZERO,
            ..Default::default()
        };
        let cfg = Arc::new(cfg);
        for checking in [true, false] {
            if checking && !outcome.restricted() {
                continue;
            }
            let (stream, _) = listener.accept().await.unwrap();
            let handler = Peer {
                events: events.clone(),
                outcome,
                checking,
                held: None,
            };
            let running = server::run_stream(cfg.clone(), stream, handler)
                .await
                .unwrap();
            let _ = running.await;
        }
    });

    let dir = tempfile::tempdir().unwrap();
    let store = Arc::new(
        SqliteStore::with_master_key(
            veilway_persistence::connect_and_migrate("sqlite::memory:")
                .await
                .unwrap(),
            veilway_persistence::MasterKey::from_bytes([42; 32]),
        )
        .with_recording_dir(dir.path().join("recordings")),
    );
    let auth = AgentAuth::new(
        agent_identity::token_service(agent_identity::AUDIENCE),
        ORIGIN.into(),
        30,
        DpopReplayPolicy::default(),
    )
    .unwrap();
    let (app, store) =
        app_with_agent_auth(None, AdminAuth::local(ORIGIN, true).unwrap(), store, auth).await;
    let app = app.layer(axum::Extension(SshHostKey::load(dir.path()).unwrap()));
    let user = agent_identity::seed_local_admin(&store).await;
    let admin_post =
        async |path: &str, body: Value| call(&app, "POST", path, ADMIN_SESSION, body).await;
    let (device, token) = enroll_device(&app, &user.id.to_string(), ORIGIN, &admin_post).await;
    let slug = format!("ws-{}", user.id);
    let base = format!("/api/v1/workspaces/{slug}");
    if outcome.restricted() {
        let ws = store.get_workspace_by_slug(&slug).await.unwrap();
        store
            .update_execution_log_policy(
                ws.id,
                None,
                &veilway_persistence::execution_logs::ExecutionLogPolicy {
                    record_protocol_content: true,
                    record_terminal_output: outcome.controlled(),
                    ..Default::default()
                },
            )
            .await
            .unwrap();
    }
    let target = match outcome {
        Outcome::Menu => json!({"mode":"menu"}),
        _ if inventory => json!({"mode":"inventory"}),
        _ => json!({"mode":"direct", "account":"deploy", "asset_id":ASSET}),
    };
    let app_path = format!("{base}/applications");
    let mut payload = json!({
        "name":"Test JumpServer", "type_id":"ssh-tunnel",
        "config":{
            "host":"127.0.0.1", "port":port, "host_key_sha256":pin,
            "user":"alice", "authentication":"password", "profile":"jumpserver",
            "jumpserver":target,
            "interactive_auth":"require_input", "interactive_timeout_seconds":15,
            "connect_timeout_seconds":2, "ssh_reuse":outcome != Outcome::Menu,
            "session_timeout_seconds":if outcome == Outcome::Expire { 2 } else { 30 },
        },
        "inline_credentials":{"primary":{"type":"password","username":"alice","password":"fixture-password"}},
        "policy":{"enabled":true,"max_duration_seconds":30}
    });
    if outcome.restricted() {
        if outcome == Outcome::ControlledSsh {
            payload["config"]["profile"] = json!("standard");
            payload["config"]
                .as_object_mut()
                .unwrap()
                .remove("jumpserver");
        }
        payload["config"]["access_policy"] = if outcome == Outcome::ControlledJump {
            // Exercise template-driven reviews through the JumpServer inventory route.
            payload["config"]["permission_template"] = json!({"id":"shell-diagnostic","version":1,"follow":true,"overrides":{"deny":[],"approve":["system"],"ai":false}});
            let mut policy = restricted::controlled_policy();
            policy["controlled"]["approve"] = json!([]);
            policy
        } else if outcome.controlled() {
            restricted::controlled_policy()
        } else {
            restricted::policy()
        };
        let mut invalid = payload.clone();
        invalid["config"]["access_policy"]["allow_shell"] = json!(!outcome.controlled());
        assert_eq!(admin_post(&app_path, invalid).await.0, 400);
    } else if outcome != Outcome::Menu {
        payload["config"]["access_policy"] = json!({"kind":"transparent"});
    }
    let mut totp_path = String::new();
    if outcome.generated() {
        let (status, credential) = admin_post(
            &format!("{base}/credentials"),
            json!({"name":"KoKo", "kind":"totp","data":{"secret":TEST_KEY}}),
        )
        .await;
        assert_eq!(status, 201, "{credential}");
        let key_id = credential["id"].as_str().unwrap();
        totp_path = format!("{base}/credentials/{key_id}");
        payload["config"]["totp_mode"] = json!("auto");
        payload["credential_bindings"] = json!({"totp":format!("cred_{key_id}")});
        assert_eq!(admin_post(&app_path, payload.clone()).await.0, 400);
        if outcome == Outcome::Auto {
            payload["config"]["interactive_auth"] = json!("if_requested");
        } else {
            payload["config"]["totp_mode"] = json!("confirm");
        }
        let mut missing = payload.clone();
        missing["credential_bindings"] = json!({});
        assert_eq!(admin_post(&app_path, missing).await.0, 400);
    }
    if inventory {
        let mut invalid = payload.clone();
        invalid["config"]["jumpserver"]["asset_id"] = json!(ASSET);
        assert_eq!(admin_post(&app_path, invalid).await.0, 400);
    }
    let (status, created) = admin_post(&app_path, payload).await;
    assert_eq!(status, 201, "{created}");
    let id = created["id"].as_str().unwrap();
    if outcome.generated() {
        let (status, detail) = call(
            &app,
            "GET",
            &format!("{app_path}/{id}"),
            ADMIN_SESSION,
            Value::Null,
        )
        .await;
        assert_eq!(status, 200, "{detail}");
        assert_eq!(detail["credential_bindings"]["totp"]["kind"], "totp");
        assert!(!detail.to_string().contains(TEST_KEY));
        let (status, usage) = call(
            &app,
            "GET",
            &format!("{totp_path}/usage"),
            ADMIN_SESSION,
            Value::Null,
        )
        .await;
        assert_eq!(status, 200, "{usage}");
        assert_eq!(usage["total_references"], 1);
        assert_eq!(
            call(&app, "DELETE", &totp_path, ADMIN_SESSION, Value::Null)
                .await
                .0,
            409
        );
    }
    if outcome.restricted() {
        restricted::verify_policy(&app, &format!("{app_path}/{id}")).await;
        assert_eq!(received.recv().await.as_deref(), Some("answered"));
    } else {
        let workspace = store.get_workspace_by_slug(&slug).await.unwrap();
        store
            .set_application_connection_state(
                workspace.id,
                id.parse().unwrap(),
                1,
                ApplicationConnectionState::Connected {
                    checked_config_version: 1,
                    checked_at: OffsetDateTime::now_utc(),
                    latency_ms: None,
                    message: None,
                },
            )
            .await
            .unwrap();
    }

    let http = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let endpoint = http.local_addr().unwrap();
    let router = app.clone();
    let service = tokio::spawn(async move { axum::serve(http, router).await.unwrap() });
    let agent = Agent {
        app: &app,
        endpoint,
        id,
        token: &token,
        identity: Arc::new(key()),
    };
    let assets = format!("{app_path}/{id}/assets");
    let selected = if inventory {
        Some(grant_inventory(&agent, &assets).await)
    } else {
        None
    };
    let resource = selected.as_ref().map_or_else(
        || "connection".to_owned(),
        |id| format!("connection?asset={id}"),
    );
    let (status, description) = agent.get(&resource).await;
    if outcome == Outcome::Menu {
        assert_eq!(status, 403, "{description}");
        agent.assert_discovery(None).await;
        assert_eq!(agent.open(None).await.unwrap_err(), 403);
        peer.abort();
        service.abort();
        return;
    }
    assert_eq!(status, 200, "{description}");
    assert_eq!(description["protocol"], "ssh");
    let params = &description["parameters"];
    if outcome.restricted() {
        assert_eq!(params["access_summary"]["kind"], "ssh_restricted");
        assert_eq!(
            params["access_summary"]["exec"],
            if outcome.controlled() {
                "controlled"
            } else {
                "fixed"
            }
        );
    }
    assert_eq!(params["exec_only"], !outcome.controlled());
    assert_eq!(
        params["interactive_auth"],
        if outcome == Outcome::Auto {
            "if_requested"
        } else {
            "require_input"
        }
    );
    assert!(!description.to_string().contains(TEST_KEY));
    assert!(!description.to_string().contains("cred_"));
    assert_eq!(params["interactive_timeout_seconds"], 15);
    assert_eq!(params["ssh_reuse"], true);
    if let Some(selected) = &selected {
        assert_eq!(params["asset"]["id"], *selected);
        assert_eq!(params["asset"]["account"], "deploy");
        assert!(!params.to_string().contains(ASSET));
    } else if matches!(outcome, Outcome::Answer | Outcome::RestrictedDirect) {
        // A caller cannot rewrite a fixed-asset application's target.
        agent.assert_discovery(Some("direct")).await;
        agent.assert_denied(ASSET).await;
    }
    assert!(!description.to_string().contains("fixture-password"));
    let gateway = PublicKey::from_openssh(params["host_key"].as_str().unwrap()).unwrap();

    let (connection, socket) = agent.open(selected.as_deref()).await.unwrap();
    let (client_io, bridge_io) = duplex(65536);
    let pump = tokio::spawn(bridge(socket, bridge_io));
    let mut ssh = client::connect_stream(
        Arc::new(client::Config::default()),
        client_io,
        GatewayKey(gateway),
    )
    .await
    .unwrap();
    assert!(
        ssh.authenticate_publickey(
            params["username"].as_str().unwrap(),
            PrivateKeyWithHashAlg::new(agent.identity.clone(), None)
        )
        .await
        .unwrap()
        .success()
    );

    let challenge = format!("/api/v1/account/ssh-challenges/{connection}");
    let audit = format!("{base}/connection-sessions/{connection}");
    let get = async |path: &str| call(&app, "GET", path, ADMIN_SESSION, Value::Null).await;
    if outcome != Outcome::Auto {
        loop {
            let (status, detail) = get(&challenge).await;
            if status == 200 && detail["status"] == "waiting" {
                if outcome != Outcome::ControlledSsh {
                    assert_eq!(detail["asset_id"], ASSET);
                    assert_eq!(detail["account"], "deploy");
                }
                assert_eq!(detail["device_id"], device);
                assert_eq!(detail["purpose"], "connection");
                assert_eq!(detail["confirm_totp"] == true, outcome.generated());
                assert!(!detail.to_string().contains(TEST_KEY));
                break;
            }
            assert!(
                !peer.is_finished(),
                "upstream closed before MFA: {}",
                get(&audit).await.1
            );
            sleep(Duration::from_millis(20)).await;
        }
    }
    let answer = format!("{challenge}/answer");
    let input = if outcome.generated() {
        json!({"round":1,"confirm_totp":true})
    } else {
        json!({"round":1,"answers":[OTP]})
    };
    let mut channel = Box::pin(ssh.channel_open_session());
    let delay = if outcome == Outcome::Answer {
        Duration::from_millis(2100)
    } else {
        Duration::from_millis(40)
    };
    if outcome != Outcome::Auto {
        assert!(
            timeout(delay, &mut channel).await.is_err(),
            "channel admitted before verification"
        );
        assert_eq!(get(&audit).await.1["established_at"], Value::Null);
        assert!(received.try_recv().is_err());
    }
    let set_allowed = async |allowed: bool| {
        let (status, body) = call(
            &app,
            "PATCH",
            &assets,
            ADMIN_SESSION,
            json!({"ids":[selected.as_deref().unwrap()],"agent_allowed":allowed}),
        )
        .await;
        assert_eq!(status, 204, "{body}");
    };
    match outcome {
        Outcome::Answer | Outcome::Confirm | Outcome::Auto => {
            if outcome != Outcome::Auto {
                if outcome == Outcome::Confirm {
                    assert_eq!(
                        admin_post(
                            &answer,
                            json!({"round":1,"confirm_totp":true,"answers":["fake"]})
                        )
                        .await
                        .0,
                        400
                    );
                } else {
                    assert_eq!(
                        admin_post(&answer, json!({"round":1,"confirm_totp":true}))
                            .await
                            .0,
                        409
                    );
                }
                assert_eq!(admin_post(&answer, input.clone()).await.0, 204);
            }
            let first = channel.await.unwrap();
            let second = ssh.channel_open_session().await.unwrap();
            tokio::join!(command(first, "first", 7), command(second, "second", 8));
            assert_eq!(received.recv().await.as_deref(), Some("answered"));
            let mut commands = [
                received.recv().await.unwrap(),
                received.recv().await.unwrap(),
            ];
            commands.sort();
            assert_eq!(commands, ["first", "second"]);
            ssh.disconnect(russh::Disconnect::ByApplication, "", "")
                .await
                .unwrap();
        }
        Outcome::ControlledSsh | Outcome::ControlledJump => {
            assert_eq!(admin_post(&answer, input.clone()).await.0, 204);
            restricted::controlled(channel.await.unwrap(), &app, &base).await;
            for expected in ["answered", "id", "uptime", "uptime", "uptime"] {
                assert_eq!(received.recv().await.as_deref(), Some(expected));
            }
            command(ssh.channel_open_session().await.unwrap(), "id -u", 0).await;
            assert_eq!(received.recv().await.as_deref(), Some("id -u"));
            let bad = ssh.channel_open_session().await.unwrap();
            bad.exec(true, "whoami | id").await.unwrap();
            restricted::denied(bad).await;
            if inventory {
                set_allowed(false).await;
            } else {
                ssh.disconnect(russh::Disconnect::ByApplication, "", "")
                    .await
                    .unwrap();
            }
        }
        Outcome::RestrictedDirect | Outcome::RestrictedInventory => {
            assert_eq!(admin_post(&answer, input.clone()).await.0, 204);
            command(channel.await.unwrap(), "id", 0).await;
            assert_eq!(received.recv().await.as_deref(), Some("answered"));
            assert_eq!(received.recv().await.as_deref(), Some("id"));
            restricted::verify_denials(&ssh).await;
            // Rejections must not poison a reusable session. Only the two
            // registered commands may reach the KoKo command handler.
            let mut next = ssh.channel_open_session().await.unwrap();
            if let Some(selected) = selected.as_deref() {
                next.exec(true, "uname -a").await.unwrap();
                assert_eq!(received.recv().await.as_deref(), Some("uname -a"));
                assert_eq!(received.recv().await.as_deref(), Some("stdin closed"));
                next.data_bytes(b"stdin-canary".as_slice()).await.unwrap();
                restricted::wait_for_input_denial(&app, &base, &connection).await;
                set_allowed(false).await;
                agent.assert_denied(selected).await;
                assert_eq!(agent.get("assets").await.1["total"], 1);
                while let Some(message) = next.wait().await {
                    assert!(!matches!(
                        message,
                        ChannelMsg::ExitStatus { exit_status: 0 }
                    ));
                }
                assert!(ssh.channel_open_session().await.is_err());
            } else {
                command(next, "uname -a", 0).await;
                assert_eq!(received.recv().await.as_deref(), Some("uname -a"));
                ssh.disconnect(russh::Disconnect::ByApplication, "", "")
                    .await
                    .unwrap();
            }
        }
        Outcome::Disable => {
            assert_eq!(
                admin_post(&format!("{totp_path}/disable"), json!({}))
                    .await
                    .0,
                200
            );
            assert!(channel.await.is_err());
        }
        Outcome::Revoke => {
            let (status, body) =
                admin_post(&format!("{base}/installations/{device}/revoke"), json!({})).await;
            assert_eq!(status, 200, "{body}");
            assert!(channel.await.is_err());
        }
        Outcome::Inventory => {
            let selected = selected.as_deref().unwrap();
            assert_eq!(admin_post(&answer, input.clone()).await.0, 204);
            command(channel.await.unwrap(), "first", 7).await;
            assert_eq!(received.recv().await.as_deref(), Some("answered"));
            assert_eq!(received.recv().await.as_deref(), Some("first"));
            let mut active = ssh.channel_open_session().await.unwrap();
            active.exec(true, "hold").await.unwrap();
            assert_eq!(received.recv().await.as_deref(), Some("hold"));
            set_allowed(false).await;
            // Keep the application and its other asset authorized. Revoking
            // this row alone must tear down the in-flight command and master.
            agent.assert_denied(selected).await;
            assert_eq!(agent.get("assets").await.1["total"], 1);
            while let Some(message) = active.wait().await {
                assert!(!matches!(
                    message,
                    ChannelMsg::ExitStatus { exit_status: 0 }
                ));
            }
            assert!(ssh.channel_open_session().await.is_err());
        }
        Outcome::Regrant => {
            let path = format!("/api/v1/applications/{id}/tunnel/{connection}/renew");
            let renew = async || {
                device_request(&app, ORIGIN, "POST", &path, Some(&token), Value::Null).await
            };
            assert_eq!(renew().await.0, 204);
            set_allowed(false).await;
            set_allowed(true).await;
            // A fresh grant can authorize a new login, never the pending one.
            assert_eq!(agent.get(&resource).await.0, 200);
            assert_eq!(renew().await.0, 404);
            assert!(channel.await.is_err());
        }
        Outcome::Disconnect => {
            pump.abort();
            assert!(channel.await.is_err());
        }
        Outcome::Expire => assert!(channel.await.is_err()),
        Outcome::Menu => unreachable!(),
    }
    peer.await.unwrap();
    if outcome != Outcome::Disconnect {
        pump.await.unwrap();
    }
    assert!(received.try_recv().is_err(), "unexpected answer or command");
    loop {
        let (status, record) = get(&audit).await;
        assert_eq!(status, 200, "{record}");
        if !record["ended_at"].is_null() {
            assert_eq!(
                record["established_at"].is_string(),
                matches!(
                    outcome,
                    Outcome::Answer
                        | Outcome::Inventory
                        | Outcome::Confirm
                        | Outcome::Auto
                        | Outcome::ControlledSsh
                        | Outcome::ControlledJump
                        | Outcome::RestrictedDirect
                        | Outcome::RestrictedInventory
                ),
                "{record}"
            );
            if outcome == Outcome::Revoke {
                assert_eq!(record["close_reason"], "device_revoked");
            }
            if outcome == Outcome::Expire {
                assert_eq!(record["close_reason"], "session_lifetime_reached");
            }
            if inventory {
                assert_eq!(record["close_reason"], "access_revoked");
                let target = &record["context"]["connection"]["jumpserver_asset"];
                assert_eq!(target["id"].as_str(), selected.as_deref(), "{record}");
                assert_eq!(target["asset_id"], ASSET);
                assert_eq!(target["name"], "web-1");
                assert_eq!(target["account"], "deploy");
            }
            assert!(!record.to_string().contains("prompt-canary"));
            assert!(!record.to_string().contains(TEST_KEY));
            if outcome.controlled() {
                restricted::check_replay(&app, &audit).await;
            } else if outcome.restricted() {
                restricted::verify_audits(&app, &base, id, &connection, inventory, &record).await;
            }
            break;
        }
        sleep(Duration::from_millis(25)).await;
    }
    assert_eq!(admin_post(&answer, input).await.0, 409);
    assert!(get(&challenge).await.1["prompts"].is_null());
    service.abort();
}

#[tokio::test]
async fn totp_automatic_ssh_selects_otp_and_answers_without_a_browser() {
    timeout(Duration::from_secs(15), exercise(Outcome::Auto))
        .await
        .unwrap();
}

#[tokio::test]
async fn totp_confirmation_is_bound_to_one_owner_request() {
    timeout(Duration::from_secs(15), exercise(Outcome::Confirm))
        .await
        .unwrap();
}

#[tokio::test]
async fn totp_disable_cancels_a_waiting_login() {
    timeout(Duration::from_secs(15), exercise(Outcome::Disable))
        .await
        .unwrap();
}

#[tokio::test]
async fn regrant_cannot_renew_or_complete_the_previous_pending_login() {
    timeout(Duration::from_secs(20), exercise(Outcome::Regrant))
        .await
        .unwrap();
}

#[tokio::test]
async fn inventory_exposes_only_granted_accounts_and_revocation_ends_an_active_command() {
    timeout(Duration::from_secs(20), exercise(Outcome::Inventory))
        .await
        .unwrap();
}

#[tokio::test]
async fn checked_menu_application_denies_agent_description_and_websocket() {
    timeout(Duration::from_secs(15), exercise(Outcome::Menu))
        .await
        .unwrap();
}

#[tokio::test]
async fn fixed_asset_exec_waits_for_browser_verification_beyond_the_initial_timeout() {
    timeout(Duration::from_secs(15), exercise(Outcome::Answer))
        .await
        .unwrap();
}

#[tokio::test]
async fn device_revocation_cancels_pending_ssh_login_and_rejects_late_answers() {
    timeout(Duration::from_secs(15), exercise(Outcome::Revoke))
        .await
        .unwrap();
}

#[tokio::test]
async fn tunnel_disconnect_cancels_pending_ssh_login_and_rejects_late_answers() {
    timeout(Duration::from_secs(15), exercise(Outcome::Disconnect))
        .await
        .unwrap();
}

#[tokio::test]
async fn session_lifetime_includes_time_spent_waiting_for_browser_verification() {
    timeout(Duration::from_secs(15), exercise(Outcome::Expire))
        .await
        .unwrap();
}
