use super::*;
use russh::{
    CryptoVec, Disconnect,
    keys::{HashAlg, PrivateKeyWithHashAlg},
};
use tokio::{io::duplex, net::TcpListener, time::timeout};
use veilway_connect::ConnectionDialer;

const FIXTURE_PASSWORD: &str = "public-fixture-secret";

#[derive(Clone, Copy)]
enum End {
    Close,
    Exit,
    Disconnect,
    Limit,
}

struct Upstream(End);

impl server::Handler for Upstream {
    type Error = russh::Error;

    async fn auth_password(
        &mut self,
        _: &str,
        password: &str,
    ) -> Result<server::Auth, Self::Error> {
        Ok(if password == FIXTURE_PASSWORD {
            server::Auth::Accept
        } else {
            server::Auth::reject()
        })
    }

    async fn channel_open_session(
        &mut self,
        _: Channel<server::Msg>,
        _: &mut server::Session,
    ) -> Result<bool, Self::Error> {
        Ok(true)
    }

    async fn exec_request(
        &mut self,
        id: russh::ChannelId,
        _: &[u8],
        session: &mut server::Session,
    ) -> Result<(), Self::Error> {
        session.channel_success(id)?;
        if matches!(self.0, End::Disconnect) {
            return session.disconnect(Disconnect::ByApplication, "", "");
        }
        session.data(id, CryptoVec::from_slice(b"public-fixture-"))?;
        session.data(id, CryptoVec::from_slice(b"secret\n"))?;
        session.extended_data(id, 1, CryptoVec::from_slice(b"fixture stderr"))?;
        if matches!(self.0, End::Exit) {
            session.exit_status_request(id, 7)?;
        }
        session.close(id)
    }
}

struct TestClient(PublicKey);

impl client::Handler for TestClient {
    type Error = russh::Error;
    async fn check_server_key(&mut self, key: &PublicKey) -> Result<bool, Self::Error> {
        Ok(self.0.key_data() == key.key_data())
    }
}

#[tokio::test]
async fn protocol_close_without_exit_drains_output_and_reports_unknown_exit() {
    let (reason, messages, running) = exercise_relay(End::Close).await;
    assert_eq!(reason, "ssh_exit_unknown");
    assert!(!running);
    assert!(messages.iter().any(|msg| matches!(msg, ChannelMsg::Eof)));
    assert!(
        !messages
            .iter()
            .any(|msg| matches!(msg, ChannelMsg::ExitStatus { .. }))
    );
    assert_output(&messages);
}

#[tokio::test]
async fn transport_loss_and_output_limit_keep_their_failure_reasons() {
    let (reason, messages, _) = exercise_relay(End::Disconnect).await;
    assert_eq!(reason, "upstream_transport_error");
    assert!(messages.iter().all(|msg| !matches!(
        msg,
        ChannelMsg::Data { .. } | ChannelMsg::ExtendedData { .. }
    )));
    let (reason, messages, _) = exercise_relay(End::Limit).await;
    assert_eq!(reason, "output_limit");
    assert!(messages.iter().all(|msg| !matches!(
        msg,
        ChannelMsg::Data { .. } | ChannelMsg::ExtendedData { .. }
    )));
}

#[tokio::test]
async fn explicit_nonzero_exit_is_forwarded_alongside_output() {
    let (reason, messages, running) = exercise_relay(End::Exit).await;
    assert_eq!(reason, "closed");
    assert!(!running);
    assert!(
        messages
            .iter()
            .any(|msg| matches!(msg, ChannelMsg::ExitStatus { exit_status: 7 }))
    );
    assert_output(&messages);
}

fn assert_output(messages: &[ChannelMsg]) {
    let mut stdout = Vec::new();
    let mut stderr = Vec::new();
    for message in messages {
        match message {
            ChannelMsg::Data { data } => {
                assert!(!data.is_empty());
                stdout.extend_from_slice(data);
            }
            ChannelMsg::ExtendedData { ext: 1, data } => {
                assert!(!data.is_empty());
                stderr.extend_from_slice(data);
            }
            _ => {}
        }
    }
    assert_eq!(stdout, b"[REDACTED]\n");
    assert_eq!(stderr, b"fixture stderr");
}

async fn exercise_relay(end: End) -> (&'static str, Vec<ChannelMsg>, bool) {
    timeout(Duration::from_secs(5), async {
        let key = || PrivateKey::random(&mut rand::rngs::OsRng, Algorithm::Ed25519).unwrap();
        let upstream_key = key();
        let pin = upstream_key.public_key().fingerprint(HashAlg::Sha256).to_string();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let target = NetworkEndpoint {
            host: "127.0.0.1".into(),
            port: listener.local_addr().unwrap().port(),
        };
        let upstream_task = tokio::spawn(async move {
            let (socket, _) = listener.accept().await.unwrap();
            let config = Arc::new(server::Config { keys: vec![upstream_key], ..Default::default() });
            let _ = server::run_stream(config, socket, Upstream(end)).await.unwrap().await;
        });
        let connection = Arc::new(
            ConnectionDialer::default().connect_ssh_password(
                &target, &ConnectionRoute::default(), &pin, "fixture", FIXTURE_PASSWORD,
            ).await.unwrap()
        );
        let (reader, writer) = connection.open_session().await.unwrap().split();

        let id_key = key();
        let gateway_key = key();
        let public = gateway_key.public_key().clone();
        let (sender, receiver) = oneshot::channel();
        let handler = Downstream { identity: id_key.public_key().clone(), channel: Some(sender) };
        let (server_io, client_io) = duplex(64 * 1024);
        let config = Arc::new(server::Config { keys: vec![gateway_key], ..Default::default() });
        let (running_server, client) = tokio::join!(
            server::run_stream(config, server_io, handler),
            client::connect_stream(Arc::new(client::Config::default()), client_io, TestClient(public)),
        );
        let running_server = running_server.unwrap();
        let frontend = running_server.handle();
        let server_task = tokio::spawn(running_server);
        let mut client = client.unwrap();
        assert!(client.authenticate_publickey("veilway", PrivateKeyWithHashAlg::new(Arc::new(id_key), None)).await.unwrap().success());
        let mut channel = client.channel_open_session().await.unwrap();
        let downstream = receiver.await.unwrap();
        let id = downstream.id();
        let (mut input, output) = downstream.split();
        let (cleanup, cleaned) = oneshot::channel();
        let mut command = UpstreamCommand { reader: Some(reader), writer: Some(writer), connection, running: false, cleanup: Some(cleanup) };
        let now = time::OffsetDateTime::now_utc();
        let application = Application {
            id: ConnectorId::new(), workspace_id: WorkspaceId::new(), name: "fixture".into(),
            type_id: TYPE.into(), config_schema_version: 1,
            config: serde_json::json!({"max_output_bytes": if matches!(end, End::Limit) { 1 } else { 65536 }}),
            credential_bindings: Default::default(), network_bindings: Default::default(),
            operations: vec![], policy: Default::default(), config_version: 1, connection_state: Default::default(),
            legacy_kind: None, owner_user_id: None, created_by: None, created_at: now, updated_at: now,
        };
        channel.exec(true, "fixture").await.unwrap();
        let reason = relay(&application, &frontend, id, &mut input, &output, &mut command).await;
        output.close().await.unwrap();
        let running = command.running;
        drop(command);
        cleaned.await.unwrap();
        let mut messages = vec![];
        while let Some(message) = channel.wait().await {
            messages.push(message);
        }
        upstream_task.abort();
        server_task.abort();
        (reason, messages, running)
    }).await.unwrap()
}
