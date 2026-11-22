use super::*;
use russh::{
    CryptoVec, Disconnect, Sig,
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
    Shell,
    PtyExec,
    PtyDenied,
    ShellDenied,
    HalfClose,
    DeferredExec,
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

    async fn pty_request(
        &mut self,
        id: russh::ChannelId,
        term: &str,
        columns: u32,
        rows: u32,
        _: u32,
        _: u32,
        _: &[(russh::Pty, u32)],
        session: &mut server::Session,
    ) -> Result<(), Self::Error> {
        if matches!(self.0, End::Shell | End::PtyExec)
            && (term, columns, rows) == ("xterm", 103, 29)
        {
            session.channel_success(id)
        } else {
            session.channel_failure(id)
        }
    }

    async fn shell_request(
        &mut self,
        id: russh::ChannelId,
        session: &mut server::Session,
    ) -> Result<(), Self::Error> {
        if matches!(self.0, End::ShellDenied) {
            session.channel_failure(id)?;
            return session.close(id);
        }
        session.data(id, CryptoVec::from_slice(b"terminal ready\n"))?;
        session.channel_success(id)
    }

    async fn signal(
        &mut self,
        id: russh::ChannelId,
        signal: Sig,
        session: &mut server::Session,
    ) -> Result<(), Self::Error> {
        session.exit_signal_request(id, signal, false, "", "")?;
        session.close(id)
    }

    async fn exec_request(
        &mut self,
        id: russh::ChannelId,
        _: &[u8],
        session: &mut server::Session,
    ) -> Result<(), Self::Error> {
        if matches!(self.0, End::DeferredExec) {
            return session.data(id, CryptoVec::from_slice(b"waiting for input\n"));
        }
        session.channel_success(id)?;
        if matches!(self.0, End::HalfClose) {
            return session.eof(id);
        }
        if matches!(self.0, End::Disconnect) {
            return session.disconnect(Disconnect::ByApplication, "", "");
        }
        session.data(id, CryptoVec::from_slice(b"public-fixture-"))?;
        session.data(id, CryptoVec::from_slice(b"secret\n"))?;
        session.extended_data(id, 1, CryptoVec::from_slice(b"fixture stderr"))?;
        if matches!(self.0, End::Exit | End::PtyExec | End::PtyDenied) {
            session.exit_status_request(id, 7)?;
        }
        session.close(id)
    }
    async fn data(
        &mut self,
        id: russh::ChannelId,
        data: &[u8],
        session: &mut server::Session,
    ) -> Result<(), Self::Error> {
        if data == b"ready" && matches!(self.0, End::HalfClose | End::DeferredExec) {
            if matches!(self.0, End::DeferredExec) {
                session.channel_success(id)?;
            }
            session.exit_status_request(id, 19)?;
            session.close(id)?;
        }
        Ok(())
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

#[tokio::test]
async fn interactive_shell_relays_replies_in_order_and_passes_signals() {
    let (reason, messages, _) = exercise_relay(End::Shell).await;
    assert_eq!(reason, "closed");
    assert!(
        matches!(messages.as_slice(), [
        ChannelMsg::Success,
        ChannelMsg::Success,
        ChannelMsg::Data { data },
        ChannelMsg::ExitSignal { signal_name: Sig::INT, .. },
        ChannelMsg::Eof,
        ..
    ] if data.as_ref() == b"terminal ready\n"),
        "{messages:?}"
    );
}

#[tokio::test]
async fn pty_reply_does_not_overwrite_following_exec_reply() {
    for (end, accepts_pty) in [(End::PtyExec, true), (End::PtyDenied, false)] {
        let (reason, messages, _) = exercise_relay(end).await;
        assert_eq!(reason, "closed");
        let expected = if accepts_pty {
            ChannelMsg::Success
        } else {
            ChannelMsg::Failure
        };
        assert!(
            matches!(messages.as_slice(), [first, ChannelMsg::Success, ..]
            if std::mem::discriminant(first) == std::mem::discriminant(&expected))
        );
        assert!(
            messages
                .iter()
                .any(|msg| matches!(msg, ChannelMsg::ExitStatus { exit_status: 7 }))
        );
        assert_output(&messages);
    }
}

#[tokio::test]
async fn shell_rejection_reaches_the_client() {
    let (reason, messages, running) = exercise_relay(End::ShellDenied).await;
    assert_eq!(reason, "ssh_shell_rejected");
    assert!(!running);
    assert!(matches!(messages.first(), Some(ChannelMsg::Failure)));
}

#[tokio::test]
async fn exec_can_exchange_data_before_the_reply() {
    let (reason, messages, _) = exercise_relay(End::DeferredExec).await;
    assert_eq!(reason, "closed");
    assert!(
        matches!(messages.as_slice(), [
        ChannelMsg::Data { data },
        ChannelMsg::Success,
        ChannelMsg::ExitStatus { exit_status: 19 },
        ..
    ] if data.as_ref() == b"waiting for input\n"),
        "{messages:?}"
    );
}

#[tokio::test]
async fn upstream_eof_leaves_the_client_free_to_send_input() {
    let (reason, messages, _) = exercise_relay(End::HalfClose).await;
    assert_eq!(reason, "closed");
    assert!(
        matches!(
            messages.as_slice(),
            [
                ChannelMsg::Success,
                ChannelMsg::Eof,
                ChannelMsg::ExitStatus { exit_status: 19 },
            ]
        ),
        "{messages:?}"
    );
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
        let (request_replies, mut requests) = mpsc::channel(1);
        let handler = Downstream { identity: id_key.public_key().clone(), channel: Some(sender), channel_id: None, request_replies, pty: false };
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
        if matches!(end, End::Shell | End::PtyExec | End::PtyDenied) {
            channel.request_pty(true, "xterm", 103, 29, 0, 0, &[]).await.unwrap();
        }
        if matches!(end, End::Shell | End::ShellDenied) {
            channel.request_shell(true).await.unwrap();
        } else {
            channel.exec(true, "fixture").await.unwrap();
        }
        let collect = tokio::spawn(async move {
            let mut messages = vec![];
            while let Some(message) = channel.wait().await {
                if matches!(
                    (end, &message),
                    (End::HalfClose, ChannelMsg::Eof)
                        | (End::DeferredExec, ChannelMsg::Data { .. })
                ) {
                    channel.data(&b"ready"[..]).await.unwrap();
                }
                if matches!((end, &message), (End::Shell, ChannelMsg::Data { .. })) {
                    channel.signal(Sig::INT).await.unwrap();
                }
                messages.push(message);
            }
            messages
        });
        let reason = relay(&application, &frontend, id, &mut input, &output, &mut requests, &mut command).await;
        drop(requests);
        output.close().await.unwrap();
        let running = command.running;
        drop(command);
        cleaned.await.unwrap();
        let messages = collect.await.unwrap();
        upstream_task.abort();
        server_task.abort();
        (reason, messages, running)
    }).await.unwrap()
}
