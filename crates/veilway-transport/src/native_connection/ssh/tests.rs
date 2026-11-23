use super::*;
use russh::keys::ssh_key::rand_core::UnwrapErr;
use russh::{
    Disconnect, Sig,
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
    ShellClosedBeforeReply,
    HalfClose,
    DeferredExec,
    Subsystem,
    StreamExec,
}

struct Upstream(End);

const FORWARDED_PORT: u32 = 28439;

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
        reply: server::ChannelOpenHandle,
        _: &mut server::Session,
    ) -> Result<(), Self::Error> {
        reply.accept().await;
        Ok(())
    }

    async fn tcpip_forward(
        &mut self,
        address: &str,
        port: &mut u32,
        _: &mut server::Session,
    ) -> Result<bool, Self::Error> {
        if address == "localhost" && *port == 0 {
            *port = FORWARDED_PORT;
            return Ok(true);
        }
        Ok(false)
    }

    async fn cancel_tcpip_forward(
        &mut self,
        address: &str,
        port: u32,
        _: &mut server::Session,
    ) -> Result<bool, Self::Error> {
        Ok(address == "localhost" && port == FORWARDED_PORT)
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
        if matches!(self.0, End::ShellClosedBeforeReply) {
            return session.close(id);
        }
        session.data(id, b"terminal ready\n".as_slice())?;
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
            return session.data(id, b"waiting for input\n".as_slice());
        }
        session.channel_success(id)?;
        if matches!(self.0, End::HalfClose) {
            return session.eof(id);
        }
        if matches!(self.0, End::Disconnect) {
            return session.disconnect(Disconnect::ByApplication, "", "");
        }
        session.data(id, b"public-fixture-".as_slice())?;
        session.data(id, b"secret\n".as_slice())?;
        session.extended_data(id, 1, b"fixture stderr".as_slice())?;
        if matches!(self.0, End::Exit | End::PtyExec | End::PtyDenied) {
            session.exit_status_request(id, 7)?;
        }
        session.close(id)
    }

    async fn subsystem_request(
        &mut self,
        id: russh::ChannelId,
        name: &str,
        session: &mut server::Session,
    ) -> Result<(), Self::Error> {
        if name != "sftp" {
            return session.channel_failure(id);
        }
        session.channel_success(id)?;
        session.data(id, b"\x00public-fixture-secret\xff".as_slice())?;
        session.exit_status_request(id, 0)?;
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
    async fn check_server_key(
        &mut self,
        key: &russh::keys::PublicKeyOrCertificate,
    ) -> Result<bool, Self::Error> {
        Ok(
            matches!(key, russh::keys::PublicKeyOrCertificate::PublicKey { key, .. }
            if self.0.key_data() == key.key_data()),
        )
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
async fn shell_channel_close_before_reply_is_not_transport_loss() {
    let (reason, messages, running) = exercise_relay(End::ShellClosedBeforeReply).await;
    assert_eq!(reason, "ssh_channel_closed");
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
                ChannelMsg::Close,
            ]
        ),
        "{messages:?}"
    );
}

#[tokio::test]
async fn subsystem_and_configured_exec_preserve_binary_streams() {
    for (mode, expected) in [
        (End::Subsystem, &b"\x00public-fixture-secret\xff"[..]),
        (End::StreamExec, &b"public-fixture-secret\n"[..]),
    ] {
        let (_, messages, _) = exercise_relay(mode).await;
        let output: Vec<_> = messages
            .iter()
            .flat_map(|message| match message {
                ChannelMsg::Data { data } => data.as_ref(),
                _ => &[],
            })
            .copied()
            .collect();
        assert_eq!(output, expected);
    }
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

async fn downstream_fixture(policy: Policy) -> (
    client::Handle<TestClient>,
    server::RunningSession<Downstream>,
    mpsc::Receiver<OpenSession>,
    mpsc::Receiver<ListenerRequest>,
) {
    let key = || PrivateKey::random(&mut UnwrapErr(getrandom::SysRng), Algorithm::Ed25519).unwrap();
    let identity = key();
    let host_key = key();
    let public = host_key.public_key().clone();
    let (open_sessions, incoming) = mpsc::channel(MAX_SESSION_CHANNELS);
    let (listeners, listener_requests) = mpsc::channel(1);
    let handler = Downstream {
        identity: identity.public_key().clone(),
        authenticated: None,
        open_sessions,
        direct: mpsc::channel(1).0,
        listeners,
        forwarding: policy,
        channels: HashMap::new(),
    };
    let (server_io, client_io) = duplex(64 * 1024);
    let config = Arc::new(server::Config {
        keys: vec![host_key],
        ..Default::default()
    });
    let (server, client) = tokio::join!(
        server::run_stream(config, server_io, handler),
        client::connect_stream(
            Arc::new(client::Config::default()),
            client_io,
            TestClient(public)
        ),
    );
    let mut client = client.unwrap();
    let auth = client
        .authenticate_publickey(
            "veilway",
            PrivateKeyWithHashAlg::new(Arc::new(identity), None),
        )
        .await
        .unwrap();
    assert!(auth.success());
    (client, server.unwrap(), incoming, listener_requests)
}

#[tokio::test]
async fn pending_open_allows_sibling_data_and_peer_initiated_close() {
    timeout(Duration::from_secs(5), async {
        let (client, server, mut incoming, _requests) = downstream_fixture(Policy::default()).await;
        let server_task = tokio::spawn(server);
        let (first, downstream) = tokio::join!(client.channel_open_session(), async {
            let OpenSession {
                channel,
                requests,
                reply,
            } = incoming.recv().await.unwrap();
            reply.accept().await;
            (channel, requests)
        });
        let mut first = first.unwrap();
        let (mut downstream, _requests) = downstream;

        let (second, ()) = tokio::join!(client.channel_open_session(), async {
            let pending = incoming.recv().await.unwrap();
            downstream
                .data_bytes(b"still working".as_slice())
                .await
                .unwrap();
            assert!(matches!(first.wait().await, Some(ChannelMsg::Data { data })
                if data.as_ref() == b"still working"));
            first.close().await.unwrap();
            assert!(matches!(downstream.wait().await, Some(ChannelMsg::Close)));
            pending
                .reply
                .reject(russh::ChannelOpenFailure::ConnectFailed)
                .await;
        });
        assert!(matches!(
            second,
            Err(russh::Error::ChannelOpenFailure(
                russh::ChannelOpenFailure::ConnectFailed
            ))
        ));
        server_task.abort();
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn remote_tcp_reports_the_target_allocated_port_and_cancel_result() {
    timeout(Duration::from_secs(5), async {
        let (target, target_task) = upstream_fixture(End::Exit).await;
        let (client, server, _incoming, requests) = downstream_fixture(Policy {
            remote_tcp: true,
            ..Policy::default()
        })
        .await;
        let server_task = tokio::spawn(server);
        let control_task =
            tokio::spawn(async move { Forwarding::default().control(&target, requests).await });

        assert!(matches!(
            client.tcpip_forward("localhost", FORWARDED_PORT).await,
            Err(russh::Error::RequestDenied)
        ));
        let actual = client.tcpip_forward("localhost", 0).await.unwrap();
        assert_eq!(actual, FORWARDED_PORT);
        client
            .cancel_tcpip_forward("localhost", actual)
            .await
            .unwrap();
        assert!(matches!(
            client.cancel_tcpip_forward("localhost", actual).await,
            Err(russh::Error::RequestDenied)
        ));

        control_task.abort();
        server_task.abort();
        target_task.abort();
    })
    .await
    .unwrap();
}

async fn upstream_fixture(end: End) -> (Arc<SshConnection>, tokio::task::JoinHandle<()>) {
    let upstream_key =
        PrivateKey::random(&mut UnwrapErr(getrandom::SysRng), Algorithm::Ed25519).unwrap();
    let pin = upstream_key
        .public_key()
        .fingerprint(HashAlg::Sha256)
        .to_string();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let target = NetworkEndpoint {
        host: "127.0.0.1".into(),
        port: listener.local_addr().unwrap().port(),
    };
    let task = tokio::spawn(async move {
        let (socket, _) = listener.accept().await.unwrap();
        let config = Arc::new(server::Config {
            keys: vec![upstream_key],
            ..Default::default()
        });
        let _ = server::run_stream(config, socket, Upstream(end))
            .await
            .unwrap()
            .await;
    });
    let connection = Arc::new(
        ConnectionDialer::default()
            .connect_ssh_password(
                &target,
                &ConnectionRoute::default(),
                &pin,
                "fixture",
                FIXTURE_PASSWORD,
            )
            .await
            .unwrap(),
    );
    (connection, task)
}

async fn exercise_relay(end: End) -> (&'static str, Vec<ChannelMsg>, bool) {
    timeout(Duration::from_secs(5), async {
        let (connection, upstream_task) = upstream_fixture(end).await;
        let upstream = connection.open_session().await.unwrap();
        let (reader, writer) = upstream.split();

        let (client, running_server, mut incoming, _requests) = downstream_fixture(Policy::default()).await;
        let frontend = running_server.handle();
        let server_task = tokio::spawn(running_server);
        let (channel, (downstream, mut requests)) = tokio::join!(client.channel_open_session(), async {
            let OpenSession { channel, requests, reply } = incoming.recv().await.unwrap();
            reply.accept().await;
            (channel, requests)
        });
        let mut channel = channel.unwrap();
        let id = downstream.id();
        let (mut input, output) = downstream.split();
        let (cleanup, cleaned) = oneshot::channel();
        let mut command = UpstreamCommand { reader: Some(reader), writer: Some(writer), connection, running: false, forwarding: SessionForwards::default(), cleanup: Arc::new(CleanupSignal(Some(cleanup))) };
        let now = time::OffsetDateTime::now_utc();
        let application = Application {
            id: ConnectorId::new(), workspace_id: WorkspaceId::new(), name: "fixture".into(),
            type_id: TYPE.into(), config_schema_version: 1,
            config: serde_json::json!({
                "max_output_bytes": if matches!(end, End::Limit | End::Subsystem | End::StreamExec) { 1 } else { 65536 },
                "stream_exec_output": matches!(end, End::StreamExec),
            }),
            credential_bindings: Default::default(), network_bindings: Default::default(),
            operations: vec![], policy: Default::default(), config_version: 1, connection_state: Default::default(),
            legacy_kind: None, owner_user_id: None, created_by: None, created_at: now, updated_at: now,
        };
        if matches!(end, End::Shell | End::PtyExec | End::PtyDenied) {
            channel.request_pty(true, "xterm", 103, 29, 0, 0, &[]).await.unwrap();
        }
        if matches!(end, End::Shell | End::ShellDenied | End::ShellClosedBeforeReply) {
            channel.request_shell(true).await.unwrap();
        } else if matches!(end, End::Subsystem) {
            channel.request_subsystem(true, "sftp").await.unwrap();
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
