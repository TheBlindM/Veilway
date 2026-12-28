use super::*;
use russh::keys::ssh_key::rand_core::UnwrapErr;
use russh::{
    Disconnect, Sig,
    keys::{HashAlg, PrivateKeyWithHashAlg},
};
use tokio::{io::duplex, net::TcpListener, time::timeout};
use veilway_connect::ConnectionDialer;

const FIXTURE_PASSWORD: &str = "public-fixture-secret";

#[test]
fn peer_shutdown_preserves_completed_channel_results() {
    let mut end = SessionEnd::default();
    assert_eq!(end.resolve("client_closed"), "client_closed");
    end.completed("ssh_policy_denied");
    assert_eq!(end.resolve("client_closed"), "ssh_policy_denied");
    end.completed("output_limit");
    end.completed("client_closed");
    assert_eq!(end.resolve("client_closed"), "output_limit");
    assert_eq!(end.resolve("access_revoked"), "access_revoked");
    assert_eq!(
        end.resolve("upstream_transport_error"),
        "upstream_transport_error"
    );
    end.completed("closed");
    end.completed("ssh_sftp_disabled");
    assert_eq!(end.resolve("client_closed"), "closed");
}

#[derive(Clone, Copy)]
enum End {
    Close,
    Exit,
    Disconnect,
    Limit,
    Shell,
    PtyExec,
    PtyExecNoReply,
    PtyDenied,
    ShellDenied,
    ShellClosedBeforeReply,
    HalfClose,
    DeferredExec,
    Subsystem,
    StreamExec,
    BinaryExec,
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
        if matches!(self.0, End::Shell | End::PtyExec | End::PtyExecNoReply)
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
        if matches!(self.0, End::PtyExecNoReply) {
            return Ok(());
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
        if matches!(self.0, End::BinaryExec) {
            for _ in 0..20 {
                session.data(id, vec![0xff; 2048])?;
            }
            session.extended_data(id, 1, b"public-fixture-".as_slice())?;
            session.extended_data(id, 1, b"secret".as_slice())?;
            // This suffix stays pending until the recording filter sees EOF.
            session.data(id, b"\x00pub".as_slice())?;
            session.eof(id)?;
            session.exit_status_request(id, 0)?;
        }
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
async fn pty_exec_time_limit_includes_waiting_for_the_target_reply() {
    let (reason, messages, running) = exercise_relay(End::PtyExecNoReply).await;
    assert_eq!(reason, "ssh_exec_timeout");
    assert!(running);
    assert!(matches!(
        messages.as_slice(),
        [ChannelMsg::Success, ChannelMsg::Failure, ChannelMsg::Close,]
    ));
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

async fn downstream_fixture(
    policy: Policy,
) -> (
    client::Handle<TestClient>,
    server::RunningSession<Downstream>,
    mpsc::Receiver<OpenSession>,
    mpsc::Receiver<ListenerRequest>,
) {
    downstream_fixture_with_emitter(policy, ActivityEmitter::disabled("ssh")).await
}

async fn downstream_fixture_with_emitter(
    policy: Policy,
    emitter: ActivityEmitter,
) -> (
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
        rules: None,
        identity: identity.public_key().clone(),
        authenticated: None,
        open_sessions,
        direct: mpsc::channel(1).0,
        listeners,
        forwarding: policy,
        emitter,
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
            tokio::spawn(
                async move { Forwarding::default().control(&target, requests, None).await },
            );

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

#[tokio::test]
async fn restricted_ssh_and_jumpserver_capture_bounded_commands_on_allow_and_deny() {
    let (connection, target) = upstream_fixture(End::Exit).await;
    let channel = activity::Channel {
        connection: &connection,
        id: 12,
        pty: false,
        term: "",
        cols: 0,
        rows: 0,
    };
    let policy = SshAccessPolicy {
        kind: "ssh_restricted".into(),
        exec: "fixed".into(),
        controlled: None,
        commands: vec!["id".into()],
        allow_shell: false,
        allow_pty: false,
    };
    for exec_only in [false, true] {
        let forwards = Forwarding::default().session(Policy {
            exec_only,
            ..Policy::default()
        });
        let review = |command: Vec<u8>, limit, expected| {
            let mut message = ChannelMsg::Exec {
                want_reply: true,
                command,
            };
            let (op, denial) =
                access::inspect(&policy, &mut message, &forwards, channel.pty).unwrap();
            assert_eq!((op, denial), ("ssh_exec", expected));
            channel.request(&message, op, limit)
        };
        let mut allowed = review(b"id".to_vec(), 256, None);
        activity::progress(&mut allowed, None, Some(17), None);
        assert!(matches!(allowed,
            SessionActivityPayload::SshExec { channel_id: 12, command, pty:false, truncated:false,
                exit_status:Some(17), .. } if command == "id"));

        let denied = Some("COMMAND_DENIED");
        let command = format!("denied {FIXTURE_PASSWORD}");
        assert!(matches!(review(command.clone().into_bytes(), 256, denied),
            SessionActivityPayload::SshExec { command, truncated:false, exit_status:None, .. }
                if command == "denied [REDACTED]"));
        // The summary boundary falls inside the credential.
        assert!(matches!(review(command.into_bytes(), 10, denied),
            SessionActivityPayload::SshExec { command, truncated:true, .. } if command == "denied "));
        assert!(matches!(review(vec![0xff; 8193], 256, denied),
            SessionActivityPayload::SshExec { command, truncated:true, .. } if command.len() <= 256));
        assert!(
            matches!(review("读取 文件".as_bytes().to_owned(), 5, denied),
            SessionActivityPayload::SshExec { command, truncated:true, .. } if command == "读")
        );
    }
    target.abort();
}

#[tokio::test]
async fn restricted_channel_activity_preserves_recording_on_cancellation_and_excludes_private_fields()
 {
    let (connection, target) = upstream_fixture(End::Shell).await;
    let channel = activity::Channel {
        connection: &connection,
        id: 4,
        pty: true,
        term: "xterm",
        cols: 120,
        rows: 32,
    };
    let mut shell = channel.request(
        &ChannelMsg::RequestShell { want_reply: true },
        "ssh_shell",
        256,
    );
    let recording = uuid::Uuid::now_v7();
    // This is the pending payload seen by the guard on cancellation, before exit.
    activity::progress(&mut shell, Some(recording), None, None);
    assert!(matches!(shell,
        SessionActivityPayload::SshShell { channel_id:4, recording_id:Some(id), ref term,
            cols:120, rows:32, exit_status:None, .. } if id == recording && term == "xterm"));
    activity::progress(&mut shell, Some(recording), None, Some("TERM"));
    assert!(matches!(shell,
        SessionActivityPayload::SshShell { recording_id:Some(id), exit_signal:Some(signal), .. }
            if id == recording && signal == "TERM"));
    let subsystem = channel.request(
        &ChannelMsg::RequestSubsystem {
            want_reply: true,
            name: "sftp".into(),
        },
        "ssh_subsystem",
        256,
    );
    assert!(matches!(subsystem,
        SessionActivityPayload::SshSubsystem { channel_id:4, name, .. } if name == "sftp"));

    for (op, msg) in [
        (
            "ssh_pty",
            ChannelMsg::RequestPty {
                want_reply: true,
                term: "omitted".into(),
                col_width: 120,
                row_height: 32,
                pix_width: 0,
                pix_height: 0,
                terminal_modes: vec![],
            },
        ),
        (
            "ssh_env",
            ChannelMsg::SetEnv {
                want_reply: true,
                variable_name: "omitted-name".into(),
                variable_value: "omitted-value".into(),
            },
        ),
        (
            "ssh_stdin",
            ChannelMsg::Data {
                data: "omitted-stdin".into(),
            },
        ),
        (
            "ssh_signal",
            ChannelMsg::Signal {
                signal: Sig::Custom("omitted-signal".into()),
            },
        ),
        (
            "ssh_forward",
            ChannelMsg::RequestX11 {
                want_reply: true,
                single_connection: true,
                x11_authentication_protocol: "omitted-protocol".into(),
                x11_authentication_cookie: "omitted-cookie".into(),
                x11_screen_number: 2,
            },
        ),
    ] {
        let payload = channel.request(&msg, op, 256);
        let text = serde_json::to_string(&payload).unwrap();
        assert!(!text.contains("omitted"));
        match payload {
            SessionActivityPayload::ProtocolOperation {
                operation, summary, ..
            } => {
                assert_eq!(operation, op);
                assert!(summary.contains("#4"));
                if op == "ssh_pty" {
                    assert!(summary.contains("120x32"));
                }
            }
            SessionActivityPayload::SshForwarding {
                direction,
                destination,
                ..
            } => {
                assert_eq!(direction, "x11");
                assert_eq!(destination, "screen:2");
            }
            _ => panic!("unexpected channel payload"),
        }
    }
    target.abort();
}

#[test]
fn restricted_forwarding_details_preserve_direction_and_bound_destinations() {
    let listener = Listener::Tcp("localhost".into(), 22);
    for (listen, expected) in [(true, "remote"), (false, "cancel_remote")] {
        let event = Forward::listener(&listener, listen).payload(Some("listener_unavailable"));
        assert!(matches!(event,
            SessionActivityPayload::SshForwarding { direction, destination, outcome:Some(outcome) }
                if direction == expected && destination == "localhost:22" && outcome == "listener_unavailable"));
    }
    let destination = Destination::Tcp {
        host: "机".repeat(200),
        port: 22,
        originator: "omitted".into(),
        originator_port: 1234,
    };
    assert!(matches!(Forward::direct(&destination).payload(None),
        SessionActivityPayload::SshForwarding { direction, destination, outcome:None }
            if direction == "local" && destination.len() <= 256 && destination.ends_with(":22")
                && !destination.contains("omitted")));
}

async fn exercise_relay(end: End) -> (&'static str, Vec<ChannelMsg>, bool) {
    exercise_profile(end, false, "fixture").await
}

async fn exercise_profile(
    end: End,
    direct: bool,
    exec: &str,
) -> (&'static str, Vec<ChannelMsg>, bool) {
    exercise_profile_with_audit(end, direct, exec, ChannelAuditContext::disabled()).await
}

async fn exercise_profile_with_audit(
    end: End,
    direct: bool,
    exec: &str,
    audit: ChannelAuditContext,
) -> (&'static str, Vec<ChannelMsg>, bool) {
    timeout(Duration::from_secs(5), async {
        let (connection, upstream_task) = upstream_fixture(end).await;
        let upstream = connection.open_session().await.unwrap();
        let (reader, writer) = upstream.split();

        let now = time::OffsetDateTime::now_utc();
        let application = Application {
            id: ConnectorId::new(), workspace_id: WorkspaceId::new(), name: "fixture".into(),
            type_id: TYPE.into(), config_schema_version: 1,
            config: serde_json::json!({
                "profile": if direct { "jumpserver" } else { "standard" },
                "max_output_bytes": if matches!(end, End::Limit | End::Subsystem | End::StreamExec | End::BinaryExec) { 1 } else { 65536 },
                "stream_exec_output": matches!(end, End::StreamExec | End::BinaryExec),
                "allow_sftp": matches!(end, End::Subsystem),
            }),
            credential_bindings: Default::default(), network_bindings: Default::default(),
            operations: vec![],
            policy: ApplicationPolicy {
                max_duration_seconds: if matches!(end, End::PtyExecNoReply) { 1 } else { 30 },
                ..Default::default()
            },
            config_version: 1, connection_state: Default::default(),
            legacy_kind: None, owner_user_id: None, created_by: None, created_at: now, updated_at: now,
        };
        let policy = Policy::for_application(&application);
        let (client, running_server, mut incoming, _requests) = downstream_fixture(policy).await;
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
        let forwards = Forwarding::default();
        let mut command = UpstreamCommand { reader: Some(reader), writer: Some(writer), connection, running: false, forwarding: forwards.session(policy), cleanup: Arc::new(CleanupSignal(Some(cleanup))) };
        if matches!(end, End::Shell | End::PtyExec | End::PtyExecNoReply | End::PtyDenied) {
            channel.request_pty(true, "xterm", 103, 29, 0, 0, &[]).await.unwrap();
        }
        if matches!(end, End::Shell | End::ShellDenied | End::ShellClosedBeforeReply) {
            channel.request_shell(true).await.unwrap();
        } else if matches!(end, End::Subsystem) {
            channel.request_subsystem(true, "sftp").await.unwrap();
        } else {
            channel.exec(true, exec).await.unwrap();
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
        let reason = relay(&application, &frontend, id, &mut input, &output, &mut requests, &mut command, audit).await;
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

#[tokio::test]
async fn jumpserver_only_accepts_nonempty_exec_without_a_pty() {
    for (end, command, expected) in [
        (End::PtyExec, "fixture", "ssh_exec_only"),
        (End::ShellDenied, "", "ssh_exec_only"),
        (End::Subsystem, "", "ssh_sftp_disabled"),
        (End::Exit, "", "ssh_exec_only"),
        (End::Exit, " \t ", "ssh_exec_only"),
    ] {
        let (reason, messages, running) = exercise_profile(end, true, command).await;
        assert_eq!(reason, expected);
        assert!(!running);
        assert!(matches!(messages.first(), Some(ChannelMsg::Failure)));
        assert!(
            messages
                .iter()
                .all(|msg| !matches!(msg, ChannelMsg::Data { .. } | ChannelMsg::Success))
        );
    }
    let (reason, messages, _) = exercise_profile(End::Exit, true, "fixture").await;
    assert_eq!(reason, "closed");
    assert!(
        messages
            .iter()
            .any(|msg| matches!(msg, ChannelMsg::ExitStatus { exit_status: 7 }))
    );
    assert_output(&messages);
}

#[test]
fn jumpserver_schema_accepts_only_structured_login_configuration() {
    let definition = declaration();
    validate_config_schema(&definition.config_schema).unwrap();
    let mut config = serde_json::json!({
        "host": "jump.example", "port": 2222, "user":"reader", "host_key_sha256":"SHA256:fixture",
        "profile": "jumpserver", "interactive_auth": "require_input",
        "interactive_timeout_seconds": 120, "ssh_reuse": true,
        "jumpserver": {"mode":"direct", "account":"deploy","asset_id":"4405ae64-2a21-43d6-89df-a13f35182bb9"}
    });
    validate_instance(&definition.config_schema, &config, "$").unwrap();
    let profile = SshProfile::parse(&config).unwrap();
    assert!(profile.is_direct() && profile.ssh_reuse);
    config["jumpserver"]["extra"] = serde_json::json!(true);
    assert!(validate_instance(&definition.config_schema, &config, "$").is_err());
}

async fn recording_fixture() -> (
    tempfile::TempDir,
    DatabaseStore,
    WorkspaceId,
    uuid::Uuid,
    ConnectorId,
) {
    use tempfile::tempdir;
    use veilway_persistence::{
        Keyring, MasterKey, connect_and_migrate, connection_audit::StartConnectionSession,
    };

    let dir = tempdir().unwrap();
    let pool = connect_and_migrate("sqlite::memory:").await.unwrap();
    let store =
        DatabaseStore::with_keyring(pool, Keyring::from_single(MasterKey::generate_ephemeral()))
            .with_recording_dir(dir.path().join("recordings"));
    let ws = WorkspaceId::new();
    let owner = UserId::new();
    let app_id = ConnectorId::new();
    let sid = uuid::Uuid::new_v4();
    let now = time::OffsetDateTime::now_utc();

    store
        .start_connection_session(&StartConnectionSession {
            id: sid,
            workspace_id: ws,
            user_id: Some(owner),
            resource_owner_user_id: owner,
            device_id: AgentId::new(),
            application_id: app_id,
            protocol: "ssh".into(),
            source_kind: "personal",
            config_version: 1,
            context: AuditContext {
                user_id: Some(owner),
                user_name: None,
                device_name: None,
                runtime_session_id: None,
                client_type: None,
                application_id: Some(app_id),
                application_name: None,
                application_type: None,
                operation: None,
                connection: Some(ConnectionAuditContext {
                    id: sid,
                    config_version: 1,
                    credential_versions: Default::default(),
                    source: ConnectionSource::Personal { workspace_id: ws },
                    resource_owner_user_id: owner,
                    close_reason: None,
                    budget_scope: None,
                    established: Some(true),
                    http_request: None,
                    jumpserver_asset: None,
                }),
            },
            started_at: now,
        })
        .await
        .unwrap();

    (dir, store, ws, sid, app_id)
}

#[tokio::test]
async fn transparent_ssh_and_jumpserver_record_complete_filtered_exec_streams() {
    use base64::{Engine, engine::general_purpose::STANDARD};
    use veilway_persistence::session_recording::SessionActivityRecorder;

    let (_dir, store, ws, sid, _) = recording_fixture().await;
    let policy = ExecutionLogPolicy {
        record_protocol_content: true,
        max_summary_bytes: 256,
        ..Default::default()
    };
    let recorder = SessionActivityRecorder::start(store.clone(), ws, sid, "ssh", &policy);
    let command = format!("echo {} {FIXTURE_PASSWORD} end", "字".repeat(500));
    let expected_command = command.replace(FIXTURE_PASSWORD, "[REDACTED]");
    for (index, (end, direct, text)) in [
        (End::Exit, false, command.as_str()),
        (End::BinaryExec, true, "binary"),
        (End::DeferredExec, false, "stdin"),
        (End::Subsystem, false, ""),
    ]
    .into_iter()
    .enumerate()
    {
        let audit = ChannelAuditContext {
            emitter: recorder.emitter(),
            channel_seq: index as u32 + 1,
            ..ChannelAuditContext::disabled()
        };
        let (reason, messages, _) = exercise_profile_with_audit(end, direct, text, audit).await;
        assert_eq!(reason, "closed");
        if matches!(end, End::BinaryExec) {
            let wire: Vec<_> = messages
                .iter()
                .flat_map(|msg| match msg {
                    ChannelMsg::Data { data } => data.as_ref(),
                    _ => &[],
                })
                .copied()
                .collect();
            let mut expected = format!("{FIXTURE_PASSWORD}\n").into_bytes();
            expected.extend(vec![0xff; 20 * 2048]);
            expected.extend_from_slice(b"\0pub");
            assert_eq!(wire, expected);
        }
    }
    let stats = recorder.finish().await;
    assert_eq!(stats.item_count, 4);
    let page = store
        .read_session_activities(ws, sid, None, 0, 10)
        .await
        .unwrap();
    assert_eq!(page.events.len(), 4);
    let mut ids = std::collections::HashSet::new();
    for event in page.events {
        let SessionActivityPayload::SshExec {
            channel_id,
            truncated,
            command,
            ..
        } = event.payload
        else {
            assert!(matches!(
                event.payload,
                SessionActivityPayload::SshSubsystem { .. }
            ));
            assert!(event.content.is_none());
            continue;
        };
        assert_eq!(truncated, channel_id == 1);
        assert!(command.len() <= 256);
        let id = event.content.unwrap().id;
        assert!(ids.insert(id), "channels must not share a content stream");
        let mut cursor = 0;
        let (mut stdout, mut stderr, mut full) = (Vec::new(), Vec::new(), Vec::new());
        loop {
            let body = store
                .read_session_content(ws, sid, None, id, cursor)
                .await
                .unwrap();
            for chunk in body.chunks {
                let buffer = match chunk.stream.as_str() {
                    "stdout" => &mut stdout,
                    "stderr" => &mut stderr,
                    "command" => &mut full,
                    _ => panic!("unexpected SSH stream"),
                };
                buffer.extend(STANDARD.decode(chunk.data).unwrap());
            }
            let Some(next) = body.next else {
                break;
            };
            assert!(next > cursor);
            cursor = next;
        }
        match channel_id {
            1 => {
                assert_eq!(full, expected_command.as_bytes());
                assert_eq!(stdout, b"[REDACTED]\n");
                assert_eq!(stderr, b"fixture stderr");
            }
            2 => {
                let mut expected = b"[REDACTED]\n".to_vec();
                expected.extend(vec![0xff; 20 * 2048]);
                expected.extend_from_slice(b"\0pub");
                assert_eq!(stdout, expected);
                assert_eq!(stderr, b"fixture stderr[REDACTED]");
                assert!(full.is_empty());
            }
            3 => {
                assert_eq!(stdout, b"waiting for input\n");
                assert!(stderr.is_empty() && full.is_empty());
            }
            _ => panic!("unexpected SSH channel"),
        }
    }
    assert_eq!(ids.len(), 3);
}

#[tokio::test]
async fn interactive_shell_recording_captures_output_only_never_client_stdin() {
    use veilway_persistence::session_recording::SessionActivityRecorder;
    let (_dir, store, ws, sid, app_id) = recording_fixture().await;
    let now = time::OffsetDateTime::now_utc();
    let policy = ExecutionLogPolicy {
        record_terminal_output: true,
        ..Default::default()
    };
    let activity_recorder = SessionActivityRecorder::start(store.clone(), ws, sid, "ssh", &policy);
    let totals = Arc::new(SshRecordingTotals::default());

    timeout(Duration::from_secs(10), async {
        let (connection, upstream_task) = upstream_fixture(End::Shell).await;
        let (reader, writer) = connection.open_session().await.unwrap().split();
        let (client, server, mut incoming, _listeners) =
            downstream_fixture(Policy::default()).await;
        let frontend = server.handle();
        let server_task = tokio::spawn(server);
        let (channel, (downstream, mut requests)) =
            tokio::join!(client.channel_open_session(), async {
                let OpenSession {
                    channel,
                    requests,
                    reply,
                } = incoming.recv().await.unwrap();
                reply.accept().await;
                (channel, requests)
            });
        let mut channel = channel.unwrap();
        let id = downstream.id();
        let (mut input, output) = downstream.split();
        let (cleanup, cleaned) = oneshot::channel();
        let mut command = UpstreamCommand {
            reader: Some(reader),
            writer: Some(writer),
            connection,
            running: false,
            forwarding: SessionForwards::default(),
            cleanup: Arc::new(CleanupSignal(Some(cleanup))),
        };
        let application = Application {
            id: app_id,
            workspace_id: ws,
            name: "fixture".into(),
            type_id: TYPE.into(),
            config_schema_version: 1,
            config: serde_json::json!({"max_output_bytes": 65536}),
            credential_bindings: Default::default(),
            network_bindings: Default::default(),
            operations: vec![],
            policy: ApplicationPolicy::default(),
            config_version: 1,
            connection_state: Default::default(),
            legacy_kind: None,
            owner_user_id: None,
            created_by: None,
            created_at: now,
            updated_at: now,
        };
        channel
            .request_pty(true, "xterm", 103, 29, 0, 0, &[])
            .await
            .unwrap();
        channel.request_shell(true).await.unwrap();
        let collect = tokio::spawn(async move {
            while let Some(message) = channel.wait().await {
                if matches!(&message, ChannelMsg::Data { .. }) {
                    // Simulate user typing a non-echoed sudo password over stdin!
                    channel
                        .data(&b"my-top-secret-sudo-password\n"[..])
                        .await
                        .unwrap();
                    channel.window_change(132, 42, 0, 0).await.unwrap();
                    channel.signal(Sig::INT).await.unwrap();
                }
            }
        });
        let audit_ctx = ChannelAuditContext {
            rules: None,
            store: Some(store.clone()),
            workspace_id: ws,
            session_id: sid,
            policy: policy.clone(),
            emitter: activity_recorder.emitter(),
            totals: totals.clone(),
            channel_seq: 1,
        };
        let reason = relay(
            &application,
            &frontend,
            id,
            &mut input,
            &output,
            &mut requests,
            &mut command,
            audit_ctx,
        )
        .await;
        assert_eq!(reason, "closed");
        drop(requests);
        output.close().await.unwrap();
        drop(command);
        cleaned.await.unwrap();
        collect.await.unwrap();
        upstream_task.abort();
        server_task.abort();
    })
    .await
    .unwrap();

    let stats = activity_recorder.finish().await;
    assert_eq!(stats.item_count, 1);
    assert_eq!(totals.terminal_recordings.load(Ordering::Relaxed), 1);

    let page = store
        .read_session_activities(ws, sid, None, 0, 10)
        .await
        .unwrap();
    assert!(
        page.events[0].content.is_none(),
        "shell output belongs only to the terminal recording"
    );
    let rec_id = match &page.events[0].payload {
        SessionActivityPayload::SshShell {
            recording_id: Some(id),
            cols,
            rows,
            ..
        } => {
            assert_eq!((*cols, *rows), (103, 29));
            *id
        }
        other => panic!("expected SshShell activity, got {other:?}"),
    };
    let cast = store
        .export_terminal_asciicast(ws, sid, rec_id, None)
        .await
        .unwrap();
    assert!(
        cast.contains("terminal ready"),
        "expected terminal output in recording: {cast}"
    );
    assert!(
        !cast.contains("my-top-secret-sudo-password"),
        "client stdin password MUST NEVER appear in recording: {cast}"
    );
}

#[tokio::test]
async fn cancelled_shell_relay_flushes_recording_totals_and_shell_activity() {
    use tempfile::tempdir;
    use veilway_persistence::{
        Keyring, MasterKey, connect_and_migrate, connection_audit::StartConnectionSession,
        session_recording::SessionActivityRecorder,
    };

    let dir = tempdir().unwrap();
    let pool = connect_and_migrate("sqlite::memory:").await.unwrap();
    let store =
        DatabaseStore::with_keyring(pool, Keyring::from_single(MasterKey::generate_ephemeral()))
            .with_recording_dir(dir.path().join("recordings"));
    let ws = WorkspaceId::new();
    let owner = UserId::new();
    let app_id = ConnectorId::new();
    let sid = uuid::Uuid::new_v4();
    let now = time::OffsetDateTime::now_utc();

    store
        .start_connection_session(&StartConnectionSession {
            id: sid,
            workspace_id: ws,
            user_id: Some(owner),
            resource_owner_user_id: owner,
            device_id: AgentId::new(),
            application_id: app_id,
            protocol: "ssh".into(),
            source_kind: "personal",
            config_version: 1,
            context: AuditContext {
                user_id: Some(owner),
                user_name: None,
                device_name: None,
                runtime_session_id: None,
                client_type: None,
                application_id: Some(app_id),
                application_name: None,
                application_type: None,
                operation: None,
                connection: Some(ConnectionAuditContext {
                    id: sid,
                    config_version: 1,
                    credential_versions: Default::default(),
                    source: ConnectionSource::Personal { workspace_id: ws },
                    resource_owner_user_id: owner,
                    close_reason: None,
                    budget_scope: None,
                    established: Some(true),
                    http_request: None,
                    jumpserver_asset: None,
                }),
            },
            started_at: now,
        })
        .await
        .unwrap();

    let policy = ExecutionLogPolicy {
        record_terminal_output: true,
        ..Default::default()
    };
    let activity_recorder = SessionActivityRecorder::start(store.clone(), ws, sid, "ssh", &policy);
    let totals = Arc::new(SshRecordingTotals::default());

    timeout(Duration::from_secs(10), async {
        let (connection, upstream_task) = upstream_fixture(End::Shell).await;
        let (reader, writer) = connection.open_session().await.unwrap().split();
        let (client, server, mut incoming, _listeners) =
            downstream_fixture(Policy::default()).await;
        let frontend = server.handle();
        let server_task = tokio::spawn(server);
        let (channel, (downstream, mut requests)) =
            tokio::join!(client.channel_open_session(), async {
                let OpenSession {
                    channel,
                    requests,
                    reply,
                } = incoming.recv().await.unwrap();
                reply.accept().await;
                (channel, requests)
            });
        let mut channel = channel.unwrap();
        let id = downstream.id();
        let (mut input, output) = downstream.split();
        let (cleanup, cleaned) = oneshot::channel();
        let mut command = UpstreamCommand {
            reader: Some(reader),
            writer: Some(writer),
            connection,
            running: false,
            forwarding: SessionForwards::default(),
            cleanup: Arc::new(CleanupSignal(Some(cleanup))),
        };
        let application = Application {
            id: app_id,
            workspace_id: ws,
            name: "fixture".into(),
            type_id: TYPE.into(),
            config_schema_version: 1,
            config: serde_json::json!({"max_output_bytes": 65536}),
            credential_bindings: Default::default(),
            network_bindings: Default::default(),
            operations: vec![],
            policy: ApplicationPolicy::default(),
            config_version: 1,
            connection_state: Default::default(),
            legacy_kind: None,
            owner_user_id: None,
            created_by: None,
            created_at: now,
            updated_at: now,
        };
        channel
            .request_pty(true, "xterm", 80, 24, 0, 0, &[])
            .await
            .unwrap();
        channel.request_shell(true).await.unwrap();
        let (saw_output_tx, saw_output_rx) = oneshot::channel();
        let collect = tokio::spawn(async move {
            let mut saw_tx = Some(saw_output_tx);
            while let Some(message) = channel.wait().await {
                if matches!(&message, ChannelMsg::Data { .. })
                    && let Some(tx) = saw_tx.take()
                {
                    let _ = tx.send(());
                    break;
                }
            }
        });
        let audit_ctx = ChannelAuditContext {
            rules: None,
            store: Some(store.clone()),
            workspace_id: ws,
            session_id: sid,
            policy: policy.clone(),
            emitter: activity_recorder.emitter(),
            totals: totals.clone(),
            channel_seq: 1,
        };
        // Simulate `client_closed` dropping the protocol session while `relay` is still active.
        tokio::select! {
            _ = relay(
                &application,
                &frontend,
                id,
                &mut input,
                &output,
                &mut requests,
                &mut command,
                audit_ctx,
            ) => panic!("relay should still be running until cancelled"),
            _ = saw_output_rx => {}
        }
        drop(requests);
        drop(command);
        cleaned.await.unwrap();
        collect.await.unwrap();
        upstream_task.abort();
        server_task.abort();
    })
    .await
    .unwrap();

    let stats = activity_recorder.finish().await;
    assert_eq!(
        stats.item_count, 1,
        "SshShell activity must be emitted on cancellation"
    );
    assert_eq!(totals.terminal_recordings.load(Ordering::Relaxed), 1);
    assert!(
        totals.terminal_bytes.load(Ordering::Relaxed) > 0,
        "terminal recording byte size must be aggregated into SshRecordingTotals"
    );
}

#[test]
fn ssh_declaration_exposes_allow_sftp_defaulting_to_false() {
    let decl = declaration();
    veilway_domain::validate_config_schema(&decl.config_schema)
        .expect("valid built-in SSH config schema");
    let prop = &decl.config_schema["properties"]["allow_sftp"];
    assert_eq!(prop["type"], "boolean");
    assert_eq!(prop["default"], false);
}

#[tokio::test]
async fn sftp_and_unknown_subsystems_enforce_allow_sftp_and_emit_blocked_activities() {
    use tempfile::tempdir;
    use veilway_persistence::{
        Keyring, MasterKey, connect_and_migrate, connection_audit::StartConnectionSession,
        session_recording::SessionActivityRecorder,
    };

    let dir = tempdir().unwrap();
    let pool = connect_and_migrate("sqlite::memory:").await.unwrap();
    let store =
        DatabaseStore::with_keyring(pool, Keyring::from_single(MasterKey::generate_ephemeral()))
            .with_recording_dir(dir.path().join("recordings"));
    let ws = WorkspaceId::new();
    let owner = UserId::new();
    let app_id = ConnectorId::new();
    let sid = uuid::Uuid::new_v4();
    let now = time::OffsetDateTime::now_utc();

    store
        .start_connection_session(&StartConnectionSession {
            id: sid,
            workspace_id: ws,
            user_id: Some(owner),
            resource_owner_user_id: owner,
            device_id: AgentId::new(),
            application_id: app_id,
            protocol: "ssh".into(),
            source_kind: "personal",
            config_version: 1,
            context: AuditContext {
                user_id: Some(owner),
                user_name: None,
                device_name: None,
                runtime_session_id: None,
                client_type: None,
                application_id: Some(app_id),
                application_name: None,
                application_type: None,
                operation: None,
                connection: Some(ConnectionAuditContext {
                    id: sid,
                    config_version: 1,
                    credential_versions: Default::default(),
                    source: ConnectionSource::Personal { workspace_id: ws },
                    resource_owner_user_id: owner,
                    close_reason: None,
                    budget_scope: None,
                    established: Some(true),
                    http_request: None,
                    jumpserver_asset: None,
                }),
            },
            started_at: now,
        })
        .await
        .unwrap();

    let log_policy = ExecutionLogPolicy::default();
    let activity_recorder =
        SessionActivityRecorder::start(store.clone(), ws, sid, "ssh", &log_policy);

    for (seq, config, requested_subsystem, expected_reason) in [
        (
            1_u32,
            serde_json::json!({"max_output_bytes": 65536}),
            "sftp",
            "ssh_sftp_disabled",
        ),
        (
            2_u32,
            serde_json::json!({"max_output_bytes": 65536, "allow_sftp": true}),
            "netconf",
            "ssh_subsystem_disabled",
        ),
    ] {
        let application = Application {
            id: app_id,
            workspace_id: ws,
            name: "fixture".into(),
            type_id: TYPE.into(),
            config_schema_version: 1,
            config,
            credential_bindings: Default::default(),
            network_bindings: Default::default(),
            operations: vec![],
            policy: ApplicationPolicy::default(),
            config_version: 1,
            connection_state: Default::default(),
            legacy_kind: None,
            owner_user_id: None,
            created_by: None,
            created_at: now,
            updated_at: now,
        };
        let forward_policy = Policy::for_application(&application);
        let forwards = Forwarding::default();

        timeout(Duration::from_secs(5), async {
            let (connection, upstream_task) = upstream_fixture(End::Subsystem).await;
            let (reader, writer) = connection.open_session().await.unwrap().split();
            let (client, server, mut incoming, _listeners) =
                downstream_fixture(forward_policy).await;
            let frontend = server.handle();
            let server_task = tokio::spawn(server);
            let (channel, (downstream, mut requests)) =
                tokio::join!(client.channel_open_session(), async {
                    let OpenSession {
                        channel,
                        requests,
                        reply,
                    } = incoming.recv().await.unwrap();
                    reply.accept().await;
                    (channel, requests)
                });
            let mut channel = channel.unwrap();
            let id = downstream.id();
            let (mut input, output) = downstream.split();
            let (cleanup, cleaned) = oneshot::channel();
            let mut command = UpstreamCommand {
                reader: Some(reader),
                writer: Some(writer),
                connection,
                running: false,
                forwarding: forwards.session(forward_policy),
                cleanup: Arc::new(CleanupSignal(Some(cleanup))),
            };
            channel
                .request_subsystem(true, requested_subsystem)
                .await
                .unwrap();
            let collect = tokio::spawn(async move {
                let mut messages = vec![];
                while let Some(msg) = channel.wait().await {
                    messages.push(msg);
                }
                messages
            });
            let audit_ctx = ChannelAuditContext {
                rules: None,
                store: Some(store.clone()),
                workspace_id: ws,
                session_id: sid,
                policy: log_policy.clone(),
                emitter: activity_recorder.emitter(),
                totals: Arc::new(SshRecordingTotals::default()),
                channel_seq: seq,
            };
            let reason = relay(
                &application,
                &frontend,
                id,
                &mut input,
                &output,
                &mut requests,
                &mut command,
                audit_ctx,
            )
            .await;
            assert_eq!(reason, expected_reason);
            assert!(!command.running, "upstream must not run rejected subsystem");
            drop(requests);
            output.close().await.unwrap();
            drop(command);
            cleaned.await.unwrap();
            let messages = collect.await.unwrap();
            assert!(
                matches!(messages.first(), Some(ChannelMsg::Failure)),
                "expected SSH channel failure, got {messages:?}"
            );
            upstream_task.abort();
            server_task.abort();
        })
        .await
        .unwrap();
    }

    let stats = activity_recorder.finish().await;
    assert_eq!(stats.item_count, 2);
    let page = store
        .read_session_activities(ws, sid, None, 0, 10)
        .await
        .unwrap();
    assert!(matches!(
        &page.events[0].payload,
        SessionActivityPayload::SshSubsystem {
            channel_id: 1,
            name,
            outcome: Some(outcome),
            ..
        } if name == "sftp" && outcome == "sftp_disabled"
    ));
    assert!(matches!(
        &page.events[1].payload,
        SessionActivityPayload::SshSubsystem {
            channel_id: 2,
            name,
            outcome: Some(outcome),
            ..
        } if name == "netconf" && outcome == "subsystem_disabled"
    ));
}

#[tokio::test]
async fn disallowed_forwarding_requests_emit_blocked_activities() {
    use tempfile::tempdir;
    use veilway_persistence::{
        Keyring, MasterKey, connect_and_migrate, connection_audit::StartConnectionSession,
        session_recording::SessionActivityRecorder,
    };

    let dir = tempdir().unwrap();
    let pool = connect_and_migrate("sqlite::memory:").await.unwrap();
    let store =
        DatabaseStore::with_keyring(pool, Keyring::from_single(MasterKey::generate_ephemeral()))
            .with_recording_dir(dir.path().join("recordings"));
    let ws = WorkspaceId::new();
    let owner = UserId::new();
    let app_id = ConnectorId::new();
    let sid = uuid::Uuid::new_v4();
    let now = time::OffsetDateTime::now_utc();

    store
        .start_connection_session(&StartConnectionSession {
            id: sid,
            workspace_id: ws,
            user_id: Some(owner),
            resource_owner_user_id: owner,
            device_id: AgentId::new(),
            application_id: app_id,
            protocol: "ssh".into(),
            source_kind: "personal",
            config_version: 1,
            context: AuditContext {
                user_id: Some(owner),
                user_name: None,
                device_name: None,
                runtime_session_id: None,
                client_type: None,
                application_id: Some(app_id),
                application_name: None,
                application_type: None,
                operation: None,
                connection: Some(ConnectionAuditContext {
                    id: sid,
                    config_version: 1,
                    credential_versions: Default::default(),
                    source: ConnectionSource::Personal { workspace_id: ws },
                    resource_owner_user_id: owner,
                    close_reason: None,
                    budget_scope: None,
                    established: Some(true),
                    http_request: None,
                    jumpserver_asset: None,
                }),
            },
            started_at: now,
        })
        .await
        .unwrap();

    let log_policy = ExecutionLogPolicy::default();
    let activity_recorder =
        SessionActivityRecorder::start(store.clone(), ws, sid, "ssh", &log_policy);

    timeout(Duration::from_secs(5), async {
        let (client, server, _incoming, _listeners) =
            downstream_fixture_with_emitter(Policy::default(), activity_recorder.emitter()).await;
        let server_task = tokio::spawn(server);
        assert!(
            client
                .channel_open_direct_tcpip("127.0.0.1", 3306, "127.0.0.1", 50000)
                .await
                .is_err()
        );
        assert!(client.tcpip_forward("localhost", 8080).await.is_err());
        server_task.abort();
    })
    .await
    .unwrap();

    let stats = activity_recorder.finish().await;
    assert_eq!(stats.item_count, 2);
    let page = store
        .read_session_activities(ws, sid, None, 0, 10)
        .await
        .unwrap();
    assert!(matches!(
        &page.events[0].payload,
        SessionActivityPayload::SshForwarding {
            direction,
            destination,
            outcome: Some(outcome),
        } if direction == "local" && destination == "127.0.0.1:3306" && outcome == "forwarding_disabled"
    ));
    assert!(matches!(
        &page.events[1].payload,
        SessionActivityPayload::SshForwarding {
            direction,
            destination,
            outcome: Some(outcome),
        } if direction == "remote" && destination == "localhost:8080" && outcome == "forwarding_disabled"
    ));
}
