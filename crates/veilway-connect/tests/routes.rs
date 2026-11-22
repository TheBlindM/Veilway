use async_trait::async_trait;
use russh::keys::ssh_key::rand_core::UnwrapErr;
use russh::{
    Channel,
    keys::{Algorithm, HashAlg, PrivateKey, PublicKey},
    server,
};
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use std::sync::{
    Arc,
    atomic::{AtomicUsize, Ordering},
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
};
use tokio_rustls::TlsAcceptor;
use veilway_connect::ConnectionDialer;
use veilway_credential::{CredentialProvider, CredentialRef, OutboundRequest, OutboundResponse};
use veilway_domain::{
    ConnectionProxy, ConnectionRoute, ConnectionStage, DomainError, ErrorCode, NetworkEndpoint,
    SshAuthentication, SshJumpHost,
};

struct Secrets;
#[async_trait]
impl CredentialProvider for Secrets {
    async fn execute_with_credential(
        &self,
        reference: &CredentialRef,
        request: OutboundRequest,
    ) -> Result<OutboundResponse, DomainError> {
        assert_eq!(request.operation, "resolve_secret");
        let secret = match reference.0.as_str() {
            "proxy" => "user:pass",
            "jump" => "jump-password",
            _ => return Err(DomainError::not_found("credential")),
        };
        Ok(OutboundResponse {
            status: 200,
            body: serde_json::json!({"secret": secret}),
        })
    }
}

async fn echo_server() -> (NetworkEndpoint, tokio::task::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let endpoint = NetworkEndpoint {
        host: "127.0.0.1".into(),
        port: listener.local_addr().unwrap().port(),
    };
    let task = tokio::spawn(async move {
        let (mut socket, _) = listener.accept().await.unwrap();
        let (mut reader, mut writer) = socket.split();
        let _ = tokio::io::copy(&mut reader, &mut writer).await;
    });
    (endpoint, task)
}

async fn roundtrip(dialer: &ConnectionDialer, endpoint: &NetworkEndpoint, route: &ConnectionRoute) {
    tokio::time::timeout(std::time::Duration::from_secs(5), async {
        let mut stream = dialer.connect(endpoint, route).await.unwrap();
        stream.write_all(b"PING\r\n").await.unwrap();
        let mut reply = [0; 6];
        stream.read_exact(&mut reply).await.unwrap();
        assert_eq!(&reply, b"PING\r\n");
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn http_connect_tunnels_bytes_and_authenticates() {
    let (upstream, echo) = echo_server().await;
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let proxy_endpoint = NetworkEndpoint {
        host: "127.0.0.1".into(),
        port: listener.local_addr().unwrap().port(),
    };
    let expected = upstream.clone();
    let proxy = tokio::spawn(async move {
        let (mut socket, _) = listener.accept().await.unwrap();
        let mut headers = Vec::new();
        while !headers.ends_with(b"\r\n\r\n") {
            headers.push(socket.read_u8().await.unwrap());
        }
        let headers = String::from_utf8(headers).unwrap();
        assert!(headers.starts_with(&format!("CONNECT {} HTTP/1.1\r\n", expected.authority())));
        assert!(headers.contains("Proxy-Authorization: Basic dXNlcjpwYXNz\r\n"));
        let mut target = TcpStream::connect((expected.host.as_str(), expected.port))
            .await
            .unwrap();
        socket
            .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
            .await
            .unwrap();
        let _ = tokio::io::copy_bidirectional(&mut socket, &mut target).await;
    });
    let route = ConnectionRoute {
        proxy: Some(ConnectionProxy {
            url: format!("http://{}:{}", proxy_endpoint.host, proxy_endpoint.port),
            tls_ca_ref: None,
            credential_ref: Some("proxy".into()),
        }),
        jump_hosts: vec![],
    };
    roundtrip(
        &ConnectionDialer::with_provider(Arc::new(Secrets)),
        &upstream,
        &route,
    )
    .await;
    proxy.await.unwrap();
    echo.await.unwrap();
}

#[tokio::test]
async fn socks5_authenticates_and_resolves_dns_at_the_proxy() {
    let (upstream, echo) = echo_server().await;
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let proxy_endpoint = NetworkEndpoint {
        host: "127.0.0.1".into(),
        port: listener.local_addr().unwrap().port(),
    };
    let port = upstream.port;
    let proxy = tokio::spawn(async move {
        let (mut socket, _) = listener.accept().await.unwrap();
        let mut hello = [0; 3];
        socket.read_exact(&mut hello).await.unwrap();
        assert_eq!(hello, [5, 1, 2]);
        socket.write_all(&[5, 2]).await.unwrap();
        let mut auth = [0; 11];
        socket.read_exact(&mut auth).await.unwrap();
        assert_eq!(&auth, b"\x01\x04user\x04pass");
        socket.write_all(&[1, 0]).await.unwrap();
        let mut header = [0; 5];
        socket.read_exact(&mut header).await.unwrap();
        assert_eq!(header[..4], [5, 1, 0, 3]);
        let mut host = vec![0; header[4] as usize];
        socket.read_exact(&mut host).await.unwrap();
        assert_eq!(host, b"cache.internal");
        assert_eq!(socket.read_u16().await.unwrap(), upstream.port);
        let mut target = TcpStream::connect((upstream.host.as_str(), upstream.port))
            .await
            .unwrap();
        socket
            .write_all(&[5, 0, 0, 1, 127, 0, 0, 1, 0, 0])
            .await
            .unwrap();
        let _ = tokio::io::copy_bidirectional(&mut socket, &mut target).await;
    });
    let route = ConnectionRoute {
        proxy: Some(ConnectionProxy {
            url: format!("socks5://{}:{}", proxy_endpoint.host, proxy_endpoint.port),
            tls_ca_ref: None,
            credential_ref: Some("proxy".into()),
        }),
        jump_hosts: vec![],
    };
    roundtrip(
        &ConnectionDialer::with_provider(Arc::new(Secrets)),
        &NetworkEndpoint {
            host: "cache.internal".into(),
            port,
        },
        &route,
    )
    .await;
    proxy.await.unwrap();
    echo.await.unwrap();
}

struct JumpHandler {
    allowed: NetworkEndpoint,
    auth_calls: Arc<AtomicUsize>,
}

// Public RFC 8032 test vector, encoded as a PuTTY v3 test fixture.
const FIXTURE_PPK: &str = "PuTTY-User-Key-File-3: ssh-ed25519
Encryption: none
Comment: RFC 8032 test vector only
Public-Lines: 1
AAAAC3NzaC1lZDI1NTE5AAAAINdamAGCsQq31Uv+08lkBzoO4XLz2qYjJa8CGmj3B1Ea
Private-Lines: 1
AAAAIJ1hsZ3v/VpguoRK9JLsLMREScVpezJpGXA7rAMcrn9g
Private-MAC: e169db8c233a818c9061c5f253877d17869724b15aa4c41d0faf98be79b7c190
";

impl server::Handler for JumpHandler {
    type Error = russh::Error;
    async fn auth_password(
        &mut self,
        user: &str,
        password: &str,
    ) -> Result<server::Auth, Self::Error> {
        self.auth_calls.fetch_add(1, Ordering::SeqCst);
        Ok(if user == "deploy" && password == "jump-password" {
            server::Auth::Accept
        } else {
            server::Auth::reject()
        })
    }
    async fn auth_publickey(
        &mut self,
        user: &str,
        key: server::VerifiedPublicKey<'_>,
    ) -> Result<server::Auth, Self::Error> {
        let expected = PublicKey::from_openssh(
            "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAINdamAGCsQq31Uv+08lkBzoO4XLz2qYjJa8CGmj3B1Ea",
        )?;
        self.auth_calls.fetch_add(1, Ordering::SeqCst);
        Ok(
            if user == "deploy" && key.public_key.key_data() == expected.key_data() {
                server::Auth::Accept
            } else {
                server::Auth::Reject {
                    proceed_with_methods: Some(russh::MethodSet::from(
                        &[russh::MethodKind::KeyboardInteractive][..],
                    )),
                    partial_success: false,
                }
            },
        )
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

    async fn channel_open_direct_tcpip(
        &mut self,
        channel: Channel<server::Msg>,
        host: &str,
        port: u32,
        _: &str,
        _: u32,
        reply: server::ChannelOpenHandle,
        _: &mut server::Session,
    ) -> Result<(), Self::Error> {
        if host != self.allowed.host || port != u32::from(self.allowed.port) {
            return Ok(());
        }
        let mut upstream = TcpStream::connect((host, port as u16)).await?;
        reply.accept().await;
        tokio::spawn(async move {
            let mut stream = channel.into_stream();
            let _ = tokio::io::copy_bidirectional(&mut stream, &mut upstream).await;
        });
        Ok(())
    }
}

async fn jump_server(
    allowed: NetworkEndpoint,
) -> (SshJumpHost, Arc<AtomicUsize>, tokio::task::JoinHandle<()>) {
    let key = PrivateKey::random(&mut UnwrapErr(getrandom::SysRng), Algorithm::Ed25519).unwrap();
    jump_server_with_keys(allowed, vec![key], 0, Arc::new(AtomicUsize::new(0))).await
}

async fn jump_server_with_keys(
    allowed: NetworkEndpoint,
    keys: Vec<PrivateKey>,
    pinned_key: usize,
    accepted_streams: Arc<AtomicUsize>,
) -> (SshJumpHost, Arc<AtomicUsize>, tokio::task::JoinHandle<()>) {
    let pin = keys[pinned_key]
        .public_key()
        .fingerprint(HashAlg::Sha256)
        .to_string();
    let config = Arc::new(server::Config {
        keys,
        auth_rejection_time: std::time::Duration::ZERO,
        ..Default::default()
    });
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let hop = SshJumpHost {
        endpoint: NetworkEndpoint {
            host: "127.0.0.1".into(),
            port: listener.local_addr().unwrap().port(),
        },
        user: "deploy".into(),
        credential_ref: "jump".into(),
        authentication: veilway_domain::SshAuthentication::Password,
        host_key_sha256: pin,
    };
    let auth_calls = Arc::new(AtomicUsize::new(0));
    let calls = auth_calls.clone();
    let task = tokio::spawn(async move {
        while let Ok((socket, _)) = listener.accept().await {
            accepted_streams.fetch_add(1, Ordering::SeqCst);
            let config = config.clone();
            let allowed = allowed.clone();
            let calls = calls.clone();
            tokio::spawn(async move {
                if let Ok(session) = server::run_stream(
                    config,
                    socket,
                    JumpHandler {
                        allowed,
                        auth_calls: calls,
                    },
                )
                .await
                {
                    let _ = session.await;
                }
            });
        }
    });
    (hop, auth_calls, task)
}

#[tokio::test]
async fn a_second_jump_retries_on_a_new_channel_without_reauthenticating_its_parent() {
    use russh::keys::ssh_key::EcdsaCurve;
    let (target, echo) = echo_server().await;
    let attempts = Arc::new(AtomicUsize::new(0));
    let (second, second_auth, second_task) = jump_server_with_keys(
        target.clone(),
        vec![
            PrivateKey::random(&mut UnwrapErr(getrandom::SysRng), Algorithm::Ed25519).unwrap(),
            PrivateKey::random(
                &mut UnwrapErr(getrandom::SysRng),
                Algorithm::Ecdsa {
                    curve: EcdsaCurve::NistP256,
                },
            )
            .unwrap(),
        ],
        1,
        attempts.clone(),
    )
    .await;
    let (first, first_auth, first_task) = jump_server(second.endpoint.clone()).await;
    roundtrip(
        &ConnectionDialer::with_provider(Arc::new(Secrets)),
        &target,
        &ConnectionRoute {
            proxy: None,
            jump_hosts: vec![first, second],
        },
    )
    .await;
    assert_eq!(attempts.load(Ordering::SeqCst), 2);
    assert_eq!(first_auth.load(Ordering::SeqCst), 1);
    assert_eq!(second_auth.load(Ordering::SeqCst), 1);
    first_task.abort();
    second_task.abort();
    echo.await.unwrap();
}

#[tokio::test]
async fn ssh_keeps_existing_unencrypted_ppk_and_reports_additional_authentication() {
    let (target, _, server) = jump_server(NetworkEndpoint {
        host: "127.0.0.1".into(),
        port: 1,
    })
    .await;
    let dialer = ConnectionDialer::default();
    let route = ConnectionRoute::default();
    let session = dialer
        .connect_ssh(
            &target.endpoint,
            &route,
            &target.host_key_sha256,
            &target.user,
            SshAuthentication::PrivateKey,
            FIXTURE_PPK,
        )
        .await
        .expect("existing unencrypted PuTTY key still authenticates");
    drop(session);

    let error = dialer
        .connect_ssh(
            &target.endpoint,
            &route,
            &target.host_key_sha256,
            "unsupported-auth-method",
            SshAuthentication::PrivateKey,
            FIXTURE_PPK,
        )
        .await
        .err()
        .expect("additional interactive authentication is unavailable");
    assert_eq!(
        error.connection.unwrap().stage,
        ConnectionStage::Authentication
    );
    assert_eq!(
        error.message,
        "SSH publickey authentication was rejected; server advertised methods: keyboard-interactive"
    );
    server.abort();
}

#[tokio::test]
async fn ssh_reports_private_key_input_errors_before_authenticating() {
    let (target, auth_calls, server) = jump_server(NetworkEndpoint {
        host: "127.0.0.1".into(),
        port: 1,
    })
    .await;
    let key = PrivateKey::random(&mut UnwrapErr(getrandom::SysRng), Algorithm::Ed25519).unwrap();
    let encrypted = key
        .encrypt(&mut UnwrapErr(getrandom::SysRng), "fixture-passphrase")
        .unwrap();
    let unencrypted_bundle = serde_json::json!({
        "private_key_pem": key.to_openssh(Default::default()).unwrap().as_str(),
        "passphrase": "fixture-passphrase",
    });
    let inputs = [
        (
            key.public_key().to_openssh().unwrap(),
            "SSH public key was provided instead of a private key",
        ),
        (
            encrypted
                .to_openssh(Default::default())
                .unwrap()
                .to_string(),
            "SSH private key is encrypted and requires a passphrase credential bundle",
        ),
        (
            unencrypted_bundle.to_string(),
            "SSH private key is not encrypted; omit the passphrase",
        ),
        (
            serde_json::json!({
                "private_key_pem": FIXTURE_PPK,
                "passphrase": "fixture-passphrase",
            })
            .to_string(),
            "SSH private key is not encrypted; omit the passphrase",
        ),
        (
            "PuTTY-User-Key-File-3: ssh-ed25519\nEncryption: aes256-cbc".into(),
            "SSH PuTTY private key could not be read; export an OpenSSH private key",
        ),
        (
            "-----BEGIN ENCRYPTED PRIVATE KEY-----".into(),
            "SSH encrypted PKCS#8 keys must be converted to OpenSSH format",
        ),
    ];
    for (secret, expected) in inputs {
        let error = ConnectionDialer::default()
            .connect_ssh(
                &target.endpoint,
                &ConnectionRoute::default(),
                &target.host_key_sha256,
                &target.user,
                SshAuthentication::PrivateKey,
                &secret,
            )
            .await
            .err()
            .expect("invalid SSH key must be rejected");
        assert_eq!(error.code, ErrorCode::ValidationFailed);
        assert_eq!(error.message, expected);
        assert_eq!(
            error.connection.unwrap().stage,
            ConnectionStage::Authentication
        );
    }
    assert_eq!(auth_calls.load(Ordering::SeqCst), 0);
    server.abort();
}

#[tokio::test]
async fn discovery_pins_two_jumps_before_authentication_and_never_logs_into_target() {
    let (target, target_auth, target_server) = jump_server(NetworkEndpoint {
        host: "127.0.0.1".into(),
        port: 1,
    })
    .await;
    let (second, second_auth, second_server) = jump_server(target.endpoint.clone()).await;
    let (first, first_auth, first_server) = jump_server(second.endpoint.clone()).await;
    let mut route = ConnectionRoute {
        proxy: None,
        jump_hosts: vec![first.clone(), second.clone()],
    };
    for hop in &mut route.jump_hosts {
        hop.host_key_sha256.clear();
    }
    assert!(route.validate().is_err());
    let (pin, discovered) = tokio::time::timeout(
        std::time::Duration::from_secs(8),
        ConnectionDialer::with_provider(Arc::new(Secrets)).discover_ssh_route(
            &target.endpoint,
            &route,
            None,
        ),
    )
    .await
    .unwrap()
    .unwrap();
    assert_eq!(pin, target.host_key_sha256);
    assert_eq!(discovered.jump_hosts, vec![first, second]);
    assert_eq!(first_auth.load(Ordering::SeqCst), 2);
    assert_eq!(second_auth.load(Ordering::SeqCst), 1);
    assert_eq!(target_auth.load(Ordering::SeqCst), 0);
    first_server.abort();
    second_server.abort();
    target_server.abort();
}

#[tokio::test]
async fn cancelling_key_exchange_closes_the_target_and_its_jump_route() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let target = NetworkEndpoint {
        host: "127.0.0.1".into(),
        port: listener.local_addr().unwrap().port(),
    };
    let (ready, wait_ready) = tokio::sync::oneshot::channel();
    let (closed, wait_closed) = tokio::sync::oneshot::channel();
    let stalled = tokio::spawn(async move {
        let (mut socket, _) = listener.accept().await.unwrap();
        socket
            .write_all(b"SSH-2.0-stalled-fixture\r\n")
            .await
            .unwrap();
        // Wait for the client KEX packet, not just its identification line,
        // so russh has definitely spawned the task that owns the stream.
        while socket.read_u8().await.unwrap() != b'\n' {}
        let length = socket.read_u32().await.unwrap() as usize;
        assert!(length < 65_536);
        let mut packet = vec![0; length];
        socket.read_exact(&mut packet).await.unwrap();
        let _ = ready.send(());
        let mut rest = Vec::new();
        let _ = socket.read_to_end(&mut rest).await;
        let _ = closed.send(());
    });
    let (hop, calls, server) = jump_server(target.clone()).await;
    let probe = tokio::spawn(async move {
        ConnectionDialer::with_provider(Arc::new(Secrets))
            .discover_ssh_route(
                &target,
                &ConnectionRoute {
                    proxy: None,
                    jump_hosts: vec![hop],
                },
                None,
            )
            .await
    });
    tokio::time::timeout(std::time::Duration::from_secs(3), wait_ready)
        .await
        .unwrap()
        .unwrap();
    probe.abort();
    let _ = probe.await;
    tokio::time::timeout(std::time::Duration::from_secs(3), wait_closed)
        .await
        .expect("cancelled KEX must close its routed stream")
        .unwrap();
    assert_eq!(calls.load(Ordering::SeqCst), 1);
    server.abort();
    stalled.abort();
}

#[tokio::test]
async fn a_failed_proxy_is_not_reported_as_a_jump_failure() {
    let closed = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = closed.local_addr().unwrap().port();
    drop(closed);
    let target = NetworkEndpoint {
        host: "127.0.0.1".into(),
        port: 22,
    };
    let route = ConnectionRoute {
        proxy: Some(ConnectionProxy {
            url: format!("http://127.0.0.1:{port}"),
            credential_ref: None,
            tls_ca_ref: None,
        }),
        jump_hosts: vec![SshJumpHost {
            endpoint: NetworkEndpoint {
                host: "127.0.0.1".into(),
                port: 2200,
            },
            user: "deploy".into(),
            credential_ref: "jump".into(),
            authentication: veilway_domain::SshAuthentication::Password,
            host_key_sha256: String::new(),
        }],
    };
    let error = ConnectionDialer::with_provider(Arc::new(Secrets))
        .discover_ssh_route(&target, &route, None)
        .await
        .err()
        .unwrap();
    let failure = error.connection.unwrap();
    assert_eq!(failure.stage, veilway_domain::ConnectionStage::Proxy);
    assert_eq!(failure.jump, None);
}

#[tokio::test]
async fn two_ssh_jumps_forward_only_after_pinned_handshakes() {
    let (upstream, echo) = echo_server().await;
    let (second, second_auth, second_server) = jump_server(upstream.clone()).await;
    let (first, first_auth, first_server) = jump_server(second.endpoint.clone()).await;
    roundtrip(
        &ConnectionDialer::with_provider(Arc::new(Secrets)),
        &upstream,
        &ConnectionRoute {
            proxy: None,
            jump_hosts: vec![first, second],
        },
    )
    .await;
    assert_eq!(first_auth.load(Ordering::SeqCst), 1);
    assert_eq!(second_auth.load(Ordering::SeqCst), 1);
    first_server.abort();
    second_server.abort();
    echo.abort();
}

#[tokio::test]
async fn the_gateway_can_keep_the_target_and_two_jumps_idle_past_the_legacy_limit() {
    let (target, _, target_task) = jump_server(NetworkEndpoint {
        host: "127.0.0.1".into(),
        port: 1,
    })
    .await;
    let (second, _, second_task) = jump_server(target.endpoint.clone()).await;
    let (first, _, first_task) = jump_server(second.endpoint.clone()).await;
    let route = ConnectionRoute {
        proxy: None,
        jump_hosts: vec![first, second],
    };
    let connection = ConnectionDialer::with_provider(Arc::new(Secrets))
        .connect_ssh_for_tunnel(
            &target.endpoint,
            &route,
            &target.host_key_sha256,
            &target.user,
            SshAuthentication::Password,
            "jump-password",
        )
        .await
        .unwrap();
    tokio::time::pause();
    tokio::time::advance(std::time::Duration::from_secs(121)).await;
    tokio::task::yield_now().await;
    tokio::time::resume();
    connection.open_session().await.unwrap();
    for task in [target_task, second_task, first_task] {
        task.abort();
    }
}

#[tokio::test]
async fn tunnel_dial_uses_the_gateway_deadline_for_a_stalled_key_exchange() {
    use tokio::time::{Duration, Instant, advance, pause, resume, timeout_at};
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let target = NetworkEndpoint {
        host: "127.0.0.1".into(),
        port: listener.local_addr().unwrap().port(),
    };
    let dialer = ConnectionDialer::default();
    let route = ConnectionRoute::default();
    let pin = format!("SHA256:{}", "A".repeat(43));
    let deadline = Instant::now() + Duration::from_secs(45);
    let dial = tokio::spawn(async move {
        timeout_at(
            deadline,
            dialer.connect_ssh_for_tunnel(
                &target,
                &route,
                &pin,
                "deploy",
                SshAuthentication::Password,
                "jump-password",
            ),
        )
        .await
    });
    let (mut socket, _) = listener.accept().await.unwrap();
    assert_eq!(socket.read_u8().await.unwrap(), b'S');
    pause();
    advance(Duration::from_secs(31)).await;
    tokio::task::yield_now().await;
    assert!(!dial.is_finished());
    advance(Duration::from_secs(15)).await;
    assert!(dial.await.unwrap().is_err());
    resume();
    let mut rest = Vec::new();
    tokio::time::timeout(Duration::from_secs(2), socket.read_to_end(&mut rest))
        .await
        .unwrap()
        .unwrap();
}

#[tokio::test]
async fn wrong_target_pin_stays_a_host_key_failure_after_algorithm_retry() {
    let (target, auth_calls, server) = jump_server(NetworkEndpoint {
        host: "127.0.0.1".into(),
        port: 1,
    })
    .await;
    let wrong_pin = format!("SHA256:{}", "A".repeat(43));
    let error = ConnectionDialer::default()
        .connect_ssh_password(
            &target.endpoint,
            &ConnectionRoute::default(),
            &wrong_pin,
            &target.user,
            "jump-password",
        )
        .await
        .err()
        .expect("the rotated key must be refused");
    assert_eq!(
        error.connection,
        Some(veilway_domain::ConnectionFailure {
            stage: ConnectionStage::HostKey,
            jump: None,
        })
    );
    assert_eq!(auth_calls.load(Ordering::SeqCst), 0);
    server.abort();
}

#[tokio::test]
async fn wrong_jump_host_key_is_rejected_before_password_authentication() {
    let target = NetworkEndpoint {
        host: "127.0.0.1".into(),
        port: 1,
    };
    let (mut hop, auth_calls, server) = jump_server(target.clone()).await;
    hop.host_key_sha256 = format!("SHA256:{}", "A".repeat(43));
    let result = ConnectionDialer::with_provider(Arc::new(Secrets))
        .connect(
            &target,
            &ConnectionRoute {
                proxy: None,
                jump_hosts: vec![hop],
            },
        )
        .await;
    assert!(result.is_err());
    let failure = result.err().unwrap().connection.unwrap();
    assert_eq!(failure.stage, veilway_domain::ConnectionStage::HostKey);
    assert_eq!(failure.jump, Some(1));
    assert_eq!(auth_calls.load(Ordering::SeqCst), 0);
    server.abort();
}

fn tls_proxy_identity() -> (TlsAcceptor, String) {
    let key = rcgen::KeyPair::generate().unwrap();
    let params = rcgen::CertificateParams::new(vec!["127.0.0.1".into()]).unwrap();
    let certificate = params.self_signed(&key).unwrap();
    let config = rustls::ServerConfig::builder_with_provider(Arc::new(
        rustls::crypto::ring::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .unwrap()
    .with_no_client_auth()
    .with_single_cert(
        vec![CertificateDer::from(certificate.der().to_vec())],
        PrivateKeyDer::Pkcs8(key.serialize_der().into()),
    )
    .unwrap();
    (TlsAcceptor::from(Arc::new(config)), certificate.pem())
}

struct TlsProxySecrets {
    ca: String,
}

#[async_trait]
impl CredentialProvider for TlsProxySecrets {
    async fn execute_with_credential(
        &self,
        reference: &CredentialRef,
        request: OutboundRequest,
    ) -> Result<OutboundResponse, DomainError> {
        assert_eq!(request.operation, "resolve_secret");
        let secret = match reference.0.as_str() {
            "proxy" => "user:pass".to_string(),
            "proxy-ca" => self.ca.clone(),
            _ => return Err(DomainError::not_found("credential")),
        };
        Ok(OutboundResponse {
            status: 200,
            body: serde_json::json!({"secret": secret}),
        })
    }
}

#[tokio::test]
async fn https_connect_wraps_the_proxy_leg_in_tls() {
    let (upstream, echo) = echo_server().await;
    let (acceptor, ca) = tls_proxy_identity();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let proxy_endpoint = NetworkEndpoint {
        host: "127.0.0.1".into(),
        port: listener.local_addr().unwrap().port(),
    };
    let expected = upstream.clone();
    let proxy = tokio::spawn(async move {
        let (socket, _) = listener.accept().await.unwrap();
        let mut socket = acceptor.accept(socket).await.unwrap();
        let mut headers = Vec::new();
        while !headers.ends_with(b"\r\n\r\n") {
            headers.push(socket.read_u8().await.unwrap());
        }
        let headers = String::from_utf8(headers).unwrap();
        assert!(headers.starts_with(&format!("CONNECT {} HTTP/1.1\r\n", expected.authority())));
        let mut target = TcpStream::connect((expected.host.as_str(), expected.port))
            .await
            .unwrap();
        socket
            .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
            .await
            .unwrap();
        let _ = tokio::io::copy_bidirectional(&mut socket, &mut target).await;
    });
    let route = ConnectionRoute {
        proxy: Some(ConnectionProxy {
            url: format!("https://{}:{}", proxy_endpoint.host, proxy_endpoint.port),
            tls_ca_ref: Some("proxy-ca".into()),
            credential_ref: Some("proxy".into()),
        }),
        jump_hosts: vec![],
    };
    roundtrip(
        &ConnectionDialer::with_provider(Arc::new(TlsProxySecrets { ca })),
        &upstream,
        &route,
    )
    .await;
    proxy.await.unwrap();
    echo.await.unwrap();
}

#[tokio::test]
async fn socks5_over_tls_wraps_the_proxy_leg_in_tls() {
    let (upstream, echo) = echo_server().await;
    let (acceptor, ca) = tls_proxy_identity();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let proxy_endpoint = NetworkEndpoint {
        host: "127.0.0.1".into(),
        port: listener.local_addr().unwrap().port(),
    };
    let expected = upstream.clone();
    let proxy = tokio::spawn(async move {
        let (socket, _) = listener.accept().await.unwrap();
        let mut socket = acceptor.accept(socket).await.unwrap();
        let mut hello = [0; 3];
        socket.read_exact(&mut hello).await.unwrap();
        assert_eq!(hello, [5, 1, 2]);
        socket.write_all(&[5, 2]).await.unwrap();
        let mut auth = [0; 11];
        socket.read_exact(&mut auth).await.unwrap();
        assert_eq!(&auth, b"\x01\x04user\x04pass");
        socket.write_all(&[1, 0]).await.unwrap();
        let mut header = [0; 5];
        socket.read_exact(&mut header).await.unwrap();
        assert_eq!(header[..4], [5, 1, 0, 3]);
        let mut host = vec![0; header[4] as usize];
        socket.read_exact(&mut host).await.unwrap();
        assert_eq!(host, b"cache.internal");
        assert_eq!(socket.read_u16().await.unwrap(), expected.port);
        let mut target = TcpStream::connect((expected.host.as_str(), expected.port))
            .await
            .unwrap();
        socket
            .write_all(&[5, 0, 0, 1, 127, 0, 0, 1, 0, 0])
            .await
            .unwrap();
        let _ = tokio::io::copy_bidirectional(&mut socket, &mut target).await;
    });
    let route = ConnectionRoute {
        proxy: Some(ConnectionProxy {
            url: format!("socks5s://{}:{}", proxy_endpoint.host, proxy_endpoint.port),
            tls_ca_ref: Some("proxy-ca".into()),
            credential_ref: Some("proxy".into()),
        }),
        jump_hosts: vec![],
    };
    roundtrip(
        &ConnectionDialer::with_provider(Arc::new(TlsProxySecrets { ca })),
        &NetworkEndpoint {
            host: "cache.internal".into(),
            port: upstream.port,
        },
        &route,
    )
    .await;
    proxy.await.unwrap();
    echo.await.unwrap();
}
