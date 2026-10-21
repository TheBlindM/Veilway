use async_trait::async_trait;
use russh::{
    Channel,
    keys::{Algorithm, HashAlg, PrivateKey},
    server,
};
use std::sync::{
    Arc,
    atomic::{AtomicUsize, Ordering},
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
};
use veilway_connect::ConnectionDialer;
use veilway_credential::{CredentialProvider, CredentialRef, OutboundRequest, OutboundResponse};
use veilway_domain::{
    ConnectionProxy, ConnectionRoute, DomainError, NetworkEndpoint, ProxyProtocol, SshJumpHost,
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
            protocol: ProxyProtocol::HttpConnect,
            endpoint: proxy_endpoint,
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
            protocol: ProxyProtocol::Socks5,
            endpoint: proxy_endpoint,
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
    async fn channel_open_direct_tcpip(
        &mut self,
        channel: Channel<server::Msg>,
        host: &str,
        port: u32,
        _: &str,
        _: u32,
        _: &mut server::Session,
    ) -> Result<bool, Self::Error> {
        if host != self.allowed.host || port != u32::from(self.allowed.port) {
            return Ok(false);
        }
        let mut upstream = TcpStream::connect((host, port as u16)).await?;
        tokio::spawn(async move {
            let mut stream = channel.into_stream();
            let _ = tokio::io::copy_bidirectional(&mut stream, &mut upstream).await;
        });
        Ok(true)
    }
}

async fn jump_server(
    allowed: NetworkEndpoint,
) -> (SshJumpHost, Arc<AtomicUsize>, tokio::task::JoinHandle<()>) {
    let key = PrivateKey::random(&mut rand_core::OsRng, Algorithm::Ed25519).unwrap();
    let pin = key.public_key().fingerprint(HashAlg::Sha256).to_string();
    let config = Arc::new(server::Config {
        keys: vec![key],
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
        let (socket, _) = listener.accept().await.unwrap();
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
    (hop, auth_calls, task)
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
    assert_eq!(auth_calls.load(Ordering::SeqCst), 0);
    server.abort();
}
