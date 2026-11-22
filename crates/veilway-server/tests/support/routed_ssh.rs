use russh::keys::ssh_key::rand_core::UnwrapErr;
use russh::{
    Channel, ChannelId,
    keys::{
        Algorithm, Certificate, HashAlg, PrivateKey, PublicKey, ssh_key::certificate::CertType,
    },
    server,
};
use std::sync::{Arc, Mutex};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    task::JoinHandle,
};
use veilway_domain::{
    ConnectionProxy, ConnectionRoute, NetworkEndpoint, ProxyProtocol, SshJumpHost,
};

#[derive(Default)]
pub struct Observed {
    pub exit_status: u32,
    pub hold_command: bool,
    pub signals: Vec<String>,
    pub auth_count: usize,
    pub key_auth_count: usize,
    pub cert_auth_count: usize,
    pub command: String,
    pub stdin: Vec<u8>,
}
struct Handler {
    observed: Arc<Mutex<Observed>>,
    forward_to: Option<NetworkEndpoint>,
    accepted_key: Option<PublicKey>,
    accepted_ca: Option<PublicKey>,
    additional_output: Vec<u8>,
}
impl server::Handler for Handler {
    type Error = russh::Error;
    async fn auth_password(
        &mut self,
        user: &str,
        password: &str,
    ) -> Result<server::Auth, Self::Error> {
        self.observed.lock().unwrap().auth_count += 1;
        Ok(
            if self.accepted_key.is_none()
                && self.accepted_ca.is_none()
                && user == "deploy"
                && password == "ssh-password-abc"
            {
                server::Auth::Accept
            } else {
                server::Auth::reject()
            },
        )
    }
    async fn auth_publickey(
        &mut self,
        user: &str,
        key: server::VerifiedPublicKey<'_>,
    ) -> Result<server::Auth, Self::Error> {
        self.observed.lock().unwrap().key_auth_count += 1;
        Ok(
            if user == "deploy" && self.accepted_key.as_ref() == Some(key.public_key) {
                server::Auth::Accept
            } else {
                server::Auth::reject()
            },
        )
    }
    async fn auth_openssh_certificate(
        &mut self,
        user: &str,
        certificate: &Certificate,
    ) -> Result<server::Auth, Self::Error> {
        self.observed.lock().unwrap().cert_auth_count += 1;
        let valid = self.accepted_ca.as_ref().is_some_and(|ca| {
            certificate
                .validate([&ca.fingerprint(HashAlg::Sha256)])
                .is_ok()
                && certificate.cert_type() == CertType::User
                && user == "deploy"
                && (certificate.valid_principals().is_empty()
                    || certificate
                        .valid_principals()
                        .iter()
                        .any(|principal| principal == user))
                && certificate.critical_options().is_empty()
        });
        Ok(if valid {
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
        if self.forward_to.is_none() {
            reply.accept().await;
        }
        Ok(())
    }
    async fn exec_request(
        &mut self,
        channel: ChannelId,
        data: &[u8],
        session: &mut server::Session,
    ) -> Result<(), Self::Error> {
        self.observed.lock().unwrap().command = String::from_utf8_lossy(data).into_owned();
        session.channel_success(channel)?;
        Ok(())
    }
    async fn data(
        &mut self,
        _: ChannelId,
        data: &[u8],
        _: &mut server::Session,
    ) -> Result<(), Self::Error> {
        self.observed.lock().unwrap().stdin.extend_from_slice(data);
        Ok(())
    }
    async fn channel_eof(
        &mut self,
        channel: ChannelId,
        session: &mut server::Session,
    ) -> Result<(), Self::Error> {
        if self.observed.lock().unwrap().hold_command {
            return Ok(());
        }
        let echoed = self.observed.lock().unwrap().stdin.clone();
        session.data(channel, echoed)?;
        session.data(channel, self.additional_output.clone())?;
        session.eof(channel)?;
        session.exit_status_request(channel, self.observed.lock().unwrap().exit_status)?;
        session.close(channel)?;
        Ok(())
    }
    async fn signal(
        &mut self,
        channel: ChannelId,
        signal: russh::Sig,
        session: &mut server::Session,
    ) -> Result<(), Self::Error> {
        self.observed
            .lock()
            .unwrap()
            .signals
            .push(format!("{signal:?}"));
        session.exit_status_request(channel, 143)?;
        session.eof(channel)?;
        session.close(channel)?;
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
        if !self
            .forward_to
            .as_ref()
            .is_some_and(|e| e.host == host && u32::from(e.port) == port)
        {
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
async fn ssh(
    observed: Arc<Mutex<Observed>>,
    forward_to: Option<NetworkEndpoint>,
    accepted_key: Option<PublicKey>,
    additional_output: Vec<u8>,
    accepted_ca: Option<PublicKey>,
) -> (NetworkEndpoint, String, JoinHandle<()>) {
    let key = PrivateKey::random(&mut UnwrapErr(getrandom::SysRng), Algorithm::Ed25519).unwrap();
    let pin = key.public_key().fingerprint(HashAlg::Sha256).to_string();
    let config = Arc::new(server::Config {
        keys: vec![key],
        auth_rejection_time: std::time::Duration::ZERO,
        ..Default::default()
    });
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let endpoint = NetworkEndpoint {
        host: "127.0.0.1".into(),
        port: listener.local_addr().unwrap().port(),
    };
    let task = tokio::spawn(async move {
        let mut sessions = tokio::task::JoinSet::new();
        loop {
            let (socket, _) = listener.accept().await.unwrap();
            let config = config.clone();
            let handler = Handler {
                observed: observed.clone(),
                forward_to: forward_to.clone(),
                accepted_key: accepted_key.clone(),
                accepted_ca: accepted_ca.clone(),
                additional_output: additional_output.clone(),
            };
            sessions.spawn(async move {
                if let Ok(session) = server::run_stream(config, socket, handler).await {
                    let _ = session.await;
                }
            });
        }
    });
    (endpoint, pin, task)
}
pub struct Network {
    pub target: NetworkEndpoint,
    pub target_pin: String,
    pub route: ConnectionRoute,
    pub observed: Arc<Mutex<Observed>>,
    pub jump_observed: Arc<Mutex<Observed>>,
    tasks: Vec<JoinHandle<()>>,
}
impl Network {
    pub async fn start() -> Self {
        let observed = Arc::new(Mutex::new(Observed::default()));
        let (target, target_pin, target_task) =
            ssh(observed.clone(), None, None, vec![], None).await;
        let mut network = Self::route_to(target).await;
        network.target_pin = target_pin;
        network.observed = observed;
        network.tasks.push(target_task);
        network
    }
    pub async fn start_with_private_key(key: PublicKey) -> Self {
        Self::start_with_private_key_and_output(key, vec![]).await
    }
    pub async fn start_with_private_key_and_output(key: PublicKey, output: Vec<u8>) -> Self {
        let observed = Arc::new(Mutex::new(Observed::default()));
        let (target, target_pin, target_task) =
            ssh(observed.clone(), None, Some(key), output, None).await;
        let mut network = Self::route_to(target).await;
        network.target_pin = target_pin;
        network.observed = observed;
        network.tasks.push(target_task);
        network
    }
    pub async fn start_with_certificate_authority(ca: PublicKey) -> Self {
        let observed = Arc::new(Mutex::new(Observed::default()));
        let (target, target_pin, task) = ssh(observed.clone(), None, None, vec![], Some(ca)).await;
        let mut network = Self::route_to(target).await;
        network.target_pin = target_pin;
        network.observed = observed;
        network.tasks.push(task);
        network
    }
    pub async fn route_to(target: NetworkEndpoint) -> Self {
        Self::route_to_with_proxy(target, ProxyProtocol::HttpConnect).await
    }
    pub async fn route_to_with_proxy(target: NetworkEndpoint, protocol: ProxyProtocol) -> Self {
        Self::route_to_with_proxy_and_key(target, protocol, None, None).await
    }
    pub async fn route_to_with_private_key(
        target: NetworkEndpoint,
        protocol: ProxyProtocol,
        key: PublicKey,
    ) -> Self {
        Self::route_to_with_proxy_and_key(target, protocol, Some(key), None).await
    }
    pub async fn route_to_with_certificate_authority(
        target: NetworkEndpoint,
        protocol: ProxyProtocol,
        ca: PublicKey,
    ) -> Self {
        Self::route_to_with_proxy_and_key(target, protocol, None, Some(ca)).await
    }
    #[allow(dead_code)]
    pub async fn start_with_target_and_jump_certificate(ca: PublicKey) -> Self {
        let observed = Arc::new(Mutex::new(Observed::default()));
        let (target, target_pin, task) = ssh(observed.clone(), None, None, vec![], None).await;
        let mut network =
            Self::route_to_with_certificate_authority(target, ProxyProtocol::HttpConnect, ca).await;
        network.target_pin = target_pin;
        network.observed = observed;
        network.tasks.push(task);
        network
    }

    pub async fn start_with_target_and_jump_keys(
        target_key: PublicKey,
        jump_key: PublicKey,
    ) -> Self {
        let observed = Arc::new(Mutex::new(Observed::default()));
        let (target, target_pin, task) =
            ssh(observed.clone(), None, Some(target_key), vec![], None).await;
        let mut network =
            Self::route_to_with_private_key(target, ProxyProtocol::HttpConnect, jump_key).await;
        network.target_pin = target_pin;
        network.observed = observed;
        network.tasks.push(task);
        network
    }
    async fn route_to_with_proxy_and_key(
        target: NetworkEndpoint,
        protocol: ProxyProtocol,
        jump_key: Option<PublicKey>,
        jump_ca: Option<PublicKey>,
    ) -> Self {
        let target_pin = String::new();
        let authentication = if jump_ca.is_some() {
            veilway_domain::SshAuthentication::Certificate
        } else if jump_key.is_some() {
            veilway_domain::SshAuthentication::PrivateKey
        } else {
            veilway_domain::SshAuthentication::Password
        };
        let credential_ref = if jump_ca.is_some() {
            "ssh-jump-certificate-e2e"
        } else if jump_key.is_some() {
            "ssh-jump-key-e2e"
        } else {
            "ssh-prod-gpu-1"
        };
        let observed = Arc::new(Mutex::new(Observed::default()));
        let jump_observed = Arc::new(Mutex::new(Observed::default()));
        let (jump, jump_pin, jump_task) = ssh(
            jump_observed.clone(),
            Some(target.clone()),
            jump_key,
            vec![],
            jump_ca,
        )
        .await;
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let proxy_endpoint = NetworkEndpoint {
            host: "127.0.0.1".into(),
            port: listener.local_addr().unwrap().port(),
        };
        let first = jump.clone();
        let proxy_task = tokio::spawn(async move {
            let mut connections = tokio::task::JoinSet::new();
            loop {
                let (mut socket, _) = listener.accept().await.unwrap();
                let first = first.clone();
                connections.spawn(async move {
                    if protocol == ProxyProtocol::Socks5 {
                        let mut hello = [0; 3];
                        socket.read_exact(&mut hello).await.unwrap();
                        assert_eq!(hello, [5, 1, 2]);
                        socket.write_all(&[5, 2]).await.unwrap();
                        let mut auth = [0; 11];
                        socket.read_exact(&mut auth).await.unwrap();
                        assert_eq!(&auth, b"\x01\x04user\x04pass");
                        socket.write_all(&[1, 0]).await.unwrap();
                        let mut target = [0; 10];
                        socket.read_exact(&mut target).await.unwrap();
                        assert_eq!(&target[..8], &[5, 1, 0, 1, 127, 0, 0, 1]);
                        assert_eq!(u16::from_be_bytes([target[8], target[9]]), first.port);
                        let mut upstream = TcpStream::connect((first.host.as_str(), first.port))
                            .await
                            .unwrap();
                        socket
                            .write_all(&[5, 0, 0, 1, 127, 0, 0, 1, 0, 0])
                            .await
                            .unwrap();
                        let _ = tokio::io::copy_bidirectional(&mut socket, &mut upstream).await;
                        return;
                    }
                    let mut headers = Vec::new();
                    while !headers.ends_with(b"\r\n\r\n") {
                        assert!(headers.len() < 8192);
                        headers.push(socket.read_u8().await.unwrap());
                    }
                    let headers = String::from_utf8(headers).unwrap();
                    assert!(
                        headers.starts_with(&format!("CONNECT {} HTTP/1.1\r\n", first.authority()))
                    );
                    assert!(headers.contains("Proxy-Authorization: Basic dXNlcjpwYXNz\r\n"));
                    let mut upstream = TcpStream::connect((first.host.as_str(), first.port))
                        .await
                        .unwrap();
                    socket
                        .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
                        .await
                        .unwrap();
                    let _ = tokio::io::copy_bidirectional(&mut socket, &mut upstream).await;
                });
            }
        });
        let proxy_url = format!(
            "{}://{}:{}",
            match protocol {
                ProxyProtocol::HttpConnect => "http",
                ProxyProtocol::Socks5 => "socks5",
            },
            proxy_endpoint.host,
            proxy_endpoint.port
        );
        Self {
            target,
            target_pin,
            observed,
            jump_observed,
            route: ConnectionRoute {
                proxy: Some(ConnectionProxy {
                    url: proxy_url,
                    tls_ca_ref: None,
                    credential_ref: Some("route-proxy-e2e".into()),
                }),
                jump_hosts: vec![SshJumpHost {
                    endpoint: jump,
                    user: "deploy".into(),
                    credential_ref: credential_ref.into(),
                    authentication,
                    host_key_sha256: jump_pin,
                }],
            },
            tasks: vec![jump_task, proxy_task],
        }
    }
}
impl Drop for Network {
    fn drop(&mut self) {
        for task in &self.tasks {
            task.abort();
        }
    }
}
