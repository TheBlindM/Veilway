//! Shared transport for operator-configured endpoints. There is no Agent
//! tool for opening an arbitrary connection. Credentials remain inside the
//! broker trust domain and every SSH hop requires a pinned host key.

use base64::Engine;
use russh::{
    client,
    keys::{
        Algorithm, Certificate, HashAlg, PrivateKey, PrivateKeyWithHashAlg, PublicKey,
        decode_secret_key,
        ssh_key::{Fingerprint, Kdf, certificate::CertType},
    },
};
use rustls::pki_types::{CertificateDer, ServerName, pem::PemObject};
use std::{
    collections::BTreeMap,
    pin::Pin,
    sync::Arc,
    task::{Context, Poll},
    time::Duration,
};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::net::TcpStream;
use veilway_credential::{CredentialProvider, CredentialRef, OutboundRequest};
use veilway_domain::{
    ConnectionProxy, ConnectionRoute, DomainError, ErrorCode, NetworkEndpoint, ProxyProtocol,
    SshAuthentication, validate_credential_reference, validate_host_key_pin, validate_ssh_user,
};

pub trait ConnectionStream: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send> ConnectionStream for T {}
type BoxStream = Box<dyn ConnectionStream>;

fn unavailable(message: &'static str) -> DomainError {
    DomainError::new(ErrorCode::UpstreamUnavailable, message)
}

struct PinnedHostKey(String);

struct DiscoveredHostKey(Arc<std::sync::Mutex<Option<String>>>);
impl client::Handler for DiscoveredHostKey {
    type Error = russh::Error;
    async fn check_server_key(&mut self, key: &PublicKey) -> Result<bool, Self::Error> {
        if let Ok(mut result) = self.0.lock() {
            *result = Some(key.fingerprint(HashAlg::Sha256).to_string());
        }
        // Discovery never authenticates. A separate connection uses the
        // administrator-persisted pin before any credentials are sent.
        Ok(false)
    }
}

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct EncryptedPrivateKey {
    private_key_pem: String,
    passphrase: String,
}

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct CertificateCredential {
    private_key_pem: String,
    certificate_openssh: String,
    ca_key_sha256: String,
    #[serde(default)]
    passphrase: Option<String>,
}

async fn decode_private_key(secret: &str) -> Result<(PrivateKey, Vec<String>), DomainError> {
    if !secret.trim_start().starts_with('{') {
        return decode_secret_key(secret, None)
            .map(|key| (key, vec![]))
            .map_err(|_| {
                DomainError::validation(
                    "SSH private key is invalid or requires a credential bundle",
                )
            });
    }
    let bundle: EncryptedPrivateKey = serde_json::from_str(secret)
        .map_err(|_| DomainError::validation("invalid SSH encrypted-key credential bundle"))?;
    decode_encrypted_private_key(bundle).await
}

async fn decode_encrypted_private_key(
    bundle: EncryptedPrivateKey,
) -> Result<(PrivateKey, Vec<String>), DomainError> {
    if bundle.passphrase.is_empty() || bundle.passphrase.len() > 1024 {
        return Err(DomainError::validation(
            "SSH key passphrase is missing or exceeds limit",
        ));
    }
    let key = PrivateKey::from_openssh(&bundle.private_key_pem)
        .map_err(|_| DomainError::validation("SSH encrypted key must use OpenSSH format"))?;
    if !key.is_encrypted()
        || !matches!(key.kdf(), Kdf::Bcrypt { rounds: 1..=64, salt } if salt.len() <= 64)
    {
        return Err(DomainError::validation(
            "SSH encrypted key has unsupported encryption parameters",
        ));
    }
    // bcrypt work cannot be cancelled mid-computation; cap its rounds before
    // dispatch and keep it off the async executor that services other agents.
    tokio::task::spawn_blocking(move || {
        key.decrypt(bundle.passphrase.as_bytes())
            .map(|key| (key, vec![bundle.private_key_pem, bundle.passphrase]))
    })
    .await
    .map_err(|_| DomainError::internal())?
    .map_err(|_| DomainError::validation("SSH private key decryption failed"))
}

async fn decode_certificate(
    secret: &str,
    user: &str,
) -> Result<(PrivateKey, Certificate, Vec<String>), DomainError> {
    let bundle: CertificateCredential = serde_json::from_str(secret)
        .map_err(|_| DomainError::validation("invalid SSH certificate credential bundle"))?;
    validate_host_key_pin(&bundle.ca_key_sha256)?;
    let authority: Fingerprint = bundle
        .ca_key_sha256
        .parse()
        .map_err(|_| DomainError::validation("invalid SSH certificate authority fingerprint"))?;
    let certificate = Certificate::from_openssh(&bundle.certificate_openssh)
        .map_err(|_| DomainError::validation("invalid OpenSSH certificate"))?;
    // This CA is pinned by the operator in the credential backend; never
    // learn it from the presented certificate. The upstream independently
    // authorizes the issuer and enforces certificate options/revocation.
    certificate.validate([&authority]).map_err(|_| {
        DomainError::validation("SSH certificate signature, authority or validity check failed")
    })?;
    if certificate.cert_type() != CertType::User
        || (!certificate.valid_principals().is_empty()
            && !certificate
                .valid_principals()
                .iter()
                .any(|principal| principal == user))
    {
        return Err(DomainError::validation(
            "SSH certificate is not valid for the configured user",
        ));
    }
    let (key, mut components) = if let Some(passphrase) = bundle.passphrase {
        decode_encrypted_private_key(EncryptedPrivateKey {
            private_key_pem: bundle.private_key_pem,
            passphrase,
        })
        .await?
    } else {
        let key = decode_secret_key(&bundle.private_key_pem, None).map_err(|_| {
            DomainError::validation(
                "SSH certificate private key is invalid or requires a passphrase",
            )
        })?;
        (key, vec![bundle.private_key_pem])
    };
    if key.public_key().key_data() != certificate.public_key() {
        return Err(DomainError::validation(
            "SSH certificate does not match its private key",
        ));
    }
    components.push(bundle.certificate_openssh);
    Ok((key, certificate, components))
}

impl client::Handler for PinnedHostKey {
    type Error = russh::Error;

    async fn check_server_key(&mut self, key: &PublicKey) -> Result<bool, Self::Error> {
        Ok(key.fingerprint(HashAlg::Sha256).to_string() == self.0)
    }
}

/// Owns the final SSH session. Dropping it also disconnects any underlying
/// jump sessions held by the routed stream, including cancellation paths.
pub struct SshConnection {
    handle: Option<client::Handle<PinnedHostKey>>,
    redaction_values: Vec<String>,
}

impl SshConnection {
    async fn establish(
        stream: impl ConnectionStream + 'static,
        pin: &str,
        user: &str,
        authentication: SshAuthentication,
        secret: &str,
    ) -> Result<Self, DomainError> {
        validate_host_key_pin(pin)?;
        validate_ssh_user(user)?;
        if secret.is_empty() || secret.len() > 65_536 {
            return Err(DomainError::validation(
                "SSH credential is missing or exceeds limit",
            ));
        }
        let mut redaction_values = vec![secret.to_owned()];
        let mut certificate = None;
        let key = if authentication == SshAuthentication::PrivateKey {
            let (key, components) = decode_private_key(secret).await?;
            redaction_values.extend(components);
            Some(key)
        } else if authentication == SshAuthentication::Certificate {
            let (key, cert, components) = decode_certificate(secret, user).await?;
            certificate = Some(cert);
            redaction_values.extend(components);
            Some(key)
        } else {
            // A configuration mismatch must never send private material as a
            // password. Decode JSON too: PEM markers may be Unicode-escaped.
            if (secret.contains("-----BEGIN ") && secret.contains("PRIVATE KEY-----"))
                || serde_json::from_str::<serde_json::Value>(secret)
                    .is_ok_and(|value| value.get("private_key_pem").is_some())
            {
                return Err(DomainError::validation(
                    "SSH private key requires private_key authentication",
                ));
            }
            None
        };
        let config = client::Config {
            inactivity_timeout: Some(Duration::from_secs(120)),
            ..Default::default()
        };
        let handle = client::connect_stream(Arc::new(config), stream, PinnedHostKey(pin.into()))
            .await
            .map_err(|_| unavailable("SSH handshake or host key verification failed"))?;
        let mut connection = Self {
            handle: Some(handle),
            redaction_values,
        };
        let handle = connection
            .handle
            .as_mut()
            .ok_or_else(DomainError::internal)?;
        let auth = if let Some(cert) = certificate {
            let key = key.ok_or_else(DomainError::internal)?;
            handle
                .authenticate_openssh_cert(user, Arc::new(key), cert)
                .await
        } else if let Some(key) = key {
            let hash = if matches!(key.algorithm(), Algorithm::Rsa { .. }) {
                match handle
                    .best_supported_rsa_hash()
                    .await
                    .map_err(|_| unavailable("SSH key algorithm negotiation failed"))?
                {
                    Some(Some(hash)) => Some(hash),
                    Some(None) => {
                        return Err(unavailable(
                            "SSH server does not support RSA SHA-2 authentication",
                        ));
                    }
                    None => Some(HashAlg::Sha512),
                }
            } else {
                None
            };
            handle
                .authenticate_publickey(user, PrivateKeyWithHashAlg::new(Arc::new(key), hash))
                .await
        } else {
            handle.authenticate_password(user, secret).await
        }
        .map_err(|_| unavailable("SSH authentication failed"))?;
        if !auth.success() {
            return Err(unavailable("SSH authentication failed"));
        }
        Ok(connection)
    }

    pub async fn open_session(&self) -> Result<russh::Channel<client::Msg>, DomainError> {
        self.handle
            .as_ref()
            .ok_or_else(DomainError::internal)?
            .channel_open_session()
            .await
            .map_err(|_| unavailable("SSH session channel failed"))
    }

    /// Remove exact echoes of this session's credential and bundle components.
    /// Credential parsing stays in the trusted transport, never in an app plugin.
    pub fn redact_output(&self, output: &str) -> String {
        let mut output = output.to_owned();
        for secret in &self.redaction_values {
            if !secret.is_empty() {
                output = output.replace(secret, "[REDACTED]");
            }
        }
        output
    }

    async fn forward(&self, target: &NetworkEndpoint) -> Result<BoxStream, DomainError> {
        let channel = self
            .handle
            .as_ref()
            .ok_or_else(DomainError::internal)?
            .channel_open_direct_tcpip(&target.host, u32::from(target.port), "127.0.0.1", 0)
            .await
            .map_err(|_| unavailable("SSH jump forwarding failed"))?;
        Ok(Box::new(channel.into_stream()))
    }
}

impl Drop for SshConnection {
    fn drop(&mut self) {
        if let Some(handle) = self.handle.take()
            && let Ok(runtime) = tokio::runtime::Handle::try_current()
        {
            runtime.spawn(async move {
                let _ = handle
                    .disconnect(russh::Disconnect::ByApplication, "", "")
                    .await;
            });
        }
    }
}

/// An established TCP stream with ownership of every intermediate SSH hop.
pub struct RoutedStream {
    inner: BoxStream,
    _jumps: Vec<SshConnection>,
}

impl AsyncRead for RoutedStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl AsyncWrite for RoutedStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        Pin::new(&mut self.inner).poll_write(cx, buf)
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

#[derive(Default, Clone)]
pub struct ConnectionDialer {
    provider: Option<Arc<dyn CredentialProvider>>,
}

impl ConnectionDialer {
    pub fn with_provider(provider: Arc<dyn CredentialProvider>) -> Self {
        Self {
            provider: Some(provider),
        }
    }

    pub fn for_workspace(&self, workspace_id: veilway_domain::WorkspaceId) -> Self {
        Self {
            provider: self.provider.as_ref().map(|p| {
                Arc::new(veilway_credential::WorkspaceCredentialProvider::new(
                    p.clone(),
                    workspace_id,
                )) as Arc<dyn CredentialProvider>
            }),
        }
    }

    pub async fn connect(
        &self,
        target: &NetworkEndpoint,
        route: &ConnectionRoute,
    ) -> Result<RoutedStream, DomainError> {
        target.validate()?;
        route.validate()?;
        tokio::time::timeout(Duration::from_secs(30), self.connect_inner(target, route))
            .await
            .map_err(|_| unavailable("connection route timed out"))?
    }

    pub async fn connect_ssh_password(
        &self,
        target: &NetworkEndpoint,
        route: &ConnectionRoute,
        pin: &str,
        user: &str,
        password: &str,
    ) -> Result<SshConnection, DomainError> {
        self.connect_ssh(
            target,
            route,
            pin,
            user,
            SshAuthentication::Password,
            password,
        )
        .await
    }

    pub async fn discover_ssh_host_key(
        &self,
        target: &NetworkEndpoint,
        route: &ConnectionRoute,
    ) -> Result<String, DomainError> {
        let result = Arc::new(std::sync::Mutex::new(None));
        let stream = self.connect(target, route).await?;
        let _ = client::connect_stream(
            Arc::new(client::Config::default()),
            stream,
            DiscoveredHostKey(result.clone()),
        )
        .await;
        let fingerprint = result
            .lock()
            .map_err(|_| DomainError::internal())?
            .clone()
            .ok_or_else(|| unavailable("SSH host key discovery failed"))?;
        validate_host_key_pin(&fingerprint)?;
        Ok(fingerprint)
    }

    pub async fn connect_ssh(
        &self,
        target: &NetworkEndpoint,
        route: &ConnectionRoute,
        pin: &str,
        user: &str,
        authentication: SshAuthentication,
        secret: &str,
    ) -> Result<SshConnection, DomainError> {
        validate_host_key_pin(pin)?;
        validate_ssh_user(user)?;
        tokio::time::timeout(Duration::from_secs(30), async {
            let stream = self.connect(target, route).await?;
            SshConnection::establish(stream, pin, user, authentication, secret).await
        })
        .await
        .map_err(|_| unavailable("SSH connection route timed out"))?
    }

    async fn connect_inner(
        &self,
        target: &NetworkEndpoint,
        route: &ConnectionRoute,
    ) -> Result<RoutedStream, DomainError> {
        let first = route
            .jump_hosts
            .first()
            .map(|hop| &hop.endpoint)
            .unwrap_or(target);
        let mut stream: BoxStream = if let Some(configured) = &route.proxy {
            // The URL scheme is authoritative: http/socks5 stay plaintext while
            // https/socks5s wrap this leg in TLS.
            let proxy = configured.parse()?;
            let secret = match &configured.credential_ref {
                Some(reference) => Some(self.read_secret(reference, false).await?),
                None => None,
            };
            let socket = TcpStream::connect((proxy.endpoint.host.as_str(), proxy.endpoint.port))
                .await
                .map_err(|_| unavailable("proxy connection failed"))?;
            let mut socket: BoxStream = if proxy.tls {
                let config = self.proxy_tls_config(configured).await?;
                let name = ServerName::try_from(proxy.endpoint.host.clone())
                    .map_err(|_| DomainError::validation("proxy TLS host is invalid"))?;
                Box::new(
                    tokio_rustls::TlsConnector::from(config)
                        .connect(name, socket)
                        .await
                        .map_err(|_| {
                            unavailable("proxy TLS handshake or certificate verification failed")
                        })?,
                )
            } else {
                Box::new(socket)
            };
            match proxy.protocol {
                ProxyProtocol::HttpConnect => {
                    http_connect(&mut socket, first, secret.as_deref()).await?
                }
                ProxyProtocol::Socks5 => {
                    socks5_connect(&mut socket, first, secret.as_deref()).await?
                }
            }
            socket
        } else {
            Box::new(
                TcpStream::connect((first.host.as_str(), first.port))
                    .await
                    .map_err(|_| unavailable("upstream connection failed"))?,
            )
        };
        let mut jumps = Vec::new();
        for (index, hop) in route.jump_hosts.iter().enumerate() {
            let secret = self.read_secret(&hop.credential_ref, true).await?;
            let session = SshConnection::establish(
                stream,
                &hop.host_key_sha256,
                &hop.user,
                hop.authentication,
                &secret,
            )
            .await?;
            let next = route
                .jump_hosts
                .get(index + 1)
                .map(|hop| &hop.endpoint)
                .unwrap_or(target);
            stream = session.forward(next).await?;
            jumps.push(session);
        }
        Ok(RoutedStream {
            inner: stream,
            _jumps: jumps,
        })
    }

    async fn proxy_tls_config(
        &self,
        proxy: &ConnectionProxy,
    ) -> Result<Arc<rustls::ClientConfig>, DomainError> {
        let roots = if let Some(reference) = &proxy.tls_ca_ref {
            let material = self.read_secret(reference, false).await?;
            let certs = CertificateDer::pem_slice_iter(material.as_bytes())
                .take(17)
                .collect::<Result<Vec<_>, _>>()
                .map_err(|_| DomainError::validation("proxy TLS CA bundle is invalid"))?;
            if certs.is_empty() || certs.len() > 16 {
                return Err(DomainError::validation(
                    "proxy TLS CA bundle requires one to sixteen certificates",
                ));
            }
            let mut roots = rustls::RootCertStore::empty();
            for cert in certs {
                roots
                    .add(cert)
                    .map_err(|_| DomainError::validation("proxy TLS CA bundle is invalid"))?;
            }
            roots
        } else {
            rustls::RootCertStore::from_iter(webpki_roots::TLS_SERVER_ROOTS.iter().cloned())
        };
        let config = rustls::ClientConfig::builder_with_provider(Arc::new(
            rustls::crypto::ring::default_provider(),
        ))
        .with_safe_default_protocol_versions()
        .map_err(|_| DomainError::internal())?
        .with_root_certificates(roots)
        .with_no_client_auth();
        Ok(Arc::new(config))
    }

    async fn read_secret(&self, reference: &str, ssh: bool) -> Result<String, DomainError> {
        validate_credential_reference(reference)?;
        let provider = self
            .provider
            .as_ref()
            .ok_or_else(|| unavailable("route credential provider is not configured"))?;
        let response = provider
            .execute_with_credential(
                &CredentialRef::new(reference),
                OutboundRequest {
                    workspace_id: None,
                    operation: "resolve_secret".into(),
                    target: String::new(),
                    params: BTreeMap::from([
                        ("mode".into(), "raw".into()),
                        (
                            "credential_format".into(),
                            if ssh { "ssh" } else { "raw" }.into(),
                        ),
                    ]),
                },
            )
            .await?;
        if response.status != 200 {
            return Err(unavailable("route credential resolution failed"));
        }
        response.body["secret"]
            .as_str()
            .map(str::to_owned)
            .ok_or_else(|| unavailable("route credential resolution failed"))
    }
}

async fn http_connect<S>(
    socket: &mut S,
    target: &NetworkEndpoint,
    secret: Option<&str>,
) -> Result<(), DomainError>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let auth = match secret {
        Some(value) if value.contains(':') => format!(
            "Proxy-Authorization: Basic {}\r\n",
            base64::engine::general_purpose::STANDARD.encode(value)
        ),
        Some(_) => {
            return Err(DomainError::validation(
                "proxy credential must contain username and password",
            ));
        }
        None => String::new(),
    };
    let authority = target.authority();
    socket
        .write_all(
            format!("CONNECT {authority} HTTP/1.1\r\nHost: {authority}\r\n{auth}\r\n").as_bytes(),
        )
        .await
        .map_err(|_| unavailable("HTTP proxy handshake failed"))?;
    let mut headers = Vec::new();
    while !headers.ends_with(b"\r\n\r\n") {
        if headers.len() >= 8192 {
            return Err(unavailable("HTTP proxy headers exceed limit"));
        }
        headers.push(
            socket
                .read_u8()
                .await
                .map_err(|_| unavailable("HTTP proxy handshake failed"))?,
        );
    }
    let text =
        std::str::from_utf8(&headers).map_err(|_| unavailable("HTTP proxy response is invalid"))?;
    let mut status = text.lines().next().unwrap_or_default().split_whitespace();
    if !matches!(status.next(), Some("HTTP/1.1" | "HTTP/1.0")) || status.next() != Some("200") {
        return Err(unavailable("HTTP proxy denied the connection"));
    }
    Ok(())
}

async fn socks5_connect<S>(
    socket: &mut S,
    target: &NetworkEndpoint,
    secret: Option<&str>,
) -> Result<(), DomainError>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let method = if secret.is_some() { 2 } else { 0 };
    socket
        .write_all(&[5, 1, method])
        .await
        .map_err(|_| unavailable("SOCKS5 handshake failed"))?;
    let mut reply = [0; 2];
    socket
        .read_exact(&mut reply)
        .await
        .map_err(|_| unavailable("SOCKS5 handshake failed"))?;
    if reply != [5, method] {
        return Err(unavailable("SOCKS5 authentication method rejected"));
    }
    if let Some(secret) = secret {
        let (user, password) = secret.split_once(':').ok_or_else(|| {
            DomainError::validation("proxy credential must contain username and password")
        })?;
        if user.is_empty() || user.len() > 255 || password.is_empty() || password.len() > 255 {
            return Err(DomainError::validation(
                "SOCKS5 credential length is invalid",
            ));
        }
        let mut auth = vec![1, user.len() as u8];
        auth.extend_from_slice(user.as_bytes());
        auth.push(password.len() as u8);
        auth.extend_from_slice(password.as_bytes());
        socket
            .write_all(&auth)
            .await
            .map_err(|_| unavailable("SOCKS5 authentication failed"))?;
        socket
            .read_exact(&mut reply)
            .await
            .map_err(|_| unavailable("SOCKS5 authentication failed"))?;
        if reply != [1, 0] {
            return Err(unavailable("SOCKS5 authentication rejected"));
        }
    }
    let mut request = vec![5, 1, 0];
    match target.host.parse::<std::net::IpAddr>() {
        Ok(std::net::IpAddr::V4(ip)) => {
            request.push(1);
            request.extend_from_slice(&ip.octets());
        }
        Ok(std::net::IpAddr::V6(ip)) => {
            request.push(4);
            request.extend_from_slice(&ip.octets());
        }
        Err(_) => {
            request.extend_from_slice(&[3, target.host.len() as u8]);
            request.extend_from_slice(target.host.as_bytes());
        }
    }
    request.extend_from_slice(&target.port.to_be_bytes());
    socket
        .write_all(&request)
        .await
        .map_err(|_| unavailable("SOCKS5 request failed"))?;
    let mut header = [0; 4];
    socket
        .read_exact(&mut header)
        .await
        .map_err(|_| unavailable("SOCKS5 response failed"))?;
    if header[..3] != [5, 0, 0] {
        return Err(unavailable("SOCKS5 proxy denied the connection"));
    }
    let length = match header[3] {
        1 => 4,
        4 => 16,
        3 => usize::from(
            socket
                .read_u8()
                .await
                .map_err(|_| unavailable("SOCKS5 response failed"))?,
        ),
        _ => return Err(unavailable("SOCKS5 response is invalid")),
    };
    let mut address = vec![0; length + 2];
    socket
        .read_exact(&mut address)
        .await
        .map_err(|_| unavailable("SOCKS5 response failed"))?;
    Ok(())
}
