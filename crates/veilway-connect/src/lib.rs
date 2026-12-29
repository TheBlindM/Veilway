//! Shared transport for operator-configured endpoints. There is no Agent
//! tool for opening an arbitrary connection. Credentials remain inside the
//! broker trust domain and every SSH hop requires a pinned host key.

mod address_policy;
mod ssh_forwarding;
mod ssh_interaction;
pub use address_policy::ConnectionAddressPolicy;
use ssh_forwarding::ForwardedChannels;
pub use ssh_forwarding::{SshForwardedChannel, SshForwardedKind};
pub use ssh_interaction::{
    MAX_INTERACTIVE_ANSWER_BYTES, MAX_INTERACTIVE_PROMPTS, MAX_INTERACTIVE_ROUNDS,
    MAX_INTERACTIVE_TEXT_BYTES, SshAnswer, SshChallenge, SshChallengeResponder, SshInteraction,
    SshInteractionError, SshLoginError, SshPrompt,
};

use base64::Engine;
use russh::{
    MethodKind, MethodSet, client,
    keys::{
        Algorithm, Certificate, HashAlg, PrivateKey, PrivateKeyWithHashAlg, PublicKey,
        PublicKeyOrCertificate, decode_secret_key,
        ssh_key::{Fingerprint, Kdf, certificate::CertType},
    },
};
use rustls::pki_types::{CertificateDer, ServerName, pem::PemObject};
use std::{
    collections::BTreeMap,
    future::Future,
    pin::Pin,
    sync::Arc,
    task::{Context, Poll},
    time::Duration,
};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::net::TcpStream;
use tokio::sync::{mpsc, oneshot, watch};
use veilway_credential::{CredentialProvider, CredentialRef, OutboundRequest};
use veilway_domain::{
    ConnectionProxy, ConnectionRoute, ConnectionStage, DomainError, ErrorCode, NetworkEndpoint,
    ProxyProtocol, SshAuthentication, credential::looks_like_openssh_public_key,
    validate_credential_reference, validate_host_key_pin, validate_ssh_user,
};

pub trait ConnectionStream: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send> ConnectionStream for T {}
type BoxStream = Box<dyn ConnectionStream>;

/// russh spawns its handshake task. Own cancellation independently so dropping
/// a timed-out handshake also closes the stream owned by that background task.
struct StreamAbort(Option<oneshot::Sender<()>>);
impl Drop for StreamAbort {
    fn drop(&mut self) {
        if let Some(sender) = self.0.take() {
            let _ = sender.send(());
        }
    }
}
struct AbortableStream<S> {
    inner: S,
    cancelled: oneshot::Receiver<()>,
    aborted: bool,
}
impl<S> AbortableStream<S> {
    fn new(inner: S) -> (Self, StreamAbort) {
        let (sender, cancelled) = oneshot::channel();
        (
            Self {
                inner,
                cancelled,
                aborted: false,
            },
            StreamAbort(Some(sender)),
        )
    }
    fn check_cancelled(&mut self, cx: &mut Context<'_>) -> std::io::Result<()> {
        if !self.aborted && Pin::new(&mut self.cancelled).poll(cx).is_ready() {
            self.aborted = true;
        }
        if self.aborted {
            Err(std::io::Error::from(std::io::ErrorKind::ConnectionAborted))
        } else {
            Ok(())
        }
    }
}
impl<S: AsyncRead + Unpin> AsyncRead for AbortableStream<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buffer: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        if let Err(error) = self.check_cancelled(cx) {
            return Poll::Ready(Err(error));
        }
        Pin::new(&mut self.inner).poll_read(cx, buffer)
    }
}
impl<S: AsyncWrite + Unpin> AsyncWrite for AbortableStream<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bytes: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        if let Err(error) = self.check_cancelled(cx) {
            return Poll::Ready(Err(error));
        }
        Pin::new(&mut self.inner).poll_write(cx, bytes)
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        if let Err(error) = self.check_cancelled(cx) {
            return Poll::Ready(Err(error));
        }
        Pin::new(&mut self.inner).poll_flush(cx)
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        if let Err(error) = self.check_cancelled(cx) {
            return Poll::Ready(Err(error));
        }
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}
type PinnedSession = (
    client::Handle<PinnedHostKey>,
    StreamAbort,
    watch::Receiver<()>,
    Arc<ForwardedChannels>,
);

fn unavailable(message: impl Into<String>) -> DomainError {
    DomainError::new(ErrorCode::UpstreamUnavailable, message)
}

struct PinnedHostKey {
    fingerprint: String,
    rejected: Option<oneshot::Sender<Algorithm>>,
    mismatched: Arc<std::sync::atomic::AtomicBool>,
    _alive: watch::Sender<()>,
    forwarded: Arc<ForwardedChannels>,
}

impl PinnedHostKey {
    fn offer_forwarded(
        &self,
        kind: SshForwardedKind,
        channel: russh::Channel<client::Msg>,
        reply: client::ChannelOpenHandle,
    ) {
        if let Some(ingress) = self.forwarded.get() {
            let _ = ingress.try_send(SshForwardedChannel {
                kind,
                channel,
                reply,
            });
        }
    }
}

struct DiscoveredHostKey(Arc<std::sync::Mutex<Option<String>>>);
impl client::Handler for DiscoveredHostKey {
    type Error = russh::Error;
    async fn check_server_key(
        &mut self,
        key: &PublicKeyOrCertificate,
    ) -> Result<bool, Self::Error> {
        let PublicKeyOrCertificate::PublicKey { key, .. } = key else {
            return Ok(false);
        };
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
        return decode_private_key_without_passphrase(secret).map(|key| (key, vec![]));
    }
    let bundle: EncryptedPrivateKey = serde_json::from_str(secret)
        .map_err(|_| DomainError::validation("invalid SSH encrypted-key credential bundle"))?;
    decode_encrypted_private_key(bundle).await
}

fn private_key_format_error(material: &str, fallback: &'static str) -> DomainError {
    let material = material.trim();
    let message =
        if looks_like_openssh_public_key(material) || PublicKey::from_openssh(material).is_ok() {
            "SSH public key was provided instead of a private key"
        } else if material.starts_with("PuTTY-User-Key-File-") {
            "SSH PuTTY private key could not be read; export an OpenSSH private key"
        } else if material.starts_with("-----BEGIN ENCRYPTED PRIVATE KEY-----") {
            "SSH encrypted PKCS#8 keys must be converted to OpenSSH format"
        } else {
            fallback
        };
    DomainError::validation(message)
}

fn decode_private_key_without_passphrase(material: &str) -> Result<PrivateKey, DomainError> {
    decode_secret_key(material, None).map_err(|_| {
        if PrivateKey::from_openssh(material).is_ok_and(|key| key.is_encrypted()) {
            return DomainError::validation(
                "SSH private key is encrypted and requires a passphrase credential bundle",
            );
        }
        private_key_format_error(
            material,
            "SSH private key is invalid or requires a credential bundle",
        )
    })
}

async fn decode_encrypted_private_key(
    bundle: EncryptedPrivateKey,
) -> Result<(PrivateKey, Vec<String>), DomainError> {
    if bundle.passphrase.is_empty() || bundle.passphrase.len() > 1024 {
        return Err(DomainError::validation(
            "SSH key passphrase is missing or exceeds limit",
        ));
    }
    let material = &bundle.private_key_pem;
    let key = match PrivateKey::from_openssh(material) {
        Ok(key) if key.is_encrypted() => key,
        Err(_) if decode_secret_key(material, None).is_err() => {
            return Err(private_key_format_error(
                material,
                "SSH encrypted key must use OpenSSH format",
            ));
        }
        _ => {
            return Err(DomainError::validation(
                "SSH private key is not encrypted; omit the passphrase",
            ));
        }
    };
    if !matches!(key.kdf(), Kdf::Bcrypt { rounds: 1..=64, salt } if salt.len() <= 64) {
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
        let key = decode_private_key_without_passphrase(&bundle.private_key_pem)?;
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

    async fn check_server_key(
        &mut self,
        key: &PublicKeyOrCertificate,
    ) -> Result<bool, Self::Error> {
        let PublicKeyOrCertificate::PublicKey { key, .. } = key else {
            return Ok(false);
        };
        let matches = key.fingerprint(HashAlg::Sha256).to_string() == self.fingerprint;
        if !matches {
            self.mismatched
                .store(true, std::sync::atomic::Ordering::Relaxed);
        }
        if !matches && let Some(rejected) = self.rejected.take() {
            let _ = rejected.send(key.algorithm());
        }
        Ok(matches)
    }

    #[allow(clippy::too_many_arguments)]
    async fn server_channel_open_forwarded_tcpip(
        &mut self,
        channel: russh::Channel<client::Msg>,
        address: &str,
        port: u32,
        originator: &str,
        originator_port: u32,
        reply: client::ChannelOpenHandle,
        _: &mut client::Session,
    ) -> Result<(), Self::Error> {
        self.offer_forwarded(
            SshForwardedKind::Tcp {
                address: address.into(),
                port,
                originator: originator.into(),
                originator_port,
            },
            channel,
            reply,
        );
        Ok(())
    }

    async fn server_channel_open_forwarded_streamlocal(
        &mut self,
        channel: russh::Channel<client::Msg>,
        path: &str,
        reply: client::ChannelOpenHandle,
        _: &mut client::Session,
    ) -> Result<(), Self::Error> {
        self.offer_forwarded(SshForwardedKind::Streamlocal(path.into()), channel, reply);
        Ok(())
    }

    async fn server_channel_open_agent_forward(
        &mut self,
        channel: russh::Channel<client::Msg>,
        reply: client::ChannelOpenHandle,
        _: &mut client::Session,
    ) -> Result<(), Self::Error> {
        self.offer_forwarded(SshForwardedKind::Agent, channel, reply);
        Ok(())
    }

    async fn server_channel_open_x11(
        &mut self,
        channel: russh::Channel<client::Msg>,
        originator: &str,
        originator_port: u32,
        reply: client::ChannelOpenHandle,
        _: &mut client::Session,
    ) -> Result<(), Self::Error> {
        self.offer_forwarded(
            SshForwardedKind::X11 {
                originator: originator.into(),
                originator_port,
            },
            channel,
            reply,
        );
        Ok(())
    }
}

async fn connect_pinned(
    stream: impl ConnectionStream + 'static,
    config: client::Config,
    pin: &str,
    rejected: Option<oneshot::Sender<Algorithm>>,
) -> Result<PinnedSession, DomainError> {
    let mismatched = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let (alive, disconnected) = watch::channel(());
    let forwarded = Arc::new(ForwardedChannels::new());
    let handler = PinnedHostKey {
        fingerprint: pin.into(),
        rejected,
        mismatched: mismatched.clone(),
        _alive: alive,
        forwarded: forwarded.clone(),
    };
    let (stream, abort) = AbortableStream::new(stream);
    let handle = Box::pin(client::connect_stream(Arc::new(config), stream, handler))
        .await
        .map_err(|_| {
            if mismatched.load(std::sync::atomic::Ordering::Relaxed) {
                unavailable("SSH host key does not match the saved fingerprint")
                    .at_connection_stage(ConnectionStage::HostKey)
            } else {
                unavailable("SSH handshake failed").at_connection_stage(ConnectionStage::Handshake)
            }
        })?;
    Ok((handle, abort, disconnected, forwarded))
}

async fn connect_pinned_with_retry<S, F>(
    mut open_stream: impl FnMut() -> F,
    pin: &str,
    mode: SshConnectionMode,
) -> Result<PinnedSession, DomainError>
where
    S: ConnectionStream + 'static,
    F: Future<Output = Result<S, DomainError>>,
{
    let mut preferred = mode.client_config().preferred;
    let mut mismatch = None;
    loop {
        let stream = open_stream().await?;
        let (report, mut rejected) = oneshot::channel();
        let config = client::Config {
            preferred: preferred.clone(),
            ..mode.client_config()
        };
        let error = match connect_pinned(stream, config, pin, Some(report)).await {
            Ok(handle) => return Ok(handle),
            Err(error) => error,
        };
        let Ok(rejected) = rejected.try_recv() else {
            // An alternate algorithm may be unavailable after an observed
            // mismatch. Keep the reason that originally rejected the host.
            return Err(mismatch.unwrap_or(error));
        };
        // A different key can be negotiated on the same approved route
        // before authentication. RSA signature variants share one key.
        let algorithms = preferred.key.to_mut();
        let previous = algorithms.len();
        algorithms.retain(|algorithm| {
            algorithm != &rejected
                && !matches!(
                    (algorithm, &rejected),
                    (Algorithm::Rsa { .. }, Algorithm::Rsa { .. })
                )
        });
        if algorithms.is_empty() || algorithms.len() == previous {
            return Err(error);
        }
        mismatch = Some(error);
    }
}

const CONTROL_SSH_INACTIVITY: Option<Duration> = Some(Duration::from_secs(120));

#[derive(Clone, Copy)]
enum SshConnectionMode {
    Control,
    InteractiveCheck(Duration),
    Tunnel,
}

impl SshConnectionMode {
    fn client_config(self) -> client::Config {
        match self {
            Self::Control => ssh_client_config(),
            Self::InteractiveCheck(interactive_timeout) => ssh_client_config_with_timeouts(
                Some(interactive_timeout.max(Duration::from_secs(120)) + Duration::from_secs(15)),
                None,
            ),
            Self::Tunnel => client::Config {
                keepalive_max: 10,
                ..ssh_client_config_with_timeouts(None, Some(Duration::from_secs(5)))
            },
        }
    }
}

fn ssh_client_config() -> client::Config {
    ssh_client_config_with_timeouts(CONTROL_SSH_INACTIVITY, None)
}

fn ssh_client_config_with_timeouts(
    inactivity_timeout: Option<Duration>,
    keepalive_interval: Option<Duration>,
) -> client::Config {
    client::Config {
        inactivity_timeout: inactivity_timeout.filter(|duration| !duration.is_zero()),
        keepalive_interval: keepalive_interval.filter(|duration| !duration.is_zero()),
        ..Default::default()
    }
}

fn format_ssh_auth_failure(
    attempted: SshAuthentication,
    remaining_methods: &MethodSet,
    partial_success: bool,
) -> String {
    let attempted = match attempted {
        SshAuthentication::Password => MethodKind::Password,
        SshAuthentication::PrivateKey | SshAuthentication::Certificate => MethodKind::PublicKey,
    };
    let methods = [
        MethodKind::PublicKey,
        MethodKind::Password,
        MethodKind::KeyboardInteractive,
        MethodKind::HostBased,
    ]
    .iter()
    .filter(|method| remaining_methods.contains(method))
    .map(<&str>::from)
    .collect::<Vec<_>>();
    let method = <&str>::from(&attempted);
    if partial_success {
        let mut message = format!("SSH {method} authentication partially succeeded");
        if methods.is_empty() {
            message.push_str("; server requires additional authentication");
        } else {
            message.push_str(&format!(
                "; server advertised additional methods: {}",
                methods.join(", ")
            ));
        }
        if remaining_methods.contains(&MethodKind::KeyboardInteractive) {
            message.push_str(". Veilway does not support interactive SSH authentication");
        }
        message
    } else if !methods.is_empty() && !remaining_methods.contains(&attempted) {
        format!(
            "SSH {method} authentication was rejected; server advertised methods: {}",
            methods.join(", ")
        )
    } else {
        "SSH authentication failed".into()
    }
}

/// Owns the final SSH session. Dropping it also disconnects any underlying
/// jump sessions held by the routed stream, including cancellation paths.
pub struct SshConnection {
    handle: Option<client::Handle<PinnedHostKey>>,
    redaction_values: Vec<zeroize::Zeroizing<String>>,
    disconnected: watch::Receiver<()>,
    forwarded: Arc<ForwardedChannels>,
    _abort: StreamAbort,
}

struct PendingSshLogin {
    connection: SshConnection,
    authentication: SshAuthentication,
    primary_secret: Option<zeroize::Zeroizing<String>>,
    result: client::AuthResult,
}

impl PendingSshLogin {
    fn without_interaction(self) -> Result<SshConnection, DomainError> {
        if let client::AuthResult::Failure {
            remaining_methods,
            partial_success,
        } = self.result
        {
            return Err(unavailable(format_ssh_auth_failure(
                self.authentication,
                &remaining_methods,
                partial_success,
            )));
        }
        Ok(self.connection)
    }
}

impl SshConnection {
    async fn establish(
        handshake: impl Future<Output = Result<PinnedSession, DomainError>>,
        pin: &str,
        user: &str,
        authentication: SshAuthentication,
        secret: &str,
    ) -> Result<Self, DomainError> {
        Box::pin(Self::begin_login(
            handshake,
            pin,
            user,
            authentication,
            secret,
        ))
        .await?
        .without_interaction()
    }

    async fn begin_login(
        handshake: impl Future<Output = Result<PinnedSession, DomainError>>,
        pin: &str,
        user: &str,
        authentication: SshAuthentication,
        secret: &str,
    ) -> Result<PendingSshLogin, DomainError> {
        validate_host_key_pin(pin)?;
        validate_ssh_user(user)?;
        if secret.is_empty() || secret.len() > 65_536 {
            return Err(DomainError::validation(
                "SSH credential is missing or exceeds limit",
            ));
        }
        let mut redaction_values = vec![zeroize::Zeroizing::new(secret.to_owned())];
        let mut certificate = None;
        let key = if authentication == SshAuthentication::PrivateKey {
            let (key, components) = decode_private_key(secret).await?;
            redaction_values.extend(components.into_iter().map(zeroize::Zeroizing::new));
            Some(key)
        } else if authentication == SshAuthentication::Certificate {
            let (key, cert, components) = decode_certificate(secret, user).await?;
            certificate = Some(cert);
            redaction_values.extend(components.into_iter().map(zeroize::Zeroizing::new));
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
        let primary_secret = (authentication == SshAuthentication::Password)
            .then(|| zeroize::Zeroizing::new(secret.to_owned()));
        let (handle, abort, disconnected, forwarded) = handshake.await?;
        let mut connection = Self {
            handle: Some(handle),
            redaction_values,
            disconnected,
            forwarded,
            _abort: abort,
        };
        let handle = connection
            .handle
            .as_mut()
            .ok_or_else(DomainError::internal)?;
        let result = if let Some(cert) = certificate {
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
        Ok(PendingSshLogin {
            connection,
            authentication,
            primary_secret,
            result,
        })
    }

    pub async fn open_session(&self) -> Result<russh::Channel<client::Msg>, DomainError> {
        self.handle
            .as_ref()
            .ok_or_else(DomainError::internal)?
            .channel_open_session()
            .await
            .map_err(|_| {
                unavailable("SSH session channel failed")
                    .at_connection_stage(ConnectionStage::Channel)
            })
    }

    pub async fn wait_for_disconnect(&self) {
        let _ = self.disconnected.clone().changed().await;
    }

    /// Open a TCP forwarding channel on the authenticated target SSH server.
    pub async fn open_direct_tcpip(
        &self,
        host: String,
        port: u32,
        originator: String,
        originator_port: u32,
    ) -> Result<russh::Channel<client::Msg>, russh::Error> {
        self.handle
            .as_ref()
            .ok_or(russh::Error::Disconnect)?
            .channel_open_direct_tcpip(host, port, originator, originator_port)
            .await
    }

    pub async fn open_direct_streamlocal(
        &self,
        path: String,
    ) -> Result<russh::Channel<client::Msg>, russh::Error> {
        self.ssh_handle()?
            .channel_open_direct_streamlocal(path)
            .await
    }

    pub async fn listen_tcp(&self, address: &str, port: u32) -> Result<u32, russh::Error> {
        self.ssh_handle()?.tcpip_forward(address, port).await
    }

    pub async fn cancel_tcp_listener(&self, address: &str, port: u32) -> Result<(), russh::Error> {
        self.ssh_handle()?.cancel_tcpip_forward(address, port).await
    }

    pub async fn listen_streamlocal(&self, path: &str) -> Result<(), russh::Error> {
        self.ssh_handle()?.streamlocal_forward(path).await
    }

    pub async fn cancel_streamlocal_listener(&self, path: &str) -> Result<(), russh::Error> {
        self.ssh_handle()?.cancel_streamlocal_forward(path).await
    }

    /// Register the sole receiver for opens initiated by the target on this
    /// authenticated connection. Other connections, including jumps, refuse them.
    pub fn receive_forwarded_channels(
        &self,
        capacity: usize,
    ) -> Option<mpsc::Receiver<SshForwardedChannel>> {
        let (sender, receiver) = mpsc::channel(capacity);
        self.forwarded.set(sender).ok().map(|()| receiver)
    }

    fn ssh_handle(&self) -> Result<&client::Handle<PinnedHostKey>, russh::Error> {
        self.handle.as_ref().ok_or(russh::Error::Disconnect)
    }

    pub async fn open_command(self: &Arc<Self>) -> Result<ActiveSshCommand, DomainError> {
        Ok(ActiveSshCommand {
            channel: Some(self.open_session().await?),
            session: self.clone(),
            exited: false,
        })
    }

    pub fn output_filter(&self) -> SshOutputFilter<'_> {
        SshOutputFilter::new(&self.redaction_values)
    }

    /// Remove exact echoes of this session's credential and bundle components.
    /// Credential parsing stays in the trusted transport.
    pub fn redact_output(&self, output: &str) -> String {
        let mut output = output.to_owned();
        for secret in &self.redaction_values {
            if !secret.is_empty() {
                output = output.replace(secret.as_str(), "[REDACTED]");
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

/// Own the channel and its entire proxy/jump route until remote termination has
/// been requested. Dropping only the session can strand a non-PTY command and
/// its private Docker config. Cleanup is best-effort if the peer is unreachable.
pub struct ActiveSshCommand {
    channel: Option<russh::Channel<russh::client::Msg>>,
    session: Arc<SshConnection>,
    exited: bool,
}

impl Drop for ActiveSshCommand {
    fn drop(&mut self) {
        if self.exited {
            return;
        }
        let Some(mut channel) = self.channel.take() else {
            return;
        };
        let Ok(runtime) = tokio::runtime::Handle::try_current() else {
            return;
        };
        let session = self.session.clone();
        runtime.spawn(async move {
            // Keep the transport alive while TERM is delivered and the target's
            // trap runs; sending a signal merely queues it in russh.
            let _session = session;
            let _ = tokio::time::timeout(std::time::Duration::from_secs(3), async {
                channel.signal(russh::Sig::TERM).await?;
                while let Some(message) = channel.wait().await {
                    if matches!(
                        message,
                        russh::ChannelMsg::ExitStatus { .. }
                            | russh::ChannelMsg::ExitSignal { .. }
                            | russh::ChannelMsg::Close
                    ) {
                        break;
                    }
                }
                channel.close().await
            })
            .await;
        });
    }
}

impl ActiveSshCommand {
    pub fn channel(&mut self) -> (&mut russh::Channel<client::Msg>, &mut bool) {
        (
            self.channel.as_mut().expect("active SSH channel"),
            &mut self.exited,
        )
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

/// Redact exact credential echoes without decoding the SSH channel as text.
/// Retain only a suffix that could be the beginning of a secret.
pub struct SshOutputFilter<'a> {
    patterns: Vec<OutputPattern<'a>>,
    pending: zeroize::Zeroizing<Vec<u8>>,
}

struct OutputPattern<'a> {
    bytes: &'a [u8],
    prefixes: Vec<usize>,
    matched: usize,
}

impl OutputPattern<'_> {
    fn advance(&mut self, byte: u8) {
        while self.matched > 0 && byte != self.bytes[self.matched] {
            self.matched = self.prefixes[self.matched - 1];
        }
        if byte == self.bytes[self.matched] {
            self.matched += 1;
        }
    }
}

impl<'a> SshOutputFilter<'a> {
    fn new<S: AsRef<str>>(secrets: &'a [S]) -> Self {
        let patterns = secrets
            .iter()
            .map(AsRef::as_ref)
            .filter(|value| !value.is_empty())
            .map(|value| {
                let bytes = value.as_bytes();
                let mut pattern = OutputPattern {
                    bytes,
                    prefixes: vec![0; bytes.len()],
                    matched: 0,
                };
                for (index, &byte) in bytes.iter().enumerate().skip(1) {
                    pattern.advance(byte);
                    pattern.prefixes[index] = pattern.matched;
                }
                pattern.matched = 0;
                pattern
            })
            .collect();
        Self {
            patterns,
            pending: Default::default(),
        }
    }

    pub fn filter(&mut self, bytes: &[u8]) -> Vec<u8> {
        let previous = self.pending.len();
        self.pending.extend_from_slice(bytes);
        let mut output = Vec::with_capacity(bytes.len());
        let mut start = 0;
        let mut keep = previous;
        for index in previous..self.pending.len() {
            let mut complete = 0;
            keep = 0;
            for pattern in &mut self.patterns {
                pattern.advance(self.pending[index]);
                keep = keep.max(pattern.matched);
                if pattern.matched == pattern.bytes.len() {
                    complete = complete.max(pattern.matched);
                }
            }
            if complete > 0 {
                output.extend_from_slice(&self.pending[start..index + 1 - complete]);
                output.extend_from_slice(b"[REDACTED]");
                start = index + 1;
                for pattern in &mut self.patterns {
                    pattern.matched = 0;
                }
                keep = 0;
            }
        }
        let end = self.pending.len() - keep;
        output.extend_from_slice(&self.pending[start..end]);
        self.pending.drain(..end);
        output
    }

    pub fn finish(self) -> Vec<u8> {
        self.pending.to_vec()
    }
}

#[cfg(test)]
#[test]
fn ssh_output_filters_credential_echoes_across_packets() {
    let secrets = ["passpass!".to_owned(), "token".to_owned()];
    let mut filter = SshOutputFilter::new(&secrets);
    assert_eq!(filter.filter(b"\xffpasspass"), b"\xff");
    assert_eq!(filter.filter(b"pass! tok"), b"pass[REDACTED] ");
    assert_eq!(filter.filter(b"en pass"), b"[REDACTED] ");
    assert_eq!(filter.finish(), b"pass");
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

/// A prepared route retains the allowed addresses from its original lookup.
#[derive(Clone)]
pub struct ConnectionPlan {
    route: ConnectionRoute,
    destinations: Vec<NetworkEndpoint>,
    proxy_address: Option<NetworkEndpoint>,
}

#[derive(Default, Clone)]
pub struct ConnectionDialer {
    provider: Option<Arc<dyn CredentialProvider>>,
    address_policy: Option<ConnectionAddressPolicy>,
    #[cfg(test)]
    resolved_addresses: Option<Arc<std::sync::Mutex<Vec<std::net::SocketAddr>>>>,
}

impl ConnectionDialer {
    pub fn with_provider(provider: Arc<dyn CredentialProvider>) -> Self {
        Self {
            provider: Some(provider),
            ..Self::default()
        }
    }

    pub fn with_address_policy(mut self, policy: ConnectionAddressPolicy) -> Self {
        self.address_policy = Some(policy);
        self
    }

    async fn pin(
        &self,
        endpoint: &NetworkEndpoint,
        role: &str,
    ) -> Result<NetworkEndpoint, DomainError> {
        match &self.address_policy {
            Some(policy) => {
                #[cfg(test)]
                if let Some(addresses) = &self.resolved_addresses {
                    return policy.pin_resolved(addresses.lock().unwrap().iter().copied(), role);
                }
                policy.pin(endpoint, role).await
            }
            None => Ok(endpoint.clone()),
        }
    }

    pub fn for_workspace(&self, workspace_id: veilway_domain::WorkspaceId) -> Self {
        Self {
            address_policy: self.address_policy.clone(),
            #[cfg(test)]
            resolved_addresses: self.resolved_addresses.clone(),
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
        tokio::time::timeout(Duration::from_secs(30), async {
            let plan = self.prepare(target, route).await?;
            self.connect_inner(&plan, SshConnectionMode::Control).await
        })
        .await
        .map_err(|_| unavailable("connection route timed out"))?
    }

    pub async fn prepare(
        &self,
        target: &NetworkEndpoint,
        route: &ConnectionRoute,
    ) -> Result<ConnectionPlan, DomainError> {
        self.prepare_inner(target, route, false).await
    }

    async fn prepare_inner(
        &self,
        target: &NetworkEndpoint,
        route: &ConnectionRoute,
        discovery: bool,
    ) -> Result<ConnectionPlan, DomainError> {
        target.validate()?;
        if discovery {
            route.validate_for_discovery()?;
        } else {
            route.validate()?;
        }
        let mut destinations = Vec::with_capacity(route.jump_hosts.len() + 1);
        let mut seen = std::collections::BTreeSet::new();
        for (index, hop) in route.jump_hosts.iter().enumerate() {
            let address = self
                .pin(&hop.endpoint, "jump")
                .await
                .map_err(|e| e.at_ssh_jump(index + 1))?;
            if !seen.insert(address.authority()) {
                return Err(DomainError::validation(
                    "connection route repeats a resolved hop",
                ));
            }
            destinations.push(address);
        }
        let target = self.pin(target, "target").await?;
        if !seen.insert(target.authority()) {
            return Err(DomainError::validation(
                "connection route returns to a jump host",
            ));
        }
        destinations.push(target);
        let proxy_address = if let Some(proxy) = &route.proxy {
            Some(
                self.pin(&proxy.parse()?.endpoint, "proxy")
                    .await
                    .map_err(|error| {
                        DomainError::new(
                            error.code,
                            "Proxy address resolution or policy check failed",
                        )
                        .at_connection_stage(ConnectionStage::Proxy)
                    })?,
            )
        } else {
            None
        };
        Ok(ConnectionPlan {
            route: route.clone(),
            destinations,
            proxy_address,
        })
    }

    pub async fn reconnect(&self, plan: &ConnectionPlan) -> Result<RoutedStream, DomainError> {
        tokio::time::timeout(
            Duration::from_secs(30),
            self.connect_inner(plan, SshConnectionMode::Control),
        )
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
        tokio::time::timeout(Duration::from_secs(30), async {
            let plan = self.prepare(target, route).await?;
            self.discover_on_plan(&plan).await
        })
        .await
        .map_err(|_| {
            unavailable("SSH host key discovery timed out")
                .at_connection_stage(ConnectionStage::Timeout)
        })?
    }

    /// Administrator setup only. Keep every supplied pin, learn missing keys
    /// through the selected route, and authenticate a hop only after pinning it.
    /// All probes share the same protected, resolved address snapshot.
    pub async fn discover_ssh_route(
        &self,
        target: &NetworkEndpoint,
        route: &ConnectionRoute,
        target_pin: Option<&str>,
    ) -> Result<(String, ConnectionRoute), DomainError> {
        if let Some(pin) = target_pin {
            validate_host_key_pin(pin)?;
        }
        tokio::time::timeout(Duration::from_secs(30), async {
            let mut plan = self.prepare_inner(target, route, true).await?;
            for index in 0..plan.route.jump_hosts.len() {
                if !plan.route.jump_hosts[index].host_key_sha256.is_empty() {
                    continue;
                }
                let prefix = ConnectionPlan {
                    route: ConnectionRoute {
                        proxy: plan.route.proxy.clone(),
                        jump_hosts: plan.route.jump_hosts[..index].to_vec(),
                    },
                    destinations: plan.destinations[..=index].to_vec(),
                    proxy_address: plan.proxy_address.clone(),
                };
                let pin = self
                    .discover_on_plan(&prefix)
                    .await
                    .map_err(|error| error.at_ssh_jump(index + 1))?;
                plan.route.jump_hosts[index].host_key_sha256 = pin;
            }
            let fingerprint = match target_pin {
                Some(pin) => pin.to_owned(),
                None => self.discover_on_plan(&plan).await?,
            };
            Ok((fingerprint, plan.route))
        })
        .await
        .map_err(|_| {
            unavailable("SSH host key discovery timed out")
                .at_connection_stage(ConnectionStage::Timeout)
        })?
    }

    async fn discover_on_plan(&self, plan: &ConnectionPlan) -> Result<String, DomainError> {
        let result = Arc::new(std::sync::Mutex::new(None));
        let stream = self.connect_inner(plan, SshConnectionMode::Control).await?;
        let (stream, _abort) = AbortableStream::new(stream);
        let _ = Box::pin(client::connect_stream(
            Arc::new(ssh_client_config()),
            stream,
            DiscoveredHostKey(result.clone()),
        ))
        .await;
        let fingerprint = result
            .lock()
            .map_err(|_| DomainError::internal())?
            .clone()
            .ok_or_else(|| {
                unavailable("SSH host key discovery failed")
                    .at_connection_stage(ConnectionStage::Handshake)
            })?;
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
            self.establish_ssh(
                target,
                route,
                pin,
                user,
                authentication,
                secret,
                SshConnectionMode::Control,
            )
            .await
        })
        .await
        .map_err(|_| {
            unavailable("SSH connection route timed out")
                .at_connection_stage(ConnectionStage::Timeout)
        })?
    }

    /// The tunnel manages session policy. SSH keepalives check the target
    /// and each jump for transport failure when no data is received.
    pub async fn connect_ssh_for_tunnel(
        &self,
        target: &NetworkEndpoint,
        route: &ConnectionRoute,
        pin: &str,
        user: &str,
        authentication: SshAuthentication,
        secret: &str,
    ) -> Result<SshConnection, DomainError> {
        self.establish_ssh(
            target,
            route,
            pin,
            user,
            authentication,
            secret,
            SshConnectionMode::Tunnel,
        )
        .await
    }

    /// Connect to the target SSH host with optional `keyboard-interactive` continuation.
    /// Route resolution, host-key pin check, and primary authentication run within
    /// `options.connect_timeout`; any subsequent `keyboard-interactive` exchange runs
    /// within `options.interactive_timeout` before opening any session channel.
    #[allow(clippy::too_many_arguments)]
    pub async fn connect_ssh_with_interaction(
        &self,
        target: &NetworkEndpoint,
        route: &ConnectionRoute,
        pin: &str,
        user: &str,
        authentication: SshAuthentication,
        secret: &str,
        for_tunnel: bool,
        options: SshInteraction<'_>,
    ) -> Result<SshConnection, SshLoginError> {
        validate_host_key_pin(pin)?;
        validate_ssh_user(user)?;
        let mode = if for_tunnel {
            SshConnectionMode::Tunnel
        } else {
            SshConnectionMode::InteractiveCheck(options.interactive_timeout)
        };
        let pending = tokio::time::timeout(options.connect_timeout, async {
            let plan = self.prepare(target, route).await?;
            Box::pin(SshConnection::begin_login(
                connect_pinned_with_retry(|| self.connect_inner(&plan, mode), pin, mode),
                pin,
                user,
                authentication,
                secret,
            ))
            .await
            .map_err(|error| error.at_connection_stage(ConnectionStage::Authentication))
        })
        .await
        .map_err(|_| {
            SshLoginError::Connection(
                unavailable("SSH connection route timed out")
                    .at_connection_stage(ConnectionStage::Timeout),
            )
        })??;
        pending.finish(user, options).await
    }

    #[allow(clippy::too_many_arguments)]
    async fn establish_ssh(
        &self,
        target: &NetworkEndpoint,
        route: &ConnectionRoute,
        pin: &str,
        user: &str,
        authentication: SshAuthentication,
        secret: &str,
        mode: SshConnectionMode,
    ) -> Result<SshConnection, DomainError> {
        let plan = self.prepare(target, route).await?;
        SshConnection::establish(
            connect_pinned_with_retry(|| self.connect_inner(&plan, mode), pin, mode),
            pin,
            user,
            authentication,
            secret,
        )
        .await
        .map_err(|error| error.at_connection_stage(ConnectionStage::Authentication))
    }

    async fn open_route_entry(&self, plan: &ConnectionPlan) -> Result<BoxStream, DomainError> {
        let route = &plan.route;
        let first = &plan.destinations[0];
        let stream: BoxStream = if let Some(configured) = &route.proxy {
            // The URL scheme is authoritative: http/socks5 stay plaintext while
            // https/socks5s wrap this leg in TLS.
            let proxy = configured.parse()?;
            let secret = match &configured.credential_ref {
                Some(reference) => Some(
                    self.read_secret(reference, "raw")
                        .await
                        .map_err(|error| error.at_connection_stage(ConnectionStage::Proxy))?,
                ),
                None => None,
            };
            let address = plan
                .proxy_address
                .as_ref()
                .ok_or_else(DomainError::internal)?;
            let socket = TcpStream::connect((address.host.as_str(), address.port))
                .await
                .map_err(|io_err| {
                    let message = match io_err.kind() {
                        std::io::ErrorKind::ConnectionRefused => {
                            "proxy connection refused (proxy port is closed or rejected the connection)"
                        }
                        std::io::ErrorKind::TimedOut => "proxy connection timed out",
                        std::io::ErrorKind::NetworkUnreachable
                        | std::io::ErrorKind::HostUnreachable => {
                            "proxy network or host is unreachable"
                        }
                        _ => "proxy connection failed",
                    };
                    unavailable(message).at_connection_stage(ConnectionStage::Proxy)
                })?;
            socket.set_nodelay(true).map_err(|_| {
                unavailable("proxy socket configuration failed")
                    .at_connection_stage(ConnectionStage::Proxy)
            })?;
            let mut socket: BoxStream = if proxy.tls {
                let config = self
                    .proxy_tls_config(configured)
                    .await
                    .map_err(|error| error.at_connection_stage(ConnectionStage::Proxy))?;
                let name = ServerName::try_from(proxy.endpoint.host.clone())
                    .map_err(|_| DomainError::validation("proxy TLS host is invalid"))?;
                Box::new(
                    tokio_rustls::TlsConnector::from(config)
                        .connect(name, socket)
                        .await
                        .map_err(|_| {
                            unavailable("proxy TLS handshake or certificate verification failed")
                                .at_connection_stage(ConnectionStage::Proxy)
                        })?,
                )
            } else {
                Box::new(socket)
            };
            match proxy.protocol {
                ProxyProtocol::HttpConnect => http_connect(&mut socket, first, secret.as_deref())
                    .await
                    .map_err(|error| error.at_connection_stage(ConnectionStage::Proxy))?,
                ProxyProtocol::Socks5 => socks5_connect(&mut socket, first, secret.as_deref())
                    .await
                    .map_err(|error| error.at_connection_stage(ConnectionStage::Proxy))?,
            }
            socket
        } else {
            let socket = TcpStream::connect((first.host.as_str(), first.port))
                .await
                .map_err(|io_err| {
                    let (message, stage) = match io_err.kind() {
                        std::io::ErrorKind::ConnectionRefused => (
                            "upstream connection refused (target port is closed or rejected the connection)",
                            ConnectionStage::Connect,
                        ),
                        std::io::ErrorKind::TimedOut => {
                            ("upstream connection timed out", ConnectionStage::Timeout)
                        }
                        std::io::ErrorKind::NetworkUnreachable
                        | std::io::ErrorKind::HostUnreachable => (
                            "upstream network or host is unreachable",
                            ConnectionStage::Connect,
                        ),
                        _ => ("upstream connection failed", ConnectionStage::Connect),
                    };
                    let error = unavailable(message).at_connection_stage(stage);
                    if route.jump_hosts.is_empty() {
                        error
                    } else {
                        error.at_ssh_jump(1)
                    }
                })?;
            socket.set_nodelay(true).map_err(|_| {
                let error = unavailable("upstream socket configuration failed")
                    .at_connection_stage(ConnectionStage::Connect);
                if route.jump_hosts.is_empty() {
                    error
                } else {
                    error.at_ssh_jump(1)
                }
            })?;
            Box::new(socket)
        };
        Ok(stream)
    }

    async fn connect_inner(
        &self,
        plan: &ConnectionPlan,
        mode: SshConnectionMode,
    ) -> Result<RoutedStream, DomainError> {
        let mut jumps: Vec<SshConnection> = Vec::new();
        for (index, hop) in plan.route.jump_hosts.iter().enumerate() {
            let destination = &plan.destinations[index];
            let parent = jumps.last();
            let open_stream = || async {
                if let Some(parent) = parent {
                    parent.forward(destination).await.map_err(|error| {
                        error
                            .at_connection_stage(ConnectionStage::Channel)
                            .at_ssh_jump(index)
                    })
                } else {
                    self.open_route_entry(plan).await
                }
            };
            let secret = self
                .read_ssh_secret(&hop.credential_ref, &hop.user)
                .await
                .map_err(|error| {
                    error
                        .at_connection_stage(ConnectionStage::Authentication)
                        .at_ssh_jump(index + 1)
                })?;
            let session = SshConnection::establish(
                connect_pinned_with_retry(open_stream, &hop.host_key_sha256, mode),
                &hop.host_key_sha256,
                &hop.user,
                hop.authentication,
                &secret,
            )
            .await
            .map_err(|error| {
                error
                    .at_connection_stage(ConnectionStage::Authentication)
                    .at_ssh_jump(index + 1)
            })?;
            jumps.push(session);
        }
        let inner = if let Some(last) = jumps.last() {
            last.forward(&plan.destinations[jumps.len()])
                .await
                .map_err(|error| {
                    error
                        .at_connection_stage(ConnectionStage::Channel)
                        .at_ssh_jump(jumps.len())
                })?
        } else {
            self.open_route_entry(plan).await?
        };
        Ok(RoutedStream {
            inner,
            _jumps: jumps,
        })
    }

    async fn proxy_tls_config(
        &self,
        proxy: &ConnectionProxy,
    ) -> Result<Arc<rustls::ClientConfig>, DomainError> {
        let roots = if let Some(reference) = &proxy.tls_ca_ref {
            let material = self
                .read_secret(reference, "tls_ca")
                .await
                .map_err(|_| unavailable("proxy TLS CA resolution failed"))?;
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

    async fn read_secret(&self, reference: &str, format: &str) -> Result<String, DomainError> {
        self.read_secret_with_params(reference, format, None).await
    }

    async fn read_ssh_secret(
        &self,
        reference: &str,
        ssh_principal: &str,
    ) -> Result<String, DomainError> {
        self.read_secret_with_params(reference, "ssh", Some(ssh_principal))
            .await
    }

    async fn read_secret_with_params(
        &self,
        reference: &str,
        format: &str,
        ssh_principal: Option<&str>,
    ) -> Result<String, DomainError> {
        validate_credential_reference(reference)?;
        let provider = self
            .provider
            .as_ref()
            .ok_or_else(|| unavailable("route credential provider is not configured"))?;
        let mut params = BTreeMap::from([
            ("mode".into(), "raw".into()),
            ("credential_format".into(), format.into()),
        ]);
        if let Some(principal) = ssh_principal {
            params.insert("ssh_principal".into(), principal.into());
        }
        let response = provider
            .execute_with_credential(
                &CredentialRef::new(reference),
                OutboundRequest {
                    workspace_id: None,
                    operation: "resolve_secret".into(),
                    target: String::new(),
                    params,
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
        return Err(unavailable("HTTP proxy rejected CONNECT"));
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

#[cfg(test)]
mod tests {
    use super::*;
    use std::{net::SocketAddr, sync::Mutex};
    use tokio::{net::TcpListener, time::timeout};

    #[test]
    fn zero_disables_ssh_inactivity_and_keepalive() {
        let config = ssh_client_config_with_timeouts(Some(Duration::ZERO), Some(Duration::ZERO));
        assert_eq!(config.inactivity_timeout, None);
        assert_eq!(config.keepalive_interval, None);
        assert_eq!(
            ssh_client_config().inactivity_timeout,
            Some(Duration::from_secs(120))
        );
    }

    #[test]
    fn ssh_authentication_failure_uses_only_advertised_protocol_methods() {
        let methods = MethodSet::from(&[MethodKind::None, MethodKind::KeyboardInteractive][..]);
        assert_eq!(
            format_ssh_auth_failure(SshAuthentication::Certificate, &methods, true),
            "SSH publickey authentication partially succeeded; server advertised additional methods: keyboard-interactive. Veilway does not support interactive SSH authentication"
        );
        let methods = MethodSet::from(&[MethodKind::PublicKey][..]);
        assert_eq!(
            format_ssh_auth_failure(SshAuthentication::Password, &methods, false),
            "SSH password authentication was rejected; server advertised methods: publickey"
        );
        assert_eq!(
            format_ssh_auth_failure(SshAuthentication::PrivateKey, &methods, false),
            "SSH authentication failed"
        );
        assert_eq!(
            format_ssh_auth_failure(SshAuthentication::PrivateKey, &MethodSet::empty(), false),
            "SSH authentication failed"
        );
    }

    #[tokio::test]
    async fn prepared_route_dials_original_address_after_dns_changes() {
        let original = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let first = original.local_addr().unwrap();
        let replacement = TcpListener::bind(("::1", first.port())).await.unwrap();
        let second = replacement.local_addr().unwrap();
        let blocked = SocketAddr::from(([169, 254, 169, 254], first.port()));
        let answers = Arc::new(Mutex::new(vec![blocked, first]));
        let dialer = ConnectionDialer {
            address_policy: Some(ConnectionAddressPolicy {
                allow_loopback: true,
                ..Default::default()
            }),
            resolved_addresses: Some(answers.clone()),
            ..Default::default()
        };
        let target = NetworkEndpoint {
            host: "fixture.test".into(),
            port: first.port(),
        };
        let route = ConnectionRoute::default();
        let plan = dialer.prepare(&target, &route).await.unwrap();
        *answers.lock().unwrap() = vec![blocked, second];

        timeout(Duration::from_secs(3), async {
            let mut existing = dialer.reconnect(&plan).await.unwrap();
            existing.write_u8(1).await.unwrap();
            assert_eq!(
                original.accept().await.unwrap().0.read_u8().await.unwrap(),
                1
            );

            let mut fresh = dialer.connect(&target, &route).await.unwrap();
            fresh.write_u8(2).await.unwrap();
            assert_eq!(
                replacement
                    .accept()
                    .await
                    .unwrap()
                    .0
                    .read_u8()
                    .await
                    .unwrap(),
                2
            );
        })
        .await
        .unwrap();

        *answers.lock().unwrap() = vec![blocked];
        let error = dialer.prepare(&target, &route).await.err().unwrap();
        assert_eq!(error.code, ErrorCode::CapabilityDenied);
    }
}
