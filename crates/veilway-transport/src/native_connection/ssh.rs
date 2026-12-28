use russh::keys::ssh_key::rand_core::UnwrapErr;
use std::{
    collections::{HashMap, VecDeque},
    io,
    path::Path,
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicI64, AtomicU32, AtomicU64, Ordering},
    },
    time::Duration,
};

use futures_util::{StreamExt, stream::FuturesUnordered};
use russh::{
    Channel, ChannelMsg, ChannelReadHalf, ChannelWriteHalf, MethodKind, MethodSet, client,
    keys::{Algorithm, PrivateKey, PublicKey},
    server,
};
use tokio::{
    io::DuplexStream,
    sync::{Semaphore, mpsc, oneshot},
    time::Instant,
};
use veilway_connect::{
    SshChallengeResponder, SshConnection, SshInteraction, SshInteractionError, SshLoginError,
    SshOutputFilter,
};
use veilway_domain::*;
use zeroize::Zeroizing;

use crate::{AppState, connection_budget::ConnectionLimits, native_routing};

use crate::native_connection;
use veilway_persistence::{
    DatabaseStore,
    execution_logs::ExecutionLogPolicy,
    session_recording::{ActivityEmitter, TerminalStreamRecorder},
};

mod access;
mod activity;
mod controlled;
mod forwarding;
use activity::Forward;
use forwarding::{
    Destination, DirectOpen, Forwarding, Listener, ListenerRequest, Policy, SessionForwards,
};

#[cfg(test)]
mod tests;

pub(crate) const TYPE: &str = "ssh-tunnel";
const OPERATION: &str = "ssh.connect";

pub(crate) fn declaration() -> ApplicationType {
    let mut selected = native_connection::definition(
        TYPE,
        "SSH (native connection)",
        OPERATION,
        "Connect to SSH",
        22,
    );
    selected.description =
        Some("Open a terminal or run a command through a verified SSH connection.".into());
    let schema = selected
        .config_schema
        .as_object_mut()
        .expect("built-in schema");
    schema.insert(
        "required".into(),
        serde_json::json!(["host", "port", "user"]),
    );
    let properties = schema["properties"]
        .as_object_mut()
        .expect("built-in properties");
    properties.remove("tls_ca_pem");
    properties.extend([
        ("idle_timeout_seconds".into(), serde_json::json!({"type":"integer","minimum":1,"maximum":3600,"description":"Leave blank to allow idle SSH sessions."})),
        ("session_timeout_seconds".into(), serde_json::json!({"type":"integer","minimum":1,"maximum":28800,"description":"Leave blank for no maximum SSH session duration."})),
        ("description".into(), serde_json::json!({"type":"string","maxLength":1024,"title":"Description"})),
        ("user".into(), serde_json::json!({"type":"string","minLength":1,"maxLength":64,"title":"SSH user"})),
        ("host_key_sha256".into(), serde_json::json!({"type":"string","minLength":1,"maxLength":128,"title":"SSH host key SHA256 fingerprint"})),
        ("authentication".into(), serde_json::json!({"type":"string","enum":["password","private_key","certificate"],"default":"private_key","title":"SSH authentication"})),
        ("profile".into(), serde_json::json!({"type":"string","enum":["standard","jumpserver"],"default":"standard"})),
        ("interactive_auth".into(), serde_json::json!({"type":"string","enum":["off","if_requested","require_input"]})),
        ("totp_mode".into(), serde_json::json!({"type":"string","enum":["manual","confirm","auto"]})),
        ("interactive_timeout_seconds".into(), serde_json::json!({"type":"integer","minimum":15,"maximum":300,"default":120})),
        ("ssh_reuse".into(), serde_json::json!({"type":"boolean","default":false})),
        ("jumpserver".into(), serde_json::json!({
            "type": "object", "additionalProperties": false, "required": ["mode"],
            "properties": {
                "mode": {"type":"string","enum":["direct","menu","inventory"]},
                "asset_id": {"type":"string","minLength":36,"maxLength":36},
                "account": {"type":"string","minLength":1,"maxLength":64}
            }
        })),
        ("max_output_bytes".into(), serde_json::json!({"type":"integer","minimum":1024,"maximum":65536,"default":65536,"title":"Maximum bytes per command output stream"})),
        ("stream_exec_output".into(), serde_json::json!({"type":"boolean","default":false,"title":"Pass through SSH command output as bytes"})),
        ("allow_tcp_forwarding".into(), serde_json::json!({"type":"boolean","default":false,"title":"Allow local SSH port forwarding"})),
        ("allow_remote_tcp_forwarding".into(), serde_json::json!({"type":"boolean","default":false,"title":"Allow remote SSH port forwarding"})),
        ("allow_streamlocal_forwarding".into(), serde_json::json!({"type":"boolean","default":false,"title":"Allow SSH Unix socket forwarding"})),
        ("allow_agent_forwarding".into(), serde_json::json!({"type":"boolean","default":false,"title":"Allow SSH agent forwarding"})),
        ("allow_x11_forwarding".into(), serde_json::json!({"type":"boolean","default":false,"title":"Allow SSH X11 forwarding"})),
        ("allow_sftp".into(), serde_json::json!({"type":"boolean","default":false,"title":"Allow SFTP file transfer"})),
    ]);
    selected
        .ui
        .field_order
        .retain(|field| field != "tls_ca_pem");
    selected.credential_slots[0].accepted_kinds = vec![
        CredentialKind::Password,
        CredentialKind::Keypair,
        CredentialKind::Certificate,
        CredentialKind::SshCa,
    ];
    selected.credential_slots[0].display_name = Some("SSH login credential".into());
    selected.credential_slots.push(ApplicationCredentialSlot {
        alias: "totp".into(),
        accepted_kinds: vec![CredentialKind::Totp],
        required: false,
        display_name: Some("TOTP credential".into()),
        description: None,
    });
    selected
}

pub(crate) async fn connect(
    state: &AppState,
    app: &Application,
    for_tunnel: bool,
    responder: Option<&dyn SshChallengeResponder>,
) -> Result<SshConnection, DomainError> {
    let deadline = Instant::now() + ConnectionLimits::for_application(app).authentication;
    login(
        state,
        app,
        &SshProfile::parse(&app.config)?,
        for_tunnel,
        responder,
        deadline,
    )
    .await
    .map_err(Into::into)
}

async fn login(
    state: &AppState,
    app: &Application,
    profile: &SshProfile,
    for_tunnel: bool,
    responder: Option<&dyn SshChallengeResponder>,
    deadline: Instant,
) -> Result<SshConnection, SshLoginError> {
    if profile.is_interactive() && responder.is_none() {
        return Err(SshInteractionError::InputRequired.into());
    }
    let hop = app
        .network_bindings
        .get("database")
        .ok_or_else(|| DomainError::validation("SSH destination is missing"))?;
    let address = NetworkEndpoint {
        host: hop.host.clone(),
        port: hop.port,
    };
    let route = native_routing::route(app)?;
    let auth = profile.authentication;
    let user = profile.login_user();
    let pin = app.config["host_key_sha256"]
        .as_str()
        .ok_or_else(|| DomainError::validation("SSH destination configuration is incomplete"))?;
    let (secret, dialer) = tokio::time::timeout_at(deadline, async {
        let secret = resolve_credential(state, app, auth, user).await?;
        let dialer = native_routing::dialer(state, app.workspace_id).await?;
        Ok::<_, DomainError>((secret, dialer))
    })
    .await
    .map_err(|_| timeout())??;

    if let Some(responder) = responder.filter(|_| profile.is_interactive()) {
        // Only the final host may ask questions. Route setup and the first
        // authentication still use the remainder of the original budget.
        let remaining = deadline
            .checked_duration_since(Instant::now())
            .filter(|v| !v.is_zero())
            .ok_or_else(timeout)?;
        let options = SshInteraction::new(profile.policy, responder)
            .with_timeouts(remaining, Duration::from_secs(profile.timeout_seconds))?;
        return dialer
            .connect_ssh_with_interaction(&address, &route, pin, user, auth, &secret, options)
            .await;
    }
    tokio::time::timeout_at(deadline, async {
        if for_tunnel {
            dialer
                .connect_ssh_for_tunnel(&address, &route, pin, user, auth, &secret)
                .await
        } else {
            dialer
                .connect_ssh(&address, &route, pin, user, auth, &secret)
                .await
        }
    })
    .await
    .map_err(|_| timeout())?
    .map_err(Into::into)
}

async fn resolve_credential(
    state: &AppState,
    app: &Application,
    auth: SshAuthentication,
    user: &str,
) -> Result<Zeroizing<String>, DomainError> {
    let secret = match (
        auth,
        state
            .resolved_application_secrets(app)
            .await?
            .remove("primary"),
    ) {
        (SshAuthentication::Password, Some(CredentialData::Password { password, .. })) => {
            Zeroizing::new(password)
        }
        (
            SshAuthentication::PrivateKey,
            Some(CredentialData::Keypair {
                private_key,
                passphrase,
                ..
            }),
        ) => {
            if let Some(passphrase) = passphrase.filter(|value| !value.is_empty()) {
                let key = Zeroizing::new(private_key);
                let passphrase = Zeroizing::new(passphrase);
                Zeroizing::new(serde_json::json!({"private_key_pem":key.as_str(),"passphrase":passphrase.as_str()}).to_string())
            } else {
                Zeroizing::new(private_key)
            }
        }
        (
            SshAuthentication::Certificate,
            Some(CredentialData::SshCa {
                backend,
                mount,
                role,
                ca_key_sha256,
            }),
        ) => {
            let actor_label = app
                .owner_user_id
                .map(|id| id.to_string())
                .unwrap_or_else(|| app.workspace_id.to_string());
            let session_label = uuid::Uuid::now_v7().to_string();
            state
                .secret_backends()?
                .issue_ssh_ca_bundle(
                    &backend,
                    &mount,
                    &role,
                    ca_key_sha256.as_deref(),
                    user,
                    Some(&actor_label),
                    &session_label,
                )
                .await?
        }
        (
            SshAuthentication::Certificate,
            Some(CredentialData::Certificate {
                client_cert,
                private_key,
                ca_cert,
            }),
        ) => {
            let ca_fp = resolve_openssh_ca_fingerprint(&client_cert, ca_cert.as_deref())?;
            let private_key = Zeroizing::new(private_key);
            Zeroizing::new(
                serde_json::json!({
                    "private_key_pem": private_key.as_str(),
                    "certificate_openssh": client_cert,
                    "ca_key_sha256": ca_fp,
                })
                .to_string(),
            )
        }
        _ => {
            return Err(DomainError::validation(
                "SSH login credential does not match authentication method",
            ));
        }
    };
    Ok(secret)
}

pub(crate) async fn check(state: &AppState, app: &Application) -> Result<(), DomainError> {
    if SshProfile::parse(&app.config)?.is_interactive() {
        return Err(DomainError::validation(
            "Use the interactive SSH check in the console",
        ));
    }
    connect(state, app, false, None).await?;
    Ok(())
}

fn login_failure_reason(error: SshLoginError) -> &'static str {
    use SshInteractionError::*;
    match error {
        SshLoginError::Connection(e) => super::upstream_failure_reason(&e, "ssh_upstream_failed"),
        SshLoginError::Interaction(error) => match error {
            Cancelled => "ssh_interaction_cancelled",
            Timeout => "ssh_interaction_timeout",
            InputRequired => "ssh_interaction_required",
            ChallengeLimit => "ssh_interaction_limit",
            InvalidAnswers => "ssh_interaction_invalid",
            Rejected => "ssh_interaction_rejected",
            UnsupportedMethod => "ssh_interaction_unsupported",
            Disconnected => "ssh_interaction_disconnected",
        },
    }
}

fn timeout() -> DomainError {
    DomainError::new(
        ErrorCode::UpstreamUnavailable,
        "SSH session deadline elapsed",
    )
    .at_connection_stage(veilway_domain::ConnectionStage::Timeout)
}

fn resolve_openssh_ca_fingerprint(
    certificate_openssh: &str,
    ca_cert_or_pin: Option<&str>,
) -> Result<String, DomainError> {
    use russh::keys::{Certificate, HashAlg};
    if let Some(raw) = ca_cert_or_pin.map(str::trim).filter(|s| !s.is_empty()) {
        if raw.starts_with("SHA256:") {
            validate_host_key_pin(raw)?;
            return Ok(raw.to_owned());
        }
        let pubkey = PublicKey::from_openssh(raw).map_err(|_| {
            DomainError::validation(
                "SSH CA authority must be an OpenSSH CA public key or SHA256:... fingerprint",
            )
        })?;
        return Ok(pubkey.fingerprint(HashAlg::Sha256).to_string());
    }
    let parsed = Certificate::from_openssh(certificate_openssh.trim())
        .map_err(|_| DomainError::validation("invalid OpenSSH user certificate"))?;
    Ok(parsed
        .signature_key()
        .fingerprint(HashAlg::Sha256)
        .to_string())
}

pub(super) const IDENTITY_HEADER: &str = "veilway-ssh-public-key";

#[derive(Clone)]
pub struct SshHostKey {
    config: Arc<server::Config>,
    public_key: String,
}

impl SshHostKey {
    pub fn load(directory: &Path) -> io::Result<Self> {
        use std::io::{Read as _, Write as _};

        std::fs::create_dir_all(directory)?;
        let path = directory.join("ssh-host-key");
        let read_key = || -> io::Result<PrivateKey> {
            let file = std::fs::File::open(&path)?;
            let metadata = file.metadata()?;
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt as _;
                if metadata.permissions().mode() & 0o077 != 0 {
                    return Err(io::Error::other("Veilway SSH host key must be private"));
                }
            }
            if !metadata.is_file() || metadata.len() > 4096 {
                return Err(io::Error::other("Invalid Veilway SSH host key file"));
            }
            let mut bytes = Zeroizing::new(Vec::new());
            file.take(4097).read_to_end(&mut bytes)?;
            PrivateKey::from_openssh(&bytes)
                .map_err(|_| io::Error::other("Invalid Veilway SSH host key"))
        };
        let key = match read_key() {
            Ok(key) => key,
            Err(error) if error.kind() == io::ErrorKind::NotFound => {
                let key = PrivateKey::random(&mut UnwrapErr(getrandom::SysRng), Algorithm::Ed25519)
                    .map_err(io::Error::other)?;
                let encoded = key
                    .to_openssh(Default::default())
                    .map_err(io::Error::other)?;
                let mut file = tempfile::NamedTempFile::new_in(directory)?;
                file.write_all(encoded.as_bytes())?;
                file.as_file().sync_all()?;
                match file.persist_noclobber(path.clone()) {
                    Ok(_) => key,
                    Err(error) if error.error.kind() == io::ErrorKind::AlreadyExists => read_key()?,
                    Err(error) => return Err(error.error),
                }
            }
            Err(error) => return Err(error),
        };
        if key.algorithm() != Algorithm::Ed25519 || key.is_encrypted() {
            return Err(io::Error::other(
                "Veilway SSH host key must be an unencrypted Ed25519 key",
            ));
        }
        let mut public = key.public_key().clone();
        public.set_comment("");
        let public_key = public.to_openssh().map_err(io::Error::other)?;
        Ok(Self {
            public_key,
            config: Arc::new(server::Config {
                keys: vec![key],
                methods: MethodSet::from(&[MethodKind::PublicKey][..]),
                max_auth_attempts: 4,
                auth_rejection_time_initial: Some(Duration::ZERO),
                auth_rejection_time: Duration::from_millis(100),
                // The gateway applies the application's optional idle limit.
                inactivity_timeout: None,
                channel_buffer_size: 8,
                window_size: 256 * 1024,
                maximum_packet_size: 16 * 1024,
                ..Default::default()
            }),
        })
    }

    pub(super) fn parameters(&self) -> serde_json::Value {
        serde_json::json!({"username": "veilway", "host_key": self.public_key})
    }
}

pub(super) fn parse_identity(value: &str) -> Option<PublicKey> {
    if value.len() > 96 {
        return None;
    }
    let key = PublicKey::from_openssh(value).ok()?;
    (key.algorithm() == Algorithm::Ed25519).then_some(key)
}

struct Downstream {
    rules: Option<access::Rules>,
    identity: PublicKey,
    authenticated: Option<oneshot::Sender<()>>,
    open_sessions: mpsc::Sender<OpenSession>,
    direct: mpsc::Sender<DirectOpen>,
    listeners: mpsc::Sender<ListenerRequest>,
    forwarding: Policy,
    emitter: ActivityEmitter,
    channels: HashMap<russh::ChannelId, ChannelRequests>,
}

struct OpenSession {
    channel: Channel<server::Msg>,
    requests: mpsc::Receiver<oneshot::Sender<bool>>,
    reply: server::ChannelOpenHandle,
}

struct ChannelRequests {
    request_replies: mpsc::Sender<oneshot::Sender<bool>>,
    pty: bool,
}

const MAX_SESSION_CHANNELS: usize = 32;
// russh keeps its packet loop in the handler while it waits for a channel reply.
const CHANNEL_REPLY_TIMEOUT: Duration = Duration::from_secs(3);

impl Downstream {
    // Accepted opens are checked immediately before performing the upstream
    // operation, after the target has authenticated. No permit crosses a queue.
    async fn forwarding_enabled(
        &self,
        enabled: bool,
        detail: Forward,
    ) -> Result<bool, russh::Error> {
        if let Some(rules) = &self.rules
            && (!enabled || matches!(rules.policy.exec.as_str(), "fixed" | "controlled"))
        {
            rules.forward(false, detail).await?;
            return Ok(false);
        }
        Ok(enabled)
    }

    async fn request_result(&self, channel: russh::ChannelId) -> bool {
        let Some(requests) = self.channels.get(&channel) else {
            return false;
        };
        // russh queues the ChannelMsg before this callback. Keep the callback
        // pending so a subsequent request cannot overwrite its want-reply bit.
        let (reply, result) = oneshot::channel();
        requests.request_replies.send(reply).await.is_ok() && result.await == Ok(true)
    }

    async fn reply_to_request(
        &self,
        channel: russh::ChannelId,
        session: &mut server::Session,
    ) -> Result<bool, russh::Error> {
        let accepted = self.request_result(channel).await;
        if accepted {
            session.channel_success(channel)?;
        } else {
            session.channel_failure(channel)?;
        }
        Ok(accepted)
    }

    async fn listener_request(&self, listener: Listener, listen: bool) -> Option<Listener> {
        let (reply, result) = oneshot::channel();
        if let Err(error) = self.listeners.try_send(ListenerRequest {
            listener,
            listen,
            reply,
        }) {
            if let Some(rules) = &self.rules {
                rules.refused(
                    Forward::listener(&error.into_inner().listener, listen),
                    "resource_shortage",
                );
            }
            return None;
        }
        result.await.ok().flatten()
    }

    fn queue_direct(&self, open: DirectOpen) {
        if let Err(error) = self.direct.try_send(open)
            && let Some(rules) = &self.rules
        {
            rules.refused(
                Forward::direct(&error.into_inner().destination),
                "resource_shortage",
            );
        }
    }

    fn authenticate(&self, user: &str, key: &PublicKey) -> server::Auth {
        if user == "veilway" && self.identity.key_data() == key.key_data() {
            server::Auth::Accept
        } else {
            server::Auth::reject()
        }
    }
}

impl server::Handler for Downstream {
    type Error = russh::Error;

    async fn auth_publickey_offered(
        &mut self,
        user: &str,
        key: server::PublicKeyOffer<'_>,
    ) -> Result<server::Auth, Self::Error> {
        Ok(self.authenticate(user, key.public_key))
    }

    async fn auth_publickey(
        &mut self,
        user: &str,
        key: server::VerifiedPublicKey<'_>,
    ) -> Result<server::Auth, Self::Error> {
        Ok(self.authenticate(user, key.public_key))
    }

    async fn auth_succeeded(&mut self, _: &mut server::Session) -> Result<(), Self::Error> {
        if let Some(authenticated) = self.authenticated.take() {
            let _ = authenticated.send(());
        }
        Ok(())
    }

    async fn channel_open_session(
        &mut self,
        channel: Channel<server::Msg>,
        reply: server::ChannelOpenHandle,
        _: &mut server::Session,
    ) -> Result<(), Self::Error> {
        // A refused channel has no peer close event. Reclaim entries whose
        // receiver has already gone away before admitting another open.
        self.channels
            .retain(|_, requests| !requests.request_replies.is_closed());
        if self.channels.len() >= MAX_SESSION_CHANNELS {
            reply
                .reject(russh::ChannelOpenFailure::ResourceShortage)
                .await;
            return Ok(());
        }
        let id = channel.id();
        let (request_replies, requests) = mpsc::channel(1);
        if self
            .open_sessions
            .try_send(OpenSession {
                channel,
                requests,
                reply,
            })
            .is_ok()
        {
            self.channels.insert(
                id,
                ChannelRequests {
                    request_replies,
                    pty: false,
                },
            );
        }
        Ok(())
    }

    async fn channel_close(
        &mut self,
        channel: russh::ChannelId,
        _: &mut server::Session,
    ) -> Result<(), Self::Error> {
        self.channels.remove(&channel);
        Ok(())
    }

    async fn channel_open_direct_tcpip(
        &mut self,
        channel: Channel<server::Msg>,
        host: &str,
        port: u32,
        originator: &str,
        originator_port: u32,
        reply: server::ChannelOpenHandle,
        _: &mut server::Session,
    ) -> Result<(), Self::Error> {
        if self
            .forwarding_enabled(self.forwarding.local_tcp, Forward::tcp("local", host, port))
            .await?
        {
            self.queue_direct(DirectOpen {
                channel,
                destination: Destination::Tcp {
                    host: host.into(),
                    port,
                    originator: originator.into(),
                    originator_port,
                },
                reply,
            });
        } else {
            let _ = self
                .emitter
                .emit_async(SessionActivityPayload::SshForwarding {
                    direction: "local".into(),
                    destination: format!("{host}:{port}"),
                    outcome: Some("forwarding_disabled".into()),
                })
                .await;
            reply
                .reject(russh::ChannelOpenFailure::AdministrativelyProhibited)
                .await;
        }
        Ok(())
    }

    async fn channel_open_direct_streamlocal(
        &mut self,
        channel: Channel<server::Msg>,
        path: &str,
        reply: server::ChannelOpenHandle,
        _: &mut server::Session,
    ) -> Result<(), Self::Error> {
        if self
            .forwarding_enabled(
                self.forwarding.streamlocal,
                Forward::new("streamlocal", path),
            )
            .await?
        {
            self.queue_direct(DirectOpen {
                channel,
                destination: Destination::Streamlocal(path.into()),
                reply,
            });
        } else {
            let (dest, _) = super::observers::truncate_utf8_summary(path.as_bytes(), 256, false);
            let _ = self
                .emitter
                .emit_async(SessionActivityPayload::SshForwarding {
                    direction: "streamlocal".into(),
                    destination: dest,
                    outcome: Some("forwarding_disabled".into()),
                })
                .await;
            reply
                .reject(russh::ChannelOpenFailure::AdministrativelyProhibited)
                .await;
        }
        Ok(())
    }

    async fn tcpip_forward(
        &mut self,
        address: &str,
        port: &mut u32,
        _: &mut server::Session,
    ) -> Result<bool, Self::Error> {
        if !self
            .forwarding_enabled(
                self.forwarding.remote_tcp,
                Forward::tcp("remote", address, *port),
            )
            .await?
        {
            let (addr, _) = super::observers::truncate_utf8_summary(address.as_bytes(), 256, false);
            let _ = self
                .emitter
                .emit_async(SessionActivityPayload::SshForwarding {
                    direction: "remote".into(),
                    destination: format!("{addr}:{}", *port),
                    outcome: Some("forwarding_disabled".into()),
                })
                .await;
            return Ok(false);
        }
        if let Some(Listener::Tcp(_, allocated)) = self
            .listener_request(Listener::Tcp(address.into(), *port), true)
            .await
        {
            *port = allocated;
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
        Ok(self
            .forwarding_enabled(
                self.forwarding.remote_tcp,
                Forward::tcp("cancel_remote", address, port),
            )
            .await?
            && self
                .listener_request(Listener::Tcp(address.into(), port), false)
                .await
                .is_some())
    }

    async fn streamlocal_forward(
        &mut self,
        path: &str,
        _: &mut server::Session,
    ) -> Result<bool, Self::Error> {
        if !self
            .forwarding_enabled(
                self.forwarding.streamlocal,
                Forward::new("remote_streamlocal", path),
            )
            .await?
        {
            let (dest, _) = super::observers::truncate_utf8_summary(path.as_bytes(), 256, false);
            let _ = self
                .emitter
                .emit_async(SessionActivityPayload::SshForwarding {
                    direction: "remote_streamlocal".into(),
                    destination: dest,
                    outcome: Some("forwarding_disabled".into()),
                })
                .await;
            return Ok(false);
        }
        Ok(self
            .listener_request(Listener::Streamlocal(path.into()), true)
            .await
            .is_some())
    }

    async fn cancel_streamlocal_forward(
        &mut self,
        path: &str,
        _: &mut server::Session,
    ) -> Result<bool, Self::Error> {
        Ok(self
            .forwarding_enabled(
                self.forwarding.streamlocal,
                Forward::new("cancel_remote_streamlocal", path),
            )
            .await?
            && self
                .listener_request(Listener::Streamlocal(path.into()), false)
                .await
                .is_some())
    }

    async fn agent_request(
        &mut self,
        channel: russh::ChannelId,
        _: &mut server::Session,
    ) -> Result<bool, Self::Error> {
        // russh writes the channel reply from this return value.
        Ok(self.request_result(channel).await)
    }

    async fn x11_request(
        &mut self,
        channel: russh::ChannelId,
        _: bool,
        _: &str,
        _: &str,
        _: u32,
        session: &mut server::Session,
    ) -> Result<(), Self::Error> {
        self.reply_to_request(channel, session).await.map(|_| ())
    }

    async fn pty_request(
        &mut self,
        channel: russh::ChannelId,
        _: &str,
        _: u32,
        _: u32,
        _: u32,
        _: u32,
        _: &[(russh::Pty, u32)],
        session: &mut server::Session,
    ) -> Result<(), Self::Error> {
        if self.reply_to_request(channel, session).await?
            && let Some(requests) = self.channels.get_mut(&channel)
        {
            requests.pty = true;
        }
        Ok(())
    }

    async fn shell_request(
        &mut self,
        channel: russh::ChannelId,
        session: &mut server::Session,
    ) -> Result<(), Self::Error> {
        self.reply_to_request(channel, session).await.map(|_| ())
    }

    async fn exec_request(
        &mut self,
        channel: russh::ChannelId,
        _: &[u8],
        session: &mut server::Session,
    ) -> Result<(), Self::Error> {
        // Keep plain exec streaming stdin while the upstream reply is pending.
        if self
            .channels
            .get(&channel)
            .is_some_and(|requests| requests.pty)
        {
            self.reply_to_request(channel, session).await?;
        }
        Ok(())
    }

    async fn subsystem_request(
        &mut self,
        channel: russh::ChannelId,
        _: &str,
        session: &mut server::Session,
    ) -> Result<(), Self::Error> {
        self.reply_to_request(channel, session).await.map(|_| ())
    }

    async fn env_request(
        &mut self,
        channel: russh::ChannelId,
        _: &str,
        _: &str,
        session: &mut server::Session,
    ) -> Result<(), Self::Error> {
        self.reply_to_request(channel, session).await.map(|_| ())
    }
}

struct UpstreamCommand {
    reader: Option<ChannelReadHalf>,
    writer: Option<ChannelWriteHalf<client::Msg>>,
    connection: Arc<SshConnection>,
    running: bool,
    forwarding: SessionForwards,
    cleanup: Arc<CleanupSignal>,
}

struct CleanupSignal(Option<oneshot::Sender<()>>);

impl Drop for CleanupSignal {
    fn drop(&mut self) {
        if let Some(cleanup) = self.0.take() {
            let _ = cleanup.send(());
        }
    }
}

impl Drop for UpstreamCommand {
    fn drop(&mut self) {
        let (Some(mut reader), Some(writer)) = (self.reader.take(), self.writer.take()) else {
            return;
        };
        let connection = self.connection.clone();
        let running = self.running;
        let cleanup = self.cleanup.clone();
        tokio::spawn(async move {
            if running {
                let _ = tokio::time::timeout(Duration::from_secs(2), async {
                    writer.signal(russh::Sig::TERM).await?;
                    while let Some(message) = reader.wait().await {
                        if matches!(
                            message,
                            ChannelMsg::ExitStatus { .. }
                                | ChannelMsg::ExitSignal { .. }
                                | ChannelMsg::Close
                        ) {
                            break;
                        }
                    }
                    Ok::<_, russh::Error>(())
                })
                .await;
            }
            let _ = tokio::time::timeout(Duration::from_secs(1), writer.close()).await;
            drop(connection);
            drop(cleanup);
        });
    }
}

pub(super) struct Admission {
    pub host_key: SshHostKey,
    pub identity: PublicKey,
}

#[derive(Default)]
pub(super) struct SshRecordingTotals {
    pub terminal_recordings: AtomicU64,
    pub terminal_bytes: AtomicU64,
    pub terminal_dropped: AtomicU64,
    pub terminal_write_failed: AtomicBool,
    pub max_expires_at: AtomicI64,
}

impl SshRecordingTotals {
    fn add(&self, stats: &veilway_persistence::session_recording::RecordingFinishStats) {
        if stats.recording_id.is_some() {
            self.terminal_recordings.fetch_add(1, Ordering::Relaxed);
            self.terminal_bytes
                .fetch_add(stats.size_bytes, Ordering::Relaxed);
        }
        if stats.dropped_events > 0 {
            self.terminal_dropped
                .fetch_add(stats.dropped_events, Ordering::Relaxed);
        }
        if stats.write_failed {
            self.terminal_write_failed.store(true, Ordering::Release);
        }
        if let Some(exp) = stats.expires_at {
            self.max_expires_at.fetch_max(exp, Ordering::Relaxed);
        }
    }
}

struct ChannelAuditFinalizer {
    cleanup: Arc<CleanupSignal>,
    audit: ChannelAuditContext,
    program: Program,
    channel_started: Instant,
    exec_command: Option<(String, bool)>,
    subsystem_name: Option<String>,
    pty: bool,
    term_label: String,
    initial_cols: u32,
    initial_rows: u32,
    terminal_recorder: Option<TerminalStreamRecorder>,
    terminal_recording_id: Option<uuid::Uuid>,
    exit_status: Option<u32>,
    exit_signal: Option<String>,
    total_bytes_out: u64,
    finished: bool,
}

impl ChannelAuditFinalizer {
    fn take_activity_payload(&mut self) -> SessionActivityPayload {
        let elapsed_ms = self.channel_started.elapsed().as_millis() as u64;
        match self.program {
            Program::Exec => {
                let (cmd, truncated) = self.exec_command.take().unwrap_or_default();
                SessionActivityPayload::SshExec {
                    channel_id: self.audit.channel_seq,
                    command: cmd,
                    truncated,
                    pty: self.pty,
                    exit_status: self.exit_status,
                    exit_signal: self.exit_signal.take(),
                    bytes_out: self.total_bytes_out,
                    latency_ms: elapsed_ms,
                }
            }
            Program::Shell => SessionActivityPayload::SshShell {
                channel_id: self.audit.channel_seq,
                recording_id: self.terminal_recording_id,
                term: std::mem::take(&mut self.term_label),
                cols: self.initial_cols,
                rows: self.initial_rows,
                exit_status: self.exit_status,
                exit_signal: self.exit_signal.take(),
                duration_ms: elapsed_ms,
            },
            Program::Subsystem => SessionActivityPayload::SshSubsystem {
                channel_id: self.audit.channel_seq,
                name: self
                    .subsystem_name
                    .take()
                    .unwrap_or_else(|| "unknown".into()),
                outcome: None,
                exit_status: self.exit_status,
                exit_signal: self.exit_signal.take(),
                duration_ms: elapsed_ms,
            },
        }
    }

    async fn finish(&mut self) -> Result<(), &'static str> {
        if self.finished {
            return Ok(());
        }
        self.finished = true;
        if let Some(rec) = self.terminal_recorder.take() {
            let stats = rec.finish().await;
            self.audit.totals.add(&stats);
        }
        let payload = self.take_activity_payload();
        self.audit.emitter.emit_async(payload).await
    }
}

impl Drop for ChannelAuditFinalizer {
    fn drop(&mut self) {
        if self.finished {
            return;
        }
        self.finished = true;
        let terminal_recorder = self.terminal_recorder.take();
        let payload = self.take_activity_payload();
        let audit = self.audit.clone();
        let cleanup = self.cleanup.clone();
        if let Ok(handle) = tokio::runtime::Handle::try_current() {
            handle.spawn(async move {
                let _cleanup = cleanup;
                if let Some(rec) = terminal_recorder {
                    let stats = rec.finish().await;
                    audit.totals.add(&stats);
                }
                let _ = audit.emitter.emit_async(payload).await;
            });
        }
    }
}

#[derive(Clone)]
struct ChannelAuditContext {
    rules: Option<access::Rules>,
    store: Option<DatabaseStore>,
    workspace_id: WorkspaceId,
    session_id: uuid::Uuid,
    policy: ExecutionLogPolicy,
    emitter: ActivityEmitter,
    totals: Arc<SshRecordingTotals>,
    channel_seq: u32,
}

impl ChannelAuditContext {
    #[cfg(test)]
    fn disabled() -> Self {
        Self {
            rules: None,
            store: None,
            workspace_id: WorkspaceId::new(),
            session_id: uuid::Uuid::nil(),
            policy: ExecutionLogPolicy::default(),
            emitter: ActivityEmitter::disabled("ssh"),
            totals: Arc::new(SshRecordingTotals::default()),
            channel_seq: 1,
        }
    }
}

// The HTTP/WebSocket bridge, the SSH server and its listener task can all
// observe peer shutdown first. Keep completed channel results outside their
// racing futures so a clean disconnect cannot mask an output limit or denial.
#[derive(Default)]
pub(super) struct SessionEnd {
    outcome: Option<&'static str>,
    rejected: Option<&'static str>,
    accepted: bool,
}

impl SessionEnd {
    fn completed(&mut self, reason: &'static str) {
        match reason {
            "ssh_policy_denied"
            | "ssh_sftp_disabled"
            | "ssh_subsystem_disabled"
            | "ssh_exec_only" => {
                self.rejected = Some(reason);
            }
            "client_closed" => self.accepted = true,
            other => {
                self.accepted = true;
                self.outcome = Some(other);
            }
        }
    }

    pub(super) fn resolve(&self, reason: &'static str) -> &'static str {
        if reason != "client_closed" {
            return reason;
        }
        if self.accepted {
            self.outcome.unwrap_or(reason)
        } else {
            self.rejected.unwrap_or(reason)
        }
    }
}

#[allow(clippy::too_many_arguments)]
pub(super) async fn serve(
    client: DuplexStream,
    application: &Application,
    state: &AppState,
    admission: Admission,
    workspace_id: WorkspaceId,
    session_id: uuid::Uuid,
    log_policy: ExecutionLogPolicy,
    emitter: ActivityEmitter,
    totals: Arc<SshRecordingTotals>,
    guard: Option<super::operation_guard::Guard>,
    end: &mut SessionEnd,
    deadline: Instant,
    cleanup: oneshot::Sender<()>,
    responder: Option<&dyn SshChallengeResponder>,
    record_established: impl Future<Output = Result<(), &'static str>>,
) -> &'static str {
    let profile = match SshProfile::parse(&application.config) {
        Ok(p) if !p.is_menu() && !p.is_inventory() => p,
        _ => return "access_revoked",
    };
    let rules = match (guard, application.access_policy()) {
        (Some(guard), Ok(Some(AccessPolicy::Ssh(policy)))) => Some(access::Rules {
            guard,
            policy: Arc::new(policy),
            unguarded: emitter.clone(),
        }),
        (None, Ok(None)) => None,
        _ => return "invalid_access_policy",
    };
    // In restricted mode the guard emits each request once, including denial
    // and cancellation. Keep the legacy observer only for transparent sessions.
    let emitter = if rules.is_some() {
        ActivityEmitter::disabled("ssh")
    } else {
        emitter
    };
    let cleanup = Arc::new(CleanupSignal(Some(cleanup)));
    let (authenticated, auth_result) = oneshot::channel();
    let (open_sessions, mut incoming) = mpsc::channel(MAX_SESSION_CHANNELS);
    let (direct, mut direct_opens) = mpsc::channel(MAX_SESSION_CHANNELS);
    let (listeners, listener_requests) = mpsc::channel(1);
    let policy = Policy::for_application(application);
    let handshake = tokio::time::timeout_at(
        deadline,
        server::run_stream(
            admission.host_key.config,
            client,
            Downstream {
                rules: rules.clone(),
                identity: admission.identity,
                authenticated: Some(authenticated),
                open_sessions,
                direct,
                listeners,
                forwarding: policy,
                emitter: emitter.clone(),
                channels: HashMap::new(),
            },
        ),
    )
    .await;
    let mut server = match handshake {
        Ok(Ok(server)) => server,
        Ok(Err(_)) => return "ssh_handshake_failed",
        Err(_) => return "authentication_timeout",
    };
    let frontend = server.handle();
    let connect_target = async {
        tokio::time::timeout_at(deadline, auth_result)
            .await
            .map_err(|_| "authentication_timeout")?
            .map_err(|_| "ssh_authentication_failed")?;
        let connection = login(state, application, &profile, true, responder, deadline)
            .await
            .map_err(login_failure_reason)?;
        // The caller rechecks access and supplies a fresh deadline for the
        // establishment record when interaction has consumed the first one.
        record_established.await?;
        Ok::<_, &'static str>(Arc::new(connection))
    };
    let connection = tokio::select! {
        biased;
        _ = &mut server => return "client_closed",
        result = connect_target => match result {
            Ok(opened) => opened,
            Err(reason) => return reason,
        },
    };

    let Some(mut target_opens) = connection.receive_forwarded_channels(MAX_SESSION_CHANNELS) else {
        return "ssh_upstream_failed";
    };
    let forwards = Forwarding::default();
    let control = forwards.control(&connection, listener_requests, rules.as_ref());
    tokio::pin!(control);
    let forward_limit = Semaphore::new(MAX_SESSION_CHANNELS);
    let mut channels = FuturesUnordered::new();
    let mut direct_channels = FuturesUnordered::new();
    let mut reverse_channels = FuturesUnordered::new();
    let channel_counter = AtomicU32::new(0);
    loop {
        tokio::select! {
            biased;
            Some(reason) = channels.next() => {
                match reason {
                    "upstream_transport_error" | "audit_write_failed" => return reason,
                    other => end.completed(other),
                }
            }
            _ = &mut server => return "client_closed",
            _ = connection.wait_for_disconnect() => return "upstream_transport_error",
            reason = &mut control => return reason,
            Some(()) = direct_channels.next() => {}
            Some(()) = reverse_channels.next() => {}
            Some(open) = incoming.recv() => {
                let channel_seq = channel_counter.fetch_add(1, Ordering::Relaxed) + 1;
                let audit_ctx = ChannelAuditContext {
                    rules:rules.clone(),
                    store: Some((*state.store).clone()),
                    workspace_id,
                    session_id,
                    policy: log_policy.clone(),
                    emitter: emitter.clone(),
                    totals: totals.clone(),
                    channel_seq,
                };
                channels.push(serve_session(application, &frontend, open, connection.clone(), cleanup.clone(), forwards.session(policy), audit_ctx));
            }
            Some(open) = direct_opens.recv() => {
                if let Ok(permit) = forward_limit.try_acquire() {
                    if rules.is_none() {
                        let (direction, destination) = match &open.destination {
                            Destination::Tcp { host, port, .. } => ("local", format!("{host}:{port}")),
                            Destination::Streamlocal(path) => ("streamlocal", path.clone()),
                        };
                        emitter.emit_sync(SessionActivityPayload::SshForwarding {
                            direction: direction.into(),
                            destination,
                            outcome: None,
                        });
                    }
                    direct_channels.push(forwarding::serve_direct(&connection, open, permit, rules.as_ref()));
                } else if let Some(rules) = &rules {
                    rules.refused(Forward::direct(&open.destination), "resource_shortage");
                }
            }
            Some(open) = target_opens.recv() => {
                if let Ok(permit) = forward_limit.try_acquire() {
                    emitter.emit_sync(SessionActivityPayload::SshForwarding {
                        direction: "remote".into(),
                        destination: "forwarded_channel".into(),
                        outcome: None,
                    });
                    reverse_channels.push(forwards.serve_reverse(&frontend, open, permit, rules.as_ref()));
                } else if let Some(rules) = &rules {
                    rules.refused(Forward::reverse(&open.kind), "resource_shortage");
                }
            }
        }
    }
}

async fn serve_session(
    application: &Application,
    frontend: &server::Handle,
    open: OpenSession,
    connection: Arc<SshConnection>,
    cleanup: Arc<CleanupSignal>,
    forwarding: SessionForwards,
    audit: ChannelAuditContext,
) -> &'static str {
    if let Some(rules) = audit
        .rules
        .as_ref()
        .filter(|r| r.policy.exec == "controlled")
        .cloned()
    {
        return controlled::serve(
            application,
            frontend,
            open,
            connection,
            cleanup,
            audit,
            rules,
        )
        .await;
    }
    let OpenSession {
        channel,
        mut requests,
        reply,
    } = open;
    let upstream = {
        let upstream = connection.open_session();
        tokio::pin!(upstream);
        match tokio::time::timeout(CHANNEL_REPLY_TIMEOUT, &mut upstream).await {
            Ok(Ok(upstream)) => upstream,
            Ok(Err(_)) => {
                reply.reject(russh::ChannelOpenFailure::ConnectFailed).await;
                return "ssh_channel_open_failed";
            }
            Err(_) => {
                reply.reject(russh::ChannelOpenFailure::ConnectFailed).await;
                if let Ok(channel) = upstream.await {
                    let _ = channel.close().await;
                }
                return "ssh_channel_open_failed";
            }
        }
    };
    let id = channel.id();
    let (mut input, output) = channel.split();
    let (reader, writer) = upstream.split();
    let mut command = UpstreamCommand {
        reader: Some(reader),
        writer: Some(writer),
        connection,
        running: false,
        forwarding,
        cleanup,
    };
    reply.accept().await;
    let reason = relay(
        application,
        frontend,
        id,
        &mut input,
        &output,
        &mut requests,
        &mut command,
        audit,
    )
    .await;
    // Release any pending handler callback before flushing final channel messages.
    drop(requests);
    let _ = output.close().await;
    reason
}

#[derive(Default, Clone, Copy, PartialEq, Eq)]
enum Program {
    #[default]
    Exec,
    Shell,
    Subsystem,
}

#[derive(Default)]
struct SessionStart {
    ticket: Option<access::Ticket>,
    program: Program,
    exec_deadline: Option<Instant>,
    pty: bool,
    term: String,
    cols: u32,
    rows: u32,
    exec_command: Option<(String, bool)>,
    full_command: Option<Zeroizing<Vec<u8>>>,
    subsystem_name: Option<String>,
    pending_output: VecDeque<ChannelMsg>,
    pending_bytes: usize,
}

async fn request_accepted(
    reader: &mut ChannelReadHalf,
    start: &mut SessionStart,
) -> Result<bool, &'static str> {
    // A target may send output before acknowledging a request. Preserve it
    // until the downstream reply is sent, with a bound on startup buffering.
    let reply_deadline = Instant::now() + CHANNEL_REPLY_TIMEOUT;
    let deadline = start
        .exec_deadline
        .unwrap_or(reply_deadline)
        .min(reply_deadline);
    loop {
        match tokio::time::timeout_at(deadline, reader.wait())
            .await
            .map_err(|_| {
                if start.exec_deadline == Some(deadline) {
                    "ssh_exec_timeout"
                } else {
                    "ssh_channel_reply_timeout"
                }
            })? {
            Some(ChannelMsg::Success) => return Ok(true),
            Some(ChannelMsg::Failure) => return Ok(false),
            Some(
                message @ (ChannelMsg::Data { .. }
                | ChannelMsg::ExtendedData { ext: 1, .. }
                | ChannelMsg::Eof
                | ChannelMsg::ExitStatus { .. }
                | ChannelMsg::ExitSignal { .. }),
            ) => {
                match &message {
                    ChannelMsg::Data { data } | ChannelMsg::ExtendedData { data, .. } => {
                        start.pending_bytes += data.len();
                    }
                    _ => {}
                }
                if start.pending_output.len() >= 32 || start.pending_bytes > 256 * 1024 {
                    return Err("output_limit");
                }
                start.pending_output.push_back(message);
            }
            Some(ChannelMsg::Close) => return Err("ssh_channel_closed"),
            None => return Err("upstream_transport_error"),
            Some(_) => {}
        }
    }
}

#[allow(clippy::too_many_arguments)]
async fn start_session(
    frontend: &server::Handle,
    id: russh::ChannelId,
    input: &mut ChannelReadHalf,
    requests: &mut mpsc::Receiver<oneshot::Sender<bool>>,
    upstream: &mut UpstreamCommand,
    exec_timeout: Duration,
    audit: &ChannelAuditContext,
    channel_started: Instant,
) -> Result<SessionStart, &'static str> {
    let max_summary_bytes = audit.emitter.max_summary_bytes();
    let exec_only = upstream.forwarding.exec_only();
    let reader = upstream.reader.as_mut().ok_or("ssh_channel_open_failed")?;
    let writer = upstream.writer.as_ref().ok_or("ssh_channel_open_failed")?;
    let mut start = SessionStart::default();
    loop {
        let mut message = input.wait().await;
        let mut approval = None;
        if let (Some(rules), Some(msg)) = (&audit.rules, &mut message) {
            let channel = activity::Channel {
                connection: &upstream.connection,
                id: audit.channel_seq,
                pty: start.pty,
                term: &start.term,
                cols: start.cols,
                rows: start.rows,
            };
            match rules.review(msg, &upstream.forwarding, channel).await? {
                access::Review::Allow(granted) => approval = Some(granted),
                access::Review::Skip => {}
                access::Review::Reject => {
                    let retry = matches!(
                        msg,
                        ChannelMsg::SetEnv { .. }
                            | ChannelMsg::RequestX11 { .. }
                            | ChannelMsg::AgentForward { .. }
                    );
                    match msg {
                        ChannelMsg::Exec { .. } if !start.pty => {
                            let _ = frontend.channel_failure(id).await;
                        }
                        ChannelMsg::Data { .. }
                        | ChannelMsg::ExtendedData { .. }
                        | ChannelMsg::Signal { .. } => {}
                        _ => {
                            let reply = requests.recv().await.ok_or("client_closed")?;
                            let _ = reply.send(false);
                        }
                    }
                    if retry {
                        continue;
                    }
                    return Err("ssh_policy_denied");
                }
            }
        }
        let (program, sent) = match message {
            Some(ChannelMsg::RequestPty { .. } | ChannelMsg::RequestShell { .. }) if exec_only => {
                let reply = access::bounded(&approval, requests.recv())
                    .await?
                    .ok_or("client_closed")?;
                let _ = reply.send(false);
                return Err("ssh_exec_only");
            }
            // Some OpenSSH clients send locale variables before exec. Reject
            // the variable without converting the connection to a shell.
            Some(ChannelMsg::SetEnv { .. }) if exec_only => {
                let reply = access::bounded(&approval, requests.recv())
                    .await?
                    .ok_or("client_closed")?;
                let _ = reply.send(false);
                continue;
            }
            Some(ChannelMsg::RequestPty {
                term,
                col_width,
                row_height,
                pix_width,
                pix_height,
                mut terminal_modes,
                ..
            }) => {
                let Some(reply) = access::bounded(&approval, requests.recv()).await? else {
                    return Err("client_closed");
                };
                if start.pty {
                    let _ = reply.send(false);
                    continue;
                }
                // The russh server supplies padded TTY_OP_END entries, and
                // the client encoder adds its own single terminator.
                terminal_modes.retain(|(mode, _)| *mode != russh::Pty::TTY_OP_END);
                if access::bounded(
                    &approval,
                    writer.request_pty(
                        true,
                        &term,
                        col_width,
                        row_height,
                        pix_width,
                        pix_height,
                        &terminal_modes,
                    ),
                )
                .await?
                .is_err()
                {
                    return Err("ssh_pty_failed");
                }
                let ticket = approval.take().map(access::Authorization::release);
                start.pty = request_accepted(reader, &mut start).await?;
                if let Some(ticket) = ticket {
                    ticket
                        .finish(if start.pty {
                            "success"
                        } else {
                            "upstream_denied"
                        })
                        .await?;
                }
                if start.pty {
                    start.term = term;
                    start.cols = col_width;
                    start.rows = row_height;
                }
                let _ = reply.send(start.pty);
                continue;
            }
            Some(ChannelMsg::WindowChange {
                col_width,
                row_height,
                pix_width,
                pix_height,
            }) if start.pty => {
                start.cols = col_width;
                start.rows = row_height;
                if writer
                    .window_change(col_width, row_height, pix_width, pix_height)
                    .await
                    .is_err()
                {
                    return Err("ssh_input_error");
                }
                continue;
            }
            Some(ChannelMsg::SetEnv {
                variable_name,
                variable_value,
                ..
            }) => {
                let Some(reply) = access::bounded(&approval, requests.recv()).await? else {
                    return Err("client_closed");
                };
                writer
                    .set_env(true, variable_name, variable_value)
                    .await
                    .map_err(|_| "ssh_input_error")?;
                let accepted = request_accepted(reader, &mut start).await?;
                let _ = reply.send(accepted);
                continue;
            }
            Some(ChannelMsg::AgentForward { .. }) => {
                let reply = access::bounded(&approval, requests.recv())
                    .await?
                    .ok_or("client_closed")?;
                let mut accepted = false;
                if upstream.forwarding.agent_available() {
                    access::bounded(&approval, writer.agent_forward(true))
                        .await?
                        .map_err(|_| "ssh_input_error")?;
                    let ticket = approval.take().map(access::Authorization::release);
                    accepted = request_accepted(reader, &mut start).await?;
                    if let Some(ticket) = ticket {
                        ticket
                            .finish(if accepted {
                                "success"
                            } else {
                                "upstream_denied"
                            })
                            .await?;
                    }
                    if accepted {
                        upstream.forwarding.enable_agent();
                    }
                } else {
                    audit
                        .emitter
                        .emit_async(SessionActivityPayload::SshForwarding {
                            direction: "agent".into(),
                            destination: "ssh-agent".into(),
                            outcome: Some("forwarding_disabled".into()),
                        })
                        .await?;
                }
                let _ = reply.send(accepted);
                continue;
            }
            Some(ChannelMsg::RequestX11 {
                single_connection,
                x11_authentication_protocol,
                x11_authentication_cookie,
                x11_screen_number,
                ..
            }) => {
                let reply = access::bounded(&approval, requests.recv())
                    .await?
                    .ok_or("client_closed")?;
                let mut accepted = false;
                if upstream.forwarding.x11_available() {
                    access::bounded(
                        &approval,
                        writer.request_x11(
                            true,
                            single_connection,
                            x11_authentication_protocol,
                            x11_authentication_cookie,
                            x11_screen_number,
                        ),
                    )
                    .await?
                    .map_err(|_| "ssh_input_error")?;
                    let ticket = approval.take().map(access::Authorization::release);
                    accepted = request_accepted(reader, &mut start).await?;
                    if let Some(ticket) = ticket {
                        ticket
                            .finish(if accepted {
                                "success"
                            } else {
                                "upstream_denied"
                            })
                            .await?;
                    }
                    if accepted {
                        upstream.forwarding.enable_x11();
                    }
                } else if !upstream.forwarding.x11_policy_enabled() {
                    audit
                        .emitter
                        .emit_async(SessionActivityPayload::SshForwarding {
                            direction: "x11".into(),
                            destination: format!("screen:{x11_screen_number}"),
                            outcome: Some("forwarding_disabled".into()),
                        })
                        .await?;
                }
                let _ = reply.send(accepted);
                continue;
            }
            Some(ChannelMsg::RequestShell { .. }) => (
                Program::Shell,
                access::bounded(&approval, writer.request_shell(true)).await?,
            ),
            Some(ChannelMsg::RequestSubsystem { name, .. }) => {
                let (safe_name, _) =
                    super::observers::truncate_utf8_summary(name.as_bytes(), 128, false);
                let blocked = if name != "sftp" {
                    Some(("subsystem_disabled", "ssh_subsystem_disabled"))
                } else if !upstream.forwarding.sftp_available() {
                    Some(("sftp_disabled", "ssh_sftp_disabled"))
                } else {
                    None
                };
                if let Some((outcome_code, close_reason)) = blocked {
                    let reply = access::bounded(&approval, requests.recv())
                        .await?
                        .ok_or("client_closed")?;
                    let _ = reply.send(false);
                    audit
                        .emitter
                        .emit_async(SessionActivityPayload::SshSubsystem {
                            channel_id: audit.channel_seq,
                            name: safe_name,
                            outcome: Some(outcome_code.into()),
                            exit_status: None,
                            exit_signal: None,
                            duration_ms: channel_started.elapsed().as_millis() as u64,
                        })
                        .await?;
                    return Err(close_reason);
                }
                start.subsystem_name = Some(safe_name);
                (
                    Program::Subsystem,
                    access::bounded(&approval, writer.request_subsystem(true, name)).await?,
                )
            }
            Some(ChannelMsg::Exec { command, .. })
                if !command.is_empty()
                    && command.len() <= 8192
                    && !command.contains(&0)
                    && (!exec_only
                        || std::str::from_utf8(&command)
                            .is_ok_and(|cmd| !cmd.trim().is_empty())) =>
            {
                if audit.rules.is_none() && audit.emitter.is_enabled() {
                    let preview =
                        activity::summary(&upstream.connection, &command, max_summary_bytes);
                    if preview.1 {
                        // Transparent exec already enforces the SSH command
                        // size limit. Hold only until its activity is scoped.
                        start.full_command = Some(Zeroizing::new(command.clone()));
                    }
                    start.exec_command = Some(preview);
                }
                let deadline = Instant::now() + exec_timeout;
                start.exec_deadline = Some(deadline);
                let sent = tokio::time::timeout_at(
                    deadline,
                    access::bounded(&approval, writer.exec(true, command)),
                )
                .await
                .map_err(|_| "ssh_exec_timeout")??;
                (Program::Exec, sent)
            }
            Some(ChannelMsg::Exec { .. }) => {
                if start.pty {
                    if let Some(reply) = access::bounded(&approval, requests.recv()).await? {
                        let _ = reply.send(false);
                    }
                } else {
                    let _ = frontend.channel_failure(id).await;
                }
                return Err(if exec_only {
                    "ssh_exec_only"
                } else {
                    "ssh_exec_rejected"
                });
            }
            Some(ChannelMsg::Eof | ChannelMsg::Data { .. }) => return Err("ssh_exec_rejected"),
            Some(_) => continue,
            None => return Err("client_closed"),
        };
        start.ticket = approval.map(access::Authorization::release);
        start.program = program;
        let reply = if program != Program::Exec || start.pty {
            let Some(reply) = requests.recv().await else {
                return Err("client_closed");
            };
            Some(reply)
        } else {
            None
        };
        if sent.is_err() {
            return Err(match program {
                Program::Shell => "ssh_shell_failed",
                Program::Exec => "ssh_exec_failed",
                Program::Subsystem => "ssh_subsystem_failed",
            });
        }
        upstream.running = true;
        let Some(reply) = reply else {
            return Ok(start);
        };
        match request_accepted(reader, &mut start).await? {
            true => {
                let _ = reply.send(true);
                return Ok(start);
            }
            false => {
                upstream.running = false;
                if let Some(ticket) = start.ticket.take() {
                    ticket.finish("upstream_denied").await?
                }
                let _ = reply.send(false);
                return Err(match program {
                    Program::Shell => "ssh_shell_rejected",
                    Program::Exec => "ssh_exec_rejected",
                    Program::Subsystem => "ssh_subsystem_rejected",
                });
            }
        }
    }
}

#[allow(clippy::too_many_arguments)]
async fn relay(
    application: &Application,
    frontend: &server::Handle,
    id: russh::ChannelId,
    input: &mut ChannelReadHalf,
    output: &ChannelWriteHalf<server::Msg>,
    requests: &mut mpsc::Receiver<oneshot::Sender<bool>>,
    upstream: &mut UpstreamCommand,
    mut audit: ChannelAuditContext,
) -> &'static str {
    let channel_started = Instant::now();
    let SessionStart {
        mut ticket,
        program,
        exec_deadline,
        pty,
        term,
        cols,
        rows,
        exec_command,
        full_command,
        subsystem_name,
        mut pending_output,
        ..
    } = match start_session(
        frontend,
        id,
        input,
        requests,
        upstream,
        Duration::from_secs(application.policy.max_duration_seconds.into()),
        &audit,
        channel_started,
    )
    .await
    {
        Ok(mode) => mode,
        Err("ssh_channel_closed") => {
            upstream.running = false;
            return "ssh_channel_closed";
        }
        Err(reason) => return reason,
    };
    let rules = audit.rules.clone();
    if program == Program::Exec && rules.is_none() && audit.emitter.is_enabled() {
        audit.emitter = audit.emitter.with_content();
    }
    let cleanup_for_audit = upstream.cleanup.clone();
    let Some((reader, writer)) = upstream.reader.as_mut().zip(upstream.writer.as_ref()) else {
        return "ssh_channel_open_failed";
    };

    // Output-only interactive shell recorder: client stdin is never connected here.
    let initial_cols = if cols > 0 { cols } else { 80 };
    let initial_rows = if rows > 0 { rows } else { 24 };
    let term_label = if term.is_empty() {
        "xterm-256color".to_owned()
    } else {
        term
    };
    let terminal_recorder = if program == Program::Shell {
        audit.store.as_ref().and_then(|store| {
            TerminalStreamRecorder::start(
                store.clone(),
                audit.workspace_id,
                audit.session_id,
                format!("shell#{}", audit.channel_seq),
                initial_cols,
                initial_rows,
                term_label.clone(),
                &audit.policy,
            )
        })
    } else {
        None
    };
    let terminal_recording_id = terminal_recorder.as_ref().map(|r| r.recording_id());
    // Link before starting either pump, so a cancelled shell retains its
    // recording id even if it never sends an exit status.
    if let (Some(ticket), Some(recording_id)) = (&mut ticket, terminal_recording_id) {
        ticket.progress(Some(recording_id), None, None);
    }
    let mut finalizer = ChannelAuditFinalizer {
        cleanup: cleanup_for_audit,
        audit,
        program,
        channel_started,
        exec_command,
        subsystem_name,
        pty,
        term_label,
        initial_cols,
        initial_rows,
        terminal_recorder,
        terminal_recording_id,
        exit_status: None,
        exit_signal: None,
        total_bytes_out: 0,
        finished: false,
    };
    if let Some(command) = full_command
        && let Err(reason) = activity::Content::Transparent(&finalizer.audit.emitter)
            .command(&upstream.connection, &command)
            .await
    {
        return reason;
    }
    let (resize_tx, mut resize_rx) = mpsc::channel::<(u32, u32)>(16);

    let channel = activity::Channel {
        connection: &upstream.connection,
        id: finalizer.audit.channel_seq,
        pty,
        term: &finalizer.term_label,
        cols: initial_cols,
        rows: initial_rows,
    };
    let upload = async {
        let fixed = rules.as_ref().filter(|r| r.policy.exec == "fixed");
        let mut eof = fixed.is_some();
        if eof && writer.eof().await.is_err() {
            return "ssh_input_error";
        }
        while let Some(message) = input.wait().await {
            if let Some(rules) = fixed {
                let attempted = match &message {
                    ChannelMsg::Data { .. } | ChannelMsg::ExtendedData { .. } => Some("ssh_stdin"),
                    ChannelMsg::Signal { .. } => Some("ssh_signal"),
                    _ => None,
                };
                if let Some(op) = attempted {
                    if let Err(reason) = rules.reject_input(op, channel).await {
                        return reason;
                    }
                    continue;
                }
            }
            if let Some(rules) = &rules
                && let Err(reason) = rules.reject_late_request(&message, channel).await
            {
                return reason;
            }
            let result = match message {
                // Intentionally never sent to terminal_recorder so non-echoed secrets
                // (e.g. sudo passwords) are never captured.
                ChannelMsg::Data { data } if !eof => writer.data(&data[..]).await,
                ChannelMsg::Eof if !eof => {
                    eof = true;
                    writer.eof().await
                }
                ChannelMsg::WindowChange {
                    col_width,
                    row_height,
                    pix_width,
                    pix_height,
                } if pty => {
                    let _ = resize_tx.try_send((col_width, row_height));
                    writer
                        .window_change(col_width, row_height, pix_width, pix_height)
                        .await
                }
                ChannelMsg::Signal { signal } => writer.signal(signal).await,
                ChannelMsg::Exec { .. } if !pty => frontend
                    .channel_failure(id)
                    .await
                    .map_err(|_| russh::Error::SendError),
                ChannelMsg::RequestPty { .. }
                | ChannelMsg::RequestShell { .. }
                | ChannelMsg::RequestSubsystem { .. }
                | ChannelMsg::SetEnv { .. }
                | ChannelMsg::AgentForward { .. }
                | ChannelMsg::RequestX11 { .. }
                | ChannelMsg::Exec { .. } => {
                    if let Some(reply) = requests.recv().await {
                        let _ = reply.send(false);
                    }
                    continue;
                }
                _ => continue,
            };
            if result.is_err() {
                return "ssh_input_error";
            }
        }
        "client_closed"
    };
    let download = async {
        let stream_exec_output =
            program == Program::Exec && application.config["stream_exec_output"] == true;
        let exec_emitter = (program == Program::Exec
            && activity::Content::for_exec(&finalizer.audit.emitter, ticket.as_ref()).is_some())
        .then_some(&finalizer.audit.emitter);
        let limit = (program == Program::Exec && !stream_exec_output).then(|| {
            application.config["max_output_bytes"]
                .as_u64()
                .unwrap_or(65536)
        });
        let mut bytes = [0u64; 2];
        // Binary passthrough never changes the wire bytes. Its recording
        // still uses independent stdout/stderr credential filters.
        let mut filters = (program != Program::Subsystem
            && (!stream_exec_output || exec_emitter.is_some()))
        .then(|| {
            [
                upstream.connection.output_filter(),
                upstream.connection.output_filter(),
            ]
        });
        let mut exec_reply_pending = program == Program::Exec && !pty;
        let mut received_eof = false;
        let mut terminal = None;
        let mut clean_close = false;
        loop {
            while let Ok((new_cols, new_rows)) = resize_rx.try_recv() {
                if let Some(rec) = finalizer.terminal_recorder.as_mut()
                    && rec.record_resize(new_cols, new_rows).await.is_err()
                {
                    return "audit_write_failed";
                }
            }
            let message = match pending_output.pop_front() {
                Some(message) => Some(message),
                None => tokio::select! {
                    biased;
                    Some((new_cols, new_rows)) = resize_rx.recv(), if finalizer.terminal_recorder.is_some() => {
                        if let Some(rec) = finalizer.terminal_recorder.as_mut()
                            && rec.record_resize(new_cols, new_rows).await.is_err()
                        {
                            return "audit_write_failed";
                        }
                        continue;
                    }
                    msg = reader.wait() => msg,
                },
            };
            let Some(message) = message else {
                break;
            };
            match message {
                ChannelMsg::Success if exec_reply_pending => {
                    if frontend.channel_success(id).await.is_err() {
                        return "client_closed";
                    }
                    exec_reply_pending = false;
                }
                ChannelMsg::Failure if exec_reply_pending => {
                    upstream.running = false;
                    let _ = frontend.channel_failure(id).await;
                    return "ssh_exec_rejected";
                }
                ChannelMsg::Eof => {
                    if received_eof {
                        continue;
                    }
                    received_eof = true;
                    if let Some(filters) = filters.take() {
                        match flush_output(
                            filters,
                            output,
                            finalizer.terminal_recorder.as_mut(),
                            ticket.as_mut(),
                            exec_emitter,
                            stream_exec_output,
                        )
                        .await
                        {
                            Ok(n) => finalizer.total_bytes_out += n,
                            Err(reason) => return reason,
                        }
                    }
                    if output.eof().await.is_err() {
                        return "client_closed";
                    }
                }
                message @ (ChannelMsg::Data { .. } | ChannelMsg::ExtendedData { ext: 1, .. }) => {
                    let (stderr, data) = match message {
                        ChannelMsg::Data { data } => (false, data),
                        ChannelMsg::ExtendedData { data, .. } => (true, data),
                        _ => unreachable!(),
                    };
                    if received_eof {
                        continue;
                    }
                    if let Some(limit) = limit {
                        bytes[usize::from(stderr)] += data.len() as u64;
                        if bytes[usize::from(stderr)] > limit {
                            return "output_limit";
                        }
                    }
                    let filtered = filters
                        .as_mut()
                        .map(|filters| filters[usize::from(stderr)].filter(&data));
                    if let (Some(emitter), Some(safe)) = (exec_emitter, filtered.as_deref())
                        && let Some(content) = activity::Content::for_exec(emitter, ticket.as_ref())
                        && let Err(reason) = content.output(stderr, safe).await
                    {
                        return reason;
                    }
                    let data = if stream_exec_output {
                        data.as_ref()
                    } else {
                        filtered.as_deref().unwrap_or(&data)
                    };
                    if data.is_empty() {
                        continue;
                    }
                    finalizer.total_bytes_out += data.len() as u64;
                    if let Some(rec) = finalizer.terminal_recorder.as_mut()
                        && rec.record_output(stderr, data).await.is_err()
                    {
                        return "audit_write_failed";
                    }
                    let result = if stderr {
                        output.extended_data(1, data).await
                    } else {
                        output.data(data).await
                    };
                    if result.is_err() {
                        return "client_closed";
                    }
                    if let Some(ticket) = &mut ticket {
                        ticket.sent(data.len());
                    }
                }
                ChannelMsg::ExitStatus { exit_status } => {
                    upstream.running = false;
                    finalizer.exit_status = Some(exit_status);
                    if let Some(ticket) = &mut ticket {
                        ticket.progress(
                            terminal_recording_id,
                            Some(exit_status),
                            finalizer.exit_signal.as_deref(),
                        );
                    }
                    terminal = Some(ChannelMsg::ExitStatus { exit_status });
                }
                ChannelMsg::ExitSignal {
                    signal_name,
                    core_dumped,
                    error_message,
                    lang_tag,
                } => {
                    upstream.running = false;
                    // A custom signal name can carry arbitrary remote text.
                    finalizer.exit_signal = Some(
                        if rules.is_some() && matches!(signal_name, russh::Sig::Custom(_)) {
                            "OTHER".to_owned()
                        } else {
                            format!("{signal_name:?}")
                        },
                    );
                    if let Some(ticket) = &mut ticket {
                        ticket.progress(
                            terminal_recording_id,
                            finalizer.exit_status,
                            finalizer.exit_signal.as_deref(),
                        );
                    }
                    terminal = Some(ChannelMsg::ExitSignal {
                        signal_name,
                        core_dumped,
                        error_message,
                        lang_tag,
                    });
                }
                ChannelMsg::Close => {
                    clean_close = true;
                    break;
                }
                _ => {}
            }
        }
        if clean_close {
            upstream.running = false;
        }
        if let Some(filters) = filters {
            match flush_output(
                filters,
                output,
                finalizer.terminal_recorder.as_mut(),
                ticket.as_mut(),
                exec_emitter,
                stream_exec_output,
            )
            .await
            {
                Ok(n) => finalizer.total_bytes_out += n,
                Err(reason) => return reason,
            }
        }
        let has_exit = terminal.is_some();
        let result = match terminal {
            Some(ChannelMsg::ExitStatus { exit_status }) => {
                frontend.exit_status_request(id, exit_status).await
            }
            Some(ChannelMsg::ExitSignal {
                signal_name,
                core_dumped,
                ..
            }) => {
                frontend
                    .exit_signal_request(id, signal_name, core_dumped, String::new(), String::new())
                    .await
            }
            _ => Ok(()),
        };
        if result.is_err() {
            return "client_closed";
        }
        if !clean_close {
            return "upstream_transport_error";
        }
        if !received_eof && output.eof().await.is_err() {
            return "client_closed";
        }
        if has_exit {
            "closed"
        } else {
            "ssh_exit_unknown"
        }
    };
    let reason = tokio::select! {
        biased;
        _ = tokio::time::sleep_until(exec_deadline.unwrap_or_else(Instant::now)), if exec_deadline.is_some() => "ssh_exec_timeout",
        reason = download => reason,
        reason = upload => reason,
    };

    if let Some(ticket) = ticket {
        let outcome = match (reason, finalizer.exit_status) {
            ("closed", Some(0)) => "success",
            ("closed", Some(_)) => "upstream_error",
            ("ssh_exec_rejected", _) => "upstream_denied",
            ("closed", _) => "dispatched",
            _ => "interrupted",
        };
        if let Err(reason) = ticket.finish(outcome).await {
            return reason;
        }
    }
    if finalizer.finish().await.is_err() {
        return "audit_write_failed";
    }
    reason
}

async fn flush_output(
    filters: [SshOutputFilter<'_>; 2],
    output: &ChannelWriteHalf<server::Msg>,
    mut terminal_recorder: Option<&mut TerminalStreamRecorder>,
    mut ticket: Option<&mut access::Ticket>,
    exec_emitter: Option<&ActivityEmitter>,
    stream_exec_output: bool,
) -> Result<u64, &'static str> {
    let [stdout, stderr] = filters.map(SshOutputFilter::finish);
    if let Some(emitter) = exec_emitter
        && let Some(content) = activity::Content::for_exec(emitter, ticket.as_deref())
    {
        content.output(false, &stdout).await?;
        content.output(true, &stderr).await?;
    }
    if stream_exec_output {
        // Already delivered unchanged. Only the recorder buffered a suffix.
        return Ok(0);
    }
    let mut written = 0u64;
    if !stdout.is_empty() {
        written += stdout.len() as u64;
        if let Some(rec) = terminal_recorder.as_deref_mut() {
            rec.record_output(false, &stdout).await?;
        }
        output
            .data(&stdout[..])
            .await
            .map_err(|_| "client_closed")?;
        if let Some(ticket) = ticket.as_deref_mut() {
            ticket.sent(stdout.len());
        }
    }
    if !stderr.is_empty() {
        written += stderr.len() as u64;
        if let Some(rec) = terminal_recorder {
            rec.record_output(true, &stderr).await?;
        }
        output
            .extended_data(1, &stderr[..])
            .await
            .map_err(|_| "client_closed")?;
        if let Some(ticket) = ticket {
            ticket.sent(stderr.len());
        }
    }
    Ok(written)
}
