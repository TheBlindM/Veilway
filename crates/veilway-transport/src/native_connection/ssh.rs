use std::{collections::VecDeque, io, path::Path, sync::Arc, time::Duration};

use russh::{
    Channel, ChannelMsg, ChannelReadHalf, ChannelWriteHalf, MethodKind, MethodSet, client,
    keys::{Algorithm, PrivateKey, PublicKey},
    server,
};
use tokio::{
    io::DuplexStream,
    sync::{mpsc, oneshot},
    time::Instant,
};
use veilway_connect::{SshConnection, SshOutputFilter};
use veilway_domain::*;
use zeroize::Zeroizing;

use crate::{AppState, connection_budget::ConnectionLimits, native_routing};

use crate::native_connection;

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
        serde_json::json!(["host", "port", "user", "host_key_sha256"]),
    );
    let properties = schema["properties"]
        .as_object_mut()
        .expect("built-in properties");
    properties.remove("tls_ca_pem");
    properties.extend([
        ("description".into(), serde_json::json!({"type":"string","maxLength":1024,"title":"Description"})),
        ("user".into(), serde_json::json!({"type":"string","minLength":1,"maxLength":64,"title":"SSH user"})),
        ("host_key_sha256".into(), serde_json::json!({"type":"string","minLength":1,"maxLength":128,"title":"SSH host key SHA256 fingerprint"})),
        ("authentication".into(), serde_json::json!({"type":"string","enum":["password","private_key"],"default":"private_key","title":"SSH authentication"})),
        ("max_output_bytes".into(), serde_json::json!({"type":"integer","minimum":1024,"maximum":65536,"default":65536,"title":"Maximum bytes per command output stream"})),
    ]);
    selected
        .ui
        .field_order
        .retain(|field| field != "tls_ca_pem");
    selected.credential_slots[0].accepted_kinds =
        vec![CredentialKind::Password, CredentialKind::Keypair];
    selected.credential_slots[0].display_name = Some("SSH login credential".into());
    selected
}

async fn connect(
    state: &AppState,
    app: &Application,
    for_tunnel: bool,
) -> Result<SshConnection, DomainError> {
    let field = |key| {
        app.config[key]
            .as_str()
            .filter(|value| !value.is_empty())
            .ok_or_else(|| DomainError::validation("SSH destination configuration is incomplete"))
    };
    let hop = app
        .network_bindings
        .get("database")
        .ok_or_else(|| DomainError::validation("SSH destination is missing"))?;
    let address = NetworkEndpoint {
        host: hop.host.clone(),
        port: hop.port,
    };
    let route = native_routing::route(app)?;
    let auth: SshAuthentication = app.config["authentication"]
        .as_str()
        .unwrap_or("private_key")
        .parse()?;
    let secret = match (
        auth,
        state
            .store
            .application_secret_material(app)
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
        _ => {
            return Err(DomainError::validation(
                "SSH login credential does not match authentication method",
            ));
        }
    };
    let dialer = native_routing::dialer(state, app.workspace_id).await?;
    let pin = field("host_key_sha256")?;
    let user = field("user")?;
    if for_tunnel {
        dialer
            .connect_ssh_for_tunnel(&address, &route, pin, user, auth, &secret)
            .await
    } else {
        dialer
            .connect_ssh(&address, &route, pin, user, auth, &secret)
            .await
    }
}

pub(crate) async fn check(state: &AppState, app: &Application) -> Result<(), DomainError> {
    tokio::time::timeout(
        ConnectionLimits::for_application(app).authentication,
        connect(state, app, false),
    )
    .await
    .map_err(|_| timeout())??;
    Ok(())
}

fn timeout() -> DomainError {
    DomainError::new(
        ErrorCode::UpstreamUnavailable,
        "SSH session deadline elapsed",
    )
    .at_connection_stage(veilway_domain::ConnectionStage::Timeout)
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
                let key = PrivateKey::random(&mut rand::rngs::OsRng, Algorithm::Ed25519)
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
    identity: PublicKey,
    channel: Option<oneshot::Sender<Channel<server::Msg>>>,
    channel_id: Option<russh::ChannelId>,
    request_replies: mpsc::Sender<oneshot::Sender<bool>>,
    pty: bool,
}

impl Downstream {
    async fn reply_to_request(
        &self,
        channel: russh::ChannelId,
        session: &mut server::Session,
    ) -> Result<bool, russh::Error> {
        if self.channel_id != Some(channel) {
            return Ok(false);
        }
        // russh queues the ChannelMsg before this callback. Keep the callback
        // pending so a subsequent request cannot overwrite its want-reply bit.
        let (reply, result) = oneshot::channel();
        let accepted = self.request_replies.send(reply).await.is_ok() && result.await == Ok(true);
        if accepted {
            session.channel_success(channel)?;
        } else {
            session.channel_failure(channel)?;
        }
        Ok(accepted)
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
        key: &PublicKey,
    ) -> Result<server::Auth, Self::Error> {
        Ok(self.authenticate(user, key))
    }

    async fn auth_publickey(
        &mut self,
        user: &str,
        key: &PublicKey,
    ) -> Result<server::Auth, Self::Error> {
        Ok(self.authenticate(user, key))
    }

    async fn channel_open_session(
        &mut self,
        channel: Channel<server::Msg>,
        _: &mut server::Session,
    ) -> Result<bool, Self::Error> {
        let id = channel.id();
        let opened = self
            .channel
            .take()
            .is_some_and(|sender| sender.send(channel).is_ok());
        if opened {
            self.channel_id = Some(id);
        }
        Ok(opened)
    }

    async fn channel_close(
        &mut self,
        channel: russh::ChannelId,
        _: &mut server::Session,
    ) -> Result<(), Self::Error> {
        if self.channel_id == Some(channel) {
            self.channel_id = None;
        }
        Ok(())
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
        self.pty |= self.reply_to_request(channel, session).await?;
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
        if self.pty {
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
        session.channel_failure(channel)
    }
}

struct UpstreamCommand {
    reader: Option<ChannelReadHalf>,
    writer: Option<ChannelWriteHalf<client::Msg>>,
    connection: Arc<SshConnection>,
    running: bool,
    cleanup: Option<oneshot::Sender<()>>,
}

impl Drop for UpstreamCommand {
    fn drop(&mut self) {
        let (Some(mut reader), Some(writer)) = (self.reader.take(), self.writer.take()) else {
            return;
        };
        let connection = self.connection.clone();
        let running = self.running;
        let cleanup = self.cleanup.take();
        tokio::spawn(async move {
            let _ = tokio::time::timeout(Duration::from_secs(3), async {
                if running {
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
                }
                writer.close().await
            })
            .await;
            drop(connection);
            if let Some(cleanup) = cleanup {
                let _ = cleanup.send(());
            }
        });
    }
}

pub(super) struct Admission {
    pub host_key: SshHostKey,
    pub identity: PublicKey,
}

pub(super) async fn serve(
    client: DuplexStream,
    application: &Application,
    state: &AppState,
    admission: Admission,
    deadline: Instant,
    cleanup: oneshot::Sender<()>,
    record_established: impl Future<Output = Result<(), &'static str>>,
) -> &'static str {
    let (sender, receiver) = oneshot::channel();
    let (request_replies, mut requests) = mpsc::channel(1);
    let handshake = tokio::time::timeout_at(
        deadline,
        server::run_stream(
            admission.host_key.config,
            client,
            Downstream {
                identity: admission.identity,
                channel: Some(sender),
                channel_id: None,
                request_replies,
                pty: false,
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
    let serve_channel = async {
        let mut deadline_reason = "authentication_timeout";
        let (channel, connection, upstream) = match tokio::time::timeout_at(deadline, async {
            let channel = receiver.await.map_err(|_| "ssh_authentication_failed")?;
            deadline_reason = "upstream_timeout";
            let connection = connect(state, application, true)
                .await
                .map_err(|error| super::upstream_failure_reason(&error, "ssh_upstream_failed"))?;
            let upstream = connection
                .open_session()
                .await
                .map_err(|_| "ssh_channel_open_failed")?;
            deadline_reason = "audit_write_failed";
            record_established.await?;
            Ok::<_, &'static str>((channel, Arc::new(connection), upstream))
        })
        .await
        {
            Ok(Ok(channel)) => channel,
            Ok(Err(reason)) => return reason,
            Err(_) => return deadline_reason,
        };
        let id = channel.id();
        let (mut input, output) = channel.split();
        let (reader, writer) = upstream.split();
        let mut command = UpstreamCommand {
            reader: Some(reader),
            writer: Some(writer),
            connection,
            running: false,
            cleanup: Some(cleanup),
        };
        let outcome = relay(
            application,
            &frontend,
            id,
            &mut input,
            &output,
            &mut requests,
            &mut command,
        )
        .await;
        // Release any callback still waiting on the request queue before
        // asking the SSH server to flush its final messages.
        drop(requests);
        let _ = output.close().await;
        if !matches!(
            outcome,
            "closed" | "ssh_exit_unknown" | "ssh_shell_rejected" | "ssh_exec_rejected"
        ) {
            return outcome;
        }
        // Keep reading through the peer's close so queued output and the exit message
        // reach OpenSSH before the enclosing WebSocket is closed.
        let _ = tokio::time::timeout(Duration::from_secs(1), async {
            while input.wait().await.is_some() {}
        })
        .await;
        outcome
    };
    tokio::select! {
        biased;
        result = serve_channel => result,
        _ = &mut server => "client_closed",
    }
}

#[derive(Default)]
struct SessionStart {
    shell: bool,
    pty: bool,
    pending_output: VecDeque<ChannelMsg>,
    pending_bytes: usize,
}

async fn request_accepted(
    reader: &mut ChannelReadHalf,
    start: &mut SessionStart,
) -> Result<bool, &'static str> {
    // A target may send output before acknowledging a request. Preserve it
    // until the downstream reply is sent, with a bound on startup buffering.
    loop {
        match reader.wait().await {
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
            Some(ChannelMsg::Close) | None => return Err("upstream_transport_error"),
            Some(_) => {}
        }
    }
}

async fn start_session(
    frontend: &server::Handle,
    id: russh::ChannelId,
    input: &mut ChannelReadHalf,
    requests: &mut mpsc::Receiver<oneshot::Sender<bool>>,
    reader: &mut ChannelReadHalf,
    writer: &ChannelWriteHalf<client::Msg>,
    running: &mut bool,
) -> Result<SessionStart, &'static str> {
    let mut start = SessionStart::default();
    loop {
        let (shell, sent) = match input.wait().await {
            Some(ChannelMsg::RequestPty {
                term,
                col_width,
                row_height,
                pix_width,
                pix_height,
                mut terminal_modes,
                ..
            }) => {
                let Some(reply) = requests.recv().await else {
                    return Err("client_closed");
                };
                if start.pty {
                    let _ = reply.send(false);
                    continue;
                }
                // The russh server supplies padded TTY_OP_END entries, and
                // the client encoder adds its own single terminator.
                terminal_modes.retain(|(mode, _)| *mode != russh::Pty::TTY_OP_END);
                if writer
                    .request_pty(
                        true,
                        &term,
                        col_width,
                        row_height,
                        pix_width,
                        pix_height,
                        &terminal_modes,
                    )
                    .await
                    .is_err()
                {
                    return Err("ssh_pty_failed");
                }
                start.pty = request_accepted(reader, &mut start)
                    .await
                    .map_err(|reason| {
                        if reason == "upstream_transport_error" {
                            "ssh_pty_failed"
                        } else {
                            reason
                        }
                    })?;
                let _ = reply.send(start.pty);
                continue;
            }
            Some(ChannelMsg::WindowChange {
                col_width,
                row_height,
                pix_width,
                pix_height,
            }) if start.pty => {
                if writer
                    .window_change(col_width, row_height, pix_width, pix_height)
                    .await
                    .is_err()
                {
                    return Err("ssh_input_error");
                }
                continue;
            }
            Some(ChannelMsg::RequestShell { .. }) => (true, writer.request_shell(true).await),
            Some(ChannelMsg::Exec { command, .. })
                if !command.is_empty() && command.len() <= 8192 && !command.contains(&0) =>
            {
                (false, writer.exec(true, command).await)
            }
            Some(ChannelMsg::Exec { .. }) => {
                if start.pty {
                    if let Some(reply) = requests.recv().await {
                        let _ = reply.send(false);
                    }
                } else {
                    let _ = frontend.channel_failure(id).await;
                }
                return Err("ssh_exec_rejected");
            }
            Some(ChannelMsg::Eof | ChannelMsg::Data { .. }) => return Err("ssh_exec_rejected"),
            Some(_) => continue,
            None => return Err("client_closed"),
        };
        start.shell = shell;
        let reply = if shell || start.pty {
            let Some(reply) = requests.recv().await else {
                return Err("client_closed");
            };
            Some(reply)
        } else {
            None
        };
        if sent.is_err() {
            return Err(if shell {
                "ssh_shell_failed"
            } else {
                "ssh_exec_failed"
            });
        }
        *running = true;
        let Some(reply) = reply else {
            return Ok(start);
        };
        match request_accepted(reader, &mut start).await? {
            true => {
                let _ = reply.send(true);
                return Ok(start);
            }
            false => {
                *running = false;
                let _ = reply.send(false);
                return Err(if shell {
                    "ssh_shell_rejected"
                } else {
                    "ssh_exec_rejected"
                });
            }
        }
    }
}

async fn relay(
    application: &Application,
    frontend: &server::Handle,
    id: russh::ChannelId,
    input: &mut ChannelReadHalf,
    output: &ChannelWriteHalf<server::Msg>,
    requests: &mut mpsc::Receiver<oneshot::Sender<bool>>,
    upstream: &mut UpstreamCommand,
) -> &'static str {
    let Some(reader) = upstream.reader.as_mut() else {
        return "ssh_channel_open_failed";
    };
    let Some(writer) = upstream.writer.as_ref() else {
        return "ssh_channel_open_failed";
    };
    let upstream_id = writer.id();
    let SessionStart {
        shell,
        pty,
        mut pending_output,
        ..
    } = match start_session(
        frontend,
        id,
        input,
        requests,
        reader,
        writer,
        &mut upstream.running,
    )
    .await
    {
        Ok(mode) => mode,
        Err(reason) => return reason,
    };
    let upload = async {
        let mut eof = false;
        while let Some(message) = input.wait().await {
            let result = match message {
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
                    writer
                        .window_change(col_width, row_height, pix_width, pix_height)
                        .await
                }
                ChannelMsg::Signal { signal } => writer.signal(signal).await,
                ChannelMsg::Exec { .. } if !pty => {
                    let _ = frontend.channel_failure(id).await;
                    return "ssh_exec_rejected";
                }
                ChannelMsg::RequestPty { .. }
                | ChannelMsg::RequestShell { .. }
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
        let limit = application.config["max_output_bytes"]
            .as_u64()
            .unwrap_or(65536);
        let mut bytes = [0u64; 2];
        let mut filters = Some([
            upstream.connection.output_filter(),
            upstream.connection.output_filter(),
        ]);
        let mut exec_reply_pending = !shell && !pty;
        let mut terminal = None;
        let mut clean_close = false;
        loop {
            let message = match pending_output.pop_front() {
                Some(message) => Some(message),
                None => reader.wait().await,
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
                    if let Some(filters) = filters.take()
                        && (flush_output(filters, output).await.is_err()
                            || output.eof().await.is_err())
                    {
                        return "client_closed";
                    }
                }
                message @ (ChannelMsg::Data { .. } | ChannelMsg::ExtendedData { ext: 1, .. }) => {
                    let (stderr, data) = match message {
                        ChannelMsg::Data { data } => (false, data),
                        ChannelMsg::ExtendedData { data, .. } => (true, data),
                        _ => unreachable!(),
                    };
                    let Some(filters) = filters.as_mut() else {
                        continue;
                    };
                    if !shell {
                        bytes[usize::from(stderr)] += data.len() as u64;
                        if bytes[usize::from(stderr)] > limit {
                            return "output_limit";
                        }
                    }
                    let filtered = filters[usize::from(stderr)].filter(&data);
                    if filtered.is_empty() {
                        continue;
                    }
                    let result = if stderr {
                        output.extended_data(1, &filtered[..]).await
                    } else {
                        output.data(&filtered[..]).await
                    };
                    if result.is_err() {
                        return "client_closed";
                    }
                }
                ChannelMsg::ExitStatus { .. } | ChannelMsg::ExitSignal { .. } => {
                    upstream.running = false;
                    terminal = Some(message);
                }
                ChannelMsg::Close => {
                    clean_close = true;
                    break;
                }
                _ => {}
            }
        }
        let clean_close = clean_close
            || upstream
                .connection
                .channel_closed_by_peer(upstream_id)
                .await;
        if clean_close {
            upstream.running = false;
        }
        let received_eof = filters.is_none();
        if let Some(filters) = filters
            && flush_output(filters, output).await.is_err()
        {
            return "client_closed";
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
    tokio::select! {
        biased;
        reason = download => reason,
        reason = upload => reason,
    }
}

async fn flush_output(
    filters: [SshOutputFilter<'_>; 2],
    output: &ChannelWriteHalf<server::Msg>,
) -> Result<(), russh::Error> {
    let [stdout, stderr] = filters.map(SshOutputFilter::finish);
    if !stdout.is_empty() {
        output.data(&stdout[..]).await?;
    }
    if !stderr.is_empty() {
        output.extended_data(1, &stderr[..]).await?;
    }
    Ok(())
}
