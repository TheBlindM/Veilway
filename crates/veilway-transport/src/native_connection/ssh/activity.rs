//! Optional encrypted SSH activity. Build the summary at admission so that a
//! refusal or a cancelled channel has the same context as a completed one.
use russh::ChannelMsg;
use veilway_connect::{SshConnection, SshForwardedKind};
use veilway_domain::SessionActivityPayload as Payload;
use veilway_persistence::session_recording::ActivityEmitter;

use super::{
    super::{observers::truncate_utf8_summary, operation_guard::Guard},
    Destination, Listener,
    access::Ticket,
};

/// Each exec owns its own stream. The guard associates restricted commands
/// with the operation. Transparent channels attach to their own activity.
#[derive(Clone, Copy)]
pub(super) enum Content<'a> {
    Restricted(&'a Guard),
    Transparent(&'a ActivityEmitter),
}

impl<'a> Content<'a> {
    pub(super) fn for_exec(
        emitter: &'a ActivityEmitter,
        ticket: Option<&'a Ticket>,
    ) -> Option<Self> {
        match ticket {
            Some(t) => t.guard.activity_limit().map(|_| Self::Restricted(&t.guard)),
            None => emitter.is_enabled().then_some(Self::Transparent(emitter)),
        }
    }

    async fn write(self, stream: &'static str, data: &[u8]) -> Result<(), &'static str> {
        if data.is_empty() {
            return Ok(());
        }
        match self {
            Self::Restricted(guard) => guard.record_content(stream, data).await,
            Self::Transparent(emitter) => emitter.record_content(stream, data).await,
        }
    }

    pub(super) async fn command(
        self,
        connection: &SshConnection,
        bytes: &[u8],
    ) -> Result<(), &'static str> {
        // Refused commands may exceed the execution limit. Redact across
        // chunk boundaries without copying the entire request.
        let mut filter = connection.output_filter();
        for chunk in bytes.chunks(8192) {
            self.write("command", &filter.filter(chunk)).await?;
        }
        self.write("command", &filter.finish()).await
    }

    pub(super) async fn output(self, stderr: bool, filtered: &[u8]) -> Result<(), &'static str> {
        self.write(if stderr { "stderr" } else { "stdout" }, filtered)
            .await
    }
}

#[derive(Clone, Copy)]
pub(super) struct Channel<'a> {
    pub(super) connection: &'a SshConnection,
    pub(super) id: u32,
    pub(super) pty: bool,
    pub(super) term: &'a str,
    pub(super) cols: u32,
    pub(super) rows: u32,
}

pub(super) fn summary(connection: &SshConnection, bytes: &[u8], limit: usize) -> (String, bool) {
    // Match credentials before truncating. A partial match at the cut is
    // held back by the filter. Never copy an entire invalid oversized exec.
    let mut filter = connection.output_filter();
    let mut safe = filter.filter(&bytes[..bytes.len().min(limit)]);
    if bytes.len() <= limit {
        safe.extend(filter.finish());
    }
    let (mut text, mut truncated) = truncate_utf8_summary(&safe, limit, bytes.len() > limit);
    // Lossy UTF-8 conversion may expand a malformed byte into three bytes.
    if text.len() > limit {
        text.truncate(text.floor_char_boundary(limit));
        truncated = true;
    }
    (text, truncated || std::str::from_utf8(&safe).is_err())
}

impl Channel<'_> {
    pub(super) fn request(
        self,
        message: &ChannelMsg,
        operation: &'static str,
        limit: usize,
    ) -> Payload {
        match message {
            ChannelMsg::Exec { command, .. } => {
                let (command, truncated) = summary(self.connection, command, limit);
                Payload::SshExec {
                    channel_id: self.id,
                    command,
                    truncated,
                    pty: self.pty,
                    exit_status: None,
                    exit_signal: None,
                    bytes_out: 0,
                    latency_ms: 0,
                }
            }
            ChannelMsg::RequestShell { .. } => Payload::SshShell {
                channel_id: self.id,
                recording_id: None,
                term: if self.term.is_empty() {
                    "xterm-256color".into()
                } else {
                    summary(self.connection, self.term.as_bytes(), limit.min(128)).0
                },
                cols: if self.cols == 0 { 80 } else { self.cols },
                rows: if self.rows == 0 { 24 } else { self.rows },
                exit_status: None,
                exit_signal: None,
                duration_ms: 0,
            },
            ChannelMsg::RequestSubsystem { name, .. } => Payload::SshSubsystem {
                channel_id: self.id,
                name: summary(self.connection, name.as_bytes(), limit.min(128)).0,
                outcome: None,
                exit_status: None,
                exit_signal: None,
                duration_ms: 0,
            },
            ChannelMsg::AgentForward { .. } => Forward::new("agent", "ssh-agent").payload(None),
            ChannelMsg::RequestX11 {
                x11_screen_number, ..
            } => Forward::new("x11", &format!("screen:{x11_screen_number}")).payload(None),
            ChannelMsg::RequestPty {
                col_width,
                row_height,
                ..
            } => self.event(operation, &format!("PTY {col_width}x{row_height}")),
            // Do not stringify messages. Environment values, X11 cookies,
            // stdin bytes and custom signal names are private.
            _ => self.event(operation, operation),
        }
    }

    pub(super) fn event(self, operation: &'static str, label: &str) -> Payload {
        Payload::ProtocolOperation {
            operation: operation.into(),
            summary: format!("channel #{} {label}", self.id),
            truncated: false,
        }
    }
}

/// Update the payload as fields become known. Cancellation will take this
/// same payload from the guard even if the relay never reaches finish().
pub(super) fn progress(
    payload: &mut Payload,
    recording: Option<uuid::Uuid>,
    status: Option<u32>,
    signal: Option<&str>,
) {
    if let Payload::SshShell { recording_id, .. } = payload {
        *recording_id = recording;
    }
    if let Payload::SshExec {
        exit_status,
        exit_signal,
        ..
    }
    | Payload::SshShell {
        exit_status,
        exit_signal,
        ..
    }
    | Payload::SshSubsystem {
        exit_status,
        exit_signal,
        ..
    } = payload
    {
        *exit_status = status;
        *exit_signal = signal.map(String::from);
    }
}

/// Retain the destination and direction, never the originator or auth data.
pub(super) struct Forward {
    direction: &'static str,
    destination: String,
}

impl Forward {
    pub(super) fn new(direction: &'static str, destination: &str) -> Self {
        let destination = &destination[..destination.floor_char_boundary(256)];
        Self {
            direction,
            destination: destination.into(),
        }
    }

    pub(super) fn tcp(direction: &'static str, address: &str, port: u32) -> Self {
        let address = &address[..address.floor_char_boundary(244)];
        Self {
            direction,
            destination: format!("{address}:{port}"),
        }
    }

    pub(super) fn direct(destination: &Destination) -> Self {
        match destination {
            Destination::Tcp { host, port, .. } => Self::tcp("local", host, *port),
            Destination::Streamlocal(path) => Self::new("streamlocal", path),
        }
    }

    pub(super) fn listener(listener: &Listener, listen: bool) -> Self {
        match listener {
            Listener::Tcp(addr, port) => {
                Self::tcp(if listen { "remote" } else { "cancel_remote" }, addr, *port)
            }
            Listener::Streamlocal(path) => Self::new(
                if listen {
                    "remote_streamlocal"
                } else {
                    "cancel_remote_streamlocal"
                },
                path,
            ),
        }
    }

    pub(super) fn reverse(kind: &SshForwardedKind) -> Self {
        match kind {
            SshForwardedKind::Tcp { address, port, .. } => Self::tcp("remote", address, *port),
            SshForwardedKind::Streamlocal(path) => Self::new("remote_streamlocal", path),
            SshForwardedKind::Agent => Self::new("agent", "ssh-agent"),
            SshForwardedKind::X11 { .. } => Self::new("x11", "forwarded_channel"),
        }
    }

    pub(super) fn payload(self, outcome: Option<&'static str>) -> Payload {
        Payload::SshForwarding {
            direction: self.direction.into(),
            destination: self.destination,
            outcome: outcome.map(String::from),
        }
    }
}
