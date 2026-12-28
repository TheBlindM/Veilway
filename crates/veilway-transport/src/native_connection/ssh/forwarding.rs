use std::{
    collections::HashSet,
    future::Future,
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicUsize, Ordering::Relaxed},
    },
    time::Duration,
};

use russh::{
    Channel, ChannelId, ChannelMsg, ChannelOpenFailure, ChannelReadHalf, ChannelWriteHalf, client,
    server,
};
use tokio::sync::{Mutex, SemaphorePermit, mpsc, oneshot};
use veilway_connect::{SshConnection, SshForwardedChannel, SshForwardedKind};
use veilway_domain::Application;

use super::{CHANNEL_REPLY_TIMEOUT, MAX_SESSION_CHANNELS, access, activity::Forward};

#[derive(Clone, Copy, Default)]
pub(super) struct Policy {
    pub exec_only: bool,
    pub local_tcp: bool,
    pub remote_tcp: bool,
    pub streamlocal: bool,
    pub agent: bool,
    pub x11: bool,
    pub sftp: bool,
}

impl Policy {
    pub fn for_application(app: &Application) -> Self {
        if app.config["profile"] == "jumpserver" {
            return Self {
                exec_only: true,
                ..Self::default()
            };
        }
        Self {
            exec_only: false,
            local_tcp: app.config["allow_tcp_forwarding"] == true,
            remote_tcp: app.config["allow_remote_tcp_forwarding"] == true,
            streamlocal: app.config["allow_streamlocal_forwarding"] == true,
            agent: app.config["allow_agent_forwarding"] == true,
            x11: app.config["allow_x11_forwarding"] == true,
            sftp: app.config["allow_sftp"] == true,
        }
    }
}

pub(super) enum Destination {
    Tcp {
        host: String,
        port: u32,
        originator: String,
        originator_port: u32,
    },
    Streamlocal(String),
}

pub(super) struct DirectOpen {
    pub channel: Channel<server::Msg>,
    pub destination: Destination,
    pub reply: server::ChannelOpenHandle,
}

#[derive(Clone, PartialEq, Eq, Hash)]
pub(super) enum Listener {
    Tcp(String, u32),
    Streamlocal(String),
}

pub(super) struct ListenerRequest {
    pub listener: Listener,
    pub listen: bool,
    pub reply: oneshot::Sender<Option<Listener>>,
}

#[derive(Default)]
pub(super) struct Forwarding {
    listeners: Mutex<HashSet<Listener>>,
    grants: Arc<SessionGrants>,
}

#[derive(Default)]
struct SessionGrants {
    agent: AtomicBool,
    x11: AtomicUsize,
}

#[derive(Default)]
pub(super) struct SessionForwards {
    policy: Policy,
    grants: Arc<SessionGrants>,
    x11: bool,
}

impl SessionForwards {
    pub fn exec_only(&self) -> bool {
        self.policy.exec_only
    }

    pub fn agent_available(&self) -> bool {
        self.policy.agent
    }

    pub fn x11_available(&self) -> bool {
        self.policy.x11 && !self.x11
    }

    pub fn x11_policy_enabled(&self) -> bool {
        self.policy.x11
    }

    pub fn sftp_available(&self) -> bool {
        self.policy.sftp
    }

    pub fn enable_agent(&self) {
        // OpenSSH exposes the same forwarded agent to later session
        // channels on a multiplexed connection.
        self.grants.agent.store(true, Relaxed);
    }

    pub fn enable_x11(&mut self) {
        self.x11 = true;
        self.grants.x11.fetch_add(1, Relaxed);
    }
}

impl Drop for SessionForwards {
    fn drop(&mut self) {
        if self.x11 {
            self.grants.x11.fetch_sub(1, Relaxed);
        }
    }
}

impl Forwarding {
    pub fn session(&self, policy: Policy) -> SessionForwards {
        SessionForwards {
            policy,
            grants: self.grants.clone(),
            x11: false,
        }
    }

    pub async fn control(
        &self,
        connection: &SshConnection,
        mut requests: mpsc::Receiver<ListenerRequest>,
        rules: Option<&access::Rules>,
    ) -> &'static str {
        while let Some(request) = requests.recv().await {
            let ListenerRequest {
                listener,
                listen,
                reply,
            } = request;
            let mut listeners = self.listeners.lock().await;
            let exists = listeners.contains(&listener);
            if (listen && (exists || listeners.len() >= MAX_SESSION_CHANNELS))
                || (!listen && !exists)
            {
                if let Some(rules) = rules {
                    rules.refused(Forward::listener(&listener, listen), "listener_unavailable");
                }
                let _ = reply.send(None);
                continue;
            }
            // A callback may arrive just after the target replies. Hold the
            // registry through the reply so it sees the newly installed bind.
            let change = tokio::time::timeout(
                CHANNEL_REPLY_TIMEOUT,
                access::open_forward(
                    rules,
                    Forward::listener(&listener, listen),
                    change_listener(connection, listener, listen),
                ),
            )
            .await;
            match change {
                Ok(Ok(listener)) => {
                    if listen {
                        listeners.insert(listener.clone());
                    } else {
                        listeners.remove(&listener);
                    }
                    let _ = reply.send(Some(listener));
                }
                Ok(Err(russh::Error::RequestDenied)) => {
                    let _ = reply.send(None);
                }
                // An indeterminate operation cannot leave an untracked
                // listener active. Disconnecting the target releases it.
                Ok(Err(_)) => return "upstream_transport_error",
                Err(_) => return "ssh_forward_request_timeout",
            }
        }
        "client_closed"
    }

    async fn permits(&self, kind: &SshForwardedKind) -> bool {
        match kind {
            SshForwardedKind::Tcp { address, port, .. } => self
                .listeners
                .lock()
                .await
                .contains(&Listener::Tcp(address.clone(), *port)),
            SshForwardedKind::Streamlocal(path) => self
                .listeners
                .lock()
                .await
                .contains(&Listener::Streamlocal(path.clone())),
            SshForwardedKind::Agent => self.grants.agent.load(Relaxed),
            SshForwardedKind::X11 { .. } => self.grants.x11.load(Relaxed) > 0,
        }
    }

    pub async fn serve_reverse(
        &self,
        frontend: &server::Handle,
        open: SshForwardedChannel,
        _permit: SemaphorePermit<'_>,
        rules: Option<&access::Rules>,
    ) {
        let detail = Forward::reverse(&open.kind);
        if !self.permits(&open.kind).await {
            if let Some(rules) = rules {
                rules.refused(detail, "forwarding_disabled");
            }
            return;
        }
        let channel = async {
            match open.kind {
                SshForwardedKind::Tcp {
                    address,
                    port,
                    originator,
                    originator_port,
                } => {
                    frontend
                        .channel_open_forwarded_tcpip(address, port, originator, originator_port)
                        .await
                }
                SshForwardedKind::Streamlocal(path) => {
                    frontend.channel_open_forwarded_streamlocal(path).await
                }
                SshForwardedKind::Agent => frontend.channel_open_agent().await,
                SshForwardedKind::X11 {
                    originator,
                    originator_port,
                } => frontend.channel_open_x11(originator, originator_port).await,
            }
        };
        if let Some(downstream) =
            confirm(access::open_forward(rules, detail, channel), open.reply).await
        {
            relay_stream(downstream, open.channel).await;
        }
    }
}

async fn change_listener(
    connection: &SshConnection,
    mut listener: Listener,
    listen: bool,
) -> Result<Listener, russh::Error> {
    match (&mut listener, listen) {
        (Listener::Tcp(address, port), true) => {
            let allocated = connection.listen_tcp(address.as_str(), *port).await?;
            if *port == 0 {
                if !(1..=65535).contains(&allocated) {
                    return Err(russh::Error::Disconnect);
                }
                *port = allocated;
            }
        }
        (Listener::Tcp(address, port), false) => {
            connection
                .cancel_tcp_listener(address.as_str(), *port)
                .await?;
        }
        (Listener::Streamlocal(path), true) => connection.listen_streamlocal(path.as_str()).await?,
        (Listener::Streamlocal(path), false) => {
            connection
                .cancel_streamlocal_listener(path.as_str())
                .await?
        }
    }
    Ok(listener)
}

pub(super) async fn serve_direct(
    connection: &SshConnection,
    open: DirectOpen,
    _permit: SemaphorePermit<'_>,
    rules: Option<&access::Rules>,
) {
    let detail = Forward::direct(&open.destination);
    let channel = async {
        match open.destination {
            Destination::Tcp {
                host,
                port,
                originator,
                originator_port,
            } => {
                connection
                    .open_direct_tcpip(host, port, originator, originator_port)
                    .await
            }
            Destination::Streamlocal(path) => connection.open_direct_streamlocal(path).await,
        }
    };
    if let Some(upstream) = confirm(access::open_forward(rules, detail, channel), open.reply).await
    {
        relay_stream(open.channel, upstream).await;
    }
}

async fn confirm<T, M>(
    channel: impl Future<Output = Result<Channel<T>, russh::Error>>,
    reply: russh::ChannelOpenHandleInner<M>,
) -> Option<Channel<T>>
where
    T: From<(ChannelId, ChannelMsg)> + Send + Sync + 'static,
    M: Send,
{
    tokio::pin!(channel);
    match tokio::time::timeout(CHANNEL_REPLY_TIMEOUT, &mut channel).await {
        Ok(Ok(channel)) => {
            reply.accept().await;
            Some(channel)
        }
        Ok(Err(russh::Error::ChannelOpenFailure(reason))) => {
            reply.reject(reason).await;
            None
        }
        Ok(Err(_)) => {
            reply.reject(ChannelOpenFailure::ConnectFailed).await;
            None
        }
        Err(_) => {
            reply.reject(ChannelOpenFailure::ConnectFailed).await;
            // Retain the sent request until a possible late confirmation
            // can be closed. It continues to count against the open limit.
            if let Ok(channel) = channel.await {
                let _ = channel.close().await;
            }
            None
        }
    }
}

async fn relay_stream(downstream: Channel<server::Msg>, upstream: Channel<client::Msg>) {
    let (mut downstream_rx, downstream_tx) = downstream.split();
    let (mut upstream_rx, upstream_tx) = upstream.split();
    let mut upstream_tx = ForwardWriter(Some(upstream_tx));
    tokio::select! {
        _ = relay_half(&mut downstream_rx, upstream_tx.0.as_ref().expect("active forward")) => {}
        _ = relay_half(&mut upstream_rx, &downstream_tx) => {}
    }
    let _ = downstream_tx.close().await;
    if let Some(writer) = upstream_tx.0.as_ref()
        && writer.close().await.is_ok()
    {
        upstream_tx.0 = None;
    }
}

struct ForwardWriter(Option<ChannelWriteHalf<client::Msg>>);

impl Drop for ForwardWriter {
    fn drop(&mut self) {
        if let Some(writer) = self.0.take() {
            tokio::spawn(async move {
                let _ = tokio::time::timeout(Duration::from_secs(1), writer.close()).await;
            });
        }
    }
}

async fn relay_half<T: From<(ChannelId, ChannelMsg)> + Send + Sync + 'static>(
    reader: &mut ChannelReadHalf,
    writer: &ChannelWriteHalf<T>,
) -> Result<(), russh::Error> {
    while let Some(message) = reader.wait().await {
        match message {
            ChannelMsg::Data { data } => writer.data(&data[..]).await?,
            ChannelMsg::Eof => writer.eof().await?,
            ChannelMsg::Close => break,
            _ => {}
        }
    }
    Ok(())
}
