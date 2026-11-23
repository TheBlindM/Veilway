use russh::{Channel, client};
use tokio::sync::mpsc;

pub enum SshForwardedKind {
    Tcp {
        address: String,
        port: u32,
        originator: String,
        originator_port: u32,
    },
    Streamlocal(String),
    Agent,
    X11 {
        originator: String,
        originator_port: u32,
    },
}

pub struct SshForwardedChannel {
    pub kind: SshForwardedKind,
    pub channel: Channel<client::Msg>,
    pub reply: client::ChannelOpenHandle,
}

pub(crate) type ForwardedChannels = std::sync::OnceLock<mpsc::Sender<SshForwardedChannel>>;
