use std::{
    collections::{HashMap, HashSet},
    sync::{Arc, Mutex, MutexGuard},
};

use russh::ChannelId;
use tokio::sync::{oneshot, watch};

#[derive(Clone)]
pub(crate) struct PeerClosures {
    state: Arc<Mutex<State>>,
    disconnected: watch::Sender<bool>,
}

impl Default for PeerClosures {
    fn default() -> Self {
        Self {
            state: Arc::default(),
            disconnected: watch::channel(false).0,
        }
    }
}

#[derive(Default)]
struct State {
    opening: usize,
    early_closes: HashSet<ChannelId>,
    waiters: HashMap<ChannelId, oneshot::Sender<()>>,
}

impl PeerClosures {
    fn state(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(|lock| lock.into_inner())
    }

    pub(crate) fn opening(&self) -> OpeningChannel {
        self.state().opening += 1;
        OpeningChannel(self.clone())
    }

    pub(crate) fn closed(&self, id: ChannelId) {
        let mut state = self.state();
        if let Some(waiter) = state.waiters.remove(&id) {
            let _ = waiter.send(());
        } else if state.opening != 0 {
            state.early_closes.insert(id);
        }
    }

    pub(crate) fn mark_disconnected(&self) {
        let mut state = self.state();
        self.disconnected.send_replace(true);
        state.waiters.clear();
    }

    pub(crate) async fn wait_for_disconnect(&self) {
        let _ = self
            .disconnected
            .subscribe()
            .wait_for(|disconnected| *disconnected)
            .await;
    }
}

pub(crate) struct OpeningChannel(PeerClosures);

impl OpeningChannel {
    pub(crate) fn track(self, id: ChannelId) -> SshPeerClose {
        let (sender, receiver) = oneshot::channel();
        {
            let mut state = self.0.state();
            if state.early_closes.remove(&id) {
                let _ = sender.send(());
            } else if !*self.0.disconnected.borrow() {
                state.waiters.insert(id, sender);
            }
        }
        SshPeerClose {
            registry: self.0.clone(),
            id,
            receiver,
        }
    }
}

impl Drop for OpeningChannel {
    fn drop(&mut self) {
        let mut state = self.0.state();
        state.opening -= 1;
        if state.opening == 0 {
            state.early_closes.clear();
        }
    }
}

/// Distinguishes an SSH channel close from a loss of the upstream transport.
pub struct SshPeerClose {
    registry: PeerClosures,
    id: ChannelId,
    receiver: oneshot::Receiver<()>,
}

impl SshPeerClose {
    /// Call once after the channel reader ends. russh drops the reader's sender
    /// before it notifies its handler about the peer's close.
    pub async fn received(&mut self) -> bool {
        (&mut self.receiver).await.is_ok()
    }
}

impl Drop for SshPeerClose {
    fn drop(&mut self) {
        self.registry.state().waiters.remove(&self.id);
    }
}
