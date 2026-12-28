//! Terminal notifications for existing native connections. Database checks
//! remain authoritative. This path never grants or renews access.
use crate::DatabaseStore;
use std::sync::Mutex;
use tokio::sync::oneshot;
use veilway_domain::{AgentId, ApplicationShareId, ConnectorId};

struct Listener {
    app: ConnectorId,
    device: AgentId,
    share: Option<ApplicationShareId>,
    signal: oneshot::Sender<&'static str>,
}

#[derive(Default)]
pub(crate) struct Revocations(Mutex<Vec<Listener>>);

impl Revocations {
    fn register(&self, listener: Listener) {
        let mut listeners = self.0.lock().unwrap_or_else(|err| err.into_inner());
        listeners.retain(|l| !l.signal.is_closed());
        listeners.push(listener);
    }

    // Remove senders under the lock, wake tasks outside it. A subsequent
    // re-enable cannot overwrite a pending terminal notification.
    fn close(&self, matches: impl Fn(&Listener) -> bool, reason: &'static str) {
        let closed: Vec<_> = self
            .0
            .lock()
            .unwrap_or_else(|err| err.into_inner())
            .extract_if(.., |l| matches(l) || l.signal.is_closed())
            .collect();
        for listener in closed {
            let _ = listener.signal.send(reason);
        }
    }

    pub(crate) fn disable(&self, app: ConnectorId) {
        self.close(|l| l.app == app, "application_disabled");
    }

    pub(crate) fn changed(&self, app: ConnectorId) {
        self.close(|l| l.app == app, "application_changed");
    }

    pub(crate) fn removed(&self, app: ConnectorId) {
        self.close(|l| l.app == app, "application_removed");
    }

    pub(crate) fn unshare(&self, share: ApplicationShareId) {
        self.close(|l| l.share == Some(share), "access_revoked");
    }

    pub(crate) fn revoke(&self, device: AgentId) {
        self.close(|l| l.device == device, "device_revoked");
    }
}

impl DatabaseStore {
    pub fn watch_native_revocation(
        &self,
        app: ConnectorId,
        device: AgentId,
        share: Option<ApplicationShareId>,
    ) -> oneshot::Receiver<&'static str> {
        let (signal, receiver) = oneshot::channel();
        self.revocations.register(Listener {
            app,
            device,
            share,
            signal,
        });
        receiver
    }
}
