use tokio::sync::watch;
use veilway_domain::{DomainError, ErrorCode};

#[derive(Default)]
struct DrainState {
    requested: bool,
    tunnels: usize,
}

/// Coordinates HTTP shutdown with the WebSocket tasks owned by Axum upgrades.
#[derive(Clone, Default)]
pub struct GatewayShutdown(watch::Sender<DrainState>);

impl GatewayShutdown {
    pub fn begin(&self) {
        self.0.send_if_modified(|state| {
            let first = !state.requested;
            state.requested = true;
            first
        });
    }

    pub(crate) fn is_draining(&self) -> bool {
        self.0.borrow().requested
    }

    pub async fn requested(&self) {
        let _ = self.0.subscribe().wait_for(|state| state.requested).await;
    }

    pub async fn wait_for_tunnels(&self) {
        let _ = self
            .0
            .subscribe()
            .wait_for(|state| state.requested && state.tunnels == 0)
            .await;
    }

    pub(crate) fn track_tunnel(&self) -> Option<TrackedTunnel> {
        // Register before returning the upgrade response. A failed upgrade
        // drops the callback and its registration without starting a session.
        let mut registered = false;
        self.0.send_if_modified(|state| {
            if !state.requested {
                state.tunnels += 1;
                registered = true;
            }
            // Only shutdown and the last task's completion wake waiters.
            false
        });
        registered.then(|| TrackedTunnel(self.clone()))
    }
}

pub(crate) struct TrackedTunnel(GatewayShutdown);

impl Drop for TrackedTunnel {
    fn drop(&mut self) {
        self.0.0.send_if_modified(|state| {
            state.tunnels -= 1;
            state.requested && state.tunnels == 0
        });
    }
}

pub(crate) fn draining_error() -> DomainError {
    DomainError::new(ErrorCode::RetryLater, "Gateway is shutting down")
}

#[cfg(test)]
mod tests {
    use super::GatewayShutdown;

    #[tokio::test]
    async fn shutdown_waits_for_pending_upgrades_to_release_registration() {
        let shutdown = GatewayShutdown::default();
        let upgrade = shutdown.track_tunnel().unwrap();
        let other_upgrade = shutdown.track_tunnel().unwrap();

        shutdown.begin();
        shutdown.requested().await;
        assert!(shutdown.track_tunnel().is_none());

        let drained = shutdown.wait_for_tunnels();
        tokio::pin!(drained);
        assert!(futures_util::poll!(&mut drained).is_pending());
        drop(upgrade);
        assert!(futures_util::poll!(&mut drained).is_pending());
        drop(other_upgrade);
        assert!(futures_util::poll!(&mut drained).is_ready());
    }
}
