//! Post-commit terminal notifications for active native connections (ADR-0031).
//!
//! SQLite checks remain authoritative; this registry never grants or extends
//! access. Removing matched listeners under the lock before sending ensures a
//! subsequent re-enable cannot overwrite an already committed revocation.

use crate::DatabaseStore;
use std::sync::{
    Arc, Mutex,
    atomic::{AtomicU64, Ordering},
};
use tokio::sync::oneshot;
use veilway_domain::{
    AgentId, ApplicationShareId, AuthorizedConnection, ConnectionSource, ConnectorId, CredentialId,
    UserId, WorkspaceId,
};

struct AuthorizedFacts {
    user: UserId,
    owner_user: UserId,
    shared_workspace: Option<WorkspaceId>,
    credentials: Vec<CredentialId>,
}

struct Listener {
    token: u64,
    app: ConnectorId,
    device: AgentId,
    share: Option<ApplicationShareId>,
    facts: Option<AuthorizedFacts>,
    signal: oneshot::Sender<&'static str>,
}

pub trait EphemeralAuthCache: Send + Sync + 'static {
    fn evict_application(&self, app: ConnectorId);
    fn evict_credential(&self, credential: CredentialId);
    fn clear(&self);
}

#[derive(Default)]
pub(crate) struct Revocations {
    next_token: AtomicU64,
    listeners: Mutex<Vec<Listener>>,
    caches: Mutex<Vec<Arc<dyn EphemeralAuthCache>>>,
}

pub(crate) fn parse_local_credential_ref(reference: &str) -> Option<CredentialId> {
    reference
        .strip_prefix("cred_")
        .unwrap_or(reference)
        .parse::<CredentialId>()
        .ok()
}

/// Handle returned prior to connection admission so application, share, and
/// device commits during the WebSocket upgrade cannot be missed; once admission
/// resolves user, workspace, and credential bindings, `bind_authorized`
/// attaches them (and transport's post-upgrade recheck covers any user/member/
/// credential commit that completed before `bind_authorized`).
pub struct NativeRevocationWatch {
    registry: Arc<Revocations>,
    token: u64,
    receiver: oneshot::Receiver<&'static str>,
}

impl NativeRevocationWatch {
    /// Attach the resolved authorization facts to this listener if it has not
    /// already been fired by an earlier application/share/device commit.
    pub fn bind_authorized(&mut self, access: &AuthorizedConnection) {
        let shared_workspace = match &access.source {
            ConnectionSource::Personal { .. } => None,
            ConnectionSource::Shared { workspace_id, .. } => Some(*workspace_id),
        };
        let credentials: Vec<CredentialId> = access
            .application
            .credential_bindings
            .values()
            .filter_map(|reference| parse_local_credential_ref(reference))
            .collect();
        self.registry.enrich(
            self.token,
            AuthorizedFacts {
                user: access.user_id,
                owner_user: access.resource_owner_user_id,
                shared_workspace,
                credentials,
            },
        );
    }

    pub fn into_receiver(self) -> oneshot::Receiver<&'static str> {
        self.receiver
    }
}

impl Revocations {
    fn register(
        self: &Arc<Self>,
        app: ConnectorId,
        device: AgentId,
        share: Option<ApplicationShareId>,
    ) -> NativeRevocationWatch {
        let token = self.next_token.fetch_add(1, Ordering::Relaxed) + 1;
        let (signal, receiver) = oneshot::channel();
        let mut listeners = self
            .listeners
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        listeners.retain(|l| !l.signal.is_closed());
        listeners.push(Listener {
            token,
            app,
            device,
            share,
            facts: None,
            signal,
        });
        NativeRevocationWatch {
            registry: Arc::clone(self),
            token,
            receiver,
        }
    }

    fn enrich(&self, token: u64, facts: AuthorizedFacts) {
        let mut listeners = self
            .listeners
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if let Some(listener) = listeners.iter_mut().find(|l| l.token == token) {
            listener.facts = Some(facts);
        }
    }

    fn close(&self, matches: impl Fn(&Listener) -> bool, reason: &'static str) {
        let closed: Vec<_> = self
            .listeners
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .extract_if(.., |l| matches(l) || l.signal.is_closed())
            .collect();
        for listener in closed {
            let _ = listener.signal.send(reason);
        }
    }

    pub(crate) fn register_cache(&self, cache: Arc<dyn EphemeralAuthCache>) {
        let mut caches = self
            .caches
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        caches.push(cache);
    }

    fn notify_caches(&self, f: impl Fn(&dyn EphemeralAuthCache)) {
        let snapshot: Vec<Arc<dyn EphemeralAuthCache>> = self
            .caches
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .clone();
        for cache in snapshot {
            f(cache.as_ref());
        }
    }

    pub(crate) fn disable(&self, app: ConnectorId) {
        self.notify_caches(|c| c.evict_application(app));
        self.close(|l| l.app == app, "application_disabled");
    }

    pub(crate) fn changed(&self, app: ConnectorId) {
        self.notify_caches(|c| c.evict_application(app));
        self.close(|l| l.app == app, "application_changed");
    }

    pub(crate) fn removed(&self, app: ConnectorId) {
        self.notify_caches(|c| c.evict_application(app));
        self.close(|l| l.app == app, "application_removed");
    }

    pub(crate) fn unshare(&self, share: ApplicationShareId) {
        self.notify_caches(|c| c.clear());
        self.close(|l| l.share == Some(share), "access_revoked");
    }

    pub(crate) fn revoke_device(&self, device: AgentId) {
        self.notify_caches(|c| c.clear());
        self.close(|l| l.device == device, "device_revoked");
    }

    pub(crate) fn member_removed(&self, workspace: WorkspaceId, user: UserId) {
        self.notify_caches(|c| c.clear());
        self.close(
            |l| {
                l.facts
                    .as_ref()
                    .is_some_and(|f| f.shared_workspace == Some(workspace) && f.user == user)
            },
            "access_revoked",
        );
    }

    pub(crate) fn credential_deleted(&self, credential: CredentialId) {
        self.notify_caches(|c| c.evict_credential(credential));
    }

    pub(crate) fn credential_rotated(&self, credential: CredentialId) {
        self.notify_caches(|c| c.evict_credential(credential));
        self.close(
            |l| {
                l.facts
                    .as_ref()
                    .is_some_and(|f| f.credentials.contains(&credential))
            },
            "credentials_changed",
        );
    }

    pub(crate) fn credential_disabled(&self, credential: CredentialId) {
        self.notify_caches(|c| c.evict_credential(credential));
        self.close(
            |l| {
                l.facts
                    .as_ref()
                    .is_some_and(|f| f.credentials.contains(&credential))
            },
            "credentials_unavailable",
        );
    }

    pub(crate) fn user_deactivated(&self, user: UserId) {
        self.notify_caches(|c| c.clear());
        self.close(
            |l| l.facts.as_ref().is_some_and(|f| f.user == user),
            "device_revoked",
        );
    }

    pub(crate) fn user_deleted(&self, user: UserId) {
        self.notify_caches(|c| c.clear());
        self.close(
            |l| l.facts.as_ref().is_some_and(|f| f.user == user),
            "device_revoked",
        );
        self.close(
            |l| l.facts.as_ref().is_some_and(|f| f.owner_user == user),
            "application_changed",
        );
    }
}

impl DatabaseStore {
    pub fn watch_native_revocation(
        &self,
        app: ConnectorId,
        device: AgentId,
        share: Option<ApplicationShareId>,
    ) -> NativeRevocationWatch {
        self.revocations.register(app, device, share)
    }
}
