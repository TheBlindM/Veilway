use super::client_auth::ClientVerifier;
use std::{
    collections::HashMap,
    sync::{Arc, Mutex},
};
use veilway_connect::ConnectionPlan;
use veilway_domain::{AgentId, ApplicationShareId, ConnectorId};
use zeroize::Zeroizing;

type LocalKey = [u8; 8];

#[derive(Clone)]
pub(crate) struct CancelTarget {
    pub(super) backend_key: Zeroizing<[u8; 8]>,
    pub(super) plan: ConnectionPlan,
    pub(super) device: AgentId,
    pub(super) application: ConnectorId,
    pub(super) config_version: u64,
    pub(super) share: Option<ApplicationShareId>,
    pub(super) verifier: ClientVerifier,
    pub(super) ended: tokio::sync::watch::Sender<bool>,
}

#[derive(Clone, Default)]
pub(crate) struct CancelRegistry(Arc<Mutex<HashMap<LocalKey, CancelTarget>>>);

pub(super) struct CancelRegistration {
    registry: CancelRegistry,
    key: LocalKey,
    ended: tokio::sync::watch::Sender<bool>,
}

impl CancelRegistry {
    pub(super) fn register(&self, target: CancelTarget) -> CancelRegistration {
        let mut entries = self.0.lock().unwrap_or_else(|guard| guard.into_inner());
        let key = loop {
            let mut key = [0; 8];
            key.copy_from_slice(&uuid::Uuid::new_v4().as_bytes()[..8]);
            key[0] &= 0x7f;
            if !entries.contains_key(&key) {
                break key;
            }
        };
        let ended = target.ended.clone();
        entries.insert(key, target);
        CancelRegistration {
            registry: self.clone(),
            key,
            ended,
        }
    }

    pub(super) fn target(
        &self,
        key: LocalKey,
        device: AgentId,
        application: ConnectorId,
        config_version: u64,
        share: Option<ApplicationShareId>,
        verifier: &ClientVerifier,
    ) -> Option<CancelTarget> {
        self.0
            .lock()
            .unwrap_or_else(|guard| guard.into_inner())
            .get(&key)
            .filter(|entry| {
                entry.device == device
                    && entry.application == application
                    && entry.config_version == config_version
                    && entry.share == share
                    && &entry.verifier == verifier
            })
            .cloned()
    }
}

impl CancelRegistration {
    pub(super) fn key(&self) -> &[u8; 8] {
        &self.key
    }
}

impl Drop for CancelRegistration {
    fn drop(&mut self) {
        self.ended.send_replace(true);
        self.registry
            .0
            .lock()
            .unwrap_or_else(|guard| guard.into_inner())
            .remove(&self.key);
    }
}
