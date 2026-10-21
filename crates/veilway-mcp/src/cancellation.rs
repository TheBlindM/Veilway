//! Session-scoped, bounded bookkeeping for in-flight business invocations.
use serde_json::Value;
use std::{collections::HashMap, sync::Mutex};
use tokio::sync::watch;
use veilway_domain::{Principal, SessionId, WorkspaceId};

type Key = (WorkspaceId, SessionId, Option<uuid::Uuid>, String);

#[derive(Default)]
pub(crate) struct Invocations {
    entries: Mutex<HashMap<Key, watch::Sender<bool>>>,
}

fn request_key(
    principal: &Principal,
    id: &Value,
    protocol_session: Option<uuid::Uuid>,
) -> Option<Key> {
    match id {
        Value::String(s) if s.len() <= 256 => {}
        Value::Number(n) if n.is_i64() || n.is_u64() => {}
        _ => return None,
    }
    // JSON encoding retains the distinction between numeric 1 and string "1".
    Some((
        principal.workspace_id,
        principal.session_id,
        protocol_session,
        id.to_string(),
    ))
}

impl Invocations {
    pub fn register(
        &self,
        principal: &Principal,
        id: &Value,
        protocol_session: Option<uuid::Uuid>,
    ) -> Result<Invocation<'_>, &'static str> {
        let key = request_key(principal, id, protocol_session)
            .ok_or("request id must be an integer or a string of at most 256 bytes")?;
        let mut entries = self.entries.lock().unwrap_or_else(|e| e.into_inner());
        if entries.contains_key(&key) {
            return Err("request id is already in progress in this session");
        }
        if entries.len() >= 4096
            || entries
                .keys()
                .filter(|k| k.0 == key.0 && k.1 == key.1)
                .count()
                >= 128
        {
            return Err("too many in-flight requests");
        }
        let (sender, receiver) = watch::channel(false);
        entries.insert(key.clone(), sender);
        Ok(Invocation {
            registry: self,
            key,
            receiver,
        })
    }

    pub fn cancel(
        &self,
        principal: &Principal,
        params: &Value,
        protocol_session: Option<uuid::Uuid>,
    ) {
        // Reasons are untrusted text and are deliberately neither echoed nor logged.
        if params
            .get("reason")
            .is_some_and(|reason| !reason.is_string())
        {
            return;
        }
        let Some(key) = params
            .get("requestId")
            .and_then(|id| request_key(principal, id, protocol_session))
        else {
            return;
        };
        let entries = self.entries.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(sender) = entries.get(&key) {
            sender.send_replace(true);
        }
    }
}

pub(crate) struct Invocation<'a> {
    registry: &'a Invocations,
    key: Key,
    receiver: watch::Receiver<bool>,
}

impl Invocation<'_> {
    pub async fn cancelled(&mut self) {
        let _ = self.receiver.wait_for(|cancelled| *cancelled).await;
    }
}

impl Drop for Invocation<'_> {
    fn drop(&mut self) {
        self.registry
            .entries
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove(&self.key);
    }
}
