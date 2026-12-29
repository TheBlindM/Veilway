//! Bounded in-memory 60s online approval queue (`<= 256` global, `<= 8` per session),
//! anti-self-approval authorization (`local` & `oidc`), 10-minute controlled SSH reuse,
//! and `LiveFeedHub` SSE notifications (`ADR-0034`).

use std::{
    collections::HashMap,
    sync::{Arc, Mutex},
    time::Duration,
};

use serde::{Deserialize, Serialize};
use time::OffsetDateTime;
use tokio::{
    sync::oneshot,
    time::{Instant, timeout_at},
};
use uuid::Uuid;
use veilway_domain::{ConnectorId, DomainError, WorkspaceId};
use veilway_persistence::live_feed::{LiveFeedHub, LiveFeedItem, LiveFeedSourceKind, LiveFeedTone};

use crate::policy::ApprovalPrincipal;

pub const MAX_GLOBAL_PENDING: usize = 256;
pub const MAX_SESSION_PENDING: usize = 8;
pub const MAX_SESSION_REUSE_GRANTS: usize = 128;
pub const APPROVAL_TIMEOUT: Duration = Duration::from_secs(60);
pub const REUSE_DURATION: Duration = Duration::from_secs(600);

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ApprovalDecisionChoice {
    #[serde(alias = "once")]
    AllowOnce,
    #[serde(rename = "allow_10m", alias = "allow10m", alias = "ten_minutes")]
    Allow10m,
    #[serde(alias = "reject")]
    Deny,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ConnectionScopeKind {
    Personal,
    Shared { shared_workspace_id: WorkspaceId },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PendingApprovalView {
    pub id: Uuid,
    pub session_id: Uuid,
    pub workspace_id: WorkspaceId,
    pub application_id: ConnectorId,
    pub application_name: String,
    pub protocol: String,
    pub operation_group: String,
    pub summary: String,
    pub ai_risk: String,
    pub reusable: bool,
    pub initiator_subject: String,
    pub device_id: String,
    pub is_shared_space: bool,
    pub expires_at: i64,
}

struct PendingEntry {
    view: PendingApprovalView,
    app_owner: ApprovalPrincipal,
    initiator: ApprovalPrincipal,
    scope_kind: ConnectionScopeKind,
    notify_workspaces: Vec<WorkspaceId>,
    until: Instant,
    tx: oneshot::Sender<(ApprovalDecisionChoice, ApprovalPrincipal)>,
}

/// Evaluate whether `approver` is authorized to approve `entry`.
///
/// Rules (`ADR-0034`):
/// - Personal connection: ONLY `app_owner` `(issuer, subject)` may approve.
/// - Shared-space connection: ONLY `app_owner` OR a live `WorkspaceRole::Owner` of that
///   shared space (`is_shared_space_owner == true`) may approve.
///   Self-approval by a shared-space `member` or `editor` (who is neither `app_owner`
///   nor `owner` of that shared space) is strictly rejected!
pub fn is_authorized_approver(
    app_owner: &ApprovalPrincipal,
    initiator: &ApprovalPrincipal,
    scope_kind: &ConnectionScopeKind,
    approver: &ApprovalPrincipal,
    is_shared_space_owner: bool,
) -> Result<(), DomainError> {
    match scope_kind {
        ConnectionScopeKind::Personal => {
            if approver == app_owner {
                Ok(())
            } else {
                Err(DomainError::capability_denied(
                    "Only the application owner may approve operations on a personal connection",
                ))
            }
        }
        ConnectionScopeKind::Shared { .. } => {
            if approver == app_owner || is_shared_space_owner {
                Ok(())
            } else if approver == initiator {
                Err(DomainError::capability_denied(
                    "Shared-space members cannot self-approve guarded operations; approval requires the application owner or shared space owner",
                ))
            } else {
                Err(DomainError::capability_denied(
                    "Only the application owner or an owner of the shared space may approve this operation",
                ))
            }
        }
    }
}

pub struct SessionApprovalTracker {
    pub session_id: Uuid,
    grants: Mutex<HashMap<String, (Instant, Uuid, ApprovalPrincipal)>>,
    counts: Mutex<[u32; 2]>, // [allowed, denied]
}

impl SessionApprovalTracker {
    pub fn new(session_id: Uuid) -> Self {
        Self {
            session_id,
            grants: Mutex::new(HashMap::new()),
            counts: Mutex::new([0, 0]),
        }
    }

    pub fn snapshot_counts(&self) -> [u32; 2] {
        *self.counts.lock().unwrap_or_else(|e| e.into_inner())
    }

    pub fn record_allowed(&self) {
        let mut c = self.counts.lock().unwrap_or_else(|e| e.into_inner());
        c[0] = c[0].saturating_add(1);
    }

    pub fn record_denied(&self) {
        let mut c = self.counts.lock().unwrap_or_else(|e| e.into_inner());
        c[1] = c[1].saturating_add(1);
    }

    pub fn check_reusable_grant(&self, key: &str) -> Option<(Uuid, ApprovalPrincipal)> {
        let mut grants = self.grants.lock().unwrap_or_else(|e| e.into_inner());
        let now = Instant::now();
        grants.retain(|_, (until, _, _)| *until > now);
        grants
            .get(key)
            .map(|(_, id, reviewer)| (*id, reviewer.clone()))
    }

    pub fn store_reusable_grant(
        &self,
        key: String,
        approval_id: Uuid,
        reviewer: ApprovalPrincipal,
    ) -> bool {
        let mut grants = self.grants.lock().unwrap_or_else(|e| e.into_inner());
        let now = Instant::now();
        grants.retain(|_, (until, _, _)| *until > now);
        if grants.len() >= MAX_SESSION_REUSE_GRANTS {
            return false;
        }
        grants.insert(key, (now + REUSE_DURATION, approval_id, reviewer));
        true
    }
}

pub struct EnqueueApprovalRequest {
    pub session_id: Uuid,
    pub workspace_id: WorkspaceId,
    pub owner_workspace_id: WorkspaceId,
    pub application_id: ConnectorId,
    pub application_name: String,
    pub protocol: String,
    pub operation_group: String,
    pub summary: String,
    pub ai_risk: String,
    pub reusable: bool,
    pub app_owner: ApprovalPrincipal,
    pub initiator: ApprovalPrincipal,
    pub device_id: String,
    pub scope_kind: ConnectionScopeKind,
}

#[derive(Debug, Clone)]
pub struct ResolvedApproval {
    pub id: Uuid,
    pub allowed: bool,
    pub reason: &'static str,
    pub reviewer: Option<ApprovalPrincipal>,
}

pub struct ApprovalQueue {
    entries: Mutex<HashMap<Uuid, PendingEntry>>,
    live_feed: Option<Arc<LiveFeedHub>>,
}

struct PendingGuard<'a> {
    queue: &'a ApprovalQueue,
    id: Uuid,
}

impl Drop for PendingGuard<'_> {
    fn drop(&mut self) {
        let mut map = self.queue.entries.lock().unwrap_or_else(|e| e.into_inner());
        map.remove(&self.id);
    }
}

impl Default for ApprovalQueue {
    fn default() -> Self {
        Self::new(None)
    }
}

impl ApprovalQueue {
    pub fn new(live_feed: Option<Arc<LiveFeedHub>>) -> Self {
        Self {
            entries: Mutex::new(HashMap::new()),
            live_feed,
        }
    }

    pub async fn wait_for_approval(&self, req: EnqueueApprovalRequest) -> ResolvedApproval {
        let id = Uuid::new_v4();
        let now_inst = Instant::now();
        let until = now_inst + APPROVAL_TIMEOUT;
        let expires_at = OffsetDateTime::now_utc().unix_timestamp() + 60;
        let (tx, rx) = oneshot::channel();

        let mut notify_workspaces = vec![req.workspace_id];
        if req.owner_workspace_id != req.workspace_id {
            notify_workspaces.push(req.owner_workspace_id);
        }

        let view = PendingApprovalView {
            id,
            session_id: req.session_id,
            workspace_id: req.workspace_id,
            application_id: req.application_id,
            application_name: req.application_name.clone(),
            protocol: req.protocol.clone(),
            operation_group: req.operation_group.clone(),
            summary: req.summary.clone(),
            ai_risk: req.ai_risk.clone(),
            reusable: req.reusable,
            initiator_subject: req.initiator.subject.clone(),
            device_id: req.device_id.clone(),
            is_shared_space: matches!(req.scope_kind, ConnectionScopeKind::Shared { .. }),
            expires_at,
        };

        {
            let mut map = self.entries.lock().unwrap_or_else(|e| e.into_inner());
            map.retain(|_, entry| entry.until > now_inst);
            let session_count = map
                .values()
                .filter(|e| e.view.session_id == req.session_id)
                .count();
            if map.len() >= MAX_GLOBAL_PENDING || session_count >= MAX_SESSION_PENDING {
                return ResolvedApproval {
                    id,
                    allowed: false,
                    reason: "review_busy",
                    reviewer: None,
                };
            }
            map.insert(
                id,
                PendingEntry {
                    view: view.clone(),
                    app_owner: req.app_owner,
                    initiator: req.initiator,
                    scope_kind: req.scope_kind,
                    notify_workspaces: notify_workspaces.clone(),
                    until,
                    tx,
                },
            );
        }

        self.publish_feed_notification(
            &notify_workspaces,
            &view,
            "experimental_approval_pending",
            LiveFeedTone::Blocked,
            "approval pending",
        );

        let _cleanup = PendingGuard { queue: self, id };
        let Ok(Ok((choice, reviewer))) = timeout_at(until, rx).await else {
            return ResolvedApproval {
                id,
                allowed: false,
                reason: "review_timeout",
                reviewer: None,
            };
        };

        let (allowed, reason) = match choice {
            ApprovalDecisionChoice::AllowOnce => (true, "approved_once"),
            ApprovalDecisionChoice::Allow10m => (true, "approved_10m"),
            ApprovalDecisionChoice::Deny => (false, "review_rejected"),
        };
        ResolvedApproval {
            id,
            allowed,
            reason,
            reviewer: Some(reviewer),
        }
    }

    /// List pending approvals that `approver` is authorized to review.
    /// `shared_spaces_owned` contains all `WorkspaceId`s where `approver` holds `WorkspaceRole::Owner`.
    pub fn list_for_approver(
        &self,
        approver: &ApprovalPrincipal,
        shared_spaces_owned: &[WorkspaceId],
    ) -> Vec<PendingApprovalView> {
        let mut map = self.entries.lock().unwrap_or_else(|e| e.into_inner());
        let now = Instant::now();
        map.retain(|_, entry| entry.until > now);
        let mut items: Vec<PendingApprovalView> = map
            .values()
            .filter(|entry| {
                let is_space_owner = match &entry.scope_kind {
                    ConnectionScopeKind::Personal => false,
                    ConnectionScopeKind::Shared {
                        shared_workspace_id,
                    } => shared_spaces_owned.contains(shared_workspace_id),
                };
                is_authorized_approver(
                    &entry.app_owner,
                    &entry.initiator,
                    &entry.scope_kind,
                    approver,
                    is_space_owner,
                )
                .is_ok()
            })
            .map(|entry| entry.view.clone())
            .collect();
        items.sort_by_key(|v| v.expires_at);
        items
    }

    pub fn inspect_scope(&self, id: Uuid) -> Option<ConnectionScopeKind> {
        let map = self.entries.lock().unwrap_or_else(|e| e.into_inner());
        let now = Instant::now();
        map.get(&id)
            .filter(|e| e.until > now)
            .map(|e| e.scope_kind.clone())
    }

    pub fn decide(
        &self,
        id: Uuid,
        approver: &ApprovalPrincipal,
        is_shared_space_owner: bool,
        choice: ApprovalDecisionChoice,
    ) -> Result<PendingApprovalView, DomainError> {
        let mut map = self.entries.lock().unwrap_or_else(|e| e.into_inner());
        let now = Instant::now();
        map.retain(|_, entry| entry.until > now);
        let Some(entry) = map.get(&id) else {
            return Err(DomainError::not_found(
                "Approval request is no longer pending or has expired",
            ));
        };
        is_authorized_approver(
            &entry.app_owner,
            &entry.initiator,
            &entry.scope_kind,
            approver,
            is_shared_space_owner,
        )?;
        if choice == ApprovalDecisionChoice::Allow10m && !entry.view.reusable {
            return Err(DomainError::validation(
                "10-minute approval reuse is only available for controlled SSH commands",
            ));
        }
        let removed = map.remove(&id).ok_or_else(|| {
            DomainError::not_found("Approval request is no longer pending or has expired")
        })?;
        let view = removed.view.clone();
        let notify_ws = removed.notify_workspaces.clone();
        removed
            .tx
            .send((choice, approver.clone()))
            .map_err(|_| DomainError::conflict("Waiting connection closed before decision"))?;
        let (tone, badge) = match choice {
            ApprovalDecisionChoice::AllowOnce => (LiveFeedTone::Ok, "approved"),
            ApprovalDecisionChoice::Allow10m => (LiveFeedTone::Ok, "approved 10m"),
            ApprovalDecisionChoice::Deny => (LiveFeedTone::Blocked, "denied"),
        };
        self.publish_feed_notification(
            &notify_ws,
            &view,
            "experimental_approval_resolved",
            tone,
            badge,
        );
        Ok(view)
    }

    fn publish_feed_notification(
        &self,
        workspaces: &[WorkspaceId],
        view: &PendingApprovalView,
        operation_kind: &str,
        tone: LiveFeedTone,
        badge_label: &str,
    ) {
        let Some(hub) = &self.live_feed else {
            return;
        };
        let now_ms = (OffsetDateTime::now_utc().unix_timestamp_nanos() / 1_000_000) as i64;
        for ws_id in workspaces {
            hub.publish(LiveFeedItem {
                id: format!("approval-{}-{}", view.id, operation_kind),
                workspace_id: *ws_id,
                workspace_slug: None,
                source_kind: LiveFeedSourceKind::AuditEvent,
                occurred_at_ms: now_ms,
                protocol: view.protocol.clone(),
                operation_kind: operation_kind.into(),
                summary: format!(
                    "{} · {} ({})",
                    view.application_name, view.operation_group, view.summary
                ),
                truncated: false,
                tone,
                badge_label: badge_label.into(),
                latency_ms: None,
                bytes_total: None,
                device_id: Some(view.device_id.clone()),
                device_label: None,
                client_type: None,
                user_id: Some(view.initiator_subject.clone()),
                user_name: None,
                application_id: Some(view.application_id.to_string()),
                application_name: Some(view.application_name.clone()),
                session_id: Some(view.session_id),
                activity_seq: None,
                recording_id: None,
                audit_event_id: Some(view.id.to_string()),
            });
        }
    }
}
