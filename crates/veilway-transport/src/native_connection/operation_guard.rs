//! Serialize authorization and bounded upstream writes with revocation.
//! No raw command, parameter or result reaches the audit store.
use std::time::Duration;

use super::{ConnectionAccess, ConnectionBudget};
use crate::connection_lifecycle::CommandScope;
use std::sync::{
    Arc,
    atomic::{AtomicU64, Ordering},
};
use tokio::{
    sync::OwnedRwLockReadGuard,
    time::{Instant, timeout},
};
use uuid::Uuid;
use veilway_domain::{ActivityAudit, BackpressureMode, SessionActivityPayload, WorkspaceId};
use veilway_persistence::{operation_audit::Decision, session_recording::ActivityEmitter};

mod activity;
use activity::Capture;

const MAX_WAIT: Duration = Duration::from_millis(1500);

#[must_use]
pub(super) struct Permit {
    pub id: Uuid,
    // A rejected request cannot dispatch and must not hold up revocation
    // while its encrypted event is queued.
    _gate: Option<OwnedRwLockReadGuard<()>>,
}

#[derive(Clone)]
pub(super) struct Guard {
    pub(super) scope: Arc<CommandScope>,
    pub(super) reviews: Arc<crate::operation_reviews::Session>,
    pub(super) rules: Arc<veilway_domain::permission_template::Rules>,
    session: Uuid,
    workspace: WorkspaceId,
    budget: ConnectionBudget,
    fingerprint: Arc<str>,
    sequence: Arc<AtomicU64>,
    started: Instant,
    capture: Box<Capture>,
}

impl Guard {
    pub(super) async fn create(
        access: &ConnectionAccess<'_>,
        session: Uuid,
        workspace: WorkspaceId,
        budget: &ConnectionBudget,
        emitter: ActivityEmitter,
    ) -> Result<Self, &'static str> {
        let scope = Arc::new(access.command_scope());
        let fingerprint = scope
            .state
            .store
            .policy_fingerprint(&scope.app, &scope.versions)
            .await
            .map_err(|_| "policy_check_failed")?;
        let rules = scope
            .state
            .store
            .template_rules(&scope.app)
            .await
            .map_err(|_| "policy_check_failed")?;
        Ok(Self {
            rules: Arc::new(rules),
            scope,
            reviews: Arc::new(crate::operation_reviews::Session::new(session)),
            session,
            workspace,
            budget: budget.clone(),
            fingerprint: fingerprint.into(),
            sequence: Arc::new(AtomicU64::new(0)),
            started: Instant::now(),
            capture: Box::new(Capture::new(emitter)),
        })
    }

    /// Run after the protocol validator, before taking the dispatch barrier.
    /// An execution may require both SELECT and prepared statement permission.
    pub(super) async fn review_groups(
        &mut self,
        groups: &[&'static str],
        label: String,
    ) -> Result<Option<&'static str>, &'static str> {
        let Some(&first) = groups.first() else {
            return Ok(None);
        };
        if let Some(group) = groups.iter().find(|g| self.rules.denies(g)) {
            self.reviews.rejected();
            self.review_evidence(serde_json::json!({"group":group,"decision":"template_denied"}));
            return Ok(Some("TEMPLATE_DENIED"));
        }
        let required = groups.iter().find(|g| self.rules.reviews(g));
        if required.is_none() && !self.rules.ai {
            return Ok(None);
        }
        self.recheck().await?;
        let action = veilway_domain::controlled_shell::Action {
            group: required.copied().unwrap_or(first),
            command: label,
            approval: required.is_some(),
        };
        let v = self
            .reviews
            .review(&self.scope, &action, self.rules.ai)
            .await;
        self.review_evidence(v.evidence);
        Ok((!v.allowed).then_some(if v.reason == "ai_denied" {
            "AI_DENIED"
        } else {
            "REVIEW_DENIED"
        }))
    }

    pub fn fingerprint(&self) -> &str {
        &self.fingerprint
    }

    pub(super) fn activity_limit(&self) -> Option<usize> {
        self.capture.limit()
    }

    pub(super) async fn record_content(
        &self,
        stream: &'static str,
        bytes: &[u8],
    ) -> Result<(), &'static str> {
        self.capture.emitter.record_content(stream, bytes).await
    }

    pub(super) fn set_activity(&mut self, payload: SessionActivityPayload) {
        self.capture.set(payload);
    }

    pub(super) fn activity_mut(&mut self) -> Option<&mut SessionActivityPayload> {
        self.capture.payload_mut()
    }

    pub(super) fn review_evidence(&mut self, evidence: serde_json::Value) {
        self.capture.review = Some(evidence);
    }
    pub(super) async fn recheck(&self) -> Result<(), &'static str> {
        if let Some(reason) = self.scope.access().invalidated().await {
            return Err(reason);
        }
        if Instant::now() >= self.scope.grants.borrow().expires_at {
            return Err("session_expired");
        }
        Ok(())
    }

    pub(super) async fn begin(
        &mut self,
        operation: &'static str,
        statement_kind: Option<&'static str>,
        deny: Option<&'static str>,
    ) -> Result<Permit, &'static str> {
        self.begin_with_resource(operation, statement_kind, deny, None)
            .await
    }

    pub(super) async fn begin_with_resource(
        &mut self,
        operation: &'static str,
        statement_kind: Option<&'static str>,
        deny: Option<&'static str>,
        resource: Option<veilway_domain::denial::SqlResource>,
    ) -> Result<Permit, &'static str> {
        self.capture.before_dispatch().await?;
        self.started = Instant::now();
        let sequence = self.sequence.fetch_add(1, Ordering::Relaxed) + 1;
        let device = self.scope.grants.borrow().principal.agent_id;
        let gate = timeout(
            MAX_WAIT,
            self.scope.state.store.operation_barrier().read_owned(),
        )
        .await
        .map_err(|_| "access_recheck_timeout")?;
        let access = if self.budget.admit_command(device, self.scope.app.id) {
            self.recheck().await
        } else {
            Err("operation_rate_limit")
        };
        let decision = Decision {
            resource,
            review: self.capture.review.as_ref(),
            session: self.session,
            sequence,
            workspace: self.workspace,
            app: &self.scope.app,
            operation,
            statement_kind,
            fingerprint: &self.fingerprint,
            denial: access
                .err()
                .map(|why| {
                    if why == "operation_rate_limit" {
                        "QUERY_LIMIT"
                    } else {
                        "ACCESS_REVOKED"
                    }
                })
                .or(deny),
        };
        let denial = decision.denial;
        let id = timeout(MAX_WAIT, self.scope.state.store.record_operation(decision))
            .await
            .map_err(|_| "audit_write_timeout")?
            .map_err(|_| "audit_write_failed")?;
        self.capture
            .begin(id, operation, statement_kind, denial, self.started);
        if denial.is_some() {
            drop(gate);
            if access.is_err()
                && let Some(SessionActivityPayload::HttpRequest { status, .. }) =
                    self.activity_mut()
            {
                *status = Some(503);
            }
            self.capture
                .finish("not_sent", 0, 0, self.started.elapsed())
                .await?;
            access?;
            return Ok(Permit { id, _gate: None });
        }
        if Instant::now() >= self.scope.grants.borrow().expires_at {
            return Err("session_expired");
        }
        Ok(Permit {
            id,
            _gate: Some(gate),
        })
    }

    pub(super) async fn finish(
        &mut self,
        id: Uuid,
        outcome: &'static str,
        rows: u64,
        bytes: u64,
    ) -> Result<(), &'static str> {
        let elapsed = self.started.elapsed();
        timeout(
            MAX_WAIT,
            self.scope.state.store.complete_operation(
                id,
                outcome,
                rows,
                bytes,
                elapsed.as_millis() as u64,
            ),
        )
        .await
        .map_err(|_| "audit_write_timeout")?
        .map_err(|_| "audit_write_failed")?;
        if let Err(reason) = self.capture.finish(outcome, rows, bytes, elapsed).await {
            self.interrupted(id).await;
            return Err(reason);
        }
        if let Err(reason) = self.recheck().await {
            self.interrupted(id).await;
            return Err(reason);
        }
        Ok(())
    }

    pub(super) async fn interrupted(&self, id: Uuid) {
        if !matches!(
            timeout(MAX_WAIT, self.scope.state.store.operation_interrupted(id)).await,
            Ok(Ok(()))
        ) {
            tracing::warn!(operation=%id,"Could not record interrupted delivery");
        }
    }
}
