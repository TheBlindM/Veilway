//! Revalidate active connections in the gateway that owns their transport.

use std::{collections::BTreeMap, time::Duration};

use axum::{
    extract::{Request, State},
    middleware::Next,
    response::Response,
};
use tokio::{
    sync::watch,
    time::{self, MissedTickBehavior},
};
use veilway_domain::{
    AgentJwtClaims, Application, ApplicationShareId, ConnectionSource, ErrorCode, Principal,
    SessionRequirement, SessionScope,
};

use crate::AppState;
#[cfg(feature = "experimental-approval")]
use std::sync::{
    Arc, OnceLock,
    atomic::{AtomicU64, Ordering},
};
#[cfg(feature = "experimental-approval")]
use veilway_persistence::group_guards::GroupGuardEntry;

#[cfg(feature = "experimental-approval")]
struct GuardSnapshot {
    // IDs and revisions are authoritative. Renaming a folder is not a policy change.
    revisions: Vec<(veilway_domain::ApplicationGroupId, u64)>,
    follows: Vec<veilway_approval::TemplateSource>,
    owner: veilway_approval::ApprovalPrincipal,
    family: &'static str,
    epoch: AtomicU64,
}

#[cfg(feature = "experimental-approval")]
impl GuardSnapshot {
    fn revisions(groups: &[GroupGuardEntry]) -> Vec<(veilway_domain::ApplicationGroupId, u64)> {
        groups
            .iter()
            .filter(|g| g.config.is_some())
            .map(|g| (g.group_id, g.revision))
            .collect()
    }

    async fn valid(&self, state: &AppState, app: &Application) -> bool {
        if !state.approval.is_enabled() {
            return false;
        }
        let Ok(groups) = state
            .store
            .application_guard_chain(app.workspace_id, app.id)
            .await
        else {
            return false;
        };
        if self.revisions != Self::revisions(&groups) {
            return false;
        }
        let epoch = state.approval.template_epoch();
        if !self.follows.is_empty() && epoch != self.epoch.load(Ordering::Acquire) {
            let Ok(store) = state.approval.store().await else {
                return false;
            };
            for source in &self.follows {
                let binding = veilway_approval::TemplateBinding {
                    template_id: source.template_id.clone(),
                    version: source.version,
                    follow_latest: true,
                };
                if !store
                    .resolve_template(&self.owner, &binding, self.family)
                    .await
                    .is_ok_and(|t| t.version == source.version)
                {
                    return false;
                }
            }
            self.epoch.store(epoch, Ordering::Release);
        }
        true
    }
}

const RECHECK_INTERVAL: Duration = Duration::from_secs(1);
const CHECK_TIMEOUT: Duration = Duration::from_secs(2);

#[derive(Clone)]
pub(crate) struct ConnectionGrant {
    pub principal: Principal,
    pub claims: AgentJwtClaims,
    pub expires_at: time::Instant,
}

fn is_read_only_post(route: Option<&str>) -> bool {
    matches!(
        route,
        Some(
            "/api/v1/workspaces/{slug}/applications/latencies"
                | "/api/v1/workspaces/{slug}/applications/ssh-host-key"
                | "/api/v1/workspaces/{slug}/applications/{id}/ssh-checks"
                | "/api/v1/workspaces/{slug}/credentials/{id}/totp-code"
                | "/api/v1/account/ssh-challenges/{id}/answer"
                | "/api/v1/account/ssh-challenges/{id}/confirm-totp"
                | "/api/v1/account/ssh-challenges/{id}/reject"
                | "/api/v1/device-enrollments/lookup"
                | "/api/v1/system-settings/experimental-approval/test-ai"
                | "/api/v1/experimental/approval/settings/test-ai"
                | "/api/v1/experimental/approval/pending/{id}/decide"
        )
    )
}

/// Publish changes after the management endpoint acknowledges a committed write.
pub(crate) async fn notify_control_commit(
    State(state): State<AppState>,
    request: Request,
    next: Next,
) -> Response {
    let route = request
        .extensions()
        .get::<axum::extract::MatchedPath>()
        .map(axum::extract::MatchedPath::as_str);
    let mutating = matches!(
        *request.method(),
        axum::http::Method::POST
            | axum::http::Method::PUT
            | axum::http::Method::PATCH
            | axum::http::Method::DELETE
    ) && !is_read_only_post(route);
    let response = next.run(request).await;
    if mutating && response.status().is_success() {
        state.store.notify_connection_change();
    }
    response
}

/// The authorization facts whose validity is required for an established flow.
pub(crate) struct ConnectionAccess<'a> {
    state: &'a AppState,
    grants: &'a watch::Receiver<ConnectionGrant>,
    app: &'a Application,
    share: Option<ApplicationShareId>,
    versions: &'a BTreeMap<String, String>,
    #[cfg(feature = "experimental-approval")]
    guard: Option<Arc<OnceLock<GuardSnapshot>>>,
}

impl<'a> ConnectionAccess<'a> {
    pub(crate) fn new(
        state: &'a AppState,
        grants: &'a watch::Receiver<ConnectionGrant>,
        app: &'a Application,
        source: &'a ConnectionSource,
        versions: &'a BTreeMap<String, String>,
    ) -> Self {
        let share = match source {
            ConnectionSource::Personal { .. } => None,
            ConnectionSource::Shared { share_id, .. } => Some(*share_id),
        };
        Self {
            state,
            grants,
            app,
            share,
            versions,
            #[cfg(feature = "experimental-approval")]
            guard: crate::experimental_approval::is_guarded_application(app)
                .then(|| Arc::new(OnceLock::new())),
        }
    }

    #[cfg(feature = "experimental-approval")]
    pub(crate) fn watch_guard(
        &self,
        groups: &[GroupGuardEntry],
        epoch: u64,
        session: &veilway_approval::GuardedSessionContext,
        family: &'static str,
    ) -> bool {
        let Some(guard) = &self.guard else {
            return false;
        };
        guard
            .set(GuardSnapshot {
                revisions: GuardSnapshot::revisions(groups),
                follows: session
                    .template_sources
                    .iter()
                    .filter(|s| s.follow_latest)
                    .cloned()
                    .collect(),
                owner: session.app_owner.clone(),
                family,
                epoch: AtomicU64::new(epoch),
            })
            .is_ok()
    }

    pub(crate) async fn invalidated(&self) -> Option<&'static str> {
        let grant = self.grants.borrow().clone();
        time::timeout(CHECK_TIMEOUT, self.recheck(&grant))
            .await
            .unwrap_or(Some("access_recheck_timeout"))
    }

    #[cfg(feature = "experimental-approval")]
    pub(crate) fn live_rechecker(&self) -> veilway_approval::LiveAccessRecheckFn {
        let state = self.state.clone();
        let grants = self.grants.clone();
        let app = self.app.clone();
        let share = self.share;
        let versions = self.versions.clone();
        let guard = self.guard.clone();
        std::sync::Arc::new(move || {
            let state = state.clone();
            let grants = grants.clone();
            let app = app.clone();
            let versions = versions.clone();
            let guard = guard.clone();
            Box::pin(async move {
                let grant = grants.borrow().clone();
                if time::Instant::now() >= grant.expires_at {
                    return Some("session_expired");
                }
                let access = ConnectionAccess {
                    state: &state,
                    grants: &grants,
                    app: &app,
                    share,
                    versions: &versions,
                    guard,
                };
                access.invalidated().await
            })
        })
    }

    fn application_change(&self, current: &Application) -> Option<&'static str> {
        if !current.policy.enabled {
            return Some("application_disabled");
        }
        (current.workspace_id != self.app.workspace_id
            || current.config_version != self.app.config_version
            || current.type_id != self.app.type_id
            || current.owner_user_id != self.app.owner_user_id
            || current.policy != self.app.policy)
            .then_some("application_changed")
    }

    async fn recheck(&self, grant: &ConnectionGrant) -> Option<&'static str> {
        let store = &self.state.store;
        // Admission loads the application and bindings in its own transaction;
        // only a denied recheck needs a separate lookup to classify why.
        let authorized = match store
            .authorize_native_connection(&grant.principal, self.app.id, self.share)
            .await
        {
            Ok(authorized) => authorized,
            Err(error) => {
                let reason = match store
                    .get_application(self.app.workspace_id, self.app.id)
                    .await
                {
                    Ok(Some(current)) => self.application_change(&current),
                    Ok(None) => Some("application_removed"),
                    Err(_) => Some("access_recheck_failed"),
                };
                return reason.or(Some(match error.code {
                    ErrorCode::InstallationExpired => "device_expired",
                    ErrorCode::InstallationRevoked => "device_revoked",
                    ErrorCode::CapabilityDenied => "access_revoked",
                    _ => "access_recheck_failed",
                }));
            }
        };
        let current = authorized.application;
        if let Some(reason) = self.application_change(&current) {
            return Some(reason);
        }
        #[cfg(feature = "experimental-approval")]
        if let Some(snapshot) = self.guard.as_ref().and_then(|g| g.get())
            && !snapshot.valid(self.state, &current).await
        {
            return Some("application_changed");
        }
        match store
            .revalidate_existing_session(
                &grant.claims,
                &SessionRequirement {
                    expected_audience: self.state.agent_auth.issuer_policy().audience(),
                    required_scope: SessionScope::McpAccess,
                },
            )
            .await
        {
            Ok(session) if session.principal.session_id == grant.principal.session_id => {}
            Err(error) if error.code == ErrorCode::SessionExpired => {
                return Some("session_expired");
            }
            Err(error) if error.code == ErrorCode::Internal => {
                return Some("access_recheck_failed");
            }
            _ => return Some("session_revoked"),
        }
        match store.application_credential_versions(&current).await {
            Ok(versions) if &versions == self.versions => None,
            Ok(_) => Some("credentials_changed"),
            Err(_) => Some("credentials_unavailable"),
        }
    }

    pub(crate) async fn wait_for_invalidation(
        &self,
        mut changes: watch::Receiver<()>,
    ) -> &'static str {
        let mut poll = time::interval(RECHECK_INTERVAL);
        poll.set_missed_tick_behavior(MissedTickBehavior::Skip);
        let mut grants = self.grants.clone();
        loop {
            let expires_at = grants.borrow_and_update().expires_at;
            let reason = tokio::select! {
                biased;
                Ok(()) = grants.changed() => continue,
                _ = time::sleep_until(expires_at) => return "session_expired",
                reason = async {
                    tokio::select! {
                        _ = poll.tick() => {}
                        result = changes.changed() => {
                            if result.is_err() { return Some("gateway_shutdown"); }
                        }
                    }
                    self.invalidated().await
                } => reason,
            };
            if let Some(reason) = reason {
                // If renewal raced this check, verify the replacement grant.
                if matches!(grants.has_changed(), Ok(true)) {
                    continue;
                }
                return reason;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::is_read_only_post;

    #[test]
    fn read_only_post_probes_do_not_broadcast_control_commits() {
        assert!(is_read_only_post(Some(
            "/api/v1/workspaces/{slug}/applications/latencies"
        )));
        assert!(is_read_only_post(Some(
            "/api/v1/workspaces/{slug}/applications/ssh-host-key"
        )));
        assert!(is_read_only_post(Some("/api/v1/device-enrollments/lookup")));
        assert!(!is_read_only_post(Some(
            "/api/v1/workspaces/{slug}/applications/{id}/check"
        )));
        assert!(!is_read_only_post(Some(
            "/api/v1/workspaces/{slug}/installations/{id}/revoke"
        )));
        assert!(!is_read_only_post(None));
    }
}
