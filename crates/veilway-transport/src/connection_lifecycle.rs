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

const RECHECK_INTERVAL: Duration = Duration::from_secs(1);
const CHECK_TIMEOUT: Duration = Duration::from_secs(2);

/// Publish changes after the management endpoint acknowledges a committed write.
pub(crate) async fn notify_control_commit(
    State(state): State<AppState>,
    request: Request,
    next: Next,
) -> Response {
    let mutating = matches!(
        *request.method(),
        axum::http::Method::POST
            | axum::http::Method::PUT
            | axum::http::Method::PATCH
            | axum::http::Method::DELETE
    );
    let response = next.run(request).await;
    if mutating && response.status().is_success() {
        state.store.notify_connection_change();
    }
    response
}

/// The authorization facts whose validity is required for an established flow.
pub(crate) struct ConnectionAccess<'a> {
    state: &'a AppState,
    principal: &'a Principal,
    claims: &'a AgentJwtClaims,
    app: &'a Application,
    share: Option<ApplicationShareId>,
    versions: &'a BTreeMap<String, String>,
}

impl<'a> ConnectionAccess<'a> {
    pub(crate) fn new(
        state: &'a AppState,
        principal: &'a Principal,
        claims: &'a AgentJwtClaims,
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
            principal,
            claims,
            app,
            share,
            versions,
        }
    }

    pub(crate) async fn invalidated(&self) -> Option<&'static str> {
        time::timeout(CHECK_TIMEOUT, self.recheck())
            .await
            .unwrap_or(Some("access_recheck_timeout"))
    }

    async fn recheck(&self) -> Option<&'static str> {
        let store = &self.state.store;
        let current = match store
            .get_application(self.app.workspace_id, self.app.id)
            .await
        {
            Ok(Some(current)) => current,
            Ok(None) => return Some("application_removed"),
            Err(_) => return Some("access_recheck_failed"),
        };
        if !current.policy.enabled {
            return Some("application_disabled");
        }
        if current.config_version != self.app.config_version
            || current.type_id != self.app.type_id
            || current.owner_user_id != self.app.owner_user_id
            || current.policy != self.app.policy
        {
            return Some("application_changed");
        }
        match store
            .authorize_native_connection(self.principal, self.app.id, self.share)
            .await
        {
            Ok(authorized) if authorized.application.config_version == self.app.config_version => {}
            Ok(_) => return Some("application_changed"),
            Err(error) => {
                return Some(match error.code {
                    ErrorCode::InstallationExpired => "device_expired",
                    ErrorCode::InstallationRevoked => "device_revoked",
                    ErrorCode::CapabilityDenied => "access_revoked",
                    _ => "access_recheck_failed",
                });
            }
        }
        match store
            .revalidate_existing_session(
                self.claims,
                &SessionRequirement {
                    expected_audience: self.state.agent_auth.issuer_policy().audience(),
                    required_scope: SessionScope::McpAccess,
                },
            )
            .await
        {
            Ok(session) if session.principal.session_id == self.principal.session_id => {}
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
        loop {
            tokio::select! {
                _ = poll.tick() => {}
                result = changes.changed() => {
                    if result.is_err() { return "gateway_shutdown"; }
                }
            }
            if let Some(reason) = self.invalidated().await {
                return reason;
            }
        }
    }
}
