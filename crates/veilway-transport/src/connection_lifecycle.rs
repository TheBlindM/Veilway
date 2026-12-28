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
                | "/api/v1/workspaces/{slug}/applications/{id}/access-policy/catalog"
                | "/api/v1/device-enrollments/lookup"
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
    // Only management changes that can revoke a running operation need
    // the writer. Network checks take the barrier at publication instead.
    let revoking = mutating
        && route.is_some_and(|route| {
            !route.ends_with("/check")
                && (route.ends_with("/applications/{id}")
                    || route.ends_with("/permission-templates")
                    || route.ends_with("/applications/{id}/policy")
                    || route.ends_with("/applications/{id}/assets")
                    || route.ends_with("/shares/{share}")
                    || route.contains("/credentials/{id}") && !route.ends_with("/totp")
                    || route.contains("/members/{user_id}")
                    || route.ends_with("/installations/{id}/revoke")
                    || route.contains("/users/{id}")
                    || route.ends_with("/account")
                    || route.ends_with("/secret-backends/{id}"))
        });
    // Waiting on a slow HTTP upload must never pin the global send gate.
    let request = if revoking {
        use axum::{
            body::{Body, to_bytes},
            http::StatusCode,
            response::IntoResponse,
        };
        let (parts, body) = request.into_parts();
        let Ok(bytes) = to_bytes(body, 2 * 1024 * 1024).await else {
            return StatusCode::PAYLOAD_TOO_LARGE.into_response();
        };
        Request::from_parts(parts, Body::from(bytes))
    } else {
        request
    };
    let _commit = if revoking {
        Some(state.store.operation_barrier().write_owned().await)
    } else {
        None
    };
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
    asset: Option<&'a veilway_persistence::JumpAsset>,
}

/// An owned snapshot lets concurrent channels share the same authorization
/// facts and still observe grant renewals and source revocations.
pub(crate) struct CommandScope {
    pub state: AppState,
    pub app: Application,
    pub grants: watch::Receiver<ConnectionGrant>,
    pub versions: BTreeMap<String, String>,
    share: Option<ApplicationShareId>,
    pub(crate) asset: Option<veilway_persistence::JumpAsset>,
}
impl CommandScope {
    pub fn access(&self) -> ConnectionAccess<'_> {
        ConnectionAccess {
            state: &self.state,
            app: &self.app,
            grants: &self.grants,
            share: self.share,
            versions: &self.versions,
            asset: self.asset.as_ref(),
        }
    }
}

impl<'a> ConnectionAccess<'a> {
    pub(crate) fn new(
        state: &'a AppState,
        grants: &'a watch::Receiver<ConnectionGrant>,
        app: &'a Application,
        source: &'a ConnectionSource,
        versions: &'a BTreeMap<String, String>,
        asset: Option<&'a veilway_persistence::JumpAsset>,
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
            asset,
        }
    }

    pub(crate) fn command_scope(&self) -> CommandScope {
        CommandScope {
            state: self.state.clone(),
            app: self.app.clone(),
            grants: self.grants.clone(),
            versions: self.versions.clone(),
            share: self.share,
            asset: self.asset.cloned(),
        }
    }

    pub(crate) async fn invalidated(&self) -> Option<&'static str> {
        let grant = self.grants.borrow().clone();
        time::timeout(CHECK_TIMEOUT, self.recheck(&grant))
            .await
            .unwrap_or(Some("access_recheck_timeout"))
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
        // Admission already loads the application and bindings in its transaction.
        // Only a denied admission needs another lookup to explain why it changed.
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
        if let Some(asset) = self.asset
            && !crate::jump_assets::still_granted(
                self.state,
                self.app.id,
                authorized.user_id,
                asset,
            )
            .await
        {
            return Some("access_revoked");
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
