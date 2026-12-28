use std::{
    collections::HashMap,
    sync::{Arc, Mutex},
};

use axum::{
    Extension,
    extract::{Path, State},
    http::{HeaderMap, StatusCode},
};
use tokio::{sync::watch, time::Instant};
use uuid::Uuid;
use veilway_domain::{
    ApplicationShareId, ConnectorId, DomainError, SessionRequirement, SessionScope,
};

use crate::{
    AppState,
    auth::McpSessionAuth,
    connection_lifecycle::ConnectionGrant,
    error::{ApiError, request_id_from},
    shutdown::{GatewayShutdown, draining_error},
};

#[derive(Clone)]
pub(super) struct RenewableSshConnection {
    pub application: ConnectorId,
    pub config_version: u64,
    pub share: Option<ApplicationShareId>,
    pub asset: Option<Arc<veilway_persistence::JumpAsset>>,
    pub grants: watch::Sender<ConnectionGrant>,
}

#[derive(Clone, Default)]
pub(crate) struct RenewalRegistry(Arc<Mutex<HashMap<Uuid, RenewableSshConnection>>>);

pub(super) struct Registration(RenewalRegistry, Uuid);

impl RenewalRegistry {
    pub(super) fn register(&self, id: Uuid, entry: RenewableSshConnection) -> Registration {
        self.0
            .lock()
            .unwrap_or_else(|guard| guard.into_inner())
            .insert(id, entry);
        Registration(self.clone(), id)
    }

    fn get(&self, id: Uuid) -> Option<RenewableSshConnection> {
        self.0
            .lock()
            .unwrap_or_else(|guard| guard.into_inner())
            .get(&id)
            .cloned()
    }
}

impl Drop for Registration {
    fn drop(&mut self) {
        let Self(registry, id) = self;
        registry
            .0
            .lock()
            .unwrap_or_else(|guard| guard.into_inner())
            .remove(id);
    }
}

pub(crate) async fn renew(
    State(state): State<AppState>,
    Extension(registry): Extension<RenewalRegistry>,
    Extension(shutdown): Extension<GatewayShutdown>,
    McpSessionAuth(principal, claims, expires_at): McpSessionAuth,
    Path((application, id)): Path<(ConnectorId, Uuid)>,
    headers: HeaderMap,
) -> Result<StatusCode, ApiError> {
    let fail = |error| ApiError::new(error, request_id_from(&headers));
    if shutdown.is_draining() {
        return Err(fail(draining_error()));
    }
    let unavailable = || fail(DomainError::not_found("SSH connection is unavailable"));
    let entry = registry
        .get(id)
        .filter(|entry| entry.application == application)
        .ok_or_else(unavailable)?;
    let current = entry.grants.borrow().clone();
    if current.claims.sub != claims.sub
        || current.claims.client_id != claims.client_id
        || current.claims.workspace_id != claims.workspace_id
        || !state
            .store
            .sessions_share_runtime(current.claims.jti, claims.jti)
            .await
            .map_err(fail)?
    {
        return Err(unavailable());
    }
    state
        .store
        .revalidate_existing_session(
            &current.claims,
            &SessionRequirement {
                expected_audience: state.agent_auth.issuer_policy().audience(),
                required_scope: SessionScope::McpAccess,
            },
        )
        .await
        .map_err(fail)?;
    let access = state
        .store
        .authorize_native_connection(&principal, application, entry.share)
        .await
        .map_err(fail)?;
    if access.application.config_version != entry.config_version {
        return Err(fail(DomainError::conflict(
            "SSH application configuration changed",
        )));
    }

    if let Some(asset) = entry.asset.as_deref()
        && !crate::jump_assets::still_granted(&state, application, access.user_id, asset).await
    {
        return Err(unavailable());
    }
    let mut accepted = false;
    entry.grants.send_if_modified(|active| {
        let now = Instant::now();
        if now >= active.expires_at || now >= expires_at {
            return false;
        }
        if active.claims.jti == claims.jti {
            accepted = true;
            return false;
        }
        // A delayed request may neither replace a newer grant nor revive an expired connection.
        if active.claims.jti != current.claims.jti || claims.exp <= active.claims.exp {
            return false;
        }
        *active = ConnectionGrant {
            principal,
            claims,
            expires_at,
        };
        accepted = true;
        true
    });
    if !accepted || entry.grants.is_closed() {
        return Err(fail(DomainError::conflict(
            "SSH connection authorization was not renewed",
        )));
    }
    Ok(StatusCode::NO_CONTENT)
}
