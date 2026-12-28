//! Version-bound, session-bound checks. No database transaction is held
//! during an SSH login or while the owner considers a challenge.
use super::*;
use crate::{applications, native_connection, shutdown::draining_error};
use veilway_domain::WorkspaceRole;

pub(super) struct Snapshot {
    pub(super) app: Application,
    pub(super) asset: Option<veilway_persistence::JumpAsset>,
    versions: BTreeMap<String, String>,
    menu: bool,
    user: UserId,
}

impl Snapshot {
    pub(super) async fn load(
        state: &AppState,
        user: UserId,
        slug: &str,
        id: ConnectorId,
        menu: bool,
    ) -> Result<Self, DomainError> {
        let ws = state.store.get_workspace_by_slug(slug).await?;
        let app = state
            .store
            .get_application(ws.id, id)
            .await?
            .ok_or_else(missing)?;
        if app.type_id != ssh::TYPE || app.owner_user_id != Some(user) {
            return Err(missing());
        }
        native_connection::require_personal_scope(&app, &ws)?;
        state
            .store
            .require_workspace_role(ws.id, user, WorkspaceRole::Owner)
            .await?;
        let profile = SshProfile::parse(&app.config)?;
        if !profile.is_interactive() || (menu && !profile.is_menu() && !profile.is_inventory()) {
            return Err(missing());
        }
        if menu && !menu_allowed(&app) {
            return Err(DomainError::conflict(
                "Enable and verify the JumpServer application first",
            ));
        }
        let kinds = state.store.application_credential_kinds(&app).await?;
        app.validate_against_type(&applications::application_contract(&app)?, &kinds, true)?;
        let versions = state.store.application_credential_versions(&app).await?;
        Ok(Self {
            app,
            asset: None,
            versions,
            menu,
            user,
        })
    }

    pub(super) fn login_app(&self) -> Result<std::borrow::Cow<'_, Application>, DomainError> {
        use std::borrow::Cow;
        match &self.asset {
            Some(row) => crate::jump_assets::target(&self.app, row).map(Cow::Owned),
            None => Ok(Cow::Borrowed(&self.app)),
        }
    }

    pub(super) async fn valid(&self, state: &AppState) -> bool {
        matches!(
            timeout(Duration::from_secs(2), self.recheck(state)).await,
            Ok(Ok(true))
        )
    }

    async fn recheck(&self, state: &AppState) -> Result<bool, DomainError> {
        let app = &self.app;
        let Some(current) = state
            .store
            .get_application(app.workspace_id, app.id)
            .await?
        else {
            return Ok(false);
        };
        state
            .store
            .require_workspace_role(app.workspace_id, self.user, WorkspaceRole::Owner)
            .await?;
        if let Some(row) = &self.asset {
            // The owner's PTY never depends on an Agent grant. Deletion still invalidates it.
            let active = state.store.jump_asset(&current, self.user, row.id).await?;
            if active.asset_id != row.asset_id || active.account != row.account {
                return Ok(false);
            }
        }
        Ok(current.owner_user_id == Some(self.user)
            && current.type_id == ssh::TYPE
            && current.config_version == app.config_version
            && current.policy == app.policy
            && (!self.menu || menu_allowed(&current))
            && state
                .store
                .application_credential_versions(&current)
                .await?
                == self.versions)
    }

    pub(super) async fn invalidated(&self, state: &AppState) {
        let mut changes = state.store.watch_connection_changes();
        loop {
            if !self.valid(state).await {
                return;
            }
            tokio::select! {
                _ = sleep(Duration::from_secs(1)) => {},
                result = changes.changed() => if result.is_err() { return; },
            }
        }
    }
}

fn menu_allowed(app: &Application) -> bool {
    app.policy.enabled && app.connection_state.permits_execution(app.config_version)
}

pub(super) async fn start(
    State(state): State<AppState>,
    browser: Browser,
    Extension(registry): Extension<Registry>,
    Extension(shutdown): Extension<GatewayShutdown>,
    Path((slug, id)): Path<(String, ConnectorId)>,
) -> Result<(StatusCode, Json<Value>), ApiError> {
    let tracked = shutdown
        .track_tunnel()
        .ok_or_else(|| browser.error(draining_error()))?;
    let snapshot = Snapshot::load(&state, browser.user, &slug, id, false)
        .await
        .map_err(|e| browser.error(e))?;
    let check_id = Uuid::new_v4();
    let entry = Entry::new(
        check_id,
        browser.user,
        &snapshot.app,
        Purpose::Check,
        Some(browser.session.clone()),
    );
    let login = Login(
        registry
            .register(
                entry,
                ConnectionLimits::for_application(&snapshot.app).maximum,
            )
            .map_err(|e| browser.error(e))?,
    );
    tokio::spawn(async move {
        let _tracked = tracked;
        run(&login, &state, &snapshot, &shutdown).await;
        let status = {
            let mut p = login.0.lock();
            p.finish(Status::Failed, None);
            p.status
        };
        let mut event = applications::management_event(
            &browser.context,
            snapshot.app.workspace_id,
            "ssh.check.finished",
            id,
            "/ssh-checks",
        );
        event.request_id = check_id.to_string();
        if status == Status::Cancelled {
            event.action = "ssh.check.cancelled".into();
        } else if status != Status::Succeeded {
            event.outcome = "failure".into();
        }
        if state.store.append_admin_auth_event(&event).await.is_err() {
            tracing::error!(%check_id, "SSH check completion audit unavailable");
        }
    });
    Ok((
        StatusCode::ACCEPTED,
        Json(json!({"check_id":check_id, "status":"pending"})),
    ))
}

async fn run(login: &Login, state: &AppState, snapshot: &Snapshot, shutdown: &GatewayShutdown) {
    let started = std::time::Instant::now();
    let check = match snapshot.app.access_policy() {
        Ok(None) => None,
        Ok(Some(veilway_domain::AccessPolicy::Ssh(_))) => {
            match state.store.start_policy_check(&snapshot.app).await {
                Ok(id) => Some(id),
                Err(_) => return,
            }
        }
        _ => return,
    };
    let responder = Responder {
        login,
        state,
        authority: Authority::Browser(snapshot),
    };
    let connected = tokio::select! {
        biased;
        _ = shutdown.requested() => return,
        _ = login.cancelled(state) => return,
        _ = snapshot.invalidated(state) => return,
        result = ssh::connect(state, &snapshot.app, false, Some(&responder)) => result.map(drop),
    };
    if !snapshot.valid(state).await || !login.commit(state).await {
        return;
    }
    let result = if let Some(check) = check {
        let _lock = state.store.operation_barrier().write_owned().await;
        state
            .store
            .publish_checked_state(
                snapshot.app.workspace_id,
                snapshot.app.id,
                snapshot.app.config_version,
                Some(&snapshot.versions),
                applications::checked_state(&snapshot.app, started, &connected),
                Some((&check, connected.is_ok().then_some("ssh_restricted:1"))),
            )
            .await
            .and(connected)
    } else {
        applications::save_check_result(
            state,
            &snapshot.app,
            &snapshot.versions,
            started,
            connected,
        )
        .await
    };
    state.store.notify_connection_change();
    match result {
        Ok(()) => login.success(),
        Err(error) => login.0.lock().finish(
            Status::Failed,
            Some(error.message.chars().take(256).collect()),
        ),
    }
}

fn check_response(
    registry: &Registry,
    browser: &Browser,
    app: ConnectorId,
    check: Uuid,
    workspace: WorkspaceId,
    cancel: bool,
) -> Result<Json<Value>, ApiError> {
    let entry = registry.find(check, browser)?;
    if entry.purpose != Purpose::Check || entry.workspace != workspace || entry.app != app {
        return Err(browser.error(missing()));
    }
    if cancel {
        entry.cancel(browser, true).map_err(|e| browser.error(e))?;
    }
    let p = entry.lock();
    p.check(browser).map_err(|e| browser.error(e))?;
    let mut body =
        json!({"check_id":check,"status":if p.status.terminal() {p.status} else {Status::Pending}});
    if p.round != 0 && !p.status.terminal() {
        body["challenge_id"] = json!(check);
    }
    if let Some(message) = &p.message {
        body["message"] = json!(message);
    }
    Ok(Json(body))
}

pub(super) async fn read(
    browser: Browser,
    Extension(registry): Extension<Registry>,
    Extension(ws): Extension<WorkspaceId>,
    Path((_, app, check)): Path<(String, ConnectorId, Uuid)>,
) -> Result<Json<Value>, ApiError> {
    check_response(&registry, &browser, app, check, ws, false)
}

pub(super) async fn cancel(
    browser: Browser,
    Extension(registry): Extension<Registry>,
    Extension(ws): Extension<WorkspaceId>,
    Path((_, app, check)): Path<(String, ConnectorId, Uuid)>,
) -> Result<Json<Value>, ApiError> {
    check_response(&registry, &browser, app, check, ws, true)
}
