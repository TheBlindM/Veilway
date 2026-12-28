//! Owner-scoped interactive and scheduled JumpServer sync. Authentication and
//! data fetching never hold a database transaction. Only a complete, verified
//! snapshot can change grants or the local inventory.
mod auth;
mod catalog;
mod client;
mod diagnostics;
mod folders;
mod organization;
mod schedule;
pub(super) use schedule::status as schedule_status;

use crate::{
    AppState,
    admin_auth::LocalBrowser,
    applications::management_event,
    error::ApiError,
    jump_assets,
    shutdown::{GatewayShutdown, draining_error},
};
use auth::{Action, Login};
use axum::{
    Extension, Json,
    extract::{Path, State, rejection::JsonRejection},
};
use client::{Client, Site};
use organization::Scope;
use serde::Deserialize;
use serde_json::{Value, json};
use std::{
    collections::{HashMap, HashSet},
    sync::{Arc, Mutex, MutexGuard},
};
use tokio::time::{Duration, Instant, sleep, timeout};
use uuid::Uuid;
use veilway_domain::{
    Application, ConnectorId, CredentialData, CredentialId, CredentialKind, DomainError, ErrorCode,
    SshProfile, UserId,
};
use veilway_persistence::{JumpAssetSyncResult, JumpSyncCredential, JumpSyncPlan, JumpSyncWrite};

fn invalid_request() -> DomainError {
    DomainError::validation("Invalid JumpServer sync request")
}
fn invalid_response() -> DomainError {
    DomainError::new(
        ErrorCode::UpstreamUnavailable,
        "JumpServer API returned incomplete or invalid data",
    )
}
fn wrong_user() -> DomainError {
    DomainError::capability_denied("JumpServer account does not match the SSH username")
}
fn expired() -> DomainError {
    DomainError::conflict("JumpServer sync session expired. Sign in again")
}
fn changed() -> DomainError {
    DomainError::conflict("JumpServer configuration changed, refresh before continuing")
}
fn timed_out() -> DomainError {
    DomainError::new(ErrorCode::UpstreamUnavailable, "JumpServer sync timed out")
}

fn credential_error() -> DomainError {
    DomainError::capability_denied("JumpServer sync credential is unavailable or does not match")
}

async fn saved(
    state: &AppState,
    app: &Application,
    user: UserId,
    id: CredentialId,
    kind: CredentialKind,
) -> Result<(JumpSyncCredential, CredentialData), DomainError> {
    let reference = state
        .store
        .jump_sync_credential(app, user, id, kind)
        .await?;
    let material = state
        .store
        .resolve_credential_by_id(app.workspace_id, &id.to_string())
        .await?
        .filter(|data| data.kind() == kind)
        .ok_or_else(credential_error)?;
    let material = state
        .secret_backends()?
        .resolve_credential_fields(material)
        .await
        .map_err(|_| credential_error())?;
    check_reference(state, app, user, reference).await?;
    Ok((reference, material))
}

async fn check_reference(
    state: &AppState,
    app: &Application,
    user: UserId,
    expected: JumpSyncCredential,
) -> Result<(), DomainError> {
    if state
        .store
        .jump_sync_credential(app, user, expected.id, expected.kind)
        .await?
        != expected
    {
        return Err(credential_error());
    }
    Ok(())
}

#[derive(Deserialize)]
pub(super) struct SyncRequest {
    config_version: u64,
    #[serde(flatten)]
    action: Action,
}

#[derive(Clone, Hash, PartialEq, Eq)]
struct Key {
    user: UserId,
    session: String,
    app: ConnectorId,
}
impl Key {
    fn new(browser: &LocalBrowser, app: &Application) -> Self {
        Self {
            user: browser.user,
            session: browser.session.clone(),
            app: app.id,
        }
    }
}

struct Entry {
    version: u64,
    generation: Uuid,
    site: Site,
    login: Login,
    scope: Scope,
    last_synced: Option<i64>,
    credential: Option<JumpSyncCredential>,
    schedule: Option<(u16, Option<Uuid>)>,
}

impl Entry {
    fn expires(&self) -> Instant {
        self.scope.expires(self.login.expires)
    }

    fn accepts_challenge(&self, id: Uuid, action: &Action) -> bool {
        self.generation == id
            && match action {
                Action::SelectOrganization { .. } => matches!(self.scope, Scope::Choosing { .. }),
                Action::ConfirmTotp { .. } => self.login.can_confirm_totp(),
                _ => self.login.authorization().is_none(),
            }
    }
}

#[derive(Default)]
struct Sessions {
    entries: HashMap<Key, Entry>,
    active: HashSet<ConnectorId>,
}

#[derive(Clone, Default)]
pub(super) struct Registry(Arc<Mutex<Sessions>>);

struct Permit(Registry, ConnectorId);
impl Drop for Permit {
    fn drop(&mut self) {
        self.0.lock().active.remove(&self.1);
    }
}

impl Registry {
    fn lock(&self) -> MutexGuard<'_, Sessions> {
        self.0.lock().unwrap_or_else(|p| p.into_inner())
    }

    pub(super) fn status(&self, browser: &LocalBrowser, app: &Application) -> Value {
        let key = Key::new(browser, app);
        let sessions = self.lock();
        if let Some(entry) = sessions.entries.get(&key)
            && entry.version == app.config_version
            && entry.expires() > Instant::now()
            && let Some(last) = entry.last_synced
        {
            return json!({"connected":true,"base_url":entry.site.origin,"organization":entry.scope.selected(),
                "auto_refresh":entry.login.auto_refresh,"last_synced_at":last,
                "refresh_due":time::OffsetDateTime::now_utc().unix_timestamp()-last>=300});
        }
        json!({"connected":false})
    }

    fn acquire(&self, app: ConnectorId) -> Result<Permit, DomainError> {
        let mut sessions = self.lock();
        if sessions.active.len() >= 16 || !sessions.active.insert(app) {
            return Err(DomainError::conflict(
                "JumpServer sync is already in progress",
            ));
        }
        Ok(Permit(self.clone(), app))
    }

    // Consume a pending challenge exactly once. A stale tab cannot take the
    // live challenge from this tab or a token from another browser session.
    fn take(&self, key: &Key, version: u64, action: &Action) -> Result<Option<Entry>, DomainError> {
        let mut sessions = self.lock();
        let current = sessions
            .entries
            .get(key)
            .filter(|e| e.version == version && e.expires() > Instant::now());
        if let Some(id) = action.challenge()
            && current.is_none_or(|entry| !entry.accepts_challenge(id, action))
        {
            return Err(expired());
        }
        if matches!(action, Action::Refresh)
            && current.is_none_or(|entry| entry.last_synced.is_none())
        {
            return Err(expired());
        }
        Ok(sessions
            .entries
            .remove(key)
            .filter(|e| e.version == version && e.expires() > Instant::now()))
    }

    fn save(
        &self,
        state: &AppState,
        key: Key,
        mut entry: Entry,
    ) -> Result<Option<Value>, DomainError> {
        let generation = Uuid::new_v4();
        entry.generation = generation;
        let prompt = entry
            .scope
            .prompt(generation)
            .or_else(|| entry.login.prompt(generation));
        let expires = entry.expires();
        if expires <= Instant::now() {
            return Err(expired());
        }
        {
            let mut sessions = self.lock();
            if sessions.entries.len() >= 256
                || sessions
                    .entries
                    .keys()
                    .filter(|k| k.user == key.user)
                    .count()
                    >= 12
            {
                return Err(DomainError::new(
                    ErrorCode::RateLimited,
                    "JumpServer API rate limit reached",
                ));
            }
            sessions.entries.insert(key.clone(), entry);
        }
        // Release idle in-memory logins after logout, even with no further HTTP requests.
        let weak = Arc::downgrade(&self.0);
        let db = Arc::downgrade(&state.store);
        tokio::spawn(async move {
            loop {
                tokio::time::sleep_until(expires.min(Instant::now() + Duration::from_secs(30)))
                    .await;
                let (Some(registry), Some(db)) = (weak.upgrade(), db.upgrade()) else {
                    return;
                };
                let registry = Registry(registry);
                if registry
                    .lock()
                    .entries
                    .get(&key)
                    .is_none_or(|e| e.generation != generation)
                {
                    return;
                }
                if Instant::now() >= expires
                    || !db
                        .local_session_active(&key.session, key.user)
                        .await
                        .unwrap_or(false)
                {
                    let mut sessions = registry.lock();
                    if sessions
                        .entries
                        .get(&key)
                        .is_some_and(|e| e.generation == generation)
                    {
                        sessions.entries.remove(&key);
                    }
                    return;
                }
            }
        });
        Ok(prompt)
    }
}

pub(super) async fn sync(
    State(state): State<AppState>,
    browser: LocalBrowser,
    Extension(registry): Extension<Registry>,
    Extension(shutdown): Extension<GatewayShutdown>,
    Path((slug, id)): Path<(String, ConnectorId)>,
    data: Result<Json<SyncRequest>, JsonRejection>,
) -> Result<Json<Value>, ApiError> {
    let Json(req) = data.map_err(|_| browser.error(invalid_request()))?;
    let app = jump_assets::owned(&state, &browser, &slug, id).await?;
    if req.config_version != app.config_version {
        return Err(browser.error(changed()));
    }
    let key = Key::new(&browser, &app);
    if let Action::Unschedule { schedule_id } = req.action {
        let audit = management_event(
            &browser.context,
            app.workspace_id,
            "jumpserver.sync.unscheduled",
            app.id,
            "/assets/sync",
        );
        state
            .store
            .unschedule_jump_sync(&app, browser.user, schedule_id, &audit)
            .await
            .map_err(|e| browser.error(e))?;
        return Ok(Json(json!({"status":"disconnected"})));
    }
    let _permit = registry.acquire(id).map_err(|e| browser.error(e))?;
    if let Action::RunScheduled { schedule_id } = req.action {
        let task = state
            .store
            .claim_jump_sync(id, browser.user, schedule_id, true)
            .await
            .map_err(|e| browser.error(e))?;
        return schedule::execute(&state, &task, Some(&browser), &shutdown)
            .await
            .map(Json)
            .map_err(|e| browser.error(e));
    }
    let result = tokio::select! {
        biased;
        _=shutdown.requested()=>Err(draining_error()),
        _=invalidated(&state,&browser,&app)=>Err(changed()),
        result=timeout(Duration::from_secs(240),run(&state,&registry,&browser,&app,key,req.action))=>result.unwrap_or_else(|_|Err(timed_out())),
    };
    result.map(Json).map_err(|e| browser.error(e))
}

async fn validate_session(
    state: &AppState,
    browser: &LocalBrowser,
    app: &Application,
) -> Result<(), DomainError> {
    if !state
        .store
        .local_session_active(&browser.session, browser.user)
        .await?
        || !state
            .store
            .get_application(app.workspace_id, app.id)
            .await?
            .is_some_and(|a| {
                a.config_version == app.config_version
                    && a.policy.enabled
                    && a.owner_user_id == Some(browser.user)
                    && a.connection_state.permits_execution(app.config_version)
            })
    {
        return Err(changed());
    }
    Ok(())
}

async fn invalidated(state: &AppState, browser: &LocalBrowser, app: &Application) {
    loop {
        sleep(Duration::from_secs(3)).await;
        if validate_session(state, browser, app).await.is_err() {
            return;
        }
    }
}

async fn run(
    state: &AppState,
    registry: &Registry,
    browser: &LocalBrowser,
    app: &Application,
    key: Key,
    action: Action,
) -> Result<Value, DomainError> {
    if !matches!(action, Action::Disconnect)
        && (!app.policy.enabled || !app.connection_state.permits_execution(app.config_version))
    {
        return Err(DomainError::conflict(
            "Enable and verify the JumpServer application first",
        ));
    }
    let site = action.site().await?;
    let old = registry.take(&key, app.config_version, &action)?;
    if matches!(action, Action::Disconnect) {
        if let Some(mut old) = old
            && old.login.authorization().is_none()
            && let Ok(client) = Client::new(state, app, &old.site).await
        {
            old.login.cancel(&client).await;
        }
        return Ok(json!({"status":"disconnected"}));
    }
    let mut entry = match site {
        Some(site) => Entry {
            site,
            version: app.config_version,
            generation: Uuid::nil(),
            login: Login::new(action.totp()),
            scope: Scope::Initial,
            last_synced: None,
            credential: None,
            schedule: None,
        },
        None => old.ok_or_else(expired)?,
    };
    let profile = SshProfile::parse(&app.config)?;
    if let Some(c) = entry.credential {
        check_reference(state, app, browser.user, c).await?;
    }
    let client = Client::new(state, app, &entry.site).await?;
    let confirmed = matches!(action, Action::ConfirmTotp { .. });
    let choice = match action {
        Action::Credential {
            credential_id,
            kind,
            auto_refresh,
            interval_minutes,
            replace_schedule_id,
            ..
        } => {
            let (reference, material) =
                saved(state, app, browser.user, credential_id, kind).await?;
            entry.credential = Some(reference);
            entry.schedule = interval_minutes.map(|n| (n, replace_schedule_id));
            entry
                .login
                .use_saved(&client, profile.login_user(), material, auto_refresh)
                .await?;
            None
        }
        Action::SelectOrganization {
            organization_id, ..
        } => Some(organization_id),
        Action::ConfirmTotp { .. } => None,
        other => {
            entry
                .login
                .advance(&client, profile.login_user(), other)
                .await?;
            None
        }
    };
    if let Some(id) = entry.login.take_totp(confirmed) {
        validate_session(state, browser, app).await?;
        let code = crate::credential_totp::generate(state, app.workspace_id, browser.user, id)
            .await
            .map_err(|_| credential_error())?;
        entry.login.verify_totp(&client, code).await?;
    }
    if let Some(auth) = entry.login.authorization() {
        entry.scope = tokio::time::timeout_at(
            entry.expires(),
            entry.scope.resolve(&client, &profile, auth, choice),
        )
        .await
        .map_err(|_| expired())??;
    }
    let Some(organization) = entry.scope.selected() else {
        drop(client);
        validate_session(state, browser, app).await?;
        return registry
            .save(state, key, entry)?
            .ok_or_else(invalid_response);
    };
    let auth = entry.login.authorization().ok_or_else(expired)?;
    let snapshot = tokio::time::timeout_at(
        entry.login.expires,
        catalog::fetch(&client, &profile, auth, organization),
    )
    .await
    .map_err(|_| expired())??;
    drop(client);
    validate_session(state, browser, app).await?;
    let audit = management_event(
        &browser.context,
        app.workspace_id,
        if entry.schedule.is_some() {
            "jumpserver.sync.scheduled"
        } else {
            "jumpserver.assets.synced"
        },
        app.id,
        "/assets/sync",
    );
    let result = if let Some(credential) = entry.credential {
        let plan = match entry.schedule {
            None => JumpSyncPlan::Once,
            Some((interval_minutes, previous)) => {
                let Scope::Selected { user, .. } = &entry.scope else {
                    return Err(invalid_response());
                };
                JumpSyncPlan::Set {
                    previous,
                    interval_minutes,
                    base_url: &entry.site.origin,
                    ca_pem: entry.site.ca_pem(),
                    http_consent: entry.site.is_http(),
                    upstream_user: *user,
                    org_name: &organization.name,
                }
            }
        };
        state
            .store
            .sync_jump_assets_with_credential(
                app,
                browser.user,
                organization.id,
                &snapshot.rows,
                &audit,
                JumpSyncWrite { credential, plan },
            )
            .await?
    } else {
        state
            .store
            .sync_jump_assets_for_org(app, browser.user, organization.id, &snapshot.rows, &audit)
            .await?
    };
    let response = summary(&snapshot, organization, result);
    if entry.login.auto_refresh {
        entry.last_synced = Some(time::OffsetDateTime::now_utc().unix_timestamp());
        // A successful database commit must never be reported as a failure
        // merely because no more API sessions can be cached.
        let _ = registry.save(state, key, entry);
    }
    Ok(response)
}

fn summary(
    snapshot: &catalog::Catalog,
    organization: &organization::Organization,
    result: JumpAssetSyncResult,
) -> Value {
    json!({"status":"synced","total":snapshot.rows.len(),"skipped":snapshot.skipped,
        "organization":organization,"upstream_total":snapshot.upstream_total,
        "added":result.added,"updated":result.updated,"unavailable":result.unavailable})
}
