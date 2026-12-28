//! A login owns one in-memory exchange. Only an authenticated local browser
//! can consume a round. Neither a connection id nor a device grants this right.
mod checks;
mod menu;
mod totp;

use crate::{
    AppState, GatewayShutdown, admin_auth::AdminAuth, admin_auth::LocalBrowser as Browser,
    connection_budget::ConnectionLimits, connection_lifecycle::ConnectionAccess, error::ApiError,
    native_connection::ssh,
};
use axum::{
    Extension, Json, Router,
    extract::{DefaultBodyLimit, Path, State, rejection::JsonRejection},
    http::StatusCode,
    routing::{get, post},
};
use serde::Deserialize;
use serde_json::{Value, json};
use std::{
    collections::{BTreeMap, HashMap},
    sync::{Arc, Mutex, MutexGuard},
    time::Duration,
};
use tokio::{
    sync::{oneshot, watch},
    time::{Instant, sleep, timeout},
};
use uuid::Uuid;
use veilway_connect::{
    SshAnswer, SshChallenge, SshChallengeResponder, SshInteractionError as InteractionError,
};
use veilway_domain::{
    Application, ConnectorId, CredentialId, DomainError, ErrorCode, Principal, SshProfile, UserId,
    WorkspaceId,
};

pub(super) fn routes() -> Router<AppState> {
    Router::new()
        .route("/account/ssh-challenges", get(list))
        .route("/account/ssh-challenges/{id}", get(detail))
        .route(
            "/account/ssh-challenges/{id}/answer",
            post(answer).layer(DefaultBodyLimit::max(64 * 1024)),
        )
        .route("/account/ssh-challenges/{id}/reject", post(reject))
        .route(
            "/workspaces/{slug}/applications/{id}/ssh-checks",
            post(checks::start),
        )
        .route(
            "/workspaces/{slug}/applications/{id}/ssh-checks/{check_id}",
            get(checks::read).delete(checks::cancel),
        )
        .route(
            "/workspaces/{slug}/applications/{id}/ssh-menu",
            post(menu::prepare),
        )
        .route("/account/ssh-menu/{id}", get(menu::open))
}

#[derive(Clone, Default)]
pub(super) struct Registry(Arc<Mutex<HashMap<Uuid, Arc<Entry>>>>);

#[derive(Clone, Copy, PartialEq, Eq, serde::Serialize)]
#[serde(rename_all = "snake_case")]
enum Purpose {
    Check,
    Menu,
    Connection,
}

#[derive(Clone, Copy, PartialEq, Eq, serde::Serialize)]
#[serde(rename_all = "snake_case")]
enum Status {
    Pending,
    Waiting,
    Submitting,
    Succeeded,
    Failed,
    Cancelled,
}

impl Status {
    fn terminal(self) -> bool {
        matches!(self, Self::Succeeded | Self::Failed | Self::Cancelled)
    }
}

struct Entry {
    id: Uuid,
    user: UserId,
    workspace: WorkspaceId,
    app: ConnectorId,
    purpose: Purpose,
    summary: Value,
    progress: Mutex<Progress>,
    cancelled: watch::Sender<bool>,
}

struct Progress {
    session: Option<String>,
    status: Status,
    round: usize,
    waiting: Option<Waiting>,
    totp: Option<totp::Binding>,
    deadline: Option<Instant>,
    message: Option<String>,
    // Once the authenticated operation commits, cancellation must not race
    // the version-checked database write.
    committing: bool,
    expires: Option<Instant>,
    ticket: Option<checks::Snapshot>,
}

struct Waiting {
    challenge: SshChallenge,
    confirm_totp: Option<CredentialId>,
    sender: oneshot::Sender<Reply>,
}

enum Reply {
    Answers(Vec<SshAnswer>),
    Totp(CredentialId),
}

enum Dispatch {
    Ready(Reply),
    Browser(oneshot::Receiver<Reply>),
}

fn missing() -> DomainError {
    DomainError::not_found("SSH request not found")
}
fn stale() -> DomainError {
    DomainError::conflict("SSH request is no longer pending in this session")
}

impl Registry {
    fn entries(&self) -> MutexGuard<'_, HashMap<Uuid, Arc<Entry>>> {
        let mut entries = self.0.lock().unwrap_or_else(|e| e.into_inner());
        entries.retain(|_, entry| {
            entry
                .lock()
                .expires
                .is_none_or(|expiry| expiry > Instant::now())
        });
        entries
    }

    fn register(&self, entry: Entry, maximum: usize) -> Result<Arc<Entry>, DomainError> {
        let mut entries = self.entries();
        let mut active = 0;
        let mut same_app = 0;
        for other in entries.values().filter(|e| e.user == entry.user) {
            let progress = other.lock();
            if progress.status.terminal() && progress.expires.is_some() {
                continue;
            }
            active += 1;
            if other.app == entry.app {
                if entry.purpose == Purpose::Check && other.purpose == Purpose::Check {
                    return Err(DomainError::conflict("An SSH check is already running"));
                }
                same_app += 1;
            }
        }
        if active >= 8 || same_app >= maximum || entries.len() >= 2048 {
            return Err(DomainError::new(
                ErrorCode::RateLimited,
                "SSH verification limit reached",
            ));
        }
        if entries.contains_key(&entry.id) {
            return Err(stale());
        }
        let entry = Arc::new(entry);
        entries.insert(entry.id, entry.clone());
        Ok(entry)
    }

    fn find(&self, id: Uuid, browser: &Browser) -> Result<Arc<Entry>, ApiError> {
        self.entries()
            .get(&id)
            .filter(|e| e.user == browser.user)
            .cloned()
            .ok_or_else(|| browser.error(missing()))
    }

    pub(super) fn native(
        &self,
        id: Uuid,
        user: UserId,
        app: &Application,
        principal: &Principal,
        audit: &veilway_domain::AuditContext,
    ) -> Result<Login, DomainError> {
        let mut entry = Entry::new(id, user, app, Purpose::Connection, None);
        if let Some(asset) = audit
            .connection
            .as_ref()
            .and_then(|c| c.jumpserver_asset.as_ref())
        {
            entry.summary["asset_name"] = json!(clean(&asset.name));
        }
        entry.summary["device_id"] = json!(principal.agent_id);
        if let Some(device) = &audit.device_name {
            entry.summary["device_name"] = json!(clean(device));
        }
        if let Some(client) = &audit.client_type {
            entry.summary["agent"] = json!(clean(client));
        }
        Ok(Login(self.register(
            entry,
            ConnectionLimits::for_application(app).maximum,
        )?))
    }
}

// Replace rather than remove controls so a nonempty prompt never becomes an
// empty protocol placeholder. Rendering is plain text in the management SPA.
fn clean(s: &str) -> String {
    s.chars()
        .map(|c| match c {
            '\n' | '\t' => c,
            '\u{061c}'
            | '\u{200e}'
            | '\u{200f}'
            | '\u{202a}'..='\u{202e}'
            | '\u{2066}'..='\u{2069}' => '�',
            c if c.is_control() => '�',
            _ => c,
        })
        .collect()
}

impl Entry {
    fn new(
        id: Uuid,
        user: UserId,
        app: &Application,
        purpose: Purpose,
        session: Option<String>,
    ) -> Self {
        let cfg = &app.config;
        let mut summary = json!({
            "id":id, "connection_id":id, "purpose":purpose, "application_id":app.id,
            "application_name":clean(&app.name), "config_version":app.config_version,
            "host":cfg["host"], "port":cfg["port"], "user":cfg["user"],
            "host_key_sha256":cfg["host_key_sha256"]
        });
        for key in ["account", "asset_id"] {
            if let Some(value) = cfg["jumpserver"].get(key) {
                summary[key] = value.clone();
            }
        }
        Self {
            id,
            user,
            workspace: app.workspace_id,
            app: app.id,
            purpose,
            summary,
            progress: Mutex::new(Progress {
                session,
                status: Status::Pending,
                round: 0,
                waiting: None,
                totp: totp::Binding::for_login(app, user),
                deadline: None,
                message: None,
                committing: false,
                expires: None,
                ticket: None,
            }),
            cancelled: watch::channel(false).0,
        }
    }

    fn lock(&self) -> MutexGuard<'_, Progress> {
        self.progress.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn view(&self, browser: &Browser, details: bool) -> Result<Value, DomainError> {
        let progress = self.lock();
        if progress.round == 0 {
            return Err(missing());
        }
        progress.check(browser)?;
        if !progress.status.terminal() && progress.expired() {
            return Err(stale());
        }
        if !details && progress.status.terminal() {
            return Err(missing());
        }
        let mut view = self.summary.clone();
        view["round"] = json!(progress.round);
        view["status"] = json!(progress.status);
        let remaining = progress
            .deadline
            .unwrap_or_else(Instant::now)
            .saturating_duration_since(Instant::now());
        view["expires_at"] =
            json!(time::OffsetDateTime::now_utc().unix_timestamp() + remaining.as_secs() as i64);
        if details && let Some(waiting) = &progress.waiting {
            let challenge = &waiting.challenge;
            if waiting.confirm_totp.is_some() {
                view["confirm_totp"] = json!(true);
            }
            view["name"] = json!(clean(&challenge.name));
            view["instructions"] = json!(clean(&challenge.instructions));
            view["prompts"] = Value::Array(
                challenge
                    .prompts
                    .iter()
                    .map(|p| json!({"text":clean(&p.text), "echo":p.echo}))
                    .collect(),
            );
        }
        Ok(view)
    }

    fn answer(&self, browser: &Browser, mut input: Answers) -> Result<(), DomainError> {
        let mut p = self.lock();
        p.check(browser)?;
        if p.round != input.round || p.expired() {
            return Err(stale());
        }
        let waiting = p.waiting.as_ref().ok_or_else(stale)?;
        let prompts = &waiting.challenge.prompts;
        let reply = if input.confirm_totp {
            if !input.answers.is_empty() {
                return Err(DomainError::validation("Choose one SSH response method"));
            }
            Reply::Totp(waiting.confirm_totp.ok_or_else(stale)?)
        } else {
            if prompts.len() != input.answers.len()
                || prompts
                    .iter()
                    .zip(&input.answers)
                    .any(|(p, a)| a.len() > 1024 || (p.text.is_empty() && !a.is_empty()))
            {
                return Err(DomainError::validation(
                    "Invalid SSH response count or size",
                ));
            }
            Reply::Answers(input.answers.drain(..).map(SshAnswer::new).collect())
        };
        let waiting = p.waiting.take().ok_or_else(stale)?;
        p.session = Some(browser.session.clone());
        p.status = Status::Submitting;
        waiting.sender.send(reply).map_err(|_| stale())
    }

    fn cancel(&self, browser: &Browser, check: bool) -> Result<(), DomainError> {
        let mut p = self.lock();
        p.check(browser)?;
        if p.committing || p.status.terminal() || (!check && p.round == 0) {
            return Err(stale());
        }
        p.session = Some(browser.session.clone());
        p.finish(Status::Cancelled, None);
        self.cancelled.send_replace(true);
        Ok(())
    }

    async fn session_valid(&self, state: &AppState) -> bool {
        let session = self.lock().session.clone();
        match session {
            Some(id) => matches!(
                timeout(
                    Duration::from_secs(2),
                    state.store.local_session_active(&id, self.user)
                )
                .await,
                Ok(Ok(true))
            ),
            None => true,
        }
    }
}

impl Progress {
    fn check(&self, browser: &Browser) -> Result<(), DomainError> {
        if self.session.as_ref().is_some_and(|s| s != &browser.session) {
            return Err(stale());
        }
        Ok(())
    }
    fn expired(&self) -> bool {
        self.deadline.is_some_and(|d| Instant::now() >= d)
    }
    fn finish(&mut self, status: Status, message: Option<String>) {
        if !self.status.terminal() {
            self.status = status;
            self.message = message;
            self.waiting = None;
            self.expires = Some(Instant::now() + Duration::from_secs(60));
        }
    }
}

/// Owned by the exact login future. Disconnects, task aborts and shutdown
/// all drop the sender and discard the current questions.
pub(super) struct Login(Arc<Entry>);

impl Drop for Login {
    fn drop(&mut self) {
        self.0.lock().finish(Status::Failed, None);
    }
}

impl Login {
    pub(super) fn responder<'a>(
        &'a self,
        state: &'a AppState,
        access: &'a ConnectionAccess<'a>,
    ) -> Responder<'a> {
        Responder {
            login: self,
            state,
            authority: Authority::Native(access),
        }
    }

    pub(super) async fn cancelled(&self, state: &AppState) {
        let mut cancelled = self.0.cancelled.subscribe();
        loop {
            if *cancelled.borrow() {
                return;
            }
            if self.0.lock().status.terminal() {
                return std::future::pending().await;
            }
            if !self.0.session_valid(state).await && !self.0.lock().status.terminal() {
                return;
            }
            tokio::select! {
                _ = cancelled.changed() => return,
                _ = sleep(Duration::from_secs(1)) => {}
            }
        }
    }

    pub(super) async fn commit(&self, state: &AppState) -> bool {
        if !self.0.session_valid(state).await {
            return false;
        }
        let mut p = self.0.lock();
        if p.status.terminal() || p.waiting.is_some() {
            return false;
        }
        p.committing = true;
        true
    }

    pub(super) fn success(&self) {
        self.0.lock().finish(Status::Succeeded, None);
    }
}

enum Authority<'a> {
    Native(&'a ConnectionAccess<'a>),
    Browser(&'a checks::Snapshot),
}

pub(super) struct Responder<'a> {
    login: &'a Login,
    state: &'a AppState,
    authority: Authority<'a>,
}

// The protocol engine can drop a response future on timeout or disconnect
// while its caller still needs to save a failure for the checked version.
struct PendingRound<'a>(&'a Entry, usize);

impl Drop for PendingRound<'_> {
    fn drop(&mut self) {
        let mut progress = self.0.lock();
        if progress.round == self.1 && progress.waiting.take().is_some() {
            progress.status = Status::Submitting;
        }
    }
}

#[async_trait::async_trait]
impl SshChallengeResponder for Responder<'_> {
    async fn respond(
        &self,
        challenge: SshChallenge,
        deadline: Instant,
    ) -> Result<Vec<SshAnswer>, InteractionError> {
        let entry = &self.login.0;
        let round = challenge.round;
        let response = {
            let mut p = entry.lock();
            if p.status.terminal()
                || p.waiting.is_some()
                || p.committing
                || p.round >= challenge.round
            {
                return Err(InteractionError::Cancelled);
            }
            p.deadline = Some(deadline);
            p.status = Status::Submitting;
            // Only expose a browser round when there is something for the owner to do.
            match totp::Binding::next(&mut p.totp, &challenge) {
                totp::Action::Select(index) => {
                    Dispatch::Ready(Reply::Answers(vec![SshAnswer::new(index.to_string())]))
                }
                totp::Action::Generate(id) => Dispatch::Ready(Reply::Totp(id)),
                action => {
                    let confirm_totp = match action {
                        totp::Action::Confirm(id) => Some(id),
                        _ => None,
                    };
                    let (sender, receiver) = oneshot::channel();
                    p.status = Status::Waiting;
                    p.round = round;
                    p.waiting = Some(Waiting {
                        challenge,
                        confirm_totp,
                        sender,
                    });
                    Dispatch::Browser(receiver)
                }
            }
        };
        let reply = match response {
            Dispatch::Ready(ready) => ready,
            Dispatch::Browser(receiver) => {
                let _pending = PendingRound(entry, round);
                receiver.await.map_err(|_| InteractionError::Cancelled)?
            }
        };
        let answers = match reply {
            Reply::Answers(answers) => answers,
            Reply::Totp(id) => {
                let code =
                    crate::credential_totp::generate(self.state, entry.workspace, entry.user, id)
                        .await
                        .map_err(|_| InteractionError::Rejected)?;
                vec![SshAnswer::new(code)]
            }
        };
        let valid = match self.authority {
            Authority::Native(access) => access.invalidated().await.is_none(),
            Authority::Browser(snapshot) => snapshot.valid(self.state).await,
        };
        if !valid
            || !entry.session_valid(self.state).await
            || entry.lock().status != Status::Submitting
        {
            return Err(InteractionError::Cancelled);
        }
        Ok(answers)
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Answers {
    round: usize,
    #[serde(default)]
    answers: Vec<String>,
    #[serde(default)]
    confirm_totp: bool,
}

impl Drop for Answers {
    fn drop(&mut self) {
        use zeroize::Zeroize;
        self.answers.zeroize();
    }
}

async fn list(browser: Browser, Extension(registry): Extension<Registry>) -> Json<Value> {
    let challenges: Vec<_> = registry
        .entries()
        .values()
        .filter(|e| e.user == browser.user)
        .filter_map(|e| e.view(&browser, false).ok())
        .collect();
    Json(json!({"challenges":challenges}))
}

async fn detail(
    browser: Browser,
    Extension(registry): Extension<Registry>,
    Path(id): Path<Uuid>,
) -> Result<Json<Value>, ApiError> {
    registry
        .find(id, &browser)?
        .view(&browser, true)
        .map(Json)
        .map_err(|e| browser.error(e))
}

async fn answer(
    browser: Browser,
    Extension(registry): Extension<Registry>,
    Path(id): Path<Uuid>,
    body: Result<Json<Answers>, JsonRejection>,
) -> Result<StatusCode, ApiError> {
    let entry = registry.find(id, &browser)?;
    let Json(input) =
        body.map_err(|_| browser.error(DomainError::validation("Invalid SSH response")))?;
    entry
        .answer(&browser, input)
        .map_err(|e| browser.error(e))?;
    Ok(StatusCode::NO_CONTENT)
}

async fn reject(
    browser: Browser,
    Extension(registry): Extension<Registry>,
    Path(id): Path<Uuid>,
) -> Result<StatusCode, ApiError> {
    registry
        .find(id, &browser)?
        .cancel(&browser, false)
        .map_err(|e| browser.error(e))?;
    Ok(StatusCode::NO_CONTENT)
}
