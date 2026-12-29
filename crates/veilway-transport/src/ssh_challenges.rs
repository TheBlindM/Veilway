//! In-memory SSH `keyboard-interactive` challenge registry isolated by the
//! initiating human principal `(issuer, subject)` across both `local` and `oidc`
//! modes (`ADR-0032`).
//!
//! Security invariants:
//! - Owned by [`AppState`] (zero process-wide `static` globals).
//! - Only an authenticated human control-plane browser session matching the
//!   initiating `(issuer, subject)` can inspect, answer, or reject a challenge;
//!   Agent DPoP tokens have zero access to these routes.
//! - Prompts and answers never enter `.vwrec` session recordings, terminal
//!   streams, or `LiveFeedHub`.

use std::{
    collections::{BTreeMap, HashMap},
    sync::{Arc, Mutex, MutexGuard},
    time::Duration,
};

use axum::{
    Extension, Json, Router,
    extract::{DefaultBodyLimit, Path, State, rejection::JsonRejection},
    http::{HeaderMap, StatusCode},
    routing::{get, post},
};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use tokio::{
    sync::{oneshot, watch},
    time::{Instant, sleep, timeout},
};
use uuid::Uuid;
use veilway_connect::{
    SshAnswer, SshChallenge, SshChallengeResponder, SshInteractionError, SshLoginError,
};
use veilway_domain::{
    Application, AuthorizedConnection, ConnectorId, CredentialId, DomainError, ErrorCode,
    Principal, SshInteractiveSettings, UserId, WorkspaceId, WorkspaceRole,
};
use veilway_persistence::AdminMutationContext;

use crate::{
    AppState, GatewayShutdown,
    admin_auth::AdminAuth,
    applications,
    connection_budget::ConnectionLimits,
    connection_lifecycle::ConnectionAccess,
    error::{ApiError, request_id_from},
    native_connection::{self, ssh},
    shutdown::draining_error,
};

mod totp;

/// Unified human identity `(issuer, subject)` owning an SSH interactive login.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct ChallengeActor {
    pub issuer: String,
    pub subject: String,
}

impl ChallengeActor {
    pub fn from_admin(ctx: &AdminMutationContext) -> Self {
        Self {
            issuer: ctx.issuer.clone(),
            subject: ctx.subject.clone(),
        }
    }

    pub(crate) async fn for_native(
        state: &AppState,
        access: &AuthorizedConnection,
        principal: &Principal,
    ) -> Result<Self, DomainError> {
        match &state.admin_auth {
            AdminAuth::Local(_) => Ok(Self {
                issuer: "veilway:local".into(),
                subject: access.user_id.to_string(),
            }),
            AdminAuth::Oidc(_) => {
                let record = state.store.get_installation(principal.agent_id).await?;
                Ok(Self {
                    issuer: record.installation.approved_by.issuer,
                    subject: record.installation.approved_by.subject,
                })
            }
        }
    }
}

pub(crate) fn routes() -> Router<AppState> {
    Router::new()
        .route("/account/ssh-challenges", get(list))
        .route("/account/ssh-challenges/{id}", get(detail))
        .route(
            "/account/ssh-challenges/{id}/answer",
            post(answer).layer(DefaultBodyLimit::max(64 * 1024)),
        )
        .route(
            "/account/ssh-challenges/{id}/confirm-totp",
            post(confirm_totp),
        )
        .route("/account/ssh-challenges/{id}/reject", post(reject))
        .route(
            "/workspaces/{slug}/applications/{id}/ssh-checks",
            post(start_check),
        )
        .route(
            "/workspaces/{slug}/applications/{id}/ssh-checks/{check_id}",
            get(read_check).delete(cancel_check),
        )
}

#[derive(Clone, Copy, PartialEq, Eq, Hash)]
struct TotpBreakerKey {
    app: ConnectorId,
    credential: CredentialId,
    revision: i64,
}

#[derive(Clone, Copy)]
struct RejectedTotpStep {
    step: i64,
    expires_at: i64,
}

struct SyncContinuationEntry {
    workspace_id: WorkspaceId,
    source_id: veilway_domain::ResourceSyncSourceId,
    actor: ChallengeActor,
    bearer_token: zeroize::Zeroizing<String>,
    expires: Instant,
}

#[derive(Default)]
pub struct SshChallengeRegistry {
    entries: Mutex<HashMap<Uuid, Arc<Entry>>>,
    /// Same-time-step upstream rejection circuit breaker (`ADR-0032`).
    rejected_totp_steps: Mutex<HashMap<TotpBreakerKey, RejectedTotpStep>>,
    /// Short-lived (120s) single-use post-MFA continuation tokens for multi-org sync (`ADR-0033`).
    sync_continuations: Mutex<HashMap<Uuid, SyncContinuationEntry>>,
}

#[derive(Clone, Copy, PartialEq, Eq, serde::Serialize)]
#[serde(rename_all = "snake_case")]
enum Purpose {
    Check,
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

#[derive(Clone, Serialize)]
struct ChallengeSummary {
    id: Uuid,
    connection_id: Uuid,
    purpose: Purpose,
    application_id: ConnectorId,
    application_name: String,
    config_version: u64,
    host: String,
    port: u16,
    user: String,
    host_key_sha256: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    device_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    device_name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    agent: Option<String>,
}

#[derive(Serialize)]
struct PromptView {
    text: String,
    echo: bool,
}

#[derive(Serialize)]
struct ChallengeView {
    #[serde(flatten)]
    summary: ChallengeSummary,
    round: usize,
    status: Status,
    expires_at: i64,
    #[serde(skip_serializing_if = "Option::is_none")]
    name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    instructions: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    prompts: Option<Vec<PromptView>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    confirm_totp: Option<bool>,
}

#[derive(Clone, Copy)]
struct AutoSubmittedTotp {
    credential: CredentialId,
    revision: i64,
    step: i64,
    expires_at: i64,
}

struct Entry {
    id: Uuid,
    actor: ChallengeActor,
    workspace: WorkspaceId,
    app: ConnectorId,
    purpose: Purpose,
    summary: ChallengeSummary,
    totp: Mutex<Option<totp::TotpBinding>>,
    auto_submitted_totp: Mutex<Option<AutoSubmittedTotp>>,
    progress: Mutex<Progress>,
    cancelled: watch::Sender<bool>,
}

struct Progress {
    session_id: Option<String>,
    status: Status,
    round: usize,
    waiting: Option<Waiting>,
    deadline: Option<Instant>,
    message: Option<String>,
    committing: bool,
    expires: Option<Instant>,
}

struct Waiting {
    challenge: SshChallenge,
    confirm_totp: Option<(usize, CredentialId)>,
    sender: oneshot::Sender<Vec<SshAnswer>>,
}

fn missing() -> DomainError {
    DomainError::not_found("SSH request not found")
}

fn stale() -> DomainError {
    DomainError::conflict("SSH request is no longer pending in this session")
}

/// Sanitize untrusted SSH server strings without collapsing non-empty prompts to empty.
fn clean(s: &str) -> String {
    s.chars()
        .map(|c| match c {
            '\n' | '\t' => c,
            '\u{061c}'
            | '\u{200e}'
            | '\u{200f}'
            | '\u{202a}'..='\u{202e}'
            | '\u{2066}'..='\u{2069}' => '\u{FFFD}',
            c if c.is_control() => '\u{FFFD}',
            _ => c,
        })
        .collect()
}

impl SshChallengeRegistry {
    pub fn new() -> Self {
        Self::default()
    }

    fn entries(&self) -> MutexGuard<'_, HashMap<Uuid, Arc<Entry>>> {
        let mut entries = self.entries.lock().unwrap_or_else(|e| e.into_inner());
        let now = Instant::now();
        entries.retain(|_, entry| entry.lock().expires.is_none_or(|expiry| expiry > now));
        entries
    }

    fn register(&self, entry: Entry, maximum: usize) -> Result<Arc<Entry>, DomainError> {
        let mut entries = self.entries();
        let mut active_for_actor = 0;
        let mut same_app = 0;
        for other in entries.values().filter(|e| e.actor == entry.actor) {
            let progress = other.lock();
            if progress.status.terminal() && progress.expires.is_some() {
                continue;
            }
            active_for_actor += 1;
            if other.app == entry.app {
                if entry.purpose == Purpose::Check && other.purpose == Purpose::Check {
                    return Err(DomainError::conflict("An SSH check is already running"));
                }
                same_app += 1;
            }
        }
        if entries.len() >= 2048 {
            entries.retain(|_, existing| {
                let progress = existing.lock();
                !(progress.status.terminal() && progress.expires.is_some())
            });
        }
        if active_for_actor >= 8 || same_app >= maximum || entries.len() >= 2048 {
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

    fn find(&self, id: Uuid, actor: &ChallengeActor) -> Result<Arc<Entry>, DomainError> {
        self.entries()
            .get(&id)
            .filter(|e| &e.actor == actor)
            .cloned()
            .ok_or_else(missing)
    }

    pub(crate) fn is_totp_step_rejected(
        &self,
        app: ConnectorId,
        credential: CredentialId,
        revision: i64,
        step: i64,
        now_unix: i64,
    ) -> bool {
        let mut map = self
            .rejected_totp_steps
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        map.retain(|_, rejected| rejected.expires_at > now_unix);
        map.get(&TotpBreakerKey {
            app,
            credential,
            revision,
        })
        .is_some_and(|rejected| rejected.step == step)
    }

    pub(crate) fn record_rejected_totp_step(
        &self,
        app: ConnectorId,
        credential: CredentialId,
        revision: i64,
        step: i64,
        expires_at: i64,
        now_unix: i64,
    ) {
        let mut map = self
            .rejected_totp_steps
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        map.retain(|_, rejected| rejected.expires_at > now_unix);
        if map.len() >= 4096 {
            map.clear();
        }
        map.insert(
            TotpBreakerKey {
                app,
                credential,
                revision,
            },
            RejectedTotpStep { step, expires_at },
        );
    }

    pub(crate) fn clear_rejected_totp_step(
        &self,
        app: ConnectorId,
        credential: CredentialId,
        revision: i64,
    ) {
        self.rejected_totp_steps
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove(&TotpBreakerKey {
                app,
                credential,
                revision,
            });
    }

    pub(crate) fn stash_sync_continuation(
        &self,
        workspace_id: WorkspaceId,
        source_id: veilway_domain::ResourceSyncSourceId,
        actor: ChallengeActor,
        bearer_token: zeroize::Zeroizing<String>,
    ) -> Uuid {
        let mut map = self
            .sync_continuations
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let now = Instant::now();
        map.retain(|_, entry| entry.expires > now);
        if map.len() >= 256 {
            map.clear();
        }
        let id = Uuid::new_v4();
        map.insert(
            id,
            SyncContinuationEntry {
                workspace_id,
                source_id,
                actor,
                bearer_token,
                expires: now + Duration::from_secs(120),
            },
        );
        id
    }

    pub(crate) fn take_sync_continuation(
        &self,
        id: Uuid,
        workspace_id: WorkspaceId,
        source_id: veilway_domain::ResourceSyncSourceId,
        actor: &ChallengeActor,
    ) -> Option<zeroize::Zeroizing<String>> {
        let mut map = self
            .sync_continuations
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let now = Instant::now();
        map.retain(|_, entry| entry.expires > now);
        let entry = map.remove(&id)?;
        if entry.workspace_id == workspace_id
            && entry.source_id == source_id
            && &entry.actor == actor
        {
            Some(entry.bearer_token)
        } else {
            None
        }
    }

    pub(crate) fn register_native(
        &self,
        id: Uuid,
        actor: ChallengeActor,
        app: &Application,
        owner_initiated: bool,
        principal: &Principal,
        audit: &veilway_domain::AuditContext,
    ) -> Result<InteractiveLogin, DomainError> {
        let mut entry = Entry::new(id, actor, app, Purpose::Connection, None, owner_initiated);
        entry.summary.device_id = Some(principal.agent_id.to_string());
        entry.summary.device_name = audit.device_name.as_deref().map(clean);
        entry.summary.agent = audit.client_type.as_deref().map(clean);
        Ok(InteractiveLogin(self.register(
            entry,
            ConnectionLimits::for_application(app).maximum,
        )?))
    }
}

impl Entry {
    fn new(
        id: Uuid,
        actor: ChallengeActor,
        app: &Application,
        purpose: Purpose,
        session_id: Option<String>,
        owner_initiated: bool,
    ) -> Self {
        let cfg = &app.config;
        let summary = ChallengeSummary {
            id,
            connection_id: id,
            purpose,
            application_id: app.id,
            application_name: clean(&app.name),
            config_version: app.config_version,
            host: cfg["host"].as_str().map(clean).unwrap_or_default(),
            port: cfg["port"]
                .as_u64()
                .and_then(|p| u16::try_from(p).ok())
                .unwrap_or(22),
            user: cfg["user"].as_str().map(clean).unwrap_or_default(),
            host_key_sha256: cfg["host_key_sha256"]
                .as_str()
                .map(clean)
                .unwrap_or_default(),
            device_id: None,
            device_name: None,
            agent: None,
        };
        Self {
            id,
            actor,
            workspace: app.workspace_id,
            app: app.id,
            purpose,
            summary,
            totp: Mutex::new(totp::TotpBinding::for_login(app, owner_initiated)),
            auto_submitted_totp: Mutex::new(None),
            progress: Mutex::new(Progress {
                session_id,
                status: Status::Pending,
                round: 0,
                waiting: None,
                deadline: None,
                message: None,
                committing: false,
                expires: None,
            }),
            cancelled: watch::channel(false).0,
        }
    }

    fn lock(&self) -> MutexGuard<'_, Progress> {
        self.progress.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn view(&self, session_id: Option<&str>, details: bool) -> Result<ChallengeView, DomainError> {
        let progress = self.lock();
        if progress.round == 0 {
            return Err(missing());
        }
        progress.check_session(session_id)?;
        if !progress.status.terminal() && progress.expired() {
            return Err(stale());
        }
        if !details && progress.status.terminal() {
            return Err(missing());
        }
        let remaining = progress
            .deadline
            .unwrap_or_else(Instant::now)
            .saturating_duration_since(Instant::now());
        let expires_at =
            time::OffsetDateTime::now_utc().unix_timestamp() + remaining.as_secs() as i64;
        let (name, instructions, prompts, confirm_totp) =
            if details && let Some(waiting) = &progress.waiting {
                let challenge = &waiting.challenge;
                (
                    Some(clean(&challenge.name)),
                    Some(clean(&challenge.instructions)),
                    Some(
                        challenge
                            .prompts
                            .iter()
                            .map(|p| PromptView {
                                text: clean(&p.text),
                                echo: p.echo,
                            })
                            .collect(),
                    ),
                    waiting.confirm_totp.map(|_| true),
                )
            } else {
                (None, None, None, None)
            };
        Ok(ChallengeView {
            summary: self.summary.clone(),
            round: progress.round,
            status: progress.status,
            expires_at,
            name,
            instructions,
            prompts,
            confirm_totp,
        })
    }

    fn answer(&self, session_id: Option<&str>, mut input: AnswerInput) -> Result<(), DomainError> {
        let mut p = self.lock();
        p.check_session(session_id)?;
        if p.round != input.round || p.expired() {
            return Err(stale());
        }
        let waiting = p.waiting.as_ref().ok_or_else(stale)?;
        waiting
            .challenge
            .validate_answers(&input.answers)
            .map_err(|_| DomainError::validation("Invalid SSH response count or size"))?;
        let answers: Vec<SshAnswer> = input.answers.drain(..).map(SshAnswer::new).collect();
        let waiting = p.waiting.take().ok_or_else(stale)?;
        if let Some(sid) = session_id {
            p.session_id = Some(sid.to_owned());
        }
        p.status = Status::Submitting;
        waiting.sender.send(answers).map_err(|_| stale())
    }

    async fn confirm_totp(
        &self,
        state: &AppState,
        session_id: Option<&str>,
        round: usize,
    ) -> Result<(), DomainError> {
        let (slot_index, credential, prompt_len) = {
            let p = self.lock();
            p.check_session(session_id)?;
            if p.round != round || p.expired() {
                return Err(stale());
            }
            let waiting = p.waiting.as_ref().ok_or_else(stale)?;
            let (slot_index, cred) = waiting.confirm_totp.ok_or_else(stale)?;
            (slot_index, cred, waiting.challenge.prompts.len())
        };
        let generated = crate::credential_totp::generate_for_application(
            state,
            self.workspace,
            self.app,
            credential,
        )
        .await?;
        let now_unix = time::OffsetDateTime::now_utc().unix_timestamp();
        if state.ssh_challenges.is_totp_step_rejected(
            self.app,
            credential,
            generated.revision,
            generated.step,
            now_unix,
        ) {
            return Err(DomainError::conflict(
                "This TOTP code was already rejected in the current time step; wait for the next step or rotate the credential",
            ));
        }
        let mut answers: Vec<SshAnswer> = (0..prompt_len)
            .map(|_| SshAnswer::new(String::new()))
            .collect();
        if let Some(slot) = answers.get_mut(slot_index) {
            *slot = SshAnswer::new(generated.code.as_str().to_owned());
        }
        let mut p = self.lock();
        p.check_session(session_id)?;
        if p.round != round || p.expired() {
            return Err(stale());
        }
        let waiting = p.waiting.take().ok_or_else(stale)?;
        if let Some(sid) = session_id {
            p.session_id = Some(sid.to_owned());
        }
        p.status = Status::Submitting;
        *self
            .auto_submitted_totp
            .lock()
            .unwrap_or_else(|e| e.into_inner()) = Some(AutoSubmittedTotp {
            credential,
            revision: generated.revision,
            step: generated.step,
            expires_at: generated.expires_at,
        });
        waiting.sender.send(answers).map_err(|_| stale())
    }

    fn cancel(&self, session_id: Option<&str>, is_check: bool) -> Result<(), DomainError> {
        let mut p = self.lock();
        p.check_session(session_id)?;
        if p.committing || p.status.terminal() || (!is_check && p.round == 0) {
            return Err(stale());
        }
        if let Some(sid) = session_id {
            p.session_id = Some(sid.to_owned());
        }
        p.finish(Status::Cancelled, None);
        self.cancelled.send_replace(true);
        Ok(())
    }

    async fn session_valid(&self, state: &AppState) -> bool {
        let session = self.lock().session_id.clone();
        match session {
            Some(id) => matches!(
                timeout(
                    Duration::from_secs(2),
                    state
                        .store
                        .admin_session_active(&id, &self.actor.issuer, &self.actor.subject)
                )
                .await,
                Ok(Ok(true))
            ),
            None => true,
        }
    }
}

impl Progress {
    fn check_session(&self, caller_session_id: Option<&str>) -> Result<(), DomainError> {
        if let Some(bound) = &self.session_id
            && caller_session_id != Some(bound.as_str())
        {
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

pub(crate) struct InteractiveLogin(Arc<Entry>);

impl Drop for InteractiveLogin {
    fn drop(&mut self) {
        self.0.lock().finish(Status::Failed, None);
    }
}

impl InteractiveLogin {
    pub(crate) fn responder<'a>(
        &'a self,
        state: &'a AppState,
        access: &'a ConnectionAccess<'a>,
    ) -> NativeResponder<'a> {
        NativeResponder {
            login: self,
            state,
            authority: Authority::Native(access),
        }
    }

    pub(crate) async fn cancelled(&self, state: &AppState) {
        let mut rx = self.0.cancelled.subscribe();
        loop {
            if *rx.borrow_and_update() || !self.0.session_valid(state).await {
                return;
            }
            tokio::select! {
                _ = sleep(Duration::from_secs(1)) => {},
                res = rx.changed() => if res.is_err() || *rx.borrow() { return; },
            }
        }
    }

    pub(crate) async fn commit(&self, state: &AppState) -> bool {
        if !self.0.session_valid(state).await {
            return false;
        }
        let mut p = self.0.lock();
        if p.status.terminal() {
            return false;
        }
        p.committing = true;
        true
    }

    pub(crate) fn success(&self, state: &AppState) {
        if let Some(submitted) = self
            .0
            .auto_submitted_totp
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .take()
        {
            state.ssh_challenges.clear_rejected_totp_step(
                self.0.app,
                submitted.credential,
                submitted.revision,
            );
        }
        self.0.lock().finish(Status::Succeeded, None);
    }

    pub(crate) fn record_totp_rejection(&self, state: &AppState) {
        let submitted = *self
            .0
            .auto_submitted_totp
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        if let Some(submitted) = submitted {
            let now_unix = time::OffsetDateTime::now_utc().unix_timestamp();
            state.ssh_challenges.record_rejected_totp_step(
                self.0.app,
                submitted.credential,
                submitted.revision,
                submitted.step,
                submitted.expires_at,
                now_unix,
            );
        }
    }
}

enum Authority<'a> {
    Native(&'a ConnectionAccess<'a>),
    Check(&'a CheckSnapshot),
}

pub(crate) struct NativeResponder<'a> {
    login: &'a InteractiveLogin,
    state: &'a AppState,
    authority: Authority<'a>,
}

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
impl SshChallengeResponder for NativeResponder<'_> {
    async fn respond(
        &self,
        challenge: SshChallenge,
        deadline: Instant,
    ) -> Result<Vec<SshAnswer>, SshInteractionError> {
        let entry = &self.login.0;
        let pre_valid = match self.authority {
            Authority::Native(access) => access.invalidated().await.is_none(),
            Authority::Check(snapshot) => snapshot.valid(self.state).await,
        };
        if !pre_valid || !entry.session_valid(self.state).await {
            return Err(SshInteractionError::Cancelled);
        }

        let action = {
            let mut guard = entry.totp.lock().unwrap_or_else(|e| e.into_inner());
            guard
                .as_mut()
                .map(|b| b.next(&challenge))
                .unwrap_or(totp::TotpAction::Manual)
        };
        let mut confirm_slot = None;
        match action {
            totp::TotpAction::SelectOption { slot_index, choice } => {
                let mut answers: Vec<SshAnswer> = challenge
                    .prompts
                    .iter()
                    .map(|_| SshAnswer::new(String::new()))
                    .collect();
                if let Some(slot) = answers.get_mut(slot_index) {
                    *slot = SshAnswer::new(choice.to_string());
                }
                return Ok(answers);
            }
            totp::TotpAction::Generate {
                slot_index,
                credential,
            } => {
                let generated = crate::credential_totp::generate_for_application(
                    self.state,
                    entry.workspace,
                    entry.app,
                    credential,
                )
                .await
                .map_err(|_| SshInteractionError::Rejected)?;
                let now_unix = time::OffsetDateTime::now_utc().unix_timestamp();
                if self.state.ssh_challenges.is_totp_step_rejected(
                    entry.app,
                    credential,
                    generated.revision,
                    generated.step,
                    now_unix,
                ) {
                    return Err(SshInteractionError::Rejected);
                }
                *entry
                    .auto_submitted_totp
                    .lock()
                    .unwrap_or_else(|e| e.into_inner()) = Some(AutoSubmittedTotp {
                    credential,
                    revision: generated.revision,
                    step: generated.step,
                    expires_at: generated.expires_at,
                });
                let mut answers: Vec<SshAnswer> = challenge
                    .prompts
                    .iter()
                    .map(|_| SshAnswer::new(String::new()))
                    .collect();
                if let Some(slot) = answers.get_mut(slot_index) {
                    *slot = SshAnswer::new(generated.code.as_str().to_owned());
                }
                return Ok(answers);
            }
            totp::TotpAction::Confirm {
                slot_index,
                credential,
            } => {
                confirm_slot = Some((slot_index, credential));
            }
            totp::TotpAction::Manual => {
                self.login.record_totp_rejection(self.state);
            }
        }

        let round = challenge.round;
        let receiver = {
            let mut p = entry.lock();
            if p.status.terminal()
                || p.waiting.is_some()
                || p.committing
                || p.round >= challenge.round
            {
                return Err(SshInteractionError::Cancelled);
            }
            let (sender, receiver) = oneshot::channel();
            p.deadline = Some(deadline);
            p.status = Status::Waiting;
            p.round = round;
            p.waiting = Some(Waiting {
                challenge,
                confirm_totp: confirm_slot,
                sender,
            });
            receiver
        };
        let answers = {
            let _pending = PendingRound(entry, round);
            receiver.await.map_err(|_| SshInteractionError::Cancelled)?
        };
        let valid = match self.authority {
            Authority::Native(access) => access.invalidated().await.is_none(),
            Authority::Check(snapshot) => snapshot.valid(self.state).await,
        };
        if !valid
            || !entry.session_valid(self.state).await
            || entry.lock().status != Status::Submitting
        {
            return Err(SshInteractionError::Cancelled);
        }
        Ok(answers)
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct AnswerInput {
    round: usize,
    #[serde(default)]
    answers: Vec<String>,
}

impl Drop for AnswerInput {
    fn drop(&mut self) {
        use zeroize::Zeroize;
        self.answers.zeroize();
    }
}

async fn list(
    State(state): State<AppState>,
    Extension(context): Extension<AdminMutationContext>,
) -> Json<Value> {
    let actor = ChallengeActor::from_admin(&context);
    let session_id = context.session_id.as_deref();
    let challenges: Vec<_> = state
        .ssh_challenges
        .entries()
        .values()
        .filter(|e| e.actor == actor)
        .filter_map(|e| e.view(session_id, false).ok())
        .collect();
    Json(json!({ "challenges": challenges }))
}

async fn detail(
    State(state): State<AppState>,
    Extension(context): Extension<AdminMutationContext>,
    headers: HeaderMap,
    Path(id): Path<Uuid>,
) -> Result<Json<ChallengeView>, ApiError> {
    let fail = |e| ApiError::new(e, request_id_from(&headers));
    let actor = ChallengeActor::from_admin(&context);
    let entry = state.ssh_challenges.find(id, &actor).map_err(fail)?;
    entry
        .view(context.session_id.as_deref(), true)
        .map(Json)
        .map_err(fail)
}

async fn answer(
    State(state): State<AppState>,
    Extension(context): Extension<AdminMutationContext>,
    headers: HeaderMap,
    Path(id): Path<Uuid>,
    body: Result<Json<AnswerInput>, JsonRejection>,
) -> Result<StatusCode, ApiError> {
    let fail = |e| ApiError::new(e, request_id_from(&headers));
    let actor = ChallengeActor::from_admin(&context);
    let entry = state.ssh_challenges.find(id, &actor).map_err(fail)?;
    let Json(input) = body.map_err(|_| fail(DomainError::validation("Invalid SSH response")))?;
    entry
        .answer(context.session_id.as_deref(), input)
        .map_err(fail)?;
    Ok(StatusCode::NO_CONTENT)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ConfirmTotpInput {
    round: usize,
}

async fn confirm_totp(
    State(state): State<AppState>,
    Extension(context): Extension<AdminMutationContext>,
    headers: HeaderMap,
    Path(id): Path<Uuid>,
    body: Result<Json<ConfirmTotpInput>, JsonRejection>,
) -> Result<StatusCode, ApiError> {
    let fail = |e| ApiError::new(e, request_id_from(&headers));
    let actor = ChallengeActor::from_admin(&context);
    let entry = state.ssh_challenges.find(id, &actor).map_err(fail)?;
    let Json(input) = body.map_err(|_| fail(DomainError::validation("Invalid SSH response")))?;
    entry
        .confirm_totp(&state, context.session_id.as_deref(), input.round)
        .await
        .map_err(fail)?;
    Ok(StatusCode::NO_CONTENT)
}

async fn reject(
    State(state): State<AppState>,
    Extension(context): Extension<AdminMutationContext>,
    headers: HeaderMap,
    Path(id): Path<Uuid>,
) -> Result<StatusCode, ApiError> {
    let fail = |e| ApiError::new(e, request_id_from(&headers));
    let actor = ChallengeActor::from_admin(&context);
    let entry = state.ssh_challenges.find(id, &actor).map_err(fail)?;
    entry
        .cancel(context.session_id.as_deref(), false)
        .map_err(fail)?;
    Ok(StatusCode::NO_CONTENT)
}

struct CheckSnapshot {
    app: Application,
    versions: BTreeMap<String, String>,
    local_owner: Option<UserId>,
}

impl CheckSnapshot {
    async fn load(
        state: &AppState,
        context: &AdminMutationContext,
        slug: &str,
        id: ConnectorId,
    ) -> Result<Self, DomainError> {
        let ws = state.store.get_workspace_by_slug(slug).await?;
        let app = state
            .store
            .get_application(ws.id, id)
            .await?
            .ok_or_else(missing)?;
        if app.type_id != ssh::TYPE {
            return Err(missing());
        }
        let local_owner = match &state.admin_auth {
            AdminAuth::Local(_) => {
                let user: UserId = context
                    .subject
                    .parse()
                    .map_err(|_| DomainError::capability_denied("Account required"))?;
                if app.owner_user_id != Some(user) {
                    return Err(missing());
                }
                native_connection::require_personal_scope(&app, &ws)?;
                state
                    .store
                    .require_workspace_role(ws.id, user, WorkspaceRole::Owner)
                    .await?;
                Some(user)
            }
            AdminAuth::Oidc(_) => None,
        };
        let settings = SshInteractiveSettings::from_application(&app)?;
        if !settings.is_interactive() {
            return Err(missing());
        }
        let definition = native_connection::declaration_for(&app.type_id).ok_or_else(missing)?;
        let kinds = state.store.application_credential_kinds(&app).await?;
        app.validate_against_type(&definition, &kinds, true)?;
        let versions = state.store.application_credential_versions(&app).await?;
        Ok(Self {
            app,
            versions,
            local_owner,
        })
    }

    async fn valid(&self, state: &AppState) -> bool {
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
        if let Some(owner) = self.local_owner {
            state
                .store
                .require_workspace_role(app.workspace_id, owner, WorkspaceRole::Owner)
                .await?;
            if current.owner_user_id != Some(owner) {
                return Ok(false);
            }
        }
        Ok(current.type_id == ssh::TYPE
            && current.config_version == app.config_version
            && current.policy == app.policy
            && state
                .store
                .application_credential_versions(&current)
                .await?
                == self.versions)
    }

    async fn invalidated(&self, state: &AppState) {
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

async fn start_check(
    State(state): State<AppState>,
    Extension(context): Extension<AdminMutationContext>,
    Extension(shutdown): Extension<GatewayShutdown>,
    headers: HeaderMap,
    Path((slug, id)): Path<(String, ConnectorId)>,
) -> Result<(StatusCode, Json<Value>), ApiError> {
    let fail = |e| ApiError::new(e, request_id_from(&headers));
    let tracked = shutdown
        .track_tunnel()
        .ok_or_else(|| fail(draining_error()))?;
    let snapshot = CheckSnapshot::load(&state, &context, &slug, id)
        .await
        .map_err(fail)?;
    let check_id = Uuid::new_v4();
    let actor = ChallengeActor::from_admin(&context);
    let entry = Entry::new(
        check_id,
        actor,
        &snapshot.app,
        Purpose::Check,
        context.session_id.clone(),
        true,
    );
    let login = InteractiveLogin(
        state
            .ssh_challenges
            .register(
                entry,
                ConnectionLimits::for_application(&snapshot.app).maximum,
            )
            .map_err(fail)?,
    );
    tokio::spawn(async move {
        let _tracked = tracked;
        run_check(&login, &state, &snapshot, &shutdown).await;
        let status = {
            let mut p = login.0.lock();
            p.finish(Status::Failed, None);
            p.status
        };
        let mut event = applications::management_event(
            &context,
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
        Json(json!({ "check_id": check_id, "status": "pending" })),
    ))
}

async fn run_check(
    login: &InteractiveLogin,
    state: &AppState,
    snapshot: &CheckSnapshot,
    shutdown: &GatewayShutdown,
) {
    let started = std::time::Instant::now();
    let responder = NativeResponder {
        login,
        state,
        authority: Authority::Check(snapshot),
    };
    let connected = tokio::select! {
        biased;
        _ = shutdown.requested() => return,
        _ = login.cancelled(state) => return,
        _ = snapshot.invalidated(state) => return,
        result = ssh::connect(state, &snapshot.app, false, Some(&responder)) => {
            if matches!(&result, Err(SshLoginError::Interaction(_))) {
                login.record_totp_rejection(state);
            }
            result.map(drop).map_err(DomainError::from)
        }
    };
    if !snapshot.valid(state).await || !login.commit(state).await {
        return;
    }
    let state_value = match &connected {
        Ok(()) => veilway_domain::ApplicationConnectionState::Connected {
            checked_config_version: snapshot.app.config_version,
            checked_at: time::OffsetDateTime::now_utc(),
            latency_ms: Some(started.elapsed().as_millis() as u64),
            message: None,
        },
        Err(error) => veilway_domain::ApplicationConnectionState::Failed {
            checked_config_version: snapshot.app.config_version,
            checked_at: time::OffsetDateTime::now_utc(),
            message: error.message.chars().take(256).collect(),
            connection: error.connection.clone(),
        },
    };
    let persisted = state
        .store
        .set_checked_application_connection_state(
            snapshot.app.workspace_id,
            snapshot.app.id,
            snapshot.app.config_version,
            Some(&snapshot.versions),
            state_value,
        )
        .await
        .and(connected);
    state.store.notify_connection_change();
    match persisted {
        Ok(()) => login.success(state),
        Err(error) => login.0.lock().finish(
            Status::Failed,
            Some(error.message.chars().take(256).collect()),
        ),
    }
}

async fn check_status_response(
    state: &AppState,
    context: &AdminMutationContext,
    headers: &HeaderMap,
    slug: &str,
    app: ConnectorId,
    check: Uuid,
    cancel: bool,
) -> Result<Json<Value>, ApiError> {
    let fail = |e| ApiError::new(e, request_id_from(headers));
    let ws = state
        .store
        .get_workspace_by_slug(slug)
        .await
        .map_err(fail)?;
    let actor = ChallengeActor::from_admin(context);
    let entry = state.ssh_challenges.find(check, &actor).map_err(fail)?;
    if entry.purpose != Purpose::Check || entry.workspace != ws.id || entry.app != app {
        return Err(fail(missing()));
    }
    let session_id = context.session_id.as_deref();
    if cancel {
        entry.cancel(session_id, true).map_err(fail)?;
    }
    let p = entry.lock();
    p.check_session(session_id).map_err(fail)?;
    let mut body = json!({
        "check_id": check,
        "status": if p.status.terminal() { p.status } else { Status::Pending },
    });
    if p.round != 0 && !p.status.terminal() {
        body["challenge_id"] = json!(check);
    }
    if let Some(message) = &p.message {
        body["message"] = json!(message);
    }
    Ok(Json(body))
}

async fn read_check(
    State(state): State<AppState>,
    Extension(context): Extension<AdminMutationContext>,
    headers: HeaderMap,
    Path((slug, app, check)): Path<(String, ConnectorId, Uuid)>,
) -> Result<Json<Value>, ApiError> {
    check_status_response(&state, &context, &headers, &slug, app, check, false).await
}

async fn cancel_check(
    State(state): State<AppState>,
    Extension(context): Extension<AdminMutationContext>,
    headers: HeaderMap,
    Path((slug, app, check)): Path<(String, ConnectorId, Uuid)>,
) -> Result<Json<Value>, ApiError> {
    check_status_response(&state, &context, &headers, &slug, app, check, true).await
}
