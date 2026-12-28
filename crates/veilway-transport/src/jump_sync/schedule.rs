//! Only an already verified, explicitly scheduled access key can run here.
//! The worker holds no login or key between runs. A fresh invocation checks
//! the owner, application, credential, upstream identity and selected org.
use super::{
    AppState, Client, DomainError, ErrorCode, GatewayShutdown, LocalBrowser, Login, Registry,
    Scope, Site, catalog, credential_error, draining_error, management_event,
    organization::Organization, saved, summary, timed_out, validate_session,
};
use crate::admin_auth::AdminAuth;
use futures_util::{StreamExt, stream};
use serde_json::{Value, json};
use std::sync::Arc;
use time::OffsetDateTime;
use tokio::time::{Duration, sleep, timeout};
use uuid::Uuid;
use veilway_domain::{CredentialKind, SshProfile};
use veilway_persistence::{AdminAuthEvent, JumpSyncPlan, JumpSyncSchedule, JumpSyncWrite};

const CONFIG: &str = "JumpServer sync configuration changed. Set up automatic sync again";

pub(crate) fn status(task: &JumpSyncSchedule) -> Value {
    json!({
        "id":task.id, "credential_id":task.credential_id, "credential_name":task.credential_name,
        "organization":{"id":task.org_id, "name":task.org_name},
        "base_url":task.base_url, "interval_minutes":task.interval_minutes,
        "last_synced_at":task.last_synced_at, "next_run_at":task.next_run_at,
        "last_error":task.last_error, "paused":task.paused,
    })
}

impl Registry {
    pub(crate) fn start(&self, state: &AppState, shutdown: &GatewayShutdown) {
        if !matches!(state.admin_auth, AdminAuth::Local(_)) {
            return;
        }
        let Ok(runtime) = tokio::runtime::Handle::try_current() else {
            return;
        };
        let weak = Arc::downgrade(&self.0);
        let state = state.clone();
        let shutdown = shutdown.clone();
        runtime.spawn(async move {
            loop {
                tokio::select! {
                    biased;
                    _ = shutdown.requested()=> return,
                    _ = sleep(Duration::from_secs(10))=>{}
                }
                let Some(registry) = weak.upgrade().map(Registry) else {
                    return;
                };
                let Ok(due) = state.store.due_jump_syncs().await else {
                    tracing::warn!("Unable to check JumpServer sync schedules");
                    continue;
                };
                let tick = stream::iter(due).for_each_concurrent(4, |(app, user, id)| {
                    let (registry, state, shutdown) = (&registry, &state, &shutdown);
                    async move {
                        let Ok(_permit) = registry.acquire(app) else {
                            return;
                        };
                        let Ok(task) = state.store.claim_jump_sync(app, user, id, false).await
                        else {
                            return;
                        };
                        let _ = execute(state, &task, None, shutdown).await;
                    }
                });
                tokio::select! {
                    _ = shutdown.requested() => return,
                    _ = tick => {}
                }
            }
        });
    }
}

fn category(error: &DomainError) -> &'static str {
    if error.message == credential_error().message || error.code == ErrorCode::CredentialDisabled {
        return "credential";
    }
    match error.code {
        ErrorCode::ValidationFailed | ErrorCode::AuthRequired => "authentication",
        ErrorCode::CapabilityDenied => "permission",
        ErrorCode::ResourceNotFound | ErrorCode::Conflict => "configuration",
        _ => "upstream",
    }
}

pub(super) async fn execute(
    state: &AppState,
    task: &JumpSyncSchedule,
    browser: Option<&LocalBrowser>,
    shutdown: &GatewayShutdown,
) -> Result<Value, DomainError> {
    let result = tokio::select! {
        biased;
        _=shutdown.requested()=> Err(draining_error()),
        _=cancelled(state,task)=> Err(DomainError::conflict(CONFIG)),
        result=timeout(Duration::from_secs(240),run(state,task,browser))=>result.unwrap_or_else(|_|Err(timed_out())),
    };
    if let Err(error) = &result {
        let reason = category(error);
        tracing::warn!(reason, "JumpServer scheduled sync failed");
        state.store.fail_jump_sync(task, reason).await?;
    }
    result
}

async fn cancelled(state: &AppState, task: &JumpSyncSchedule) {
    loop {
        sleep(Duration::from_secs(3)).await;
        if !state
            .store
            .jump_sync_claim_active(task)
            .await
            .unwrap_or(false)
        {
            return;
        }
    }
}

async fn run(
    state: &AppState,
    task: &JumpSyncSchedule,
    browser: Option<&LocalBrowser>,
) -> Result<Value, DomainError> {
    let app = state
        .store
        .get_application(task.workspace, task.app)
        .await?
        .filter(|app| {
            app.owner_user_id == Some(task.user)
                && app.config_version == task.config_version
                && app.policy.enabled
                && app.connection_state.permits_execution(task.config_version)
        })
        .ok_or_else(|| DomainError::conflict(CONFIG))?;
    if let Some(browser) = browser {
        validate_session(state, browser, &app).await?;
    }
    let profile = SshProfile::parse(&app.config)?;
    let (credential, material) = saved(
        state,
        &app,
        task.user,
        task.credential_id,
        CredentialKind::AccessKey,
    )
    .await?;
    let site = Site::parse(
        &task.base_url,
        task.ca_pem.clone(),
        task.http_consent,
        false,
    )
    .await?;
    let client = Client::new(state, &app, &site).await?;
    let mut login = Login::new(None);
    login
        .use_saved(&client, profile.login_user(), material, false)
        .await?;
    if !state.store.jump_sync_claim_active(task).await? {
        return Err(DomainError::conflict(CONFIG));
    }
    let auth = login.authorization().ok_or_else(credential_error)?;
    let scope = Scope::Selected {
        user: task.upstream_user,
        organization: Organization::for_sync(task.org_id, task.org_name.clone()),
    }
    .resolve(&client, &profile, auth, None)
    .await?;
    let org = scope.selected().ok_or_else(super::invalid_response)?;
    let snapshot = catalog::fetch(&client, &profile, auth, org).await?;
    drop(client);
    drop(login);
    let audit = if let Some(browser) = browser {
        validate_session(state, browser, &app).await?;
        management_event(
            &browser.context,
            app.workspace_id,
            "jumpserver.sync.run",
            app.id,
            "/assets/sync",
        )
    } else {
        AdminAuthEvent {
            id: Uuid::now_v7().to_string(),
            issuer: Some("veilway:local".into()),
            subject: Some(task.user.to_string()),
            session_id: None,
            action: "jumpserver.sync.automatic".into(),
            outcome: "success".into(),
            method: None,
            route: Some(format!(
                "/api/v1/workspaces/{{slug}}/applications/{}/assets/sync",
                app.id
            )),
            request_id: Uuid::now_v7().to_string(),
            occurred_at: OffsetDateTime::now_utc().unix_timestamp(),
            workspace_id: Some(app.workspace_id),
            capability_id: None,
        }
    };
    let write = JumpSyncWrite {
        credential,
        plan: JumpSyncPlan::Complete {
            schedule: task,
            org_name: &org.name,
        },
    };
    let result = state
        .store
        .sync_jump_assets_with_credential(&app, task.user, org.id, &snapshot.rows, &audit, write)
        .await?;
    Ok(summary(&snapshot, org, result))
}
