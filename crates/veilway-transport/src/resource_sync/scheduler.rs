//! Background scheduled resource sync runner & 300-second SQLite lease coordinator (`Ticket 3-03`).

use std::time::Duration;

use time::OffsetDateTime;
use veilway_domain::{ResourceSyncSourceId, WorkspaceId};
use veilway_persistence::{
    AdminAuthEvent,
    resource_sync::{
        CommitResourceSyncInput, CommittedResourceSync, RESOURCE_SYNC_LEASE_DURATION_SECONDS,
        SyncedApplicationCandidate,
    },
};

use crate::{AppState, GatewayShutdown};

use super::{
    ResourceSyncAuthInput,
    http_client::SYNC_REQUEST_TIMEOUT,
    provider::{ProviderContext, ResourceSyncError, SyncErrorCode, provider_for_kind},
};

const SCHEDULER_POLL_INTERVAL: Duration = Duration::from_secs(15);
const SCHEDULER_BATCH_LIMIT: u32 = 32;

/// Execute one due scheduled sync source using its bound `access_key` credential,
/// a 300-second SQLite mutual-exclusion lease, and a 240-second execution deadline.
pub(crate) async fn execute_scheduled_source_once(
    state: &AppState,
    workspace_id: WorkspaceId,
    source_id: ResourceSyncSourceId,
) -> bool {
    let now_epoch = OffsetDateTime::now_utc().unix_timestamp();
    let Ok((source, lease_token)) = state
        .store
        .acquire_resource_sync_lease(
            workspace_id,
            source_id,
            now_epoch,
            RESOURCE_SYNC_LEASE_DURATION_SECONDS,
        )
        .await
    else {
        return false;
    };

    if !source.schedule_enabled {
        let _ = state
            .store
            .release_resource_sync_lease(workspace_id, source_id, &lease_token)
            .await;
        return false;
    }

    let Some(ak_id) = source.access_key_credential_id else {
        let _ = state
            .store
            .fail_resource_sync_lease(
                workspace_id,
                source_id,
                &lease_token,
                SyncErrorCode::CredentialDisabled.as_str(),
                "Scheduled sync paused because no access_key credential is bound",
                true,
                false,
                OffsetDateTime::now_utc().unix_timestamp(),
            )
            .await;
        return true;
    };

    let auth = ResourceSyncAuthInput::AccessKey {
        credential_id: Some(ak_id.to_string()),
    };

    let run_outcome: Result<CommittedResourceSync, ResourceSyncError> =
        match tokio::time::timeout(SYNC_REQUEST_TIMEOUT, async {
            let provider =
                provider_for_kind(&source.provider_kind).map_err(ResourceSyncError::from_domain)?;
            let ctx = ProviderContext {
                state,
                workspace_id,
                source: &source,
                auth: &auth,
                actor: None,
            };
            let snapshot = provider
                .fetch_snapshot(&ctx, source.organization_id.as_deref())
                .await?;
            let mapped: Vec<SyncedApplicationCandidate> = snapshot
                .candidates
                .into_iter()
                .map(SyncedApplicationCandidate::from)
                .collect();
            let commit_now = OffsetDateTime::now_utc().unix_timestamp();
            let audit = AdminAuthEvent {
                id: uuid::Uuid::now_v7().to_string(),
                issuer: Some("veilway:scheduler".into()),
                subject: Some(source.created_by.clone()),
                session_id: None,
                action: "resource_sync_source.scheduled_synced".into(),
                outcome: "success".into(),
                method: Some("POST".into()),
                route: Some(format!(
                    "/api/v1/workspaces/{{slug}}/resource-sync-sources/{source_id}/sync"
                )),
                request_id: uuid::Uuid::now_v7().to_string(),
                occurred_at: commit_now,
                workspace_id: Some(workspace_id),
                capability_id: None,
            };
            state
                .store
                .commit_resource_sync_snapshot(CommitResourceSyncInput {
                    workspace_id,
                    source_id,
                    lease_token: &lease_token,
                    organization_id: Some(snapshot.directory.organization.id),
                    organization_name: Some(snapshot.directory.organization.name),
                    save_organization: true,
                    candidates: &mapped,
                    folders: &snapshot.directory.folders,
                    folder_mappings: None,
                    preview: false,
                    skipped_count: snapshot.skipped_count,
                    now_epoch: commit_now,
                    audit: Some(&audit),
                })
                .await
                .map_err(ResourceSyncError::from_domain)
        })
        .await
        {
            Ok(inner) => inner,
            Err(_) => Err(ResourceSyncError::upstream_unreachable(
                "Scheduled resource sync exceeded the 240-second timeout",
            )),
        };

    if let Err(err) = run_outcome {
        let (code, message) = match err {
            ResourceSyncError::OrganizationSelectionRequired { .. } => (
                SyncErrorCode::OrgForbidden,
                "Scheduled sync paused because upstream requires explicit organization selection"
                    .to_string(),
            ),
            ResourceSyncError::Validation(_) if !source.folder_mappings.is_empty() => (
                SyncErrorCode::ConfigChanged,
                "Scheduled sync paused. Review folder mappings and destination policies."
                    .to_string(),
            ),
            other => other.persisted_code_and_message().unwrap_or((
                SyncErrorCode::ProtocolError,
                "Scheduled resource sync failed".to_string(),
            )),
        };
        let auto_pause = code.auto_pauses_schedule();
        let _ = state
            .store
            .fail_resource_sync_lease(
                workspace_id,
                source_id,
                &lease_token,
                code.as_str(),
                &message,
                auto_pause,
                !auto_pause,
                OffsetDateTime::now_utc().unix_timestamp(),
            )
            .await;
    }

    true
}

/// Poll and execute all currently due scheduled resource sync sources once.
/// Returns the number of due sources claimed and processed in this pass.
pub async fn run_due_resource_syncs_once(state: &AppState) -> usize {
    let now_epoch = OffsetDateTime::now_utc().unix_timestamp();
    let Ok(due) = state
        .store
        .list_due_resource_sync_sources(now_epoch, SCHEDULER_BATCH_LIMIT)
        .await
    else {
        return 0;
    };

    let mut processed = 0usize;
    for (workspace_id, source_id) in due {
        if execute_scheduled_source_once(state, workspace_id, source_id).await {
            processed += 1;
        }
    }
    processed
}

/// Spawn the periodic background resource sync scheduler loop tied to `GatewayShutdown`.
pub fn spawn_resource_sync_scheduler(
    state: AppState,
    shutdown: GatewayShutdown,
) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        let mut interval = tokio::time::interval(SCHEDULER_POLL_INTERVAL);
        interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        loop {
            tokio::select! {
                biased;
                () = shutdown.requested() => break,
                _ = interval.tick() => {
                    let _ = run_due_resource_syncs_once(&state).await;
                }
            }
        }
    })
}
