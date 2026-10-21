//! Committed capability admission using database time and a fixed UTC minute.
//! Lock order is workspace, selected capability, then its bounded usage row.

use sqlx::{Any, Row, Transaction};
use time::OffsetDateTime;
use veilway_domain::{CapabilityId, Decision, DomainError, ErrorCode, Principal, WorkspaceId};
use veilway_policy::{ExecutionContext, ExecutionDenied, Intent, evaluate};

use crate::DatabaseStore;
use crate::store::row_to_capability;

fn database_error(_: sqlx::Error) -> DomainError {
    tracing::error!("capability admission database operation failed");
    DomainError::internal()
}

/// Also used by capability creation so a new grant cannot race selection.
pub(crate) async fn lock_workspace(
    tx: &mut Transaction<'_, Any>,
    workspace_id: WorkspaceId,
) -> Result<bool, DomainError> {
    // This must be the first statement on SQLite: acquire write ownership
    // before reading rather than trying to upgrade a stale read snapshot.
    Ok(sqlx::query(
        "UPDATE workspaces SET quota_observed_epoch = quota_observed_epoch WHERE id = $1",
    )
    .bind(workspace_id.to_string())
    .execute(&mut **tx)
    .await
    .map_err(database_error)?
    .rows_affected()
        == 1)
}

pub(crate) async fn observe_time(
    tx: &mut Transaction<'_, Any>,
    workspace_id: WorkspaceId,
) -> Result<OffsetDateTime, DomainError> {
    let epoch: i64 = sqlx::query_scalar("SELECT epoch_seconds FROM capability_quota_clock")
        .fetch_one(&mut **tx)
        .await
        .map_err(database_error)?;
    let observed: i64 =
        sqlx::query_scalar("SELECT quota_observed_epoch FROM workspaces WHERE id = $1")
            .bind(workspace_id.to_string())
            .fetch_one(&mut **tx)
            .await
            .map_err(database_error)?;
    if observed < 0 || epoch < observed {
        return Err(DomainError::new(
            ErrorCode::UpstreamUnavailable,
            "capability admission clock is unavailable",
        ));
    }
    let now = OffsetDateTime::from_unix_timestamp(epoch).map_err(|_| DomainError::internal())?;
    sqlx::query("UPDATE workspaces SET quota_observed_epoch = $1 WHERE id = $2")
        .bind(epoch)
        .bind(workspace_id.to_string())
        .execute(&mut **tx)
        .await
        .map_err(database_error)?;
    Ok(now)
}

fn policy_denial(principal: &Principal, now: OffsetDateTime) -> DomainError {
    if principal.session_expires_at.unix_timestamp() <= now.unix_timestamp() {
        DomainError::session_expired()
    } else {
        DomainError::capability_denied("no capability grants this action to the current session")
    }
}

async fn committed_denial(
    tx: Transaction<'_, Any>,
    error: DomainError,
    capability_id: Option<CapabilityId>,
) -> Result<Decision, ExecutionDenied> {
    tx.commit()
        .await
        .map_err(|error| ExecutionDenied::new(database_error(error), capability_id))?;
    Err(ExecutionDenied::new(error, capability_id))
}

impl DatabaseStore {
    /// Select the current grant, revalidate it after lock waits, and commit one
    /// execution before returning an allowed decision. Caller time is unused.
    pub async fn admit_execution(
        &self,
        principal: &Principal,
        intent: &Intent,
        context: ExecutionContext<'_>,
    ) -> Result<Decision, ExecutionDenied> {
        let unselected = |error| ExecutionDenied::new(error, None);
        let mut tx = self
            .pool
            .begin()
            .await
            .map_err(database_error)
            .map_err(unselected)?;
        crate::agent_identity::lock_guard(&mut tx)
            .await
            .map_err(unselected)?;
        if !lock_workspace(&mut tx, principal.workspace_id)
            .await
            .map_err(unselected)?
        {
            return Err(unselected(DomainError::capability_denied(
                "workspace not found",
            )));
        }
        let now = observe_time(&mut tx, principal.workspace_id)
            .await
            .map_err(unselected)?;
        let rows = sqlx::query(
            "SELECT id, workspace_id, agent_id, tool_patterns, resource_constraints, rate_limit_per_minute, approval_required, expires_at, created_at, revoked_at
             FROM capabilities WHERE workspace_id = $1 ORDER BY created_at, id",
        )
        .bind(principal.workspace_id.to_string())
        .fetch_all(&mut *tx)
        .await
        .map_err(database_error)
        .map_err(unselected)?;
        let candidates = match rows
            .into_iter()
            .map(row_to_capability)
            .collect::<Result<Vec<_>, _>>()
        {
            Ok(candidates) => candidates,
            Err(error) => return committed_denial(tx, error, None).await,
        };
        let managed: Option<String> = sqlx::query_scalar(
            "SELECT id FROM agent_installations WHERE id=$1 AND workspace_id=$2",
        )
        .bind(principal.agent_id.to_string())
        .bind(principal.workspace_id.to_string())
        .fetch_optional(&mut *tx)
        .await
        .map_err(database_error)
        .map_err(unselected)?;
        let candidates: Vec<_> = candidates
            .into_iter()
            .filter(|cap| managed.is_none() || cap.agent_id == Some(principal.agent_id))
            .collect();
        if let Err(error) = crate::device_enrollments::validate_installation(
            &mut tx,
            principal.agent_id,
            now.unix_timestamp(),
        )
        .await
        {
            return committed_denial(tx, error, None).await;
        }
        let initialized: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM local_users")
            .fetch_one(&mut *tx)
            .await
            .map_err(database_error)
            .map_err(unselected)?;
        if initialized > 0 {
            let check = async {
                match intent.tool_name.as_str() {
                    "applications.list" => Ok(()),
                    "applications.invoke" => {
                        let application = intent
                            .input
                            .get("application_id")
                            .and_then(serde_json::Value::as_str)
                            .and_then(|v| v.parse().ok())
                            .ok_or_else(|| {
                                DomainError::capability_denied(
                                    "Application operation is not authorized",
                                )
                            })?;
                        let operation = intent
                            .input
                            .get("operation")
                            .and_then(serde_json::Value::as_str)
                            .ok_or_else(|| {
                                DomainError::capability_denied(
                                    "Application operation is not authorized",
                                )
                            })?;
                        let operations = crate::workspace_authority::installation_operations_tx(
                            &mut tx,
                            principal,
                            application,
                        )
                        .await?;
                        if !operations.iter().any(|v| v == operation) {
                            return Err(DomainError::capability_denied(
                                "Application operation is not authorized",
                            ));
                        }
                        crate::applications::checked_applications(
                            &mut tx,
                            principal.workspace_id,
                            &[application],
                        )
                        .await
                    }
                    _ => Err(DomainError::capability_denied(
                        "This device has no grant for this action",
                    )),
                }
            }
            .await;
            if let Err(error) = check {
                return committed_denial(tx, error, None).await;
            }
        }
        let initial = evaluate(principal, intent, context, &candidates, now);
        let Some(capability_id) = initial.capability_id.filter(|_| initial.allow) else {
            return committed_denial(tx, policy_denial(principal, now), None).await;
        };
        let selected = |error| ExecutionDenied::new(error, Some(capability_id));
        sqlx::query("UPDATE capabilities SET id = id WHERE id = $1")
            .bind(capability_id.to_string())
            .execute(&mut *tx)
            .await
            .map_err(database_error)
            .map_err(selected)?;
        let row = sqlx::query(
            "SELECT id, workspace_id, agent_id, tool_patterns, resource_constraints, rate_limit_per_minute, approval_required, expires_at, created_at, revoked_at
             FROM capabilities WHERE id = $1",
        )
        .bind(capability_id.to_string())
        .fetch_optional(&mut *tx)
        .await
        .map_err(database_error)
        .map_err(selected)?;
        let cap = match row.map(row_to_capability).transpose() {
            Ok(Some(cap)) => cap,
            missing_or_invalid => {
                observe_time(&mut tx, principal.workspace_id)
                    .await
                    .map_err(selected)?;
                let error = missing_or_invalid.err().unwrap_or_else(|| {
                    DomainError::capability_denied("selected capability is unavailable")
                });
                return committed_denial(tx, error, Some(capability_id)).await;
            }
        };
        if cap.rate_limit_per_minute.is_some() {
            sqlx::query("INSERT INTO capability_quota_state (capability_id, window_start_epoch, used) VALUES ($1, 0, 0) ON CONFLICT (capability_id) DO NOTHING")
                .bind(capability_id.to_string())
                .execute(&mut *tx).await.map_err(database_error).map_err(selected)?;
            sqlx::query("UPDATE capability_quota_state SET used = used WHERE capability_id = $1")
                .bind(capability_id.to_string())
                .execute(&mut *tx)
                .await
                .map_err(database_error)
                .map_err(selected)?;
        }
        // Re-read only after every possible capability/state lock wait. A
        // selected grant that expires meanwhile is denied without fallback.
        let now = observe_time(&mut tx, principal.workspace_id)
            .await
            .map_err(selected)?;
        let decision = evaluate(principal, intent, context, std::slice::from_ref(&cap), now);
        if !decision.allow {
            return committed_denial(tx, policy_denial(principal, now), Some(capability_id)).await;
        }
        if decision.approval_required {
            return committed_denial(
                tx,
                DomainError::new(ErrorCode::ApprovalRequired, "execution requires approval"),
                Some(capability_id),
            )
            .await;
        }
        if let Some(limit) = cap.rate_limit_per_minute {
            let row = sqlx::query("SELECT window_start_epoch, used FROM capability_quota_state WHERE capability_id = $1")
                .bind(capability_id.to_string())
                .fetch_one(&mut *tx).await.map_err(database_error).map_err(selected)?;
            let prior_window: i64 = row.try_get(0).map_err(database_error).map_err(selected)?;
            let used: i64 = row.try_get(1).map_err(database_error).map_err(selected)?;
            let window = now.unix_timestamp() / 60 * 60;
            if prior_window < 0
                || prior_window % 60 != 0
                || prior_window > window
                || u32::try_from(used).is_err()
            {
                return Err(selected(DomainError::internal()));
            }
            let used = if prior_window == window { used } else { 0 };
            if used >= i64::from(limit) {
                return committed_denial(
                    tx,
                    DomainError::new(ErrorCode::RateLimited, "capability minute quota exhausted"),
                    Some(capability_id),
                )
                .await;
            }
            sqlx::query("UPDATE capability_quota_state SET window_start_epoch = $1, used = $2 WHERE capability_id = $3")
                .bind(window).bind(used + 1).bind(capability_id.to_string())
                .execute(&mut *tx).await.map_err(database_error).map_err(selected)?;
        }
        tx.commit()
            .await
            .map_err(database_error)
            .map_err(selected)?;
        Ok(decision)
    }
}
