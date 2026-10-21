//! Persisted SSH configuration checks and administrator-only host trust.
//! Network I/O happens outside locks; commits revalidate the exact configuration.
use crate::{AdminAuthEvent, AdminMutationContext, DatabaseStore};
use serde::{Deserialize, Serialize};
use sqlx::{Any, Transaction};
use veilway_domain::{ConnectorId, DomainError, ErrorCode, SshTarget, WorkspaceId};

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct SshConsoleState {
    pub version: i64,
    pub phase: String,
    pub check_status: String,
    pub fingerprint: String,
    pub checked_at: Option<i64>,
    pub error: Option<String>,
}
impl SshConsoleState {
    pub fn initial(target: &SshTarget) -> Self {
        Self {
            version: 1,
            phase: if unknown_fingerprint(&target.host_key_sha256) {
                "draft"
            } else {
                "legacy"
            }
            .into(),
            check_status: "never".into(),
            fingerprint: target.host_key_sha256.clone(),
            checked_at: None,
            error: None,
        }
    }
    pub fn blocks_access(&self) -> bool {
        !matches!(self.phase.as_str(), "ready" | "legacy")
    }
}
pub fn unknown_fingerprint(pin: &str) -> bool {
    pin.is_empty()
        || pin
            .strip_prefix("SHA256:")
            .is_some_and(|hash| hash.len() == 43 && hash.bytes().all(|b| b == b'0'))
}
fn db(_: sqlx::Error) -> DomainError {
    DomainError::internal()
}
fn conflict() -> DomainError {
    DomainError::new(
        ErrorCode::Conflict,
        "SSH configuration changed; refresh before retrying",
    )
}
fn snapshot(target: &SshTarget) -> serde_json::Value {
    serde_json::json!([
        target.id,
        target.host,
        target.port,
        target.user,
        target.credential_ref,
        target.authentication,
        target.host_key_sha256,
        target.connection_route
    ])
}
pub(crate) async fn load_state(
    tx: &mut Transaction<'_, Any>,
    target: &SshTarget,
) -> Result<SshConsoleState, DomainError> {
    let raw: Option<String> = sqlx::query_scalar(
        "SELECT record FROM ssh_console_states WHERE target_id = $1 AND workspace_id = $2",
    )
    .bind(target.id.to_string())
    .bind(target.workspace_id.to_string())
    .fetch_optional(&mut **tx)
    .await
    .map_err(db)?;
    raw.map(|s| serde_json::from_str(&s).map_err(|_| DomainError::internal()))
        .unwrap_or_else(|| Ok(SshConsoleState::initial(target)))
}
pub(crate) async fn save_state(
    tx: &mut Transaction<'_, Any>,
    target: &SshTarget,
    state: &SshConsoleState,
) -> Result<(), DomainError> {
    sqlx::query("INSERT INTO ssh_console_states (target_id, workspace_id, record) VALUES ($1, $2, $3) ON CONFLICT (target_id) DO UPDATE SET record = excluded.record")
        .bind(target.id.to_string()).bind(target.workspace_id.to_string()).bind(serde_json::to_string(state).map_err(|_| DomainError::internal())?).execute(&mut **tx).await.map_err(db)?;
    Ok(())
}
pub(crate) async fn disable(
    tx: &mut Transaction<'_, Any>,
    target: &SshTarget,
) -> Result<(), DomainError> {
    let raw: Option<String> = sqlx::query_scalar(
        "SELECT policy FROM ssh_application_policies WHERE target_id = $1 AND workspace_id = $2",
    )
    .bind(target.id.to_string())
    .bind(target.workspace_id.to_string())
    .fetch_optional(&mut **tx)
    .await
    .map_err(db)?;
    let mut policy: veilway_domain::ApplicationPolicy = raw
        .map(|raw| serde_json::from_str(&raw).map_err(|_| DomainError::internal()))
        .transpose()?
        .unwrap_or_default();
    policy.enabled = false;
    sqlx::query("UPDATE ssh_application_policies SET policy = $1 WHERE target_id = $2 AND workspace_id = $3")
        .bind(serde_json::to_string(&policy).map_err(|_| DomainError::internal())?).bind(target.id.to_string()).bind(target.workspace_id.to_string()).execute(&mut **tx).await.map_err(db)?;
    Ok(())
}
pub(crate) async fn invalidate(
    tx: &mut Transaction<'_, Any>,
    old: &SshTarget,
    new: &SshTarget,
) -> Result<(), DomainError> {
    if snapshot(old) == snapshot(new) {
        return Ok(());
    }
    let mut state = load_state(tx, old).await?;
    state.version += 1;
    // Changing authentication material via the same reference is a credential
    // rotation and never reaches this configuration invalidation path.
    state.phase = if state.phase == "draft" {
        "draft"
    } else {
        "review"
    }
    .into();
    state.check_status = "never".into();
    state.checked_at = None;
    state.error = None;
    state.fingerprint = new.host_key_sha256.clone();
    disable(tx, new).await?;
    save_state(tx, new, &state).await
}
pub(crate) async fn ensure_can_enable(
    tx: &mut Transaction<'_, Any>,
    workspace: WorkspaceId,
    id: ConnectorId,
) -> Result<(), DomainError> {
    let raw: Option<String> = sqlx::query_scalar(
        "SELECT record FROM ssh_console_states WHERE workspace_id = $1 AND target_id = $2",
    )
    .bind(workspace.to_string())
    .bind(id.to_string())
    .fetch_optional(&mut **tx)
    .await
    .map_err(db)?;
    if let Some(raw) = raw {
        let state: SshConsoleState =
            serde_json::from_str(&raw).map_err(|_| DomainError::internal())?;
        if state.blocks_access() || (state.phase != "legacy" && state.check_status != "passed") {
            return Err(DomainError::new(
                ErrorCode::Conflict,
                "SSH application requires a successful check and administrator review",
            ));
        }
    }
    Ok(())
}
async fn event(
    tx: &mut Transaction<'_, Any>,
    target: &SshTarget,
    context: &AdminMutationContext,
    action: &str,
    outcome: &str,
) -> Result<(), DomainError> {
    crate::admin_auth::insert_admin_event(
        tx,
        &AdminAuthEvent {
            id: uuid::Uuid::now_v7().to_string(),
            issuer: Some(context.issuer.clone()),
            subject: Some(context.subject.clone()),
            session_id: context.session_id.clone(),
            action: action.into(),
            outcome: outcome.into(),
            method: Some(context.method.clone()),
            route: Some(context.route_template.clone()),
            request_id: context.request_id.clone(),
            occurred_at: time::OffsetDateTime::now_utc().unix_timestamp(),
            workspace_id: Some(target.workspace_id),
            capability_id: None,
        },
    )
    .await
}
impl DatabaseStore {
    pub async fn list_ssh_console(
        &self,
        workspace: WorkspaceId,
    ) -> Result<Vec<(SshTarget, SshConsoleState)>, DomainError> {
        let mut tx = self.begin_credential_change(workspace).await?;
        let rows = sqlx::query("SELECT id, workspace_id, name, host, port, \"user\", credential_ref, image_repo_allowlist, created_at, host_key_sha256, connection_route, authentication, description FROM ssh_targets WHERE workspace_id = $1 ORDER BY created_at")
            .bind(workspace.to_string()).fetch_all(&mut *tx).await.map_err(db)?;
        let mut entries = Vec::new();
        for row in rows {
            let target = crate::store::row_to_ssh_target(row)?;
            let state = load_state(&mut tx, &target).await?;
            entries.push((target, state));
        }
        tx.commit().await.map_err(db)?;
        Ok(entries)
    }
    pub async fn ssh_console_config(
        &self,
        workspace: WorkspaceId,
        name: &str,
    ) -> Result<(SshTarget, SshConsoleState), DomainError> {
        let mut tx = self.begin_credential_change(workspace).await?;
        let row = sqlx::query("SELECT id, workspace_id, name, host, port, \"user\", credential_ref, image_repo_allowlist, created_at, host_key_sha256, connection_route, authentication, description FROM ssh_targets WHERE workspace_id = $1 AND name = $2")
            .bind(workspace.to_string()).bind(name).fetch_optional(&mut *tx).await.map_err(db)?.ok_or_else(|| DomainError::not_found("SSH application not found"))?;
        let target = crate::store::row_to_ssh_target(row)?;
        let state = load_state(&mut tx, &target).await?;
        tx.commit().await.map_err(db)?;
        Ok((target, state))
    }
    pub async fn ssh_console_state(
        &self,
        target: &SshTarget,
    ) -> Result<SshConsoleState, DomainError> {
        let raw: Option<String> = sqlx::query_scalar(
            "SELECT record FROM ssh_console_states WHERE target_id = $1 AND workspace_id = $2",
        )
        .bind(target.id.to_string())
        .bind(target.workspace_id.to_string())
        .fetch_optional(&self.pool)
        .await
        .map_err(db)?;
        raw.map(|s| serde_json::from_str(&s).map_err(|_| DomainError::internal()))
            .unwrap_or_else(|| Ok(SshConsoleState::initial(target)))
    }
    async fn checked_ssh_config(
        &self,
        tx: &mut Transaction<'_, Any>,
        expected: &SshTarget,
        version: i64,
    ) -> Result<(SshTarget, SshConsoleState), DomainError> {
        let row = sqlx::query("SELECT id, workspace_id, name, host, port, \"user\", credential_ref, image_repo_allowlist, created_at, host_key_sha256, connection_route, authentication, description FROM ssh_targets WHERE id = $1 AND workspace_id = $2")
            .bind(expected.id.to_string()).bind(expected.workspace_id.to_string()).fetch_optional(&mut **tx).await.map_err(db)?.ok_or_else(conflict)?;
        let current = crate::store::row_to_ssh_target(row)?;
        let state = load_state(tx, &current).await?;
        if state.version != version || snapshot(&current) != snapshot(expected) {
            return Err(conflict());
        }
        Ok((current, state))
    }
    pub async fn pin_ssh_host(
        &self,
        expected: &SshTarget,
        version: i64,
        fingerprint: &str,
        replace: bool,
        context: &AdminMutationContext,
    ) -> Result<(SshTarget, SshConsoleState), DomainError> {
        veilway_domain::validate_host_key_pin(fingerprint)?;
        let mut tx = self.begin_credential_change(expected.workspace_id).await?;
        let (mut target, mut state) = self.checked_ssh_config(&mut tx, expected, version).await?;
        if !unknown_fingerprint(&target.host_key_sha256) && !replace {
            return Err(conflict());
        }
        if replace {
            state.phase = "review".into();
            disable(&mut tx, &target).await?;
        }
        target.host_key_sha256 = fingerprint.into();
        state.fingerprint = fingerprint.into();
        state.version += 1;
        state.check_status = "never".into();
        state.checked_at = None;
        state.error = None;
        sqlx::query(
            "UPDATE ssh_targets SET host_key_sha256 = $1 WHERE id = $2 AND workspace_id = $3",
        )
        .bind(fingerprint)
        .bind(target.id.to_string())
        .bind(target.workspace_id.to_string())
        .execute(&mut *tx)
        .await
        .map_err(db)?;
        save_state(&mut tx, &target, &state).await?;
        event(
            &mut tx,
            &target,
            context,
            "ssh.host_trust.updated",
            "success",
        )
        .await?;
        tx.commit().await.map_err(db)?;
        Ok((target, state))
    }
    pub async fn record_ssh_check(
        &self,
        expected: &SshTarget,
        version: i64,
        error: Option<&str>,
        context: &AdminMutationContext,
    ) -> Result<SshConsoleState, DomainError> {
        let mut tx = self.begin_credential_change(expected.workspace_id).await?;
        let (target, mut state) = self.checked_ssh_config(&mut tx, expected, version).await?;
        state.version += 1;
        state.checked_at = Some(time::OffsetDateTime::now_utc().unix_timestamp());
        state.error = error.map(str::to_owned);
        state.check_status = if error.is_none() { "passed" } else { "failed" }.into();
        if error.is_none() && state.phase != "review" {
            state.phase = "ready".into()
        }
        save_state(&mut tx, &target, &state).await?;
        event(
            &mut tx,
            &target,
            context,
            "ssh.connection.checked",
            if error.is_none() {
                "success"
            } else {
                "failure"
            },
        )
        .await?;
        tx.commit().await.map_err(db)?;
        Ok(state)
    }
    pub async fn restore_ssh_access(
        &self,
        target: &SshTarget,
        version: i64,
        context: &AdminMutationContext,
    ) -> Result<SshConsoleState, DomainError> {
        let mut tx = self.begin_credential_change(target.workspace_id).await?;
        let (target, mut state) = self.checked_ssh_config(&mut tx, target, version).await?;
        if state.phase != "review" || state.check_status != "passed" {
            return Err(conflict());
        }
        state.phase = "ready".into();
        state.version += 1;
        save_state(&mut tx, &target, &state).await?;
        let raw: Option<String> = sqlx::query_scalar("SELECT policy FROM ssh_application_policies WHERE target_id = $1 AND workspace_id = $2")
            .bind(target.id.to_string()).bind(target.workspace_id.to_string()).fetch_optional(&mut *tx).await.map_err(db)?;
        let mut policy: veilway_domain::ApplicationPolicy = raw
            .map(|raw| serde_json::from_str(&raw).map_err(|_| DomainError::internal()))
            .transpose()?
            .unwrap_or_default();
        policy.enabled = true;
        sqlx::query("INSERT INTO ssh_application_policies (target_id, workspace_id, policy) VALUES ($1, $2, $3) ON CONFLICT (target_id) DO UPDATE SET policy = excluded.policy")
            .bind(target.id.to_string()).bind(target.workspace_id.to_string()).bind(serde_json::to_string(&policy).map_err(|_| DomainError::internal())?).execute(&mut *tx).await.map_err(db)?;
        event(&mut tx, &target, context, "ssh.access.restored", "success").await?;
        tx.commit().await.map_err(db)?;
        Ok(state)
    }
}
