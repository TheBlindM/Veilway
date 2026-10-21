//! Persisted SSH connection-change proposals.
//!
//! A proposal records the connection state it was prepared against, so an
//! approval can never apply a stale change after the owner altered the
//! application. Only one proposal may be pending per application; the partial
//! unique index and the workspace lock both enforce that invariant.

use crate::{AdminAuthEvent, AdminMutationContext, DatabaseStore};
use serde_json;
use sqlx::{Any, Row, Transaction};
use veilway_domain::{
    ConnectionProposalStatus, ConnectorId, DomainError, ErrorCode, ProposalId, SshConnectionChange,
    SshConnectionProposal, SshTarget, UserId, WorkspaceId,
};

fn db(_: sqlx::Error) -> DomainError {
    DomainError::internal()
}
fn conflict(message: &'static str) -> DomainError {
    DomainError::new(ErrorCode::Conflict, message)
}
fn parse<T: std::str::FromStr>(value: &str) -> Result<T, DomainError> {
    value.parse().map_err(|_| DomainError::internal())
}
fn row_to_proposal(row: sqlx::any::AnyRow) -> Result<SshConnectionProposal, DomainError> {
    Ok(SshConnectionProposal {
        id: parse(&row.get::<String, _>(0))?,
        workspace_id: parse(&row.get::<String, _>(1))?,
        target_id: parse(&row.get::<String, _>(2))?,
        target_name: row.get(3),
        base: serde_json::from_str(&row.get::<String, _>(4))
            .map_err(|_| DomainError::internal())?,
        proposed: serde_json::from_str(&row.get::<String, _>(5))
            .map_err(|_| DomainError::internal())?,
        note: row.try_get(6).map_err(db)?,
        status: ConnectionProposalStatus::parse(&row.get::<String, _>(7))?,
        created_by: parse(&row.get::<String, _>(8))?,
        created_at: row.get(9),
        decided_by: row
            .try_get::<Option<String>, _>(10)
            .map_err(db)?
            .map(|value| parse(&value))
            .transpose()?,
        decided_at: row.try_get(11).map_err(db)?,
        decision_note: row.try_get(12).map_err(db)?,
    })
}

const COLUMNS: &str = "id, workspace_id, target_id, target_name, base, proposed, request_note, \
     status, created_by, created_at, decided_by, decided_at, decision_note";

fn updated_target(old: &SshTarget, change: &SshConnectionChange) -> SshTarget {
    let address_changed = old.host != change.host || old.port != change.port;
    SshTarget {
        host: change.host.clone(),
        port: change.port,
        user: change.user.clone(),
        credential_ref: change.credential_ref.clone(),
        authentication: change.authentication,
        connection_route: change.connection_route.clone(),
        // A new address needs a fresh first-use host key. Keeping a pin across
        // a host change would silently trust a different endpoint.
        host_key_sha256: if address_changed {
            String::new()
        } else {
            old.host_key_sha256.clone()
        },
        ..old.clone()
    }
}

async fn load_target_tx(
    tx: &mut Transaction<'_, Any>,
    workspace_id: WorkspaceId,
    target_id: ConnectorId,
) -> Result<SshTarget, DomainError> {
    let row = sqlx::query("SELECT id, workspace_id, name, host, port, \"user\", credential_ref, image_repo_allowlist, created_at, host_key_sha256, connection_route, authentication, description FROM ssh_targets WHERE workspace_id = $1 AND id = $2")
        .bind(workspace_id.to_string())
        .bind(target_id.to_string())
        .fetch_optional(&mut **tx)
        .await
        .map_err(db)?
        .ok_or_else(|| DomainError::not_found("SSH application not found"))?;
    crate::store::row_to_ssh_target(row)
}

async fn load_proposal_tx(
    tx: &mut Transaction<'_, Any>,
    workspace_id: WorkspaceId,
    id: ProposalId,
) -> Result<SshConnectionProposal, DomainError> {
    let query = format!(
        "SELECT {COLUMNS} FROM ssh_connection_proposals WHERE workspace_id = $1 AND id = $2"
    );
    let row = sqlx::query(&query)
        .bind(workspace_id.to_string())
        .bind(id.to_string())
        .fetch_optional(&mut **tx)
        .await
        .map_err(db)?
        .ok_or_else(|| DomainError::not_found("connection change request not found"))?;
    row_to_proposal(row)
}

async fn event(
    tx: &mut Transaction<'_, Any>,
    workspace_id: WorkspaceId,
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
            workspace_id: Some(workspace_id),
            capability_id: None,
        },
    )
    .await
}

impl DatabaseStore {
    pub async fn create_ssh_connection_proposal(
        &self,
        workspace_id: WorkspaceId,
        target_id: ConnectorId,
        actor: UserId,
        proposed: SshConnectionChange,
        note: Option<String>,
        context: &AdminMutationContext,
    ) -> Result<SshConnectionProposal, DomainError> {
        proposed.validate()?;
        let mut tx = self.begin_credential_change(workspace_id).await?;
        let target = load_target_tx(&mut tx, workspace_id, target_id).await?;
        let base = SshConnectionChange::from_target(&target);
        if base == proposed {
            return Err(DomainError::validation(
                "proposed connection matches the current configuration",
            ));
        }
        let pending: Option<String> = sqlx::query_scalar(
            "SELECT id FROM ssh_connection_proposals WHERE workspace_id = $1 AND target_id = $2 AND status = 'pending'",
        )
        .bind(workspace_id.to_string())
        .bind(target_id.to_string())
        .fetch_optional(&mut *tx)
        .await
        .map_err(db)?;
        if pending.is_some() {
            return Err(conflict(
                "a connection change request is already pending for this application",
            ));
        }
        let proposal = SshConnectionProposal {
            id: ProposalId::new(),
            workspace_id,
            target_id,
            target_name: target.name.clone(),
            base,
            proposed,
            note: note.filter(|value| !value.trim().is_empty()),
            status: ConnectionProposalStatus::Pending,
            created_by: actor,
            created_at: time::OffsetDateTime::now_utc().unix_timestamp(),
            decided_by: None,
            decided_at: None,
            decision_note: None,
        };
        let query = format!(
            "INSERT INTO ssh_connection_proposals ({COLUMNS}) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13)"
        );
        sqlx::query(&query)
            .bind(proposal.id.to_string())
            .bind(workspace_id.to_string())
            .bind(target_id.to_string())
            .bind(&proposal.target_name)
            .bind(serde_json::to_string(&proposal.base).map_err(|_| DomainError::internal())?)
            .bind(serde_json::to_string(&proposal.proposed).map_err(|_| DomainError::internal())?)
            .bind(&proposal.note)
            .bind(proposal.status.as_str())
            .bind(actor.to_string())
            .bind(proposal.created_at)
            .bind(Option::<String>::None)
            .bind(Option::<i64>::None)
            .bind(Option::<String>::None)
            .execute(&mut *tx)
            .await
            .map_err(db)?;
        event(
            &mut tx,
            workspace_id,
            context,
            "ssh.connection_change.proposed",
            "success",
        )
        .await?;
        tx.commit().await.map_err(db)?;
        Ok(proposal)
    }

    /// Owner and editor listings share one bounded query; editors pass their own
    /// id so they only observe requests they raised.
    pub async fn list_ssh_connection_proposals(
        &self,
        workspace_id: WorkspaceId,
        created_by: Option<UserId>,
        status: Option<ConnectionProposalStatus>,
    ) -> Result<Vec<SshConnectionProposal>, DomainError> {
        let query = format!(
            "SELECT {COLUMNS} FROM ssh_connection_proposals \
             WHERE workspace_id = $1 \
               AND (CAST($2 AS TEXT) IS NULL OR created_by = $2) \
               AND (CAST($3 AS TEXT) IS NULL OR status = $3) \
             ORDER BY created_at DESC, id DESC"
        );
        let rows = sqlx::query(&query)
            .bind(workspace_id.to_string())
            .bind(created_by.map(|id| id.to_string()))
            .bind(status.map(|status| status.as_str()))
            .fetch_all(&self.pool)
            .await
            .map_err(db)?;
        rows.into_iter().map(row_to_proposal).collect()
    }

    pub async fn get_ssh_connection_proposal(
        &self,
        workspace_id: WorkspaceId,
        id: ProposalId,
    ) -> Result<SshConnectionProposal, DomainError> {
        let mut tx = self.begin_credential_change(workspace_id).await?;
        let proposal = load_proposal_tx(&mut tx, workspace_id, id).await?;
        tx.commit().await.map_err(db)?;
        Ok(proposal)
    }

    /// Apply the proposal and record the approval in the same workspace-locked
    /// transaction. The returned console state is always in `review`, so callers
    /// must run a fresh connection check before restoring Agent access.
    pub async fn approve_ssh_connection_proposal(
        &self,
        workspace_id: WorkspaceId,
        id: ProposalId,
        actor: UserId,
        note: Option<String>,
        context: &AdminMutationContext,
    ) -> Result<
        (
            SshConnectionProposal,
            SshTarget,
            crate::ssh_console::SshConsoleState,
        ),
        DomainError,
    > {
        let mut tx = self.begin_credential_change(workspace_id).await?;
        let mut proposal = load_proposal_tx(&mut tx, workspace_id, id).await?;
        if proposal.status != ConnectionProposalStatus::Pending {
            return Err(conflict("connection change request is no longer pending"));
        }
        let old = load_target_tx(&mut tx, workspace_id, proposal.target_id).await?;
        if SshConnectionChange::from_target(&old) != proposal.base {
            return Err(conflict(
                "the application connection changed after this request was prepared",
            ));
        }
        let updated = updated_target(&old, &proposal.proposed);
        Self::update_ssh_target_state_tx(&mut tx, workspace_id, &old.name, &updated, None, None)
            .await?;
        let applied = load_target_tx(&mut tx, workspace_id, proposal.target_id).await?;
        let state = crate::ssh_console::load_state(&mut tx, &applied).await?;
        proposal.status = ConnectionProposalStatus::Approved;
        proposal.decided_by = Some(actor);
        proposal.decided_at = Some(time::OffsetDateTime::now_utc().unix_timestamp());
        proposal.decision_note = note.filter(|value| !value.trim().is_empty());
        sqlx::query(
            "UPDATE ssh_connection_proposals SET status = $1, decided_by = $2, decided_at = $3, decision_note = $4 WHERE workspace_id = $5 AND id = $6",
        )
        .bind(proposal.status.as_str())
        .bind(actor.to_string())
        .bind(proposal.decided_at)
        .bind(&proposal.decision_note)
        .bind(workspace_id.to_string())
        .bind(id.to_string())
        .execute(&mut *tx)
        .await
        .map_err(db)?;
        event(
            &mut tx,
            workspace_id,
            context,
            "ssh.connection_change.approved",
            "success",
        )
        .await?;
        tx.commit().await.map_err(db)?;
        Ok((proposal, applied, state))
    }

    /// Reject or cancel a pending request. Cancelling is limited to the author
    /// unless the caller is the owner; the transport resolves that before
    /// calling this method.
    pub async fn decide_ssh_connection_proposal(
        &self,
        workspace_id: WorkspaceId,
        id: ProposalId,
        actor: UserId,
        status: ConnectionProposalStatus,
        note: Option<String>,
        context: &AdminMutationContext,
    ) -> Result<SshConnectionProposal, DomainError> {
        let action = match status {
            ConnectionProposalStatus::Rejected => "ssh.connection_change.rejected",
            ConnectionProposalStatus::Cancelled => "ssh.connection_change.cancelled",
            _ => return Err(DomainError::internal()),
        };
        let mut tx = self.begin_credential_change(workspace_id).await?;
        let mut proposal = load_proposal_tx(&mut tx, workspace_id, id).await?;
        if proposal.status != ConnectionProposalStatus::Pending {
            return Err(conflict("connection change request is no longer pending"));
        }
        proposal.status = status;
        proposal.decided_by = Some(actor);
        proposal.decided_at = Some(time::OffsetDateTime::now_utc().unix_timestamp());
        proposal.decision_note = note.filter(|value| !value.trim().is_empty());
        sqlx::query(
            "UPDATE ssh_connection_proposals SET status = $1, decided_by = $2, decided_at = $3, decision_note = $4 WHERE workspace_id = $5 AND id = $6",
        )
        .bind(proposal.status.as_str())
        .bind(actor.to_string())
        .bind(proposal.decided_at)
        .bind(&proposal.decision_note)
        .bind(workspace_id.to_string())
        .bind(id.to_string())
        .execute(&mut *tx)
        .await
        .map_err(db)?;
        event(&mut tx, workspace_id, context, action, "success").await?;
        tx.commit().await.map_err(db)?;
        Ok(proposal)
    }
}
