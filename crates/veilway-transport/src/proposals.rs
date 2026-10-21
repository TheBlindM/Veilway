//! Workspace-scoped SSH connection-change proposals.
//!
//! Editors prepare a connection change. Only an owner can approve it, and the
//! approval applies the change and immediately runs the same connection check
//! used by the SSH console. The active connection keeps working (or stays
//! paused for review) until that decision, so an old credential is never sent
//! to a new host without the owner's explicit approval.

use crate::{
    AppState, admin,
    error::{ApiError, request_id_from},
    ssh_console::perform_check,
    workspace_sharing::HumanActor,
};
use axum::{
    Extension, Json,
    extract::{Path, Query, State},
    http::{HeaderMap, StatusCode},
};
use serde::Deserialize;
use serde_json::{Value, json};
use std::collections::BTreeSet;
use veilway_domain::{
    ConnectionProposalStatus, ConnectorId, DomainError, ProposalId, SshConnectionChange, SshTarget,
    UserId, WorkspaceRole,
};
use veilway_persistence::AdminMutationContext;
use veilway_persistence::ssh_console::SshConsoleState;

fn denied() -> DomainError {
    DomainError::capability_denied("This action requires a workspace role that allows it")
}

fn parse_id<T: std::str::FromStr>(value: &str) -> Result<T, DomainError> {
    value
        .parse()
        .map_err(|_| DomainError::validation("invalid identifier"))
}

/// Notes are advisory context shown to reviewers, never executable input.
fn clean_note(note: Option<String>) -> Result<Option<String>, DomainError> {
    let Some(note) = note else { return Ok(None) };
    let trimmed = note.trim();
    if trimmed.chars().count() > 2000
        || trimmed
            .chars()
            .any(|c| c.is_control() && !matches!(c, '\n' | '\r' | '\t'))
    {
        return Err(DomainError::validation(
            "note must be at most 2000 characters without control characters",
        ));
    }
    Ok((!trimmed.is_empty()).then(|| trimmed.to_string()))
}

async fn actor_credential(
    state: &AppState,
    workspace: veilway_domain::WorkspaceId,
    actor: UserId,
    reference: &str,
) -> Result<(), DomainError> {
    let id = reference
        .strip_prefix("cred_")
        .and_then(|value| value.parse().ok())
        .ok_or_else(denied)?;
    let summary = state
        .store
        .get_credential_summary(workspace, id)
        .await?
        .ok_or_else(denied)?;
    if summary.material_owner_id != Some(actor) {
        return Err(DomainError::capability_denied(
            "Only the credential owner can propose this credential",
        ));
    }
    Ok(())
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CreateProposalRequest {
    pub target_id: String,
    pub proposed: SshConnectionChange,
    #[serde(default)]
    pub note: Option<String>,
}

pub async fn create(
    State(state): State<AppState>,
    Path(slug): Path<String>,
    Extension(HumanActor(actor)): Extension<HumanActor>,
    Extension(context): Extension<AdminMutationContext>,
    headers: HeaderMap,
    Json(body): Json<CreateProposalRequest>,
) -> Result<(StatusCode, Json<Value>), ApiError> {
    let fail = |e| ApiError::new(e, request_id_from(&headers));
    let ws = state
        .store
        .get_workspace_by_slug(&slug)
        .await
        .map_err(fail)?;
    state
        .store
        .require_workspace_role(ws.id, actor, WorkspaceRole::Editor)
        .await
        .map_err(fail)?;
    let target_id: ConnectorId = parse_id(&body.target_id).map_err(fail)?;
    let target = state
        .store
        .get_ssh_target_by_id(ws.id, target_id)
        .await
        .map_err(fail)?
        .ok_or_else(|| fail(DomainError::not_found("SSH application not found")))?;
    body.proposed.validate().map_err(fail)?;
    // Reusing the credential already bound to the application is the reason an
    // owner decision exists. Introducing a *different* credential is still
    // limited to material the editor owns.
    let current = SshConnectionChange::from_target(&target);
    let existing: BTreeSet<&str> = current.credential_references().into_iter().collect();
    for reference in body.proposed.credential_references() {
        if !existing.contains(reference) {
            actor_credential(&state, ws.id, actor, reference)
                .await
                .map_err(fail)?;
        }
    }
    let note = clean_note(body.note).map_err(fail)?;
    let proposal = state
        .store
        .create_ssh_connection_proposal(ws.id, target_id, actor, body.proposed, note, &context)
        .await
        .map_err(fail)?;
    Ok((StatusCode::CREATED, Json(json!({ "proposal": proposal }))))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ListQuery {
    #[serde(default)]
    status: Option<String>,
}

pub async fn list(
    State(state): State<AppState>,
    Path(slug): Path<String>,
    Extension(HumanActor(actor)): Extension<HumanActor>,
    Query(query): Query<ListQuery>,
    headers: HeaderMap,
) -> Result<Json<Value>, ApiError> {
    let fail = |e| ApiError::new(e, request_id_from(&headers));
    let ws = state
        .store
        .get_workspace_by_slug(&slug)
        .await
        .map_err(fail)?;
    let role = state
        .store
        .require_workspace_role(ws.id, actor, WorkspaceRole::Viewer)
        .await
        .map_err(fail)?;
    if role == WorkspaceRole::Viewer {
        return Ok(Json(json!({ "proposals": [] })));
    }
    let status = query
        .status
        .as_deref()
        .map(ConnectionProposalStatus::parse)
        .transpose()
        .map_err(|_| {
            fail(DomainError::validation(
                "invalid connection proposal status",
            ))
        })?;
    let created_by = (role == WorkspaceRole::Editor).then_some(actor);
    let proposals = state
        .store
        .list_ssh_connection_proposals(ws.id, created_by, status)
        .await
        .map_err(fail)?;
    Ok(Json(json!({ "proposals": proposals })))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ApproveRequest {
    #[serde(default)]
    pub note: Option<String>,
}

pub async fn approve(
    State(state): State<AppState>,
    Path((slug, id)): Path<(String, String)>,
    Extension(HumanActor(actor)): Extension<HumanActor>,
    Extension(context): Extension<AdminMutationContext>,
    headers: HeaderMap,
    Json(body): Json<ApproveRequest>,
) -> Result<Json<Value>, ApiError> {
    let fail = |e| ApiError::new(e, request_id_from(&headers));
    let ws = state
        .store
        .get_workspace_by_slug(&slug)
        .await
        .map_err(fail)?;
    state
        .store
        .require_workspace_role(ws.id, actor, WorkspaceRole::Owner)
        .await
        .map_err(fail)?;
    let proposal_id: ProposalId = parse_id(&id).map_err(fail)?;
    let note = clean_note(body.note).map_err(fail)?;
    let (proposal, target, console) = state
        .store
        .approve_ssh_connection_proposal(ws.id, proposal_id, actor, note, &context)
        .await
        .map_err(fail)?;
    // Approval changes the address/account, so run the standard owner-visible
    // check now. A failed check leaves the application paused in review.
    let console = checked_state(&state, ws.id, target.clone(), console, &context)
        .await
        .map_err(fail)?;
    Ok(Json(json!({
        "proposal": proposal,
        "application": admin::ssh_target_response(&target),
        "console_state": console,
    })))
}

async fn checked_state(
    state: &AppState,
    workspace: veilway_domain::WorkspaceId,
    target: SshTarget,
    console: SshConsoleState,
    context: &AdminMutationContext,
) -> Result<SshConsoleState, DomainError> {
    match perform_check(state, workspace, target.clone(), console, false, context).await {
        Ok(console) => Ok(console),
        // A concurrent configuration change can only leave the application in
        // review; report the persisted state instead of hiding the approval.
        Err(_) => state
            .store
            .ssh_console_config(workspace, &target.name)
            .await
            .map(|(_, console)| console),
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DecideRequest {
    #[serde(default)]
    pub note: Option<String>,
}

pub async fn reject(
    State(state): State<AppState>,
    Path((slug, id)): Path<(String, String)>,
    Extension(HumanActor(actor)): Extension<HumanActor>,
    Extension(context): Extension<AdminMutationContext>,
    headers: HeaderMap,
    Json(body): Json<DecideRequest>,
) -> Result<Json<Value>, ApiError> {
    decide(
        state,
        slug,
        id,
        actor,
        context,
        headers,
        ConnectionProposalStatus::Rejected,
        body.note,
    )
    .await
}

pub async fn cancel(
    State(state): State<AppState>,
    Path((slug, id)): Path<(String, String)>,
    Extension(HumanActor(actor)): Extension<HumanActor>,
    Extension(context): Extension<AdminMutationContext>,
    headers: HeaderMap,
    Json(body): Json<DecideRequest>,
) -> Result<Json<Value>, ApiError> {
    decide(
        state,
        slug,
        id,
        actor,
        context,
        headers,
        ConnectionProposalStatus::Cancelled,
        body.note,
    )
    .await
}

#[allow(clippy::too_many_arguments)]
async fn decide(
    state: AppState,
    slug: String,
    id: String,
    actor: UserId,
    context: AdminMutationContext,
    headers: HeaderMap,
    status: ConnectionProposalStatus,
    note: Option<String>,
) -> Result<Json<Value>, ApiError> {
    let fail = |e| ApiError::new(e, request_id_from(&headers));
    let ws = state
        .store
        .get_workspace_by_slug(&slug)
        .await
        .map_err(fail)?;
    let role = state
        .store
        .require_workspace_role(ws.id, actor, WorkspaceRole::Editor)
        .await
        .map_err(fail)?;
    let proposal_id: ProposalId = parse_id(&id).map_err(fail)?;
    let note = clean_note(note).map_err(fail)?;
    if status == ConnectionProposalStatus::Rejected && role != WorkspaceRole::Owner {
        return Err(fail(DomainError::capability_denied(
            "Only the workspace owner can reject a connection change",
        )));
    }
    if status == ConnectionProposalStatus::Cancelled && role != WorkspaceRole::Owner {
        let proposal = state
            .store
            .get_ssh_connection_proposal(ws.id, proposal_id)
            .await
            .map_err(fail)?;
        if proposal.created_by != actor {
            return Err(fail(DomainError::capability_denied(
                "Only the author or workspace owner can cancel this request",
            )));
        }
    }
    let proposal = state
        .store
        .decide_ssh_connection_proposal(ws.id, proposal_id, actor, status, note, &context)
        .await
        .map_err(fail)?;
    Ok(Json(json!({ "proposal": proposal })))
}
