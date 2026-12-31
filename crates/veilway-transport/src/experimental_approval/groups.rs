//! Owner-only control plane for the folder template editor and application preview.

use std::collections::BTreeMap;

use axum::{
    Extension, Json,
    extract::{Path, Query, State},
    http::HeaderMap,
};
use serde::Deserialize;
use serde_json::{Value, json};
use veilway_approval::{
    ApprovalPrincipal, GroupGuardConfig, GroupGuardView, GuardPolicy, SshGuardPolicy,
    TemplateBinding, fail_closed_disabled_error, groups_for_family, parse_application_guard,
};
use veilway_domain::{ApplicationGroupId, ConnectorId, DomainError, Workspace, WorkspaceRole};
use veilway_persistence::{AdminAuthEvent, AdminMutationContext};

use crate::{
    AppState,
    error::{ApiError, request_id_from},
    native_connection,
    workspace_sharing::HumanActor,
};

/// Local users may only configure their personal scope, even if they own a shared space.
/// In OIDC mode the authenticated administrator's issuer and subject own each binding.
async fn owner_scope(
    state: &AppState,
    slug: &str,
    actor: Option<Extension<HumanActor>>,
    ctx: &AdminMutationContext,
) -> Result<(Workspace, ApprovalPrincipal), DomainError> {
    if !state.approval.is_enabled() {
        return Err(fail_closed_disabled_error());
    }
    let owner = ApprovalPrincipal::new(ctx.issuer.clone(), ctx.subject.clone());
    if let Some(Extension(actor)) = actor {
        if owner != ApprovalPrincipal::local(actor.0) || slug != format!("ws-{}", actor.0) {
            return Err(DomainError::capability_denied(
                "Manage folder templates in your personal scope",
            ));
        }
        let ws = state.store.get_workspace_by_slug(slug).await?;
        state
            .store
            .require_workspace_role(ws.id, actor.0, WorkspaceRole::Owner)
            .await?;
        Ok((ws, owner))
    } else {
        Ok((state.store.get_workspace_by_slug(slug).await?, owner))
    }
}

pub(super) async fn get_templates(
    State(state): State<AppState>,
    Path((slug, id)): Path<(String, ApplicationGroupId)>,
    actor: Option<Extension<HumanActor>>,
    Extension(ctx): Extension<AdminMutationContext>,
    headers: HeaderMap,
) -> Result<Json<GroupGuardView>, ApiError> {
    let fail = |e| ApiError::new(e, request_id_from(&headers));
    let (ws, owner) = owner_scope(&state, &slug, actor, &ctx)
        .await
        .map_err(fail)?;
    let chain = state
        .store
        .group_guard_chain(ws.id, id)
        .await
        .map_err(fail)?;
    let store = state.approval.store().await.map_err(fail)?;
    Ok(Json(
        store
            .group_guard_view(&owner, &chain, None)
            .await
            .map_err(fail)?,
    ))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct UpdateFolderTemplates {
    expected_revision: u64,
    bindings: BTreeMap<String, TemplateBinding>,
    ssh_policy: Option<SshGuardPolicy>,
}

pub(super) async fn update_templates(
    State(state): State<AppState>,
    Path((slug, id)): Path<(String, ApplicationGroupId)>,
    actor: Option<Extension<HumanActor>>,
    Extension(ctx): Extension<AdminMutationContext>,
    headers: HeaderMap,
    Json(body): Json<UpdateFolderTemplates>,
) -> Result<Json<GroupGuardView>, ApiError> {
    let fail = |e| ApiError::new(e, request_id_from(&headers));
    let (ws, owner) = owner_scope(&state, &slug, actor, &ctx)
        .await
        .map_err(fail)?;
    let mut chain = state
        .store
        .group_guard_chain(ws.id, id)
        .await
        .map_err(fail)?;
    let leaf = chain
        .last_mut()
        .ok_or_else(|| fail(DomainError::internal()))?;
    GroupGuardConfig::read(leaf, &owner).map_err(fail)?;
    if leaf.revision != body.expected_revision {
        return Err(fail(DomainError::conflict(
            "Folder policy changed. Refresh before saving.",
        )));
    }
    let config = if body.bindings.is_empty() && body.ssh_policy.is_none() {
        None
    } else {
        let guard = GroupGuardConfig {
            owner: owner.clone(),
            templates: body.bindings,
            auto_ssh: body.ssh_policy.map(GuardPolicy::SshRestricted),
        };
        Some(serde_json::to_value(guard).map_err(|_| fail(DomainError::internal()))?)
    };
    // Resolve every proposed template and validate its family and SSH preset before
    // handing off to the main transaction, which rechecks revision and ownership.
    leaf.config = config.clone();
    leaf.revision += 1;
    let store = state.approval.store().await.map_err(fail)?;
    let preview = store
        .group_guard_view(&owner, &chain, None)
        .await
        .map_err(fail)?;
    let audit = AdminAuthEvent {
        id: uuid::Uuid::now_v7().to_string(),
        issuer: Some(ctx.issuer),
        subject: Some(ctx.subject),
        session_id: ctx.session_id,
        action: if config.is_some() {
            "application_group.templates.updated"
        } else {
            "application_group.templates.cleared"
        }
        .into(),
        outcome: "success".into(),
        method: Some(ctx.method),
        route: Some(format!(
            "/api/v1/experimental/approval/workspaces/{{slug}}/application-groups/{id}/templates"
        )),
        request_id: ctx.request_id,
        occurred_at: time::OffsetDateTime::now_utc().unix_timestamp(),
        workspace_id: Some(ws.id),
        capability_id: None,
    };
    state
        .store
        .update_group_guard(ws.id, id, body.expected_revision, config.as_ref(), &audit)
        .await
        .map_err(fail)?;
    Ok(Json(preview))
}

#[derive(Default, Deserialize)]
pub(super) struct ApplicationRulesQuery {
    family: Option<String>,
}

pub(super) async fn application_rules(
    State(state): State<AppState>,
    Path((slug, id)): Path<(String, ConnectorId)>,
    Query(query): Query<ApplicationRulesQuery>,
    actor: Option<Extension<HumanActor>>,
    Extension(ctx): Extension<AdminMutationContext>,
    headers: HeaderMap,
) -> Result<Json<Value>, ApiError> {
    let fail = |e| ApiError::new(e, request_id_from(&headers));
    let (ws, owner) = owner_scope(&state, &slug, actor, &ctx)
        .await
        .map_err(fail)?;
    let app = state
        .store
        .get_application(ws.id, id)
        .await
        .map_err(fail)?
        .ok_or_else(|| fail(DomainError::not_found("Application not found")))?;
    if actor.is_some() {
        native_connection::require_personal_scope(&app, &ws).map_err(fail)?;
    }
    let saved_guard = parse_application_guard(&app.type_id, &app.config)
        .map_err(fail)?
        .filter(|cfg| cfg.enabled);
    let requested_family = query
        .family
        .as_deref()
        .map(str::trim)
        .filter(|f| !f.is_empty());
    if let Some(fam) = requested_family
        && groups_for_family(fam).is_empty()
    {
        return Err(fail(DomainError::validation(
            "Unknown operation guard protocol family",
        )));
    }
    let store = state.approval.store().await.map_err(fail)?;
    if let Some(config) = &saved_guard {
        let recorded_owner = store.policy_owner(app.id, app.config_version).await;
        if config
            .owner
            .as_ref()
            .or(recorded_owner.as_ref())
            .is_some_and(|o| o != &owner)
            || (actor.is_none() && config.owner.is_none() && recorded_owner.is_none())
        {
            return Err(fail(DomainError::capability_denied(
                "Only the application guard owner may view its rules",
            )));
        }
        let matches_requested = match (requested_family, config.policy.as_ref()) {
            (Some(fam), Some(pol)) => pol.family() == fam,
            _ => true,
        };
        if matches_requested {
            let groups = state
                .store
                .application_guard_chain(ws.id, id)
                .await
                .map_err(fail)?;
            let effective = store
                .application_effective_rules(&owner, config, &groups)
                .await
                .map_err(fail)?;
            return Ok(Json(json!({"enabled": true, "effective": effective})));
        }
    }
    if let Some(fam) = requested_family {
        let groups = state
            .store
            .application_guard_chain(ws.id, id)
            .await
            .map_err(fail)?;
        let mut view = store
            .group_guard_view(&owner, &groups, Some(fam))
            .await
            .map_err(fail)?;
        let inherited = view.effective.remove(fam).filter(|e| !e.sources.is_empty());
        return Ok(Json(json!({
            "enabled": saved_guard.is_some(),
            "effective": inherited,
        })));
    }
    Ok(Json(json!({"enabled": false, "effective": null})))
}
