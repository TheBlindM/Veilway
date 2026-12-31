//! Thin HTTP control-plane routes and compile-time feature gate for the isolated
//! `veilway-approval` bulkhead (`ADR-0034`).

use axum::Router;
use serde_json::Value;
use veilway_domain::{Application, DomainError};
use veilway_persistence::AdminMutationContext;

use crate::AppState;

#[cfg(feature = "experimental-approval")]
mod groups;

#[cfg(feature = "experimental-approval")]
pub use enabled::ApprovalRuntime;
#[cfg(feature = "experimental-approval")]
pub(crate) use enabled::{
    fail_closed_disabled_error, is_guarded_application, routes, snapshot_if_guarded,
    stamp_application_guard_owner, validate_application_guard,
};

#[cfg(not(feature = "experimental-approval"))]
pub use disabled::ApprovalRuntime;
#[cfg(not(feature = "experimental-approval"))]
pub(crate) use disabled::{
    fail_closed_disabled_error, is_guarded_application, routes, snapshot_if_guarded,
    stamp_application_guard_owner, validate_application_guard,
};

#[cfg(feature = "experimental-approval")]
mod enabled {
    use super::*;
    use axum::{
        Extension, Json,
        extract::{Path, Query, State},
        http::{HeaderMap, StatusCode},
        routing::{get, post},
    };
    use serde::Deserialize;
    use serde_json::json;
    use uuid::Uuid;
    use veilway_approval::{
        AiTestResult, ApprovalDecisionChoice, ApprovalPrincipal, ConnectionScopeKind,
        ExperimentalApprovalConfig, ExperimentalApprovalSettingsView, OperationAuditFilter,
        PermissionRules, PermissionTemplate, TemplateBinding, UpdateExperimentalApprovalSettings,
        parse_application_guard,
    };
    pub use veilway_approval::{
        ApprovalRuntime, fail_closed_disabled_error, is_guarded_application,
    };
    use veilway_domain::{ConnectorId, UserId, WorkspaceRole};

    use crate::{
        applications::{self, ApplicationDetailResponse},
        error::{ApiError, request_id_from},
        native_connection,
        workspace_sharing::HumanActor,
    };

    pub(crate) fn validate_application_guard(
        type_id: &str,
        config: &Value,
    ) -> Result<(), DomainError> {
        parse_application_guard(type_id, config).map(|_| ())
    }

    pub(crate) async fn stamp_application_guard_owner(
        state: &AppState,
        existing: Option<&Application>,
        app: &mut Application,
        context: &AdminMutationContext,
    ) -> Result<(), DomainError> {
        let caller = ApprovalPrincipal::new(context.issuer.clone(), context.subject.clone());
        if let Some(prev) = existing
            && is_guarded_application(prev)
        {
            let recorded = match state.approval.store().await {
                Ok(store) => store.policy_owner(prev.id, prev.config_version).await,
                Err(_) => None,
            };
            let prev_owner = parse_application_guard(&prev.type_id, &prev.config)
                .ok()
                .flatten()
                .and_then(|cfg| cfg.owner)
                .or(recorded);
            if let Some(owner) = prev_owner
                && owner != caller
            {
                return Err(DomainError::capability_denied(
                    "Only the application guard owner may update its operation guard",
                ));
            }
        }
        if let Some(guard_obj) = app
            .config
            .get_mut("experimental_approval")
            .and_then(Value::as_object_mut)
            && guard_obj.get("enabled").and_then(Value::as_bool) == Some(true)
        {
            guard_obj.insert(
                "owner".into(),
                serde_json::to_value(&caller).map_err(|_| DomainError::internal())?,
            );
        }
        Ok(())
    }

    pub(crate) async fn snapshot_if_guarded(
        state: &AppState,
        app: &Application,
        context: &AdminMutationContext,
    ) -> Result<(), DomainError> {
        if is_guarded_application(app) {
            let owner = ApprovalPrincipal::new(context.issuer.clone(), context.subject.clone());
            state
                .approval
                .snapshot_application_policy(app, &owner)
                .await?;
        }
        Ok(())
    }

    pub(crate) fn routes() -> Router<AppState> {
        Router::new()
            .route(
                "/system-settings/experimental-approval",
                get(get_settings).put(update_settings),
            )
            .route(
                "/system-settings/experimental-approval/test-ai",
                post(test_ai),
            )
            .route(
                "/experimental/approval/templates",
                get(list_templates).post(publish_template),
            )
            .route(
                "/experimental/approval/workspaces/{slug}/applications/{id}/template",
                post(change_application_template),
            )
            .route(
                "/experimental/approval/workspaces/{slug}/application-groups/{id}/templates",
                get(groups::get_templates).put(groups::update_templates),
            )
            .route(
                "/experimental/approval/workspaces/{slug}/applications/{id}/effective-rules",
                get(groups::application_rules),
            )
            .route(
                "/experimental/approval/workspaces/{slug}/applications/{id}/catalog",
                post(discover_application_catalog),
            )
            .route("/experimental/approval/pending", get(list_pending))
            .route(
                "/experimental/approval/pending/{id}/decide",
                post(decide_pending),
            )
            .route(
                "/experimental/approval/workspaces/{slug}/operations",
                get(list_operations),
            )
    }

    async fn require_platform_admin(
        state: &AppState,
        actor: Option<&HumanActor>,
    ) -> Result<(), DomainError> {
        if let Some(actor) = actor {
            let user = state.store.local_user(actor.0).await?;
            if !user.platform_admin {
                return Err(DomainError::capability_denied(
                    "Platform administrator access required",
                ));
            }
        }
        Ok(())
    }

    fn principal_from_admin(ctx: &AdminMutationContext) -> ApprovalPrincipal {
        ApprovalPrincipal::new(ctx.issuer.clone(), ctx.subject.clone())
    }

    pub(crate) async fn get_settings(
        State(state): State<AppState>,
        actor: Option<Extension<HumanActor>>,
        headers: HeaderMap,
    ) -> Result<Json<ExperimentalApprovalSettingsView>, ApiError> {
        let fail = |e| ApiError::new(e, request_id_from(&headers));
        require_platform_admin(&state, actor.as_ref().map(|a| &a.0))
            .await
            .map_err(fail)?;
        let view = state.approval.get_settings().await.map_err(fail)?;
        Ok(Json(view))
    }

    pub(crate) async fn update_settings(
        State(state): State<AppState>,
        actor: Option<Extension<HumanActor>>,
        headers: HeaderMap,
        Json(body): Json<UpdateExperimentalApprovalSettings>,
    ) -> Result<Json<ExperimentalApprovalSettingsView>, ApiError> {
        let fail = |e| ApiError::new(e, request_id_from(&headers));
        require_platform_admin(&state, actor.as_ref().map(|a| &a.0))
            .await
            .map_err(fail)?;
        let updated = state.approval.update_settings(&body).await.map_err(fail)?;
        Ok(Json(updated))
    }

    #[derive(Default, Deserialize)]
    #[serde(deny_unknown_fields)]
    pub(crate) struct TestAiRequest {
        pub endpoint_url: Option<String>,
        pub model: Option<String>,
        pub api_key: Option<String>,
    }

    pub(crate) async fn test_ai(
        State(state): State<AppState>,
        actor: Option<Extension<HumanActor>>,
        headers: HeaderMap,
        Json(body): Json<TestAiRequest>,
    ) -> Result<Json<AiTestResult>, ApiError> {
        let fail = |e| ApiError::new(e, request_id_from(&headers));
        require_platform_admin(&state, actor.as_ref().map(|a| &a.0))
            .await
            .map_err(fail)?;
        let res = state
            .approval
            .test_ai(
                body.endpoint_url.as_deref(),
                body.model.as_deref(),
                body.api_key.as_deref(),
            )
            .await
            .map_err(fail)?;
        Ok(Json(res))
    }

    pub(crate) async fn list_templates(
        State(state): State<AppState>,
        Extension(ctx): Extension<AdminMutationContext>,
        headers: HeaderMap,
    ) -> Result<Json<Value>, ApiError> {
        let fail = |e| ApiError::new(e, request_id_from(&headers));
        let owner = principal_from_admin(&ctx);
        let templates = state.approval.list_templates(&owner).await.map_err(fail)?;
        Ok(Json(json!({ "templates": templates })))
    }

    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    pub(crate) struct PublishTemplateRequest {
        pub template_id: Option<String>,
        pub name: String,
        pub family: String,
        pub rules: PermissionRules,
    }

    pub(crate) async fn publish_template(
        State(state): State<AppState>,
        Extension(ctx): Extension<AdminMutationContext>,
        headers: HeaderMap,
        Json(body): Json<PublishTemplateRequest>,
    ) -> Result<(StatusCode, Json<PermissionTemplate>), ApiError> {
        let fail = |e| ApiError::new(e, request_id_from(&headers));
        if !state.approval.is_enabled() {
            return Err(fail(fail_closed_disabled_error()));
        }
        let owner = principal_from_admin(&ctx);
        let published = state
            .approval
            .publish_template(
                &owner,
                body.template_id.as_deref(),
                &body.name,
                &body.family,
                &body.rules,
            )
            .await
            .map_err(fail)?;
        Ok((StatusCode::CREATED, Json(published)))
    }

    #[derive(Deserialize)]
    #[serde(tag = "action", rename_all = "snake_case")]
    pub(crate) enum TemplateBindingAction {
        Bind {
            template_id: String,
            version: u32,
            #[serde(default)]
            follow_latest: bool,
            expected_config_version: Option<u64>,
        },
        Unbind {
            expected_config_version: Option<u64>,
        },
    }

    pub(crate) async fn change_application_template(
        State(state): State<AppState>,
        Path((slug, id)): Path<(String, ConnectorId)>,
        actor: Option<Extension<HumanActor>>,
        Extension(ctx): Extension<AdminMutationContext>,
        headers: HeaderMap,
        Json(action): Json<TemplateBindingAction>,
    ) -> Result<Json<ApplicationDetailResponse>, ApiError> {
        let fail = |e| ApiError::new(e, request_id_from(&headers));
        if !state.approval.is_enabled() {
            return Err(fail(fail_closed_disabled_error()));
        }
        let ws = state
            .store
            .get_workspace_by_slug(&slug)
            .await
            .map_err(fail)?;
        if let Some(Extension(actor)) = &actor {
            state
                .store
                .require_workspace_role(ws.id, actor.0, WorkspaceRole::Owner)
                .await
                .map_err(fail)?;
        }
        let mut app = state
            .store
            .get_application(ws.id, id)
            .await
            .map_err(fail)?
            .ok_or_else(|| fail(DomainError::not_found("application not found")))?;
        if actor.is_some() {
            native_connection::require_personal_scope(&app, &ws).map_err(fail)?;
        }

        let owner = principal_from_admin(&ctx);
        let current_guard: ExperimentalApprovalConfig = parse_application_guard(
            &app.type_id,
            &app.config,
        )
        .map_err(fail)?
        .ok_or_else(|| {
            fail(DomainError::validation(
                "Enable experimental operation guard on the application before binding a template",
            ))
        })?;
        let store = state.approval.store().await.map_err(fail)?;
        let recorded_owner = store.policy_owner(app.id, app.config_version).await;
        if current_guard
            .owner
            .as_ref()
            .or(recorded_owner.as_ref())
            .is_some_and(|o| o != &owner)
            || (actor.is_none() && current_guard.owner.is_none() && recorded_owner.is_none())
        {
            return Err(fail(DomainError::capability_denied(
                "Only the application guard owner may modify its template",
            )));
        }

        let (mut next_guard, expected_version) = match action {
            TemplateBindingAction::Bind {
                template_id,
                version,
                follow_latest,
                expected_config_version,
            } => {
                let Some(policy) = &current_guard.policy else {
                    return Err(fail(DomainError::validation(
                        "Application experimental guard policy is missing",
                    )));
                };
                let binding = TemplateBinding {
                    template_id,
                    version,
                    follow_latest,
                };
                store
                    .resolve_template(&owner, &binding, policy.family())
                    .await
                    .map_err(fail)?;
                let mut updated_guard = current_guard;
                updated_guard.template_binding = Some(binding);
                (updated_guard, expected_config_version)
            }
            TemplateBindingAction::Unbind {
                expected_config_version,
            } => {
                let preserved = state
                    .approval
                    .unbind_template_preserving_rules(&owner, current_guard)
                    .await
                    .map_err(fail)?;
                (preserved, expected_config_version)
            }
        };
        next_guard.owner = Some(owner.clone());

        if let Some(obj) = app.config.as_object_mut() {
            obj.insert(
                "experimental_approval".into(),
                serde_json::to_value(&next_guard).map_err(|_| fail(DomainError::internal()))?,
            );
        }
        let actor_uid: Option<UserId> = actor.map(|Extension(a)| a.0);
        let event = applications::management_event(
            &ctx,
            ws.id,
            "application.experimental_template.updated",
            app.id,
            "/template",
        );
        let saved = state
            .store
            .update_application_with_inline_credentials(
                &app,
                &[],
                actor_uid,
                expected_version,
                Some(&event),
            )
            .await
            .map_err(fail)?;
        state
            .approval
            .snapshot_application_policy(&saved, &owner)
            .await
            .map_err(fail)?;

        Ok(Json(applications::detail_response(&state, &saved).await?))
    }

    pub(crate) async fn discover_application_catalog(
        State(state): State<AppState>,
        Path((slug, id)): Path<(String, ConnectorId)>,
        actor: Option<Extension<HumanActor>>,
        headers: HeaderMap,
    ) -> Result<Json<Value>, ApiError> {
        let fail = |e| ApiError::new(e, request_id_from(&headers));
        if !state.approval.is_enabled() {
            return Err(fail(fail_closed_disabled_error()));
        }
        let ws = state
            .store
            .get_workspace_by_slug(&slug)
            .await
            .map_err(fail)?;
        if let Some(Extension(actor)) = &actor {
            state
                .store
                .require_workspace_role(ws.id, actor.0, WorkspaceRole::Owner)
                .await
                .map_err(fail)?;
        }
        let app = state
            .store
            .get_application(ws.id, id)
            .await
            .map_err(fail)?
            .ok_or_else(|| fail(DomainError::not_found("application not found")))?;
        if actor.is_some() {
            native_connection::require_personal_scope(&app, &ws).map_err(fail)?;
        }
        let (database, tables) = native_connection::discover_sql_catalog(&state, &app)
            .await
            .map_err(fail)?;
        Ok(Json(json!({
            "database": database,
            "tables": tables,
        })))
    }

    pub(crate) async fn list_pending(
        State(state): State<AppState>,
        actor: Option<Extension<HumanActor>>,
        Extension(ctx): Extension<AdminMutationContext>,
        headers: HeaderMap,
    ) -> Result<Json<Value>, ApiError> {
        let fail = |e| ApiError::new(e, request_id_from(&headers));
        if !state.approval.is_enabled() {
            return Ok(Json(json!({ "items": [] })));
        }
        let approver = principal_from_admin(&ctx);
        let shared_spaces_owned: Vec<veilway_domain::WorkspaceId> =
            if let Some(Extension(a)) = &actor {
                state
                    .store
                    .user_workspaces_with_roles(a.0)
                    .await
                    .map_err(fail)?
                    .into_iter()
                    .filter_map(|(ws, role)| (role == WorkspaceRole::Owner).then_some(ws.id))
                    .collect()
            } else {
                Vec::new()
            };
        let items = state
            .approval
            .queue()
            .list_for_approver(&approver, &shared_spaces_owned);
        Ok(Json(json!({ "items": items })))
    }

    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    pub(crate) struct DecidePendingRequest {
        pub decision: ApprovalDecisionChoice,
    }

    pub(crate) async fn decide_pending(
        State(state): State<AppState>,
        Path(id): Path<Uuid>,
        actor: Option<Extension<HumanActor>>,
        Extension(ctx): Extension<AdminMutationContext>,
        headers: HeaderMap,
        Json(body): Json<DecidePendingRequest>,
    ) -> Result<Json<Value>, ApiError> {
        let fail = |e| ApiError::new(e, request_id_from(&headers));
        if !state.approval.is_enabled() {
            return Err(fail(fail_closed_disabled_error()));
        }
        let approver = principal_from_admin(&ctx);
        let scope_kind = state.approval.queue().inspect_scope(id).ok_or_else(|| {
            fail(DomainError::not_found(
                "Approval request is no longer pending",
            ))
        })?;

        let is_shared_space_owner = match (&scope_kind, &actor) {
            (
                ConnectionScopeKind::Shared {
                    shared_workspace_id,
                },
                Some(Extension(a)),
            ) => state
                .store
                .require_workspace_role(*shared_workspace_id, a.0, WorkspaceRole::Owner)
                .await
                .is_ok(),
            _ => false,
        };

        let resolved = state
            .approval
            .queue()
            .decide(id, &approver, is_shared_space_owner, body.decision)
            .map_err(fail)?;
        Ok(Json(json!({
            "accepted": true,
            "id": resolved.id,
            "decision": body.decision,
        })))
    }

    pub(crate) async fn list_operations(
        State(state): State<AppState>,
        Path(slug): Path<String>,
        Query(filter): Query<OperationAuditFilter>,
        actor: Option<Extension<HumanActor>>,
        headers: HeaderMap,
    ) -> Result<Json<Value>, ApiError> {
        let fail = |e| ApiError::new(e, request_id_from(&headers));
        let ws = state
            .store
            .get_workspace_by_slug(&slug)
            .await
            .map_err(fail)?;
        let actor_uid = actor.map(|Extension(a)| a.0);
        let mut can_decrypt = actor_uid.is_none(); // OIDC platform admin
        if let Some(uid) = actor_uid {
            let role = state
                .store
                .require_workspace_role(ws.id, uid, WorkspaceRole::Member)
                .await
                .map_err(fail)?;
            can_decrypt = role == WorkspaceRole::Owner
                || state
                    .store
                    .can_view_protocol_activity(ws.id, Some(uid))
                    .await
                    .unwrap_or(false);
        }
        let viewer_personal_ws = match actor_uid {
            Some(uid) => state
                .store
                .get_workspace_by_slug(&format!("ws-{uid}"))
                .await
                .ok()
                .map(|w| w.id),
            None => Some(ws.id),
        };
        let operations = state
            .approval
            .list_operations_for_viewer(ws.id, &filter, can_decrypt, viewer_personal_ws)
            .await
            .map_err(fail)?;
        Ok(Json(json!({ "operations": operations })))
    }
}

#[cfg(not(feature = "experimental-approval"))]
mod disabled {
    use super::*;
    use std::sync::Arc;
    use veilway_domain::ErrorCode;
    use veilway_persistence::{Keyring, live_feed::LiveFeedHub};

    /// Compile-time disabled Fail-Closed stub when `veilway-transport` is built
    /// with `--no-default-features`.
    #[derive(Default)]
    pub struct ApprovalRuntime;

    impl ApprovalRuntime {
        pub async fn open(
            _db_url: &str,
            _keyring: Option<Keyring>,
            _live_feed: Option<Arc<LiveFeedHub>>,
        ) -> Result<Arc<Self>, DomainError> {
            Ok(Arc::new(Self))
        }

        pub fn lazy_in_memory(
            _keyring: Option<Keyring>,
            _live_feed: Option<Arc<LiveFeedHub>>,
        ) -> Arc<Self> {
            Arc::new(Self)
        }

        #[inline]
        pub fn is_enabled(&self) -> bool {
            false
        }
    }

    pub(crate) fn is_guarded_application(app: &Application) -> bool {
        app.config
            .get("experimental_approval")
            .and_then(|v| v.get("enabled"))
            .and_then(Value::as_bool)
            .unwrap_or(false)
    }

    pub(crate) fn fail_closed_disabled_error() -> DomainError {
        DomainError::new(ErrorCode::CapabilityDenied, "experimental_feature_disabled")
    }

    pub(crate) fn validate_application_guard(
        _type_id: &str,
        config: &Value,
    ) -> Result<(), DomainError> {
        if config
            .get("experimental_approval")
            .and_then(|v| v.get("enabled"))
            .and_then(Value::as_bool)
            .unwrap_or(false)
        {
            return Err(fail_closed_disabled_error());
        }
        Ok(())
    }

    pub(crate) async fn snapshot_if_guarded(
        _state: &AppState,
        _app: &Application,
        _context: &AdminMutationContext,
    ) -> Result<(), DomainError> {
        Ok(())
    }

    pub(crate) async fn stamp_application_guard_owner(
        _state: &AppState,
        _existing: Option<&Application>,
        _app: &mut Application,
        _context: &AdminMutationContext,
    ) -> Result<(), DomainError> {
        Ok(())
    }

    pub(crate) fn routes() -> Router<AppState> {
        Router::new()
    }
}
