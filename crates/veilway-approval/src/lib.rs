//! Bulkhead-isolated Experimental L7 Operation Guard, Versioned Permission Templates,
//! OpenAI-compatible Risk Reviewer, and 60s Online Human Approval runtime (`ADR-0034`).
//!
//! Bulkhead invariants:
//! 1. **Physical code isolation**: all L7 SQL/Redis/HTTP/SSH guard compilers, template
//!    resolution, AI circuit-breaker client, and online approval queue live in this crate.
//! 2. **Storage & write-lock isolation**: uses `<VEILWAY_DATA_DIR>/experimental_approval.db`
//!    with its own SQLite WAL pool and async write mutex — zero tables or `TRIGGER`s in
//!    main `veilway.db`, zero main `DatabaseStore` write locks acquired on the data plane.
//! 3. **Runtime memory & panic isolation**: all state lives on `Arc<ApprovalRuntime>`
//!    (zero process-wide `static Mutex`, zero `.unwrap()`), bounded semaphores & queue
//!    (`<= 256` global, `<= 8` per session), and `AssertUnwindSafe(...).catch_unwind()`
//!    around every guarded connection task so any parser error/panic closes only that
//!    single experimental connection with `"experimental_guard_error"`.

pub mod ai_reviewer;
mod groups;
pub mod guards;
pub mod policy;
pub mod queue;
pub mod sql_mysql;
pub mod sql_pg;
pub mod store;

use std::{
    future::Future,
    panic::AssertUnwindSafe,
    pin::Pin,
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicU64, Ordering},
    },
    time::Duration,
};

use futures_util::FutureExt;
use serde_json::{Value, json};
use tokio::{
    io::DuplexStream,
    sync::{OnceCell, OwnedSemaphorePermit, Semaphore},
    time::Instant,
};
use uuid::Uuid;
use veilway_connect::{ConnectionStream, SshConnection};
use veilway_domain::{Application, ConnectorId, DomainError, ErrorCode, WorkspaceId};
use veilway_persistence::{Keyring, group_guards::GroupGuardEntry, live_feed::LiveFeedHub};

pub use ai_reviewer::{
    AiReviewer, AiReviewerConfig, AiTestResult, AiVerdict, redact_operation_skeleton,
    resolve_ai_env_fallback, resolve_automatic_decision,
};
pub use groups::{EffectiveRules, GroupGuardConfig, GroupGuardView, TemplateSource};
pub use guards::http::{
    HttpGuardEvaluation, denied_json_body as http_denied_json_body,
    filter_response_body as filter_http_response_body,
};
pub use guards::mysql::{
    discover_mysql_catalog, is_supported_mysql_version, verify_mysql_guarded_upstream,
};
pub use guards::postgres::{
    discover_postgres_catalog, is_supported_postgres_version_num, verify_postgres_guarded_upstream,
};
pub use policy::{
    ApprovalPrincipal, ControlledAction, ControlledShellPolicy, DeniedObject,
    ExperimentalApprovalConfig, GuardPolicy, HttpGuardPolicy, HttpRouteRule, PermissionRules,
    PermissionTemplate, QueryLimits, REDIS_COMMANDS, RedisGuardPolicy, SHELL_GROUPS,
    SqlGuardPolicy, SqlTableRule, SshGuardPolicy, TemplateBinding, builtin_templates,
    groups_for_family, http_method_group, is_guarded_application, parse_application_guard,
    redis_command_group, route_template_matches,
};
pub use queue::{
    APPROVAL_TIMEOUT, ApprovalDecisionChoice, ApprovalQueue, ConnectionScopeKind,
    EnqueueApprovalRequest, MAX_GLOBAL_PENDING, MAX_SESSION_PENDING, PendingApprovalView,
    SessionApprovalTracker, is_authorized_approver,
};
pub use store::{
    ApprovalStore, ExperimentalApprovalSettingsView, NewOperationDecision, OperationAuditFilter,
    OperationAuditRecord, UpdateExperimentalApprovalSettings,
};

const MAX_GUARDED_SESSIONS: usize = 128;
/// Shared 64 MiB byte-buffer ceiling across all active guarded operations (1 KiB per permit).
const MAX_GUARDED_BUFFER_KIB: usize = 65_536;

pub type LiveAccessRecheckFn =
    Arc<dyn Fn() -> Pin<Box<dyn Future<Output = Option<&'static str>> + Send>> + Send + Sync>;

/// Runtime bulkhead owned by `AppState` (`pub approval: Arc<ApprovalRuntime>`).
pub struct ApprovalRuntime {
    enabled: AtomicBool,
    template_epoch: AtomicU64,
    db_url: String,
    keyring: Option<Keyring>,
    store_cell: OnceCell<ApprovalStore>,
    ai_reviewer: AiReviewer,
    queue: ApprovalQueue,
    session_semaphore: Arc<Semaphore>,
    buffer_semaphore: Arc<Semaphore>,
}

impl Default for ApprovalRuntime {
    fn default() -> Self {
        Self {
            enabled: AtomicBool::new(false),
            template_epoch: AtomicU64::new(0),
            db_url: "sqlite::memory:".into(),
            keyring: None,
            store_cell: OnceCell::new(),
            ai_reviewer: AiReviewer::new(),
            queue: ApprovalQueue::new(None),
            session_semaphore: Arc::new(Semaphore::new(MAX_GUARDED_SESSIONS)),
            buffer_semaphore: Arc::new(Semaphore::new(MAX_GUARDED_BUFFER_KIB)),
        }
    }
}

fn sqlite_file_exists(db_url: &str) -> bool {
    let base = db_url.split('?').next().unwrap_or(db_url);
    if matches!(base, "sqlite::memory:" | "sqlite://:memory:") {
        return true;
    }
    let path = base
        .strip_prefix("sqlite://")
        .or_else(|| base.strip_prefix("sqlite:"))
        .unwrap_or(base);
    if path.starts_with("file:") {
        return true;
    }
    std::path::Path::new(path).exists()
}

impl ApprovalRuntime {
    /// Open the sidecar SQLite runtime (`<VEILWAY_DATA_DIR>/experimental_approval.db` or
    /// `sqlite::memory:`). When pointing at a non-existent sidecar file on a fresh deployment,
    /// defers creating the `.db` file until experimental settings or APIs are actually used.
    pub async fn open(
        db_url: &str,
        keyring: Option<Keyring>,
        live_feed: Option<Arc<LiveFeedHub>>,
    ) -> Result<Arc<Self>, DomainError> {
        let cell = OnceCell::new();
        let enabled = if sqlite_file_exists(db_url) {
            let store = ApprovalStore::connect_and_migrate(db_url, keyring.clone()).await?;
            let (settings, _) = store.load_settings().await?;
            let flag = settings.enabled;
            let _ = cell.set(store);
            flag
        } else {
            false
        };
        Ok(Arc::new(Self {
            enabled: AtomicBool::new(enabled),
            template_epoch: AtomicU64::new(0),
            db_url: db_url.to_owned(),
            keyring,
            store_cell: cell,
            ai_reviewer: AiReviewer::new(),
            queue: ApprovalQueue::new(live_feed),
            session_semaphore: Arc::new(Semaphore::new(MAX_GUARDED_SESSIONS)),
            buffer_semaphore: Arc::new(Semaphore::new(MAX_GUARDED_BUFFER_KIB)),
        }))
    }

    /// Construct a disabled-by-default lazy in-memory runtime for lightweight tests.
    /// Zero SQLite connections are opened unless experimental APIs are explicitly invoked.
    pub fn lazy_in_memory(
        keyring: Option<Keyring>,
        live_feed: Option<Arc<LiveFeedHub>>,
    ) -> Arc<Self> {
        Arc::new(Self {
            enabled: AtomicBool::new(false),
            template_epoch: AtomicU64::new(0),
            db_url: "sqlite::memory:".into(),
            keyring,
            store_cell: OnceCell::new(),
            ai_reviewer: AiReviewer::new(),
            queue: ApprovalQueue::new(live_feed),
            session_semaphore: Arc::new(Semaphore::new(MAX_GUARDED_SESSIONS)),
            buffer_semaphore: Arc::new(Semaphore::new(MAX_GUARDED_BUFFER_KIB)),
        })
    }

    /// Lock-free atomic check of the platform-level experimental Beta switch.
    #[inline]
    pub fn is_enabled(&self) -> bool {
        self.enabled.load(Ordering::Acquire)
    }

    pub fn ai_reviewer(&self) -> &AiReviewer {
        &self.ai_reviewer
    }

    pub fn queue(&self) -> &ApprovalQueue {
        &self.queue
    }

    pub async fn store(&self) -> Result<&ApprovalStore, DomainError> {
        self.store_cell
            .get_or_try_init(|| {
                ApprovalStore::connect_and_migrate(&self.db_url, self.keyring.clone())
            })
            .await
    }

    pub async fn get_settings(&self) -> Result<ExperimentalApprovalSettingsView, DomainError> {
        let store = self.store().await?;
        let (view, _) = store.load_settings().await?;
        self.enabled.store(view.enabled, Ordering::Release);
        Ok(view)
    }

    pub async fn update_settings(
        &self,
        input: &UpdateExperimentalApprovalSettings,
    ) -> Result<ExperimentalApprovalSettingsView, DomainError> {
        let store = self.store().await?;
        let updated = store.update_settings(input).await?;
        self.enabled.store(updated.enabled, Ordering::Release);
        if input.endpoint_url.is_some() || input.model.is_some() || input.api_key.is_some() {
            self.ai_reviewer.reset_circuit();
        }
        Ok(updated)
    }

    pub async fn test_ai(
        &self,
        endpoint_override: Option<&str>,
        model_override: Option<&str>,
        api_key_override: Option<&str>,
    ) -> Result<AiTestResult, DomainError> {
        let store = self.store().await?;
        let (saved, stored_key) = store.load_settings().await?;
        let (env_url, env_model, env_key) = resolve_ai_env_fallback();
        let url = endpoint_override
            .filter(|s| !s.trim().is_empty())
            .or_else(|| {
                (!saved.endpoint_url.trim().is_empty()).then_some(saved.endpoint_url.as_str())
            })
            .or(env_url.as_deref())
            .unwrap_or("");
        let model = model_override
            .filter(|s| !s.trim().is_empty())
            .or_else(|| (!saved.model.trim().is_empty()).then_some(saved.model.as_str()))
            .or(env_model.as_deref())
            .unwrap_or("");
        let override_zero = api_key_override
            .filter(|s| !s.trim().is_empty())
            .map(|s| zeroize::Zeroizing::new(s.trim().to_owned()));
        let key_ref = override_zero
            .as_ref()
            .or(stored_key.as_ref())
            .or(env_key.as_ref());
        Ok(self
            .ai_reviewer
            .test_connectivity(url, model, key_ref)
            .await)
    }

    pub async fn list_templates(
        &self,
        owner: &ApprovalPrincipal,
    ) -> Result<Vec<PermissionTemplate>, DomainError> {
        self.store().await?.list_templates(owner).await
    }

    pub async fn publish_template(
        &self,
        owner: &ApprovalPrincipal,
        template_id: Option<&str>,
        name: &str,
        family: &str,
        rules: &PermissionRules,
    ) -> Result<PermissionTemplate, DomainError> {
        let published = self
            .store()
            .await?
            .publish_template(owner, template_id, name, family, rules)
            .await?;
        self.template_epoch.fetch_add(1, Ordering::Release);
        Ok(published)
    }

    /// Sessions following the latest version must recheck after a successful publication.
    pub fn template_epoch(&self) -> u64 {
        self.template_epoch.load(Ordering::Acquire)
    }

    /// Unbind any template from `guard_cfg` while preserving the effective merged rules
    /// so unbinding NEVER silently widens permissions (`ADR-0034`).
    pub async fn unbind_template_preserving_rules(
        &self,
        owner: &ApprovalPrincipal,
        mut guard_cfg: ExperimentalApprovalConfig,
    ) -> Result<ExperimentalApprovalConfig, DomainError> {
        if let (Some(policy), Some(binding)) = (&guard_cfg.policy, &guard_cfg.template_binding) {
            let tpl = self
                .store()
                .await?
                .resolve_template(owner, binding, policy.family())
                .await?;
            guard_cfg.rules = guard_cfg.rules.tighten(&tpl.rules);
        }
        guard_cfg.template_binding = None;
        Ok(guard_cfg)
    }

    pub async fn snapshot_application_policy(
        &self,
        app: &Application,
        owner: &ApprovalPrincipal,
    ) -> Result<(), DomainError> {
        let Some(cfg) = parse_application_guard(&app.type_id, &app.config)? else {
            return Ok(());
        };
        if !cfg.enabled {
            return Ok(());
        }
        self.store()
            .await?
            .record_policy_version(app.id, app.config_version, app.workspace_id, owner, &cfg)
            .await
    }

    pub async fn list_operations(
        &self,
        workspace_id: WorkspaceId,
        filter: &OperationAuditFilter,
        decrypt_denied_objects: bool,
    ) -> Result<Vec<OperationAuditRecord>, DomainError> {
        self.store()
            .await?
            .list_operations(workspace_id, filter, decrypt_denied_objects)
            .await
    }

    pub async fn list_operations_for_viewer(
        &self,
        workspace_id: WorkspaceId,
        filter: &OperationAuditFilter,
        decrypt_denied_objects: bool,
        viewer_personal_workspace_id: Option<WorkspaceId>,
    ) -> Result<Vec<OperationAuditRecord>, DomainError> {
        self.store()
            .await?
            .list_operations_for_viewer(
                workspace_id,
                filter,
                decrypt_denied_objects,
                viewer_personal_workspace_id,
            )
            .await
    }

    #[allow(clippy::too_many_arguments)]
    pub async fn prepare_guarded_session(
        self: &Arc<Self>,
        app: &Application,
        session_id: Uuid,
        workspace_id: WorkspaceId,
        fallback_app_owner: Option<ApprovalPrincipal>,
        initiator: ApprovalPrincipal,
        device_id: String,
        scope_kind: ConnectionScopeKind,
        recheck_access: LiveAccessRecheckFn,
    ) -> Result<(GuardedSessionContext, GuardPolicy), &'static str> {
        self.prepare_guarded_session_with_groups(
            app,
            session_id,
            workspace_id,
            fallback_app_owner,
            initiator,
            device_id,
            scope_kind,
            recheck_access,
            &[],
        )
        .await
    }

    #[allow(clippy::too_many_arguments)]
    pub async fn prepare_guarded_session_with_groups(
        self: &Arc<Self>,
        app: &Application,
        session_id: Uuid,
        workspace_id: WorkspaceId,
        fallback_app_owner: Option<ApprovalPrincipal>,
        initiator: ApprovalPrincipal,
        device_id: String,
        scope_kind: ConnectionScopeKind,
        recheck_access: LiveAccessRecheckFn,
        groups: &[GroupGuardEntry],
    ) -> Result<(GuardedSessionContext, GuardPolicy), &'static str> {
        if !self.is_enabled() {
            return Err("experimental_feature_disabled");
        }
        let permit = self
            .session_semaphore
            .clone()
            .try_acquire_owned()
            .map_err(|_| "connection_budget_reached")?;
        let store = self.store().await.map_err(|_| "experimental_guard_error")?;
        let guard_cfg = parse_application_guard(&app.type_id, &app.config)
            .ok()
            .flatten()
            .filter(|c| c.enabled)
            .ok_or("experimental_guard_error")?;
        let policy = guard_cfg.policy.clone().ok_or("experimental_guard_error")?;

        let recorded_owner = store.policy_owner(app.id, app.config_version).await;
        let app_owner = if let Some(explicit) = &guard_cfg.owner {
            explicit.clone()
        } else if let Some(recorded) = recorded_owner.clone() {
            recorded
        } else if let Some(fallback) = fallback_app_owner {
            fallback
        } else {
            return Err("experimental_guard_error");
        };

        if recorded_owner.is_none() {
            store
                .record_policy_version(
                    app.id,
                    app.config_version,
                    app.workspace_id,
                    &app_owner,
                    &guard_cfg,
                )
                .await
                .map_err(|_| "experimental_guard_error")?;
        }

        let resolved = store
            .application_effective_rules(&app_owner, &guard_cfg, groups)
            .await
            .map_err(|_| "experimental_guard_error")?;
        if resolved.sources.iter().any(|s| s.group_id.is_some()) {
            store
                .record_group_snapshot(session_id, app.workspace_id, app.id, &resolved)
                .await
                .map_err(|_| "experimental_guard_error")?;
        }
        let resolved_tpl = resolved
            .sources
            .last()
            .map(|t| (t.template_id.clone(), t.version));

        let ctx = GuardedSessionContext {
            runtime: self.clone(),
            store: store.clone(),
            session_id,
            workspace_id,
            owner_workspace_id: app.workspace_id,
            application_id: app.id,
            application_name: app.name.clone(),
            policy_revision: app.config_version,
            effective_rules: Arc::new(resolved.rules),
            template_meta: resolved_tpl,
            template_sources: resolved.sources,
            app_owner,
            initiator,
            device_id,
            scope_kind,
            tracker: Arc::new(SessionApprovalTracker::new(session_id)),
            sequence: Arc::new(AtomicU64::new(0)),
            recheck_access,
            _session_permit: Arc::new(permit),
        };
        Ok((ctx, policy))
    }

    pub async fn run_isolated<Fut>(fut: Fut) -> &'static str
    where
        Fut: Future<Output = &'static str>,
    {
        match AssertUnwindSafe(fut).catch_unwind().await {
            Ok(reason) => reason,
            Err(_) => {
                tracing::error!(
                    "experimental operation guard caught a task panic; closing isolated connection"
                );
                "experimental_guard_error"
            }
        }
    }

    pub async fn serve_mysql(
        client: DuplexStream,
        upstream: Box<dyn ConnectionStream>,
        policy: SqlGuardPolicy,
        session: GuardedSessionContext,
    ) -> &'static str {
        Self::run_isolated(guards::mysql::serve(client, upstream, policy, session)).await
    }

    pub async fn serve_postgres(
        client: DuplexStream,
        upstream: Box<dyn ConnectionStream>,
        policy: SqlGuardPolicy,
        session: GuardedSessionContext,
    ) -> &'static str {
        Self::run_isolated(guards::postgres::serve(client, upstream, policy, session)).await
    }

    pub async fn serve_redis(
        client: DuplexStream,
        upstream: Box<dyn ConnectionStream>,
        forwarded_hello: bool,
        policy: RedisGuardPolicy,
        session: GuardedSessionContext,
    ) -> &'static str {
        Self::run_isolated(guards::redis::serve(
            client,
            upstream,
            forwarded_hello,
            policy,
            session,
        ))
        .await
    }

    #[allow(clippy::too_many_arguments)]
    pub async fn serve_ssh<F, Fut>(
        client: DuplexStream,
        host_key_config: Arc<russh::server::Config>,
        client_identity: russh::keys::PublicKey,
        connect_upstream_and_establish: F,
        policy: SshGuardPolicy,
        session: GuardedSessionContext,
        max_output_bytes: u64,
        exec_timeout: Duration,
        auth_deadline: Instant,
    ) -> &'static str
    where
        F: FnOnce() -> Fut,
        Fut: Future<Output = Result<Arc<SshConnection>, &'static str>>,
    {
        Self::run_isolated(guards::ssh::serve(
            client,
            host_key_config,
            client_identity,
            connect_upstream_and_establish,
            policy,
            session,
            max_output_bytes,
            exec_timeout,
            auth_deadline,
        ))
        .await
    }
}

pub fn fail_closed_disabled_error() -> DomainError {
    DomainError::new(ErrorCode::CapabilityDenied, "experimental_feature_disabled")
}

#[derive(Clone)]
pub struct GuardedSessionContext {
    pub runtime: Arc<ApprovalRuntime>,
    pub store: ApprovalStore,
    pub session_id: Uuid,
    pub workspace_id: WorkspaceId,
    pub owner_workspace_id: WorkspaceId,
    pub application_id: ConnectorId,
    pub application_name: String,
    pub policy_revision: u64,
    pub effective_rules: Arc<PermissionRules>,
    pub template_meta: Option<(String, u32)>,
    pub template_sources: Vec<TemplateSource>,
    pub app_owner: ApprovalPrincipal,
    pub initiator: ApprovalPrincipal,
    pub device_id: String,
    pub scope_kind: ConnectionScopeKind,
    pub tracker: Arc<SessionApprovalTracker>,
    pub sequence: Arc<AtomicU64>,
    pub recheck_access: LiveAccessRecheckFn,
    _session_permit: Arc<OwnedSemaphorePermit>,
}

pub struct GuardedOperationRequest<'a> {
    pub protocol: &'static str,
    pub operation: &'static str,
    pub groups: &'a [&'a str],
    pub statement_kind: Option<&'a str>,
    pub summary_label: String,
    pub raw_operation: Option<&'a str>,
    pub static_denial: Option<&'static str>,
    pub denied_object: Option<DeniedObject>,
    pub reusable_ssh_command: bool,
}

pub struct GuardedOperationOutcome {
    pub operation_id: Uuid,
    pub denial: Option<&'static str>,
}

impl GuardedSessionContext {
    pub fn acquire_buffer_budget(
        &self,
        bytes: usize,
    ) -> Result<OwnedSemaphorePermit, &'static str> {
        let kib = bytes.max(1024).div_ceil(1024).min(MAX_GUARDED_BUFFER_KIB) as u32;
        self.runtime
            .buffer_semaphore
            .clone()
            .try_acquire_many_owned(kib)
            .map_err(|_| "connection_budget_reached")
    }

    pub async fn evaluate_and_record(
        &self,
        req: GuardedOperationRequest<'_>,
    ) -> Result<GuardedOperationOutcome, &'static str> {
        self.evaluate_and_record_with_extra_approval(req, false, false)
            .await
    }

    pub async fn evaluate_and_record_with_extra_approval(
        &self,
        req: GuardedOperationRequest<'_>,
        extra_mandatory_approval: bool,
        extra_ai: bool,
    ) -> Result<GuardedOperationOutcome, &'static str> {
        if !self.runtime.is_enabled() {
            return Err("experimental_feature_disabled");
        }
        if let Some(revoked_reason) = (self.recheck_access)().await {
            return Err(revoked_reason);
        }

        let primary_group = req.groups.first().copied().unwrap_or("default");
        let mut final_denial = req.static_denial;
        let mut review_evidence: Option<Value> = None;

        // 1. Static / Template Deny check (AI can NEVER downgrade a static or template deny).
        if final_denial.is_none()
            && let Some(&denied_grp) = req.groups.iter().find(|g| self.effective_rules.denies(g))
        {
            final_denial = Some("TEMPLATE_DENIED");
            review_evidence = Some(json!({
                "group": denied_grp,
                "decision": "template_denied"
            }));
        }

        // 2. AI Risk Reviewer & Online Human Approval Queue
        if final_denial.is_none() {
            let approval_group = req
                .groups
                .iter()
                .find(|g| self.effective_rules.reviews(g))
                .copied();
            let mandatory_approval = approval_group.is_some() || extra_mandatory_approval;
            let global_ai = self.store.ai_config().await.ok();
            let global_ai_enabled = global_ai.as_ref().is_some_and(|(cfg, _)| cfg.ai_enabled);
            let ai_requested = global_ai_enabled && (self.effective_rules.ai || extra_ai);

            if mandatory_approval || ai_requested {
                let target_group = approval_group.unwrap_or(primary_group);
                let [allowed_cnt, denied_cnt] = self.tracker.snapshot_counts();
                let ai_verdict = if ai_requested {
                    if let Some((ai_cfg, ai_key)) = &global_ai {
                        self.runtime
                            .ai_reviewer()
                            .classify(
                                ai_cfg,
                                ai_key.as_ref(),
                                req.protocol,
                                target_group,
                                mandatory_approval,
                                allowed_cnt,
                                denied_cnt,
                                req.raw_operation,
                            )
                            .await
                    } else {
                        AiVerdict::Unavailable
                    }
                } else {
                    AiVerdict::Off
                };

                let mut evidence = json!({
                    "group": target_group,
                    "ai": ai_verdict.as_str(),
                });

                match resolve_automatic_decision(mandatory_approval, &ai_verdict) {
                    Some(true) => {
                        evidence["decision"] = json!("policy_allow");
                        review_evidence = Some(evidence);
                    }
                    Some(false) => {
                        evidence["decision"] = json!("ai_denied");
                        review_evidence = Some(evidence);
                        final_denial = Some("AI_DENIED");
                    }
                    None => {
                        // Escalate to 60s online human approval (check 10m reusable SSH grant first).
                        let reuse_key = format!(
                            "{}:{}:{}",
                            req.protocol,
                            ai_verdict.as_str(),
                            req.summary_label
                        );
                        if req.reusable_ssh_command
                            && let Some((grant_id, reviewer)) =
                                self.tracker.check_reusable_grant(&reuse_key)
                        {
                            // Revalidate live connection access before releasing reused approval!
                            if let Some(revoked_reason) = (self.recheck_access)().await {
                                return Err(revoked_reason);
                            }
                            evidence["id"] = json!(grant_id);
                            evidence["decision"] = json!("approval_reused");
                            evidence["reviewer"] = json!(reviewer);
                            review_evidence = Some(evidence);
                        } else {
                            let resolved = self
                                .runtime
                                .queue()
                                .wait_for_approval(EnqueueApprovalRequest {
                                    session_id: self.session_id,
                                    workspace_id: self.workspace_id,
                                    owner_workspace_id: self.owner_workspace_id,
                                    application_id: self.application_id,
                                    application_name: self.application_name.clone(),
                                    protocol: req.protocol.into(),
                                    operation_group: target_group.into(),
                                    summary: req.summary_label.clone(),
                                    ai_risk: ai_verdict.as_str().into(),
                                    reusable: req.reusable_ssh_command,
                                    app_owner: self.app_owner.clone(),
                                    initiator: self.initiator.clone(),
                                    device_id: self.device_id.clone(),
                                    scope_kind: self.scope_kind.clone(),
                                })
                                .await;

                            evidence["id"] = json!(resolved.id);
                            evidence["decision"] = json!(resolved.reason);
                            if let Some(rev) = &resolved.reviewer {
                                evidence["reviewer"] = json!(rev);
                            }
                            review_evidence = Some(evidence);

                            if !resolved.allowed {
                                final_denial = Some("REVIEW_DENIED");
                            } else {
                                // Strictly revalidate live connection access AFTER waiting up to 60s
                                // before releasing the approved operation!
                                if let Some(revoked_reason) = (self.recheck_access)().await {
                                    return Err(revoked_reason);
                                }
                                if !self.runtime.is_enabled() {
                                    return Err("experimental_feature_disabled");
                                }
                                if resolved.reason == "approved_10m"
                                    && req.reusable_ssh_command
                                    && let Some(reviewer) = resolved.reviewer
                                {
                                    self.tracker.store_reusable_grant(
                                        reuse_key,
                                        resolved.id,
                                        reviewer,
                                    );
                                }
                            }
                        }
                    }
                }
            }
        }

        if final_denial.is_some() {
            self.tracker.record_denied();
        } else {
            self.tracker.record_allowed();
        }

        let seq = self.sequence.fetch_add(1, Ordering::Relaxed) + 1;
        let (tpl_id, tpl_ver) = match &self.template_meta {
            Some((id, v)) => (Some(id.as_str()), Some(*v)),
            None => (None, None),
        };
        let decision_id = self
            .store
            .record_decision(NewOperationDecision {
                workspace_id: self.workspace_id,
                session_id: self.session_id,
                sequence: seq,
                application_id: self.application_id,
                application_name: &self.application_name,
                policy_revision: self.policy_revision,
                protocol: req.protocol,
                operation: req.operation,
                operation_group: primary_group,
                statement_kind: req.statement_kind,
                decision: if final_denial.is_some() {
                    "deny"
                } else {
                    "allow"
                },
                reason: final_denial.unwrap_or("POLICY_ALLOW"),
                template_id: tpl_id,
                template_version: tpl_ver,
                review: review_evidence.as_ref(),
                actor: &self.initiator,
                device_id: &self.device_id,
                denied_object: req.denied_object.as_ref(),
            })
            .await?;

        Ok(GuardedOperationOutcome {
            operation_id: decision_id,
            denial: final_denial,
        })
    }

    pub async fn complete_operation(
        &self,
        operation_id: Uuid,
        outcome: &str,
        row_count: u64,
        byte_count: u64,
        elapsed: Duration,
        interrupted: bool,
    ) -> Result<(), &'static str> {
        self.store
            .record_outcome(
                operation_id,
                outcome,
                row_count,
                byte_count,
                elapsed.as_millis() as u64,
                interrupted,
            )
            .await?;
        if !interrupted && let Some(revoked) = (self.recheck_access)().await {
            return Err(revoked);
        }
        Ok(())
    }
}
