//! The `DatabaseStore`: one deep module implementing every repository trait.

use crate::credential_encryption::{
    Keyring, MasterKey, decrypt_credential_envelope, encrypt_credential_envelope,
};
use async_trait::async_trait;
use sqlx::{Any, Pool, Row};
use std::collections::BTreeMap;
use time::OffsetDateTime;
use veilway_domain::validate_dpop_jkt;
use veilway_domain::{
    AcrCredential, Agent, AgentSession, AuditEvent, AuditStatus, Capability, ClientKey,
    ClientKeySessionPolicy, ContractStatus, Credential, CredentialData, CredentialId,
    CredentialKind, CredentialSummary, CredentialUsage, CredentialUsageApplication, DomainError,
    ErrorCode, Idempotency, ImplementationProvenance, InjectionMode, MysqlTarget, Principal,
    ProxyRule, RedisTarget, Risk, SessionIssueRequest, SessionIssuerPolicy, SessionRequirement,
    SessionScope, SessionStatus, SideEffect, SshTarget, ToolContract, ValidatedSession, Workspace,
    ids::*, validate_session_audience, validate_session_scopes,
};
use veilway_policy::{CapabilityStore, ExecutionContext, ExecutionDenied, Intent};

/// Lightweight per-workspace aggregates for workspace pickers and cards.
#[derive(Debug, Clone, Default)]
pub struct WorkspaceStats {
    pub member_count: i64,
    pub application_count: i64,
    pub last_activity_at: Option<String>,
}

/// Format an `OffsetDateTime` for portable TEXT columns (RFC 3339, UTC).
pub(crate) fn fmt_time(t: &OffsetDateTime) -> String {
    t.format(&time::format_description::well_known::Rfc3339)
        .unwrap_or_default()
}

fn parse_time(s: &str) -> OffsetDateTime {
    OffsetDateTime::parse(s, &time::format_description::well_known::Rfc3339)
        .unwrap_or(OffsetDateTime::UNIX_EPOCH)
}

/// Shared predicate for filtered audit listings and their totals. Parameter 7
/// is the escaped free-text pattern; keep the bind order in both query builders
/// below in sync with these placeholders.
const AUDIT_FILTER_PREDICATE: &str = "workspace_id=$1 AND (connection_session_id IS NULL OR connection_phase='rejected') AND (CAST($2 AS TEXT) IS NULL OR status=$2) AND (CAST($3 AS TEXT) IS NULL OR snapshot_user_id=$3) AND (CAST($4 AS TEXT) IS NULL OR snapshot_application_id=$4) AND (CAST($5 AS TEXT) IS NULL OR snapshot_client_type=$5) AND (CAST($6 AS TEXT) IS NULL OR occurred_at>=$6) AND (CAST($7 AS TEXT) IS NULL OR lower(tool_name) LIKE lower($7) ESCAPE '\\' OR lower(COALESCE(error_code,'')) LIKE lower($7) ESCAPE '\\' OR lower(COALESCE(connector_ref,'')) LIKE lower($7) ESCAPE '\\')";

fn validate_audit_filter(filter: &crate::AuditFilter) -> Result<(), DomainError> {
    if !(1..=200).contains(&filter.limit)
        || filter.offset > 100_000
        || filter
            .client_type
            .as_ref()
            .is_some_and(|v| v.len() > 64 || v.chars().any(char::is_control))
    {
        return Err(DomainError::validation("Invalid audit filter"));
    }
    Ok(())
}

/// Escape LIKE wildcards so an operator searches for literal text. `None` means
/// the caller did not ask for a text filter (or only sent whitespace).
fn audit_query_pattern(filter: &crate::AuditFilter) -> Result<Option<String>, DomainError> {
    let Some(raw) = filter.query.as_deref() else {
        return Ok(None);
    };
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Ok(None);
    }
    if trimmed.chars().count() > 128 || trimmed.chars().any(char::is_control) {
        return Err(DomainError::validation("Invalid audit filter"));
    }
    let mut pattern = String::with_capacity(trimmed.len() + 2);
    pattern.push('%');
    for ch in trimmed.chars() {
        if matches!(ch, '\\' | '%' | '_') {
            pattern.push('\\');
        }
        pattern.push(ch);
    }
    pattern.push('%');
    Ok(Some(pattern))
}

pub(crate) fn client_key_from_row(r: sqlx::any::AnyRow) -> Result<ClientKey, DomainError> {
    let invalid = || DomainError::auth_required("invalid persisted client key");
    let text = |index| r.try_get::<String, _>(index).map_err(|_| invalid());
    let timestamp = |value: &str| {
        OffsetDateTime::parse(value, &time::format_description::well_known::Rfc3339)
            .map_err(|_| invalid())
    };
    let session_policy = r
        .try_get::<Option<String>, _>(8)
        .map_err(|_| invalid())?
        .map(|json| {
            let policy: ClientKeySessionPolicy =
                serde_json::from_str(&json).map_err(|_| invalid())?;
            policy.validate().map_err(|_| invalid())?;
            Ok::<_, DomainError>(policy)
        })
        .transpose()?;
    let dpop_jkt = r.try_get::<Option<String>, _>(9).map_err(|_| invalid())?;
    if let Some(jkt) = &dpop_jkt {
        validate_dpop_jkt(jkt).map_err(|_| invalid())?;
    }
    Ok(ClientKey {
        id: text(0)?.parse().map_err(|_| invalid())?,
        workspace_id: text(1)?.parse().map_err(|_| invalid())?,
        agent_id: r
            .try_get::<Option<String>, _>(2)
            .map_err(|_| invalid())?
            .map(|value| value.parse().map_err(|_| invalid()))
            .transpose()?,
        label: text(3)?,
        key_hash: text(4)?,
        created_at: timestamp(&text(5)?)?,
        revoked_at: r
            .try_get::<Option<String>, _>(6)
            .map_err(|_| invalid())?
            .map(|value| timestamp(&value))
            .transpose()?,
        last_used_at: r
            .try_get::<Option<String>, _>(7)
            .map_err(|_| invalid())?
            .map(|value| timestamp(&value))
            .transpose()?,
        session_policy,
        dpop_jkt,
    })
}

pub(crate) async fn revoke_key_in_transaction(
    tx: &mut sqlx::Transaction<'_, Any>,
    workspace_id: WorkspaceId,
    id: ClientKeyId,
    now: OffsetDateTime,
) -> Result<(), DomainError> {
    sqlx::query("UPDATE client_keys SET revoked_at = COALESCE(revoked_at, $1) WHERE id = $2 AND workspace_id = $3")
        .bind(fmt_time(&now)).bind(id.to_string()).bind(workspace_id.to_string())
        .execute(&mut **tx).await.map_err(db_err)?;
    sqlx::query("UPDATE agent_sessions SET status = 'revoked', revoked_at = $1 WHERE client_key_id = $2 AND workspace_id = $3 AND status = 'active'")
        .bind(fmt_time(&now)).bind(id.to_string()).bind(workspace_id.to_string())
        .execute(&mut **tx).await.map_err(db_err)?;
    Ok(())
}

pub(crate) async fn insert_client_key(
    connection: &mut sqlx::AnyConnection,
    key: &ClientKey,
) -> Result<(), DomainError> {
    let policy = key
        .session_policy
        .as_ref()
        .ok_or_else(|| DomainError::validation("new client keys require a session policy"))?;
    policy.validate()?;
    let jkt = key
        .dpop_jkt
        .as_deref()
        .ok_or_else(|| DomainError::validation("new client keys require a trusted DPoP binding"))?;
    validate_dpop_jkt(jkt)?;
    if key.label.trim().is_empty()
        || key.label.len() > 128
        || key.label.chars().any(char::is_control)
    {
        return Err(DomainError::validation(
            "label must be 1 to 128 bytes without control characters",
        ));
    }
    // Keep the scope predicate in the write itself, including for rotations
    // of legacy rows; an ID foreign key alone cannot enforce workspace scope.
    let inserted = sqlx::query(
        "INSERT INTO client_keys (id, workspace_id, agent_id, label, key_hash, created_at, session_policy, dpop_jkt)
         SELECT $1, $2, $3, $4, $5, $6, $7, $8
         WHERE CAST($3 AS TEXT) IS NULL OR EXISTS (SELECT 1 FROM agents WHERE id = $3 AND workspace_id = $2)",
    )
    .bind(key.id.to_string())
    .bind(key.workspace_id.to_string())
    .bind(key.agent_id.map(|a| a.to_string()))
    .bind(&key.label)
    .bind(&key.key_hash)
    .bind(fmt_time(&key.created_at))
    .bind(serde_json::to_string(policy).map_err(|_| DomainError::internal())?)
    .bind(jkt)
    .execute(connection)
    .await
    .map_err(db_err)?;
    if inserted.rows_affected() == 0 {
        return Err(DomainError::capability_denied(
            "agent does not belong to this workspace",
        ));
    }
    Ok(())
}

#[derive(Clone)]
pub struct DatabaseStore {
    pub(crate) pool: Pool<Any>,
    pub(crate) keyring: Option<Keyring>,
    recording_dir: Option<std::path::PathBuf>,
    active_sessions: std::sync::Arc<std::sync::Mutex<std::collections::HashSet<uuid::Uuid>>>,
    connection_changes: tokio::sync::watch::Sender<()>,
    connection_audit_failures: std::sync::Arc<std::sync::atomic::AtomicU64>,
    pub(crate) live_feed: std::sync::Arc<crate::live_feed::LiveFeedHub>,
    secret_backend_cache: std::sync::OnceLock<std::sync::Arc<dyn std::any::Any + Send + Sync>>,
}

impl DatabaseStore {
    pub fn new(pool: Pool<Any>) -> Self {
        // Metadata-only stores do not invent or silently replace an encryption key.
        Self {
            pool,
            keyring: None,
            recording_dir: None,
            active_sessions: Default::default(),
            connection_changes: tokio::sync::watch::channel(()).0,
            connection_audit_failures: Default::default(),
            live_feed: Default::default(),
            secret_backend_cache: std::sync::OnceLock::new(),
        }
    }

    pub fn with_keyring(pool: Pool<Any>, keyring: Keyring) -> Self {
        Self {
            pool,
            keyring: Some(keyring),
            recording_dir: None,
            active_sessions: Default::default(),
            connection_changes: tokio::sync::watch::channel(()).0,
            connection_audit_failures: Default::default(),
            live_feed: Default::default(),
            secret_backend_cache: std::sync::OnceLock::new(),
        }
    }

    pub fn with_recording_dir(mut self, dir: impl Into<std::path::PathBuf>) -> Self {
        self.recording_dir = Some(dir.into());
        self
    }

    pub fn resolve_recording_dir(&self) -> std::path::PathBuf {
        if let Some(dir) = &self.recording_dir {
            return dir.clone();
        }
        if let Some(dir) = std::env::var_os("VEILWAY_RECORDING_DIR") {
            return std::path::PathBuf::from(dir);
        }
        if let Some(data_dir) = std::env::var_os("VEILWAY_DATA_DIR") {
            return std::path::PathBuf::from(data_dir).join("recordings");
        }
        std::path::PathBuf::from(".veilway").join("recordings")
    }

    pub(crate) fn register_active_session(&self, session_id: uuid::Uuid) {
        if let Ok(mut guard) = self.active_sessions.lock() {
            guard.insert(session_id);
        }
    }

    pub(crate) fn unregister_active_session(&self, session_id: uuid::Uuid) {
        if let Ok(mut guard) = self.active_sessions.lock() {
            guard.remove(&session_id);
        }
    }

    pub(crate) fn is_session_active(&self, session_id: uuid::Uuid) -> bool {
        self.active_sessions
            .lock()
            .map(|guard| guard.contains(&session_id))
            .unwrap_or(false)
    }

    pub fn get_or_init_secret_backends<T: Send + Sync + 'static>(
        &self,
        init: impl FnOnce() -> Result<std::sync::Arc<T>, DomainError>,
    ) -> Result<std::sync::Arc<T>, DomainError> {
        if let Some(existing) = self.secret_backend_cache.get()
            && let Ok(typed) = std::sync::Arc::downcast::<T>(existing.clone())
        {
            return Ok(typed);
        }
        let created = init()?;
        let erased: std::sync::Arc<dyn std::any::Any + Send + Sync> = created.clone();
        let _ = self.secret_backend_cache.set(erased);
        if let Some(stored) = self.secret_backend_cache.get()
            && let Ok(typed) = std::sync::Arc::downcast::<T>(stored.clone())
        {
            return Ok(typed);
        }
        Ok(created)
    }

    pub fn with_master_key(pool: Pool<Any>, master_key: MasterKey) -> Self {
        Self::with_keyring(pool, Keyring::from_single(master_key))
    }

    pub fn watch_connection_changes(&self) -> tokio::sync::watch::Receiver<()> {
        self.connection_changes.subscribe()
    }

    pub fn notify_connection_change(&self) {
        self.connection_changes.send_replace(());
    }

    pub fn record_connection_audit_failure(&self) -> u64 {
        self.connection_audit_failures
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed)
            + 1
    }

    pub(crate) fn keyring(&self) -> Result<&Keyring, DomainError> {
        self.keyring
            .as_ref()
            .ok_or_else(|| DomainError::validation("credential master key is not configured"))
    }

    /// Cheap liveness probe for `/readyz`.
    pub async fn ping(&self) -> bool {
        sqlx::query("SELECT 1").fetch_one(&self.pool).await.is_ok()
    }

    pub async fn create_workspace(&self, ws: &Workspace) -> Result<(), DomainError> {
        sqlx::query(
            "INSERT INTO workspaces (id, slug, display_name, created_at) VALUES ($1, $2, $3, $4)",
        )
        .bind(ws.id.to_string())
        .bind(&ws.slug)
        .bind(&ws.display_name)
        .bind(fmt_time(&ws.created_at))
        .execute(&self.pool)
        .await
        .map_err(db_err)?;
        Ok(())
    }

    pub async fn list_workspaces(&self) -> Result<Vec<Workspace>, DomainError> {
        let rows = sqlx::query(
            "SELECT id, slug, display_name, created_at FROM workspaces ORDER BY created_at",
        )
        .fetch_all(&self.pool)
        .await
        .map_err(db_err)?;
        Ok(rows
            .into_iter()
            .map(|r| Workspace {
                id: parse_id(&r.get::<String, _>(0)),
                slug: r.get(1),
                display_name: r.get(2),
                created_at: parse_time(&r.get::<String, _>(3)),
            })
            .collect())
    }

    /// Aggregates that help people recognise a workspace without opening it.
    ///
    /// Application counts match `list_applications` (owned applications plus
    /// applications shared into the workspace). Activity is the newest audit
    /// event, so it never exposes execution content.
    pub async fn workspace_stats(
        &self,
    ) -> Result<BTreeMap<WorkspaceId, WorkspaceStats>, DomainError> {
        let rows = sqlx::query(
            "SELECT w.id,
                    (SELECT COUNT(*) FROM workspace_members m
                      WHERE m.workspace_id = w.id AND m.active = 1),
                    (SELECT COUNT(*) FROM applications a
                      WHERE a.workspace_id = w.id
                         OR EXISTS (
                           SELECT 1 FROM application_shares s
                           WHERE s.application_id = a.id AND s.workspace_id = w.id
                         )),
                    (SELECT MAX(a.occurred_at) FROM audit_events a WHERE a.workspace_id = w.id)
             FROM workspaces w",
        )
        .fetch_all(&self.pool)
        .await
        .map_err(db_err)?;
        Ok(rows
            .into_iter()
            .map(|r| {
                (
                    parse_id(&r.get::<String, _>(0)),
                    WorkspaceStats {
                        member_count: r.get::<i64, _>(1),
                        application_count: r.get::<i64, _>(2),
                        last_activity_at: r.get::<Option<String>, _>(3),
                    },
                )
            })
            .collect())
    }

    pub async fn get_workspace_by_slug(&self, slug: &str) -> Result<Workspace, DomainError> {
        let row = sqlx::query(
            "SELECT id, slug, display_name, created_at FROM workspaces WHERE slug = $1",
        )
        .bind(slug)
        .fetch_optional(&self.pool)
        .await
        .map_err(db_err)?
        .ok_or_else(|| DomainError::not_found("workspace not found"))?;
        Ok(Workspace {
            id: parse_id(&row.get::<String, _>(0)),
            slug: row.get(1),
            display_name: row.get(2),
            created_at: parse_time(&row.get::<String, _>(3)),
        })
    }

    pub async fn create_agent(&self, agent: &Agent) -> Result<(), DomainError> {
        sqlx::query(
            "INSERT INTO agents (id, workspace_id, name, created_at) VALUES ($1, $2, $3, $4)",
        )
        .bind(agent.id.to_string())
        .bind(agent.workspace_id.to_string())
        .bind(&agent.name)
        .bind(fmt_time(&agent.created_at))
        .execute(&self.pool)
        .await
        .map_err(db_err)?;
        Ok(())
    }

    pub async fn list_agents(&self, workspace_id: WorkspaceId) -> Result<Vec<Agent>, DomainError> {
        let rows = sqlx::query(
            "SELECT id, workspace_id, name, created_at FROM agents WHERE workspace_id = $1 ORDER BY created_at",
        )
        .bind(workspace_id.to_string())
        .fetch_all(&self.pool)
        .await
        .map_err(db_err)?;
        Ok(rows
            .into_iter()
            .map(|r| Agent {
                id: parse_id(&r.get::<String, _>(0)),
                workspace_id: parse_id(&r.get::<String, _>(1)),
                name: r.get(2),
                created_at: parse_time(&r.get::<String, _>(3)),
            })
            .collect())
    }

    // ------------------------------------------------------------------
    // Client keys
    // ------------------------------------------------------------------

    pub async fn list_client_keys(
        &self,
        workspace_id: WorkspaceId,
    ) -> Result<Vec<ClientKey>, DomainError> {
        let rows = sqlx::query(
            "SELECT id, workspace_id, agent_id, label, key_hash, created_at, revoked_at, last_used_at, session_policy, dpop_jkt
             FROM client_keys WHERE workspace_id = $1 ORDER BY created_at DESC, id DESC",
        )
        .bind(workspace_id.to_string())
        .fetch_all(&self.pool)
        .await
        .map_err(db_err)?;
        rows.into_iter().map(client_key_from_row).collect()
    }

    pub async fn create_client_key(&self, key: &ClientKey) -> Result<(), DomainError> {
        let mut connection = self.pool.acquire().await.map_err(db_err)?;
        insert_client_key(&mut connection, key).await
    }

    /// Look up a *non-revoked* client key by its raw-token hash.
    pub async fn find_client_key_by_hash(
        &self,
        key_hash: &str,
    ) -> Result<Option<ClientKey>, DomainError> {
        let row = sqlx::query(
            "SELECT id, workspace_id, agent_id, label, key_hash, created_at, revoked_at, last_used_at, session_policy, dpop_jkt
             FROM client_keys WHERE key_hash = $1 AND revoked_at IS NULL AND session_policy IS NOT NULL AND dpop_jkt IS NOT NULL",
        )
        .bind(key_hash)
        .fetch_optional(&self.pool)
        .await
        .map_err(db_err)?;
        row.map(client_key_from_row).transpose()
    }

    pub async fn touch_client_key(&self, id: ClientKeyId) -> Result<(), DomainError> {
        sqlx::query("UPDATE client_keys SET last_used_at = $1 WHERE id = $2")
            .bind(fmt_time(&OffsetDateTime::now_utc()))
            .bind(id.to_string())
            .execute(&self.pool)
            .await
            .map_err(db_err)?;
        Ok(())
    }

    /// Lock before reading so exchange, rotation, and revocation serialize on
    /// SQLite transactions. Never lock only in memory:
    /// multiple gateway processes may share this database.
    async fn lock_client_key(
        &self,
        workspace_id: WorkspaceId,
        id: ClientKeyId,
    ) -> Result<(sqlx::Transaction<'_, Any>, ClientKey), DomainError> {
        let mut tx = self.pool.begin().await.map_err(db_err)?;
        let updated =
            sqlx::query("UPDATE client_keys SET label = label WHERE id = $1 AND workspace_id = $2")
                .bind(id.to_string())
                .bind(workspace_id.to_string())
                .execute(&mut *tx)
                .await
                .map_err(db_err)?;
        if updated.rows_affected() == 0 {
            return Err(DomainError::not_found("client key not found"));
        }
        let row = sqlx::query("SELECT id, workspace_id, agent_id, label, key_hash, created_at, revoked_at, last_used_at, session_policy, dpop_jkt FROM client_keys WHERE id = $1 AND workspace_id = $2")
            .bind(id.to_string()).bind(workspace_id.to_string())
            .fetch_one(&mut *tx).await.map_err(db_err)?;
        Ok((tx, client_key_from_row(row)?))
    }

    /// Replace one key atomically. The replacement inherits scope from the
    /// locked record, never from request fields. Only one rotation can win.
    pub async fn rotate_client_key(
        &self,
        workspace_id: WorkspaceId,
        id: ClientKeyId,
        replacement_id: ClientKeyId,
        replacement_hash: &str,
    ) -> Result<ClientKey, DomainError> {
        let (mut tx, old) = self.lock_client_key(workspace_id, id).await?;
        if old.revoked_at.is_some() {
            return Err(DomainError::validation(
                "client key has already been revoked",
            ));
        }
        let now = OffsetDateTime::now_utc();
        let replacement = ClientKey {
            id: replacement_id,
            workspace_id: old.workspace_id,
            agent_id: old.agent_id,
            label: old.label,
            key_hash: replacement_hash.to_owned(),
            created_at: now,
            revoked_at: None,
            last_used_at: None,
            session_policy: old.session_policy,
            dpop_jkt: old.dpop_jkt,
        };
        insert_client_key(&mut tx, &replacement).await?;
        revoke_key_in_transaction(&mut tx, workspace_id, id, now).await?;
        tx.commit().await.map_err(db_err)?;
        Ok(replacement)
    }

    /// Repeated revocation retains the original timestamp and never follows
    /// a rotation to a different key ID.
    pub async fn revoke_client_key(
        &self,
        workspace_id: WorkspaceId,
        id: ClientKeyId,
    ) -> Result<(), DomainError> {
        let (mut tx, _) = self.lock_client_key(workspace_id, id).await?;
        revoke_key_in_transaction(&mut tx, workspace_id, id, OffsetDateTime::now_utc()).await?;
        tx.commit().await.map_err(db_err)?;
        Ok(())
    }

    /// Trusted compatibility seam for legacy opaque sessions. Agent HTTP
    /// exchange uses issue_dpop_session. Rechecks source under revoke/rotate's lock.
    pub async fn create_session_from_client_key(
        &self,
        key_id: ClientKeyId,
        request: &SessionIssueRequest,
        issuer: &SessionIssuerPolicy,
    ) -> Result<AgentSession, DomainError> {
        let (mut tx, key) = self.lock_client_key(request.workspace_id, key_id).await?;
        if key.revoked_at.is_some() {
            return Err(DomainError::auth_required("invalid or revoked client key"));
        }
        let ceiling = key
            .session_policy
            .as_ref()
            .ok_or_else(|| DomainError::auth_required("client key requires a session policy"))?;
        ceiling.validate()?;
        validate_session_audience(&request.audience)?;
        validate_session_scopes(&request.scopes)?;
        if request.audience != issuer.audience() || request.audience != ceiling.audience {
            return Err(DomainError::capability_denied(
                "session audience is not allowed",
            ));
        }
        if request
            .scopes
            .iter()
            .any(|scope| !ceiling.scopes.contains(scope))
        {
            return Err(DomainError::capability_denied(
                "session scopes exceed the client key ceiling",
            ));
        }
        let max_ttl = ceiling
            .max_session_ttl_minutes
            .min(issuer.max_ttl_minutes());
        let ttl = request.ttl_minutes.unwrap_or(i64::from(max_ttl.min(30)));
        if ttl < 1 || ttl > i64::from(max_ttl) {
            return Err(DomainError::validation(
                "session TTL exceeds its allowed range",
            ));
        }
        if key.agent_id.is_some_and(|id| id != request.agent_id) {
            return Err(DomainError::capability_denied(
                "client key is bound to a different agent",
            ));
        }
        let agent: Option<String> =
            sqlx::query_scalar("SELECT id FROM agents WHERE id = $1 AND workspace_id = $2")
                .bind(request.agent_id.to_string())
                .bind(request.workspace_id.to_string())
                .fetch_optional(&mut *tx)
                .await
                .map_err(db_err)?;
        if agent.is_none() {
            return Err(DomainError::capability_denied(
                "agent does not belong to this workspace",
            ));
        }
        // Time is assigned only after the database lock and all authorization
        // checks, so waiting for another process never consumes a caller's TTL.
        let now = OffsetDateTime::now_utc();
        let session = AgentSession {
            id: request.id,
            agent_id: request.agent_id,
            workspace_id: request.workspace_id,
            run_id: request.run_id.clone(),
            token_hash: request.token_hash.clone(),
            audience: request.audience.clone(),
            scopes: request.scopes.clone(),
            status: SessionStatus::Active,
            created_at: now,
            expires_at: now + time::Duration::minutes(ttl),
            revoked_at: None,
        };
        sqlx::query("INSERT INTO agent_sessions (id, agent_id, workspace_id, run_id, token_hash, status, expires_at, created_at, client_key_id, audience, scopes) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11)")
            .bind(session.id.to_string()).bind(session.agent_id.to_string()).bind(session.workspace_id.to_string())
            .bind(&session.run_id).bind(&session.token_hash).bind(session.status.as_str())
            .bind(fmt_time(&session.expires_at)).bind(fmt_time(&session.created_at)).bind(key_id.to_string())
            .bind(&session.audience).bind(serde_json::to_string(&session.scopes).map_err(|_| DomainError::internal())?)
            .execute(&mut *tx).await.map_err(db_err)?;
        sqlx::query("UPDATE client_keys SET last_used_at = $1 WHERE id = $2")
            .bind(fmt_time(&now))
            .bind(key_id.to_string())
            .execute(&mut *tx)
            .await
            .map_err(db_err)?;
        tx.commit().await.map_err(db_err)?;
        Ok(session)
    }

    // ------------------------------------------------------------------
    // Agent sessions
    // ------------------------------------------------------------------

    pub async fn create_session(&self, session: &AgentSession) -> Result<(), DomainError> {
        validate_session_audience(&session.audience)?;
        validate_session_scopes(&session.scopes)?;
        let now = OffsetDateTime::now_utc();
        if session.created_at > now
            || session.expires_at <= session.created_at
            || session.expires_at - session.created_at > time::Duration::minutes(60)
            || session
                .revoked_at
                .is_some_and(|revoked| revoked < session.created_at || revoked > now)
            || match session.status {
                SessionStatus::Active => session.expires_at <= now || session.revoked_at.is_some(),
                SessionStatus::Expired => session.expires_at > now || session.revoked_at.is_some(),
                SessionStatus::Revoked => session.revoked_at.is_none(),
            }
        {
            return Err(DomainError::validation(
                "invalid session lifecycle or time bounds",
            ));
        }
        sqlx::query(
            "INSERT INTO agent_sessions (id, agent_id, workspace_id, run_id, token_hash, status, expires_at, created_at, audience, scopes, revoked_at)
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11)",
        )
        .bind(session.id.to_string())
        .bind(session.agent_id.to_string())
        .bind(session.workspace_id.to_string())
        .bind(&session.run_id)
        .bind(&session.token_hash)
        .bind(session.status.as_str())
        .bind(fmt_time(&session.expires_at))
        .bind(fmt_time(&session.created_at))
        .bind(&session.audience)
        .bind(serde_json::to_string(&session.scopes).map_err(|_| DomainError::internal())?)
        .bind(session.revoked_at.as_ref().map(fmt_time))
        .execute(&self.pool)
        .await
        .map_err(db_err)?;
        Ok(())
    }

    /// Validate an entry surface and return its verified authorization context.
    /// Unknown tokens return None; malformed or insufficient authorization fails closed.
    pub async fn validate_session_token(
        &self,
        token_hash: &str,
        requirement: &SessionRequirement<'_>,
    ) -> Result<Option<ValidatedSession>, DomainError> {
        let row = sqlx::query(
            "SELECT id, agent_id, workspace_id, run_id, status, expires_at, audience, scopes, created_at, revoked_at FROM agent_sessions WHERE token_hash = $1 AND credential_kind = 'opaque'",
        )
        .bind(token_hash).fetch_optional(&self.pool).await.map_err(db_err)?;
        let Some(row) = row else {
            return Ok(None);
        };
        let invalid = || DomainError::auth_required("invalid session authorization");
        let status = SessionStatus::parse(&row.try_get::<String, _>(4).map_err(|_| invalid())?)
            .ok_or_else(invalid)?;
        if status == SessionStatus::Revoked
            || row
                .try_get::<Option<String>, _>(9)
                .map_err(|_| invalid())?
                .is_some()
        {
            return Err(DomainError::session_revoked());
        }
        let expires_at = OffsetDateTime::parse(
            &row.try_get::<String, _>(5).map_err(|_| invalid())?,
            &time::format_description::well_known::Rfc3339,
        )
        .map_err(|_| invalid())?;
        let now = OffsetDateTime::now_utc();
        if status == SessionStatus::Expired || expires_at <= now {
            let _ = sqlx::query(
                "UPDATE agent_sessions SET status = 'expired' WHERE id = $1 AND status = 'active'",
            )
            .bind(row.try_get::<String, _>(0).map_err(|_| invalid())?)
            .execute(&self.pool)
            .await;
            return Err(DomainError::session_expired());
        }
        let created_at = OffsetDateTime::parse(
            &row.try_get::<String, _>(8).map_err(|_| invalid())?,
            &time::format_description::well_known::Rfc3339,
        )
        .map_err(|_| invalid())?;
        if created_at > now
            || expires_at <= created_at
            || expires_at - created_at > time::Duration::minutes(60)
        {
            return Err(invalid());
        }
        let audience: String = row
            .try_get::<Option<String>, _>(6)
            .map_err(|_| invalid())?
            .ok_or_else(invalid)?;
        validate_session_audience(&audience).map_err(|_| invalid())?;
        if audience != requirement.expected_audience {
            return Err(invalid());
        }
        let scopes: Vec<SessionScope> = serde_json::from_str(
            &row.try_get::<Option<String>, _>(7)
                .map_err(|_| invalid())?
                .ok_or_else(invalid)?,
        )
        .map_err(|_| invalid())?;
        validate_session_scopes(&scopes).map_err(|_| invalid())?;
        if !scopes.contains(&requirement.required_scope) {
            return Err(DomainError::capability_denied(
                "session lacks the required entry scope",
            ));
        }
        Ok(Some(ValidatedSession {
            observed_at: now,
            principal: Principal {
                session_id: row
                    .try_get::<String, _>(0)
                    .map_err(|_| invalid())?
                    .parse()
                    .map_err(|_| invalid())?,
                agent_id: row
                    .try_get::<String, _>(1)
                    .map_err(|_| invalid())?
                    .parse()
                    .map_err(|_| invalid())?,
                workspace_id: row
                    .try_get::<String, _>(2)
                    .map_err(|_| invalid())?
                    .parse()
                    .map_err(|_| invalid())?,
                run_id: row.try_get(3).map_err(|_| invalid())?,
                session_expires_at: expires_at,
            },
            audience,
            scopes,
        }))
    }

    pub async fn revoke_session(&self, id: SessionId) -> Result<(), DomainError> {
        sqlx::query(
            "UPDATE agent_sessions SET status = 'revoked', revoked_at = $1 WHERE id = $2 AND status = 'active'",
        )
        .bind(fmt_time(&OffsetDateTime::now_utc()))
        .bind(id.to_string())
        .execute(&self.pool)
        .await
        .map_err(db_err)?;
        Ok(())
    }

    // ------------------------------------------------------------------
    // SSH targets & ACR credentials
    // ------------------------------------------------------------------

    pub async fn create_ssh_target(&self, t: &SshTarget) -> Result<(), DomainError> {
        self.create_ssh_target_state(t, false, None).await
    }

    pub async fn create_ssh_draft(&self, t: &SshTarget) -> Result<(), DomainError> {
        self.create_ssh_target_state(t, true, None).await
    }

    pub async fn create_owned_ssh_draft(
        &self,
        target: &SshTarget,
        user: veilway_domain::UserId,
    ) -> Result<(), DomainError> {
        self.create_ssh_target_state(target, true, Some(user)).await
    }
    async fn create_ssh_target_state(
        &self,
        t: &SshTarget,
        managed: bool,
        creator: Option<veilway_domain::UserId>,
    ) -> Result<(), DomainError> {
        let mut tx = self.pool.begin().await.map_err(db_err)?;
        if let Some(user) = creator {
            crate::agent_identity::lock_guard(&mut tx).await?;
            let role =
                crate::workspace_members::member_role_tx(&mut tx, t.workspace_id, user).await?;
            if !role.can_edit() {
                return Err(DomainError::capability_denied(
                    "Editing permission is required",
                ));
            }
        }
        if !crate::capability_quota::lock_workspace(&mut tx, t.workspace_id).await? {
            return Err(DomainError::not_found("Workspace is unavailable"));
        }
        validate_local_references(
            &mut tx,
            t.workspace_id,
            &serde_json::to_value(t).map_err(|_| DomainError::internal())?,
        )
        .await?;
        sqlx::query(
            "INSERT INTO ssh_targets (id, workspace_id, name, host, port, \"user\", credential_ref, image_repo_allowlist, created_at, host_key_sha256, connection_route, authentication, description)
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13)",
        )
        .bind(t.id.to_string())
        .bind(t.workspace_id.to_string())
        .bind(&t.name)
        .bind(&t.host)
        .bind(t.port as i64)
        .bind(&t.user)
        .bind(&t.credential_ref)
        .bind(serde_json::to_string(&t.image_repo_allowlist).unwrap_or_default())
        .bind(fmt_time(&t.created_at))
        .bind(&t.host_key_sha256)
        .bind(serde_json::to_string(&t.connection_route).map_err(|_| DomainError::internal())?)
        .bind(t.authentication.as_str())
        .bind(&t.description)
        .execute(&mut *tx)
        .await
        .map_err(db_err)?;
        if managed || t.host_key_sha256.is_empty() {
            let mut state = crate::ssh_console::SshConsoleState::initial(t);
            state.phase = "draft".into();
            crate::ssh_console::save_state(&mut tx, t, &state).await?;
        }
        let console = crate::ssh_console::load_state(&mut tx, t).await?;
        let connection_state = match console.phase.as_str() {
            "ready" => veilway_domain::ApplicationConnectionState::Connected {
                checked_config_version: 1,
                checked_at: console
                    .checked_at
                    .and_then(|at| time::OffsetDateTime::from_unix_timestamp(at).ok())
                    .unwrap_or_else(OffsetDateTime::now_utc),
                latency_ms: console.latency_ms,
                message: Some("SSH connection check passed".into()),
            },
            "draft" => veilway_domain::ApplicationConnectionState::Draft,
            _ => veilway_domain::ApplicationConnectionState::Migrated {
                migrated_at: OffsetDateTime::now_utc(),
                message: Some("migrated legacy SSH application".into()),
            },
        };
        crate::applications::project_legacy_application_tx(
            &mut tx,
            "ssh",
            t.id,
            t.workspace_id,
            &t.name,
            serde_json::json!({
                "host": t.host,
                "port": t.port,
                "user": t.user,
                "authentication": t.authentication.as_str(),
                "host_key_sha256": t.host_key_sha256,
                "connection_route": serde_json::to_value(&t.connection_route).unwrap_or(serde_json::Value::Null),
                "image_repo_allowlist": t.image_repo_allowlist,
                "description": t.description,
            }),
            &t.credential_ref,
            &t.host,
            t.port,
            connection_state,
            creator,
            t.created_at,
        )
        .await?;
        if let Some(user) = creator {
            sqlx::query("INSERT INTO workspace_resource_creators(workspace_id,resource_id,user_id) VALUES($1,$2,$3)").bind(t.workspace_id.to_string()).bind(t.id.to_string()).bind(user.to_string()).execute(&mut *tx).await.map_err(db_err)?;
        }
        tx.commit().await.map_err(db_err)?;
        Ok(())
    }

    pub async fn delete_ssh_target(
        &self,
        workspace_id: WorkspaceId,
        name: &str,
    ) -> Result<(), DomainError> {
        let mut tx = self.begin_credential_change(workspace_id).await?;
        let target_id: Option<String> =
            sqlx::query_scalar("SELECT id FROM ssh_targets WHERE workspace_id = $1 AND name = $2")
                .bind(workspace_id.to_string())
                .bind(name)
                .fetch_optional(&mut *tx)
                .await
                .map_err(db_err)?;
        sqlx::query("DELETE FROM ssh_application_policies WHERE workspace_id = $1 AND target_id IN (SELECT id FROM ssh_targets WHERE workspace_id = $1 AND name = $2)")
            .bind(workspace_id.to_string()).bind(name).execute(&mut *tx).await.map_err(db_err)?;
        let res = sqlx::query("DELETE FROM ssh_targets WHERE workspace_id = $1 AND name = $2")
            .bind(workspace_id.to_string())
            .bind(name)
            .execute(&mut *tx)
            .await
            .map_err(db_err)?;

        if res.rows_affected() == 0 {
            return Err(DomainError::not_found("ssh target not found"));
        }
        if let Some(id) = target_id {
            let id = id.parse().map_err(|_| DomainError::internal())?;
            crate::applications::remove_legacy_application_tx(&mut tx, workspace_id, id).await?;
        }
        tx.commit().await.map_err(db_err)?;
        Ok(())
    }

    pub async fn list_ssh_targets(
        &self,
        workspace_id: WorkspaceId,
    ) -> Result<Vec<SshTarget>, DomainError> {
        let rows = sqlx::query(
            "SELECT id, workspace_id, name, host, port, \"user\", credential_ref, image_repo_allowlist, created_at, host_key_sha256, connection_route, authentication, description
             FROM ssh_targets WHERE workspace_id = $1 ORDER BY created_at",
        )
        .bind(workspace_id.to_string())
        .fetch_all(&self.pool)
        .await
        .map_err(db_err)?;
        rows.into_iter().map(row_to_ssh_target).collect()
    }

    pub async fn update_ssh_connection(
        &self,
        workspace_id: WorkspaceId,
        name: &str,
        host_key_sha256: &str,
        route: &veilway_domain::ConnectionRoute,
        authentication: Option<veilway_domain::SshAuthentication>,
        credential_ref: Option<&str>,
    ) -> Result<(), DomainError> {
        veilway_domain::validate_host_key_pin(host_key_sha256)?;
        route.validate()?;
        if let Some(reference) = credential_ref {
            veilway_domain::validate_credential_reference(reference)?;
        }
        let mut tx = self.begin_credential_change(workspace_id).await?;
        let row = sqlx::query("SELECT id, workspace_id, name, host, port, \"user\", credential_ref, image_repo_allowlist, created_at, host_key_sha256, connection_route, authentication, description FROM ssh_targets WHERE workspace_id = $1 AND name = $2")
            .bind(workspace_id.to_string()).bind(name).fetch_optional(&mut *tx).await.map_err(db_err)?.ok_or_else(|| DomainError::not_found("SSH application not found"))?;
        let old = row_to_ssh_target(row)?;
        let mut updated = old.clone();
        updated.host_key_sha256 = host_key_sha256.into();
        updated.connection_route = route.clone();
        if let Some(authentication) = authentication {
            updated.authentication = authentication;
        }
        if let Some(reference) = credential_ref {
            updated.credential_ref = reference.into();
        }
        crate::ssh_console::invalidate(&mut tx, &old, &updated).await?;
        let references = serde_json::json!({"credential_ref": credential_ref, "route": route});
        validate_local_references(&mut tx, workspace_id, &references).await?;
        let result = sqlx::query(
            "UPDATE ssh_targets SET host_key_sha256 = $1, connection_route = $2, authentication = COALESCE($3, authentication), credential_ref = COALESCE($4, credential_ref) WHERE workspace_id = $5 AND name = $6",
        )
        .bind(host_key_sha256)
        .bind(serde_json::to_string(route).map_err(|_| DomainError::internal())?)
        .bind(authentication.map(veilway_domain::SshAuthentication::as_str))
        .bind(credential_ref)
        .bind(workspace_id.to_string()).bind(name)
        .execute(&mut *tx).await.map_err(db_err)?;
        if result.rows_affected() == 0 {
            return Err(DomainError::not_found("ssh target not found"));
        }
        let current = sqlx::query("SELECT id, workspace_id, name, host, port, \"user\", credential_ref, image_repo_allowlist, created_at, host_key_sha256, connection_route, authentication, description FROM ssh_targets WHERE workspace_id = $1 AND name = $2")
            .bind(workspace_id.to_string())
            .bind(name)
            .fetch_optional(&mut *tx)
            .await
            .map_err(db_err)?;
        if let Some(row) = current {
            let target = row_to_ssh_target(row)?;
            let state = crate::ssh_console::load_state(&mut tx, &target).await?;
            crate::applications::sync_legacy_ssh_application_tx(&mut tx, &target, &state).await?;
        }
        tx.commit().await.map_err(db_err)?;
        Ok(())
    }

    pub async fn update_ssh_target(
        &self,
        workspace_id: WorkspaceId,
        current_name: &str,
        target: &SshTarget,
    ) -> Result<(), DomainError> {
        self.update_ssh_target_checked(workspace_id, current_name, target, None)
            .await
    }

    pub async fn update_ssh_target_checked(
        &self,
        workspace_id: WorkspaceId,
        current_name: &str,
        target: &SshTarget,
        expected_version: Option<i64>,
    ) -> Result<(), DomainError> {
        self.update_ssh_target_state(workspace_id, current_name, target, expected_version, None)
            .await
    }

    pub async fn update_user_ssh_target(
        &self,
        workspace_id: WorkspaceId,
        current_name: &str,
        target: &SshTarget,
        expected_version: Option<i64>,
        user: veilway_domain::UserId,
    ) -> Result<SshTarget, DomainError> {
        self.update_ssh_target_state(
            workspace_id,
            current_name,
            target,
            expected_version,
            Some(user),
        )
        .await?;
        self.get_ssh_target(workspace_id, &target.name)
            .await?
            .ok_or_else(|| DomainError::not_found("SSH application not found"))
    }

    async fn update_ssh_target_state(
        &self,
        workspace_id: WorkspaceId,
        current_name: &str,
        target: &SshTarget,
        expected_version: Option<i64>,
        user: Option<veilway_domain::UserId>,
    ) -> Result<(), DomainError> {
        let mut tx = self.begin_credential_change(workspace_id).await?;
        Self::update_ssh_target_state_tx(
            &mut tx,
            workspace_id,
            current_name,
            target,
            expected_version,
            user,
        )
        .await?;
        tx.commit().await.map_err(db_err)?;
        Ok(())
    }

    /// Apply a connection or metadata change inside an existing workspace-locked
    /// transaction. Callers that also write related rows (for example a
    /// connection-change approval) use this to keep the decision and the
    /// applied configuration atomic.
    pub(crate) async fn update_ssh_target_state_tx(
        tx: &mut sqlx::Transaction<'_, Any>,
        workspace_id: WorkspaceId,
        current_name: &str,
        target: &SshTarget,
        expected_version: Option<i64>,
        user: Option<veilway_domain::UserId>,
    ) -> Result<(), DomainError> {
        if !target.host_key_sha256.is_empty() {
            veilway_domain::validate_host_key_pin(&target.host_key_sha256)?;
        }
        veilway_domain::NetworkEndpoint {
            host: target.host.clone(),
            port: target.port,
        }
        .validate()?;
        target.connection_route.validate()?;
        veilway_domain::validate_ssh_user(&target.user)?;
        veilway_domain::validate_credential_reference(&target.credential_ref)?;
        if target.host.is_empty()
            || target.host.contains([' ', '/', '\t'])
            || target.host.len() > 253
        {
            return Err(DomainError::validation("host must be a hostname or IP"));
        }
        let row = sqlx::query("SELECT id, workspace_id, name, host, port, \"user\", credential_ref, image_repo_allowlist, created_at, host_key_sha256, connection_route, authentication, description FROM ssh_targets WHERE workspace_id = $1 AND name = $2")
            .bind(workspace_id.to_string()).bind(current_name).fetch_optional(&mut **tx).await.map_err(db_err)?.ok_or_else(|| DomainError::not_found("SSH application not found"))?;
        let old = row_to_ssh_target(row)?;
        if old.id != target.id {
            return Err(DomainError::new(
                ErrorCode::Conflict,
                "SSH application changed; refresh before saving",
            ));
        }
        if let Some(version) = expected_version
            && crate::ssh_console::load_state(&mut *tx, &old)
                .await?
                .version
                != version
        {
            return Err(DomainError::new(
                ErrorCode::Conflict,
                "SSH configuration changed; refresh before saving",
            ));
        }
        if let Some(user) = user {
            let role =
                crate::workspace_members::member_role_tx(&mut *tx, workspace_id, user).await?;
            if !role.can_edit() {
                return Err(DomainError::capability_denied(
                    "Editing permission is required",
                ));
            }
        }
        crate::ssh_console::invalidate(&mut *tx, &old, target).await?;
        validate_local_references(
            &mut *tx,
            workspace_id,
            &serde_json::to_value(target).map_err(|_| DomainError::internal())?,
        )
        .await?;
        let result = sqlx::query(
            "UPDATE ssh_targets SET \
                name = $1, \
                description = $2, \
                host = $3, \
                port = $4, \
                \"user\" = $5, \
                credential_ref = $6, \
                authentication = $7, \
                host_key_sha256 = $8, \
                connection_route = $9, \
                image_repo_allowlist = $10 \
             WHERE workspace_id = $11 AND name = $12",
        )
        .bind(&target.name)
        .bind(&target.description)
        .bind(&target.host)
        .bind(target.port as i64)
        .bind(&target.user)
        .bind(&target.credential_ref)
        .bind(target.authentication.as_str())
        .bind(&target.host_key_sha256)
        .bind(serde_json::to_string(&target.connection_route).map_err(|_| DomainError::internal())?)
        .bind(
            serde_json::to_string(&target.image_repo_allowlist)
                .map_err(|_| DomainError::internal())?,
        )
        .bind(workspace_id.to_string())
        .bind(current_name)
        .execute(&mut **tx)
        .await
        .map_err(db_err)?;

        if result.rows_affected() == 0 {
            return Err(DomainError::not_found("ssh target not found"));
        }
        let state = crate::ssh_console::load_state(tx, target).await?;
        crate::applications::sync_legacy_ssh_application_tx(tx, target, &state).await?;
        Ok(())
    }

    pub async fn get_ssh_target(
        &self,
        workspace_id: WorkspaceId,
        name: &str,
    ) -> Result<Option<SshTarget>, DomainError> {
        let row = sqlx::query(
            "SELECT id, workspace_id, name, host, port, \"user\", credential_ref, image_repo_allowlist, created_at, host_key_sha256, connection_route, authentication, description
             FROM ssh_targets WHERE workspace_id = $1 AND name = $2",
        )
        .bind(workspace_id.to_string())
        .bind(name)
        .fetch_optional(&self.pool)
        .await
        .map_err(db_err)?;
        row.map(row_to_ssh_target).transpose()
    }

    pub async fn get_ssh_target_by_id(
        &self,
        workspace_id: WorkspaceId,
        id: ConnectorId,
    ) -> Result<Option<SshTarget>, DomainError> {
        let row = sqlx::query(
            "SELECT id, workspace_id, name, host, port, \"user\", credential_ref, image_repo_allowlist, created_at, host_key_sha256, connection_route, authentication, description
             FROM ssh_targets WHERE workspace_id = $1 AND id = $2",
        )
        .bind(workspace_id.to_string())
        .bind(id.to_string())
        .fetch_optional(&self.pool)
        .await
        .map_err(db_err)?;
        row.map(row_to_ssh_target).transpose()
    }

    // ------------------------------------------------------------------
    // Redis targets
    // ------------------------------------------------------------------

    pub async fn create_redis_target(&self, t: &RedisTarget) -> Result<(), DomainError> {
        t.validate()?;
        let mut tx = self.begin_credential_change(t.workspace_id).await?;
        validate_local_references(
            &mut tx,
            t.workspace_id,
            &serde_json::to_value(t).map_err(|_| DomainError::internal())?,
        )
        .await?;
        sqlx::query(
            "INSERT INTO redis_targets (id, workspace_id, name, connection, credential_ref, created_at)
             VALUES ($1, $2, $3, $4, $5, $6)",
        )
        .bind(t.id.to_string())
        .bind(t.workspace_id.to_string())
        .bind(&t.name)
        .bind(serde_json::to_string(&t.connection).map_err(|_| DomainError::internal())?)
        .bind(&t.credential_ref)
        .bind(fmt_time(&t.created_at))
        .execute(&mut *tx)
        .await
        .map_err(db_err)?;
        crate::applications::project_legacy_application_tx(
            &mut tx,
            "redis",
            t.id,
            t.workspace_id,
            &t.name,
            serde_json::json!({
                "host": t.connection.endpoint.host,
                "port": t.connection.endpoint.port,
                "key_prefix": t.connection.key_prefix,
                "database": t.connection.database,
                "tls": t.connection.tls,
                "tls_ca_ref": t.connection.tls_ca_ref,
                "tls_client_identity_ref": t.connection.tls_client_identity_ref,
                "route": serde_json::to_value(&t.connection.route).unwrap_or(serde_json::Value::Null),
            }),
            &t.credential_ref,
            &t.connection.endpoint.host,
            t.connection.endpoint.port,
            veilway_domain::ApplicationConnectionState::Migrated {
                migrated_at: OffsetDateTime::now_utc(),
                message: Some("created through the legacy Redis endpoint".into()),
            },
            None,
            t.created_at,
        )
        .await?;
        tx.commit().await.map_err(db_err)?;
        Ok(())
    }

    pub async fn list_redis_targets(
        &self,
        workspace_id: WorkspaceId,
    ) -> Result<Vec<RedisTarget>, DomainError> {
        let rows = sqlx::query(
            "SELECT id, workspace_id, name, connection, credential_ref, created_at
             FROM redis_targets WHERE workspace_id = $1 ORDER BY created_at",
        )
        .bind(workspace_id.to_string())
        .fetch_all(&self.pool)
        .await
        .map_err(db_err)?;
        rows.into_iter().map(row_to_redis_target).collect()
    }

    pub async fn delete_redis_target(
        &self,
        workspace_id: WorkspaceId,
        id: ConnectorId,
    ) -> Result<(), DomainError> {
        let mut tx = self.begin_credential_change(workspace_id).await?;
        let workspace = workspace_id.to_string();
        let id = id.to_string();
        sqlx::query(
            "DELETE FROM redis_application_policies WHERE workspace_id = $1 AND target_id = $2",
        )
        .bind(&workspace)
        .bind(&id)
        .execute(&mut *tx)
        .await
        .map_err(db_err)?;

        sqlx::query(
            "DELETE FROM workspace_resource_creators WHERE workspace_id = $1 AND resource_id = $2",
        )
        .bind(&workspace)
        .bind(&id)
        .execute(&mut *tx)
        .await
        .map_err(db_err)?;
        let res = sqlx::query("DELETE FROM redis_targets WHERE workspace_id = $1 AND id = $2")
            .bind(&workspace)
            .bind(&id)
            .execute(&mut *tx)
            .await
            .map_err(db_err)?;
        if res.rows_affected() == 0 {
            return Err(DomainError::not_found("application not found"));
        }
        crate::applications::remove_legacy_application_tx(
            &mut tx,
            workspace_id,
            id.parse().map_err(|_| DomainError::internal())?,
        )
        .await?;
        tx.commit().await.map_err(db_err)?;
        Ok(())
    }

    pub async fn get_redis_target(
        &self,
        workspace_id: WorkspaceId,
        name: &str,
    ) -> Result<Option<RedisTarget>, DomainError> {
        let row = sqlx::query(
            "SELECT id, workspace_id, name, connection, credential_ref, created_at
             FROM redis_targets WHERE workspace_id = $1 AND name = $2",
        )
        .bind(workspace_id.to_string())
        .bind(name)
        .fetch_optional(&self.pool)
        .await
        .map_err(db_err)?;
        row.map(row_to_redis_target).transpose()
    }

    // ------------------------------------------------------------------
    // MySQL targets
    // ------------------------------------------------------------------

    pub async fn create_mysql_target(&self, t: &MysqlTarget) -> Result<(), DomainError> {
        t.validate()?;
        let mut tx = self.begin_credential_change(t.workspace_id).await?;
        validate_local_references(
            &mut tx,
            t.workspace_id,
            &serde_json::to_value(t).map_err(|_| DomainError::internal())?,
        )
        .await?;
        sqlx::query(
            "INSERT INTO mysql_targets (id, workspace_id, name, connection, credential_ref, created_at)
             VALUES ($1, $2, $3, $4, $5, $6)",
        )
        .bind(t.id.to_string())
        .bind(t.workspace_id.to_string())
        .bind(&t.name)
        .bind(serde_json::to_string(&t.connection).map_err(|_| DomainError::internal())?)
        .bind(&t.credential_ref)
        .bind(fmt_time(&t.created_at))
        .execute(&mut *tx)
        .await
        .map_err(db_err)?;
        crate::applications::project_legacy_application_tx(
            &mut tx,
            "mysql",
            t.id,
            t.workspace_id,
            &t.name,
            serde_json::json!({
                "host": t.connection.endpoint.host,
                "port": t.connection.endpoint.port,
                "database": t.connection.database,
                "tls": t.connection.tls,
                "tls_ca_ref": t.connection.tls_ca_ref,
                "tls_client_identity_ref": t.connection.tls_client_identity_ref,
                "route": serde_json::to_value(&t.connection.route).unwrap_or(serde_json::Value::Null),
            }),
            &t.credential_ref,
            &t.connection.endpoint.host,
            t.connection.endpoint.port,
            veilway_domain::ApplicationConnectionState::Migrated {
                migrated_at: OffsetDateTime::now_utc(),
                message: Some("created through the legacy MySQL endpoint".into()),
            },
            None,
            t.created_at,
        )
        .await?;
        tx.commit().await.map_err(db_err)?;
        Ok(())
    }

    pub async fn list_mysql_targets(
        &self,
        workspace_id: WorkspaceId,
    ) -> Result<Vec<MysqlTarget>, DomainError> {
        let rows = sqlx::query(
            "SELECT id, workspace_id, name, connection, credential_ref, created_at
             FROM mysql_targets WHERE workspace_id = $1 ORDER BY created_at",
        )
        .bind(workspace_id.to_string())
        .fetch_all(&self.pool)
        .await
        .map_err(db_err)?;
        rows.into_iter().map(row_to_mysql_target).collect()
    }

    pub async fn delete_mysql_target(
        &self,
        workspace_id: WorkspaceId,
        id: ConnectorId,
    ) -> Result<(), DomainError> {
        let mut tx = self.begin_credential_change(workspace_id).await?;
        let workspace = workspace_id.to_string();
        let id = id.to_string();
        sqlx::query(
            "DELETE FROM mysql_application_policies WHERE workspace_id = $1 AND target_id = $2",
        )
        .bind(&workspace)
        .bind(&id)
        .execute(&mut *tx)
        .await
        .map_err(db_err)?;

        sqlx::query(
            "DELETE FROM workspace_resource_creators WHERE workspace_id = $1 AND resource_id = $2",
        )
        .bind(&workspace)
        .bind(&id)
        .execute(&mut *tx)
        .await
        .map_err(db_err)?;
        let res = sqlx::query("DELETE FROM mysql_targets WHERE workspace_id = $1 AND id = $2")
            .bind(&workspace)
            .bind(&id)
            .execute(&mut *tx)
            .await
            .map_err(db_err)?;
        if res.rows_affected() == 0 {
            return Err(DomainError::not_found("application not found"));
        }
        crate::applications::remove_legacy_application_tx(
            &mut tx,
            workspace_id,
            id.parse().map_err(|_| DomainError::internal())?,
        )
        .await?;
        tx.commit().await.map_err(db_err)?;
        Ok(())
    }

    pub async fn get_mysql_target(
        &self,
        workspace_id: WorkspaceId,
        name: &str,
    ) -> Result<Option<MysqlTarget>, DomainError> {
        let row = sqlx::query(
            "SELECT id, workspace_id, name, connection, credential_ref, created_at
             FROM mysql_targets WHERE workspace_id = $1 AND name = $2",
        )
        .bind(workspace_id.to_string())
        .bind(name)
        .fetch_optional(&self.pool)
        .await
        .map_err(db_err)?;
        row.map(row_to_mysql_target).transpose()
    }

    pub async fn create_acr_credential(&self, c: &AcrCredential) -> Result<(), DomainError> {
        let mut tx = self.begin_credential_change(c.workspace_id).await?;
        validate_local_references(
            &mut tx,
            c.workspace_id,
            &serde_json::to_value(c).map_err(|_| DomainError::internal())?,
        )
        .await?;
        sqlx::query(
            "INSERT INTO acr_credentials (id, workspace_id, name, registry, credential_ref, created_at)
             VALUES ($1, $2, $3, $4, $5, $6)",
        )
        .bind(c.id.to_string())
        .bind(c.workspace_id.to_string())
        .bind(&c.name)
        .bind(&c.registry)
        .bind(&c.credential_ref)
        .bind(fmt_time(&c.created_at))
        .execute(&mut *tx)
        .await
        .map_err(db_err)?;
        tx.commit().await.map_err(db_err)?;
        Ok(())
    }

    pub async fn list_acr_credentials(
        &self,
        workspace_id: WorkspaceId,
    ) -> Result<Vec<AcrCredential>, DomainError> {
        let rows = sqlx::query(
            "SELECT id, workspace_id, name, registry, credential_ref, created_at
             FROM acr_credentials WHERE workspace_id = $1 ORDER BY created_at",
        )
        .bind(workspace_id.to_string())
        .fetch_all(&self.pool)
        .await
        .map_err(db_err)?;
        rows.into_iter().map(row_to_acr_credential).collect()
    }

    pub async fn get_acr_credential(
        &self,
        workspace_id: WorkspaceId,
        name: &str,
    ) -> Result<Option<AcrCredential>, DomainError> {
        let row = sqlx::query(
            "SELECT id, workspace_id, name, registry, credential_ref, created_at
             FROM acr_credentials WHERE workspace_id = $1 AND name = $2",
        )
        .bind(workspace_id.to_string())
        .bind(name)
        .fetch_optional(&self.pool)
        .await
        .map_err(db_err)?;
        row.map(row_to_acr_credential).transpose()
    }

    // ------------------------------------------------------------------
    // Proxy rules
    // ------------------------------------------------------------------

    pub async fn create_proxy_rule(&self, rule: &ProxyRule) -> Result<(), DomainError> {
        let mut tx = self.begin_credential_change(rule.workspace_id).await?;
        validate_local_references(
            &mut tx,
            rule.workspace_id,
            &serde_json::to_value(rule).map_err(|_| DomainError::internal())?,
        )
        .await?;
        sqlx::query(
            "INSERT INTO proxy_rules (id, workspace_id, slug, upstream_base_url, allowed_methods,
                                      allowed_path_prefix, allowed_headers, credential_ref,
                                      injection_mode, injection_name, timeout_ms, max_response_bytes, created_at)
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13)",
        )
        .bind(rule.id.to_string())
        .bind(rule.workspace_id.to_string())
        .bind(&rule.slug)
        .bind(&rule.upstream_base_url)
        .bind(serde_json::to_string(&rule.allowed_methods).unwrap_or_default())
        .bind(&rule.allowed_path_prefix)
        .bind(serde_json::to_string(&rule.allowed_headers).unwrap_or_default())
        .bind(&rule.credential_ref)
        .bind(rule.injection_mode.as_str())
        .bind(&rule.injection_name)
        .bind(rule.timeout_ms as i64)
        .bind(rule.max_response_bytes as i64)
        .bind(fmt_time(&rule.created_at))
        .execute(&mut *tx)
        .await
        .map_err(db_err)?;
        tx.commit().await.map_err(db_err)?;
        Ok(())
    }

    pub async fn list_proxy_rules(
        &self,
        workspace_id: WorkspaceId,
    ) -> Result<Vec<ProxyRule>, DomainError> {
        let rows = sqlx::query(
            "SELECT id, workspace_id, slug, upstream_base_url, allowed_methods, allowed_path_prefix,
                    allowed_headers, credential_ref, injection_mode, injection_name, timeout_ms,
                    max_response_bytes, created_at
             FROM proxy_rules WHERE workspace_id = $1 ORDER BY created_at",
        )
        .bind(workspace_id.to_string())
        .fetch_all(&self.pool)
        .await
        .map_err(db_err)?;
        rows.into_iter().map(row_to_proxy_rule).collect()
    }

    pub async fn get_proxy_rule(
        &self,
        workspace_id: WorkspaceId,
        slug: &str,
    ) -> Result<Option<ProxyRule>, DomainError> {
        let row = sqlx::query(
            "SELECT id, workspace_id, slug, upstream_base_url, allowed_methods, allowed_path_prefix,
                    allowed_headers, credential_ref, injection_mode, injection_name, timeout_ms,
                    max_response_bytes, created_at
             FROM proxy_rules WHERE workspace_id = $1 AND slug = $2",
        )
        .bind(workspace_id.to_string())
        .bind(slug)
        .fetch_optional(&self.pool)
        .await
        .map_err(db_err)?;
        row.map(row_to_proxy_rule).transpose()
    }

    // ------------------------------------------------------------------
    // Capabilities
    // ------------------------------------------------------------------

    pub async fn create_capability(&self, cap: &Capability) -> Result<(), DomainError> {
        if cap.revoked_at.is_some() {
            return Err(DomainError::validation(
                "new capability must not be revoked",
            ));
        }
        if cap.rate_limit_per_minute == Some(0) {
            return Err(DomainError::validation(
                "capability quota must be greater than zero",
            ));
        }
        let mut tx = self.pool.begin().await.map_err(db_err)?;
        if !crate::capability_quota::lock_workspace(&mut tx, cap.workspace_id).await? {
            return Err(DomainError::not_found("workspace not found"));
        }
        if let Some(agent_id) = cap.agent_id {
            let exists = sqlx::query("SELECT id FROM agents WHERE id = $1 AND workspace_id = $2")
                .bind(agent_id.to_string())
                .bind(cap.workspace_id.to_string())
                .fetch_optional(&mut *tx)
                .await
                .map_err(db_err)?
                .is_some();
            if !exists {
                return Err(DomainError::validation(
                    "capability agent does not belong to workspace",
                ));
            }
        }
        sqlx::query(
            "INSERT INTO capabilities (id, workspace_id, agent_id, tool_patterns, resource_constraints, rate_limit_per_minute, approval_required, expires_at, created_at, revoked_at)
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, NULL)",
        )
        .bind(cap.id.to_string())
        .bind(cap.workspace_id.to_string())
        .bind(cap.agent_id.map(|a| a.to_string()))
        .bind(serde_json::to_string(&cap.tool_patterns).map_err(|_| DomainError::internal())?)
        .bind(serde_json::to_string(&cap.resource_constraints).map_err(|_| DomainError::internal())?)
        .bind(cap.rate_limit_per_minute.map(i64::from))
        .bind(serde_json::to_string(&cap.approval_required).map_err(|_| DomainError::internal())?)
        .bind(fmt_time(&cap.expires_at))
        .bind(fmt_time(&cap.created_at))
        .execute(&mut *tx)
        .await
        .map_err(db_err)?;
        tx.commit().await.map_err(db_err)?;
        Ok(())
    }

    pub async fn list_capabilities(
        &self,
        workspace_id: WorkspaceId,
    ) -> Result<Vec<Capability>, DomainError> {
        let rows = sqlx::query(
            "SELECT id, workspace_id, agent_id, tool_patterns, resource_constraints, rate_limit_per_minute, approval_required, expires_at, created_at, revoked_at
             FROM capabilities WHERE workspace_id = $1 ORDER BY created_at, id",
        )
        .bind(workspace_id.to_string())
        .fetch_all(&self.pool)
        .await
        .map_err(db_err)?;
        let mut capabilities = rows
            .into_iter()
            .map(row_to_capability)
            .collect::<Result<Vec<_>, _>>()?;
        capabilities.sort_by_key(|cap| (cap.created_at, cap.id));
        Ok(capabilities)
    }

    // ------------------------------------------------------------------
    // Tool contracts
    // ------------------------------------------------------------------

    pub async fn upsert_tool_contract(&self, contract: &ToolContract) -> Result<(), DomainError> {
        sqlx::query(
            "INSERT INTO tool_contracts (id, name, pack, contract_version, title, description, input_schema, output_schema,
                                         risk, side_effect, idempotency, timeout_ms, max_output_bytes, resource_binding,
                                         connector_ref, output_profile, status, published_at, implementation_json)
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16, $17, $18, $19)
             ON CONFLICT (name, contract_version) DO UPDATE SET
                title = excluded.title, description = excluded.description,
                input_schema = excluded.input_schema, output_schema = excluded.output_schema,
                implementation_json = excluded.implementation_json,
                status = excluded.status",
        )
        .bind(contract.id.to_string())
        .bind(&contract.name)
        .bind(&contract.pack)
        .bind(contract.contract_version as i64)
        .bind(&contract.title)
        .bind(&contract.description)
        .bind(contract.input_schema.to_string())
        .bind(contract.output_schema.to_string())
        .bind(contract.risk.to_string())
        .bind(match contract.side_effect {
            SideEffect::None => "none",
            SideEffect::External => "external",
        })
        .bind(match contract.idempotency {
            Idempotency::NaturallyIdempotent => "naturally_idempotent",
            Idempotency::IdempotencyKeyRequired => "idempotency_key_required",
            Idempotency::NotIdempotent => "not_idempotent",
        })
        .bind(contract.timeout_ms as i64)
        .bind(contract.max_output_bytes as i64)
        .bind(&contract.resource_binding)
        .bind(&contract.connector_ref)
        .bind(&contract.output_profile)
        .bind(contract.status.as_str())
        .bind(fmt_time(&contract.published_at))
        .bind(
            contract
                .implementation
                .as_ref()
                .map(serde_json::to_string)
                .transpose()
                .map_err(|_| DomainError::internal())?,
        )
        .execute(&self.pool)
        .await
        .map_err(db_err)?;
        Ok(())
    }

    pub async fn get_tool_contract(&self, name: &str) -> Result<Option<ToolContract>, DomainError> {
        let row = sqlx::query(
            "SELECT id, name, pack, contract_version, title, description, input_schema, output_schema,
                    risk, side_effect, idempotency, timeout_ms, max_output_bytes, resource_binding,
                    connector_ref, output_profile, status, published_at, implementation_json
             FROM tool_contracts WHERE name = $1 ORDER BY contract_version DESC LIMIT 1",
        )
        .bind(name)
        .fetch_optional(&self.pool)
        .await
        .map_err(db_err)?;
        row.map(row_to_contract).transpose()
    }

    pub async fn list_tool_contracts(&self) -> Result<Vec<ToolContract>, DomainError> {
        let rows = sqlx::query(
            "SELECT id, name, pack, contract_version, title, description, input_schema, output_schema,
                    risk, side_effect, idempotency, timeout_ms, max_output_bytes, resource_binding,
                    connector_ref, output_profile, status, published_at, implementation_json
             FROM tool_contracts ORDER BY name, contract_version",
        )
        .fetch_all(&self.pool)
        .await
        .map_err(db_err)?;
        rows.into_iter().map(row_to_contract).collect()
    }

    // ------------------------------------------------------------------
    // Audit
    // ------------------------------------------------------------------

    pub async fn record_audit(&self, event: &AuditEvent) -> Result<(), DomainError> {
        let connection = event
            .context
            .as_ref()
            .and_then(|context| context.connection.as_ref())
            .filter(|_| event.tool_name.contains(".connection."));
        let phase = connection.and_then(|_| event.tool_name.rsplit('.').next());
        let source = connection.map(|connection| match &connection.source {
            veilway_domain::ConnectionSource::Personal { .. } => "personal",
            veilway_domain::ConnectionSource::Shared { .. } => "shared",
        });
        sqlx::query(
            "INSERT INTO audit_events (id, workspace_id, agent_id, session_id, run_id, mcp_request_id,
                                       tool_name, contract_version, capability_id, normalized_input_hash,
                                       decision_allow, status, error_code, latency_ms, bytes_in, bytes_out,
                                       connector_ref, occurred_at, implementation_json,context_json,snapshot_user_id,snapshot_application_id,snapshot_client_type, connection_session_id, connection_phase, connection_source)
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16, $17, $18, $19,$20,$21,$22,$23,$24,$25,$26)",
        )
        .bind(event.id.to_string())
        .bind(event.workspace_id.to_string())
        .bind(event.agent_id.to_string())
        .bind(event.session_id.to_string())
        .bind(&event.run_id)
        .bind(&event.mcp_request_id)
        .bind(&event.tool_name)
        .bind(event.contract_version.map(|v| v as i64))
        .bind(event.capability_id.map(|c| c.to_string()))
        .bind(&event.normalized_input_hash)
        .bind(i64::from(event.decision_allow))
        .bind(event.status.as_str())
        .bind(event.error_code.map(|c| c.as_str()))
        .bind(event.latency_ms as i64)
        .bind(event.bytes_in as i64)
        .bind(event.bytes_out as i64)
        .bind(&event.connector_ref)
        .bind(fmt_time(&event.occurred_at))
        .bind(
            event
                .implementation
                .as_ref()
                .map(serde_json::to_string)
                .transpose()
                .map_err(|_| DomainError::internal())?,
        )
        .bind(event.context.as_ref().map(serde_json::to_string).transpose().map_err(|_|DomainError::internal())?)
        .bind(event.context.as_ref().and_then(|c|c.user_id).map(|id|id.to_string()))
        .bind(event.context.as_ref().and_then(|c|c.application_id).map(|id|id.to_string()))
        .bind(event.context.as_ref().and_then(|c|c.client_type.clone()))
        .bind(connection.map(|connection| connection.id.to_string()))
        .bind(phase)
        .bind(source)
        .execute(&self.pool)
        .await
        .map_err(db_err)?;
        if let Some(item) = crate::live_feed::project_audit_event(event) {
            self.live_feed.publish(item);
        }
        Ok(())
    }

    pub async fn list_audit_events(
        &self,
        workspace_id: WorkspaceId,
        limit: u32,
    ) -> Result<Vec<AuditEvent>, DomainError> {
        self.list_audit_events_filtered(
            workspace_id,
            &crate::AuditFilter {
                limit,
                ..Default::default()
            },
        )
        .await
    }
    pub async fn list_audit_events_filtered(
        &self,
        workspace_id: WorkspaceId,
        filter: &crate::AuditFilter,
    ) -> Result<Vec<AuditEvent>, DomainError> {
        validate_audit_filter(filter)?;
        let pattern = audit_query_pattern(filter)?;
        let rows = sqlx::query(&format!(
            "SELECT id, workspace_id, agent_id, session_id, run_id, mcp_request_id, tool_name,
                    contract_version, capability_id, normalized_input_hash, decision_allow, status,
                    error_code, latency_ms, bytes_in, bytes_out, connector_ref, occurred_at,
                    implementation_json,context_json
             FROM audit_events WHERE {AUDIT_FILTER_PREDICATE} ORDER BY occurred_at DESC,id DESC LIMIT $8 OFFSET $9",
        ))
        .bind(workspace_id.to_string())
        .bind(filter.status.as_ref().map(|status|status.as_str()))
        .bind(filter.user_id.map(|id|id.to_string()))
        .bind(filter.application_id.map(|id|id.to_string()))
        .bind(&filter.client_type)
        .bind(filter.since.map(|time|fmt_time(&time)))
        .bind(pattern.as_deref())
        .bind(i64::from(filter.limit)).bind(i64::from(filter.offset))
        .fetch_all(&self.pool)
        .await
        .map_err(db_err)?;
        Ok(rows
            .into_iter()
            .map(|r| AuditEvent {
                context:r.get::<Option<String>,_>(19).and_then(|value|serde_json::from_str(&value).ok()),
                id: parse_id(&r.get::<String, _>(0)),
                workspace_id: parse_id(&r.get::<String, _>(1)),
                agent_id: parse_id(&r.get::<String, _>(2)),
                session_id: parse_id(&r.get::<String, _>(3)),
                run_id: r.get(4),
                mcp_request_id: r.get(5),
                tool_name: r.get(6),
                contract_version: r.get::<Option<i64>, _>(7).map(|v| v as u32),
                capability_id: r.get::<Option<String>, _>(8).map(|s| parse_id(&s)),
                normalized_input_hash: r.get(9),
                decision_allow: r.get::<i64, _>(10) != 0,
                status: match r.get::<String, _>(11).as_str() {
                    "success" => AuditStatus::Success,
                    "denied" => AuditStatus::Denied,
                    _ => AuditStatus::Error,
                },
                error_code: r
                    .get::<Option<String>, _>(12)
                    .and_then(|s| parse_error_code(&s)),
                latency_ms: r.get::<i64, _>(13) as u64,
                bytes_in: r.get::<i64, _>(14) as u64,
                bytes_out: r.get::<i64, _>(15) as u64,
                connector_ref: r.get(16),
                occurred_at: parse_time(&r.get::<String, _>(17)),
                implementation: r
                    .get::<Option<String>, _>(18)
                    .map(|value| serde_json::from_str::<ImplementationProvenance>(&value))
                    .transpose()
                    .unwrap_or_else(|error| {
                        tracing::error!(%error, "stored audit implementation provenance is invalid");
                        None
                    }),
            })
            .collect())
    }

    /// Total rows matching the same filter as `list_audit_events_filtered` so
    /// callers can show page counts without over-fetching the event bodies.
    pub async fn count_audit_events_filtered(
        &self,
        workspace_id: WorkspaceId,
        filter: &crate::AuditFilter,
    ) -> Result<u64, DomainError> {
        validate_audit_filter(filter)?;
        let pattern = audit_query_pattern(filter)?;
        let count: i64 = sqlx::query_scalar(&format!(
            "SELECT COUNT(*) FROM audit_events WHERE {AUDIT_FILTER_PREDICATE}"
        ))
        .bind(workspace_id.to_string())
        .bind(filter.status.as_ref().map(|status| status.as_str()))
        .bind(filter.user_id.map(|id| id.to_string()))
        .bind(filter.application_id.map(|id| id.to_string()))
        .bind(&filter.client_type)
        .bind(filter.since.map(|time| fmt_time(&time)))
        .bind(pattern.as_deref())
        .fetch_one(&self.pool)
        .await
        .map_err(db_err)?;
        Ok(count.max(0) as u64)
    }

    // ------------------------------------------------------------------
    // Workspace Credentials
    // ------------------------------------------------------------------

    pub async fn has_credentials(&self) -> Result<bool, DomainError> {
        let count: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM credentials")
            .fetch_one(&self.pool)
            .await
            .map_err(credential_db_err)?;
        Ok(count > 0)
    }

    /// Check the configured keyring against existing records before accepting writes.
    pub async fn verify_credential_key(&self) -> Result<(), DomainError> {
        let rows =
            sqlx::query("SELECT id, workspace_id, encrypted_payload, nonce FROM credentials")
                .fetch_all(&self.pool)
                .await
                .map_err(credential_db_err)?;
        let ring = self.keyring()?;
        for row in rows {
            let id: CredentialId = row
                .try_get::<String, _>(0)
                .map_err(db_err)?
                .parse()
                .map_err(|_| DomainError::internal())?;
            let ws: WorkspaceId = row
                .try_get::<String, _>(1)
                .map_err(db_err)?
                .parse()
                .map_err(|_| DomainError::internal())?;
            let payload: String = row.try_get(2).map_err(db_err)?;
            let nonce: String = row.try_get(3).map_err(db_err)?;
            decrypt_credential_envelope(ring, ws, id, &payload, &nonce).map_err(|_| {
                DomainError::validation(
                    "credential master key does not decrypt existing credentials",
                )
            })?;
        }
        Ok(())
    }

    /// Re-encrypt all legacy or retired-key rows across encrypted tables under the primary key.
    pub async fn backfill_encryption(&self) -> Result<usize, DomainError> {
        let mut rewritten = 0;
        rewritten += self.backfill_credential_encryption().await?;
        rewritten += self.backfill_totp_encryption().await?;
        rewritten += self.backfill_execution_log_encryption().await?;
        rewritten += self.backfill_secret_backend_encryption().await?;
        Ok(rewritten)
    }

    async fn backfill_credential_encryption(&self) -> Result<usize, DomainError> {
        let ring = self.keyring()?;
        let rows =
            sqlx::query("SELECT id, workspace_id, encrypted_payload, nonce FROM credentials")
                .fetch_all(&self.pool)
                .await
                .map_err(credential_db_err)?;
        let mut rewritten = 0;
        for row in rows {
            let id_str: String = row.try_get(0).map_err(db_err)?;
            let ws_str: String = row.try_get(1).map_err(db_err)?;
            let payload: String = row.try_get(2).map_err(db_err)?;
            let nonce: String = row.try_get(3).map_err(db_err)?;
            if crate::credential_encryption::is_text_envelope_for(
                &payload,
                ring.primary().fingerprint(),
            ) {
                continue;
            }
            let id: CredentialId = id_str.parse().map_err(|_| DomainError::internal())?;
            let ws: WorkspaceId = ws_str.parse().map_err(|_| DomainError::internal())?;
            let (data, needs_reencrypt) =
                decrypt_credential_envelope(ring, ws, id, &payload, &nonce)?;
            if !needs_reencrypt {
                continue;
            }
            let (new_payload, new_nonce) = encrypt_credential_envelope(ring, ws, id, &data)?;
            let affected = sqlx::query(
                "UPDATE credentials SET encrypted_payload = $1, nonce = $2
                 WHERE id = $3 AND workspace_id = $4 AND encrypted_payload = $5 AND nonce = $6",
            )
            .bind(&new_payload)
            .bind(&new_nonce)
            .bind(&id_str)
            .bind(&ws_str)
            .bind(&payload)
            .bind(&nonce)
            .execute(&self.pool)
            .await
            .map_err(credential_db_err)?
            .rows_affected();
            rewritten += affected as usize;
        }
        Ok(rewritten)
    }

    pub async fn create_credential(
        &self,
        cred: &Credential,
        data: &CredentialData,
    ) -> Result<(), DomainError> {
        cred.validate()?;
        data.validate()?;
        if cred.kind != data.kind() {
            return Err(DomainError::validation(
                "credential kind does not match data payload",
            ));
        }

        let existing: Option<String> =
            sqlx::query_scalar("SELECT id FROM credentials WHERE workspace_id = $1 AND name = $2")
                .bind(cred.workspace_id.to_string())
                .bind(&cred.name)
                .fetch_optional(&self.pool)
                .await
                .map_err(credential_db_err)?;

        if existing.is_some() {
            return Err(DomainError::conflict(
                "credential with this name already exists in this workspace",
            ));
        }

        let (payload_b64, nonce_b64) =
            encrypt_credential_envelope(self.keyring()?, cred.workspace_id, cred.id, data)?;

        let material_owner = if let Some(id) = cred
            .created_by
            .strip_prefix("user:")
            .and_then(|value| value.parse::<veilway_domain::UserId>().ok())
        {
            sqlx::query_scalar::<_, String>("SELECT id FROM local_users WHERE id=$1")
                .bind(id.to_string())
                .fetch_optional(&self.pool)
                .await
                .map_err(db_err)?
        } else {
            None
        };
        sqlx::query(
            "INSERT INTO credentials (id, workspace_id, name, kind, encrypted_payload, nonce, description, created_by, created_at, updated_at,material_owner_id,enabled,owner_user_id)
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10,$11,$12,$13)",
        )
        .bind(cred.id.to_string())
        .bind(cred.workspace_id.to_string())
        .bind(&cred.name)
        .bind(cred.kind.to_string())
        .bind(&payload_b64)
        .bind(&nonce_b64)
        .bind(&cred.description)
        .bind(&cred.created_by)
        .bind(fmt_time(&cred.created_at))
        .bind(fmt_time(&cred.updated_at))
        .bind(material_owner.clone())
        .bind(i64::from(cred.enabled))
        .bind(material_owner)
        .execute(&self.pool)
        .await
        .map_err(credential_db_err)?;

        Ok(())
    }

    pub(crate) async fn insert_inline_credential_tx(
        &self,
        tx: &mut sqlx::Transaction<'_, Any>,
        owner: (WorkspaceId, veilway_domain::ConnectorId),
        cred_id: CredentialId,
        data: &CredentialData,
        created_by: &str,
        now: OffsetDateTime,
    ) -> Result<(), DomainError> {
        let (workspace_id, application_id) = owner;
        data.validate()?;
        let name = format!("inline:{cred_id}");
        veilway_domain::validate_credential_name(&name)?;
        let (payload_b64, nonce_b64) =
            encrypt_credential_envelope(self.keyring()?, workspace_id, cred_id, data)?;
        let material_owner = if let Some(id) = created_by
            .strip_prefix("user:")
            .and_then(|value| value.parse::<veilway_domain::UserId>().ok())
        {
            sqlx::query_scalar::<_, String>("SELECT id FROM local_users WHERE id=$1")
                .bind(id.to_string())
                .fetch_optional(&mut **tx)
                .await
                .map_err(db_err)?
        } else {
            None
        };
        let ts = fmt_time(&now);
        sqlx::query(
            "INSERT INTO credentials (id, workspace_id, name, kind, encrypted_payload, nonce, description, created_by, created_at, updated_at, material_owner_id, enabled, owner_user_id, bound_application_id)
             VALUES ($1, $2, $3, $4, $5, $6, NULL, $7, $8, $9, $10, 1, $11, $12)",
        )
        .bind(cred_id.to_string())
        .bind(workspace_id.to_string())
        .bind(name)
        .bind(data.kind().to_string())
        .bind(&payload_b64)
        .bind(&nonce_b64)
        .bind(created_by)
        .bind(&ts)
        .bind(&ts)
        .bind(material_owner.clone())
        .bind(material_owner)
        .bind(application_id.to_string())
        .execute(&mut **tx)
        .await
        .map_err(credential_db_err)?;
        Ok(())
    }

    pub async fn promote_credential(
        &self,
        workspace_id: WorkspaceId,
        id: CredentialId,
        name: &str,
        description: Option<&str>,
        actor: Option<UserId>,
    ) -> Result<CredentialSummary, DomainError> {
        veilway_domain::validate_credential_name(name)?;
        if let Some(desc) = description
            && desc.len() > 256
        {
            return Err(DomainError::validation(
                "credential description must not exceed 256 characters",
            ));
        }
        let mut tx = self.begin_credential_change(workspace_id).await?;
        let row = sqlx::query(
            "SELECT material_owner_id, bound_application_id FROM credentials WHERE workspace_id = $1 AND id = $2",
        )
        .bind(workspace_id.to_string())
        .bind(id.to_string())
        .fetch_optional(&mut *tx)
        .await
        .map_err(db_err)?
        .ok_or_else(|| DomainError::not_found("credential not found"))?;
        let material_owner: Option<String> = row.try_get(0).map_err(db_err)?;
        let bound_app: Option<String> = row.try_get(1).map_err(db_err)?;
        if bound_app.is_none() {
            return Err(DomainError::conflict("credential is already reusable"));
        }
        if let Some(user) = actor {
            let role =
                crate::workspace_members::member_role_tx(&mut tx, workspace_id, user).await?;
            if role == veilway_domain::WorkspaceRole::Member {
                return Err(DomainError::capability_denied(
                    "Editing permission is required",
                ));
            }
            if role != veilway_domain::WorkspaceRole::Owner
                && material_owner != Some(user.to_string())
            {
                return Err(DomainError::capability_denied(
                    "The workspace owner must promote this credential",
                ));
            }
        }
        let existing: Option<String> = sqlx::query_scalar(
            "SELECT id FROM credentials WHERE workspace_id = $1 AND name = $2 AND id != $3",
        )
        .bind(workspace_id.to_string())
        .bind(name)
        .bind(id.to_string())
        .fetch_optional(&mut *tx)
        .await
        .map_err(credential_db_err)?;
        if existing.is_some() {
            return Err(DomainError::conflict(
                "credential with this name already exists in this workspace",
            ));
        }
        let now = OffsetDateTime::now_utc();
        let res = sqlx::query(
            "UPDATE credentials
             SET name = $1, description = $2, bound_application_id = NULL, updated_at = $3
             WHERE workspace_id = $4 AND id = $5 AND bound_application_id IS NOT NULL",
        )
        .bind(name)
        .bind(description)
        .bind(fmt_time(&now))
        .bind(workspace_id.to_string())
        .bind(id.to_string())
        .execute(&mut *tx)
        .await
        .map_err(credential_db_err)?;
        if res.rows_affected() == 0 {
            return Err(DomainError::not_found("credential not found"));
        }
        let (subject, issuer) = match actor {
            Some(actor) => (actor.to_string(), "veilway:local"),
            None => ("bootstrap".to_string(), "veilway:bootstrap"),
        };
        workspace_security_event_tx(
            &mut tx,
            workspace_id,
            &subject,
            issuer,
            "credential.promoted",
            &format!("/api/v1/workspaces/{{slug}}/credentials/{id}/promote"),
        )
        .await?;
        tx.commit().await.map_err(db_err)?;
        self.get_credential_summary(workspace_id, id)
            .await?
            .ok_or_else(DomainError::internal)
    }

    pub async fn list_credentials(
        &self,
        workspace_id: WorkspaceId,
    ) -> Result<Vec<CredentialSummary>, DomainError> {
        let rows = sqlx::query(
            "SELECT id, workspace_id, name, kind, description, created_by, created_at, updated_at,material_owner_id,enabled
             FROM credentials
             WHERE workspace_id = $1 AND bound_application_id IS NULL
             ORDER BY created_at DESC",
        )
        .bind(workspace_id.to_string())
        .fetch_all(&self.pool)
        .await
        .map_err(db_err)?;

        let mut summaries = Vec::with_capacity(rows.len());
        for r in rows {
            let id_str: String = r.try_get(0).map_err(db_err)?;
            let cred_id: CredentialId = id_str.parse().map_err(|_| DomainError::internal())?;
            let usage = self.credential_usage(workspace_id, cred_id).await?;

            let kind_str: String = r.try_get(3).map_err(db_err)?;
            let kind = parse_credential_kind(&kind_str)?;
            let created_by: String = r.try_get(5).map_err(db_err)?;

            summaries.push(CredentialSummary {
                material_owner_id: r
                    .try_get::<Option<String>, _>(8)
                    .map_err(db_err)?
                    .map(|id| id.parse().map_err(|_| DomainError::internal()))
                    .transpose()?,
                bound_application_id: None,
                id: cred_id,
                workspace_id,
                name: r.try_get(2).map_err(db_err)?,
                kind,
                description: r.try_get(4).map_err(db_err)?,
                enabled: r.try_get::<i64, _>(9).map_err(db_err)? != 0,
                referenced_count: usage.total_references,
                created_by,
                created_at: parse_time(&r.try_get::<String, _>(6).map_err(db_err)?),
                updated_at: parse_time(&r.try_get::<String, _>(7).map_err(db_err)?),
            });
        }
        Ok(summaries)
    }

    pub async fn get_credential_summary(
        &self,
        workspace_id: WorkspaceId,
        id: CredentialId,
    ) -> Result<Option<CredentialSummary>, DomainError> {
        let row = sqlx::query(
            "SELECT id, workspace_id, name, kind, description, created_by, created_at, updated_at,material_owner_id,enabled,bound_application_id
             FROM credentials
             WHERE workspace_id = $1 AND id = $2",
        )
        .bind(workspace_id.to_string())
        .bind(id.to_string())
        .fetch_optional(&self.pool)
        .await
        .map_err(db_err)?;

        let Some(r) = row else {
            return Ok(None);
        };

        let usage = self.credential_usage(workspace_id, id).await?;
        let kind_str: String = r.try_get(3).map_err(db_err)?;
        let kind = parse_credential_kind(&kind_str)?;
        let created_by: String = r.try_get(5).map_err(db_err)?;

        Ok(Some(CredentialSummary {
            material_owner_id: r
                .try_get::<Option<String>, _>(8)
                .map_err(db_err)?
                .map(|id| id.parse().map_err(|_| DomainError::internal()))
                .transpose()?,
            bound_application_id: r
                .try_get::<Option<String>, _>(10)
                .map_err(db_err)?
                .map(|id| id.parse().map_err(|_| DomainError::internal()))
                .transpose()?,
            id,
            workspace_id,
            name: r.try_get(2).map_err(db_err)?,
            kind,
            description: r.try_get(4).map_err(db_err)?,
            enabled: r.try_get::<i64, _>(9).map_err(db_err)? != 0,
            referenced_count: usage.total_references,
            created_by,
            created_at: parse_time(&r.try_get::<String, _>(6).map_err(db_err)?),
            updated_at: parse_time(&r.try_get::<String, _>(7).map_err(db_err)?),
        }))
    }

    pub async fn reveal_credential(
        &self,
        workspace_id: WorkspaceId,
        id: CredentialId,
    ) -> Result<Option<(Credential, CredentialData)>, DomainError> {
        let row = sqlx::query(
            "SELECT id, workspace_id, name, kind, encrypted_payload, nonce, description, created_by, created_at, updated_at, enabled
             FROM credentials
             WHERE workspace_id = $1 AND id = $2",
        )
        .bind(workspace_id.to_string())
        .bind(id.to_string())
        .fetch_optional(&self.pool)
        .await
        .map_err(db_err)?;

        let Some(r) = row else {
            return Ok(None);
        };

        let kind_str: String = r.try_get(3).map_err(db_err)?;
        let kind = parse_credential_kind(&kind_str)?;
        let payload_b64: String = r.try_get(4).map_err(db_err)?;
        let nonce_b64: String = r.try_get(5).map_err(db_err)?;
        let created_by: String = r.try_get(7).map_err(db_err)?;

        let (data, _) = decrypt_credential_envelope(
            self.keyring()?,
            workspace_id,
            id,
            &payload_b64,
            &nonce_b64,
        )?;

        let cred = Credential {
            id,
            workspace_id,
            name: r.try_get(2).map_err(db_err)?,
            kind,
            enabled: r.try_get::<i64, _>(10).map_err(db_err)? != 0,
            description: r.try_get(6).map_err(db_err)?,
            created_by,
            created_at: parse_time(&r.try_get::<String, _>(8).map_err(db_err)?),
            updated_at: parse_time(&r.try_get::<String, _>(9).map_err(db_err)?),
        };

        Ok(Some((cred, data)))
    }

    pub async fn update_credential(
        &self,
        cred: &Credential,
        new_data: Option<&CredentialData>,
    ) -> Result<(), DomainError> {
        self.update_credential_state(cred, new_data, None).await
    }
    pub async fn update_user_credential(
        &self,
        cred: &Credential,
        new_data: Option<&CredentialData>,
        user: veilway_domain::UserId,
    ) -> Result<(), DomainError> {
        self.update_credential_state(cred, new_data, Some(user))
            .await
    }
    async fn update_credential_state(
        &self,
        cred: &Credential,
        new_data: Option<&CredentialData>,
        material_owner: Option<veilway_domain::UserId>,
    ) -> Result<(), DomainError> {
        cred.validate()?;
        let mut tx = self.begin_credential_change(cred.workspace_id).await?;
        let bound_app: Option<Option<String>> = sqlx::query_scalar(
            "SELECT bound_application_id FROM credentials WHERE workspace_id = $1 AND id = $2",
        )
        .bind(cred.workspace_id.to_string())
        .bind(cred.id.to_string())
        .fetch_optional(&mut *tx)
        .await
        .map_err(db_err)?;
        if bound_app.flatten().is_some() {
            return Err(DomainError::validation(
                "inline application credentials must be updated through their application or promoted first",
            ));
        }
        if let Some(user) = material_owner {
            let role =
                crate::workspace_members::member_role_tx(&mut tx, cred.workspace_id, user).await?;
            if role == veilway_domain::WorkspaceRole::Member {
                return Err(DomainError::capability_denied(
                    "Editing permission is required",
                ));
            }
            if role != veilway_domain::WorkspaceRole::Owner {
                let owner: Option<String> = sqlx::query_scalar(
                    "SELECT material_owner_id FROM credentials WHERE workspace_id=$1 AND id=$2",
                )
                .bind(cred.workspace_id.to_string())
                .bind(cred.id.to_string())
                .fetch_one(&mut *tx)
                .await
                .map_err(db_err)?;
                if owner != Some(user.to_string())
                    || count_references(&mut tx, cred.workspace_id, cred.id).await? > 0
                {
                    return Err(DomainError::capability_denied(
                        "The workspace owner must rotate this credential",
                    ));
                }
            }
        }

        let existing: Option<String> = sqlx::query_scalar(
            "SELECT id FROM credentials WHERE workspace_id = $1 AND name = $2 AND id != $3",
        )
        .bind(cred.workspace_id.to_string())
        .bind(&cred.name)
        .bind(cred.id.to_string())
        .fetch_optional(&mut *tx)
        .await
        .map_err(credential_db_err)?;

        if existing.is_some() {
            return Err(DomainError::conflict(
                "credential with this name already exists in this workspace",
            ));
        }
        if let Some(data) = new_data {
            data.validate()?;
            if cred.kind != data.kind() {
                return Err(DomainError::validation(
                    "credential kind does not match data payload",
                ));
            }
            let (payload_b64, nonce_b64) =
                encrypt_credential_envelope(self.keyring()?, cred.workspace_id, cred.id, data)?;

            let res = sqlx::query(
                "UPDATE credentials
                 SET name = $1, description = $2, encrypted_payload = $3, nonce = $4, updated_at = $5, material_owner_id=COALESCE($8,material_owner_id)
                 WHERE workspace_id = $6 AND id = $7",
            )
            .bind(&cred.name)
            .bind(&cred.description)
            .bind(&payload_b64)
            .bind(&nonce_b64)
            .bind(fmt_time(&cred.updated_at))
            .bind(cred.workspace_id.to_string())
            .bind(cred.id.to_string())
            .bind(material_owner.map(|id|id.to_string()))
            .execute(&mut *tx)
            .await
            .map_err(credential_db_err)?;

            if res.rows_affected() == 0 {
                return Err(DomainError::not_found("credential not found"));
            }
        } else {
            let res = sqlx::query(
                "UPDATE credentials
                 SET name = $1, description = $2, updated_at = $3
                 WHERE workspace_id = $4 AND id = $5",
            )
            .bind(&cred.name)
            .bind(&cred.description)
            .bind(fmt_time(&cred.updated_at))
            .bind(cred.workspace_id.to_string())
            .bind(cred.id.to_string())
            .execute(&mut *tx)
            .await
            .map_err(credential_db_err)?;

            if res.rows_affected() == 0 {
                return Err(DomainError::not_found("credential not found"));
            }
        }
        if let (Some(user), Some(_)) = (material_owner, new_data) {
            workspace_security_event_tx(
                &mut tx,
                cred.workspace_id,
                &user.to_string(),
                "veilway:local",
                "credential.rotated",
                &format!("/api/v1/workspaces/{{slug}}/credentials/{}", cred.id),
            )
            .await?;
        }
        tx.commit().await.map_err(db_err)?;
        Ok(())
    }

    pub(crate) async fn begin_credential_change(
        &self,
        workspace_id: WorkspaceId,
    ) -> Result<sqlx::Transaction<'_, Any>, DomainError> {
        let mut tx = self.pool.begin().await.map_err(db_err)?;
        crate::agent_identity::lock_guard(&mut tx).await?;
        if !crate::capability_quota::lock_workspace(&mut tx, workspace_id).await? {
            return Err(DomainError::not_found("workspace not found"));
        }
        Ok(tx)
    }

    /// Safe dependency list for a credential: applications that currently
    /// bind it plus opaque server-side references. It never includes secret
    /// material or configuration.
    pub async fn credential_usage(
        &self,
        workspace_id: WorkspaceId,
        id: CredentialId,
    ) -> Result<CredentialUsage, DomainError> {
        let mut tx = self.pool.begin().await.map_err(db_err)?;
        credential_usage_tx(&mut tx, workspace_id, id).await
    }

    /// Disable or re-enable a workspace credential. Disabling takes effect for
    /// the next authentication immediately; it never removes bindings or
    /// terminates an already established upstream session.
    pub async fn set_credential_enabled(
        &self,
        workspace_id: WorkspaceId,
        id: CredentialId,
        actor: Option<UserId>,
        enabled: bool,
    ) -> Result<(), DomainError> {
        let mut tx = self.begin_credential_change(workspace_id).await?;
        let bound_app: Option<Option<String>> = sqlx::query_scalar(
            "SELECT bound_application_id FROM credentials WHERE workspace_id = $1 AND id = $2",
        )
        .bind(workspace_id.to_string())
        .bind(id.to_string())
        .fetch_optional(&mut *tx)
        .await
        .map_err(db_err)?;
        if bound_app.flatten().is_some() {
            return Err(DomainError::validation(
                "inline application credentials must be managed through their application or promoted first",
            ));
        }
        // Credential status changes affect every application bound to it, so
        // they belong to the trusted connection-maintenance authority (owner),
        // not to an editor's own-material rule. The legacy bootstrap identity
        // is the platform administrator and has no membership row.
        if let Some(actor) = actor {
            let role =
                crate::workspace_members::member_role_tx(&mut tx, workspace_id, actor).await?;
            if role != veilway_domain::WorkspaceRole::Owner {
                return Err(DomainError::capability_denied(
                    "The workspace owner must change credential status",
                ));
            }
        }
        let now = time::OffsetDateTime::now_utc();
        let res = sqlx::query(
            "UPDATE credentials SET enabled = $1, updated_at = $2, revision = revision + 1 WHERE workspace_id = $3 AND id = $4",
        )
        .bind(i64::from(enabled))
        .bind(fmt_time(&now))
        .bind(workspace_id.to_string())
        .bind(id.to_string())
        .execute(&mut *tx)
        .await
        .map_err(credential_db_err)?;
        if res.rows_affected() == 0 {
            return Err(DomainError::not_found("credential not found"));
        }
        let (subject, issuer) = match actor {
            Some(actor) => (actor.to_string(), "veilway:local"),
            None => ("bootstrap".to_string(), "veilway:bootstrap"),
        };
        workspace_security_event_tx(
            &mut tx,
            workspace_id,
            &subject,
            issuer,
            if enabled {
                "credential.enabled"
            } else {
                "credential.disabled"
            },
            &format!("/api/v1/workspaces/{{slug}}/credentials/{id}"),
        )
        .await?;
        tx.commit().await.map_err(db_err)
    }

    pub async fn delete_credential(
        &self,
        workspace_id: WorkspaceId,
        id: CredentialId,
    ) -> Result<(), DomainError> {
        self.delete_credential_state(workspace_id, id, None).await
    }

    pub async fn delete_user_credential(
        &self,
        workspace_id: WorkspaceId,
        id: CredentialId,
        user: veilway_domain::UserId,
    ) -> Result<(), DomainError> {
        self.delete_credential_state(workspace_id, id, Some(user))
            .await
    }

    async fn delete_credential_state(
        &self,
        workspace_id: WorkspaceId,
        id: CredentialId,
        user: Option<veilway_domain::UserId>,
    ) -> Result<(), DomainError> {
        let mut tx = self.begin_credential_change(workspace_id).await?;
        let bound_app: Option<Option<String>> = sqlx::query_scalar(
            "SELECT bound_application_id FROM credentials WHERE workspace_id = $1 AND id = $2",
        )
        .bind(workspace_id.to_string())
        .bind(id.to_string())
        .fetch_optional(&mut *tx)
        .await
        .map_err(db_err)?;
        if bound_app.flatten().is_some() {
            return Err(DomainError::validation(
                "inline application credentials must be managed through their application or promoted first",
            ));
        }
        if let Some(user) = user {
            let role =
                crate::workspace_members::member_role_tx(&mut tx, workspace_id, user).await?;
            if role == veilway_domain::WorkspaceRole::Member {
                return Err(DomainError::capability_denied(
                    "Editing permission is required",
                ));
            }
            if role == veilway_domain::WorkspaceRole::Editor {
                let owner: Option<String> = sqlx::query_scalar(
                    "SELECT material_owner_id FROM credentials WHERE workspace_id=$1 AND id=$2",
                )
                .bind(workspace_id.to_string())
                .bind(id.to_string())
                .fetch_optional(&mut *tx)
                .await
                .map_err(db_err)?
                .ok_or_else(|| DomainError::not_found("credential not found"))?;
                if owner != Some(user.to_string()) {
                    return Err(DomainError::capability_denied(
                        "The workspace owner must delete this credential",
                    ));
                }
            }
        }
        let usage = credential_usage_tx(&mut tx, workspace_id, id).await?;
        if usage.total_references > 0 {
            return Err(DomainError::credential_in_use(usage.total_references));
        }
        let res = sqlx::query("DELETE FROM credentials WHERE workspace_id = $1 AND id = $2")
            .bind(workspace_id.to_string())
            .bind(id.to_string())
            .execute(&mut *tx)
            .await
            .map_err(db_err)?;
        if res.rows_affected() == 0 {
            return Err(DomainError::not_found("credential not found"));
        }
        if let Some(user) = user {
            workspace_security_event_tx(
                &mut tx,
                workspace_id,
                &user.to_string(),
                "veilway:local",
                "credential.deleted",
                &format!("/api/v1/workspaces/{{slug}}/credentials/{id}"),
            )
            .await?;
        }
        tx.commit().await.map_err(db_err)?;
        Ok(())
    }

    pub async fn resolve_credential_by_id(
        &self,
        workspace_id: WorkspaceId,
        id_str: &str,
    ) -> Result<Option<CredentialData>, DomainError> {
        let clean_id = id_str.strip_prefix("cred_").unwrap_or(id_str);
        let id: CredentialId = clean_id
            .parse()
            .map_err(|_| DomainError::validation("invalid credential id"))?;

        let row = sqlx::query(
            "SELECT id, workspace_id, name, kind, encrypted_payload, nonce, description, created_by, created_at, updated_at, enabled
             FROM credentials
             WHERE id = $1 AND workspace_id = $2",
        )
        .bind(id.to_string())
        .bind(workspace_id.to_string())
        .fetch_optional(&self.pool)
        .await
        .map_err(db_err)?;

        let Some(r) = row else {
            return Ok(None);
        };

        if r.try_get::<i64, _>(10).map_err(db_err)? == 0 {
            return Err(DomainError::credential_disabled());
        }

        let payload_b64: String = r.try_get(4).map_err(db_err)?;
        let nonce_b64: String = r.try_get(5).map_err(db_err)?;

        let (data, _) = decrypt_credential_envelope(
            self.keyring()?,
            workspace_id,
            id,
            &payload_b64,
            &nonce_b64,
        )?;
        Ok(Some(data))
    }
}

#[async_trait]
impl veilway_policy::CredentialVaultStore for DatabaseStore {
    async fn list_credentials(
        &self,
        workspace_id: WorkspaceId,
    ) -> Result<Vec<CredentialSummary>, DomainError> {
        self.list_credentials(workspace_id).await
    }

    async fn create_credential(
        &self,
        cred: &Credential,
        data: &CredentialData,
    ) -> Result<(), DomainError> {
        self.create_credential(cred, data).await
    }
}

#[async_trait]
impl veilway_credential::VaultCredentialResolver for DatabaseStore {
    async fn resolve_vault_credential(
        &self,
        workspace_id: WorkspaceId,
        id: &str,
    ) -> Result<Option<CredentialData>, DomainError> {
        self.resolve_credential_by_id(workspace_id, id).await
    }
}

/// Fulfil the domain audit port.
#[async_trait]
impl veilway_domain::AuditSink for DatabaseStore {
    async fn snapshot(
        &self,
        principal: &Principal,
        resource: Option<&veilway_domain::AuditResource>,
    ) -> Result<Option<veilway_domain::AuditContext>, DomainError> {
        self.snapshot_audit_context(principal, resource).await
    }
    async fn record(&self, event: AuditEvent) -> Result<(), DomainError> {
        self.record_audit(&event).await
    }
}

/// Fulfil the tool-contract registry port used by policy and MCP catalog.
#[async_trait]
impl veilway_policy::ToolContractRegistry for DatabaseStore {
    async fn list_active_contracts(&self) -> Result<Vec<ToolContract>, DomainError> {
        let mut latest_by_name = std::collections::BTreeMap::<String, ToolContract>::new();
        for contract in self.list_tool_contracts().await? {
            let replace = latest_by_name
                .get(&contract.name)
                .is_none_or(|existing| contract.contract_version >= existing.contract_version);
            if replace {
                latest_by_name.insert(contract.name.clone(), contract);
            }
        }
        Ok(latest_by_name
            .into_values()
            .filter(|c| c.status == ContractStatus::Active)
            .collect())
    }

    async fn get_contract_by_name(&self, name: &str) -> Result<Option<ToolContract>, DomainError> {
        self.get_tool_contract(name).await
    }
}

/// Fulfil the deploy-configuration lookup used by the MCP executor.
#[async_trait]
impl veilway_policy::DeployStore for DatabaseStore {
    async fn ssh_target(
        &self,
        workspace_id: WorkspaceId,
        name: &str,
    ) -> Result<Option<SshTarget>, DomainError> {
        let target = self.get_ssh_target(workspace_id, name).await?;
        if let Some(target) = &target
            && self.ssh_console_state(target).await?.blocks_access()
        {
            return Err(DomainError::capability_denied(
                "SSH application requires a connection check",
            ));
        }
        Ok(target)
    }

    async fn acr_credential(
        &self,
        workspace_id: WorkspaceId,
        name: &str,
    ) -> Result<Option<AcrCredential>, DomainError> {
        self.get_acr_credential(workspace_id, name).await
    }
}

/// Fulfil the policy crate's capability lookup.
#[async_trait]
impl CapabilityStore for DatabaseStore {
    async fn admit_execution(
        &self,
        principal: &Principal,
        intent: &Intent,
        context: ExecutionContext<'_>,
    ) -> Result<veilway_domain::Decision, ExecutionDenied> {
        DatabaseStore::admit_execution(self, principal, intent, context).await
    }

    async fn capabilities_for_principal(
        &self,
        principal: &Principal,
    ) -> Result<Vec<Capability>, DomainError> {
        let grants = self.list_capabilities(principal.workspace_id).await?;
        let managed: Option<String> = sqlx::query_scalar(
            "SELECT id FROM agent_installations WHERE id=$1 AND workspace_id=$2",
        )
        .bind(principal.agent_id.to_string())
        .bind(principal.workspace_id.to_string())
        .fetch_optional(&self.pool)
        .await
        .map_err(db_err)?;
        Ok(grants
            .into_iter()
            .filter(|cap| managed.is_none() || cap.agent_id == Some(principal.agent_id))
            .collect())
    }

    async fn capabilities_for_workspace(
        &self,
        workspace_id: WorkspaceId,
    ) -> Result<Vec<Capability>, DomainError> {
        self.list_capabilities(workspace_id).await
    }
}

fn parse_credential_kind(s: &str) -> Result<CredentialKind, DomainError> {
    match s {
        "password" => Ok(CredentialKind::Password),
        "keypair" => Ok(CredentialKind::Keypair),
        "token" => Ok(CredentialKind::Token),
        "certificate" => Ok(CredentialKind::Certificate),
        "ssh_ca" => Ok(CredentialKind::SshCa),
        _ => Err(DomainError::internal()),
    }
}

fn parse_error_code(s: &str) -> Option<ErrorCode> {
    Some(match s {
        "AUTH_REQUIRED" => ErrorCode::AuthRequired,
        "SESSION_EXPIRED" => ErrorCode::SessionExpired,
        "SESSION_REVOKED" => ErrorCode::SessionRevoked,
        "CAPABILITY_DENIED" => ErrorCode::CapabilityDenied,
        "RESOURCE_NOT_FOUND" => ErrorCode::ResourceNotFound,
        "VALIDATION_FAILED" => ErrorCode::ValidationFailed,
        "UPSTREAM_UNAVAILABLE" => ErrorCode::UpstreamUnavailable,
        "INVOCATION_CANCELLED" => ErrorCode::InvocationCancelled,
        "APPROVAL_REQUIRED" => ErrorCode::ApprovalRequired,
        "RATE_LIMITED" => ErrorCode::RateLimited,
        "RETRY_LATER" => ErrorCode::RetryLater,
        "CONFLICT" => ErrorCode::Conflict,
        _ => ErrorCode::Internal,
    })
}

fn parse_id<T: std::str::FromStr>(s: &str) -> T
where
    <T as std::str::FromStr>::Err: std::fmt::Debug,
{
    s.parse().expect("stored id must be a valid uuid")
}

fn credential_db_err(error: sqlx::Error) -> DomainError {
    if error
        .as_database_error()
        .is_some_and(|e| e.is_unique_violation())
    {
        DomainError::conflict("credential with this name already exists in this workspace")
    } else {
        tracing::error!("credential database operation failed");
        DomainError::internal()
    }
}

// Only the reference fields of server-side configuration participate, never arbitrary
// names/descriptions. Nested proxy/jump/TLS references are equally protected.
fn local_references(value: &serde_json::Value, output: &mut Vec<String>) {
    match value {
        serde_json::Value::Object(object) => {
            for (key, value) in object {
                if matches!(
                    key.as_str(),
                    "credential_ref" | "tls_ca_ref" | "tls_client_identity_ref"
                ) {
                    if let Some(reference) = value.as_str().filter(|r| r.starts_with("cred_")) {
                        output.push(reference.to_owned());
                    }
                } else if key == "credential_refs" {
                    if let Some(refs) = value.as_object() {
                        output.extend(
                            refs.values()
                                .filter_map(|v| v.as_str())
                                .filter(|r| r.starts_with("cred_"))
                                .map(str::to_owned),
                        );
                    }
                } else {
                    local_references(value, output);
                }
            }
        }
        serde_json::Value::Array(values) => {
            for value in values {
                local_references(value, output);
            }
        }
        _ => {}
    }
}

async fn validate_local_references(
    tx: &mut sqlx::Transaction<'_, Any>,
    workspace_id: WorkspaceId,
    value: &serde_json::Value,
) -> Result<(), DomainError> {
    let mut references = Vec::new();
    local_references(value, &mut references);
    for reference in references {
        let id: CredentialId = reference
            .strip_prefix("cred_")
            .unwrap_or_default()
            .parse()
            .map_err(|_| DomainError::validation("invalid local credential reference"))?;
        let exists: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM credentials WHERE workspace_id = $1 AND id = $2 AND bound_application_id IS NULL",
        )
        .bind(workspace_id.to_string())
        .bind(id.to_string())
        .fetch_one(&mut **tx)
        .await
        .map_err(credential_db_err)?;
        if exists != 1 {
            return Err(DomainError::not_found(
                "credential not found in this workspace",
            ));
        }
    }
    Ok(())
}

/// Every server-side reference to one credential, grouped by the application
/// that depends on it. Application bindings and legacy compatibility rows are
/// merged by application id, so one application is counted once even while its
/// native target projection and its generic binding both still exist.
///
/// Non-application references (deployment credentials and proxy rules) are counted separately: they keep the credential in use even
/// though they cannot be presented as application names.
pub(crate) async fn credential_usage_tx(
    tx: &mut sqlx::Transaction<'_, Any>,
    workspace_id: WorkspaceId,
    id: CredentialId,
) -> Result<CredentialUsage, DomainError> {
    let wanted = format!("cred_{id}");
    let raw = id.to_string();
    let matches = |refs: &[String]| refs.iter().any(|r| r == &wanted || r == &raw);
    let mut applications: BTreeMap<String, CredentialUsageApplication> = BTreeMap::new();

    // Application bindings are authoritative for configured
    // applications and are also the projection of legacy applications.
    for row in sqlx::query(
        "SELECT DISTINCT a.id, a.name, a.type_id
         FROM application_credential_bindings b
         JOIN applications a ON a.id = b.application_id
         WHERE a.workspace_id = $1 AND b.credential_ref IN ($2, $3)",
    )
    .bind(workspace_id.to_string())
    .bind(&wanted)
    .bind(&raw)
    .fetch_all(&mut **tx)
    .await
    .map_err(credential_db_err)?
    {
        let app_id: String = row.try_get(0).map_err(db_err)?;
        applications.insert(
            app_id.clone(),
            CredentialUsageApplication {
                id: app_id.parse().map_err(|_| DomainError::internal())?,
                name: row.try_get(1).map_err(db_err)?,
                type_id: row.try_get(2).map_err(db_err)?,
                shared_spaces: Vec::new(),
            },
        );
    }

    // Legacy targets still drive the native entry points. They may reference
    // nested TLS/jump credentials that the generic projection does not carry,
    // so every reference field is inspected, not only the primary one.
    for (table, kind, name_column, json_column) in [
        ("ssh_targets", "ssh", "name", Some("connection_route")),
        ("redis_targets", "redis", "name", Some("connection")),
        ("mysql_targets", "mysql", "name", Some("connection")),
        ("acr_credentials", "deploy", "name", None),
        ("proxy_rules", "proxy", "slug", None),
    ] {
        let query = format!(
            "SELECT id, {name_column}, credential_ref{} FROM {table} WHERE workspace_id = $1",
            json_column.map(|c| format!(", {c}")).unwrap_or_default()
        );
        for row in sqlx::query(&query)
            .bind(workspace_id.to_string())
            .fetch_all(&mut **tx)
            .await
            .map_err(credential_db_err)?
        {
            let row_id: String = row.try_get(0).map_err(db_err)?;
            let name: String = row.try_get(1).map_err(db_err)?;
            let mut refs = vec![row.try_get::<String, _>(2).map_err(db_err)?];
            if json_column.is_some() {
                let value: serde_json::Value =
                    serde_json::from_str(&row.try_get::<String, _>(3).map_err(db_err)?)
                        .map_err(|_| DomainError::internal())?;
                local_references(&value, &mut refs);
            }
            if !matches(&refs) {
                continue;
            }
            if applications.contains_key(&row_id) {
                continue;
            }
            // Deploy credentials and proxy rules are not applications; they are
            // counted as opaque references below.
            if json_column.is_none() {
                continue;
            }
            let projected = sqlx::query(
                "SELECT name, type_id FROM applications WHERE workspace_id = $1 AND id = $2",
            )
            .bind(workspace_id.to_string())
            .bind(&row_id)
            .fetch_optional(&mut **tx)
            .await
            .map_err(credential_db_err)?;
            let (name, type_id) = match projected {
                Some(app) => (
                    app.try_get::<String, _>(0).map_err(db_err)?,
                    app.try_get::<String, _>(1).map_err(db_err)?,
                ),
                None => (name, kind.to_string()),
            };
            applications.insert(
                row_id.clone(),
                CredentialUsageApplication {
                    id: row_id.parse().map_err(|_| DomainError::internal())?,
                    name,
                    type_id,
                    shared_spaces: Vec::new(),
                },
            );
        }
    }

    let mut other_reference_count = 0usize;
    for table in ["acr_credentials", "proxy_rules"] {
        let query = format!(
            "SELECT COUNT(*) FROM {table} WHERE workspace_id = $1 AND credential_ref IN ($2, $3)"
        );
        let count: i64 = sqlx::query_scalar(&query)
            .bind(workspace_id.to_string())
            .bind(&wanted)
            .bind(&raw)
            .fetch_one(&mut **tx)
            .await
            .map_err(credential_db_err)?;
        other_reference_count += count.max(0) as usize;
    }
    let mut applications: Vec<_> = applications.into_values().collect();
    applications.sort_by(|a, b| {
        a.name
            .cmp(&b.name)
            .then_with(|| a.id.to_string().cmp(&b.id.to_string()))
    });
    for application in &mut applications {
        application.shared_spaces = sqlx::query_scalar(
            "SELECT w.display_name FROM application_shares s
             JOIN workspaces w ON w.id = s.workspace_id
             WHERE s.application_id = $1
             ORDER BY w.display_name",
        )
        .bind(application.id.to_string())
        .fetch_all(&mut **tx)
        .await
        .map_err(credential_db_err)?;
    }
    let total_references = applications.len() + other_reference_count;
    Ok(CredentialUsage {
        applications,
        other_reference_count,
        total_references,
    })
}

/// Append an owner/maintainer security event inside the caller's transaction.
/// It records only identifiers and the route: never credential material or
/// request bodies.
pub(crate) async fn workspace_security_event_tx(
    tx: &mut sqlx::Transaction<'_, Any>,
    workspace: WorkspaceId,
    subject: &str,
    issuer: &str,
    action: &str,
    route: &str,
) -> Result<(), DomainError> {
    sqlx::query(
        "INSERT INTO admin_auth_events(id,issuer,subject,action,outcome,method,route,request_id,occurred_at,workspace_id)
         VALUES($1,$2,$3,$4,'success','POST',$5,$6,$7,$8)",
    )
    .bind(uuid::Uuid::now_v7().to_string())
    .bind(issuer)
    .bind(subject)
    .bind(action)
    .bind(route)
    .bind(uuid::Uuid::now_v7().to_string())
    .bind(time::OffsetDateTime::now_utc().unix_timestamp())
    .bind(workspace.to_string())
    .execute(&mut **tx)
    .await
    .map_err(db_err)?;
    Ok(())
}

async fn count_references(
    tx: &mut sqlx::Transaction<'_, Any>,
    workspace_id: WorkspaceId,
    id: CredentialId,
) -> Result<usize, DomainError> {
    Ok(credential_usage_tx(tx, workspace_id, id)
        .await?
        .total_references)
}

fn db_err(e: sqlx::Error) -> DomainError {
    tracing::error!(error = %e, "database error");
    DomainError::internal()
}

pub(crate) fn row_to_capability(r: sqlx::any::AnyRow) -> Result<Capability, DomainError> {
    let invalid = || DomainError::capability_denied("invalid persisted capability");
    let text = |index| r.try_get::<String, _>(index).map_err(|_| invalid());
    let timestamp = |value: &str| {
        OffsetDateTime::parse(value, &time::format_description::well_known::Rfc3339)
            .map_err(|_| invalid())
    };
    let tool_patterns: Vec<String> = serde_json::from_str(&text(3)?).map_err(|_| invalid())?;
    let resource_constraints: BTreeMap<String, Vec<String>> =
        serde_json::from_str(&text(4)?).map_err(|_| invalid())?;
    let approval_required: Vec<String> = serde_json::from_str(&text(6)?).map_err(|_| invalid())?;
    let rate_limit_per_minute = r
        .try_get::<Option<i64>, _>(5)
        .map_err(|_| invalid())?
        .map(|value| {
            u32::try_from(value)
                .ok()
                .filter(|value| *value > 0)
                .ok_or_else(invalid)
        })
        .transpose()?;
    Ok(Capability {
        id: text(0)?.parse().map_err(|_| invalid())?,
        workspace_id: text(1)?.parse().map_err(|_| invalid())?,
        agent_id: r
            .try_get::<Option<String>, _>(2)
            .map_err(|_| invalid())?
            .map(|value| value.parse().map_err(|_| invalid()))
            .transpose()?,
        tool_patterns,
        resource_constraints,
        rate_limit_per_minute,
        approval_required,
        expires_at: timestamp(&text(7)?)?,
        created_at: timestamp(&text(8)?)?,
        revoked_at: r
            .try_get::<Option<String>, _>(9)
            .map_err(|_| invalid())?
            .map(|value| timestamp(&value))
            .transpose()?,
    })
}

pub(crate) fn row_to_ssh_target(r: sqlx::any::AnyRow) -> Result<SshTarget, DomainError> {
    Ok(SshTarget {
        id: parse_id(&r.get::<String, _>(0)),
        workspace_id: parse_id(&r.get::<String, _>(1)),
        name: r.get(2),
        host: r.get(3),
        port: r.get::<i64, _>(4) as u16,
        user: r.get(5),
        credential_ref: r.get(6),
        image_repo_allowlist: serde_json::from_str(&r.get::<String, _>(7)).unwrap_or_default(),
        created_at: parse_time(&r.get::<String, _>(8)),
        host_key_sha256: r.get(9),
        connection_route: serde_json::from_str(&r.get::<String, _>(10))
            .map_err(|_| DomainError::validation("stored SSH connection route is invalid"))?,
        authentication: r.get::<String, _>(11).parse()?,
        description: r.try_get::<Option<String>, _>(12).unwrap_or_default(),
    })
}

fn row_to_acr_credential(r: sqlx::any::AnyRow) -> Result<AcrCredential, DomainError> {
    Ok(AcrCredential {
        id: parse_id(&r.get::<String, _>(0)),
        workspace_id: parse_id(&r.get::<String, _>(1)),
        name: r.get(2),
        registry: r.get(3),
        credential_ref: r.get(4),
        created_at: parse_time(&r.get::<String, _>(5)),
    })
}

fn row_to_redis_target(r: sqlx::any::AnyRow) -> Result<RedisTarget, DomainError> {
    Ok(RedisTarget {
        id: parse_id(&r.get::<String, _>(0)),
        workspace_id: parse_id(&r.get::<String, _>(1)),
        name: r.get(2),
        connection: serde_json::from_str(&r.get::<String, _>(3))
            .map_err(|_| DomainError::validation("stored Redis connection is invalid"))?,
        credential_ref: r.get(4),
        created_at: parse_time(&r.get::<String, _>(5)),
    })
}

fn row_to_mysql_target(r: sqlx::any::AnyRow) -> Result<MysqlTarget, DomainError> {
    Ok(MysqlTarget {
        id: parse_id(&r.get::<String, _>(0)),
        workspace_id: parse_id(&r.get::<String, _>(1)),
        name: r.get(2),
        connection: serde_json::from_str(&r.get::<String, _>(3))
            .map_err(|_| DomainError::validation("stored MySQL connection is invalid"))?,
        credential_ref: r.get(4),
        created_at: parse_time(&r.get::<String, _>(5)),
    })
}

fn row_to_proxy_rule(r: sqlx::any::AnyRow) -> Result<ProxyRule, DomainError> {
    Ok(ProxyRule {
        id: parse_id(&r.get::<String, _>(0)),
        workspace_id: parse_id(&r.get::<String, _>(1)),
        slug: r.get(2),
        upstream_base_url: r.get(3),
        allowed_methods: serde_json::from_str(&r.get::<String, _>(4)).unwrap_or_default(),
        allowed_path_prefix: r.get(5),
        allowed_headers: serde_json::from_str(&r.get::<String, _>(6)).unwrap_or_default(),
        credential_ref: r.get(7),
        injection_mode: InjectionMode::parse(&r.get::<String, _>(8))
            .unwrap_or(InjectionMode::Bearer),
        injection_name: r.get(9),
        timeout_ms: r.get::<i64, _>(10) as u32,
        max_response_bytes: r.get::<i64, _>(11) as u32,
        created_at: parse_time(&r.get::<String, _>(12)),
    })
}

fn row_to_contract(r: sqlx::any::AnyRow) -> Result<ToolContract, DomainError> {
    Ok(ToolContract {
        id: parse_id(&r.get::<String, _>(0)),
        name: r.get(1),
        pack: r.get(2),
        contract_version: r.get::<i64, _>(3) as u32,
        title: r.get(4),
        description: r.get(5),
        input_schema: serde_json::from_str(&r.get::<String, _>(6))
            .unwrap_or(serde_json::json!({"type": "object"})),
        output_schema: serde_json::from_str(&r.get::<String, _>(7))
            .unwrap_or(serde_json::json!({"type": "object"})),
        risk: match r.get::<String, _>(8).as_str() {
            "write" => Risk::Write,
            "destructive" => Risk::Destructive,
            _ => Risk::Read,
        },
        side_effect: match r.get::<String, _>(9).as_str() {
            "external" => SideEffect::External,
            _ => SideEffect::None,
        },
        idempotency: match r.get::<String, _>(10).as_str() {
            "idempotency_key_required" => Idempotency::IdempotencyKeyRequired,
            "not_idempotent" => Idempotency::NotIdempotent,
            _ => Idempotency::NaturallyIdempotent,
        },
        timeout_ms: r.get::<i64, _>(11) as u32,
        max_output_bytes: r.get::<i64, _>(12) as u32,
        resource_binding: r.get(13),
        connector_ref: r.get(14),
        output_profile: r.get(15),
        status: ContractStatus::parse(&r.get::<String, _>(16)).unwrap_or(ContractStatus::Draft),
        published_at: parse_time(&r.get::<String, _>(17)),
        implementation: r
            .get::<Option<String>, _>(18)
            .map(|value| serde_json::from_str::<ImplementationProvenance>(&value))
            .transpose()
            .map_err(|_| DomainError::internal())?,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    async fn test_store() -> DatabaseStore {
        let pool = crate::connect_and_migrate("sqlite::memory:").await.unwrap();
        DatabaseStore::new(pool)
    }

    async fn seed_workspace_agent(store: &DatabaseStore) -> (Workspace, Agent) {
        let ws = Workspace {
            id: WorkspaceId::new(),
            slug: "ws-test".into(),
            display_name: "Test".into(),
            created_at: OffsetDateTime::now_utc(),
        };
        store.create_workspace(&ws).await.unwrap();
        let agent = Agent {
            id: AgentId::new(),
            workspace_id: ws.id,
            name: "Kimi".into(),
            created_at: OffsetDateTime::now_utc(),
        };
        store.create_agent(&agent).await.unwrap();
        (ws, agent)
    }

    #[tokio::test]
    async fn client_key_roundtrip_hides_plaintext() {
        let store = test_store().await;
        let (ws, agent) = seed_workspace_agent(&store).await;
        let raw_key = "vkw-test-secret-key";
        let key = ClientKey {
            id: ClientKeyId::new(),
            workspace_id: ws.id,
            agent_id: Some(agent.id),
            label: "dev key".into(),
            key_hash: veilway_domain::hash_token(raw_key),
            created_at: OffsetDateTime::now_utc(),
            revoked_at: None,
            last_used_at: None,
            session_policy: Some(ClientKeySessionPolicy {
                audience: "https://veilway.example.com".into(),
                scopes: vec![SessionScope::McpAccess],
                max_session_ttl_minutes: 30,
            }),
            dpop_jkt: Some("CiSBz8ElOGCeQEKjOp6W_O_ldnUEF8b7DfKPIxvOa-o".into()),
        };
        store.create_client_key(&key).await.unwrap();

        let found = store
            .find_client_key_by_hash(&veilway_domain::hash_token(raw_key))
            .await
            .unwrap()
            .expect("key should resolve");
        assert_eq!(found.label, "dev key");
        assert!(
            store
                .find_client_key_by_hash("nope")
                .await
                .unwrap()
                .is_none()
        );
    }

    #[tokio::test]
    async fn session_lifecycle_validate_and_revoke() {
        let store = test_store().await;
        let (ws, agent) = seed_workspace_agent(&store).await;

        let session = AgentSession {
            id: SessionId::new(),
            agent_id: agent.id,
            workspace_id: ws.id,
            run_id: Some("run-1".into()),
            token_hash: veilway_domain::hash_token("session-token-1"),
            audience: "https://veilway.example.com".into(),
            scopes: vec![SessionScope::McpAccess],
            status: SessionStatus::Active,
            expires_at: OffsetDateTime::now_utc() + time::Duration::minutes(30),
            created_at: OffsetDateTime::now_utc(),
            revoked_at: None,
        };
        store.create_session(&session).await.unwrap();

        let p = store
            .validate_session_token(
                &veilway_domain::hash_token("session-token-1"),
                &SessionRequirement {
                    expected_audience: "https://veilway.example.com",
                    required_scope: SessionScope::McpAccess,
                },
            )
            .await
            .unwrap()
            .expect("session resolves");
        assert_eq!(p.principal.workspace_id, ws.id);

        store.revoke_session(session.id).await.unwrap();
        let err = store
            .validate_session_token(
                &veilway_domain::hash_token("session-token-1"),
                &SessionRequirement {
                    expected_audience: "https://veilway.example.com",
                    required_scope: SessionScope::McpAccess,
                },
            )
            .await;
        assert!(matches!(err, Err(e) if e.code == ErrorCode::SessionRevoked));
    }

    #[tokio::test]
    async fn expired_session_rejected() {
        let store = test_store().await;
        let (ws, agent) = seed_workspace_agent(&store).await;
        let session = AgentSession {
            id: SessionId::new(),
            agent_id: agent.id,
            workspace_id: ws.id,
            run_id: None,
            token_hash: veilway_domain::hash_token("short-lived"),
            audience: "https://veilway.example.com".into(),
            scopes: vec![SessionScope::McpAccess],
            status: SessionStatus::Expired,
            expires_at: OffsetDateTime::now_utc() - time::Duration::minutes(1),
            created_at: OffsetDateTime::now_utc() - time::Duration::minutes(15),
            revoked_at: None,
        };
        store.create_session(&session).await.unwrap();
        let err = store
            .validate_session_token(
                &veilway_domain::hash_token("short-lived"),
                &SessionRequirement {
                    expected_audience: "https://veilway.example.com",
                    required_scope: SessionScope::McpAccess,
                },
            )
            .await;
        assert!(matches!(err, Err(e) if e.code == ErrorCode::SessionExpired));
    }

    #[tokio::test]
    async fn capability_roundtrip() {
        let store = test_store().await;
        let (ws, _agent) = seed_workspace_agent(&store).await;
        let mut constraints = BTreeMap::new();
        constraints.insert("customer_id".to_string(), vec!["cust_001".to_string()]);
        let cap = Capability {
            revoked_at: None,
            id: CapabilityId::new(),
            workspace_id: ws.id,
            agent_id: None,
            tool_patterns: vec!["customer.summary.read".into()],
            resource_constraints: constraints,
            rate_limit_per_minute: Some(60),
            approval_required: vec![],
            expires_at: OffsetDateTime::now_utc() + time::Duration::hours(1),
            created_at: OffsetDateTime::now_utc(),
        };
        store.create_capability(&cap).await.unwrap();
        let caps = store.list_capabilities(ws.id).await.unwrap();
        assert_eq!(caps.len(), 1);
        assert_eq!(
            caps[0].resource_constraints["customer_id"],
            vec!["cust_001".to_string()]
        );
    }

    #[tokio::test]
    async fn audit_roundtrip() {
        let store = test_store().await;
        let (ws, agent) = seed_workspace_agent(&store).await;
        let ev = AuditEvent {
            context: None,
            id: InvocationId::new(),
            workspace_id: ws.id,
            agent_id: agent.id,
            session_id: SessionId::new(),
            run_id: None,
            mcp_request_id: Some("mcp-1".into()),
            tool_name: "customer.summary.read".into(),
            contract_version: Some(1),
            capability_id: None,
            normalized_input_hash: "abc".into(),
            decision_allow: true,
            status: AuditStatus::Success,
            error_code: None,
            latency_ms: 12,
            bytes_in: 10,
            bytes_out: 100,
            connector_ref: Some("mock-customer-api".into()),
            implementation: Some(ImplementationProvenance {
                kind: "plugin".into(),
                id: "com.example.crm".into(),
                version: "1.0.0".into(),
                artifact_digest: Some("sha256:abc".into()),
                signer_key_id: Some("test-key".into()),
            }),
            occurred_at: OffsetDateTime::now_utc(),
        };
        store.record_audit(&ev).await.unwrap();
        let events = store.list_audit_events(ws.id, 10).await.unwrap();
        assert_eq!(events.len(), 1);
        assert_eq!(events[0].tool_name, "customer.summary.read");
        assert_eq!(
            events[0]
                .implementation
                .as_ref()
                .unwrap()
                .artifact_digest
                .as_deref(),
            Some("sha256:abc")
        );
        assert_eq!(
            events[0]
                .implementation
                .as_ref()
                .unwrap()
                .signer_key_id
                .as_deref(),
            Some("test-key")
        );
    }

    #[tokio::test]
    async fn tool_contract_implementation_roundtrip() {
        let store = test_store().await;
        let contract = ToolContract {
            id: ToolContractId::new(),
            name: "crm.customer.read".into(),
            pack: "plugin:com.example.crm".into(),
            contract_version: 1,
            title: "Read customer".into(),
            description: "Read one customer".into(),
            input_schema: serde_json::json!({"type": "object"}),
            output_schema: serde_json::json!({"type": "object"}),
            risk: Risk::Read,
            side_effect: SideEffect::None,
            idempotency: Idempotency::NaturallyIdempotent,
            timeout_ms: 1_000,
            max_output_bytes: 4_096,
            resource_binding: None,
            connector_ref: "plugin:com.example.crm:crm-api".into(),
            output_profile: None,
            implementation: Some(ImplementationProvenance {
                kind: "plugin".into(),
                id: "com.example.crm".into(),
                version: "1.0.0".into(),
                artifact_digest: Some("sha256:def".into()),
                signer_key_id: Some("test-key".into()),
            }),
            status: ContractStatus::Active,
            published_at: OffsetDateTime::now_utc(),
        };
        store.upsert_tool_contract(&contract).await.unwrap();
        let loaded = store
            .get_tool_contract(&contract.name)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(loaded.implementation, contract.implementation);
    }
}
