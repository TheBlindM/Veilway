//! The `DatabaseStore`: one deep module implementing every repository trait.

use crate::credential_encryption::{MasterKey, decrypt_credential, encrypt_credential};
use async_trait::async_trait;
use sqlx::{Any, Pool, Row};
use std::collections::BTreeMap;
use time::OffsetDateTime;
use veilway_domain::validate_dpop_jkt;
use veilway_domain::{
    AcrCredential, Agent, AgentSession, AuditEvent, AuditStatus, Capability, ClientKey,
    ClientKeySessionPolicy, ContractStatus, Credential, CredentialData, CredentialId,
    CredentialKind, CredentialSummary, DomainError, ErrorCode, Idempotency,
    ImplementationProvenance, InjectionMode, MysqlTarget, Principal, ProxyRule, RedisTarget, Risk,
    SessionIssueRequest, SessionIssuerPolicy, SessionRequirement, SessionScope, SessionStatus,
    SideEffect, SshTarget, ToolContract, ValidatedSession, Workspace, ids::*,
    validate_session_audience, validate_session_scopes,
};
use veilway_plugin::{
    PluginBinding, PluginLifecycle, PluginManifest, PluginRevision, PluginSecurity, PluginSnapshot,
    PluginStateStore,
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

/// Allocate under the installation row lock, independent of wall-clock time.
async fn next_revision_sequence(
    tx: &mut sqlx::Transaction<'_, Any>,
    plugin_id: &str,
) -> Result<i64, DomainError> {
    sqlx::query_scalar(
        "SELECT COALESCE(MAX(activation_sequence), 0) + 1 FROM plugin_revisions WHERE plugin_id = $1",
    )
    .bind(plugin_id)
    .fetch_one(&mut **tx)
    .await
    .map_err(db_err)
}

#[derive(Clone)]
pub struct DatabaseStore {
    pub(crate) pool: Pool<Any>,
    pub(crate) master_key: Option<MasterKey>,
}

impl DatabaseStore {
    pub fn new(pool: Pool<Any>) -> Self {
        // Metadata-only stores do not invent or silently replace an encryption key.
        Self {
            pool,
            master_key: None,
        }
    }

    pub fn with_master_key(pool: Pool<Any>, master_key: MasterKey) -> Self {
        Self {
            pool,
            master_key: Some(master_key),
        }
    }

    fn master_key(&self) -> Result<&MasterKey, DomainError> {
        self.master_key
            .as_ref()
            .ok_or_else(|| DomainError::validation("credential master key is not configured"))
    }

    /// Cheap liveness probe for `/readyz`.
    pub async fn ping(&self) -> bool {
        sqlx::query("SELECT 1").fetch_one(&self.pool).await.is_ok()
    }

    /// Serialize changes to one plugin before reading its current revision.
    /// PostgreSQL's default READ COMMITTED isolation does not serialize an
    /// initial SELECT: concurrent upgrades could otherwise leave two active
    /// revisions and lose the immediate rollback predecessor. A no-op UPDATE
    /// takes the row's write lock and works on both supported databases.
    async fn begin_plugin_change(
        &self,
        plugin_id: &str,
    ) -> Result<sqlx::Transaction<'_, Any>, DomainError> {
        let mut tx = self.pool.begin().await.map_err(db_err)?;
        let updated = sqlx::query(
            "UPDATE plugin_installations SET updated_at = updated_at WHERE plugin_id = $1",
        )
        .bind(plugin_id)
        .execute(&mut *tx)
        .await
        .map_err(db_err)?;
        if updated.rows_affected() == 0 {
            return Err(DomainError::not_found("plugin not found"));
        }
        Ok(tx)
    }

    // ------------------------------------------------------------------
    // Workspaces & agents
    // ------------------------------------------------------------------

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
    /// Application counts match `list_applications` (SSH, MySQL and Redis
    /// connectors). Activity is the newest audit event, so it never exposes
    /// execution content.
    pub async fn workspace_stats(
        &self,
    ) -> Result<BTreeMap<WorkspaceId, WorkspaceStats>, DomainError> {
        let rows = sqlx::query(
            "SELECT w.id,
                    (SELECT COUNT(*) FROM workspace_members m
                      WHERE m.workspace_id = w.id AND m.active = 1),
                    (SELECT COUNT(*) FROM ssh_targets s WHERE s.workspace_id = w.id)
                  + (SELECT COUNT(*) FROM mysql_targets y WHERE y.workspace_id = w.id)
                  + (SELECT COUNT(*) FROM redis_targets r WHERE r.workspace_id = w.id),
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
    /// both PostgreSQL READ COMMITTED and SQLite. Never lock only in memory:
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
        if let Some(user) = creator
            && crate::workspace_members::member_role_tx(&mut tx, t.workspace_id, user).await?
                == veilway_domain::WorkspaceRole::Editor
        {
            let mut references = vec![t.credential_ref.as_str()];
            if let Some(proxy) = &t.connection_route.proxy
                && let Some(reference) = &proxy.credential_ref
            {
                references.push(reference);
            }
            references.extend(
                t.connection_route
                    .jump_hosts
                    .iter()
                    .map(|jump| jump.credential_ref.as_str()),
            );
            for reference in references {
                let credential = reference
                    .strip_prefix("cred_")
                    .and_then(|id| id.parse::<CredentialId>().ok())
                    .ok_or_else(|| {
                        DomainError::capability_denied("Only your sealed credentials may be used")
                    })?;
                let owner: Option<String> = sqlx::query_scalar(
                    "SELECT material_owner_id FROM credentials WHERE workspace_id=$1 AND id=$2",
                )
                .bind(t.workspace_id.to_string())
                .bind(credential.to_string())
                .fetch_optional(&mut *tx)
                .await
                .map_err(db_err)?
                .flatten();
                if owner != Some(user.to_string()) {
                    return Err(DomainError::capability_denied(
                        "Only your sealed credentials may be used",
                    ));
                }
            }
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
        // An editor patch changes only metadata. Preserve connection material from the
        // locked row, even if the owner changed it after HTTP admission.
        let metadata_target;
        let target = if let Some(user) = user {
            let role =
                crate::workspace_members::member_role_tx(&mut *tx, workspace_id, user).await?;
            if role == veilway_domain::WorkspaceRole::Viewer {
                return Err(DomainError::capability_denied(
                    "Editing permission is required",
                ));
            }
            if role == veilway_domain::WorkspaceRole::Editor {
                metadata_target = SshTarget {
                    name: target.name.clone(),
                    description: target.description.clone(),
                    ..old.clone()
                };
                &metadata_target
            } else {
                target
            }
        } else {
            target
        };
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
            "DELETE FROM member_application_grants WHERE workspace_id = $1 AND application_id = $2",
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
            "DELETE FROM member_application_grants WHERE workspace_id = $1 AND application_id = $2",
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
        sqlx::query(
            "INSERT INTO audit_events (id, workspace_id, agent_id, session_id, run_id, mcp_request_id,
                                       tool_name, contract_version, capability_id, normalized_input_hash,
                                       decision_allow, status, error_code, latency_ms, bytes_in, bytes_out,
                                       connector_ref, occurred_at, implementation_json,context_json,snapshot_user_id,snapshot_application_id,snapshot_client_type)
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16, $17, $18, $19,$20,$21,$22,$23)",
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
        .execute(&self.pool)
        .await
        .map_err(db_err)?;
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
        if !(1..=200).contains(&filter.limit)
            || filter.offset > 100_000
            || filter
                .client_type
                .as_ref()
                .is_some_and(|v| v.len() > 64 || v.chars().any(char::is_control))
        {
            return Err(DomainError::validation("Invalid audit filter"));
        }
        let rows = sqlx::query(
            "SELECT id, workspace_id, agent_id, session_id, run_id, mcp_request_id, tool_name,
                    contract_version, capability_id, normalized_input_hash, decision_allow, status,
                    error_code, latency_ms, bytes_in, bytes_out, connector_ref, occurred_at,
                    implementation_json,context_json
             FROM audit_events WHERE workspace_id=$1 AND (CAST($2 AS TEXT) IS NULL OR status=$2) AND (CAST($3 AS TEXT) IS NULL OR snapshot_user_id=$3) AND (CAST($4 AS TEXT) IS NULL OR snapshot_application_id=$4) AND (CAST($5 AS TEXT) IS NULL OR snapshot_client_type=$5) AND (CAST($6 AS TEXT) IS NULL OR occurred_at>=$6) ORDER BY occurred_at DESC,id DESC LIMIT $7 OFFSET $8",
        )
        .bind(workspace_id.to_string())
        .bind(filter.status.as_ref().map(|status|status.as_str()))
        .bind(filter.user_id.map(|id|id.to_string()))
        .bind(filter.application_id.map(|id|id.to_string()))
        .bind(&filter.client_type)
        .bind(filter.since.map(|time|fmt_time(&time)))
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

    /// Check the configured key against an existing record before accepting writes.
    pub async fn verify_credential_key(&self) -> Result<(), DomainError> {
        let row = sqlx::query("SELECT encrypted_payload, nonce FROM credentials LIMIT 1")
            .fetch_optional(&self.pool)
            .await
            .map_err(credential_db_err)?;
        if let Some(row) = row {
            use base64::Engine;
            let payload: String = row.try_get(0).map_err(db_err)?;
            let nonce: String = row.try_get(1).map_err(db_err)?;
            let ciphertext = base64::engine::general_purpose::STANDARD
                .decode(payload)
                .map_err(|_| DomainError::internal())?;
            let nonce = base64::engine::general_purpose::STANDARD
                .decode(nonce)
                .map_err(|_| DomainError::internal())?;
            decrypt_credential(self.master_key()?, &ciphertext, &nonce).map_err(|_| {
                DomainError::validation(
                    "credential master key does not decrypt existing credentials",
                )
            })?;
        }
        Ok(())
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

        let (ciphertext, nonce) = encrypt_credential(self.master_key()?, data)?;
        use base64::Engine;
        let payload_b64 = base64::engine::general_purpose::STANDARD.encode(&ciphertext);
        let nonce_b64 = base64::engine::general_purpose::STANDARD.encode(&nonce);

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
            "INSERT INTO credentials (id, workspace_id, name, kind, encrypted_payload, nonce, description, created_by, created_at, updated_at,material_owner_id)
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10,$11)",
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
        .bind(material_owner)
        .execute(&self.pool)
        .await
        .map_err(credential_db_err)?;

        Ok(())
    }

    pub async fn list_credentials(
        &self,
        workspace_id: WorkspaceId,
    ) -> Result<Vec<CredentialSummary>, DomainError> {
        let rows = sqlx::query(
            "SELECT id, workspace_id, name, kind, description, created_by, created_at, updated_at,material_owner_id
             FROM credentials
             WHERE workspace_id = $1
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
            let ref_count = self
                .count_credential_references(workspace_id, cred_id)
                .await?;

            let kind_str: String = r.try_get(3).map_err(db_err)?;
            let kind = parse_credential_kind(&kind_str)?;
            let created_by: String = r.try_get(5).map_err(db_err)?;

            summaries.push(CredentialSummary {
                material_owner_id: r
                    .try_get::<Option<String>, _>(8)
                    .map_err(db_err)?
                    .map(|id| id.parse().map_err(|_| DomainError::internal()))
                    .transpose()?,
                id: cred_id,
                workspace_id,
                name: r.try_get(2).map_err(db_err)?,
                kind,
                description: r.try_get(4).map_err(db_err)?,
                referenced_count: ref_count,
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
            "SELECT id, workspace_id, name, kind, description, created_by, created_at, updated_at,material_owner_id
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

        let ref_count = self.count_credential_references(workspace_id, id).await?;
        let kind_str: String = r.try_get(3).map_err(db_err)?;
        let kind = parse_credential_kind(&kind_str)?;
        let created_by: String = r.try_get(5).map_err(db_err)?;

        Ok(Some(CredentialSummary {
            material_owner_id: r
                .try_get::<Option<String>, _>(8)
                .map_err(db_err)?
                .map(|id| id.parse().map_err(|_| DomainError::internal()))
                .transpose()?,
            id,
            workspace_id,
            name: r.try_get(2).map_err(db_err)?,
            kind,
            description: r.try_get(4).map_err(db_err)?,
            referenced_count: ref_count,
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
            "SELECT id, workspace_id, name, kind, encrypted_payload, nonce, description, created_by, created_at, updated_at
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

        use base64::Engine;
        let ciphertext = base64::engine::general_purpose::STANDARD
            .decode(&payload_b64)
            .map_err(|_| DomainError::internal())?;
        let nonce = base64::engine::general_purpose::STANDARD
            .decode(&nonce_b64)
            .map_err(|_| DomainError::internal())?;

        let data = decrypt_credential(self.master_key()?, &ciphertext, &nonce)?;

        let cred = Credential {
            id,
            workspace_id,
            name: r.try_get(2).map_err(db_err)?,
            kind,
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
        if let Some(user) = material_owner {
            let role =
                crate::workspace_members::member_role_tx(&mut tx, cred.workspace_id, user).await?;
            if role == veilway_domain::WorkspaceRole::Viewer {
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
            let (ciphertext, nonce) = encrypt_credential(self.master_key()?, data)?;
            use base64::Engine;
            let payload_b64 = base64::engine::general_purpose::STANDARD.encode(&ciphertext);
            let nonce_b64 = base64::engine::general_purpose::STANDARD.encode(&nonce);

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
        if let Some(user) = user {
            let role =
                crate::workspace_members::member_role_tx(&mut tx, workspace_id, user).await?;
            if role == veilway_domain::WorkspaceRole::Viewer {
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
        let ref_count = count_references(&mut tx, workspace_id, id).await?;
        if ref_count > 0 {
            return Err(DomainError::conflict(format!(
                "cannot delete credential: in use by {ref_count} application(s)"
            )));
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
        tx.commit().await.map_err(db_err)?;
        Ok(())
    }

    async fn count_credential_references(
        &self,
        workspace_id: WorkspaceId,
        id: CredentialId,
    ) -> Result<usize, DomainError> {
        let mut tx = self.pool.begin().await.map_err(db_err)?;
        count_references(&mut tx, workspace_id, id).await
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
            "SELECT id, workspace_id, name, kind, encrypted_payload, nonce, description, created_by, created_at, updated_at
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

        let payload_b64: String = r.try_get(4).map_err(db_err)?;
        let nonce_b64: String = r.try_get(5).map_err(db_err)?;

        use base64::Engine;
        let ciphertext = base64::engine::general_purpose::STANDARD
            .decode(&payload_b64)
            .map_err(|_| DomainError::internal())?;
        let nonce = base64::engine::general_purpose::STANDARD
            .decode(&nonce_b64)
            .map_err(|_| DomainError::internal())?;

        let data = decrypt_credential(self.master_key()?, &ciphertext, &nonce)?;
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
    async fn record_execution(
        &self,
        event: AuditEvent,
        input: &serde_json::Value,
        output: Option<&serde_json::Value>,
    ) -> Result<(), DomainError> {
        self.record_execution_log(&event, input, output).await
    }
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
        Ok(self
            .list_tool_contracts()
            .await?
            .into_iter()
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
                "SSH application requires a connection check or administrator review",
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

/// Durable plugin lifecycle and workspace-binding storage. Runtime handles
/// remain inside PluginHost and are never persisted.
#[async_trait]
impl PluginStateStore for DatabaseStore {
    async fn insert_plugin(
        &self,
        manifest: &PluginManifest,
        lifecycle: PluginLifecycle,
        security: &PluginSecurity,
    ) -> Result<(), DomainError> {
        let now = fmt_time(&OffsetDateTime::now_utc());
        let manifest_json = serde_json::to_string(manifest).map_err(|_| DomainError::internal())?;
        let security_json = serde_json::to_string(security).map_err(|_| DomainError::internal())?;
        let mut tx = self.pool.begin().await.map_err(db_err)?;
        sqlx::query(
            "INSERT INTO plugin_installations
             (plugin_id, manifest_json, lifecycle, security_json, installed_at, updated_at)
             VALUES ($1, $2, $3, $4, $5, $6)",
        )
        .bind(&manifest.id)
        .bind(&manifest_json)
        .bind(lifecycle.as_str())
        .bind(&security_json)
        .bind(&now)
        .bind(&now)
        .execute(&mut *tx)
        .await
        .map_err(db_err)?;
        if let Ok(provenance) = security.verified_provenance() {
            sqlx::query(
                "INSERT INTO plugin_revisions
                 (plugin_id, artifact_digest, version, manifest_json, security_json, state, activated_at, activation_sequence)
                 VALUES ($1, $2, $3, $4, $5, 'active', $6, 1)",
            )
            .bind(&manifest.id)
            .bind(&provenance.artifact_digest)
            .bind(&manifest.version)
            .bind(&manifest_json)
            .bind(&security_json)
            .bind(&now)
            .execute(&mut *tx)
            .await
            .map_err(db_err)?;
        }
        tx.commit().await.map_err(db_err)?;
        Ok(())
    }

    async fn update_plugin_lifecycle(
        &self,
        plugin_id: &str,
        lifecycle: PluginLifecycle,
    ) -> Result<(), DomainError> {
        let result = sqlx::query(
            "UPDATE plugin_installations SET lifecycle = $1, updated_at = $2 WHERE plugin_id = $3",
        )
        .bind(lifecycle.as_str())
        .bind(fmt_time(&OffsetDateTime::now_utc()))
        .bind(plugin_id)
        .execute(&self.pool)
        .await
        .map_err(db_err)?;
        if result.rows_affected() == 0 {
            return Err(DomainError::not_found("plugin not found"));
        }
        Ok(())
    }

    async fn update_plugin_security(
        &self,
        plugin_id: &str,
        security: &PluginSecurity,
    ) -> Result<(), DomainError> {
        let security_json = serde_json::to_string(security).map_err(|_| DomainError::internal())?;
        let mut tx = self.pool.begin().await.map_err(db_err)?;
        let result = sqlx::query(
            "UPDATE plugin_installations SET security_json = $1, updated_at = $2 WHERE plugin_id = $3",
        )
        .bind(&security_json)
        .bind(fmt_time(&OffsetDateTime::now_utc()))
        .bind(plugin_id)
        .execute(&mut *tx)
        .await
        .map_err(db_err)?;
        if result.rows_affected() == 0 {
            return Err(DomainError::not_found("plugin not found"));
        }
        if let Ok(provenance) = security.verified_provenance() {
            let sequence = next_revision_sequence(&mut tx, plugin_id).await?;
            sqlx::query("UPDATE plugin_revisions SET state = 'previous' WHERE plugin_id = $1")
                .bind(plugin_id)
                .execute(&mut *tx)
                .await
                .map_err(db_err)?;
            let manifest_json: String = sqlx::query_scalar(
                "SELECT manifest_json FROM plugin_installations WHERE plugin_id = $1",
            )
            .bind(plugin_id)
            .fetch_one(&mut *tx)
            .await
            .map_err(db_err)?;
            let manifest: PluginManifest =
                serde_json::from_str(&manifest_json).map_err(|_| DomainError::internal())?;
            sqlx::query(
                "INSERT INTO plugin_revisions
                 (plugin_id, artifact_digest, version, manifest_json, security_json, state, activated_at, activation_sequence)
                 VALUES ($1, $2, $3, $4, $5, 'active', $6, $7)
                 ON CONFLICT(plugin_id, artifact_digest) DO UPDATE SET
                   version = excluded.version,
                   manifest_json = excluded.manifest_json,
                   security_json = excluded.security_json,
                   state = 'active',
                   activated_at = excluded.activated_at,
                   activation_sequence = excluded.activation_sequence",
            )
            .bind(plugin_id)
            .bind(&provenance.artifact_digest)
            .bind(&manifest.version)
            .bind(&manifest_json)
            .bind(&security_json)
            .bind(fmt_time(&OffsetDateTime::now_utc()))
            .bind(sequence)
            .execute(&mut *tx)
            .await
            .map_err(db_err)?;
        }
        tx.commit().await.map_err(db_err)?;
        Ok(())
    }

    async fn upsert_plugin_binding(
        &self,
        plugin_id: &str,
        binding: &PluginBinding,
    ) -> Result<(), DomainError> {
        let now = fmt_time(&OffsetDateTime::now_utc());
        let mut tx = self.begin_credential_change(binding.workspace_id).await?;
        validate_local_references(
            &mut tx,
            binding.workspace_id,
            &serde_json::to_value(binding).map_err(|_| DomainError::internal())?,
        )
        .await?;
        sqlx::query(
            "INSERT INTO workspace_plugin_bindings
             (plugin_id, workspace_id, packs, credential_refs, connections, created_at, updated_at)
             VALUES ($1, $2, $3, $4, $5, $6, $7)
             ON CONFLICT(plugin_id, workspace_id) DO UPDATE SET
                packs = excluded.packs,
                credential_refs = excluded.credential_refs,
                connections = excluded.connections,
                updated_at = excluded.updated_at",
        )
        .bind(plugin_id)
        .bind(binding.workspace_id.to_string())
        .bind(serde_json::to_string(&binding.packs).map_err(|_| DomainError::internal())?)
        .bind(serde_json::to_string(&binding.credential_refs).map_err(|_| DomainError::internal())?)
        .bind(serde_json::to_string(&binding.connections).map_err(|_| DomainError::internal())?)
        .bind(&now)
        .bind(&now)
        .execute(&mut *tx)
        .await
        .map_err(db_err)?;
        tx.commit().await.map_err(db_err)?;
        Ok(())
    }

    async fn delete_plugin_binding(
        &self,
        plugin_id: &str,
        workspace_id: WorkspaceId,
    ) -> Result<(), DomainError> {
        sqlx::query(
            "DELETE FROM workspace_plugin_bindings WHERE plugin_id = $1 AND workspace_id = $2",
        )
        .bind(plugin_id)
        .bind(workspace_id.to_string())
        .execute(&self.pool)
        .await
        .map_err(db_err)?;
        Ok(())
    }

    async fn load_plugins(&self) -> Result<Vec<PluginSnapshot>, DomainError> {
        let plugin_rows = sqlx::query(
            "SELECT plugin_id, manifest_json, lifecycle, security_json
             FROM plugin_installations ORDER BY installed_at, plugin_id",
        )
        .fetch_all(&self.pool)
        .await
        .map_err(db_err)?;

        let mut snapshots = Vec::with_capacity(plugin_rows.len());
        for row in plugin_rows {
            let plugin_id: String = row.get(0);
            let manifest: PluginManifest = serde_json::from_str(&row.get::<String, _>(1))
                .map_err(|_| DomainError::internal())?;
            if manifest.id != plugin_id {
                tracing::error!(%plugin_id, "stored plugin manifest id mismatch");
                return Err(DomainError::internal());
            }
            let lifecycle = PluginLifecycle::parse(&row.get::<String, _>(2))
                .ok_or_else(DomainError::internal)?;
            let security: PluginSecurity = serde_json::from_str(&row.get::<String, _>(3))
                .map_err(|_| DomainError::internal())?;
            let binding_rows = sqlx::query(
                "SELECT workspace_id, packs, credential_refs, connections
                 FROM workspace_plugin_bindings WHERE plugin_id = $1 ORDER BY workspace_id",
            )
            .bind(&plugin_id)
            .fetch_all(&self.pool)
            .await
            .map_err(db_err)?;
            let mut bindings = Vec::with_capacity(binding_rows.len());
            for binding_row in binding_rows {
                bindings.push(PluginBinding {
                    workspace_id: parse_id(&binding_row.get::<String, _>(0)),
                    packs: serde_json::from_str(&binding_row.get::<String, _>(1))
                        .map_err(|_| DomainError::internal())?,
                    credential_refs: serde_json::from_str(&binding_row.get::<String, _>(2))
                        .map_err(|_| DomainError::internal())?,
                    connections: serde_json::from_str(&binding_row.get::<String, _>(3))
                        .map_err(|_| DomainError::internal())?,
                });
            }
            snapshots.push(PluginSnapshot {
                manifest,
                lifecycle,
                security,
                bindings,
            });
        }
        Ok(snapshots)
    }

    async fn upgrade_plugin(
        &self,
        plugin_id: &str,
        manifest: &PluginManifest,
        security: &PluginSecurity,
    ) -> Result<(), DomainError> {
        let provenance = security.verified_provenance()?;
        let manifest_json = serde_json::to_string(manifest).map_err(|_| DomainError::internal())?;
        let security_json = serde_json::to_string(security).map_err(|_| DomainError::internal())?;
        let mut tx = self.begin_plugin_change(plugin_id).await?;
        let sequence = next_revision_sequence(&mut tx, plugin_id).await?;
        // Timestamps remain descriptive; only the monotonic sequence decides
        // the immediate predecessor, including after repeated rollbacks.
        let now = fmt_time(&OffsetDateTime::now_utc());
        sqlx::query("UPDATE plugin_revisions SET state = 'previous' WHERE plugin_id = $1")
            .bind(plugin_id)
            .execute(&mut *tx)
            .await
            .map_err(db_err)?;
        sqlx::query(
            "INSERT INTO plugin_revisions
             (plugin_id, artifact_digest, version, manifest_json, security_json, state, activated_at, activation_sequence)
             VALUES ($1, $2, $3, $4, $5, 'active', $6, $7)
             ON CONFLICT(plugin_id, artifact_digest) DO UPDATE SET
               version = excluded.version,
               manifest_json = excluded.manifest_json,
               security_json = excluded.security_json,
               state = 'active',
               activated_at = excluded.activated_at,
               activation_sequence = excluded.activation_sequence",
        )
        .bind(plugin_id)
        .bind(&provenance.artifact_digest)
        .bind(&manifest.version)
        .bind(&manifest_json)
        .bind(&security_json)
        .bind(&now)
        .bind(sequence)
        .execute(&mut *tx)
        .await
        .map_err(db_err)?;
        sqlx::query(
            "UPDATE plugin_installations
             SET manifest_json = $1, security_json = $2, updated_at = $3
             WHERE plugin_id = $4",
        )
        .bind(&manifest_json)
        .bind(&security_json)
        .bind(&now)
        .bind(plugin_id)
        .execute(&mut *tx)
        .await
        .map_err(db_err)?;
        tx.commit().await.map_err(db_err)
    }

    async fn previous_plugin_revision(
        &self,
        plugin_id: &str,
    ) -> Result<Option<PluginRevision>, DomainError> {
        let row = sqlx::query(
            "SELECT manifest_json, security_json
             FROM plugin_revisions
             WHERE plugin_id = $1 AND state = 'previous'
             ORDER BY activation_sequence DESC
             LIMIT 1",
        )
        .bind(plugin_id)
        .fetch_optional(&self.pool)
        .await
        .map_err(db_err)?;
        row.map(|row| {
            Ok(PluginRevision {
                manifest: serde_json::from_str(&row.get::<String, _>(0))
                    .map_err(|_| DomainError::internal())?,
                security: serde_json::from_str(&row.get::<String, _>(1))
                    .map_err(|_| DomainError::internal())?,
            })
        })
        .transpose()
    }

    async fn rollback_plugin(&self, plugin_id: &str) -> Result<PluginRevision, DomainError> {
        let mut tx = self.begin_plugin_change(plugin_id).await?;
        let sequence = next_revision_sequence(&mut tx, plugin_id).await?;
        let now = fmt_time(&OffsetDateTime::now_utc());
        let current: (String, String) = sqlx::query_as(
            "SELECT manifest_json, security_json
             FROM plugin_installations WHERE plugin_id = $1",
        )
        .bind(plugin_id)
        .fetch_optional(&mut *tx)
        .await
        .map_err(db_err)?
        .ok_or_else(|| DomainError::not_found("plugin not found"))?;
        let previous: (String, String, String) = sqlx::query_as(
            "SELECT manifest_json, security_json, artifact_digest
             FROM plugin_revisions
             WHERE plugin_id = $1 AND state = 'previous'
             ORDER BY activation_sequence DESC LIMIT 1",
        )
        .bind(plugin_id)
        .fetch_optional(&mut *tx)
        .await
        .map_err(db_err)?
        .ok_or_else(|| DomainError::not_found("plugin has no previous revision"))?;
        let current_security: PluginSecurity =
            serde_json::from_str(&current.1).map_err(|_| DomainError::internal())?;
        let current_digest = current_security
            .verified_provenance()?
            .artifact_digest
            .clone();
        sqlx::query(
            "UPDATE plugin_revisions SET state = 'previous'
             WHERE plugin_id = $1 AND artifact_digest = $2",
        )
        .bind(plugin_id)
        .bind(current_digest)
        .execute(&mut *tx)
        .await
        .map_err(db_err)?;
        sqlx::query(
            "UPDATE plugin_revisions SET state = 'active', activated_at = $1, activation_sequence = $2
             WHERE plugin_id = $3 AND artifact_digest = $4",
        )
        .bind(&now)
        .bind(sequence)
        .bind(plugin_id)
        .bind(&previous.2)
        .execute(&mut *tx)
        .await
        .map_err(db_err)?;
        sqlx::query(
            "UPDATE plugin_installations
             SET manifest_json = $1, security_json = $2, updated_at = $3
             WHERE plugin_id = $4",
        )
        .bind(&previous.0)
        .bind(&previous.1)
        .bind(&now)
        .bind(plugin_id)
        .execute(&mut *tx)
        .await
        .map_err(db_err)?;
        tx.commit().await.map_err(db_err)?;
        Ok(PluginRevision {
            manifest: serde_json::from_str(&previous.0).map_err(|_| DomainError::internal())?,
            security: serde_json::from_str(&previous.1).map_err(|_| DomainError::internal())?,
        })
    }
}

fn parse_credential_kind(s: &str) -> Result<CredentialKind, DomainError> {
    match s {
        "password" => Ok(CredentialKind::Password),
        "keypair" => Ok(CredentialKind::Keypair),
        "token" => Ok(CredentialKind::Token),
        "certificate" => Ok(CredentialKind::Certificate),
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
            "SELECT COUNT(*) FROM credentials WHERE workspace_id = $1 AND id = $2",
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

async fn count_references(
    tx: &mut sqlx::Transaction<'_, Any>,
    workspace_id: WorkspaceId,
    id: CredentialId,
) -> Result<usize, DomainError> {
    let wanted = format!("cred_{id}");
    let mut count = 0;
    // Count dependent configuration rows once, including credentials on nested routes.
    for (table, json_column) in [
        ("ssh_targets", Some("connection_route")),
        ("redis_targets", Some("connection")),
        ("mysql_targets", Some("connection")),
        ("acr_credentials", None),
        ("proxy_rules", None),
    ] {
        let query = format!(
            "SELECT credential_ref{} FROM {table} WHERE workspace_id = $1",
            json_column.map(|c| format!(", {c}")).unwrap_or_default()
        );
        for row in sqlx::query(&query)
            .bind(workspace_id.to_string())
            .fetch_all(&mut **tx)
            .await
            .map_err(credential_db_err)?
        {
            let mut refs = vec![row.try_get::<String, _>(0).map_err(db_err)?];
            if json_column.is_some() {
                let value: serde_json::Value =
                    serde_json::from_str(&row.try_get::<String, _>(1).map_err(db_err)?)
                        .map_err(|_| DomainError::internal())?;
                local_references(&value, &mut refs);
            }
            count += usize::from(refs.contains(&wanted));
        }
    }
    for row in sqlx::query("SELECT credential_refs, connections FROM workspace_plugin_bindings WHERE workspace_id = $1").bind(workspace_id.to_string()).fetch_all(&mut **tx).await.map_err(credential_db_err)? {
        let refs: serde_json::Value = serde_json::from_str(&row.try_get::<String, _>(0).map_err(db_err)?).map_err(|_| DomainError::internal())?;
        let connections: serde_json::Value = serde_json::from_str(&row.try_get::<String, _>(1).map_err(db_err)?).map_err(|_| DomainError::internal())?;
        let mut references = Vec::new();
        local_references(&serde_json::json!({"credential_refs": refs, "connections": connections}), &mut references);
        count += usize::from(references.contains(&wanted));
    }
    Ok(count)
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
    use veilway_plugin::{
        MockPluginHost, PLUGIN_API_VERSION, PluginAction, PluginActionSource, PluginPack,
        PluginPackageProvenance, PluginPermissions, PluginRegistry, PluginSecurity,
        PluginSecurityStatus, PluginSurface,
    };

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

    fn verified_security() -> PluginSecurity {
        PluginSecurity {
            status: PluginSecurityStatus::Verified,
            provenance: Some(PluginPackageProvenance {
                artifact_ref: "oci://registry.example.test/crm@sha256:1111111111111111111111111111111111111111111111111111111111111111".into(),
                artifact_digest:
                    "sha256:1111111111111111111111111111111111111111111111111111111111111111"
                        .into(),
                manifest_digest:
                    "sha256:2222222222222222222222222222222222222222222222222222222222222222"
                        .into(),
                runtime_digest:
                    "sha256:3333333333333333333333333333333333333333333333333333333333333333"
                        .into(),
                sbom_digest:
                    "sha256:4444444444444444444444444444444444444444444444444444444444444444"
                        .into(),
                signer_key_id: "test-key".into(),
                verified_at: OffsetDateTime::now_utc(),
            }),
            quarantine_reason: None,
        }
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

    #[tokio::test]
    async fn plugin_lifecycle_and_binding_roundtrip() {
        let store = test_store().await;
        let (workspace, _agent) = seed_workspace_agent(&store).await;
        let manifest = PluginManifest {
            id: "com.example.crm".into(),
            version: "1.0.0".into(),
            plugin_api: PLUGIN_API_VERSION.into(),
            namespace: "crm".into(),
            display_name: "CRM".into(),
            publisher: "example".into(),
            permissions: PluginPermissions::default(),
            packs: vec![PluginPack {
                id: "reader".into(),
                surface: PluginSurface::Direct,
                tools: vec!["customer.read".into()],
            }],
            actions: vec![PluginAction {
                id: "customer.read".into(),
                contract_version: 1,
                title: "Read customer".into(),
                description: "Read one customer".into(),
                input_schema: serde_json::json!({
                    "type": "object",
                    "additionalProperties": false
                }),
                output_schema: serde_json::json!({"type": "object"}),
                risk: Risk::Read,
                side_effect: SideEffect::None,
                idempotency: Idempotency::NaturallyIdempotent,
                timeout_ms: 1_000,
                max_output_bytes: 4_096,
                resource_binding: None,
                connector: "crm-api".into(),
                output_profile: None,
            }],
        };
        store
            .insert_plugin(&manifest, PluginLifecycle::Installed, &verified_security())
            .await
            .unwrap();
        store
            .update_plugin_lifecycle(&manifest.id, PluginLifecycle::Enabled)
            .await
            .unwrap();
        store
            .upsert_plugin_binding(
                &manifest.id,
                &PluginBinding {
                    workspace_id: workspace.id,
                    packs: vec!["reader".into()],
                    connections: Default::default(),
                    credential_refs: BTreeMap::from([(
                        "crm-account".into(),
                        "credential-ref-only".into(),
                    )]),
                },
            )
            .await
            .unwrap();
        store
            .update_plugin_lifecycle(&manifest.id, PluginLifecycle::Bound)
            .await
            .unwrap();

        let snapshots = store.load_plugins().await.unwrap();
        assert_eq!(snapshots.len(), 1);
        assert_eq!(snapshots[0].manifest.id, manifest.id);
        assert_eq!(snapshots[0].lifecycle, PluginLifecycle::Bound);
        assert_eq!(snapshots[0].bindings[0].workspace_id, workspace.id);
        assert_eq!(
            snapshots[0].bindings[0].credential_refs["crm-account"],
            "credential-ref-only"
        );

        // A fresh registry can reconstruct the runtime-facing state from the
        // SQLite snapshot, which is the same path used during server startup.
        let persistent_store: std::sync::Arc<dyn PluginStateStore> =
            std::sync::Arc::new(store.clone());
        let restored = PluginRegistry::persistent(
            std::sync::Arc::new(MockPluginHost::new()),
            persistent_store,
        );
        restored.restore().await.unwrap();
        assert_eq!(
            restored.lifecycle(&manifest.id).await,
            Some(PluginLifecycle::Bound)
        );
        assert_eq!(
            restored
                .visible_contracts(workspace.id)
                .await
                .unwrap()
                .len(),
            1
        );

        let mut upgraded_manifest = manifest.clone();
        upgraded_manifest.version = "1.1.0".into();
        let mut upgraded_security = verified_security();
        let provenance = upgraded_security.provenance.as_mut().unwrap();
        provenance.artifact_digest = format!("sha256:{}", "5".repeat(64));
        provenance.artifact_ref = format!(
            "oci://registry.example.test/crm@{}",
            provenance.artifact_digest
        );
        provenance.manifest_digest = format!("sha256:{}", "6".repeat(64));
        provenance.runtime_digest = format!("sha256:{}", "7".repeat(64));
        provenance.sbom_digest = format!("sha256:{}", "8".repeat(64));
        store
            .upgrade_plugin(&manifest.id, &upgraded_manifest, &upgraded_security)
            .await
            .unwrap();
        assert_eq!(
            store
                .previous_plugin_revision(&manifest.id)
                .await
                .unwrap()
                .unwrap()
                .manifest
                .version,
            "1.0.0"
        );
        let rolled_back = store.rollback_plugin(&manifest.id).await.unwrap();
        assert_eq!(rolled_back.manifest.version, "1.0.0");
        assert_eq!(
            store.load_plugins().await.unwrap()[0].manifest.version,
            "1.0.0"
        );

        store
            .delete_plugin_binding(&manifest.id, workspace.id)
            .await
            .unwrap();
        store
            .update_plugin_lifecycle(&manifest.id, PluginLifecycle::Enabled)
            .await
            .unwrap();
        let snapshots = store.load_plugins().await.unwrap();
        assert_eq!(snapshots[0].lifecycle, PluginLifecycle::Enabled);
        assert!(snapshots[0].bindings.is_empty());
    }
}
