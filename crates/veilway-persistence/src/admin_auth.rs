//! Persistent browser login binding, management sessions, and safe audit records.
use crate::DatabaseStore;
use sqlx::Row;
use time::OffsetDateTime;
use veilway_domain::{CapabilityId, DomainError, WorkspaceId};

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AdminLogin {
    pub state_hash: String,
    pub browser_binding_hash: String,
    pub redirect_path: String,
    pub created_at: i64,
    pub expires_at: i64,
}

impl AdminLogin {
    /// Local management destinations; only device pairing may carry a fragment.
    /// The public locator is not a registration credential or an authorization.
    pub fn valid_redirect_path(path: &str) -> bool {
        if let Some(code) = path.strip_prefix("/device#code=") {
            return code.len() == 9
                && code.as_bytes()[4] == b'-'
                && code
                    .bytes()
                    .enumerate()
                    .all(|(i, b)| i == 4 || b.is_ascii_uppercase() || b.is_ascii_digit());
        }
        path.starts_with('/')
            && !path.starts_with("//")
            && path.len() <= 1024
            && !path.contains(['?', '#', '%', '\\'])
            && !path.chars().any(char::is_control)
            && path.split('/').all(|part| !matches!(part, "." | ".."))
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AdminSession {
    pub id: String,
    pub token_hash: String,
    pub issuer: String,
    pub subject: String,
    pub display_name: Option<String>,
    pub created_at: i64,
    pub expires_at: i64,
    pub revoked_at: Option<i64>,
}

#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize)]
pub struct AdminAuthEvent {
    pub id: String,
    pub issuer: Option<String>,
    pub subject: Option<String>,
    pub session_id: Option<String>,
    pub action: String,
    pub outcome: String,
    pub method: Option<String>,
    pub route: Option<String>,
    pub request_id: String,
    pub occurred_at: i64,
    pub workspace_id: Option<WorkspaceId>,
    pub capability_id: Option<CapabilityId>,
}

/// Safe identity and correlation metadata supplied by the authenticated guard.
/// Never deserialize this from an HTTP request or retain credential hashes.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AdminMutationContext {
    pub issuer: String,
    pub subject: String,
    pub session_id: Option<String>,
    pub request_id: String,
    pub method: String,
    pub route_template: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CapabilityRevocation {
    pub revoked_at: OffsetDateTime,
    pub newly_revoked: bool,
}

impl DatabaseStore {
    /// Append metadata only. The transport must supply a matched route
    /// template, never a raw URL, authorization code, token, or request body.
    pub async fn append_admin_auth_event(&self, event: &AdminAuthEvent) -> Result<(), DomainError> {
        validate_admin_event_fields(event)?;
        if event.occurred_at > now() + 30 {
            return Err(DomainError::validation(
                "invalid management audit timestamp",
            ));
        }
        let mut connection = self.pool.acquire().await.map_err(db_err)?;
        insert_admin_event(&mut connection, event).await
    }

    pub async fn list_admin_auth_events(
        &self,
        issuer: Option<&str>,
        subject: Option<&str>,
        limit: u32,
    ) -> Result<Vec<AdminAuthEvent>, DomainError> {
        if !(1..=200).contains(&limit) || (subject.is_some() && issuer.is_none()) {
            return Err(DomainError::validation(
                "audit list requires limit 1..200 and issuer for subject",
            ));
        }
        if let Some(value) = issuer {
            text_field(value, 2048)?;
        }
        if let Some(value) = subject {
            text_field(value, 255)?;
        }
        let rows = sqlx::query("SELECT id, issuer, subject, session_id, action, outcome, method, route, request_id, occurred_at, workspace_id, capability_id FROM admin_auth_events WHERE (CAST($1 AS TEXT) IS NULL OR issuer = $1) AND (CAST($2 AS TEXT) IS NULL OR subject = $2) ORDER BY occurred_at DESC, id DESC LIMIT $3")
            .bind(issuer).bind(subject).bind(i64::from(limit))
            .fetch_all(&self.pool).await.map_err(db_err)?;
        rows.into_iter().map(admin_event_from_row).collect()
    }

    pub async fn list_workspace_admin_events(
        &self,
        workspace: WorkspaceId,
        limit: u32,
        offset: u32,
    ) -> Result<Vec<AdminAuthEvent>, DomainError> {
        if !(1..=200).contains(&limit) || offset > 100_000 {
            return Err(DomainError::validation(
                "event limit must be 1..200 and offset bounded",
            ));
        }
        let rows = sqlx::query("SELECT id, issuer, subject, session_id, action, outcome, method, route, request_id, occurred_at, workspace_id, capability_id FROM admin_auth_events WHERE workspace_id = $1 ORDER BY occurred_at DESC, id DESC LIMIT $2 OFFSET $3")
            .bind(workspace.to_string()).bind(i64::from(limit)).bind(i64::from(offset)).fetch_all(&self.pool).await.map_err(db_err)?;
        rows.into_iter().map(admin_event_from_row).collect()
    }

    /// Total workspace-scoped management events for pager state.
    pub async fn count_workspace_admin_events(
        &self,
        workspace: WorkspaceId,
    ) -> Result<u64, DomainError> {
        let count: i64 =
            sqlx::query_scalar("SELECT COUNT(*) FROM admin_auth_events WHERE workspace_id = $1")
                .bind(workspace.to_string())
                .fetch_one(&self.pool)
                .await
                .map_err(db_err)?;
        Ok(count.max(0) as u64)
    }

    /// Delete management audit events older than `retention_days` in bounded batches.
    pub async fn purge_admin_auth_events(
        &self,
        retention_days: u32,
        limit: u32,
    ) -> Result<u64, DomainError> {
        let cutoff = time::OffsetDateTime::now_utc().unix_timestamp()
            - i64::from(retention_days.max(1)) * 86_400;
        let result = sqlx::query(
            "DELETE FROM admin_auth_events WHERE id IN (SELECT id FROM admin_auth_events WHERE occurred_at <= $1 ORDER BY occurred_at, id LIMIT $2)",
        )
        .bind(cutoff)
        .bind(i64::from(limit.clamp(1, 1000)))
        .execute(&self.pool)
        .await
        .map_err(db_err)?;
        Ok(result.rows_affected())
    }

    /// Target-scoped metadata; unknown and foreign targets reveal no events.
    pub async fn list_capability_events(
        &self,
        workspace_id: WorkspaceId,
        capability_id: CapabilityId,
        limit: u32,
    ) -> Result<Vec<AdminAuthEvent>, DomainError> {
        if !(1..=200).contains(&limit) {
            return Err(DomainError::validation("audit list requires limit 1..200"));
        }
        let rows = sqlx::query("SELECT id, issuer, subject, session_id, action, outcome, method, route, request_id, occurred_at, workspace_id, capability_id FROM admin_auth_events WHERE workspace_id = $1 AND capability_id = $2 ORDER BY occurred_at DESC, id DESC LIMIT $3")
            .bind(workspace_id.to_string()).bind(capability_id.to_string()).bind(i64::from(limit))
            .fetch_all(&self.pool).await.map_err(db_err)?;
        rows.into_iter().map(admin_event_from_row).collect()
    }

    /// Atomically revoke one grant and retain attributable management evidence.
    /// Existing quota state and previously committed executions are untouched.
    pub async fn revoke_capability(
        &self,
        workspace_id: WorkspaceId,
        capability_id: CapabilityId,
        context: &AdminMutationContext,
    ) -> Result<CapabilityRevocation, DomainError> {
        let mut event = AdminAuthEvent {
            id: uuid::Uuid::now_v7().to_string(),
            issuer: Some(context.issuer.clone()),
            subject: Some(context.subject.clone()),
            session_id: context.session_id.clone(),
            action: "capability.revoked".into(),
            outcome: "success".into(),
            method: Some(context.method.clone()),
            route: Some(context.route_template.clone()),
            request_id: context.request_id.clone(),
            occurred_at: 0,
            workspace_id: Some(workspace_id),
            capability_id: Some(capability_id),
        };
        validate_admin_event_fields(&event)?;
        let mut tx = self.pool.begin().await.map_err(db_err)?;
        if !crate::capability_quota::lock_workspace(&mut tx, workspace_id).await? {
            return Err(DomainError::not_found("capability not found"));
        }
        let found =
            sqlx::query("UPDATE capabilities SET id = id WHERE workspace_id = $1 AND id = $2")
                .bind(workspace_id.to_string())
                .bind(capability_id.to_string())
                .execute(&mut *tx)
                .await
                .map_err(db_err)?
                .rows_affected()
                == 1;
        let observed = crate::capability_quota::observe_time(&mut tx, workspace_id).await?;
        if !found {
            tx.commit().await.map_err(db_err)?;
            return Err(DomainError::not_found("capability not found"));
        }
        // Administrative revocation does not require a grant to remain
        // executable: expiry, exhausted quota, or invalid unrelated fields
        // cannot turn revocation into execution admission.
        let prior: Option<String> = sqlx::query_scalar(
            "SELECT revoked_at FROM capabilities WHERE workspace_id = $1 AND id = $2",
        )
        .bind(workspace_id.to_string())
        .bind(capability_id.to_string())
        .fetch_one(&mut *tx)
        .await
        .map_err(db_err)?;
        let prior = prior
            .map(|value| {
                OffsetDateTime::parse(&value, &time::format_description::well_known::Rfc3339)
                    .map_err(|_| DomainError::internal())
            })
            .transpose()?;
        let newly_revoked = prior.is_none();
        let revoked_at = prior.unwrap_or(observed);
        if newly_revoked {
            let timestamp = revoked_at
                .format(&time::format_description::well_known::Rfc3339)
                .map_err(|_| DomainError::internal())?;
            sqlx::query(
                "UPDATE capabilities SET revoked_at = $1 WHERE workspace_id = $2 AND id = $3",
            )
            .bind(timestamp)
            .bind(workspace_id.to_string())
            .bind(capability_id.to_string())
            .execute(&mut *tx)
            .await
            .map_err(db_err)?;
        } else {
            event.action = "capability.revoke_noop".into();
        }
        event.occurred_at = observed.unix_timestamp();
        insert_admin_event(&mut tx, &event).await?;
        tx.commit().await.map_err(db_err)?;
        Ok(CapabilityRevocation {
            revoked_at,
            newly_revoked,
        })
    }

    pub async fn create_admin_session(
        &self,
        record: &AdminSession,
        replace_token_hash: Option<&str>,
    ) -> Result<(), DomainError> {
        text_field(&record.id, 128)?;
        hash(&record.token_hash)?;
        text_field(&record.issuer, 2048)?;
        text_field(&record.subject, 255)?;
        if let Some(name) = &record.display_name {
            text_field(name, 256)?;
        }
        lifetime(record.created_at, record.expires_at, 28800)?;
        if record.revoked_at.is_some() {
            return Err(DomainError::validation(
                "new management session must be active",
            ));
        }
        if let Some(hash_value) = replace_token_hash {
            hash(hash_value)?;
        }
        let mut tx = self.pool.begin().await.map_err(db_err)?;
        lock(&mut tx).await?;
        // Keep admission state bounded. Audit records retain their session ID
        // independently, without retaining expired authentication credentials.
        sqlx::query("DELETE FROM admin_sessions WHERE expires_at <= $1 OR revoked_at IS NOT NULL OR token_hash = $2")
            .bind(now()).bind(replace_token_hash).execute(&mut *tx).await.map_err(db_err)?;
        let total: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM admin_sessions")
            .fetch_one(&mut *tx)
            .await
            .map_err(db_err)?;
        let subject_total: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM admin_sessions WHERE issuer = $1 AND subject = $2",
        )
        .bind(&record.issuer)
        .bind(&record.subject)
        .fetch_one(&mut *tx)
        .await
        .map_err(db_err)?;
        if total >= 10000 || subject_total >= 128 {
            return Err(DomainError::validation("management session limit reached"));
        }
        sqlx::query("INSERT INTO admin_sessions (id, token_hash, issuer, subject, display_name, created_at, expires_at, revoked_at) VALUES ($1, $2, $3, $4, $5, $6, $7, NULL)")
            .bind(&record.id).bind(&record.token_hash).bind(&record.issuer).bind(&record.subject)
            .bind(&record.display_name).bind(record.created_at).bind(record.expires_at)
            .execute(&mut *tx).await.map_err(db_err)?;
        tx.commit().await.map_err(db_err)?;
        Ok(())
    }

    pub async fn validate_admin_session(
        &self,
        token_hash: &str,
    ) -> Result<Option<AdminSession>, DomainError> {
        hash(token_hash)?;
        let row = sqlx::query("SELECT id, token_hash, issuer, subject, display_name, created_at, expires_at, revoked_at FROM admin_sessions WHERE token_hash = $1 AND revoked_at IS NULL AND expires_at > $2")
            .bind(token_hash).bind(now()).fetch_optional(&self.pool).await.map_err(db_err)?;
        Ok(row
            .map(|r| AdminSession {
                id: r.get(0),
                token_hash: r.get(1),
                issuer: r.get(2),
                subject: r.get(3),
                display_name: r.get(4),
                created_at: r.get(5),
                expires_at: r.get(6),
                revoked_at: r.get(7),
            })
            .filter(|record| record.expires_at > now()))
    }

    pub async fn revoke_admin_session(&self, token_hash: &str) -> Result<(), DomainError> {
        hash(token_hash)?;
        let mut tx = self.pool.begin().await.map_err(db_err)?;
        lock(&mut tx).await?;
        sqlx::query("UPDATE admin_sessions SET revoked_at = $1 WHERE token_hash = $2 AND revoked_at IS NULL")
            .bind(now()).bind(token_hash).execute(&mut *tx).await.map_err(db_err)?;
        tx.commit().await.map_err(db_err)?;
        Ok(())
    }

    pub async fn revoke_admin_sessions_for_subject(
        &self,
        issuer: &str,
        subject: &str,
    ) -> Result<u64, DomainError> {
        text_field(issuer, 2048)?;
        text_field(subject, 255)?;
        let mut tx = self.pool.begin().await.map_err(db_err)?;
        lock(&mut tx).await?;
        let now = now();
        let changed = sqlx::query("UPDATE admin_sessions SET revoked_at = $1 WHERE issuer = $2 AND subject = $3 AND revoked_at IS NULL AND expires_at > $1")
            .bind(now).bind(issuer).bind(subject).execute(&mut *tx).await.map_err(db_err)?.rows_affected();
        tx.commit().await.map_err(db_err)?;
        Ok(changed)
    }

    /// Replace this browser's pending login and admit at most 4096 pending
    /// logins across all gateways. Only SHA-256 digests cross this boundary.
    pub async fn create_admin_login(&self, record: &AdminLogin) -> Result<(), DomainError> {
        hash(&record.state_hash)?;
        hash(&record.browser_binding_hash)?;
        lifetime(record.created_at, record.expires_at, 300)?;
        if !AdminLogin::valid_redirect_path(&record.redirect_path) {
            return Err(DomainError::validation("invalid management redirect path"));
        }
        let mut tx = self.pool.begin().await.map_err(db_err)?;
        lock(&mut tx).await?;
        sqlx::query("DELETE FROM admin_logins WHERE expires_at <= $1 OR browser_binding_hash = $2")
            .bind(now())
            .bind(&record.browser_binding_hash)
            .execute(&mut *tx)
            .await
            .map_err(db_err)?;
        let count: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM admin_logins")
            .fetch_one(&mut *tx)
            .await
            .map_err(db_err)?;
        if count >= 4096 {
            return Err(DomainError::validation(
                "pending management login limit reached",
            ));
        }
        sqlx::query("INSERT INTO admin_logins (state_hash, browser_binding_hash, redirect_path, created_at, expires_at) VALUES ($1, $2, $3, $4, $5)")
            .bind(&record.state_hash).bind(&record.browser_binding_hash)
            .bind(&record.redirect_path).bind(record.created_at).bind(record.expires_at)
            .execute(&mut *tx).await.map_err(db_err)?;
        tx.commit().await.map_err(db_err)?;
        Ok(())
    }

    pub async fn consume_admin_login(
        &self,
        state_hash: &str,
        binding_hash: &str,
    ) -> Result<Option<AdminLogin>, DomainError> {
        hash(state_hash)?;
        hash(binding_hash)?;
        let row = sqlx::query("DELETE FROM admin_logins WHERE state_hash = $1 AND browser_binding_hash = $2 AND expires_at > $3 RETURNING state_hash, browser_binding_hash, redirect_path, created_at, expires_at")
            .bind(state_hash).bind(binding_hash).bind(now())
            .fetch_optional(&self.pool).await.map_err(db_err)?;
        // Pool acquisition or a competing transaction can outlast the bound
        // SQL timestamp. Never return an authentication state already expired
        // when the database response reaches the application.
        Ok(row
            .map(|r| AdminLogin {
                state_hash: r.get(0),
                browser_binding_hash: r.get(1),
                redirect_path: r.get(2),
                created_at: r.get(3),
                expires_at: r.get(4),
            })
            .filter(|record| record.expires_at > now()))
    }
}

/// Shared safe metadata validation; time-source policy belongs to the caller.
fn validate_admin_event_fields(event: &AdminAuthEvent) -> Result<(), DomainError> {
    text_field(&event.id, 128)?;
    if let Some(value) = &event.issuer {
        text_field(value, 2048)?;
    }
    if let Some(value) = &event.subject {
        text_field(value, 255)?;
    }
    if event.subject.is_some() && event.issuer.is_none() {
        return Err(DomainError::validation("audit subject requires its issuer"));
    }
    if let Some(value) = &event.session_id {
        text_field(value, 128)?;
    }
    text_field(&event.request_id, 128)?;
    if event.action.is_empty()
        || event.action.len() > 64
        || !event.action.as_bytes()[0].is_ascii_lowercase()
        || !event
            .action
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'_' | b'.'))
        || !matches!(event.outcome.as_str(), "success" | "denied" | "failure")
    {
        return Err(DomainError::validation(
            "invalid management audit action or outcome",
        ));
    }
    if let Some(method) = &event.method
        && !matches!(
            method.as_str(),
            "GET" | "POST" | "PUT" | "PATCH" | "DELETE" | "HEAD" | "OPTIONS"
        )
    {
        return Err(DomainError::validation("invalid management audit method"));
    }
    if let Some(route) = &event.route {
        text_field(route, 1024)?;
        if !route.starts_with('/')
            || route.starts_with("//")
            || route.contains(['?', '#', '\\', '%'])
        {
            return Err(DomainError::validation(
                "audit route must be a local route template",
            ));
        }
    }
    if event.occurred_at < 0 {
        return Err(DomainError::validation(
            "invalid management audit timestamp",
        ));
    }
    if event.capability_id.is_some() && event.workspace_id.is_none() {
        return Err(DomainError::validation(
            "capability audit target requires workspace",
        ));
    }
    if matches!(
        event.action.as_str(),
        "capability.revoked" | "capability.revoke_noop"
    ) && (event.workspace_id.is_none()
        || event.capability_id.is_none()
        || event.issuer.is_none()
        || event.subject.is_none())
    {
        return Err(DomainError::validation(
            "capability revocation audit requires actor and target",
        ));
    }
    Ok(())
}

/// Use the caller's connection so lifecycle events commit with their mutation.
pub(crate) async fn insert_admin_event(
    connection: &mut sqlx::AnyConnection,
    event: &AdminAuthEvent,
) -> Result<(), DomainError> {
    validate_admin_event_fields(event)?;
    sqlx::query("INSERT INTO admin_auth_events (id, issuer, subject, session_id, action, outcome, method, route, request_id, occurred_at, workspace_id, capability_id) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12)")
        .bind(&event.id).bind(&event.issuer).bind(&event.subject).bind(&event.session_id)
        .bind(&event.action).bind(&event.outcome).bind(&event.method).bind(&event.route)
        .bind(&event.request_id).bind(event.occurred_at)
        .bind(event.workspace_id.map(|id| id.to_string())).bind(event.capability_id.map(|id| id.to_string()))
        .execute(connection).await.map_err(db_err)?;
    Ok(())
}

fn admin_event_from_row(row: sqlx::any::AnyRow) -> Result<AdminAuthEvent, DomainError> {
    let event = AdminAuthEvent {
        id: row.try_get(0).map_err(db_err)?,
        issuer: row.try_get(1).map_err(db_err)?,
        subject: row.try_get(2).map_err(db_err)?,
        session_id: row.try_get(3).map_err(db_err)?,
        action: row.try_get(4).map_err(db_err)?,
        outcome: row.try_get(5).map_err(db_err)?,
        method: row.try_get(6).map_err(db_err)?,
        route: row.try_get(7).map_err(db_err)?,
        request_id: row.try_get(8).map_err(db_err)?,
        occurred_at: row.try_get(9).map_err(db_err)?,
        workspace_id: row
            .try_get::<Option<String>, _>(10)
            .map_err(db_err)?
            .map(|value| value.parse().map_err(|_| DomainError::internal()))
            .transpose()?,
        capability_id: row
            .try_get::<Option<String>, _>(11)
            .map_err(db_err)?
            .map(|value| value.parse().map_err(|_| DomainError::internal()))
            .transpose()?,
    };
    validate_admin_event_fields(&event).map_err(|_| DomainError::internal())?;
    Ok(event)
}

fn now() -> i64 {
    OffsetDateTime::now_utc().unix_timestamp()
}

fn hash(value: &str) -> Result<(), DomainError> {
    if value.len() != 64
        || !value
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        return Err(DomainError::validation(
            "expected a SHA-256 hexadecimal digest",
        ));
    }
    Ok(())
}

fn text_field(value: &str, maximum: usize) -> Result<(), DomainError> {
    if value.is_empty() || value.len() > maximum || value.chars().any(char::is_control) {
        return Err(DomainError::validation(
            "invalid management authentication field",
        ));
    }
    Ok(())
}

fn lifetime(created_at: i64, expires_at: i64, maximum: i64) -> Result<(), DomainError> {
    let now = now();
    if created_at > now + 30
        || expires_at <= now
        || expires_at > now + maximum
        || !matches!(expires_at.checked_sub(created_at), Some(lifetime) if lifetime > 0 && lifetime <= maximum)
    {
        return Err(DomainError::validation(
            "invalid management authentication lifetime",
        ));
    }
    Ok(())
}

async fn lock(tx: &mut sqlx::Transaction<'_, sqlx::Any>) -> Result<(), DomainError> {
    // A write first avoids SQLite's deferred read-to-write lock upgrade race.
    // The SQLite write lock is retained until this transaction commits.
    sqlx::query("UPDATE admin_auth_guard SET id = id WHERE id = 1")
        .execute(&mut **tx)
        .await
        .map_err(db_err)?;
    Ok(())
}

fn db_err(_: sqlx::Error) -> DomainError {
    // Driver errors can include bound values. Neither return nor log them.
    tracing::error!("management authentication persistence failed");
    DomainError::internal()
}
