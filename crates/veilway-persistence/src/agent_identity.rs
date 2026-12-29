//! Atomic JWT grant issuance and DPoP admission across gateway instances.
//!
//! Crypto and HTTP target verification precede this seam. No raw JWT, proof,
//! private key or plaintext client key is persisted or included in diagnostics.

use crate::{DatabaseStore, store::client_key_from_row};
use sqlx::{Acquire, Any, Row, Transaction, any::AnyRow};
use time::OffsetDateTime;
use veilway_domain::*;

const KEY_COLUMNS: &str = "SELECT id, workspace_id, agent_id, label, key_hash, created_at, revoked_at, last_used_at, session_policy, dpop_jkt FROM client_keys WHERE id = $1 AND workspace_id = $2";
const GRANT_COLUMNS: &str = "SELECT id, agent_id, workspace_id, run_id, status, expires_at, created_at, revoked_at, client_key_id, audience, scopes, credential_kind, issuer, dpop_jkt, token_hash FROM agent_sessions WHERE id = $1";

impl DatabaseStore {
    pub async fn issue_dpop_session(
        &self,
        key_id: ClientKeyId,
        request: &JwtSessionIssueRequest,
        issuer: &JwtIssuerPolicy,
        proof: &DpopProofReceipt,
        replay: &DpopReplayPolicy,
    ) -> Result<DpopOutcome<JwtSessionGrant>, DomainError> {
        let result = self
            .issue_dpop_once(key_id, request, issuer, proof, replay)
            .await;
        if matches!(&result, Err(error) if error.code == ErrorCode::RateLimited) {
            // This first attempt committed only its time observation. Make GC
            // progress independently, then retry admission once with no proof burned.
            self.purge_dpop_state(256).await?;
            return self
                .issue_dpop_once(key_id, request, issuer, proof, replay)
                .await;
        }
        result
    }

    async fn issue_dpop_once(
        &self,
        key_id: ClientKeyId,
        request: &JwtSessionIssueRequest,
        issuer: &JwtIssuerPolicy,
        proof: &DpopProofReceipt,
        replay: &DpopReplayPolicy,
    ) -> Result<DpopOutcome<JwtSessionGrant>, DomainError> {
        let _writer = self.writer.lock().await;
        let mut tx = self.pool.begin().await.map_err(db_error)?;
        lock_guard(&mut tx).await?;
        let key_row = key_under_guard(&mut tx, key_id, request.workspace_id).await?;
        let agent: Option<String> =
            sqlx::query_scalar("SELECT id FROM agents WHERE id = $1 AND workspace_id = $2")
                .bind(request.agent_id.to_string())
                .bind(request.workspace_id.to_string())
                .fetch_optional(&mut *tx)
                .await
                .map_err(db_error)?;
        let now = observe_time(&mut tx).await?;
        let outcome = async {
            let mut tx = tx.begin().await.map_err(db_error)?;
        if let Err(error) = crate::device_enrollments::validate_installation(&mut tx, request.agent_id, now).await {
            return deny(tx,error).await;
        }
        let checked = (|| {
            let key = key_row
                .ok_or_else(invalid_key)
                .and_then(client_key_from_row)?;
            validate_session_audience(&request.audience)?;
            validate_session_scopes(&request.scopes)?;
            if request.run_id.as_ref().is_some_and(|run| {
                run.is_empty() || run.len() > 1024 || run.chars().any(char::is_control)
            }) {
                return Err(DomainError::validation("invalid session run identifier"));
            }
            if request.audience != issuer.audience() {
                return Err(DomainError::capability_denied(
                    "session audience is not allowed",
                ));
            }
            check_key(
                &key,
                request.agent_id,
                request.workspace_id,
                &request.audience,
                &request.scopes,
                &proof.jkt,
            )?;
            if agent.is_none() {
                return Err(DomainError::capability_denied(
                    "agent does not belong to this workspace",
                ));
            }
            let ceiling = key.session_policy.as_ref().ok_or_else(invalid_key)?;
            let maximum = ceiling
                .max_session_ttl_minutes
                .min(issuer.max_ttl_minutes());
            let ttl = request.ttl_minutes.unwrap_or(i64::from(maximum.min(30)));
            if ttl < 1 || ttl > i64::from(maximum) {
                return Err(DomainError::validation(
                    "session TTL exceeds its allowed range",
                ));
            }
            check_proof(proof, now)?;
            let mut scopes = request.scopes.clone();
            scopes.sort();
            let scope = scopes
                .iter()
                .map(|scope| scope.as_str())
                .collect::<Vec<_>>()
                .join(" ");
            Ok(JwtSessionGrant {
                claims: AgentJwtClaims {
                    iss: issuer.issuer().to_owned(),
                    aud: request.audience.clone(),
                    sub: request.agent_id,
                    client_id: key.id,
                    jti: request.id,
                    iat: now,
                    nbf: now,
                    exp: now + ttl * 60,
                    scope,
                    cnf: AgentJwtConfirmation {
                        jkt: proof.jkt.clone(),
                    },
                    workspace_id: request.workspace_id,
                    run_id: request.run_id.clone(),
                },
                status: SessionStatus::Active,
                revoked_at: None,
            })
        })();
        let grant = match checked {
            Ok(grant) => grant,
            Err(error) => return deny(tx, error).await,
        };
        if proof_exists(&mut tx, proof).await? {
            return deny(tx, replay_error()).await;
        }
        match check_nonce(
            &mut tx,
            request.workspace_id,
            "bootstrap",
            proof,
            now,
            replay,
        )
        .await?
        {
            NonceResult::Valid => {}
            NonceResult::Challenge(challenge) => {
                tx.commit().await.map_err(db_error)?;
                return Ok(DpopOutcome::UseNonce(challenge));
            }
            NonceResult::Denied(error) => return deny(tx, error).await,
        }
        if !has_capacity(
            &mut tx,
            QuotaTable::Proofs,
            request.workspace_id,
            &proof.jkt,
            replay,
        )
        .await?
        {
            return deny(tx, capacity_error()).await;
        }
        consume_proof(&mut tx, request.workspace_id, proof, now).await?;
        sqlx::query("INSERT INTO agent_sessions (id, agent_id, workspace_id, run_id, token_hash, status, expires_at, created_at, client_key_id, audience, scopes, credential_kind, issuer, dpop_jkt) VALUES ($1, $2, $3, $4, NULL, 'active', $5, $6, $7, $8, $9, 'jwt_dpop', $10, $11)")
            .bind(grant.claims.jti.to_string()).bind(grant.claims.sub.to_string()).bind(grant.claims.workspace_id.to_string())
            .bind(&grant.claims.run_id).bind(epoch_text(grant.claims.exp)?).bind(epoch_text(grant.claims.iat)?)
            .bind(key_id.to_string()).bind(&grant.claims.aud)
            .bind(serde_json::to_string(&grant.claims.scopes()?).map_err(|_| DomainError::internal())?)
            .bind(&grant.claims.iss).bind(&grant.claims.cnf.jkt)
            .execute(&mut *tx).await.map_err(db_error)?;
        crate::device_enrollments::renew_installation_capability(
            &mut tx,
            request.agent_id,
            grant.claims.exp,
        )
        .await?;
        if let Some(runtime) = &request.runtime {
            crate::device_enrollments::attach_runtime(&mut tx, request, runtime, now).await?;
        }
        touch_key(&mut tx, key_id, now).await?;
        tx.commit().await.map_err(db_error)?;
        Ok(DpopOutcome::Granted(grant))
        }.await;
        finish_observed_transaction(tx, outcome).await
    }

    pub async fn authorize_dpop_session(
        &self,
        claims: &AgentJwtClaims,
        proof: &DpopProofReceipt,
        requirement: &SessionRequirement<'_>,
        replay: &DpopReplayPolicy,
    ) -> Result<DpopOutcome<ValidatedSession>, DomainError> {
        let result = self
            .authorize_dpop_once(claims, proof, requirement, replay)
            .await;
        if matches!(&result, Err(error) if error.code == ErrorCode::RateLimited) {
            self.purge_dpop_state(256).await?;
            return self
                .authorize_dpop_once(claims, proof, requirement, replay)
                .await;
        }
        result
    }

    async fn authorize_dpop_once(
        &self,
        claims: &AgentJwtClaims,
        proof: &DpopProofReceipt,
        requirement: &SessionRequirement<'_>,
        replay: &DpopReplayPolicy,
    ) -> Result<DpopOutcome<ValidatedSession>, DomainError> {
        let _writer = self.writer.lock().await;
        let mut tx = self.pool.begin().await.map_err(db_error)?;
        lock_guard(&mut tx).await?;
        let key_row = key_under_guard(&mut tx, claims.client_id, claims.workspace_id).await?;
        let grant_row = grant_under_guard(&mut tx, claims.jti).await?;
        let now = observe_time(&mut tx).await?;
        let outcome = async {
            let mut tx = tx.begin().await.map_err(db_error)?;
            if let Err(error) =
                crate::device_enrollments::validate_installation(&mut tx, claims.sub, now).await
            {
                return deny(tx, error).await;
            }
            let validation = (|| {
                let key = key_row
                    .ok_or_else(invalid_key)
                    .and_then(client_key_from_row)?;
                let grant = grant_row
                    .ok_or_else(invalid_session)
                    .and_then(grant_from_row)?;
                let result = validate_grant(&grant, claims, &key, requirement, now)?;
                check_proof(proof, now)?;
                if proof.jkt != grant.claims.cnf.jkt {
                    return Err(invalid_proof());
                }
                Ok(result)
            })();
            let validated = match validation {
                Ok(validated) => validated,
                Err(error) => return deny(tx, error).await,
            };
            if proof_exists(&mut tx, proof).await? {
                return deny(tx, replay_error()).await;
            }
            match check_nonce(&mut tx, claims.workspace_id, "resource", proof, now, replay).await? {
                NonceResult::Valid => {}
                NonceResult::Challenge(challenge) => {
                    tx.commit().await.map_err(db_error)?;
                    return Ok(DpopOutcome::UseNonce(challenge));
                }
                NonceResult::Denied(error) => return deny(tx, error).await,
            }
            if !has_capacity(
                &mut tx,
                QuotaTable::Proofs,
                claims.workspace_id,
                &proof.jkt,
                replay,
            )
            .await?
            {
                return deny(tx, capacity_error()).await;
            }
            consume_proof(&mut tx, claims.workspace_id, proof, now).await?;
            crate::device_enrollments::touch_runtime(&mut tx, claims, now).await?;
            touch_key(&mut tx, claims.client_id, now).await?;
            tx.commit().await.map_err(db_error)?;
            Ok(DpopOutcome::Granted(validated))
        }
        .await;
        finish_observed_transaction(tx, outcome).await
    }

    /// Only for an already-authorized server-side connection. New HTTP requests
    /// must use authorize_dpop_session and consume a fresh proof.
    pub async fn revalidate_existing_session(
        &self,
        claims: &AgentJwtClaims,
        requirement: &SessionRequirement<'_>,
    ) -> Result<ValidatedSession, DomainError> {
        let _writer = self.writer.lock().await;
        let mut tx = self.pool.begin().await.map_err(db_error)?;
        lock_guard(&mut tx).await?;
        let key_row = key_under_guard(&mut tx, claims.client_id, claims.workspace_id).await?;
        let grant_row = grant_under_guard(&mut tx, claims.jti).await?;
        let now = observe_time(&mut tx).await?;
        if let Err(error) =
            crate::device_enrollments::validate_installation(&mut tx, claims.sub, now).await
        {
            return deny(tx, error).await;
        }
        let result = (|| {
            let key = key_row
                .ok_or_else(invalid_key)
                .and_then(client_key_from_row)?;
            let grant = grant_row
                .ok_or_else(invalid_session)
                .and_then(grant_from_row)?;
            validate_grant(&grant, claims, &key, requirement, now)
        })();
        // This commits the observation even when a token has just expired.
        tx.commit().await.map_err(db_error)?;
        result
    }

    /// Bounded maintenance, independent of an admission that may be denied.
    /// A committed first observation must cover every timestamp deleted later.
    pub async fn purge_dpop_state(&self, batch_limit: u32) -> Result<DpopPurgeResult, DomainError> {
        if !(1..=10_000).contains(&batch_limit) {
            return Err(DomainError::validation(
                "DPoP purge batch must be between 1 and 10000",
            ));
        }
        let _writer = self.writer.lock().await;
        let mut observation = self.pool.begin().await.map_err(db_error)?;
        lock_guard(&mut observation).await?;
        let cutoff = observe_time(&mut observation).await?;
        observation.commit().await.map_err(db_error)?;
        drop(_writer);
        let _writer = self.writer.lock().await;
        let mut tx = self.pool.begin().await.map_err(db_error)?;
        lock_guard(&mut tx).await?;
        observe_time(&mut tx).await?;
        let proofs = sqlx::query("DELETE FROM agent_dpop_proofs WHERE (jkt, jti_hash) IN (SELECT jkt, jti_hash FROM agent_dpop_proofs WHERE retain_until <= $1 ORDER BY retain_until, jkt, jti_hash LIMIT $2)")
            .bind(cutoff).bind(i64::from(batch_limit)).execute(&mut *tx).await.map_err(db_error)?.rows_affected();
        let nonces = sqlx::query("DELETE FROM agent_dpop_nonces WHERE nonce_hash IN (SELECT nonce_hash FROM agent_dpop_nonces WHERE expires_at <= $1 ORDER BY expires_at, nonce_hash LIMIT $2)")
            .bind(cutoff).bind(i64::from(batch_limit)).execute(&mut *tx).await.map_err(db_error)?.rows_affected();
        tx.commit().await.map_err(db_error)?;
        Ok(DpopPurgeResult { proofs, nonces })
    }
}

pub(crate) async fn admit_enrollment_proof(
    tx: &mut Transaction<'_, Any>,
    workspace: WorkspaceId,
    proof: &DpopProofReceipt,
    now: i64,
    replay: &DpopReplayPolicy,
) -> Result<Option<DpopNonceChallenge>, DomainError> {
    check_proof(proof, now)?;
    if proof_exists(tx, proof).await? {
        return Err(replay_error());
    }
    match check_nonce(tx, workspace, "resource", proof, now, replay).await? {
        NonceResult::Challenge(challenge) => return Ok(Some(challenge)),
        NonceResult::Denied(error) => return Err(error),
        NonceResult::Valid => {}
    }
    if !has_capacity(tx, QuotaTable::Proofs, workspace, &proof.jkt, replay).await? {
        return Err(capacity_error());
    }
    consume_proof(tx, workspace, proof, now).await?;
    Ok(None)
}

pub(crate) async fn lock_guard(tx: &mut Transaction<'_, Any>) -> Result<(), DomainError> {
    let updated =
        sqlx::query("UPDATE agent_auth_guard SET observed_epoch = observed_epoch WHERE id = 1")
            .execute(&mut **tx)
            .await
            .map_err(db_error)?;
    if updated.rows_affected() != 1 {
        return Err(DomainError::internal());
    }
    Ok(())
}

// SQLite allows a single writer at a time. Callers already hold it via
// lock_guard, so extra no-op UPDATE statements on keys or grants add no isolation.
async fn key_under_guard(
    tx: &mut Transaction<'_, Any>,
    id: ClientKeyId,
    workspace: WorkspaceId,
) -> Result<Option<AnyRow>, DomainError> {
    sqlx::query(KEY_COLUMNS)
        .bind(id.to_string())
        .bind(workspace.to_string())
        .fetch_optional(&mut **tx)
        .await
        .map_err(db_error)
}

async fn grant_under_guard(
    tx: &mut Transaction<'_, Any>,
    id: SessionId,
) -> Result<Option<AnyRow>, DomainError> {
    sqlx::query(GRANT_COLUMNS)
        .bind(id.to_string())
        .fetch_optional(&mut **tx)
        .await
        .map_err(db_error)
}

pub(crate) async fn observe_time(tx: &mut Transaction<'_, Any>) -> Result<i64, DomainError> {
    // Historical PostgreSQL clock_timestamp() clock views are obsolete (ADR-0023).
    // SQLite executes strftime at this statement after its write lock is held.
    let row = sqlx::query("SELECT c.epoch_seconds, g.observed_epoch FROM agent_auth_clock c CROSS JOIN agent_auth_guard g WHERE g.id = 1")
        .fetch_one(&mut **tx).await.map_err(db_error)?;
    let now: i64 = row.try_get(0).map_err(db_error)?;
    let previous: i64 = row.try_get(1).map_err(db_error)?;
    if now < previous
        || now < 0
        || now
            .checked_add(3600)
            .is_none_or(|future| OffsetDateTime::from_unix_timestamp(future).is_err())
    {
        return Err(DomainError::new(
            ErrorCode::UpstreamUnavailable,
            "Agent authentication database clock is unavailable",
        ));
    }
    if previous == now {
        return Ok(now);
    }
    sqlx::query("UPDATE agent_auth_guard SET observed_epoch = $1 WHERE id = 1")
        .bind(now)
        .execute(&mut **tx)
        .await
        .map_err(db_error)?;
    Ok(now)
}

pub(crate) async fn finish_observed_transaction<T>(
    tx: Transaction<'_, Any>,
    outcome: Result<T, DomainError>,
) -> Result<T, DomainError> {
    // A controlled domain denial commits the reliable time observation only.
    // Storage/serialization failures retain the full transaction rollback contract.
    if matches!(&outcome, Err(error) if error.code == ErrorCode::Internal) {
        tx.rollback().await.map_err(db_error)?;
    } else {
        tx.commit().await.map_err(db_error)?;
    }
    outcome
}

async fn deny<T>(tx: Transaction<'_, Any>, error: DomainError) -> Result<T, DomainError> {
    // No grant, proof or last_used mutation may precede this controlled denial.
    tx.commit().await.map_err(db_error)?;
    Err(error)
}

fn check_key(
    key: &ClientKey,
    agent: AgentId,
    workspace: WorkspaceId,
    audience: &str,
    scopes: &[SessionScope],
    jkt: &str,
) -> Result<(), DomainError> {
    if key.revoked_at.is_some() {
        return Err(invalid_key());
    }
    let ceiling = key.session_policy.as_ref().ok_or_else(invalid_key)?;
    let binding = key.dpop_jkt.as_deref().ok_or_else(invalid_key)?;
    validate_dpop_jkt(binding).map_err(|_| invalid_key())?;
    if binding != jkt {
        return Err(invalid_proof());
    }
    if key.workspace_id != workspace || key.agent_id.is_some_and(|bound| bound != agent) {
        return Err(DomainError::capability_denied(
            "client key does not authorize this Agent",
        ));
    }
    if ceiling.audience != audience || scopes.iter().any(|scope| !ceiling.scopes.contains(scope)) {
        return Err(DomainError::capability_denied(
            "session authorization exceeds the client key ceiling",
        ));
    }
    Ok(())
}

fn check_proof(proof: &DpopProofReceipt, now: i64) -> Result<(), DomainError> {
    validate_dpop_jkt(&proof.jkt).map_err(|_| invalid_proof())?;
    if proof.jti_hash.len() != 64
        || !proof
            .jti_hash
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
        || proof.issued_at < now - DPOP_MAX_PROOF_AGE_SECONDS
        || proof.issued_at > now + DPOP_FUTURE_SKEW_SECONDS
        || proof.nonce.as_ref().is_some_and(|nonce| {
            nonce.is_empty()
                || nonce.len() > 256
                || !nonce.bytes().all(|byte| byte.is_ascii_graphic())
        })
    {
        return Err(invalid_proof());
    }
    Ok(())
}

fn grant_from_row(row: AnyRow) -> Result<JwtSessionGrant, DomainError> {
    let text = |index| {
        row.try_get::<String, _>(index)
            .map_err(|_| invalid_session())
    };
    let required = |index| {
        row.try_get::<Option<String>, _>(index)
            .map_err(|_| invalid_session())?
            .ok_or_else(invalid_session)
    };
    if text(11)? != "jwt_dpop"
        || row
            .try_get::<Option<String>, _>(14)
            .map_err(|_| invalid_session())?
            .is_some()
    {
        return Err(invalid_session());
    }
    let created = parse_epoch(&text(6)?)?;
    let expires = parse_epoch(&text(5)?)?;
    if expires <= created || expires - created > 3600 {
        return Err(invalid_session());
    }
    let issuer = required(12)?;
    let audience = required(9)?;
    validate_session_audience(&issuer).map_err(|_| invalid_session())?;
    validate_session_audience(&audience).map_err(|_| invalid_session())?;
    let binding = required(13)?;
    validate_dpop_jkt(&binding).map_err(|_| invalid_session())?;
    let mut scopes: Vec<SessionScope> =
        serde_json::from_str(&required(10)?).map_err(|_| invalid_session())?;
    validate_session_scopes(&scopes).map_err(|_| invalid_session())?;
    scopes.sort();
    Ok(JwtSessionGrant {
        claims: AgentJwtClaims {
            iss: issuer,
            aud: audience,
            sub: text(1)?.parse().map_err(|_| invalid_session())?,
            client_id: required(8)?.parse().map_err(|_| invalid_session())?,
            jti: text(0)?.parse().map_err(|_| invalid_session())?,
            iat: created,
            nbf: created,
            exp: expires,
            scope: scopes
                .iter()
                .map(|scope| scope.as_str())
                .collect::<Vec<_>>()
                .join(" "),
            cnf: AgentJwtConfirmation { jkt: binding },
            workspace_id: text(2)?.parse().map_err(|_| invalid_session())?,
            run_id: row.try_get(3).map_err(|_| invalid_session())?,
        },
        status: SessionStatus::parse(&text(4)?).ok_or_else(invalid_session)?,
        revoked_at: row
            .try_get::<Option<String>, _>(7)
            .map_err(|_| invalid_session())?
            .map(|text| {
                OffsetDateTime::parse(&text, &time::format_description::well_known::Rfc3339)
                    .map(|time| time.unix_timestamp())
                    .map_err(|_| invalid_session())
            })
            .transpose()?,
    })
}

fn validate_grant(
    grant: &JwtSessionGrant,
    presented: &AgentJwtClaims,
    key: &ClientKey,
    requirement: &SessionRequirement<'_>,
    now: i64,
) -> Result<ValidatedSession, DomainError> {
    if grant.status == SessionStatus::Revoked || grant.revoked_at.is_some() {
        return Err(DomainError::session_revoked());
    }
    if grant.status == SessionStatus::Expired || grant.claims.exp <= now {
        return Err(DomainError::session_expired());
    }
    if grant.status != SessionStatus::Active
        || grant.claims.iat > now
        || grant.claims != *presented
        || grant.claims.aud != requirement.expected_audience
    {
        return Err(invalid_session());
    }
    let scopes = grant.claims.scopes()?;
    check_key(
        key,
        grant.claims.sub,
        grant.claims.workspace_id,
        &grant.claims.aud,
        &scopes,
        &grant.claims.cnf.jkt,
    )?;
    let ceiling = key.session_policy.as_ref().ok_or_else(invalid_key)?;
    if grant.claims.exp - grant.claims.iat > i64::from(ceiling.max_session_ttl_minutes) * 60 {
        return Err(invalid_session());
    }
    if !scopes.contains(&requirement.required_scope) {
        return Err(DomainError::capability_denied(
            "session lacks the required entry scope",
        ));
    }
    Ok(ValidatedSession {
        observed_at: OffsetDateTime::from_unix_timestamp(now).map_err(|_| invalid_session())?,
        principal: Principal {
            session_id: grant.claims.jti,
            agent_id: grant.claims.sub,
            workspace_id: grant.claims.workspace_id,
            run_id: grant.claims.run_id.clone(),
            session_expires_at: OffsetDateTime::from_unix_timestamp(grant.claims.exp)
                .map_err(|_| invalid_session())?,
        },
        audience: grant.claims.aud.clone(),
        scopes,
    })
}

async fn proof_exists(
    tx: &mut Transaction<'_, Any>,
    proof: &DpopProofReceipt,
) -> Result<bool, DomainError> {
    let existing: Option<String> = sqlx::query_scalar(
        "SELECT jti_hash FROM agent_dpop_proofs WHERE jkt = $1 AND jti_hash = $2",
    )
    .bind(&proof.jkt)
    .bind(&proof.jti_hash)
    .fetch_optional(&mut **tx)
    .await
    .map_err(db_error)?;
    Ok(existing.is_some())
}

async fn consume_proof(
    tx: &mut Transaction<'_, Any>,
    workspace: WorkspaceId,
    proof: &DpopProofReceipt,
    now: i64,
) -> Result<(), DomainError> {
    let inserted = sqlx::query("INSERT INTO agent_dpop_proofs (jkt, jti_hash, workspace_id, accepted_at, retain_until) VALUES ($1, $2, $3, $4, $5) ON CONFLICT (jkt, jti_hash) DO NOTHING")
        .bind(&proof.jkt).bind(&proof.jti_hash).bind(workspace.to_string()).bind(now).bind(now + DPOP_REPLAY_RETENTION_SECONDS)
        .execute(&mut **tx).await.map_err(db_error)?;
    if inserted.rows_affected() != 1 {
        return Err(replay_error());
    }
    Ok(())
}

enum NonceResult {
    Valid,
    Challenge(DpopNonceChallenge),
    Denied(DomainError),
}

async fn check_nonce(
    tx: &mut Transaction<'_, Any>,
    workspace: WorkspaceId,
    context: &str,
    proof: &DpopProofReceipt,
    now: i64,
    replay: &DpopReplayPolicy,
) -> Result<NonceResult, DomainError> {
    if let Some(nonce) = &proof.nonce {
        let row = sqlx::query("SELECT jkt, workspace_id, context, created_at, expires_at FROM agent_dpop_nonces WHERE nonce_hash = $1")
            .bind(hash_token(nonce)).fetch_optional(&mut **tx).await.map_err(db_error)?;
        if let Some(row) = row {
            let valid = (|| -> Result<bool, DomainError> {
                Ok(row.try_get::<String, _>(0).map_err(db_error)? == proof.jkt
                    && row.try_get::<String, _>(1).map_err(db_error)? == workspace.to_string()
                    && row.try_get::<String, _>(2).map_err(db_error)? == context
                    && row.try_get::<i64, _>(3).map_err(db_error)? <= now
                    && row.try_get::<i64, _>(4).map_err(db_error)? > now)
            })()?;
            if valid {
                return Ok(NonceResult::Valid);
            }
        }
    }
    if !has_capacity(tx, QuotaTable::Nonces, workspace, &proof.jkt, replay).await? {
        return Ok(NonceResult::Denied(capacity_error()));
    }
    // UUID v4 uses the OS CSPRNG; two values provide 244 random bits. This
    // public challenge is returned once and only its digest reaches storage.
    let nonce = format!(
        "{}{}",
        uuid::Uuid::new_v4().simple(),
        uuid::Uuid::new_v4().simple()
    );
    let expires_at = now + DPOP_NONCE_TTL_SECONDS;
    sqlx::query("INSERT INTO agent_dpop_nonces (nonce_hash, jkt, workspace_id, context, created_at, expires_at) VALUES ($1, $2, $3, $4, $5, $6)")
        .bind(hash_token(&nonce)).bind(&proof.jkt).bind(workspace.to_string()).bind(context).bind(now).bind(expires_at)
        .execute(&mut **tx).await.map_err(db_error)?;
    Ok(NonceResult::Challenge(DpopNonceChallenge {
        nonce,
        expires_at,
    }))
}

#[derive(Clone, Copy)]
enum QuotaTable {
    Proofs,
    Nonces,
}

async fn has_capacity(
    tx: &mut Transaction<'_, Any>,
    table: QuotaTable,
    workspace: WorkspaceId,
    jkt: &str,
    replay: &DpopReplayPolicy,
) -> Result<bool, DomainError> {
    let (global_sql, workspace_sql, jkt_sql, global_max, workspace_max, jkt_max) = match table {
        QuotaTable::Proofs => (
            "SELECT COUNT(*) FROM agent_dpop_proofs",
            "SELECT COUNT(*) FROM agent_dpop_proofs WHERE workspace_id = $1",
            "SELECT COUNT(*) FROM agent_dpop_proofs WHERE jkt = $1",
            replay.limits().global_proofs,
            replay.limits().workspace_proofs,
            replay.limits().jkt_proofs,
        ),
        QuotaTable::Nonces => (
            "SELECT COUNT(*) FROM agent_dpop_nonces",
            "SELECT COUNT(*) FROM agent_dpop_nonces WHERE workspace_id = $1",
            "SELECT COUNT(*) FROM agent_dpop_nonces WHERE jkt = $1",
            replay.limits().global_nonces,
            replay.limits().workspace_nonces,
            replay.limits().jkt_nonces,
        ),
    };
    let global: i64 = sqlx::query_scalar(global_sql)
        .fetch_one(&mut **tx)
        .await
        .map_err(db_error)?;
    let by_workspace: i64 = sqlx::query_scalar(workspace_sql)
        .bind(workspace.to_string())
        .fetch_one(&mut **tx)
        .await
        .map_err(db_error)?;
    let by_key: i64 = sqlx::query_scalar(jkt_sql)
        .bind(jkt)
        .fetch_one(&mut **tx)
        .await
        .map_err(db_error)?;
    Ok(global < i64::from(global_max)
        && by_workspace < i64::from(workspace_max)
        && by_key < i64::from(jkt_max))
}

async fn touch_key(
    tx: &mut Transaction<'_, Any>,
    id: ClientKeyId,
    now: i64,
) -> Result<(), DomainError> {
    sqlx::query("UPDATE client_keys SET last_used_at = $1 WHERE id = $2")
        .bind(epoch_text(now)?)
        .bind(id.to_string())
        .execute(&mut **tx)
        .await
        .map_err(db_error)?;
    Ok(())
}

fn parse_epoch(text: &str) -> Result<i64, DomainError> {
    let time = OffsetDateTime::parse(text, &time::format_description::well_known::Rfc3339)
        .map_err(|_| invalid_session())?;
    if time.nanosecond() != 0 {
        return Err(invalid_session());
    }
    Ok(time.unix_timestamp())
}
fn epoch_text(epoch: i64) -> Result<String, DomainError> {
    OffsetDateTime::from_unix_timestamp(epoch)
        .map_err(|_| DomainError::internal())?
        .format(&time::format_description::well_known::Rfc3339)
        .map_err(|_| DomainError::internal())
}
fn invalid_key() -> DomainError {
    DomainError::auth_required("invalid or revoked DPoP client key")
}
fn invalid_session() -> DomainError {
    DomainError::auth_required("invalid JWT session authorization")
}
fn invalid_proof() -> DomainError {
    DomainError::auth_required("invalid DPoP proof")
}
fn replay_error() -> DomainError {
    DomainError::auth_required("DPoP proof has already been consumed")
}
fn capacity_error() -> DomainError {
    DomainError::new(
        ErrorCode::RateLimited,
        "DPoP authentication capacity is exhausted",
    )
}
fn db_error(_: sqlx::Error) -> DomainError {
    tracing::error!("Agent identity persistence operation failed");
    DomainError::internal()
}
