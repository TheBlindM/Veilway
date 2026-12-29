//! Sender-bound pairing. All transitions share database admission locks.
use crate::agent_identity::{admit_enrollment_proof, lock_guard, observe_time};
use crate::{AdminMutationContext, DatabaseStore};
use hmac::{Hmac, Mac};
use serde::{Deserialize, Serialize};
use sha2::Sha256;
use sqlx::{Acquire, Any, Row, Transaction};
use veilway_domain::*;

fn db(_: sqlx::Error) -> DomainError {
    DomainError::internal()
}
fn encode<T: Serialize>(v: &T) -> Result<String, DomainError> {
    serde_json::to_string(v).map_err(|_| DomainError::internal())
}
fn decode<T: serde::de::DeserializeOwned>(v: &str) -> Result<T, DomainError> {
    serde_json::from_str(v).map_err(|_| DomainError::internal())
}
fn denied() -> DomainError {
    DomainError::auth_required("Device registration is unavailable. Run veilway login again.")
}

#[derive(Clone)]
pub struct StartEnrollment {
    pub workspace: Workspace,
    pub registration_id: String,
    pub device_name: String,
    pub client_name: String,
    pub public_key_jwk: serde_json::Value,
    pub device_code_hash: String,
    pub requested_user_id: Option<UserId>,
}
#[derive(Serialize, Deserialize)]
struct EnrollmentRecord {
    enrollment: DeviceEnrollment,
    last_poll_at: Option<i64>,
    poll_interval: i64,
}

pub(crate) async fn limit(
    tx: &mut Transaction<'_, Any>,
    bucket: &str,
    now: i64,
    window: i64,
    maximum: i64,
) -> Result<(), DomainError> {
    sqlx::query("DELETE FROM agent_enrollment_limits WHERE window_started_at < $1")
        .bind(now - 3600)
        .execute(&mut **tx)
        .await
        .map_err(db)?;
    let row = sqlx::query(
        "SELECT window_started_at, attempts FROM agent_enrollment_limits WHERE bucket = $1",
    )
    .bind(bucket)
    .fetch_optional(&mut **tx)
    .await
    .map_err(db)?;
    let (start, count) = match row {
        Some(r) => (
            r.try_get::<i64, _>(0).map_err(db)?,
            r.try_get::<i64, _>(1).map_err(db)?,
        ),
        None => (now, 0),
    };
    let (start, count) = if now >= start + window {
        (now, 1)
    } else {
        (start, count + 1)
    };
    if count > maximum {
        return Err(DomainError::new(
            ErrorCode::RateLimited,
            "Too many device pairing requests. Try again later.",
        ));
    }
    sqlx::query("INSERT INTO agent_enrollment_limits (bucket, window_started_at, attempts) VALUES ($1,$2,$3) ON CONFLICT(bucket) DO UPDATE SET window_started_at=$2, attempts=$3")
        .bind(bucket).bind(start).bind(count).execute(&mut **tx).await.map_err(db)?;
    Ok(())
}

impl DatabaseStore {
    fn pairing_digest_with(
        key: &crate::MasterKey,
        purpose: &str,
        value: &str,
    ) -> Result<String, DomainError> {
        let mut mac =
            Hmac::<Sha256>::new_from_slice(key.as_bytes()).map_err(|_| DomainError::internal())?;
        mac.update(purpose.as_bytes());
        mac.update(&[0]);
        mac.update(value.as_bytes());
        Ok(mac
            .finalize()
            .into_bytes()
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect())
    }
    fn pairing_digest(&self, purpose: &str, value: &str) -> Result<String, DomainError> {
        let ring = self.keyring().map_err(|_| DomainError::internal())?;
        Self::pairing_digest_with(ring.primary(), purpose, value)
    }
    fn pairing_digests(&self, purpose: &str, value: &str) -> Result<Vec<String>, DomainError> {
        let ring = self.keyring().map_err(|_| DomainError::internal())?;
        ring.keys()
            .map(|key| Self::pairing_digest_with(key, purpose, value))
            .collect()
    }
    pub fn enrollment_user_code(
        &self,
        workspace: WorkspaceId,
        registration: &str,
        jkt: &str,
    ) -> Result<String, DomainError> {
        let digest = self.pairing_digest(
            "veilway-device-display-v1",
            &format!("{workspace}:{registration}:{jkt}"),
        )?;
        let alphabet = b"ABCDEFGHJKLMNPQRSTUVWXYZ23456789";
        let mut code = String::new();
        for i in 0..8 {
            if i == 4 {
                code.push('-');
            }
            let byte = u8::from_str_radix(&digest[i * 2..i * 2 + 2], 16)
                .map_err(|_| DomainError::internal())?;
            code.push(alphabet[(byte as usize) % alphabet.len()] as char);
        }
        Ok(code)
    }
    pub async fn start_device_enrollment(
        &self,
        input: StartEnrollment,
        proof: &DpopProofReceipt,
        replay: &DpopReplayPolicy,
    ) -> Result<DpopOutcome<DeviceEnrollment>, DomainError> {
        if let Some(user) = input.requested_user_id
            && input.workspace.slug != format!("ws-{user}")
        {
            return Err(DomainError::validation(
                "Use the personal workspace for account pairing",
            ));
        }
        uuid::Uuid::parse_str(&input.registration_id)
            .map_err(|_| DomainError::validation("Invalid registration identifier"))?;
        for name in [&input.device_name, &input.client_name] {
            if name.trim().is_empty() || name.len() > 128 || name.chars().any(char::is_control) {
                return Err(DomainError::validation(
                    "Device and client names must be 1..128 bytes",
                ));
            }
        }
        let _writer = self.writer.lock().await;
        let mut tx = self.pool.begin().await.map_err(db)?;
        lock_guard(&mut tx).await?;
        crate::capability_quota::lock_workspace(&mut tx, input.workspace.id).await?;
        let now = observe_time(&mut tx).await?;
        let outcome = async {
            let mut tx = tx.begin().await.map_err(db)?;
        if let Some(nonce) =
            admit_enrollment_proof(&mut tx, input.workspace.id, proof, now, replay).await?
        {
            tx.commit().await.map_err(db)?;
            return Ok(DpopOutcome::UseNonce(nonce));
        }
        limit(&mut tx, "device-start-global", now, 60, 200).await?;
        limit(
            &mut tx,
            &format!("device-start:{}:{}", input.workspace.id, proof.jkt),
            now,
            600,
            6,
        )
        .await?;
        sqlx::query("DELETE FROM agent_device_enrollments WHERE expires_at < $1")
            .bind(now - 600)
            .execute(&mut *tx)
            .await
            .map_err(db)?;
        let prior:Option<String>=sqlx::query_scalar("SELECT record FROM agent_device_enrollments WHERE workspace_id=$1 AND jkt=$2 AND registration_id=$3")
            .bind(input.workspace.id.to_string()).bind(&proof.jkt).bind(&input.registration_id).fetch_optional(&mut *tx).await.map_err(db)?;
        let enrollment = if let Some(raw) = prior {
            let record: EnrollmentRecord = decode(&raw)?;
            if record.enrollment.expires_at <= now
                || record.enrollment.status == EnrollmentStatus::Rejected
                || record.enrollment.requested_user_id != input.requested_user_id
            {
                return Err(denied());
            }
            let code = self.enrollment_user_code(
                record.enrollment.workspace_id,
                &record.enrollment.registration_id,
                &proof.jkt,
            )?;
            let digest = self.pairing_digest("veilway-device-lookup-v1", &code)?;
            sqlx::query("UPDATE agent_device_enrollments SET device_code_hash=$1, user_code_digest=$2 WHERE id=$3")
                .bind(&input.device_code_hash)
                .bind(&digest)
                .bind(&record.enrollment.id)
                .execute(&mut *tx)
                .await
                .map_err(db)?;
            record.enrollment
        } else {
            let count: i64 = sqlx::query_scalar(
                "SELECT COUNT(*) FROM agent_device_enrollments WHERE expires_at>$1",
            )
            .bind(now)
            .fetch_one(&mut *tx)
            .await
            .map_err(db)?;
            if count >= 1000 {
                return Err(DomainError::new(
                    ErrorCode::RateLimited,
                    "Device pairing capacity reached",
                ));
            }
            let enrollment = DeviceEnrollment {
                id: uuid::Uuid::new_v4().to_string(),
                workspace_id: input.workspace.id,
                workspace_slug: input.workspace.slug,
                registration_id: input.registration_id,
                device_name: input.device_name,
                client_name: input.client_name,
                jkt: proof.jkt.clone(),
                public_key_jwk: input.public_key_jwk,
                status: EnrollmentStatus::Pending,
                version: 1,
                created_at: now,
                expires_at: now + 600,
                requested_user_id: input.requested_user_id,
                owner_user_id: None,
                approved_by: None,
                access_expires_at: None,
                installation_id: None,
            };
            let code = self.enrollment_user_code(
                enrollment.workspace_id,
                &enrollment.registration_id,
                &proof.jkt,
            )?;
            let digest = self.pairing_digest("veilway-device-lookup-v1", &code)?;
            sqlx::query("INSERT INTO agent_device_enrollments (id,workspace_id,registration_id,jkt,device_code_hash,user_code_digest,expires_at,record) VALUES ($1,$2,$3,$4,$5,$6,$7,$8)")
                .bind(&enrollment.id).bind(enrollment.workspace_id.to_string()).bind(&enrollment.registration_id).bind(&proof.jkt)
                .bind(&input.device_code_hash).bind(digest).bind(enrollment.expires_at)
                .bind(encode(&EnrollmentRecord{enrollment:enrollment.clone(),last_poll_at:None,poll_interval:5})?).execute(&mut *tx).await.map_err(db)?;
            enrollment
        };
        tx.commit().await.map_err(db)?;
        Ok(DpopOutcome::Granted(enrollment))
        }.await;
        crate::agent_identity::finish_observed_transaction(tx, outcome).await
    }
    pub async fn poll_device_enrollment(
        &self,
        id: &str,
        device_code_hash: &str,
        proof: &DpopProofReceipt,
        replay: &DpopReplayPolicy,
        policy: &ClientKeySessionPolicy,
    ) -> Result<DpopOutcome<serde_json::Value>, DomainError> {
        let _writer = self.writer.lock().await;
        let mut tx = self.pool.begin().await.map_err(db)?;
        lock_guard(&mut tx).await?;
        let raw:Option<String>=sqlx::query_scalar("SELECT record FROM agent_device_enrollments WHERE id=$1 AND device_code_hash=$2 AND jkt=$3")
            .bind(id).bind(device_code_hash).bind(&proof.jkt).fetch_optional(&mut *tx).await.map_err(db)?;
        let mut r: EnrollmentRecord = decode(&raw.ok_or_else(denied)?)?;
        crate::capability_quota::lock_workspace(&mut tx, r.enrollment.workspace_id).await?;
        let now = observe_time(&mut tx).await?;
        let outcome = async {
            let mut tx = tx.begin().await.map_err(db)?;
        if let Some(nonce) =
            admit_enrollment_proof(&mut tx, r.enrollment.workspace_id, proof, now, replay).await?
        {
            tx.commit().await.map_err(db)?;
            return Ok(DpopOutcome::UseNonce(nonce));
        }
        limit(&mut tx, "device-poll-global", now, 60, 2000).await?;
        if r.enrollment.expires_at > now
            && matches!(
                r.enrollment.status,
                EnrollmentStatus::Approved | EnrollmentStatus::Consumed
            )
        {
            if let Some(user) = r.enrollment.owner_user_id {
                crate::workspace_members::member_role_tx(&mut tx, r.enrollment.workspace_id, user).await?;
            } else if has_local_accounts(&mut tx).await? {
                return Err(DomainError::capability_denied("Pair again using your Agent configuration"));
            }
            let installation = if let Some(id) = r.enrollment.installation_id {
                validate_installation(&mut tx,id,now).await?;
                load_installation(&mut tx, id).await?.installation
            } else {
                let id = AgentId::new();
                let created = time::OffsetDateTime::from_unix_timestamp(now)
                    .map_err(|_| DomainError::internal())?;
                let key = ClientKey {
                    id: ClientKeyId::new(),
                    workspace_id: r.enrollment.workspace_id,
                    agent_id: Some(id),
                    label: r.enrollment.device_name.clone(),
                    key_hash: hash_token(&format!(
                        "{}{}",
                        uuid::Uuid::new_v4(),
                        uuid::Uuid::new_v4()
                    )),
                    created_at: created,
                    revoked_at: None,
                    last_used_at: None,
                    session_policy: Some(policy.clone()),
                    dpop_jkt: Some(proof.jkt.clone()),
                };
                sqlx::query(
                    "INSERT INTO agents (id,workspace_id,name,created_at) VALUES ($1,$2,$3,$4)",
                )
                .bind(id.to_string())
                .bind(r.enrollment.workspace_id.to_string())
                .bind(format!("installation-{id}"))
                .bind(crate::store::fmt_time(&created))
                .execute(&mut *tx)
                .await
                .map_err(db)?;
                crate::store::insert_client_key(&mut tx, &key).await?;
                let capability_id = CapabilityId::new();
                let initial_expiry = r
                    .enrollment
                    .access_expires_at
                    .unwrap_or(now + 300)
                    .min(now + 300);
                sqlx::query("INSERT INTO capabilities (id,workspace_id,agent_id,tool_patterns,resource_constraints,approval_required,expires_at,created_at) VALUES ($1,$2,$3,$4,$5,$6,$7,$8)")
                    .bind(capability_id.to_string()).bind(r.enrollment.workspace_id.to_string()).bind(id.to_string())
                    .bind(encode(&vec!["applications.list","applications.describe"])?).bind(encode(&serde_json::json!({}))?)
                    .bind("[]").bind(timestamp(initial_expiry)?).bind(timestamp(now)?).execute(&mut *tx).await.map_err(db)?;
                let installation = Installation {
                    version: 1,
                    id,
                    workspace_id: r.enrollment.workspace_id,
                    workspace_slug: r.enrollment.workspace_slug.clone(),
                    device_name: r.enrollment.device_name.clone(),
                    client_name: r.enrollment.client_name.clone(),
                    recent_client_types: Vec::new(),
                    jkt: proof.jkt.clone(),
                    public_key_jwk: r.enrollment.public_key_jwk.clone(),
                    status: InstallationStatus::Active,
                    owner_user_id: r.enrollment.owner_user_id,
                    approved_by: r
                        .enrollment
                        .approved_by
                        .clone()
                        .ok_or_else(DomainError::internal)?,
                    created_at: now,
                    last_seen_at: None,
                    expires_at: r.enrollment.access_expires_at,
                    revoked_at: None,
                };
                let record = InstallationRecord {
                    installation: installation.clone(),
                    key_id: key.id,
                    capability_id,
                };
                sqlx::query(
                    "INSERT INTO agent_installations (id,workspace_id,record) VALUES ($1,$2,$3)",
                )
                .bind(id.to_string())
                .bind(installation.workspace_id.to_string())
                .bind(encode(&record)?)
                .execute(&mut *tx)
                .await
                .map_err(db)?;
                if let Some(uid) = installation.owner_user_id
                {
                    sqlx::query("INSERT INTO agent_installation_owners(installation_id,user_id) VALUES($1,$2) ON CONFLICT(installation_id) DO NOTHING")
                        .bind(id.to_string())
                        .bind(uid.to_string())
                        .execute(&mut *tx)
                        .await
                        .map_err(db)?;
                }
                r.enrollment.status = EnrollmentStatus::Consumed;
                r.enrollment.expires_at = now + 600;
                r.enrollment.installation_id = Some(id);
                r.enrollment.version += 1;
                let actor = AdminMutationContext {
                    issuer: "veilway:device-enrollment".into(),
                    subject: proof.jkt.clone(),
                    session_id: None,
                    request_id: r.enrollment.registration_id.clone(),
                    method: "POST".into(),
                    route_template: "/api/v1/device-enrollments/token".into(),
                };
                audit(
                    &mut tx,
                    installation.workspace_id,
                    Some(capability_id),
                    &actor,
                    "installation.created",
                    now,
                )
                .await?;
                installation
            };
            if installation.status != InstallationStatus::Active
                || installation.expires_at.is_some_and(|at| at <= now)
            {
                return Err(denied());
            }
            save_enrollment(&mut tx, &r).await?;
            tx.commit().await.map_err(db)?;
            return Ok(DpopOutcome::Granted(
                serde_json::json!({"status":"approved","installation":installation}),
            ));
        }
        let status = if r.enrollment.expires_at <= now {
            "expired"
        } else if r.enrollment.status == EnrollmentStatus::Rejected {
            "rejected"
        } else if r.last_poll_at.is_some_and(|at| now < at + r.poll_interval) {
            r.poll_interval = (r.poll_interval + 5).min(60);
            "slow_down"
        } else {
            "pending"
        };
        r.last_poll_at = Some(now);
        sqlx::query("UPDATE agent_device_enrollments SET record=$1,expires_at=$3 WHERE id=$2")
            .bind(encode(&r)?)
            .bind(id)
            .bind(r.enrollment.expires_at)
            .execute(&mut *tx)
            .await
            .map_err(db)?;
        tx.commit().await.map_err(db)?;
        Ok(DpopOutcome::Granted(
            serde_json::json!({"status":status,"interval":r.poll_interval}),
        ))
        }.await;
        crate::agent_identity::finish_observed_transaction(tx, outcome).await
    }
    pub async fn list_installations(
        &self,
        workspace: WorkspaceId,
    ) -> Result<Vec<Installation>, DomainError> {
        let rows: Vec<String> = sqlx::query_scalar(
            "SELECT record FROM agent_installations WHERE workspace_id=$1 ORDER BY id DESC",
        )
        .bind(workspace.to_string())
        .fetch_all(&self.pool)
        .await
        .map_err(db)?;
        let mut installations: Vec<Installation> = rows
            .into_iter()
            .map(|s| decode::<InstallationRecord>(&s).map(|r| r.installation))
            .collect::<Result<_, _>>()?;
        if !installations.is_empty() {
            let client_rows = sqlx::query(
                "SELECT installation_id, client_type, MAX(last_seen_at) AS latest_seen \
                 FROM agent_runtime_sessions \
                 WHERE workspace_id = $1 \
                 GROUP BY installation_id, client_type \
                 ORDER BY latest_seen DESC, client_type ASC",
            )
            .bind(workspace.to_string())
            .fetch_all(&self.pool)
            .await
            .map_err(db)?;
            let mut by_installation: std::collections::HashMap<String, Vec<String>> =
                std::collections::HashMap::new();
            for row in client_rows {
                let installation_id: String = row.try_get(0).map_err(db)?;
                let client_type: String = row.try_get(1).map_err(db)?;
                let entry = by_installation.entry(installation_id).or_default();
                if entry.len() < MAX_RECENT_CLIENT_TYPES {
                    entry.push(client_type);
                }
            }
            for inst in &mut installations {
                if let Some(types) = by_installation.remove(&inst.id.to_string()) {
                    inst.recent_client_types = types;
                }
            }
        }
        Ok(installations)
    }
}

const MAX_RECENT_CLIENT_TYPES: usize = 16;

fn timestamp(epoch: i64) -> Result<String, DomainError> {
    Ok(crate::store::fmt_time(
        &time::OffsetDateTime::from_unix_timestamp(epoch).map_err(|_| DomainError::internal())?,
    ))
}
async fn save_enrollment(
    tx: &mut Transaction<'_, Any>,
    r: &EnrollmentRecord,
) -> Result<(), DomainError> {
    sqlx::query("UPDATE agent_device_enrollments SET record=$1,expires_at=$3 WHERE id=$2")
        .bind(encode(r)?)
        .bind(&r.enrollment.id)
        .bind(r.enrollment.expires_at)
        .execute(&mut **tx)
        .await
        .map_err(db)?;
    Ok(())
}
pub(crate) async fn load_installation(
    tx: &mut Transaction<'_, Any>,
    id: AgentId,
) -> Result<InstallationRecord, DomainError> {
    let raw: Option<String> =
        sqlx::query_scalar("SELECT record FROM agent_installations WHERE id=$1")
            .bind(id.to_string())
            .fetch_optional(&mut **tx)
            .await
            .map_err(db)?;
    decode(&raw.ok_or_else(|| DomainError::auth_required("Device is not registered"))?)
}
async fn audit(
    tx: &mut Transaction<'_, Any>,
    workspace: WorkspaceId,
    capability: Option<CapabilityId>,
    actor: &AdminMutationContext,
    action: &str,
    now: i64,
) -> Result<(), DomainError> {
    crate::admin_auth::insert_admin_event(
        &mut *tx,
        &crate::AdminAuthEvent {
            id: uuid::Uuid::now_v7().to_string(),
            issuer: Some(actor.issuer.clone()),
            subject: Some(actor.subject.clone()),
            session_id: actor.session_id.clone(),
            action: action.into(),
            outcome: "success".into(),
            method: Some(actor.method.clone()),
            route: Some(actor.route_template.clone()),
            request_id: actor.request_id.clone(),
            occurred_at: now,
            workspace_id: Some(workspace),
            capability_id: capability,
        },
    )
    .await
}

impl DatabaseStore {
    pub async fn lookup_device_enrollment(
        &self,
        code: &str,
        actor: &AdminMutationContext,
    ) -> Result<DeviceEnrollment, DomainError> {
        let clean = code.trim().to_ascii_uppercase().replace('-', "");
        if clean.len() != 8 || !clean.bytes().all(|b| b.is_ascii_alphanumeric()) {
            return Err(DomainError::not_found("Pairing request not found"));
        }
        let code = format!("{}-{}", &clean[..4], &clean[4..]);
        let digests = self.pairing_digests("veilway-device-lookup-v1", &code)?;
        let _writer = self.writer.lock().await;
        let mut tx = self.pool.begin().await.map_err(db)?;
        lock_guard(&mut tx).await?;
        let now = observe_time(&mut tx).await?;
        let outcome = async {
            let mut tx = tx.begin().await.map_err(db)?;
        limit(
            &mut tx,
            &format!(
                "device-lookup:{}",
                hash_token(&format!("{}:{}", actor.issuer, actor.subject))
            ),
            now,
            60,
            30,
        )
        .await?;
        let mut raw: Option<String> = None;
        for digest in &digests {
            raw = sqlx::query_scalar(
                "SELECT record FROM agent_device_enrollments WHERE user_code_digest=$1 AND expires_at>$2",
            )
            .bind(digest)
            .bind(now)
            .fetch_optional(&mut *tx)
            .await
            .map_err(db)?;
            if raw.is_some() {
                break;
            }
        }
        let enrollment=decode::<EnrollmentRecord>(&raw.ok_or_else(||DomainError::not_found("Pairing request not found or expired"))?)?.enrollment;
        authorize_device_management(&mut tx, enrollment.workspace_id, enrollment.requested_user_id, actor).await?;
        tx.commit().await.map_err(db)?;
        Ok(enrollment)
        }.await;
        crate::agent_identity::finish_observed_transaction(tx, outcome).await
    }
    pub async fn decide_device_enrollment(
        &self,
        id: &str,
        version: i64,
        allow: bool,
        ttl_days: Option<u32>,
        actor: &AdminMutationContext,
    ) -> Result<DeviceEnrollment, DomainError> {
        if ttl_days.is_some_and(|days| !(1..=30).contains(&days)) {
            return Err(DomainError::validation(
                "Access lifetime must be 1..30 days",
            ));
        }
        let _writer = self.writer.lock().await;
        let mut tx = self.pool.begin().await.map_err(db)?;
        lock_guard(&mut tx).await?;
        let raw: Option<String> =
            sqlx::query_scalar("SELECT record FROM agent_device_enrollments WHERE id=$1")
                .bind(id)
                .fetch_optional(&mut *tx)
                .await
                .map_err(db)?;
        let mut r: EnrollmentRecord =
            decode(&raw.ok_or_else(|| DomainError::not_found("Pairing request not found"))?)?;
        crate::capability_quota::lock_workspace(&mut tx, r.enrollment.workspace_id).await?;
        let now = observe_time(&mut tx).await?;
        let outcome = async {
            let mut tx = tx.begin().await.map_err(db)?;
            if r.enrollment.version != version
                || r.enrollment.status != EnrollmentStatus::Pending
                || r.enrollment.expires_at <= now
            {
                return Err(DomainError::new(
                    ErrorCode::Conflict,
                    "Pairing request changed or expired. Review it again.",
                ));
            }
            authorize_device_management(
                &mut tx,
                r.enrollment.workspace_id,
                r.enrollment.requested_user_id,
                actor,
            )
            .await?;
            let action = if allow {
                r.enrollment.owner_user_id = r.enrollment.requested_user_id;
                r.enrollment.approved_by = Some(DeviceApprover {
                    issuer: actor.issuer.clone(),
                    subject: actor.subject.clone(),
                });
                r.enrollment.access_expires_at = ttl_days.map(|days| now + i64::from(days) * 86400);
                r.enrollment.status = EnrollmentStatus::Approved;
                "device_enrollment.approved"
            } else {
                r.enrollment.status = EnrollmentStatus::Rejected;
                "device_enrollment.rejected"
            };
            r.enrollment.version += 1;
            save_enrollment(&mut tx, &r).await?;
            audit(&mut tx, r.enrollment.workspace_id, None, actor, action, now).await?;
            tx.commit().await.map_err(db)?;
            Ok(r.enrollment)
        }
        .await;
        crate::agent_identity::finish_observed_transaction(tx, outcome).await
    }
    pub async fn get_installation(&self, id: AgentId) -> Result<InstallationRecord, DomainError> {
        let raw: Option<String> =
            sqlx::query_scalar("SELECT record FROM agent_installations WHERE id=$1")
                .bind(id.to_string())
                .fetch_optional(&self.pool)
                .await
                .map_err(db)?;
        decode(&raw.ok_or_else(|| DomainError::not_found("Installation not found"))?)
    }
    pub async fn revoke_installation(
        &self,
        workspace: WorkspaceId,
        id: AgentId,
        actor: &AdminMutationContext,
    ) -> Result<Installation, DomainError> {
        let _writer = self.writer.lock().await;
        let mut tx = self.pool.begin().await.map_err(db)?;
        lock_guard(&mut tx).await?;
        crate::capability_quota::lock_workspace(&mut tx, workspace).await?;
        let mut r = load_installation(&mut tx, id).await?;
        if r.installation.workspace_id != workspace {
            return Err(DomainError::not_found("Installation not found"));
        }
        authorize_device_management(&mut tx, workspace, r.installation.owner_user_id, actor)
            .await?;
        let now = observe_time(&mut tx).await?;
        let outcome = async {
            let mut tx = tx.begin().await.map_err(db)?;
            revoke_installation_state(&mut tx, &mut r, now).await?;
            audit(
                &mut tx,
                workspace,
                Some(r.capability_id),
                actor,
                "installation.revoked",
                now,
            )
            .await?;
            r.installation.recent_client_types = sqlx::query_scalar(
                "SELECT client_type FROM agent_runtime_sessions \
                 WHERE workspace_id = $1 AND installation_id = $2 \
                 GROUP BY client_type \
                 ORDER BY MAX(last_seen_at) DESC, client_type ASC \
                 LIMIT $3",
            )
            .bind(workspace.to_string())
            .bind(id.to_string())
            .bind(MAX_RECENT_CLIENT_TYPES as i64)
            .fetch_all(&mut *tx)
            .await
            .map_err(db)?;
            tx.commit().await.map_err(db)?;
            Ok(r.installation)
        }
        .await;
        let installation = crate::agent_identity::finish_observed_transaction(tx, outcome).await?;
        self.revocations.revoke_device(id);
        drop(_writer);
        Ok(installation)
    }
}

async fn has_local_accounts(tx: &mut Transaction<'_, Any>) -> Result<bool, DomainError> {
    let count: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM local_users")
        .fetch_one(&mut **tx)
        .await
        .map_err(db)?;
    Ok(count > 0)
}

async fn authorize_device_management(
    tx: &mut Transaction<'_, Any>,
    workspace: WorkspaceId,
    account: Option<UserId>,
    actor: &AdminMutationContext,
) -> Result<(), DomainError> {
    if let Some(account) = account {
        if actor.issuer == "veilway:local" && actor.subject == account.to_string() {
            crate::workspace_members::member_role_tx(tx, workspace, account).await?;
            return Ok(());
        }
    } else if actor.issuer != "veilway:local" && !has_local_accounts(tx).await? {
        return Ok(());
    }
    Err(DomainError::capability_denied(
        "Sign in with the account selected in your Agent configuration",
    ))
}

pub(crate) async fn validate_installation(
    tx: &mut Transaction<'_, Any>,
    agent: AgentId,
    now: i64,
) -> Result<(), DomainError> {
    let raw: Option<String> =
        sqlx::query_scalar("SELECT record FROM agent_installations WHERE id=$1")
            .bind(agent.to_string())
            .fetch_optional(&mut **tx)
            .await
            .map_err(db)?;
    if let Some(raw) = raw {
        let r: InstallationRecord = decode(&raw)?;
        if r.installation.status != InstallationStatus::Active {
            return Err(DomainError::new(
                ErrorCode::InstallationRevoked,
                "Installation was revoked. Register a new device with explicit browser approval.",
            ));
        }
        if r.installation.expires_at.is_some_and(|at| at <= now) {
            return Err(DomainError::new(
                ErrorCode::InstallationExpired,
                "Installation access expired. Register a new device with explicit browser approval.",
            ));
        }
        let owner_row = sqlx::query(
            "SELECT o.revoked_at, u.active AS user_active \
             FROM agent_installation_owners o \
             JOIN local_users u ON u.id = o.user_id \
             WHERE o.installation_id = $1",
        )
        .bind(agent.to_string())
        .fetch_optional(&mut **tx)
        .await
        .map_err(db)?;
        if let Some(row) = owner_row {
            let revoked_at: Option<i64> = row.get("revoked_at");
            let user_active: i64 = row.get("user_active");
            if revoked_at.is_some() || user_active != 1 {
                return Err(DomainError::new(
                    ErrorCode::InstallationRevoked,
                    "The device account is no longer active",
                ));
            }
        } else if has_local_accounts(tx).await? {
            return Err(DomainError::new(
                ErrorCode::InstallationRevoked,
                "Pair again using your Agent configuration",
            ));
        }
    } else if has_local_accounts(tx).await? {
        return Err(DomainError::capability_denied(
            "An enrolled user device is required",
        ));
    }
    Ok(())
}
pub(crate) async fn renew_installation_capability(
    tx: &mut Transaction<'_, Any>,
    agent: AgentId,
    expires: i64,
) -> Result<(), DomainError> {
    let raw: Option<String> =
        sqlx::query_scalar("SELECT record FROM agent_installations WHERE id=$1")
            .bind(agent.to_string())
            .fetch_optional(&mut **tx)
            .await
            .map_err(db)?;
    if let Some(raw) = raw {
        let r: InstallationRecord = decode(&raw)?;
        let expires = r
            .installation
            .expires_at
            .map_or(expires, |at| at.min(expires));
        let updated=sqlx::query("UPDATE capabilities SET expires_at=CASE WHEN expires_at>$1 THEN expires_at ELSE $1 END WHERE id=$2 AND workspace_id=$3 AND agent_id=$4 AND revoked_at IS NULL")
            .bind(timestamp(expires)?).bind(r.capability_id.to_string()).bind(r.installation.workspace_id.to_string()).bind(agent.to_string()).execute(&mut **tx).await.map_err(db)?;
        if updated.rows_affected() != 1 {
            return Err(DomainError::capability_denied(
                "Installation access has been revoked",
            ));
        }
    }
    Ok(())
}

pub(crate) async fn attach_runtime(
    tx: &mut Transaction<'_, Any>,
    request: &JwtSessionIssueRequest,
    runtime: &DeviceRuntimeRequest,
    now: i64,
) -> Result<(), DomainError> {
    uuid::Uuid::parse_str(&runtime.id)
        .map_err(|_| DomainError::validation("Invalid runtime session identifier"))?;
    if runtime.client_type.trim().is_empty()
        || runtime.client_type.len() > 128
        || runtime.client_type.chars().any(char::is_control)
    {
        return Err(DomainError::validation("Invalid runtime client name"));
    }
    let mut r = load_installation(tx, request.agent_id).await?;
    if r.installation.workspace_id != request.workspace_id {
        return Err(denied());
    }
    let prior = sqlx::query(
        "SELECT installation_id,ended_at,client_type FROM agent_runtime_sessions WHERE id=$1",
    )
    .bind(&runtime.id)
    .fetch_optional(&mut **tx)
    .await
    .map_err(db)?;
    if let Some(row) = prior {
        if row.try_get::<String, _>(0).map_err(db)? != request.agent_id.to_string()
            || row.try_get::<Option<i64>, _>(1).map_err(db)?.is_some()
            || row.try_get::<String, _>(2).map_err(db)? != runtime.client_type
        {
            return Err(denied());
        }
        sqlx::query("UPDATE agent_runtime_sessions SET last_seen_at=$1 WHERE id=$2")
            .bind(now)
            .bind(&runtime.id)
            .execute(&mut **tx)
            .await
            .map_err(db)?;
    } else {
        sqlx::query("INSERT INTO agent_runtime_sessions (id,installation_id,workspace_id,client_type,started_at,last_seen_at) VALUES ($1,$2,$3,$4,$5,$5)")
            .bind(&runtime.id).bind(request.agent_id.to_string()).bind(request.workspace_id.to_string()).bind(&runtime.client_type).bind(now).execute(&mut **tx).await.map_err(db)?;
    }
    sqlx::query(
        "INSERT INTO agent_runtime_tokens (jwt_session_id,runtime_session_id) VALUES ($1,$2)",
    )
    .bind(request.id.to_string())
    .bind(&runtime.id)
    .execute(&mut **tx)
    .await
    .map_err(db)?;
    r.installation.last_seen_at = Some(now);
    sqlx::query("UPDATE agent_installations SET record=$1 WHERE id=$2")
        .bind(encode(&r)?)
        .bind(request.agent_id.to_string())
        .execute(&mut **tx)
        .await
        .map_err(db)?;
    Ok(())
}

impl DatabaseStore {
    pub async fn sessions_share_runtime(
        &self,
        current: SessionId,
        next: SessionId,
    ) -> Result<bool, DomainError> {
        let count: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM agent_runtime_tokens AS previous_grant
             JOIN agent_runtime_tokens AS next_grant USING (runtime_session_id)
             WHERE previous_grant.jwt_session_id=$1 AND next_grant.jwt_session_id=$2",
        )
        .bind(current.to_string())
        .bind(next.to_string())
        .fetch_one(&self.pool)
        .await
        .map_err(db)?;
        Ok(count == 1)
    }

    pub async fn list_installation_sessions(
        &self,
        workspace: WorkspaceId,
        id: AgentId,
    ) -> Result<Vec<serde_json::Value>, DomainError> {
        let record = self.get_installation(id).await?;
        if record.installation.workspace_id != workspace {
            return Err(DomainError::not_found("Installation not found"));
        }
        let rows=sqlx::query("SELECT id,client_type,started_at,last_seen_at,ended_at FROM agent_runtime_sessions WHERE installation_id=$1 AND workspace_id=$2 ORDER BY started_at DESC LIMIT 100")
            .bind(id.to_string()).bind(workspace.to_string()).fetch_all(&self.pool).await.map_err(db)?;
        rows.into_iter().map(|r|Ok(serde_json::json!({"id":r.try_get::<String,_>(0).map_err(db)?,"client_type":r.try_get::<String,_>(1).map_err(db)?,
            "started_at":r.try_get::<i64,_>(2).map_err(db)?,"last_seen_at":r.try_get::<i64,_>(3).map_err(db)?,"ended_at":r.try_get::<Option<i64>,_>(4).map_err(db)?}))).collect()
    }
    pub async fn end_runtime_session(
        &self,
        id: &str,
        principal: &Principal,
    ) -> Result<(), DomainError> {
        let _writer = self.writer.lock().await;
        let mut tx = self.pool.begin().await.map_err(db)?;
        lock_guard(&mut tx).await?;
        let now = observe_time(&mut tx).await?;
        let outcome = async {
            let mut tx = tx.begin().await.map_err(db)?;
        let updated=sqlx::query("UPDATE agent_runtime_sessions SET ended_at=COALESCE(ended_at,$1) WHERE id=$2 AND installation_id=$3 AND workspace_id=$4")
            .bind(now).bind(id).bind(principal.agent_id.to_string()).bind(principal.workspace_id.to_string()).execute(&mut *tx).await.map_err(db)?;
        if updated.rows_affected() != 1 {
            return Err(DomainError::not_found("Runtime session not found"));
        }
        sqlx::query("UPDATE agent_sessions SET status='revoked',revoked_at=COALESCE(revoked_at,$1) WHERE id IN (SELECT jwt_session_id FROM agent_runtime_tokens WHERE runtime_session_id=$2)")
            .bind(timestamp(now)?).bind(id).execute(&mut *tx).await.map_err(db)?;
        tx.commit().await.map_err(db)?;
        Ok(())
        }.await;
        crate::agent_identity::finish_observed_transaction(tx, outcome).await
    }
}

pub(crate) async fn touch_runtime(
    tx: &mut Transaction<'_, Any>,
    claims: &AgentJwtClaims,
    now: i64,
) -> Result<(), DomainError> {
    let runtime: Option<String> = sqlx::query_scalar(
        "SELECT runtime_session_id FROM agent_runtime_tokens WHERE jwt_session_id=$1",
    )
    .bind(claims.jti.to_string())
    .fetch_optional(&mut **tx)
    .await
    .map_err(db)?;
    if let Some(id) = runtime {
        let touched=sqlx::query("UPDATE agent_runtime_sessions SET last_seen_at=$1 WHERE id=$2 AND installation_id=$3 AND ended_at IS NULL")
            .bind(now).bind(id).bind(claims.sub.to_string()).execute(&mut **tx).await.map_err(db)?;
        if touched.rows_affected() != 1 {
            return Err(DomainError::session_revoked());
        }
        let mut record = load_installation(tx, claims.sub).await?;
        record.installation.last_seen_at = Some(now);
        sqlx::query("UPDATE agent_installations SET record=$1 WHERE id=$2")
            .bind(encode(&record)?)
            .bind(claims.sub.to_string())
            .execute(&mut **tx)
            .await
            .map_err(db)?;
    }
    Ok(())
}

impl DatabaseStore {
    /// Only the requesting sender holding the private polling credential can
    /// retrieve approval qualification; public IDs reveal nothing.
    pub async fn device_enrollment_approver(
        &self,
        id: &str,
        code_hash: &str,
        jkt: &str,
    ) -> Result<Option<DeviceApprover>, DomainError> {
        let raw:Option<String>=sqlx::query_scalar("SELECT record FROM agent_device_enrollments WHERE id=$1 AND device_code_hash=$2 AND jkt=$3")
            .bind(id).bind(code_hash).bind(jkt).fetch_optional(&self.pool).await.map_err(db)?;
        Ok(decode::<EnrollmentRecord>(&raw.ok_or_else(denied)?)?
            .enrollment
            .approved_by)
    }
}

/// Shared lifecycle transition for explicit revocation and member removal.
pub(crate) async fn revoke_installation_state(
    tx: &mut Transaction<'_, Any>,
    r: &mut InstallationRecord,
    now: i64,
) -> Result<(), DomainError> {
    r.installation.status = InstallationStatus::Revoked;
    r.installation.revoked_at.get_or_insert(now);
    sqlx::query("UPDATE agent_installations SET record=$1 WHERE id=$2")
        .bind(encode(&r)?)
        .bind(r.installation.id.to_string())
        .execute(&mut **tx)
        .await
        .map_err(db)?;
    sqlx::query("UPDATE client_keys SET revoked_at=COALESCE(revoked_at,$1) WHERE agent_id=$2 AND workspace_id=$3").bind(timestamp(now)?).bind(r.installation.id.to_string()).bind(r.installation.workspace_id.to_string()).execute(&mut **tx).await.map_err(db)?;
    sqlx::query("UPDATE agent_sessions SET status='revoked',revoked_at=COALESCE(revoked_at,$1) WHERE agent_id=$2 AND workspace_id=$3 AND status='active'").bind(timestamp(now)?).bind(r.installation.id.to_string()).bind(r.installation.workspace_id.to_string()).execute(&mut **tx).await.map_err(db)?;
    sqlx::query("UPDATE capabilities SET revoked_at=COALESCE(revoked_at,$1) WHERE id=$2 AND workspace_id=$3").bind(timestamp(now)?).bind(r.capability_id.to_string()).bind(r.installation.workspace_id.to_string()).execute(&mut **tx).await.map_err(db)?;
    sqlx::query(
        "UPDATE agent_runtime_sessions SET ended_at=COALESCE(ended_at,$1) WHERE installation_id=$2",
    )
    .bind(now)
    .bind(r.installation.id.to_string())
    .execute(&mut **tx)
    .await
    .map_err(db)?;
    Ok(())
}
