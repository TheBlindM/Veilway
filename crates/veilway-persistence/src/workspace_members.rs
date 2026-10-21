//! Single authority for human accounts, workspace membership and invitations.
use crate::DatabaseStore;
use sqlx::{Acquire, Any, Row, Transaction};
use veilway_domain::*;
fn db(_: sqlx::Error) -> DomainError {
    DomainError::internal()
}
fn unavailable() -> DomainError {
    DomainError::auth_required("Account or workspace access is unavailable")
}
fn now() -> i64 {
    time::OffsetDateTime::now_utc().unix_timestamp()
}
pub fn normalize_email(value: &str) -> Result<String, DomainError> {
    let email = value.trim().to_ascii_lowercase();
    let Some((name, host)) = email.split_once('@') else {
        return Err(DomainError::validation("Enter a valid email address"));
    };
    if email.len() > 254
        || name.is_empty()
        || host.is_empty()
        || !host.contains('.')
        || host.contains('@')
        || email
            .chars()
            .any(|c| c.is_whitespace() || c.is_control() || matches!(c, '<' | '>' | '\\' | '"'))
    {
        return Err(DomainError::validation("Enter a valid email address"));
    }
    Ok(email)
}
fn user(row: &sqlx::any::AnyRow) -> Result<User, DomainError> {
    Ok(User {
        id: row
            .get::<String, _>("id")
            .parse()
            .map_err(|_| DomainError::internal())?,
        email: row.get("email"),
        display_name: row.get("display_name"),
        active: row.get::<i64, _>("active") == 1,
        platform_admin: row.get::<i64, _>("platform_admin") == 1,
        created_at: row.get("created_at"),
    })
}
async fn insert_user(
    tx: &mut Transaction<'_, Any>,
    email: &str,
    name: &str,
    password_hash: &str,
    admin: bool,
) -> Result<User, DomainError> {
    let email = normalize_email(email)?;
    if name.trim().is_empty()
        || name.len() > 128
        || name.chars().any(char::is_control)
        || !password_hash.starts_with("$argon2id$")
        || password_hash.len() > 512
    {
        return Err(DomainError::validation("Invalid account details"));
    }
    let count: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM local_users WHERE email=$1")
        .bind(&email)
        .fetch_one(&mut **tx)
        .await
        .map_err(db)?;
    if count != 0 {
        return Err(DomainError::conflict(
            "An account already exists. Sign in to accept the invitation.",
        ));
    }
    let u = User {
        id: UserId::new(),
        email,
        display_name: name.trim().into(),
        active: true,
        platform_admin: admin,
        created_at: now(),
    };
    sqlx::query("INSERT INTO local_users(id,email,display_name,password_hash,active,platform_admin,created_at) VALUES($1,$2,$3,$4,1,$5,$6)").bind(u.id.to_string()).bind(&u.email).bind(&u.display_name).bind(password_hash).bind(i64::from(admin)).bind(u.created_at).execute(&mut **tx).await.map_err(db)?;
    Ok(u)
}
impl DatabaseStore {
    pub async fn local_initialized(&self) -> Result<bool, DomainError> {
        Ok(
            sqlx::query_scalar::<_, i64>("SELECT COUNT(*) FROM local_users")
                .fetch_one(&self.pool)
                .await
                .map_err(db)?
                > 0,
        )
    }
    pub async fn initialize_local_user(
        &self,
        email: &str,
        name: &str,
        password_hash: &str,
    ) -> Result<User, DomainError> {
        let mut tx = self.pool.begin().await.map_err(db)?;
        crate::agent_identity::lock_guard(&mut tx).await?;
        let users: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM local_users")
            .fetch_one(&mut *tx)
            .await
            .map_err(db)?;
        if users != 0 {
            return Err(DomainError::conflict(
                "Account initialization has already completed",
            ));
        }
        let workspaces: Vec<String> = sqlx::query_scalar("SELECT id FROM workspaces")
            .fetch_all(&mut *tx)
            .await
            .map_err(db)?;
        let u = insert_user(&mut tx, email, name, password_hash, true).await?;
        for ws in workspaces {
            sqlx::query("INSERT INTO workspace_members(workspace_id,user_id,role,active,version,created_at) VALUES($1,$2,'owner',1,1,$3)").bind(ws).bind(u.id.to_string()).bind(now()).execute(&mut *tx).await.map_err(db)?;
        }
        // Devices without a user identity must register and pair afresh.
        let records: Vec<String> = sqlx::query_scalar("SELECT i.record FROM agent_installations i LEFT JOIN agent_installation_owners o ON o.installation_id=i.id WHERE o.installation_id IS NULL ORDER BY i.workspace_id,i.id")
            .fetch_all(&mut *tx).await.map_err(db)?;
        for raw in records {
            let mut record: InstallationRecord =
                serde_json::from_str(&raw).map_err(|_| DomainError::internal())?;
            crate::capability_quota::lock_workspace(&mut tx, record.installation.workspace_id)
                .await?;
            crate::device_enrollments::revoke_installation_state(&mut tx, &mut record, now())
                .await?;
        }
        tx.commit().await.map_err(db)?;
        Ok(u)
    }
    pub async fn local_user(&self, id: UserId) -> Result<User, DomainError> {
        let row=sqlx::query("SELECT id,email,display_name,active,platform_admin,created_at FROM local_users WHERE id=$1").bind(id.to_string()).fetch_optional(&self.pool).await.map_err(db)?.ok_or_else(unavailable)?;
        user(&row)
    }
    /// Password hashes stay inside the trusted authentication layer, never JSON.
    pub async fn local_password_record(
        &self,
        email: &str,
    ) -> Result<Option<(User, String)>, DomainError> {
        let row=sqlx::query("SELECT id,email,display_name,active,platform_admin,created_at,password_hash FROM local_users WHERE email=$1").bind(normalize_email(email)?).fetch_optional(&self.pool).await.map_err(db)?;
        row.map(|r| Ok((user(&r)?, r.get("password_hash"))))
            .transpose()
    }
    pub async fn workspace_member(
        &self,
        workspace: WorkspaceId,
        id: UserId,
    ) -> Result<WorkspaceMember, DomainError> {
        let u = self.local_user(id).await?;
        if !u.active {
            return Err(unavailable());
        }
        let row=sqlx::query("SELECT role,active,version FROM workspace_members WHERE workspace_id=$1 AND user_id=$2 AND active=1").bind(workspace.to_string()).bind(id.to_string()).fetch_optional(&self.pool).await.map_err(db)?.ok_or_else(||DomainError::capability_denied("Workspace membership is required"))?;
        Ok(WorkspaceMember {
            workspace_id: workspace,
            user: u,
            role: role(row.get("role"))?,
            active: true,
            version: row.get("version"),
        })
    }
    pub async fn user_workspaces(&self, id: UserId) -> Result<Vec<Workspace>, DomainError> {
        let u = self.local_user(id).await?;
        if !u.active {
            return Err(unavailable());
        }
        let ids:Vec<String>=sqlx::query_scalar("SELECT w.slug FROM workspace_members m JOIN workspaces w ON w.id=m.workspace_id WHERE m.user_id=$1 AND m.active=1 ORDER BY m.created_at,w.id").bind(id.to_string()).fetch_all(&self.pool).await.map_err(db)?;
        let mut out = Vec::new();
        for id in ids {
            out.push(self.get_workspace_by_slug(&id).await?);
        }
        Ok(out)
    }
}
fn role(s: String) -> Result<WorkspaceRole, DomainError> {
    match s.as_str() {
        "owner" => Ok(WorkspaceRole::Owner),
        "editor" => Ok(WorkspaceRole::Editor),
        "viewer" => Ok(WorkspaceRole::Viewer),
        _ => Err(DomainError::internal()),
    }
}

pub(crate) async fn member_role_tx(
    tx: &mut Transaction<'_, Any>,
    ws: WorkspaceId,
    id: UserId,
) -> Result<WorkspaceRole, DomainError> {
    let value:Option<String>=sqlx::query_scalar("SELECT m.role FROM workspace_members m JOIN local_users u ON u.id=m.user_id WHERE m.workspace_id=$1 AND m.user_id=$2 AND m.active=1 AND u.active=1").bind(ws.to_string()).bind(id.to_string()).fetch_optional(&mut **tx).await.map_err(db)?;
    role(value.ok_or_else(|| DomainError::capability_denied("Workspace membership is required"))?)
}
fn rank(role: WorkspaceRole) -> u8 {
    match role {
        WorkspaceRole::Viewer => 1,
        WorkspaceRole::Editor => 2,
        WorkspaceRole::Owner => 3,
    }
}
fn validate_hash(hash: &str) -> Result<(), DomainError> {
    if hash.len() != 64 || !hash.bytes().all(|c| c.is_ascii_hexdigit()) {
        return Err(DomainError::validation("Invalid invitation credential"));
    }
    Ok(())
}
fn invitation(row: &sqlx::any::AnyRow) -> Result<WorkspaceInvitation, DomainError> {
    Ok(WorkspaceInvitation {
        id: row.get("id"),
        workspace_id: row
            .get::<String, _>("workspace_id")
            .parse()
            .map_err(|_| DomainError::internal())?,
        workspace_slug: row.get("slug"),
        email: row.get("email"),
        role: role(row.get("role"))?,
        invited_by: row
            .get::<String, _>("invited_by")
            .parse()
            .map_err(|_| DomainError::internal())?,
        status: row.get("status"),
        created_at: row.get("created_at"),
        expires_at: row.get("expires_at"),
        accepted_by: row
            .get::<Option<String>, _>("accepted_by")
            .map(|s| s.parse().map_err(|_| DomainError::internal()))
            .transpose()?,
    })
}
async fn invitation_tx(
    tx: &mut Transaction<'_, Any>,
    hash: &str,
    time: i64,
) -> Result<WorkspaceInvitation, DomainError> {
    validate_hash(hash)?;
    let row=sqlx::query("SELECT i.*,w.slug FROM workspace_invitations i JOIN workspaces w ON w.id=i.workspace_id WHERE i.token_hash=$1 AND i.status='pending' AND i.expires_at>$2").bind(hash).bind(time).fetch_optional(&mut **tx).await.map_err(db)?.ok_or_else(||DomainError::not_found("Invitation is unavailable, expired or already accepted"))?;
    let i = invitation(&row)?;
    if member_role_tx(tx, i.workspace_id, i.invited_by).await? != WorkspaceRole::Owner {
        return Err(DomainError::auth_required(
            "Invitation owner is no longer authorized",
        ));
    }
    Ok(i)
}
pub(crate) async fn membership_event(
    tx: &mut Transaction<'_, Any>,
    ws: WorkspaceId,
    actor: UserId,
    action: &str,
    time: i64,
) -> Result<(), DomainError> {
    sqlx::query("INSERT INTO admin_auth_events(id,issuer,subject,action,outcome,method,route,request_id,occurred_at,workspace_id) VALUES($1,'veilway:local',$2,$3,'success','POST','/api/v1/workspaces/{slug}/members',$4,$5,$6)").bind(uuid::Uuid::now_v7().to_string()).bind(actor.to_string()).bind(action).bind(uuid::Uuid::now_v7().to_string()).bind(time).bind(ws.to_string()).execute(&mut **tx).await.map_err(db)?;
    Ok(())
}
impl DatabaseStore {
    pub async fn require_workspace_role(
        &self,
        ws: WorkspaceId,
        id: UserId,
        min: WorkspaceRole,
    ) -> Result<WorkspaceRole, DomainError> {
        let mut tx = self.pool.begin().await.map_err(db)?;
        let r = member_role_tx(&mut tx, ws, id).await?;
        if rank(r) < rank(min) {
            return Err(DomainError::capability_denied(
                "Your workspace role does not allow this action",
            ));
        }
        Ok(r)
    }
    pub async fn create_workspace_invitation(
        &self,
        ws: WorkspaceId,
        actor: UserId,
        email: &str,
        role: WorkspaceRole,
        token_hash: &str,
        ttl: u32,
    ) -> Result<WorkspaceInvitation, DomainError> {
        validate_hash(token_hash)?;
        let email = normalize_email(email)?;
        if role == WorkspaceRole::Owner || !(60..=604800).contains(&ttl) {
            return Err(DomainError::validation(
                "Invitations require viewer/editor and a lifetime of 1 minute to 7 days",
            ));
        }
        let mut guard = self.pool.begin().await.map_err(db)?;
        crate::agent_identity::lock_guard(&mut guard).await?;
        let time = crate::agent_identity::observe_time(&mut guard).await?;
        let outcome=async {
            let mut tx=guard.begin().await.map_err(db)?;
            if member_role_tx(&mut tx,ws,actor).await?!=WorkspaceRole::Owner{return Err(DomainError::capability_denied("Only the workspace owner may invite members"));}
            let existing:i64=sqlx::query_scalar("SELECT COUNT(*) FROM workspace_members m JOIN local_users u ON u.id=m.user_id WHERE m.workspace_id=$1 AND m.active=1 AND u.email=$2").bind(ws.to_string()).bind(&email).fetch_one(&mut *tx).await.map_err(db)?;
            if existing!=0 {return Err(DomainError::conflict("This account is already a workspace member"));}
            let count:i64=sqlx::query_scalar("SELECT COUNT(*) FROM workspace_invitations WHERE workspace_id=$1 AND status='pending' AND expires_at>$2").bind(ws.to_string()).bind(time).fetch_one(&mut *tx).await.map_err(db)?;
            if count>=100{return Err(DomainError::validation("This workspace has too many pending invitations"));}
            let slug:String=sqlx::query_scalar("SELECT slug FROM workspaces WHERE id=$1").bind(ws.to_string()).fetch_one(&mut *tx).await.map_err(db)?;
            let i=WorkspaceInvitation{id:uuid::Uuid::now_v7().to_string(),workspace_id:ws,workspace_slug:slug,email,role,invited_by:actor,status:"pending".into(),created_at:time,expires_at:time+i64::from(ttl),accepted_by:None};
            sqlx::query("INSERT INTO workspace_invitations(id,workspace_id,email,role,invited_by,token_hash,status,created_at,expires_at) VALUES($1,$2,$3,$4,$5,$6,'pending',$7,$8)").bind(&i.id).bind(ws.to_string()).bind(&i.email).bind(role.as_str()).bind(actor.to_string()).bind(token_hash).bind(i.created_at).bind(i.expires_at).execute(&mut *tx).await.map_err(db)?;
            membership_event(&mut tx,ws,actor,"workspace.invitation.created",time).await?;
            tx.commit().await.map_err(db)?;Ok(i)
        }.await;
        crate::agent_identity::finish_observed_transaction(guard, outcome).await
    }
    pub async fn lookup_workspace_invitation(
        &self,
        hash: &str,
    ) -> Result<WorkspaceInvitation, DomainError> {
        let mut tx = self.pool.begin().await.map_err(db)?;
        crate::agent_identity::lock_guard(&mut tx).await?;
        let time = crate::agent_identity::observe_time(&mut tx).await?;
        let result = invitation_tx(&mut tx, hash, time).await;
        crate::agent_identity::finish_observed_transaction(tx, result).await
    }
    pub async fn register_invited_user(
        &self,
        hash: &str,
        email: &str,
        name: &str,
        password_hash: &str,
    ) -> Result<User, DomainError> {
        let mut guard = self.pool.begin().await.map_err(db)?;
        crate::agent_identity::lock_guard(&mut guard).await?;
        let time = crate::agent_identity::observe_time(&mut guard).await?;
        let outcome=async {
            let mut tx=guard.begin().await.map_err(db)?;let i=invitation_tx(&mut tx,hash,time).await?;
            if normalize_email(email)?!=i.email{return Err(DomainError::capability_denied("Use the account named in this invitation"));}
            let u=insert_user(&mut tx,email,name,password_hash,false).await?;
            sqlx::query("INSERT INTO workspace_members(workspace_id,user_id,role,active,version,created_at) VALUES($1,$2,$3,1,1,$4)").bind(i.workspace_id.to_string()).bind(u.id.to_string()).bind(i.role.as_str()).bind(time).execute(&mut *tx).await.map_err(db)?;
            sqlx::query("UPDATE workspace_invitations SET status='accepted',accepted_by=$1 WHERE id=$2 AND status='pending'").bind(u.id.to_string()).bind(&i.id).execute(&mut *tx).await.map_err(db)?;
            membership_event(&mut tx,i.workspace_id,u.id,"workspace.invitation.accepted",time).await?;
            tx.commit().await.map_err(db)?;Ok(u)
        }.await;
        crate::agent_identity::finish_observed_transaction(guard, outcome).await
    }
}

impl DatabaseStore {
    #[allow(clippy::too_many_arguments)]
    pub async fn update_workspace_member(
        &self,
        ws: WorkspaceId,
        actor: UserId,
        target: UserId,
        version: i64,
        role: WorkspaceRole,
        active: bool,
    ) -> Result<WorkspaceMember, DomainError> {
        let mut tx = self.pool.begin().await.map_err(db)?;
        crate::agent_identity::lock_guard(&mut tx).await?;
        if !crate::capability_quota::lock_workspace(&mut tx, ws).await? {
            return Err(DomainError::not_found("Workspace not found"));
        }
        if member_role_tx(&mut tx, ws, actor).await? != WorkspaceRole::Owner {
            return Err(DomainError::capability_denied(
                "Only the owner may change membership",
            ));
        }
        let current:Option<String>=sqlx::query_scalar("SELECT role FROM workspace_members WHERE workspace_id=$1 AND user_id=$2 AND active=1 AND version=$3").bind(ws.to_string()).bind(target.to_string()).bind(version).fetch_optional(&mut *tx).await.map_err(db)?;
        if current.as_deref() == Some("owner") || role == WorkspaceRole::Owner {
            return Err(DomainError::validation(
                "Use ownership transfer to change the workspace owner",
            ));
        }
        if current.is_none() {
            return Err(DomainError::conflict(
                "Membership changed; refresh before continuing",
            ));
        }
        sqlx::query("UPDATE workspace_members SET role=$1,active=$2,version=version+1 WHERE workspace_id=$3 AND user_id=$4 AND version=$5").bind(role.as_str()).bind(i64::from(active)).bind(ws.to_string()).bind(target.to_string()).bind(version).execute(&mut *tx).await.map_err(db)?;
        if !active {
            let records: Vec<String> = sqlx::query_scalar("SELECT i.record FROM agent_installations i JOIN agent_installation_owners o ON o.installation_id=i.id WHERE i.workspace_id=$1 AND o.user_id=$2")
                .bind(ws.to_string()).bind(target.to_string()).fetch_all(&mut *tx).await.map_err(db)?;
            for raw in records {
                let mut record: InstallationRecord =
                    serde_json::from_str(&raw).map_err(|_| DomainError::internal())?;
                crate::device_enrollments::revoke_installation_state(&mut tx, &mut record, now())
                    .await?;
            }
            let enrollments: Vec<(String, String)> = sqlx::query_as(
                "SELECT id,record FROM agent_device_enrollments WHERE workspace_id=$1",
            )
            .bind(ws.to_string())
            .fetch_all(&mut *tx)
            .await
            .map_err(db)?;
            for (enrollment_id, raw) in enrollments {
                let mut record: serde_json::Value =
                    serde_json::from_str(&raw).map_err(|_| DomainError::internal())?;
                if record["enrollment"]["owner_user_id"].as_str()
                    == Some(target.to_string().as_str())
                    && record["enrollment"]["status"] == "approved"
                {
                    record["enrollment"]["status"] = serde_json::json!("rejected");
                    sqlx::query("UPDATE agent_device_enrollments SET record=$1 WHERE id=$2")
                        .bind(record.to_string())
                        .bind(enrollment_id)
                        .execute(&mut *tx)
                        .await
                        .map_err(db)?;
                }
            }
            sqlx::query(
                "DELETE FROM member_application_grants WHERE workspace_id=$1 AND user_id=$2",
            )
            .bind(ws.to_string())
            .bind(target.to_string())
            .execute(&mut *tx)
            .await
            .map_err(db)?;
            sqlx::query("UPDATE agent_installation_owners SET revoked_at=$1 WHERE user_id=$2 AND installation_id IN (SELECT id FROM agent_installations WHERE workspace_id=$3)").bind(now()).bind(target.to_string()).bind(ws.to_string()).execute(&mut *tx).await.map_err(db)?;
        }
        membership_event(
            &mut tx,
            ws,
            actor,
            if active {
                "workspace.member.role_changed"
            } else {
                "workspace.member.removed"
            },
            now(),
        )
        .await?;
        tx.commit().await.map_err(db)?;
        Ok(WorkspaceMember {
            workspace_id: ws,
            user: self.local_user(target).await?,
            role,
            active,
            version: version + 1,
        })
    }
}

impl DatabaseStore {
    pub async fn create_user_workspace(
        &self,
        ws: &Workspace,
        id: UserId,
    ) -> Result<(), DomainError> {
        let mut tx = self.pool.begin().await.map_err(db)?;
        crate::agent_identity::lock_guard(&mut tx).await?;
        let active: Option<i64> = sqlx::query_scalar("SELECT active FROM local_users WHERE id=$1")
            .bind(id.to_string())
            .fetch_optional(&mut *tx)
            .await
            .map_err(db)?;
        if active != Some(1) {
            return Err(unavailable());
        }
        sqlx::query("INSERT INTO workspaces(id,slug,display_name,created_at) VALUES($1,$2,$3,$4)")
            .bind(ws.id.to_string())
            .bind(&ws.slug)
            .bind(&ws.display_name)
            .bind(crate::store::fmt_time(&ws.created_at))
            .execute(&mut *tx)
            .await
            .map_err(db)?;
        sqlx::query("INSERT INTO workspace_members(workspace_id,user_id,role,active,version,created_at) VALUES($1,$2,'owner',1,1,$3)").bind(ws.id.to_string()).bind(id.to_string()).bind(now()).execute(&mut *tx).await.map_err(db)?;
        tx.commit().await.map_err(db)
    }
    pub async fn admit_local_auth(&self, email: &str) -> Result<(), DomainError> {
        let mut tx = self.pool.begin().await.map_err(db)?;
        crate::agent_identity::lock_guard(&mut tx).await?;
        let time = crate::agent_identity::observe_time(&mut tx).await?;
        let email_bucket = format!("email:{}", hash_token(email));
        let mut allowed = true;
        for (bucket, max) in [("local-auth-global", 120), (email_bucket.as_str(), 10)] {
            sqlx::query("INSERT INTO local_auth_limits(bucket,window_started_at,attempts) VALUES($1,$2,0) ON CONFLICT(bucket) DO NOTHING").bind(bucket).bind(time).execute(&mut *tx).await.map_err(db)?;
            sqlx::query("UPDATE local_auth_limits SET attempts=CASE WHEN window_started_at+300<=$1 THEN 1 ELSE attempts+1 END,window_started_at=CASE WHEN window_started_at+300<=$1 THEN $1 ELSE window_started_at END WHERE bucket=$2").bind(time).bind(bucket).execute(&mut *tx).await.map_err(db)?;
            let count: i64 =
                sqlx::query_scalar("SELECT attempts FROM local_auth_limits WHERE bucket=$1")
                    .bind(bucket)
                    .fetch_one(&mut *tx)
                    .await
                    .map_err(db)?;
            allowed &= count <= max;
            if !allowed {
                break;
            } // A global denial must not create arbitrary email buckets.
        }
        sqlx::query("DELETE FROM local_auth_limits WHERE window_started_at+600<$1")
            .bind(time)
            .execute(&mut *tx)
            .await
            .map_err(db)?;
        tx.commit().await.map_err(db)?;
        if !allowed {
            return Err(DomainError::new(
                ErrorCode::RateLimited,
                "Too many sign-in attempts. Try again later.",
            ));
        }
        Ok(())
    }
}
impl DatabaseStore {
    pub async fn list_workspace_members(
        &self,
        ws: WorkspaceId,
    ) -> Result<Vec<WorkspaceMember>, DomainError> {
        let rows = sqlx::query(
            "SELECT m.workspace_id, m.role, m.active, m.version, \
                    u.id, u.email, u.display_name, u.active AS user_active, u.platform_admin, u.created_at AS user_created_at \
             FROM workspace_members m \
             JOIN local_users u ON u.id = m.user_id \
             WHERE m.workspace_id = $1 AND m.active = 1 \
             ORDER BY m.created_at, u.id"
        )
        .bind(ws.to_string())
        .fetch_all(&self.pool)
        .await
        .map_err(db)?;
        let mut out = Vec::with_capacity(rows.len());
        for row in rows {
            let u = User {
                id: row
                    .get::<String, _>("id")
                    .parse()
                    .map_err(|_| DomainError::internal())?,
                email: row.get("email"),
                display_name: row.get("display_name"),
                active: row.get::<i64, _>("user_active") == 1,
                platform_admin: row.get::<i64, _>("platform_admin") == 1,
                created_at: row.get("user_created_at"),
            };
            out.push(WorkspaceMember {
                workspace_id: ws,
                user: u,
                role: role(row.get("role"))?,
                active: true,
                version: row.get("version"),
            });
        }
        Ok(out)
    }

    pub async fn list_workspace_invitations(
        &self,
        ws: WorkspaceId,
    ) -> Result<Vec<WorkspaceInvitation>, DomainError> {
        let time = now();
        let rows = sqlx::query(
            "SELECT i.*, w.slug \
             FROM workspace_invitations i \
             JOIN workspaces w ON w.id = i.workspace_id \
             WHERE i.workspace_id = $1 AND i.status = 'pending' AND i.expires_at > $2 \
             ORDER BY i.created_at DESC",
        )
        .bind(ws.to_string())
        .bind(time)
        .fetch_all(&self.pool)
        .await
        .map_err(db)?;
        let mut out = Vec::with_capacity(rows.len());
        for row in rows {
            out.push(invitation(&row)?);
        }
        Ok(out)
    }

    pub async fn cancel_workspace_invitation(
        &self,
        ws: WorkspaceId,
        actor: UserId,
        invitation_id: &str,
    ) -> Result<(), DomainError> {
        let mut guard = self.pool.begin().await.map_err(db)?;
        crate::agent_identity::lock_guard(&mut guard).await?;
        let time = crate::agent_identity::observe_time(&mut guard).await?;
        let outcome = async {
            let mut tx = guard.begin().await.map_err(db)?;
            if member_role_tx(&mut tx, ws, actor).await? != WorkspaceRole::Owner {
                return Err(DomainError::capability_denied(
                    "Only the workspace owner may cancel invitations",
                ));
            }
            let res = sqlx::query(
                "UPDATE workspace_invitations SET status = 'cancelled' WHERE id = $1 AND workspace_id = $2 AND status = 'pending'",
            )
            .bind(invitation_id)
            .bind(ws.to_string())
            .execute(&mut *tx)
            .await
            .map_err(db)?;
            if res.rows_affected() == 0 {
                return Err(DomainError::not_found("Pending invitation not found"));
            }
            membership_event(&mut tx, ws, actor, "workspace.invitation.cancelled", time).await?;
            tx.commit().await.map_err(db)?;
            Ok(())
        }
        .await;
        crate::agent_identity::finish_observed_transaction(guard, outcome).await
    }

    pub async fn accept_workspace_invitation(
        &self,
        hash: &str,
        user_id: UserId,
    ) -> Result<WorkspaceMember, DomainError> {
        let mut guard = self.pool.begin().await.map_err(db)?;
        crate::agent_identity::lock_guard(&mut guard).await?;
        let time = crate::agent_identity::observe_time(&mut guard).await?;
        let outcome = async {
            let mut tx = guard.begin().await.map_err(db)?;
            let i = invitation_tx(&mut tx, hash, time).await?;
            let row = sqlx::query("SELECT id,email,display_name,active,platform_admin,created_at FROM local_users WHERE id=$1")
                .bind(user_id.to_string())
                .fetch_optional(&mut *tx)
                .await
                .map_err(db)?
                .ok_or_else(unavailable)?;
            let u = user(&row)?;
            if !u.active || u.email != i.email {
                return Err(DomainError::capability_denied("Use the account named in this invitation"));
            }
            let existing: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM workspace_members WHERE workspace_id=$1 AND user_id=$2 AND active=1")
                .bind(i.workspace_id.to_string())
                .bind(u.id.to_string())
                .fetch_one(&mut *tx)
                .await
                .map_err(db)?;
            if existing != 0 {
                return Err(DomainError::conflict("This account is already a workspace member"));
            }
            sqlx::query("INSERT INTO workspace_members(workspace_id,user_id,role,active,version,created_at) VALUES($1,$2,$3,1,1,$4) ON CONFLICT(workspace_id,user_id) DO UPDATE SET role=$3,active=1,version=workspace_members.version+1")
                .bind(i.workspace_id.to_string())
                .bind(u.id.to_string())
                .bind(i.role.as_str())
                .bind(time)
                .execute(&mut *tx)
                .await
                .map_err(db)?;
            sqlx::query("UPDATE workspace_invitations SET status='accepted',accepted_by=$1 WHERE id=$2 AND status='pending'")
                .bind(u.id.to_string())
                .bind(&i.id)
                .execute(&mut *tx)
                .await
                .map_err(db)?;
            membership_event(&mut tx, i.workspace_id, u.id, "workspace.invitation.accepted", time).await?;
            let version:i64=sqlx::query_scalar("SELECT version FROM workspace_members WHERE workspace_id=$1 AND user_id=$2").bind(i.workspace_id.to_string()).bind(u.id.to_string()).fetch_one(&mut *tx).await.map_err(db)?;
            tx.commit().await.map_err(db)?;
            Ok(WorkspaceMember {
                workspace_id: i.workspace_id,
                user: u,
                role: i.role,
                active: true,
                version,
            })
        }
        .await;
        crate::agent_identity::finish_observed_transaction(guard, outcome).await
    }
}

/// Trusted management actor checked inside the resource's transaction.
/// Legacy test/deployment authority is available only before local initialization.
pub(crate) async fn actor_role_tx(
    tx: &mut Transaction<'_, Any>,
    ws: WorkspaceId,
    actor: &crate::AdminMutationContext,
) -> Result<Option<(UserId, WorkspaceRole)>, DomainError> {
    let initialized: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM local_users")
        .fetch_one(&mut **tx)
        .await
        .map_err(db)?;
    if initialized == 0 {
        return Ok(None);
    };
    if actor.issuer != "veilway:local" {
        return Err(DomainError::capability_denied(
            "Local workspace membership is required",
        ));
    }
    let id = actor
        .subject
        .parse()
        .map_err(|_| DomainError::capability_denied("Local workspace membership is required"))?;
    Ok(Some((id, member_role_tx(tx, ws, id).await?)))
}

impl DatabaseStore {
    pub async fn resource_created_by(
        &self,
        workspace: WorkspaceId,
        resource: ConnectorId,
        user: UserId,
    ) -> Result<bool, DomainError> {
        Ok(sqlx::query_scalar::<_,String>("SELECT user_id FROM workspace_resource_creators WHERE workspace_id=$1 AND resource_id=$2").bind(workspace.to_string()).bind(resource.to_string()).fetch_optional(&self.pool).await.map_err(db)?.is_some_and(|id|id==user.to_string()))
    }
}

impl DatabaseStore {
    pub async fn transfer_workspace_ownership(
        &self,
        workspace: WorkspaceId,
        actor: UserId,
        owner_version: i64,
        target: UserId,
        target_version: i64,
    ) -> Result<(), DomainError> {
        let mut tx = self.pool.begin().await.map_err(db)?;
        crate::agent_identity::lock_guard(&mut tx).await?;
        if actor == target
            || member_role_tx(&mut tx, workspace, actor).await? != WorkspaceRole::Owner
        {
            return Err(DomainError::capability_denied(
                "Only the owner may transfer ownership to another member",
            ));
        }
        member_role_tx(&mut tx, workspace, target).await?;
        let changed=sqlx::query("UPDATE workspace_members SET role='editor',version=version+1 WHERE workspace_id=$1 AND user_id=$2 AND active=1 AND role='owner' AND version=$3").bind(workspace.to_string()).bind(actor.to_string()).bind(owner_version).execute(&mut *tx).await.map_err(db)?.rows_affected();
        if changed != 1 {
            return Err(DomainError::conflict(
                "Refresh membership before transferring ownership",
            ));
        }
        let changed=sqlx::query("UPDATE workspace_members SET role='owner',version=version+1 WHERE workspace_id=$1 AND user_id=$2 AND active=1 AND version=$3").bind(workspace.to_string()).bind(target.to_string()).bind(target_version).execute(&mut *tx).await.map_err(db)?.rows_affected();
        if changed != 1 {
            return Err(DomainError::conflict(
                "Refresh membership before transferring ownership",
            ));
        }
        membership_event(
            &mut tx,
            workspace,
            actor,
            "workspace.ownership.transferred",
            now(),
        )
        .await?;
        tx.commit().await.map_err(db)
    }
    pub async fn resource_creator(
        &self,
        workspace: WorkspaceId,
        resource: ConnectorId,
    ) -> Result<Option<UserId>, DomainError> {
        sqlx::query_scalar::<_,String>("SELECT user_id FROM workspace_resource_creators WHERE workspace_id=$1 AND resource_id=$2").bind(workspace.to_string()).bind(resource.to_string()).fetch_optional(&self.pool).await.map_err(db)?.map(|id|id.parse().map_err(|_|DomainError::internal())).transpose()
    }
}

impl DatabaseStore {
    pub async fn get_system_setting(&self, key: &str) -> Result<Option<String>, DomainError> {
        sqlx::query_scalar("SELECT value FROM system_settings WHERE key=$1")
            .bind(key)
            .fetch_optional(&self.pool)
            .await
            .map_err(db)
    }

    pub async fn set_system_setting(&self, key: &str, value: &str) -> Result<(), DomainError> {
        let mut tx = self.pool.begin().await.map_err(db)?;
        crate::agent_identity::lock_guard(&mut tx).await?;
        let time = now();
        sqlx::query("INSERT INTO system_settings(key, value, updated_at) VALUES($1, $2, $3) ON CONFLICT(key) DO UPDATE SET value=$2, updated_at=$3")
            .bind(key)
            .bind(value)
            .bind(time)
            .execute(&mut *tx)
            .await
            .map_err(db)?;
        tx.commit().await.map_err(db)
    }

    pub async fn is_registration_allowed(&self) -> Result<bool, DomainError> {
        let val = self.get_system_setting("allow_registration").await?;
        Ok(val.as_deref() == Some("true") || val.as_deref() == Some("1"))
    }

    pub async fn set_registration_allowed(&self, allowed: bool) -> Result<(), DomainError> {
        self.set_system_setting("allow_registration", if allowed { "true" } else { "false" })
            .await
    }

    pub async fn list_users(&self) -> Result<Vec<User>, DomainError> {
        let rows = sqlx::query("SELECT id, email, display_name, active, platform_admin, created_at FROM local_users ORDER BY created_at DESC")
            .fetch_all(&self.pool)
            .await
            .map_err(db)?;
        let mut users = Vec::with_capacity(rows.len());
        for row in rows {
            users.push(user(&row)?);
        }
        Ok(users)
    }

    pub async fn create_local_user(
        &self,
        email: &str,
        name: &str,
        password_hash: &str,
        admin: bool,
    ) -> Result<User, DomainError> {
        let mut tx = self.pool.begin().await.map_err(db)?;
        crate::agent_identity::lock_guard(&mut tx).await?;
        let u = insert_user(&mut tx, email, name, password_hash, admin).await?;
        tx.commit().await.map_err(db)?;
        Ok(u)
    }

    pub async fn update_user_profile(
        &self,
        id: UserId,
        name: Option<&str>,
        active: Option<bool>,
        admin: Option<bool>,
    ) -> Result<User, DomainError> {
        let mut tx = self.pool.begin().await.map_err(db)?;
        crate::agent_identity::lock_guard(&mut tx).await?;
        let existing = self.local_user(id).await?;
        let new_name = match name {
            Some(n) => {
                let trimmed = n.trim();
                if trimmed.is_empty()
                    || trimmed.len() > 128
                    || trimmed.chars().any(char::is_control)
                {
                    return Err(DomainError::validation("Invalid display name"));
                }
                trimmed
            }
            None => &existing.display_name,
        };
        let new_active = active.unwrap_or(existing.active);
        let new_admin = admin.unwrap_or(existing.platform_admin);

        sqlx::query(
            "UPDATE local_users SET display_name=$1, active=$2, platform_admin=$3 WHERE id=$4",
        )
        .bind(new_name)
        .bind(if new_active { 1i64 } else { 0i64 })
        .bind(if new_admin { 1i64 } else { 0i64 })
        .bind(id.to_string())
        .execute(&mut *tx)
        .await
        .map_err(db)?;
        tx.commit().await.map_err(db)?;
        self.local_user(id).await
    }

    pub async fn update_user_password(
        &self,
        id: UserId,
        password_hash: &str,
    ) -> Result<(), DomainError> {
        if !password_hash.starts_with("$argon2id$") || password_hash.len() > 512 {
            return Err(DomainError::validation("Invalid password hash"));
        }
        let mut tx = self.pool.begin().await.map_err(db)?;
        crate::agent_identity::lock_guard(&mut tx).await?;
        let rows = sqlx::query("UPDATE local_users SET password_hash=$1 WHERE id=$2")
            .bind(password_hash)
            .bind(id.to_string())
            .execute(&mut *tx)
            .await
            .map_err(db)?
            .rows_affected();
        if rows == 0 {
            return Err(unavailable());
        }
        tx.commit().await.map_err(db)
    }

    pub async fn delete_user(&self, id: UserId) -> Result<(), DomainError> {
        let mut tx = self.pool.begin().await.map_err(db)?;
        crate::agent_identity::lock_guard(&mut tx).await?;
        let is_owner: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM workspace_members WHERE user_id=$1 AND role='owner' AND active=1",
        )
        .bind(id.to_string())
        .fetch_one(&mut *tx)
        .await
        .map_err(db)?;
        if is_owner > 0 {
            return Err(DomainError::conflict(
                "Cannot delete user who is currently the owner of a workspace. Transfer ownership first.",
            ));
        }
        sqlx::query("DELETE FROM workspace_members WHERE user_id=$1")
            .bind(id.to_string())
            .execute(&mut *tx)
            .await
            .map_err(db)?;
        sqlx::query("DELETE FROM member_application_grants WHERE user_id=$1")
            .bind(id.to_string())
            .execute(&mut *tx)
            .await
            .map_err(db)?;
        sqlx::query("DELETE FROM agent_installation_owners WHERE user_id=$1")
            .bind(id.to_string())
            .execute(&mut *tx)
            .await
            .map_err(db)?;
        sqlx::query("DELETE FROM admin_sessions WHERE issuer='veilway:local' AND subject=$1")
            .bind(id.to_string())
            .execute(&mut *tx)
            .await
            .map_err(db)?;
        sqlx::query("DELETE FROM local_users WHERE id=$1")
            .bind(id.to_string())
            .execute(&mut *tx)
            .await
            .map_err(db)?;
        tx.commit().await.map_err(db)
    }

    pub async fn register_open_user(
        &self,
        email: &str,
        name: &str,
        password_hash: &str,
    ) -> Result<User, DomainError> {
        if !self.is_registration_allowed().await? {
            return Err(DomainError::capability_denied(
                "Registration is currently disabled by administrator",
            ));
        }
        let mut guard = self.pool.begin().await.map_err(db)?;
        crate::agent_identity::lock_guard(&mut guard).await?;
        let time = crate::agent_identity::observe_time(&mut guard).await?;
        let outcome = async {
            let mut tx = guard.begin().await.map_err(db)?;
            let u = insert_user(&mut tx, email, name, password_hash, false).await?;
            // UUIDv7's prefix contains time, so truncating it collides for nearby signups.
            let ws_slug = format!("ws-{}", u.id);
            let ws_name = format!("{}'s Workspace", u.display_name);
            let ws_id = WorkspaceId::new();
            let created_at = time::OffsetDateTime::from_unix_timestamp(time).map_err(|_| DomainError::internal())?;
            sqlx::query("INSERT INTO workspaces(id,slug,display_name,created_at) VALUES($1,$2,$3,$4)")
                .bind(ws_id.to_string())
                .bind(&ws_slug)
                .bind(&ws_name)
                .bind(crate::store::fmt_time(&created_at))
                .execute(&mut *tx)
                .await
                .map_err(db)?;
            sqlx::query("INSERT INTO workspace_members(workspace_id,user_id,role,active,version,created_at) VALUES($1,$2,'owner',1,1,$3)")
                .bind(ws_id.to_string())
                .bind(u.id.to_string())
                .bind(time)
                .execute(&mut *tx)
                .await
                .map_err(db)?;
            membership_event(&mut tx, ws_id, u.id, "workspace.created", time).await?;
            tx.commit().await.map_err(db)?;
            Ok(u)
        }.await;
        crate::agent_identity::finish_observed_transaction(guard, outcome).await
    }
}
