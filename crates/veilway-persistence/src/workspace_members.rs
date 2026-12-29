//! Single authority for human accounts, workspace membership and joining.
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
/// Sign-in accepts any bounded, control-free handle. Legacy accounts still hold
/// an email-shaped handle and keep signing in with the string they know.
pub fn normalize_login_handle(value: &str) -> Result<String, DomainError> {
    let handle = value.trim().to_ascii_lowercase();
    if handle.is_empty()
        || handle.len() > 254
        || handle
            .chars()
            .any(|c| c.is_whitespace() || c.is_control() || matches!(c, '<' | '>' | '\\' | '"'))
    {
        return Err(DomainError::validation("Enter a valid username"));
    }
    Ok(handle)
}
/// New accounts use a portable handle instead of an email address.
pub fn normalize_username(value: &str) -> Result<String, DomainError> {
    let username = value.trim().to_ascii_lowercase();
    let characters = username.chars().count();
    let first = username.chars().next().unwrap_or(' ');
    let last = username.chars().next_back().unwrap_or(' ');
    if !(3..=32).contains(&characters)
        || !username
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_'))
        || matches!(first, '.' | '-' | '_')
        || matches!(last, '.' | '-' | '_')
    {
        return Err(DomainError::validation(
            "Use 3-32 characters: letters, digits, dot, dash or underscore",
        ));
    }
    Ok(username)
}
/// Invite codes are short enough to type and are never case-sensitive.
pub fn normalize_join_code(value: &str) -> Result<String, DomainError> {
    let code = value.trim().to_ascii_lowercase();
    if code.len() != 16 || !code.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(DomainError::not_found(
            "Invitation code is invalid or has expired",
        ));
    }
    Ok(code)
}
fn user(row: &sqlx::any::AnyRow) -> Result<User, DomainError> {
    Ok(User {
        id: row
            .get::<String, _>("id")
            .parse()
            .map_err(|_| DomainError::internal())?,
        username: row.get("username"),
        display_name: row.get("display_name"),
        active: row.get::<i64, _>("active") == 1,
        platform_admin: row.get::<i64, _>("platform_admin") == 1,
        created_at: row.get("created_at"),
    })
}
async fn insert_user(
    tx: &mut Transaction<'_, Any>,
    username: &str,
    name: &str,
    password_hash: &str,
    admin: bool,
) -> Result<User, DomainError> {
    let username = normalize_username(username)?;
    if name.trim().is_empty()
        || name.len() > 128
        || name.chars().any(char::is_control)
        || !password_hash.starts_with("$argon2id$")
        || password_hash.len() > 512
    {
        return Err(DomainError::validation("Invalid account details"));
    }
    let count: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM local_users WHERE lower(username)=$1")
            .bind(&username)
            .fetch_one(&mut **tx)
            .await
            .map_err(db)?;
    if count != 0 {
        return Err(DomainError::conflict(
            "That username is already taken. Sign in instead.",
        ));
    }
    let u = User {
        id: UserId::new(),
        username,
        display_name: name.trim().into(),
        active: true,
        platform_admin: admin,
        created_at: now(),
    };
    sqlx::query("INSERT INTO local_users(id,username,display_name,password_hash,active,platform_admin,created_at) VALUES($1,$2,$3,$4,1,$5,$6)").bind(u.id.to_string()).bind(&u.username).bind(&u.display_name).bind(password_hash).bind(i64::from(admin)).bind(u.created_at).execute(&mut **tx).await.map_err(db)?;
    Ok(u)
}

/// All local account creation paths provision the same independent personal scope.
async fn create_personal_scope(
    tx: &mut Transaction<'_, Any>,
    user: &User,
) -> Result<(), DomainError> {
    let ws = WorkspaceId::new();
    let created_at = time::OffsetDateTime::from_unix_timestamp(user.created_at)
        .map_err(|_| DomainError::internal())?;
    sqlx::query("INSERT INTO workspaces(id,slug,display_name,created_at) VALUES($1,$2,$3,$4)")
        .bind(ws.to_string())
        .bind(format!("ws-{}", user.id))
        .bind(format!("{}'s Workspace", user.display_name))
        .bind(crate::store::fmt_time(&created_at))
        .execute(&mut **tx)
        .await
        .map_err(db)?;
    sqlx::query("INSERT INTO workspace_members(workspace_id,user_id,role,active,version,created_at) VALUES($1,$2,'owner',1,1,$3)")
        .bind(ws.to_string()).bind(user.id.to_string()).bind(user.created_at)
        .execute(&mut **tx).await.map_err(db)?;
    sqlx::query("INSERT INTO workspace_join_settings(workspace_id,updated_at) VALUES($1,$2)")
        .bind(ws.to_string())
        .bind(user.created_at)
        .execute(&mut **tx)
        .await
        .map_err(db)?;
    membership_event(tx, ws, user.id, "workspace.created", user.created_at).await?;
    Ok(())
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
        username: &str,
        name: &str,
        password_hash: &str,
    ) -> Result<User, DomainError> {
        let _writer = self.writer.lock().await;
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
        let u = insert_user(&mut tx, username, name, password_hash, true).await?;
        create_personal_scope(&mut tx, &u).await?;
        for ws in workspaces {
            sqlx::query("INSERT INTO workspace_members(workspace_id,user_id,role,active,version,created_at) VALUES($1,$2,'owner',1,1,$3)").bind(&ws).bind(u.id.to_string()).bind(now()).execute(&mut *tx).await.map_err(db)?;
            sqlx::query("INSERT INTO workspace_join_settings(workspace_id,updated_at) VALUES($1,$2) ON CONFLICT(workspace_id) DO NOTHING").bind(&ws).bind(now()).execute(&mut *tx).await.map_err(db)?;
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
        let row=sqlx::query("SELECT id,username,display_name,active,platform_admin,created_at FROM local_users WHERE id=$1").bind(id.to_string()).fetch_optional(&self.pool).await.map_err(db)?.ok_or_else(unavailable)?;
        user(&row)
    }
    /// Password hashes stay inside the trusted authentication layer, never JSON.
    pub async fn local_password_record(
        &self,
        handle: &str,
    ) -> Result<Option<(User, String)>, DomainError> {
        let row=sqlx::query("SELECT id,username,display_name,active,platform_admin,created_at,password_hash FROM local_users WHERE lower(username)=$1").bind(normalize_login_handle(handle)?).fetch_optional(&self.pool).await.map_err(db)?;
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
        let row=sqlx::query("SELECT role,active,version,created_at FROM workspace_members WHERE workspace_id=$1 AND user_id=$2 AND active=1").bind(workspace.to_string()).bind(id.to_string()).fetch_optional(&self.pool).await.map_err(db)?.ok_or_else(||DomainError::capability_denied("Workspace membership is required"))?;
        Ok(WorkspaceMember {
            workspace_id: workspace,
            user: u,
            role: role(row.get("role"))?,
            active: true,
            version: row.get("version"),
            created_at: row.get("created_at"),
        })
    }
    pub async fn user_workspaces_with_roles(
        &self,
        id: UserId,
    ) -> Result<Vec<(Workspace, WorkspaceRole)>, DomainError> {
        let u = self.local_user(id).await?;
        if !u.active {
            return Err(unavailable());
        }
        let rows = sqlx::query(
            "SELECT w.id, w.slug, w.display_name, w.created_at, m.role
             FROM workspace_members m
             JOIN workspaces w ON w.id = m.workspace_id
             WHERE m.user_id = $1 AND m.active = 1
             ORDER BY m.created_at, w.id",
        )
        .bind(id.to_string())
        .fetch_all(&self.pool)
        .await
        .map_err(db)?;
        rows.into_iter()
            .map(|row| {
                let workspace = Workspace {
                    id: row
                        .try_get::<String, _>(0)
                        .map_err(db)?
                        .parse()
                        .map_err(|_| DomainError::internal())?,
                    slug: row.try_get(1).map_err(db)?,
                    display_name: row.try_get(2).map_err(db)?,
                    created_at: time::OffsetDateTime::parse(
                        &row.try_get::<String, _>(3).map_err(db)?,
                        &time::format_description::well_known::Rfc3339,
                    )
                    .unwrap_or(time::OffsetDateTime::UNIX_EPOCH),
                };
                let member_role = role(row.try_get(4).map_err(db)?)?;
                Ok((workspace, member_role))
            })
            .collect()
    }
    pub async fn user_workspaces(&self, id: UserId) -> Result<Vec<Workspace>, DomainError> {
        Ok(self
            .user_workspaces_with_roles(id)
            .await?
            .into_iter()
            .map(|(workspace, _)| workspace)
            .collect())
    }
}
/// Escape user typing so `%` and `_` stay literal inside LIKE.
fn like_pattern(query: &str) -> String {
    let mut pattern = String::with_capacity(query.len() + 2);
    pattern.push('%');
    for character in query.chars() {
        if matches!(character, '\\' | '%' | '_') {
            pattern.push('\\');
        }
        pattern.push(character);
    }
    pattern.push('%');
    pattern
}

fn role(s: String) -> Result<WorkspaceRole, DomainError> {
    match s.as_str() {
        "owner" => Ok(WorkspaceRole::Owner),
        "editor" => Ok(WorkspaceRole::Editor),
        "member" => Ok(WorkspaceRole::Member),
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
        WorkspaceRole::Member => 1,
        WorkspaceRole::Editor => 2,
        WorkspaceRole::Owner => 3,
    }
}
const JOIN_SETTINGS_SELECT: &str = "SELECT js.workspace_id, js.invite_code, js.invite_created_at, js.invite_expires_at, js.invite_role, js.link_ttl_seconds, js.require_approval, js.discoverable, js.member_limit, js.version, (SELECT COUNT(*) FROM workspace_members m WHERE m.workspace_id=js.workspace_id AND m.active=1) AS member_count FROM workspace_join_settings js";

fn join_settings(row: &sqlx::any::AnyRow) -> Result<WorkspaceJoinSettings, DomainError> {
    Ok(WorkspaceJoinSettings {
        workspace_id: row
            .get::<String, _>("workspace_id")
            .parse()
            .map_err(|_| DomainError::internal())?,
        invite_code: row.get("invite_code"),
        invite_created_at: row.get("invite_created_at"),
        invite_expires_at: row.get("invite_expires_at"),
        invite_role: role(row.get("invite_role"))?,
        link_ttl_seconds: row.get("link_ttl_seconds"),
        require_approval: row.get::<i64, _>("require_approval") == 1,
        discoverable: row.get::<i64, _>("discoverable") == 1,
        member_limit: row.get("member_limit"),
        member_count: row.get("member_count"),
        version: row.get("version"),
    })
}
async fn ensure_join_settings(
    tx: &mut Transaction<'_, Any>,
    ws: WorkspaceId,
    time: i64,
) -> Result<(), DomainError> {
    sqlx::query("INSERT INTO workspace_join_settings(workspace_id,updated_at) VALUES($1,$2) ON CONFLICT(workspace_id) DO NOTHING")
        .bind(ws.to_string())
        .bind(time)
        .execute(&mut **tx)
        .await
        .map_err(db)?;
    Ok(())
}
async fn join_settings_tx(
    tx: &mut Transaction<'_, Any>,
    ws: WorkspaceId,
) -> Result<WorkspaceJoinSettings, DomainError> {
    let sql = format!("{JOIN_SETTINGS_SELECT} WHERE js.workspace_id=$1");
    let row = sqlx::query(&sql)
        .bind(ws.to_string())
        .fetch_optional(&mut **tx)
        .await
        .map_err(db)?
        .ok_or_else(|| DomainError::not_found("Workspace settings are unavailable"))?;
    join_settings(&row)
}
async fn require_owner_tx(
    tx: &mut Transaction<'_, Any>,
    ws: WorkspaceId,
    actor: UserId,
) -> Result<(), DomainError> {
    if member_role_tx(tx, ws, actor).await? != WorkspaceRole::Owner {
        return Err(DomainError::capability_denied(
            "Only the workspace owner may manage joining",
        ));
    }
    Ok(())
}
async fn workspace_profile_tx(
    tx: &mut Transaction<'_, Any>,
    ws: WorkspaceId,
) -> Result<WorkspaceProfile, DomainError> {
    let row = sqlx::query(
        "SELECT w.slug,w.display_name,COALESCE(p.description,'') AS description,(SELECT COUNT(*) FROM workspace_members m WHERE m.workspace_id=w.id AND m.active=1) AS member_count FROM workspaces w LEFT JOIN workspace_profiles p ON p.workspace_id=w.id WHERE w.id=$1",
    )
    .bind(ws.to_string())
    .fetch_optional(&mut **tx)
    .await
    .map_err(db)?
    .ok_or_else(|| DomainError::not_found("workspace not found"))?;
    Ok(WorkspaceProfile {
        id: ws,
        slug: row.get("slug"),
        display_name: row.get("display_name"),
        description: row.get("description"),
        member_count: row.get("member_count"),
    })
}

fn validate_join_settings(input: &JoinSettingsUpdate) -> Result<(), DomainError> {
    if input.invite_role == WorkspaceRole::Owner
        || !(0..=100_000).contains(&input.member_limit)
        || !(input.link_ttl_seconds == 0 || (3600..=31_536_000).contains(&input.link_ttl_seconds))
    {
        return Err(DomainError::validation(
            "Choose member/editor access, up to 100000 members and a link lifetime of at most one year",
        ));
    }
    Ok(())
}
async fn admit_capacity(
    tx: &mut Transaction<'_, Any>,
    ws: WorkspaceId,
    limit: i64,
) -> Result<(), DomainError> {
    if limit <= 0 {
        return Ok(());
    }
    let count: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM workspace_members WHERE workspace_id=$1 AND active=1",
    )
    .bind(ws.to_string())
    .fetch_one(&mut **tx)
    .await
    .map_err(db)?;
    if count >= limit {
        return Err(DomainError::conflict(
            "This workspace has reached its member limit",
        ));
    }
    Ok(())
}
async fn upsert_member_tx(
    tx: &mut Transaction<'_, Any>,
    ws: WorkspaceId,
    user: UserId,
    role: WorkspaceRole,
    time: i64,
) -> Result<(), DomainError> {
    sqlx::query("INSERT INTO workspace_members(workspace_id,user_id,role,active,version,created_at) VALUES($1,$2,$3,1,1,$4) ON CONFLICT(workspace_id,user_id) DO UPDATE SET role=$3,active=1,version=workspace_members.version+1")
        .bind(ws.to_string())
        .bind(user.to_string())
        .bind(role.as_str())
        .bind(time)
        .execute(&mut **tx)
        .await
        .map_err(db)?;
    Ok(())
}
#[allow(clippy::too_many_arguments)]
async fn join_tx(
    tx: &mut Transaction<'_, Any>,
    ws: WorkspaceId,
    slug: &str,
    user: UserId,
    role: WorkspaceRole,
    require_approval: bool,
    member_limit: i64,
    source: &str,
    time: i64,
) -> Result<JoinOutcome, DomainError> {
    let active: Option<i64> = sqlx::query_scalar("SELECT active FROM local_users WHERE id=$1")
        .bind(user.to_string())
        .fetch_optional(&mut **tx)
        .await
        .map_err(db)?;
    if active != Some(1) {
        return Err(unavailable());
    }
    let member: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM workspace_members WHERE workspace_id=$1 AND user_id=$2 AND active=1",
    )
    .bind(ws.to_string())
    .bind(user.to_string())
    .fetch_one(&mut **tx)
    .await
    .map_err(db)?;
    if member != 0 {
        return Err(DomainError::conflict(
            "You are already a member of this workspace",
        ));
    }
    let pending: Option<String> = sqlx::query_scalar(
        "SELECT id FROM workspace_join_requests WHERE workspace_id=$1 AND user_id=$2 AND status='pending'",
    )
    .bind(ws.to_string())
    .bind(user.to_string())
    .fetch_optional(&mut **tx)
    .await
    .map_err(db)?;
    if pending.is_some() {
        return Ok(JoinOutcome {
            status: JoinStatus::Pending,
            workspace_slug: slug.into(),
            role,
        });
    }
    admit_capacity(tx, ws, member_limit).await?;
    if require_approval {
        sqlx::query("INSERT INTO workspace_join_requests(id,workspace_id,user_id,role,source,status,created_at) VALUES($1,$2,$3,$4,$5,'pending',$6)")
            .bind(uuid::Uuid::now_v7().to_string())
            .bind(ws.to_string())
            .bind(user.to_string())
            .bind(role.as_str())
            .bind(source)
            .bind(time)
            .execute(&mut **tx)
            .await
            .map_err(db)?;
        membership_event(tx, ws, user, "workspace.join.requested", time).await?;
        return Ok(JoinOutcome {
            status: JoinStatus::Pending,
            workspace_slug: slug.into(),
            role,
        });
    }
    upsert_member_tx(tx, ws, user, role, time).await?;
    membership_event(tx, ws, user, "workspace.member.joined", time).await?;
    Ok(JoinOutcome {
        status: JoinStatus::Member,
        workspace_slug: slug.into(),
        role,
    })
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

    /// Human-facing workspace identity used by the settings dialog. Owner only.
    pub async fn workspace_profile(
        &self,
        ws: WorkspaceId,
        actor: UserId,
    ) -> Result<WorkspaceProfile, DomainError> {
        let mut tx = self.pool.begin().await.map_err(db)?;
        require_owner_tx(&mut tx, ws, actor).await?;
        let profile = workspace_profile_tx(&mut tx, ws).await?;
        tx.commit().await.map_err(db)?;
        Ok(profile)
    }

    pub async fn update_workspace_profile(
        &self,
        ws: WorkspaceId,
        actor: UserId,
        display_name: &str,
        description: &str,
    ) -> Result<WorkspaceProfile, DomainError> {
        let name = display_name.trim();
        let description = description.trim();
        if name.is_empty() || name.chars().count() > 64 || name.chars().any(char::is_control) {
            return Err(DomainError::validation(
                "Workspace name must be 1-64 characters",
            ));
        }
        if description.chars().count() > 500
            || description
                .chars()
                .any(|c| c.is_control() && !matches!(c, '\n' | '\r' | '\t'))
        {
            return Err(DomainError::validation(
                "Workspace description must be at most 500 characters",
            ));
        }
        let _writer = self.writer.lock().await;
        let mut guard = self.pool.begin().await.map_err(db)?;
        crate::agent_identity::lock_guard(&mut guard).await?;
        let time = crate::agent_identity::observe_time(&mut guard).await?;
        let outcome = async {
            let mut tx = guard.begin().await.map_err(db)?;
            require_owner_tx(&mut tx, ws, actor).await?;
            sqlx::query("UPDATE workspaces SET display_name=$1 WHERE id=$2")
                .bind(name)
                .bind(ws.to_string())
                .execute(&mut *tx)
                .await
                .map_err(db)?;
            sqlx::query("INSERT INTO workspace_profiles(workspace_id,description,updated_at) VALUES($1,$2,$3) ON CONFLICT(workspace_id) DO UPDATE SET description=$2,updated_at=$3")
                .bind(ws.to_string())
                .bind(description)
                .bind(time)
                .execute(&mut *tx)
                .await
                .map_err(db)?;
            membership_event(&mut tx, ws, actor, "workspace.profile.updated", time).await?;
            let profile = workspace_profile_tx(&mut tx, ws).await?;
            tx.commit().await.map_err(db)?;
            Ok(profile)
        }
        .await;
        crate::agent_identity::finish_observed_transaction(guard, outcome).await
    }

    /// Joining policy, including the current invite code. Owner only.
    pub async fn workspace_join_settings(
        &self,
        ws: WorkspaceId,
        actor: UserId,
    ) -> Result<WorkspaceJoinSettings, DomainError> {
        let mut tx = self.pool.begin().await.map_err(db)?;
        ensure_join_settings(&mut tx, ws, now()).await?;
        require_owner_tx(&mut tx, ws, actor).await?;
        let settings = join_settings_tx(&mut tx, ws).await?;
        tx.commit().await.map_err(db)?;
        Ok(settings)
    }

    pub async fn update_workspace_join_settings(
        &self,
        ws: WorkspaceId,
        actor: UserId,
        input: JoinSettingsUpdate,
    ) -> Result<WorkspaceJoinSettings, DomainError> {
        validate_join_settings(&input)?;
        let _writer = self.writer.lock().await;
        let mut guard = self.pool.begin().await.map_err(db)?;
        crate::agent_identity::lock_guard(&mut guard).await?;
        let time = crate::agent_identity::observe_time(&mut guard).await?;
        let outcome = async {
            let mut tx = guard.begin().await.map_err(db)?;
            ensure_join_settings(&mut tx, ws, time).await?;
            require_owner_tx(&mut tx, ws, actor).await?;
            let changed = sqlx::query("UPDATE workspace_join_settings SET require_approval=$1,discoverable=$2,member_limit=$3,link_ttl_seconds=$4,invite_role=$5,version=version+1,updated_at=$6 WHERE workspace_id=$7 AND version=$8")
                .bind(i64::from(input.require_approval))
                .bind(i64::from(input.discoverable))
                .bind(input.member_limit)
                .bind(input.link_ttl_seconds)
                .bind(input.invite_role.as_str())
                .bind(time)
                .bind(ws.to_string())
                .bind(input.version)
                .execute(&mut *tx)
                .await
                .map_err(db)?
                .rows_affected();
            if changed != 1 {
                return Err(DomainError::conflict(
                    "Refresh workspace settings before saving",
                ));
            }
            membership_event(&mut tx, ws, actor, "workspace.join.policy_changed", time).await?;
            let settings = join_settings_tx(&mut tx, ws).await?;
            tx.commit().await.map_err(db)?;
            Ok(settings)
        }
        .await;
        crate::agent_identity::finish_observed_transaction(guard, outcome).await
    }

    /// Issue a fresh invite code, replacing the previous link immediately.
    pub async fn rotate_workspace_invite_code(
        &self,
        ws: WorkspaceId,
        actor: UserId,
        code: &str,
    ) -> Result<WorkspaceJoinSettings, DomainError> {
        let code = normalize_join_code(code)?;
        let _writer = self.writer.lock().await;
        let mut guard = self.pool.begin().await.map_err(db)?;
        crate::agent_identity::lock_guard(&mut guard).await?;
        let time = crate::agent_identity::observe_time(&mut guard).await?;
        let outcome = async {
            let mut tx = guard.begin().await.map_err(db)?;
            ensure_join_settings(&mut tx, ws, time).await?;
            require_owner_tx(&mut tx, ws, actor).await?;
            let ttl: i64 =
                sqlx::query_scalar("SELECT link_ttl_seconds FROM workspace_join_settings WHERE workspace_id=$1")
                    .bind(ws.to_string())
                    .fetch_one(&mut *tx)
                    .await
                    .map_err(db)?;
            let expires = (ttl > 0).then_some(time + ttl);
            sqlx::query("UPDATE workspace_join_settings SET invite_code=$1,invite_created_at=$2,invite_expires_at=$3,version=version+1,updated_at=$2 WHERE workspace_id=$4")
                .bind(&code)
                .bind(time)
                .bind(expires)
                .bind(ws.to_string())
                .execute(&mut *tx)
                .await
                .map_err(db)?;
            membership_event(&mut tx, ws, actor, "workspace.invite_code.rotated", time).await?;
            let settings = join_settings_tx(&mut tx, ws).await?;
            tx.commit().await.map_err(db)?;
            Ok(settings)
        }
        .await;
        crate::agent_identity::finish_observed_transaction(guard, outcome).await
    }

    /// Public preview for an invite link: never reveals the code or its owner.
    pub async fn preview_invite_code(&self, code: &str) -> Result<JoinPreview, DomainError> {
        let code = normalize_join_code(code)?;
        let time = now();
        let row = sqlx::query("SELECT js.invite_role,js.invite_expires_at,js.require_approval,js.member_limit,w.slug,w.display_name,(SELECT COUNT(*) FROM workspace_members m WHERE m.workspace_id=js.workspace_id AND m.active=1) AS member_count FROM workspace_join_settings js JOIN workspaces w ON w.id=js.workspace_id WHERE js.invite_code=$1 AND (js.invite_expires_at IS NULL OR js.invite_expires_at>$2)")
            .bind(&code)
            .bind(time)
            .fetch_optional(&self.pool)
            .await
            .map_err(db)?
            .ok_or_else(|| {
                DomainError::not_found("Invitation code is invalid or has expired")
            })?;
        Ok(JoinPreview {
            workspace_slug: row.get("slug"),
            display_name: row.get("display_name"),
            member_count: row.get("member_count"),
            member_limit: row.get("member_limit"),
            require_approval: row.get::<i64, _>("require_approval") == 1,
            role: role(row.get("invite_role"))?,
            expires_at: row.get("invite_expires_at"),
        })
    }

    pub async fn join_with_code(
        &self,
        code: &str,
        user: UserId,
    ) -> Result<JoinOutcome, DomainError> {
        let code = normalize_join_code(code)?;
        let _writer = self.writer.lock().await;
        let mut guard = self.pool.begin().await.map_err(db)?;
        crate::agent_identity::lock_guard(&mut guard).await?;
        let time = crate::agent_identity::observe_time(&mut guard).await?;
        let outcome = async {
            let mut tx = guard.begin().await.map_err(db)?;
            let row = sqlx::query("SELECT js.workspace_id,js.invite_role,js.require_approval,js.member_limit,w.slug FROM workspace_join_settings js JOIN workspaces w ON w.id=js.workspace_id WHERE js.invite_code=$1 AND (js.invite_expires_at IS NULL OR js.invite_expires_at>$2)")
                .bind(&code)
                .bind(time)
                .fetch_optional(&mut *tx)
                .await
                .map_err(db)?
                .ok_or_else(|| {
                    DomainError::not_found("Invitation code is invalid or has expired")
                })?;
            let ws: WorkspaceId = row
                .get::<String, _>("workspace_id")
                .parse()
                .map_err(|_| DomainError::internal())?;
            let slug: String = row.get("slug");
            let result = join_tx(
                &mut tx,
                ws,
                &slug,
                user,
                role(row.get("invite_role"))?,
                row.get::<i64, _>("require_approval") == 1,
                row.get("member_limit"),
                "code",
                time,
            )
            .await?;
            tx.commit().await.map_err(db)?;
            Ok(result)
        }
        .await;
        crate::agent_identity::finish_observed_transaction(guard, outcome).await
    }

    /// A signed-in non-member asks a discoverable workspace to let them in.
    pub async fn request_workspace_join(
        &self,
        slug: &str,
        user: UserId,
    ) -> Result<JoinOutcome, DomainError> {
        let _writer = self.writer.lock().await;
        let mut guard = self.pool.begin().await.map_err(db)?;
        crate::agent_identity::lock_guard(&mut guard).await?;
        let time = crate::agent_identity::observe_time(&mut guard).await?;
        let outcome = async {
            let mut tx = guard.begin().await.map_err(db)?;
            let row = sqlx::query("SELECT js.workspace_id,js.invite_role,js.require_approval,js.member_limit,js.discoverable,w.slug FROM workspace_join_settings js JOIN workspaces w ON w.id=js.workspace_id WHERE w.slug=$1")
                .bind(slug)
                .fetch_optional(&mut *tx)
                .await
                .map_err(db)?
                .ok_or_else(|| DomainError::not_found("workspace not found"))?;
            if row.get::<i64, _>("discoverable") != 1 {
                return Err(DomainError::not_found(
                    "This workspace is not open for discovery",
                ));
            }
            let ws: WorkspaceId = row
                .get::<String, _>("workspace_id")
                .parse()
                .map_err(|_| DomainError::internal())?;
            let result = join_tx(
                &mut tx,
                ws,
                slug,
                user,
                role(row.get("invite_role"))?,
                row.get::<i64, _>("require_approval") == 1,
                row.get("member_limit"),
                "search",
                time,
            )
            .await?;
            tx.commit().await.map_err(db)?;
            Ok(result)
        }
        .await;
        crate::agent_identity::finish_observed_transaction(guard, outcome).await
    }

    pub async fn list_join_requests(
        &self,
        ws: WorkspaceId,
        actor: UserId,
    ) -> Result<Vec<WorkspaceJoinRequest>, DomainError> {
        let mut tx = self.pool.begin().await.map_err(db)?;
        require_owner_tx(&mut tx, ws, actor).await?;
        let rows = sqlx::query("SELECT r.id AS request_id,r.workspace_id,r.role,r.source,r.status,r.created_at,w.slug,u.id,u.username,u.display_name,u.active,u.platform_admin,u.created_at AS user_created_at FROM workspace_join_requests r JOIN workspaces w ON w.id=r.workspace_id JOIN local_users u ON u.id=r.user_id WHERE r.workspace_id=$1 AND r.status='pending' ORDER BY r.created_at")
            .bind(ws.to_string())
            .fetch_all(&mut *tx)
            .await
            .map_err(db)?;
        let mut out = Vec::with_capacity(rows.len());
        for row in rows {
            out.push(WorkspaceJoinRequest {
                id: row.get("request_id"),
                workspace_id: ws,
                workspace_slug: row.get("slug"),
                user: User {
                    id: row
                        .get::<String, _>("id")
                        .parse()
                        .map_err(|_| DomainError::internal())?,
                    username: row.get("username"),
                    display_name: row.get("display_name"),
                    active: row.get::<i64, _>("active") == 1,
                    platform_admin: row.get::<i64, _>("platform_admin") == 1,
                    created_at: row.get("user_created_at"),
                },
                role: role(row.get("role"))?,
                source: row.get("source"),
                status: row.get("status"),
                created_at: row.get("created_at"),
            });
        }
        tx.commit().await.map_err(db)?;
        Ok(out)
    }

    pub async fn decide_join_request(
        &self,
        ws: WorkspaceId,
        actor: UserId,
        request_id: &str,
        approve: bool,
    ) -> Result<(), DomainError> {
        let _writer = self.writer.lock().await;
        let mut guard = self.pool.begin().await.map_err(db)?;
        crate::agent_identity::lock_guard(&mut guard).await?;
        let time = crate::agent_identity::observe_time(&mut guard).await?;
        let outcome = async {
            let mut tx = guard.begin().await.map_err(db)?;
            require_owner_tx(&mut tx, ws, actor).await?;
            let row = sqlx::query("SELECT r.user_id,r.role,r.status,js.member_limit FROM workspace_join_requests r JOIN workspace_join_settings js ON js.workspace_id=r.workspace_id WHERE r.id=$1 AND r.workspace_id=$2")
                .bind(request_id)
                .bind(ws.to_string())
                .fetch_optional(&mut *tx)
                .await
                .map_err(db)?
                .ok_or_else(|| DomainError::not_found("Join request not found"))?;
            if row.get::<String, _>("status") != "pending" {
                return Err(DomainError::conflict(
                    "This joining request was already decided",
                ));
            }
            let user: UserId = row
                .get::<String, _>("user_id")
                .parse()
                .map_err(|_| DomainError::internal())?;
            let status = if approve {
                admit_capacity(&mut tx, ws, row.get("member_limit")).await?;
                upsert_member_tx(&mut tx, ws, user, role(row.get("role"))?, time).await?;
                "approved"
            } else {
                "rejected"
            };
            sqlx::query("UPDATE workspace_join_requests SET status=$1,decided_at=$2,decided_by=$3 WHERE id=$4 AND status='pending'")
                .bind(status)
                .bind(time)
                .bind(actor.to_string())
                .bind(request_id)
                .execute(&mut *tx)
                .await
                .map_err(db)?;
            membership_event(
                &mut tx,
                ws,
                user,
                if approve {
                    "workspace.join.approved"
                } else {
                    "workspace.join.rejected"
                },
                time,
            )
            .await?;
            tx.commit().await.map_err(db)?;
            Ok(())
        }
        .await;
        crate::agent_identity::finish_observed_transaction(guard, outcome).await
    }

    /// Discoverable workspaces matching the caller's keyword by name, slug or
    /// id. Workspaces the caller already belongs to stay visible with
    /// `joined = true` so an owner can confirm that discovery works.
    pub async fn discover_workspaces(
        &self,
        user: UserId,
        query: &str,
    ) -> Result<Vec<WorkspaceDiscovery>, DomainError> {
        let needle = query.trim().to_lowercase();
        let pattern = like_pattern(&needle);
        let rows = sqlx::query("SELECT w.id,w.slug,w.display_name,COALESCE(p.description,'') AS description,js.member_limit,js.require_approval,(SELECT COUNT(*) FROM workspace_members m WHERE m.workspace_id=w.id AND m.active=1) AS member_count,(SELECT COUNT(*) FROM workspace_join_requests r WHERE r.workspace_id=w.id AND r.user_id=$1 AND r.status='pending') AS pending_requests,(SELECT COUNT(*) FROM workspace_members m WHERE m.workspace_id=w.id AND m.user_id=$1 AND m.active=1) AS joined FROM workspaces w JOIN workspace_join_settings js ON js.workspace_id=w.id LEFT JOIN workspace_profiles p ON p.workspace_id=w.id WHERE js.discoverable=1 AND ($2='' OR lower(w.display_name) LIKE $3 ESCAPE '\\' OR w.slug LIKE $3 ESCAPE '\\' OR w.id LIKE $3 ESCAPE '\\' OR lower(COALESCE(p.description,'')) LIKE $3 ESCAPE '\\') ORDER BY w.created_at DESC LIMIT 100")
            .bind(user.to_string())
            .bind(&needle)
            .bind(&pattern)
            .fetch_all(&self.pool)
            .await
            .map_err(db)?;
        let mut out = Vec::with_capacity(rows.len());
        for row in rows {
            out.push(WorkspaceDiscovery {
                id: row
                    .get::<String, _>("id")
                    .parse()
                    .map_err(|_| DomainError::internal())?,
                slug: row.get("slug"),
                display_name: row.get("display_name"),
                description: row.get("description"),
                member_count: row.get("member_count"),
                member_limit: row.get("member_limit"),
                require_approval: row.get::<i64, _>("require_approval") == 1,
                requested: row.get::<i64, _>("pending_requests") > 0,
                joined: row.get::<i64, _>("joined") > 0,
            });
        }
        Ok(out)
    }

    /// Registration through an invite link: the account and the join happen
    /// together, so a code holder never needs open registration.
    pub async fn register_with_join_code(
        &self,
        code: &str,
        username: &str,
        name: &str,
        password_hash: &str,
    ) -> Result<(User, JoinOutcome), DomainError> {
        let code = normalize_join_code(code)?;
        let _writer = self.writer.lock().await;
        let mut guard = self.pool.begin().await.map_err(db)?;
        crate::agent_identity::lock_guard(&mut guard).await?;
        let time = crate::agent_identity::observe_time(&mut guard).await?;
        let outcome = async {
            let mut tx = guard.begin().await.map_err(db)?;
            let row = sqlx::query("SELECT js.workspace_id,js.invite_role,js.require_approval,js.member_limit,w.slug FROM workspace_join_settings js JOIN workspaces w ON w.id=js.workspace_id WHERE js.invite_code=$1 AND (js.invite_expires_at IS NULL OR js.invite_expires_at>$2)")
                .bind(&code)
                .bind(time)
                .fetch_optional(&mut *tx)
                .await
                .map_err(db)?
                .ok_or_else(|| {
                    DomainError::not_found("Invitation code is invalid or has expired")
                })?;
            let ws: WorkspaceId = row
                .get::<String, _>("workspace_id")
                .parse()
                .map_err(|_| DomainError::internal())?;
            let slug: String = row.get("slug");
            let u = insert_user(&mut tx, username, name, password_hash, false).await?;
            create_personal_scope(&mut tx, &u).await?;
            let result = join_tx(
                &mut tx,
                ws,
                &slug,
                u.id,
                role(row.get("invite_role"))?,
                row.get::<i64, _>("require_approval") == 1,
                row.get("member_limit"),
                "code",
                time,
            )
            .await?;
            tx.commit().await.map_err(db)?;
            Ok((u, result))
        }
        .await;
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
        let _writer = self.writer.lock().await;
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
        let created_at: i64 = sqlx::query_scalar(
            "SELECT created_at FROM workspace_members WHERE workspace_id=$1 AND user_id=$2",
        )
        .bind(ws.to_string())
        .bind(target.to_string())
        .fetch_one(&mut *tx)
        .await
        .map_err(db)?;
        let target_user = local_user_tx(&mut tx, target).await?;
        tx.commit().await.map_err(db)?;
        if !active {
            self.revocations.member_removed(ws, target);
        }
        drop(_writer);
        Ok(WorkspaceMember {
            workspace_id: ws,
            user: target_user,
            role,
            active,
            version: version + 1,
            created_at,
        })
    }
}

impl DatabaseStore {
    pub async fn create_user_workspace(
        &self,
        ws: &Workspace,
        id: UserId,
    ) -> Result<(), DomainError> {
        let _writer = self.writer.lock().await;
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
        sqlx::query("INSERT INTO workspace_join_settings(workspace_id,updated_at) VALUES($1,$2) ON CONFLICT(workspace_id) DO NOTHING").bind(ws.id.to_string()).bind(now()).execute(&mut *tx).await.map_err(db)?;
        tx.commit().await.map_err(db)
    }
    /// Rate-limit sign-in attempts for one account handle.
    /// Platform administrators are exempt from per-username lockout (mirroring Warpgate's
    /// `exempt_admins`) so an attacker spamming an admin's username cannot lock out operators,
    /// and non-existent usernames do not allocate per-account rows.
    pub async fn admit_local_auth(&self, account: &str) -> Result<(), DomainError> {
        let normalized = account.trim().to_ascii_lowercase();
        let admin_status: Option<i64> =
            sqlx::query_scalar("SELECT platform_admin FROM local_users WHERE username = $1")
                .bind(&normalized)
                .fetch_optional(&self.pool)
                .await
                .map_err(db)?;
        match admin_status {
            Some(1) => {
                self.admit_buckets(&[("local-auth-admin-global", 600)])
                    .await
            }
            Some(_) => {
                let key = format!("account:{}", hash_token(&normalized));
                self.admit_buckets(&[("local-auth-password-global", 600), (key.as_str(), 10)])
                    .await
            }
            None => {
                self.admit_buckets(&[("local-auth-password-global", 600)])
                    .await
            }
        }
    }
    /// Rate-limit authenticated account-security changes separately from
    /// unauthenticated sign-in traffic so anonymous login floods cannot block
    /// authenticated operators rotating passwords or passkeys.
    pub async fn admit_account_security(&self, username: &str) -> Result<(), DomainError> {
        let key = format!(
            "account-security:{}",
            hash_token(&username.trim().to_ascii_lowercase())
        );
        self.admit_buckets(&[("account-security-global", 600), (key.as_str(), 30)])
            .await
    }
    /// Rate-limit a public authentication flow (for example a passkey
    /// ceremony) independently from password admission so password spam never
    /// locks out passkey sign-in.
    pub async fn admit_local_auth_flow(&self, scope: &str) -> Result<(), DomainError> {
        let key = format!("flow:{}", hash_token(scope));
        self.admit_buckets(&[("passkey-auth-global", 1200), (key.as_str(), 300)])
            .await
    }
    /// Rate-limit invite-code probing independently from sign-in so that a
    /// wave of bad links cannot lock operators out of their accounts.
    pub async fn admit_join_attempt(&self, code: &str) -> Result<(), DomainError> {
        let key = format!(
            "join-code:{}",
            hash_token(&code.trim().to_ascii_lowercase())
        );
        self.admit_buckets(&[("join-global", 600), (key.as_str(), 20)])
            .await
    }
    async fn admit_buckets(&self, buckets: &[(&str, i64)]) -> Result<(), DomainError> {
        let _writer = self.writer.lock().await;
        let mut tx = self.pool.begin().await.map_err(db)?;
        crate::agent_identity::lock_guard(&mut tx).await?;
        let time = crate::agent_identity::observe_time(&mut tx).await?;
        let mut allowed = true;
        for (bucket, max) in buckets {
            sqlx::query("INSERT INTO local_auth_limits(bucket,window_started_at,attempts) VALUES($1,$2,0) ON CONFLICT(bucket) DO NOTHING").bind(bucket).bind(time).execute(&mut *tx).await.map_err(db)?;
            sqlx::query("UPDATE local_auth_limits SET attempts=CASE WHEN window_started_at+300<=$1 THEN 1 ELSE attempts+1 END,window_started_at=CASE WHEN window_started_at+300<=$1 THEN $1 ELSE window_started_at END WHERE bucket=$2").bind(time).bind(bucket).execute(&mut *tx).await.map_err(db)?;
            let count: i64 =
                sqlx::query_scalar("SELECT attempts FROM local_auth_limits WHERE bucket=$1")
                    .bind(bucket)
                    .fetch_one(&mut *tx)
                    .await
                    .map_err(db)?;
            allowed &= count <= *max;
            if !allowed {
                break;
            } // A global denial must not create arbitrary per-key buckets.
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
                "Too many attempts. Try again later.",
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
            "SELECT m.workspace_id, m.role, m.active, m.version, m.created_at AS member_created_at, \
                    u.id, u.username, u.display_name, u.active AS user_active, u.platform_admin, u.created_at AS user_created_at \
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
                username: row.get("username"),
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
                created_at: row.get("member_created_at"),
            });
        }
        Ok(out)
    }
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
        let _writer = self.writer.lock().await;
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
        let _writer = self.writer.lock().await;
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
        let rows = sqlx::query("SELECT id, username, display_name, active, platform_admin, created_at FROM local_users ORDER BY created_at DESC")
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
        username: &str,
        name: &str,
        password_hash: &str,
        admin: bool,
    ) -> Result<User, DomainError> {
        let _writer = self.writer.lock().await;
        let mut tx = self.pool.begin().await.map_err(db)?;
        crate::agent_identity::lock_guard(&mut tx).await?;
        let u = insert_user(&mut tx, username, name, password_hash, admin).await?;
        create_personal_scope(&mut tx, &u).await?;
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
        let _writer = self.writer.lock().await;
        let mut tx = self.pool.begin().await.map_err(db)?;
        crate::agent_identity::lock_guard(&mut tx).await?;
        let existing = local_user_tx(&mut tx, id).await?;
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
        let updated = local_user_tx(&mut tx, id).await?;
        tx.commit().await.map_err(db)?;
        if existing.active && !new_active {
            self.revocations.user_deactivated(id);
        }
        drop(_writer);
        Ok(updated)
    }

    pub async fn update_user_password(
        &self,
        id: UserId,
        password_hash: &str,
    ) -> Result<(), DomainError> {
        if !password_hash.starts_with("$argon2id$") || password_hash.len() > 512 {
            return Err(DomainError::validation("Invalid password hash"));
        }
        let _writer = self.writer.lock().await;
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
        let _writer = self.writer.lock().await;
        let mut tx = self.pool.begin().await.map_err(db)?;
        crate::agent_identity::lock_guard(&mut tx).await?;
        let personal_slug = format!("ws-{id}");
        let uid = id.to_string();
        let is_owner: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM workspace_members m \
             JOIN workspaces w ON w.id = m.workspace_id \
             WHERE m.user_id = $1 AND m.role = 'owner' AND m.active = 1 AND w.slug != $2",
        )
        .bind(&uid)
        .bind(&personal_slug)
        .fetch_one(&mut *tx)
        .await
        .map_err(db)?;
        if is_owner > 0 {
            return Err(DomainError::conflict(
                "Cannot delete user who is currently the owner of a workspace. Transfer ownership first.",
            ));
        }
        sqlx::query("DELETE FROM workspace_members WHERE user_id=$1")
            .bind(&uid)
            .execute(&mut *tx)
            .await
            .map_err(db)?;

        // Deleting an account must also end the devices it approved rather
        // than leaving ownerless installations able to keep calling upstream.
        let records: Vec<String> = sqlx::query_scalar(
            "SELECT i.record FROM agent_installations i              JOIN agent_installation_owners o ON o.installation_id = i.id              WHERE o.user_id = $1 ORDER BY i.workspace_id, i.id",
        )
        .bind(&uid)
        .fetch_all(&mut *tx)
        .await
        .map_err(db)?;
        for raw in records {
            let mut record: InstallationRecord =
                serde_json::from_str(&raw).map_err(|_| DomainError::internal())?;
            crate::capability_quota::lock_workspace(&mut tx, record.installation.workspace_id)
                .await?;
            crate::device_enrollments::revoke_installation_state(&mut tx, &mut record, now())
                .await?;
        }
        sqlx::query("DELETE FROM agent_installation_owners WHERE user_id=$1")
            .bind(&uid)
            .execute(&mut *tx)
            .await
            .map_err(db)?;
        sqlx::query(
            "DELETE FROM application_shares WHERE shared_by_user_id = $1 \
             OR application_id IN (SELECT id FROM applications WHERE owner_user_id = $1)",
        )
        .bind(&uid)
        .execute(&mut *tx)
        .await
        .map_err(db)?;
        sqlx::query("UPDATE applications SET owner_user_id = NULL WHERE owner_user_id = $1")
            .bind(&uid)
            .execute(&mut *tx)
            .await
            .map_err(db)?;
        sqlx::query(
            "UPDATE credentials SET enabled = 0, owner_user_id = NULL, material_owner_id = NULL \
             WHERE owner_user_id = $1 OR material_owner_id = $1",
        )
        .bind(&uid)
        .execute(&mut *tx)
        .await
        .map_err(db)?;
        for table in [
            "ssh_targets",
            "mysql_targets",
            "redis_targets",
            "application_groups",
        ] {
            sqlx::query(&format!(
                "UPDATE {table} SET owner_user_id = NULL WHERE owner_user_id = $1"
            ))
            .bind(&uid)
            .execute(&mut *tx)
            .await
            .map_err(db)?;
        }
        sqlx::query("DELETE FROM workspace_resource_creators WHERE user_id = $1")
            .bind(&uid)
            .execute(&mut *tx)
            .await
            .map_err(db)?;
        sqlx::query("DELETE FROM workspace_join_requests WHERE user_id=$1")
            .bind(&uid)
            .execute(&mut *tx)
            .await
            .map_err(db)?;
        sqlx::query("UPDATE workspace_join_requests SET decided_by = NULL WHERE decided_by = $1")
            .bind(&uid)
            .execute(&mut *tx)
            .await
            .map_err(db)?;
        sqlx::query("DELETE FROM admin_sessions WHERE issuer='veilway:local' AND subject=$1")
            .bind(&uid)
            .execute(&mut *tx)
            .await
            .map_err(db)?;
        crate::account_security::delete_security_rows(&mut tx, id).await?;
        sqlx::query("DELETE FROM local_users WHERE id=$1")
            .bind(&uid)
            .execute(&mut *tx)
            .await
            .map_err(db)?;
        tx.commit().await.map_err(db)?;
        self.revocations.user_deleted(id);
        drop(_writer);
        Ok(())
    }

    pub async fn register_open_user(
        &self,
        username: &str,
        name: &str,
        password_hash: &str,
    ) -> Result<User, DomainError> {
        if !self.is_registration_allowed().await? {
            return Err(DomainError::capability_denied(
                "Registration is currently disabled by administrator",
            ));
        }
        let _writer = self.writer.lock().await;
        let mut guard = self.pool.begin().await.map_err(db)?;
        crate::agent_identity::lock_guard(&mut guard).await?;
        crate::agent_identity::observe_time(&mut guard).await?;
        let outcome = async {
            let mut tx = guard.begin().await.map_err(db)?;
            let u = insert_user(&mut tx, username, name, password_hash, false).await?;
            create_personal_scope(&mut tx, &u).await?;
            tx.commit().await.map_err(db)?;
            Ok(u)
        }
        .await;
        crate::agent_identity::finish_observed_transaction(guard, outcome).await
    }
}

async fn local_user_tx(tx: &mut Transaction<'_, Any>, id: UserId) -> Result<User, DomainError> {
    let row = sqlx::query(
        "SELECT id,username,display_name,active,platform_admin,created_at FROM local_users WHERE id=$1",
    )
    .bind(id.to_string())
    .fetch_optional(&mut **tx)
    .await
    .map_err(db)?
    .ok_or_else(unavailable)?;
    user(&row)
}

/// Repair accounts created by earlier builds of administrator user management
/// that omitted the internal `ws-<userId>` personal scope.
pub(crate) async fn backfill_missing_personal_scopes(
    pool: &sqlx::Pool<Any>,
) -> Result<(), DomainError> {
    let rows = sqlx::query(
        "SELECT u.id, u.username, u.display_name, u.active, u.platform_admin, u.created_at \
         FROM local_users u \
         LEFT JOIN workspaces w ON w.slug = ('ws-' || u.id) \
         WHERE w.id IS NULL \
         ORDER BY u.created_at, u.id",
    )
    .fetch_all(pool)
    .await
    .map_err(db)?;
    if rows.is_empty() {
        return Ok(());
    }
    let mut tx = pool.begin().await.map_err(db)?;
    for row in rows {
        let u = user(&row)?;
        let exists: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM workspaces WHERE slug = $1")
            .bind(format!("ws-{}", u.id))
            .fetch_one(&mut *tx)
            .await
            .map_err(db)?;
        if exists == 0 {
            create_personal_scope(&mut tx, &u).await?;
        }
    }
    tx.commit().await.map_err(db)
}
