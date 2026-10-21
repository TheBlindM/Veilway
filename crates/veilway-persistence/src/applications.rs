//! Application policies and current Installation resource authorization.
use crate::DatabaseStore;
use crate::agent_identity::lock_guard;
use crate::capability_quota::lock_workspace;
use serde::Serialize;
use sqlx::{Any, Transaction};
use veilway_domain::*;
fn db(_: sqlx::Error) -> DomainError {
    DomainError::internal()
}
fn encode<T: Serialize>(value: &T) -> Result<String, DomainError> {
    serde_json::to_string(value).map_err(|_| DomainError::internal())
}
fn decode<T: serde::de::DeserializeOwned>(value: &str) -> Result<T, DomainError> {
    serde_json::from_str(value).map_err(|_| DomainError::internal())
}
fn timestamp(epoch: i64) -> Result<String, DomainError> {
    Ok(crate::store::fmt_time(
        &time::OffsetDateTime::from_unix_timestamp(epoch).map_err(|_| DomainError::internal())?,
    ))
}
pub(crate) async fn checked_applications(
    tx: &mut Transaction<'_, Any>,
    workspace: WorkspaceId,
    ids: &[ConnectorId],
) -> Result<(), DomainError> {
    if ids.is_empty()
        || ids.len() > 100
        || ids.iter().collect::<std::collections::BTreeSet<_>>().len() != ids.len()
    {
        return Err(DomainError::validation(
            "select between 1 and 100 distinct applications",
        ));
    }
    for id in ids {
        let ssh_policy: Option<String> = sqlx::query_scalar("SELECT p.policy FROM ssh_application_policies p JOIN ssh_targets t ON t.id = p.target_id AND t.workspace_id = p.workspace_id WHERE p.target_id = $1 AND p.workspace_id = $2")
            .bind(id.to_string()).bind(workspace.to_string()).fetch_optional(&mut **tx).await.map_err(db)?;
        let redis_policy: Option<String> = if ssh_policy.is_none() {
            sqlx::query_scalar("SELECT p.policy FROM redis_application_policies p JOIN redis_targets t ON t.id = p.target_id AND t.workspace_id = p.workspace_id WHERE p.target_id = $1 AND p.workspace_id = $2")
                .bind(id.to_string()).bind(workspace.to_string()).fetch_optional(&mut **tx).await.map_err(db)?
        } else {
            None
        };
        let mysql_policy: Option<String> = if ssh_policy.is_none() && redis_policy.is_none() {
            sqlx::query_scalar("SELECT p.policy FROM mysql_application_policies p JOIN mysql_targets t ON t.id = p.target_id AND t.workspace_id = p.workspace_id WHERE p.target_id = $1 AND p.workspace_id = $2")
                .bind(id.to_string()).bind(workspace.to_string()).fetch_optional(&mut **tx).await.map_err(db)?
        } else {
            None
        };
        let raw = ssh_policy
            .or(redis_policy)
            .or(mysql_policy)
            .ok_or_else(|| {
                DomainError::validation("application is unavailable or commands are disabled")
            })?;
        let policy: ApplicationPolicy = decode(&raw)?;
        policy.validate()?;
        crate::ssh_console::ensure_can_enable(tx, workspace, *id).await?;
        if !policy.enabled {
            return Err(DomainError::validation(
                "application is unavailable or commands are disabled",
            ));
        }
    }
    Ok(())
}

impl DatabaseStore {
    async fn application_transaction(
        &self,
        workspace: WorkspaceId,
    ) -> Result<Transaction<'_, Any>, DomainError> {
        let mut tx = self.pool.begin().await.map_err(db)?;
        // Auth guard precedes workspace/capability/key locks. Legacy operations
        // never acquire the auth guard after taking those locks.
        lock_guard(&mut tx).await?;
        if !lock_workspace(&mut tx, workspace).await? {
            return Err(DomainError::not_found("workspace not found"));
        }
        Ok(tx)
    }

    pub async fn list_ssh_applications(
        &self,
        workspace: WorkspaceId,
    ) -> Result<Vec<ApplicationSummary>, DomainError> {
        let targets = self.list_ssh_targets(workspace).await?;
        let mut applications = Vec::new();
        for target in targets {
            let raw: Option<String> = sqlx::query_scalar("SELECT policy FROM ssh_application_policies WHERE target_id = $1 AND workspace_id = $2")
                .bind(target.id.to_string()).bind(workspace.to_string()).fetch_optional(&self.pool).await.map_err(db)?;
            let policy: ApplicationPolicy =
                raw.as_deref().map(decode).transpose()?.unwrap_or_default();
            policy.validate()?;
            applications.push(ApplicationSummary {
                id: target.id,
                name: target.name,
                type_id: "ssh".into(),
                operations: if policy.enabled {
                    vec!["ssh.exec".into()]
                } else {
                    vec![]
                },
                policy,
            });
        }
        Ok(applications)
    }

    pub async fn set_ssh_application_policy(
        &self,
        workspace: WorkspaceId,
        id: ConnectorId,
        policy: &ApplicationPolicy,
    ) -> Result<(), DomainError> {
        policy.validate()?;
        let mut tx = self.application_transaction(workspace).await?;
        let found: Option<String> =
            sqlx::query_scalar("SELECT id FROM ssh_targets WHERE id = $1 AND workspace_id = $2")
                .bind(id.to_string())
                .bind(workspace.to_string())
                .fetch_optional(&mut *tx)
                .await
                .map_err(db)?;
        if found.is_none() {
            return Err(DomainError::not_found("application not found"));
        }
        if policy.enabled {
            crate::ssh_console::ensure_can_enable(&mut tx, workspace, id).await?;
        }
        sqlx::query("INSERT INTO ssh_application_policies (target_id, workspace_id, policy) VALUES ($1, $2, $3) ON CONFLICT (target_id) DO UPDATE SET policy = excluded.policy")
            .bind(id.to_string()).bind(workspace.to_string()).bind(encode(policy)?).execute(&mut *tx).await.map_err(db)?;
        tx.commit().await.map_err(db)
    }

    pub async fn list_redis_applications(
        &self,
        workspace: WorkspaceId,
    ) -> Result<Vec<ApplicationSummary>, DomainError> {
        let targets = self.list_redis_targets(workspace).await?;
        let mut applications = Vec::new();
        for target in targets {
            let raw: Option<String> = sqlx::query_scalar("SELECT policy FROM redis_application_policies WHERE target_id = $1 AND workspace_id = $2")
                .bind(target.id.to_string()).bind(workspace.to_string()).fetch_optional(&self.pool).await.map_err(db)?;
            let policy: ApplicationPolicy =
                raw.as_deref().map(decode).transpose()?.unwrap_or_default();
            policy.validate()?;
            applications.push(ApplicationSummary {
                id: target.id,
                name: target.name,
                type_id: "redis".into(),
                operations: if policy.enabled {
                    vec!["redis.exec".into()]
                } else {
                    vec![]
                },
                policy,
            });
        }
        Ok(applications)
    }

    pub async fn set_redis_application_policy(
        &self,
        workspace: WorkspaceId,
        id: ConnectorId,
        policy: &ApplicationPolicy,
    ) -> Result<(), DomainError> {
        policy.validate()?;
        let mut tx = self.application_transaction(workspace).await?;
        let found: Option<String> =
            sqlx::query_scalar("SELECT id FROM redis_targets WHERE id = $1 AND workspace_id = $2")
                .bind(id.to_string())
                .bind(workspace.to_string())
                .fetch_optional(&mut *tx)
                .await
                .map_err(db)?;
        if found.is_none() {
            return Err(DomainError::not_found("application not found"));
        }
        sqlx::query("INSERT INTO redis_application_policies (target_id, workspace_id, policy) VALUES ($1, $2, $3) ON CONFLICT (target_id) DO UPDATE SET policy = excluded.policy")
            .bind(id.to_string()).bind(workspace.to_string()).bind(encode(policy)?).execute(&mut *tx).await.map_err(db)?;
        tx.commit().await.map_err(db)
    }

    pub async fn list_mysql_applications(
        &self,
        workspace: WorkspaceId,
    ) -> Result<Vec<ApplicationSummary>, DomainError> {
        let targets = self.list_mysql_targets(workspace).await?;
        let mut applications = Vec::new();
        for target in targets {
            let raw: Option<String> = sqlx::query_scalar("SELECT policy FROM mysql_application_policies WHERE target_id = $1 AND workspace_id = $2")
                .bind(target.id.to_string()).bind(workspace.to_string()).fetch_optional(&self.pool).await.map_err(db)?;
            let policy: ApplicationPolicy =
                raw.as_deref().map(decode).transpose()?.unwrap_or_default();
            policy.validate()?;
            applications.push(ApplicationSummary {
                id: target.id,
                name: target.name,
                type_id: "mysql".into(),
                operations: if policy.enabled {
                    vec!["mysql.exec".into()]
                } else {
                    vec![]
                },
                policy,
            });
        }
        Ok(applications)
    }

    pub async fn set_mysql_application_policy(
        &self,
        workspace: WorkspaceId,
        id: ConnectorId,
        policy: &ApplicationPolicy,
    ) -> Result<(), DomainError> {
        policy.validate()?;
        let mut tx = self.application_transaction(workspace).await?;
        let found: Option<String> =
            sqlx::query_scalar("SELECT id FROM mysql_targets WHERE id = $1 AND workspace_id = $2")
                .bind(id.to_string())
                .bind(workspace.to_string())
                .fetch_optional(&mut *tx)
                .await
                .map_err(db)?;
        if found.is_none() {
            return Err(DomainError::not_found("application not found"));
        }
        sqlx::query("INSERT INTO mysql_application_policies (target_id, workspace_id, policy) VALUES ($1, $2, $3) ON CONFLICT (target_id) DO UPDATE SET policy = excluded.policy")
            .bind(id.to_string()).bind(workspace.to_string()).bind(encode(policy)?).execute(&mut *tx).await.map_err(db)?;
        tx.commit().await.map_err(db)
    }

    pub async fn list_applications(
        &self,
        workspace: WorkspaceId,
    ) -> Result<Vec<ApplicationSummary>, DomainError> {
        let mut apps = self.list_ssh_applications(workspace).await?;
        apps.extend(self.list_redis_applications(workspace).await?);
        apps.extend(self.list_mysql_applications(workspace).await?);
        Ok(apps)
    }

    pub async fn set_application_policy(
        &self,
        workspace: WorkspaceId,
        id: ConnectorId,
        policy: &ApplicationPolicy,
    ) -> Result<(), DomainError> {
        policy.validate()?;
        let mut tx = self.application_transaction(workspace).await?;
        let is_ssh: Option<String> =
            sqlx::query_scalar("SELECT id FROM ssh_targets WHERE id = $1 AND workspace_id = $2")
                .bind(id.to_string())
                .bind(workspace.to_string())
                .fetch_optional(&mut *tx)
                .await
                .map_err(db)?;
        if is_ssh.is_some() {
            if policy.enabled {
                crate::ssh_console::ensure_can_enable(&mut tx, workspace, id).await?;
            }
            sqlx::query("INSERT INTO ssh_application_policies (target_id, workspace_id, policy) VALUES ($1, $2, $3) ON CONFLICT (target_id) DO UPDATE SET policy = excluded.policy")
                .bind(id.to_string()).bind(workspace.to_string()).bind(encode(policy)?).execute(&mut *tx).await.map_err(db)?;
            return tx.commit().await.map_err(db);
        }
        let is_redis: Option<String> =
            sqlx::query_scalar("SELECT id FROM redis_targets WHERE id = $1 AND workspace_id = $2")
                .bind(id.to_string())
                .bind(workspace.to_string())
                .fetch_optional(&mut *tx)
                .await
                .map_err(db)?;
        if is_redis.is_some() {
            sqlx::query("INSERT INTO redis_application_policies (target_id, workspace_id, policy) VALUES ($1, $2, $3) ON CONFLICT (target_id) DO UPDATE SET policy = excluded.policy")
                .bind(id.to_string()).bind(workspace.to_string()).bind(encode(policy)?).execute(&mut *tx).await.map_err(db)?;
            return tx.commit().await.map_err(db);
        }
        let is_mysql: Option<String> =
            sqlx::query_scalar("SELECT id FROM mysql_targets WHERE id = $1 AND workspace_id = $2")
                .bind(id.to_string())
                .bind(workspace.to_string())
                .fetch_optional(&mut *tx)
                .await
                .map_err(db)?;
        if is_mysql.is_some() {
            sqlx::query("INSERT INTO mysql_application_policies (target_id, workspace_id, policy) VALUES ($1, $2, $3) ON CONFLICT (target_id) DO UPDATE SET policy = excluded.policy")
                .bind(id.to_string()).bind(workspace.to_string()).bind(encode(policy)?).execute(&mut *tx).await.map_err(db)?;
            return tx.commit().await.map_err(db);
        }
        Err(DomainError::not_found("application not found"))
    }
}

#[async_trait::async_trait]
impl veilway_policy::ApplicationStore for DatabaseStore {
    async fn accessible_applications(
        &self,
        principal: &Principal,
    ) -> Result<Vec<ApplicationSummary>, DomainError> {
        let raw: Option<String> = sqlx::query_scalar(
            "SELECT record FROM agent_installations WHERE workspace_id=$1 AND id=$2",
        )
        .bind(principal.workspace_id.to_string())
        .bind(principal.agent_id.to_string())
        .fetch_optional(&self.pool)
        .await
        .map_err(db)?;
        let Some(raw) = raw else {
            return Ok(vec![]);
        };
        let record: InstallationRecord = decode(&raw)?;
        let now: i64 = sqlx::query_scalar("SELECT epoch_seconds FROM agent_auth_clock")
            .fetch_one(&self.pool)
            .await
            .map_err(db)?;
        if record.installation.status != InstallationStatus::Active
            || record.installation.expires_at.is_some_and(|at| at <= now)
            || principal.session_expires_at.unix_timestamp() <= now
        {
            return Ok(vec![]);
        }
        let granted:Option<String>=sqlx::query_scalar("SELECT id FROM capabilities WHERE id=$1 AND workspace_id=$2 AND agent_id=$3 AND revoked_at IS NULL AND expires_at>$4")
            .bind(record.capability_id.to_string()).bind(principal.workspace_id.to_string()).bind(principal.agent_id.to_string()).bind(timestamp(now)?).fetch_optional(&self.pool).await.map_err(db)?;
        if granted.is_none() {
            return Ok(vec![]);
        }
        let mut apps = Vec::new();
        for mut app in self.list_applications(principal.workspace_id).await? {
            if !app.policy.enabled || !record.installation.application_ids.contains(&app.id) {
                continue;
            }
            let operations = self
                .device_application_operations(principal, app.id)
                .await?;
            app.operations.retain(|op| operations.contains(op));
            if !app.operations.is_empty() {
                apps.push(app);
            }
        }
        Ok(apps)
    }

    async fn authorized_ssh_application(
        &self,
        principal: &Principal,
        id: ConnectorId,
    ) -> Result<(ApplicationSummary, SshTarget), DomainError> {
        let app = self
            .accessible_applications(principal)
            .await?
            .into_iter()
            .find(|app| {
                app.id == id
                    && app.type_id == "ssh"
                    && app
                        .operations
                        .iter()
                        .any(|operation| operation == "ssh.exec")
            })
            .ok_or_else(|| {
                DomainError::capability_denied("application is unavailable or not authorized")
            })?;
        let target = self
            .list_ssh_targets(principal.workspace_id)
            .await?
            .into_iter()
            .find(|target| target.id == id)
            .ok_or_else(|| {
                DomainError::capability_denied("application is unavailable or not authorized")
            })?;
        if self.ssh_console_state(&target).await?.blocks_access() {
            return Err(DomainError::capability_denied(
                "SSH application is awaiting a connection check or administrator review",
            ));
        }
        Ok((app, target))
    }

    async fn authorized_redis_application(
        &self,
        principal: &Principal,
        id: ConnectorId,
        operation: &str,
    ) -> Result<(ApplicationSummary, RedisTarget), DomainError> {
        if operation != "redis.exec" {
            return Err(DomainError::validation("unsupported Redis operation"));
        }
        let app = self
            .accessible_applications(principal)
            .await?
            .into_iter()
            .find(|app| {
                app.id == id
                    && app.type_id == "redis"
                    && app.operations.iter().any(|allowed| allowed == operation)
            })
            .ok_or_else(|| {
                DomainError::capability_denied("application is unavailable or not authorized")
            })?;
        let target = self
            .list_redis_targets(principal.workspace_id)
            .await?
            .into_iter()
            .find(|target| target.id == id)
            .ok_or_else(|| {
                DomainError::capability_denied("application is unavailable or not authorized")
            })?;
        Ok((app, target))
    }

    async fn authorized_mysql_application(
        &self,
        principal: &Principal,
        id: ConnectorId,
        operation: &str,
    ) -> Result<(ApplicationSummary, MysqlTarget), DomainError> {
        if operation != "mysql.exec" {
            return Err(DomainError::validation("unsupported MySQL operation"));
        }
        let app = self
            .accessible_applications(principal)
            .await?
            .into_iter()
            .find(|app| {
                app.id == id
                    && app.type_id == "mysql"
                    && app.operations.iter().any(|allowed| allowed == operation)
            })
            .ok_or_else(|| {
                DomainError::capability_denied("application is unavailable or not authorized")
            })?;
        let target = self
            .list_mysql_targets(principal.workspace_id)
            .await?
            .into_iter()
            .find(|target| target.id == id)
            .ok_or_else(|| {
                DomainError::capability_denied("application is unavailable or not authorized")
            })?;
        Ok((app, target))
    }
}
