//! An immutable template history. Follower updates and the new version commit together.
use super::*;
use serde::Deserialize;
use serde_json::{Value, json};
use veilway_domain::permission_template::{Binding, Rules, Template, builtins, family};

#[derive(Deserialize, Serialize, PartialEq, Eq, Ord, PartialOrd)]
#[serde(deny_unknown_fields)]
pub struct Target {
    id: ConnectorId,
    config_version: u64,
}
#[derive(Deserialize)]
#[serde(tag = "action", rename_all = "snake_case", deny_unknown_fields)]
pub enum Change {
    Publish {
        id: Option<String>,
        version: u64,
        name: String,
        family: String,
        rules: Rules,
        followers: Vec<Target>,
    },
    Assign {
        id: String,
        version: u64,
        follow: bool,
        targets: Vec<Target>,
    },
    Detach {
        targets: Vec<Target>,
    },
}
type Tx<'a> = Transaction<'a, Any>;
fn stale() -> DomainError {
    DomainError::conflict("Permissions changed. Refresh and review the affected applications.")
}
fn invalid() -> DomainError {
    DomainError::validation("Invalid or incompatible permission template")
}
fn binding(app: &Application) -> Result<Option<Binding>, DomainError> {
    app.config
        .get("permission_template")
        .map(|b| serde_json::from_value(b.clone()).map_err(|_| invalid()))
        .transpose()
}
async fn versions(
    tx: &mut Tx<'_>,
    ws: WorkspaceId,
    owner: UserId,
    id: Option<&str>,
) -> Result<Vec<Template>, DomainError> {
    let mut templates = builtins();
    templates.retain(|t| id.is_none_or(|i| i == t.id));
    let docs:Vec<String>=sqlx::query_scalar("SELECT document FROM permission_templates WHERE workspace_id=$1 AND owner_user_id=$2 AND ($3 IS NULL OR template_id=$3) ORDER BY version DESC,template_id")
        .bind(ws.to_string()).bind(owner.to_string()).bind(id).fetch_all(&mut **tx).await.map_err(db)?;
    for doc in docs {
        templates.push(decode(&doc)?);
    }
    Ok(templates)
}
pub(super) async fn resolve(tx: &mut Tx<'_>, app: &Application) -> Result<Rules, DomainError> {
    let Some(b) = binding(app)? else {
        return Ok(Rules::default());
    };
    let f = family(app)?.ok_or_else(invalid)?;
    b.overrides.validate(f)?;
    if b.id.is_empty() && b.version == 0 && !b.follow {
        return Ok(b.overrides);
    }
    let owner = app.owner_user_id.ok_or_else(invalid)?;
    let ts = versions(tx, app.workspace_id, owner, Some(&b.id)).await?;
    let t = ts
        .iter()
        .find(|t| t.version == b.version && t.family == f)
        .ok_or_else(invalid)?;
    if b.follow && ts[0].version != b.version {
        return Err(stale());
    }
    t.rules.validate(f)?;
    Ok(t.rules.clone().tighten(&b.overrides))
}

async fn apps(
    tx: &mut Tx<'_>,
    ws: WorkspaceId,
    owner: UserId,
) -> Result<Vec<Application>, DomainError> {
    let rows=sqlx::query("SELECT * FROM applications WHERE workspace_id=$1 AND owner_user_id=$2 AND type_id IN ('ssh-tunnel','mysql-tunnel','postgres-tunnel','redis-tunnel','http-tunnel') ORDER BY name")
        .bind(ws.to_string()).bind(owner.to_string()).fetch_all(&mut **tx).await.map_err(db)?;
    rows.iter().map(row_to_application).collect()
}
async fn apply(
    tx: &mut Tx<'_>,
    ws: WorkspaceId,
    owner: UserId,
    targets: Vec<Target>,
    template: Option<(&str, u64, bool)>,
) -> Result<(), DomainError> {
    for target in targets {
        let mut app = get_application_tx(tx, ws, target.id)
            .await?
            .filter(|a| {
                a.workspace_id == ws
                    && a.owner_user_id == Some(owner)
                    && a.config_version == target.config_version
            })
            .ok_or_else(stale)?;
        let old = binding(&app)?;
        let b = if let Some((id, version, follow)) = template {
            if id.is_empty() {
                return Err(invalid());
            }
            Binding {
                id: id.into(),
                version,
                follow,
                overrides: old.map(|b| b.overrides).unwrap_or_default(),
            }
        } else {
            if old.is_none_or(|b| b.id.is_empty()) {
                return Err(invalid());
            }
            Binding {
                id: String::new(),
                version: 0,
                follow: false,
                overrides: resolve(tx, &app).await?,
            }
        };
        let checked = app.connection_state.permits_execution(app.config_version);
        if checked {
            crate::operation_audit::published_policy_tx(tx, &app, None).await?;
        }
        app.config["permission_template"] = json!(b);
        resolve(tx, &app).await?;
        app.config_version += 1;
        app.updated_at = time::OffsetDateTime::now_utc();
        if checked
            && let ApplicationConnectionState::Connected {
                checked_config_version,
                ..
            } = &mut app.connection_state
        {
            *checked_config_version = app.config_version;
        }
        update_application_tx(tx, &app).await?;
        // The only changed field is a restrictive overlay. Keep the original
        // catalog and credential proof, never a pending connection check.
        if checked {
            let result=sqlx::query("UPDATE application_policy_versions AS curr SET (fingerprint,checked_credentials)=(SELECT fingerprint,checked_credentials FROM application_policy_versions AS prev WHERE prev.application_id=$1 AND prev.revision=$2 AND prev.policy_json=curr.policy_json) WHERE application_id=$1 AND revision=$3")
                .bind(app.id.to_string()).bind(target.config_version as i64).bind(app.config_version as i64).execute(&mut **tx).await.map_err(db)?;
            if result.rows_affected() != 1 {
                return Err(stale());
            }
            crate::operation_audit::published_policy_tx(tx, &app, None).await?;
        }
    }
    Ok(())
}
impl DatabaseStore {
    pub async fn template_rules(&self, app: &Application) -> Result<Rules, DomainError> {
        if app.config.get("permission_template").is_none() {
            return Ok(Rules::default());
        }
        let mut tx = self.pool.begin().await.map_err(db)?;
        let rules = resolve(&mut tx, app).await?;
        tx.commit().await.map_err(db)?;
        Ok(rules)
    }
    pub async fn permission_templates(
        &self,
        ws: WorkspaceId,
        owner: UserId,
    ) -> Result<Value, DomainError> {
        let mut tx = self.pool.begin().await.map_err(db)?;
        let templates = versions(&mut tx, ws, owner, None).await?;
        let mut applications = vec![];
        for a in apps(&mut tx, ws, owner).await? {
            if let Some(f) = family(&a)? {
                applications.push(json!({"id":a.id,"name":a.name,"family":f,"config_version":a.config_version,"type_id":a.type_id,"profile":a.config.get("profile"),"binding":binding(&a)?,"scope":a.config.get("access_policy")}));
            }
        }
        let changes=sqlx::query("SELECT application_id,revision,previous,binding,changed_at FROM permission_template_changes WHERE workspace_id=$1 AND owner_user_id=$2 ORDER BY changed_at DESC LIMIT 200").bind(ws.to_string()).bind(owner.to_string()).fetch_all(&mut *tx).await.map_err(db)?;
        let mut history = vec![];
        for row in changes {
            let parse = |k: &str| -> Result<Option<Binding>, DomainError> {
                row.try_get::<Option<String>, _>(k)
                    .map_err(db)?
                    .as_deref()
                    .map(decode)
                    .transpose()
            };
            history.push(json!({"application_id":row.try_get::<String,_>(0).map_err(db)?,"revision":row.try_get::<i64,_>(1).map_err(db)?,"previous":parse("previous")?,"binding":parse("binding")?,"changed_at":row.try_get::<String,_>(4).map_err(db)?}));
        }
        tx.commit().await.map_err(db)?;
        Ok(json!({"templates":templates,"applications":applications,"history":history}))
    }
    pub async fn change_permissions(
        &self,
        ws: WorkspaceId,
        owner: UserId,
        change: Change,
    ) -> Result<Value, DomainError> {
        let mut tx = self.application_transaction(ws).await?;
        let mut result = json!({"ok":true});
        match change {
            Change::Publish {
                id,
                version,
                name,
                family,
                rules,
                mut followers,
            } => {
                let name = name.trim();
                if name.is_empty()
                    || name.chars().count() > 80
                    || name.chars().any(char::is_control)
                {
                    return Err(invalid());
                }
                rules.validate(&family)?;
                let id = if let Some(id) = id {
                    let ts = versions(&mut tx, ws, owner, Some(&id)).await?;
                    if ts
                        .first()
                        .is_none_or(|t| t.builtin || t.version != version || t.family != family)
                    {
                        return Err(stale());
                    }
                    id
                } else if version == 0 {
                    uuid::Uuid::now_v7().to_string()
                } else {
                    return Err(invalid());
                };
                let mut actual = vec![];
                for a in apps(&mut tx, ws, owner).await? {
                    if binding(&a)?.is_some_and(|b| b.id == id && b.follow) {
                        actual.push(Target {
                            id: a.id,
                            config_version: a.config_version,
                        });
                    }
                }
                followers.sort();
                actual.sort();
                if followers != actual {
                    return Err(stale());
                }
                let next = Template {
                    id,
                    name: name.into(),
                    family,
                    rules,
                    version: version + 1,
                    builtin: false,
                    created_at: Some(crate::store::fmt_time(&time::OffsetDateTime::now_utc())),
                };
                sqlx::query("INSERT INTO permission_templates VALUES ($1,$2,$3,$4,$5)")
                    .bind(ws.to_string())
                    .bind(owner.to_string())
                    .bind(&next.id)
                    .bind(next.version as i64)
                    .bind(encode(&next)?)
                    .execute(&mut *tx)
                    .await
                    .map_err(db)?;
                apply(
                    &mut tx,
                    ws,
                    owner,
                    actual,
                    Some((&next.id, next.version, true)),
                )
                .await?;
                result = json!(next);
            }
            Change::Assign {
                id,
                version,
                follow,
                targets,
            } => {
                if targets.is_empty() {
                    return Err(invalid());
                }
                apply(&mut tx, ws, owner, targets, Some((&id, version, follow))).await?;
            }
            Change::Detach { targets } => {
                if targets.is_empty() {
                    return Err(invalid());
                }
                apply(&mut tx, ws, owner, targets, None).await?;
            }
        }
        tx.commit().await.map_err(db)?;
        Ok(result)
    }
}
