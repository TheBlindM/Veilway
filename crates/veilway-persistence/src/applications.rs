//! Application configuration, access sources and management operations.
//! SSH deployment targets also retain their separate connection projection.

use crate::DatabaseStore;
use crate::agent_identity::lock_guard;
use crate::capability_quota::lock_workspace;
use serde::Serialize;
use serde_json::Value;
use sqlx::{Any, Row, Transaction};
use std::collections::{BTreeMap, BTreeSet};
use veilway_domain::application::is_connection_type;
use veilway_domain::*;

fn db(_: sqlx::Error) -> DomainError {
    DomainError::internal()
}

/// A group name collision is a user-visible conflict; every other database
/// failure stays an opaque internal error so SQL details never reach a client.
fn group_db_error(error: sqlx::Error) -> DomainError {
    if error
        .as_database_error()
        .is_some_and(|database| database.is_unique_violation())
    {
        DomainError::conflict("a group with this name already exists")
    } else {
        db(error)
    }
}

fn share_db_error(error: sqlx::Error) -> DomainError {
    if error
        .as_database_error()
        .is_some_and(|database| database.is_unique_violation())
    {
        DomainError::conflict("this application is already shared into the space")
    } else {
        db(error)
    }
}

fn row_to_application_share(row: &sqlx::any::AnyRow) -> Result<ApplicationShare, DomainError> {
    let text = |index: usize| -> Result<String, DomainError> {
        row.try_get::<String, _>(index)
            .map_err(|_| DomainError::internal())
    };
    let time = |value: String| -> Result<time::OffsetDateTime, DomainError> {
        time::OffsetDateTime::parse(&value, &time::format_description::well_known::Rfc3339)
            .map_err(|_| DomainError::internal())
    };
    Ok(ApplicationShare {
        id: text(0)?.parse().map_err(|_| DomainError::internal())?,
        application_id: text(1)?.parse().map_err(|_| DomainError::internal())?,
        workspace_id: text(2)?.parse().map_err(|_| DomainError::internal())?,
        shared_by_user_id: text(3)?.parse().map_err(|_| DomainError::internal())?,
        created_at: time(text(4)?)?,
        updated_at: time(text(5)?)?,
    })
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

fn legacy_operations(kind: &str) -> Vec<String> {
    match kind {
        "ssh" => vec!["ssh.exec".into()],
        "redis" => vec!["redis.exec".into()],
        _ => Vec::new(),
    }
}

fn row_to_application(row: &sqlx::any::AnyRow) -> Result<Application, DomainError> {
    let text = |column: &str| -> Result<String, DomainError> {
        row.try_get::<String, _>(column)
            .map_err(|_| DomainError::internal())
    };
    let time = |value: String| -> Result<time::OffsetDateTime, DomainError> {
        time::OffsetDateTime::parse(&value, &time::format_description::well_known::Rfc3339)
            .map_err(|_| DomainError::internal())
    };
    Ok(Application {
        id: text("id")?.parse().map_err(|_| DomainError::internal())?,
        workspace_id: text("workspace_id")?
            .parse()
            .map_err(|_| DomainError::internal())?,
        name: text("name")?,

        type_id: text("type_id")?,

        config_schema_version: u32::try_from(
            row.try_get::<i64, _>("config_schema_version")
                .map_err(|_| DomainError::internal())?,
        )
        .map_err(|_| DomainError::internal())?,
        config: decode(&text("config")?)?,
        operations: decode(&text("operations")?)?,
        policy: decode(&text("policy")?)?,
        config_version: u64::try_from(
            row.try_get::<i64, _>("config_version")
                .map_err(|_| DomainError::internal())?,
        )
        .map_err(|_| DomainError::internal())?,
        connection_state: decode(&text("connection_state")?)?,
        legacy_kind: row
            .try_get::<Option<String>, _>("legacy_kind")
            .map_err(|_| DomainError::internal())?,
        owner_user_id: row
            .try_get::<Option<String>, _>("owner_user_id")
            .map_err(|_| DomainError::internal())?
            .map(|value| value.parse().map_err(|_| DomainError::internal()))
            .transpose()?,
        created_by: row
            .try_get::<Option<String>, _>("created_by")
            .map_err(|_| DomainError::internal())?
            .map(|value| value.parse().map_err(|_| DomainError::internal()))
            .transpose()?,
        credential_bindings: BTreeMap::new(),
        network_bindings: BTreeMap::new(),
        created_at: time(text("created_at")?)?,
        updated_at: time(text("updated_at")?)?,
    })
}

/// Group listing projection. The count is a correlated subquery so the same
/// statement preserves SQLite aggregate behavior without a GROUP BY rewrite.
const GROUP_SUMMARY_COLUMNS: &str = "g.id, g.name, (SELECT COUNT(*) FROM application_group_members m WHERE m.group_id = g.id AND m.workspace_id = g.workspace_id), g.created_at, g.updated_at";

fn row_to_group_summary(row: &sqlx::any::AnyRow) -> Result<ApplicationGroupSummary, DomainError> {
    let text = |index: usize| -> Result<String, DomainError> {
        row.try_get::<String, _>(index)
            .map_err(|_| DomainError::internal())
    };
    let time = |value: String| -> Result<time::OffsetDateTime, DomainError> {
        time::OffsetDateTime::parse(&value, &time::format_description::well_known::Rfc3339)
            .map_err(|_| DomainError::internal())
    };
    let count = row
        .try_get::<i64, _>(2)
        .map_err(|_| DomainError::internal())?;
    Ok(ApplicationGroupSummary {
        id: text(0)?.parse().map_err(|_| DomainError::internal())?,
        name: text(1)?,
        application_count: u64::try_from(count).map_err(|_| DomainError::internal())?,
        created_at: time(text(3)?)?,
        updated_at: time(text(4)?)?,
    })
}

async fn group_name_taken_tx(
    tx: &mut Transaction<'_, Any>,
    workspace: WorkspaceId,
    name: &str,
    except: Option<ApplicationGroupId>,
) -> Result<bool, DomainError> {
    let id: Option<String> = sqlx::query_scalar(
        "SELECT id FROM application_groups WHERE workspace_id = $1 AND name = $2",
    )
    .bind(workspace.to_string())
    .bind(name)
    .fetch_optional(&mut **tx)
    .await
    .map_err(db)?;
    Ok(id.is_some_and(|id| except.is_none_or(|except| id != except.to_string())))
}

async fn group_summary_tx(
    tx: &mut Transaction<'_, Any>,
    workspace: WorkspaceId,
    id: ApplicationGroupId,
) -> Result<Option<ApplicationGroupSummary>, DomainError> {
    let row = sqlx::query(&format!(
        "SELECT {GROUP_SUMMARY_COLUMNS} FROM application_groups g WHERE g.workspace_id = $1 AND g.id = $2"
    ))
    .bind(workspace.to_string())
    .bind(id.to_string())
    .fetch_optional(&mut **tx)
    .await
    .map_err(db)?;
    row.as_ref().map(row_to_group_summary).transpose()
}

async fn bindings_tx(
    tx: &mut Transaction<'_, Any>,
    application: ConnectorId,
) -> Result<(BTreeMap<String, String>, BTreeMap<String, NetworkBinding>), DomainError> {
    let credentials = sqlx::query(
        "SELECT alias, credential_ref FROM application_credential_bindings WHERE application_id = $1",
    )
    .bind(application.to_string())
    .fetch_all(&mut **tx)
    .await
    .map_err(db)?;
    let mut credential_bindings = BTreeMap::new();
    for row in credentials {
        credential_bindings.insert(
            row.try_get::<String, _>(0)
                .map_err(|_| DomainError::internal())?,
            row.try_get::<String, _>(1)
                .map_err(|_| DomainError::internal())?,
        );
    }
    let networks = sqlx::query(
        "SELECT alias, transport, host, port FROM application_network_bindings WHERE application_id = $1",
    )
    .bind(application.to_string())
    .fetch_all(&mut **tx)
    .await
    .map_err(db)?;
    let mut network_bindings = BTreeMap::new();
    for row in networks {
        let transport: String = row.try_get(1).map_err(|_| DomainError::internal())?;
        let port: i64 = row.try_get(3).map_err(|_| DomainError::internal())?;
        network_bindings.insert(
            row.try_get::<String, _>(0)
                .map_err(|_| DomainError::internal())?,
            NetworkBinding {
                transport: transport.parse()?,
                host: row.try_get(2).map_err(|_| DomainError::internal())?,
                port: u16::try_from(port).map_err(|_| DomainError::validation("invalid port"))?,
            },
        );
    }
    Ok((credential_bindings, network_bindings))
}

pub(crate) async fn get_application_tx(
    tx: &mut Transaction<'_, Any>,
    workspace: WorkspaceId,
    id: ConnectorId,
) -> Result<Option<Application>, DomainError> {
    let row = sqlx::query(
        "SELECT id, workspace_id, name, type_id, config_schema_version, config, operations, policy, config_version, connection_state, legacy_kind, created_by, created_at, updated_at, owner_user_id
         FROM applications
         WHERE id = $2 AND (
           workspace_id = $1 OR EXISTS (
             SELECT 1 FROM application_shares s
             WHERE s.application_id = applications.id AND s.workspace_id = $1
           )
         )",
    )
    .bind(workspace.to_string())
    .bind(id.to_string())
    .fetch_optional(&mut **tx)
    .await
    .map_err(db)?;
    let Some(row) = row else {
        return Ok(None);
    };
    let mut application = row_to_application(&row)?;
    let (credentials, networks) = bindings_tx(tx, application.id).await?;
    application.credential_bindings = credentials;
    application.network_bindings = networks;
    Ok(Some(application))
}

/// Re-check every local credential binding inside the writing transaction.
/// The edit handler resolves kinds before taking the workspace lock; this
/// check closes the window in which a credential could be deleted or moved
/// between that read and the insert. Compatibility applications may carry
/// external provider references and are exempt.
async fn ensure_local_bindings_tx(
    tx: &mut Transaction<'_, Any>,
    application: &Application,
) -> Result<(), DomainError> {
    let mut seen_inline = std::collections::HashSet::new();
    for reference in application.credential_bindings.values() {
        let id: CredentialId = if let Some(clean) = reference.strip_prefix("cred_") {
            clean
                .parse()
                .map_err(|_| DomainError::workspace_mismatch())?
        } else if application.legacy_kind.is_some() {
            continue;
        } else {
            reference
                .parse()
                .map_err(|_| DomainError::workspace_mismatch())?
        };
        let bound_app: Option<Option<String>> = sqlx::query_scalar(
            "SELECT bound_application_id FROM credentials WHERE workspace_id = $1 AND id = $2",
        )
        .bind(application.workspace_id.to_string())
        .bind(id.to_string())
        .fetch_optional(&mut **tx)
        .await
        .map_err(db)?;
        let Some(bound_app) = bound_app else {
            return Err(DomainError::workspace_mismatch());
        };
        if let Some(owner_app) = bound_app {
            if owner_app != application.id.to_string() {
                return Err(DomainError::workspace_mismatch());
            }
            if !seen_inline.insert(id) {
                return Err(DomainError::validation(
                    "inline application credentials cannot be shared across multiple slots",
                ));
            }
        }
    }
    Ok(())
}

async fn insert_application_tx(
    tx: &mut Transaction<'_, Any>,
    application: &Application,
) -> Result<(), DomainError> {
    insert_application_row_tx(tx, application).await?;
    ensure_local_bindings_tx(tx, application).await?;
    insert_application_bindings_tx(tx, application).await
}

async fn insert_application_row_tx(
    tx: &mut Transaction<'_, Any>,
    application: &Application,
) -> Result<(), DomainError> {
    application.validate_shape()?;
    sqlx::query(
        "INSERT INTO applications (id, workspace_id, name, type_id, config_schema_version, config, operations, policy, config_version, connection_state, legacy_kind, created_by, created_at, updated_at, owner_user_id)
         VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15)",
    )
    .bind(application.id.to_string())
    .bind(application.workspace_id.to_string())
    .bind(&application.name)
    .bind(&application.type_id)
    .bind(application.config_schema_version as i64)
    .bind(encode(&application.config)?)
    .bind(encode(&application.operations)?)
    .bind(encode(&application.policy)?)
    .bind(application.config_version as i64)
    .bind(encode(&application.connection_state)?)
    .bind(&application.legacy_kind)
    .bind(application.created_by.map(|user| user.to_string()))
    .bind(crate::store::fmt_time(&application.created_at))
    .bind(crate::store::fmt_time(&application.updated_at))
    .bind(
        application
            .owner_user_id
            .or(application.created_by)
            .map(|user| user.to_string()),
    )
    .execute(&mut **tx)
    .await
    .map_err(db)?;
    Ok(())
}

async fn insert_application_bindings_tx(
    tx: &mut Transaction<'_, Any>,
    application: &Application,
) -> Result<(), DomainError> {
    for (alias, reference) in &application.credential_bindings {
        sqlx::query(
            "INSERT INTO application_credential_bindings (application_id, alias, credential_ref) VALUES ($1, $2, $3)",
        )
        .bind(application.id.to_string())
        .bind(alias)
        .bind(reference)
        .execute(&mut **tx)
        .await
        .map_err(db)?;
    }
    for (alias, binding) in &application.network_bindings {
        sqlx::query(
            "INSERT INTO application_network_bindings (application_id, alias, transport, host, port) VALUES ($1, $2, $3, $4, $5)",
        )
        .bind(application.id.to_string())
        .bind(alias)
        .bind(binding.transport.as_str())
        .bind(&binding.host)
        .bind(i64::from(binding.port))
        .execute(&mut **tx)
        .await
        .map_err(db)?;
    }
    Ok(())
}

async fn update_application_tx(
    tx: &mut Transaction<'_, Any>,
    application: &Application,
) -> Result<(), DomainError> {
    application.validate_shape()?;
    ensure_local_bindings_tx(tx, application).await?;
    let result = sqlx::query(
        "UPDATE applications SET name=$3, config=$4, operations=$5, policy=$6, config_version=$7, connection_state=$8, updated_at=$9 WHERE workspace_id=$1 AND id=$2",
    )
    .bind(application.workspace_id.to_string())
    .bind(application.id.to_string())
    .bind(&application.name)
    .bind(encode(&application.config)?)
    .bind(encode(&application.operations)?)
    .bind(encode(&application.policy)?)
    .bind(application.config_version as i64)
    .bind(encode(&application.connection_state)?)
    .bind(crate::store::fmt_time(&application.updated_at))
    .execute(&mut **tx)
    .await
    .map_err(db)?;
    if result.rows_affected() == 0 {
        return Err(DomainError::not_found("application not found"));
    }
    sqlx::query("DELETE FROM application_credential_bindings WHERE application_id = $1")
        .bind(application.id.to_string())
        .execute(&mut **tx)
        .await
        .map_err(db)?;
    for (alias, reference) in &application.credential_bindings {
        sqlx::query(
            "INSERT INTO application_credential_bindings (application_id, alias, credential_ref) VALUES ($1, $2, $3)",
        )
        .bind(application.id.to_string())
        .bind(alias)
        .bind(reference)
        .execute(&mut **tx)
        .await
        .map_err(db)?;
    }
    sqlx::query("DELETE FROM application_network_bindings WHERE application_id = $1")
        .bind(application.id.to_string())
        .execute(&mut **tx)
        .await
        .map_err(db)?;
    for (alias, binding) in &application.network_bindings {
        sqlx::query(
            "INSERT INTO application_network_bindings (application_id, alias, transport, host, port) VALUES ($1, $2, $3, $4, $5)",
        )
        .bind(application.id.to_string())
        .bind(alias)
        .bind(binding.transport.as_str())
        .bind(&binding.host)
        .bind(i64::from(binding.port))
        .execute(&mut **tx)
        .await
        .map_err(db)?;
    }
    Ok(())
}

/// Compatibility projection used by the legacy create path. It keeps the
/// unified directory in sync with a legacy target without becoming a second
/// executable application model.
#[allow(clippy::too_many_arguments)]
pub(crate) async fn project_legacy_application_tx(
    tx: &mut Transaction<'_, Any>,
    kind: &str,
    id: ConnectorId,
    workspace: WorkspaceId,
    name: &str,
    config: serde_json::Value,
    credential_ref: &str,
    host: &str,
    port: u16,
    state: ApplicationConnectionState,
    created_by: Option<UserId>,
    created_at: time::OffsetDateTime,
) -> Result<(), DomainError> {
    let application = Application {
        id,
        workspace_id: workspace,
        name: name.to_string(),

        type_id: kind.to_string(),

        config_schema_version: 1,
        config,
        credential_bindings: BTreeMap::from([("primary".to_string(), credential_ref.to_string())]),
        network_bindings: BTreeMap::from([(
            "primary".to_string(),
            NetworkBinding {
                transport: NetworkTransport::Tcp,
                host: host.to_string(),
                port,
            },
        )]),
        operations: legacy_operations(kind),
        policy: ApplicationPolicy::default(),
        config_version: 1,
        connection_state: state,
        legacy_kind: Some(kind.to_string()),
        owner_user_id: created_by,
        created_by,
        created_at,
        updated_at: time::OffsetDateTime::now_utc(),
    };
    insert_application_tx(tx, &application).await
}

/// Remove the compatibility projection together with a deleted legacy target.
pub(crate) async fn remove_legacy_application_tx(
    tx: &mut Transaction<'_, Any>,
    workspace: WorkspaceId,
    id: ConnectorId,
) -> Result<(), DomainError> {
    sqlx::query(
        "DELETE FROM application_group_members WHERE workspace_id = $1 AND application_id = $2
         AND EXISTS (SELECT 1 FROM applications WHERE workspace_id = $1 AND id = $2 AND legacy_kind IS NOT NULL)",
    )
    .bind(workspace.to_string())
    .bind(id.to_string())
    .execute(&mut **tx)
    .await
    .map_err(db)?;
    sqlx::query(
        "DELETE FROM applications WHERE workspace_id = $1 AND id = $2 AND legacy_kind IS NOT NULL",
    )
    .bind(workspace.to_string())
    .bind(id.to_string())
    .execute(&mut **tx)
    .await
    .map_err(db)?;
    Ok(())
}

/// Mirror the legacy SSH console state and policy into the generic record.
pub(crate) async fn sync_legacy_ssh_application_tx(
    tx: &mut Transaction<'_, Any>,
    target: &SshTarget,
    state: &crate::ssh_console::SshConsoleState,
) -> Result<(), DomainError> {
    let Some(mut application) = get_application_tx(tx, target.workspace_id, target.id).await?
    else {
        return Ok(());
    };
    if application.legacy_kind.as_deref() != Some("ssh") {
        return Ok(());
    }
    let config = ssh_config(target);
    let credentials = BTreeMap::from([("primary".to_string(), target.credential_ref.clone())]);
    let network = BTreeMap::from([(
        "primary".to_string(),
        NetworkBinding {
            transport: NetworkTransport::Tcp,
            host: target.host.clone(),
            port: target.port,
        },
    )]);
    let configuration_changed = application.name != target.name
        || application.config != config
        || application.credential_bindings != credentials
        || application.network_bindings != network;
    if configuration_changed {
        application.config_version += 1;
    }
    let version = application.config_version;
    let connection_state = if state.phase == "ready" {
        ApplicationConnectionState::Connected {
            checked_config_version: version,
            checked_at: state
                .checked_at
                .and_then(|at| time::OffsetDateTime::from_unix_timestamp(at).ok())
                .unwrap_or_else(time::OffsetDateTime::now_utc),
            latency_ms: state.latency_ms,
            message: Some("SSH connection check passed".into()),
        }
    } else if state.check_status == "failed" {
        ApplicationConnectionState::Failed {
            checked_config_version: version,
            checked_at: state
                .checked_at
                .and_then(|at| time::OffsetDateTime::from_unix_timestamp(at).ok())
                .unwrap_or_else(time::OffsetDateTime::now_utc),
            message: state
                .error
                .clone()
                .unwrap_or_else(|| "SSH connection check failed".into()),
            connection: None,
        }
    } else if state.phase == "draft" {
        ApplicationConnectionState::Draft
    } else {
        ApplicationConnectionState::Migrated {
            migrated_at: time::OffsetDateTime::now_utc(),
            message: Some("migrated legacy SSH application".into()),
        }
    };
    let raw_policy: Option<String> = sqlx::query_scalar(
        "SELECT policy FROM ssh_application_policies WHERE target_id = $1 AND workspace_id = $2",
    )
    .bind(target.id.to_string())
    .bind(target.workspace_id.to_string())
    .fetch_optional(&mut **tx)
    .await
    .map_err(db)?;
    let policy: ApplicationPolicy = raw_policy
        .as_deref()
        .map(decode)
        .transpose()?
        .unwrap_or_default();
    application.name = target.name.clone();
    application.config = config;
    application.credential_bindings = credentials;
    application.network_bindings = network;
    application.policy = policy;
    application.connection_state = connection_state;
    application.updated_at = time::OffsetDateTime::now_utc();
    update_application_tx(tx, &application).await
}

fn ssh_config(target: &SshTarget) -> serde_json::Value {
    serde_json::json!({
        "host": target.host,
        "port": target.port,
        "user": target.user,
        "authentication": target.authentication.as_str(),
        "host_key_sha256": target.host_key_sha256,
        "connection_route": serde_json::to_value(&target.connection_route).unwrap_or(serde_json::Value::Null),
        // Deploy image policy stays on the SSH target; an application never
        // carries it, so the deploy capability keeps its own surface.
        "description": target.description,
    })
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

    /// Unified directory. It reads only the generic table so legacy and
    /// generic rows can never produce two entries for one application id.
    pub async fn list_applications(
        &self,
        workspace: WorkspaceId,
    ) -> Result<Vec<ApplicationSummary>, DomainError> {
        // The membership join is scoped to the same workspace and requires the
        // group to still exist, so a stale membership row can never point the
        // console at a group the workspace cannot see.
        let rows = sqlx::query(
            "SELECT a.id, a.workspace_id, a.name, a.type_id, a.config_schema_version, a.config, a.operations, a.policy, a.config_version, a.connection_state, a.legacy_kind, a.created_by, a.created_at, a.updated_at, a.owner_user_id, g.id AS group_id, s.id AS share_id, w.slug AS source_slug, w.display_name AS source_name, owner.display_name AS owner_display_name
             FROM applications a
             LEFT JOIN application_group_members m ON m.application_id = a.id AND m.workspace_id = $1
             LEFT JOIN application_groups g ON g.id = m.group_id AND g.workspace_id = a.workspace_id
             LEFT JOIN application_shares s ON s.application_id = a.id AND s.workspace_id = $1
             JOIN workspaces w ON w.id = $1
             LEFT JOIN local_users owner ON owner.id = a.owner_user_id
             WHERE a.workspace_id = $1 OR s.id IS NOT NULL
             ORDER BY a.created_at, a.name",
        )
        .bind(workspace.to_string())
        .fetch_all(&self.pool)
        .await
        .map_err(db)?;
        let mut applications = Vec::with_capacity(rows.len());
        for row in rows {
            let application = row_to_application(&row)?;
            let mut summary = ApplicationSummary::from_application(&application);
            summary.shared = application.workspace_id != workspace;
            summary.owner_display_name = row.try_get("owner_display_name").map_err(db)?;
            summary.group_id = row
                .try_get::<Option<String>, _>("group_id")
                .map_err(|_| DomainError::internal())?;
            if is_connection_type(&application.type_id)
                && application.policy.enabled
                && application
                    .connection_state
                    .permits_execution(application.config_version)
            {
                if summary.shared {
                    let share_id: String = row.try_get("share_id").map_err(db)?;
                    summary.connection_sources.push(ConnectionSource::Shared {
                        share_id: share_id.parse().map_err(|_| DomainError::internal())?,
                        workspace_id: workspace,
                        workspace_slug: row.try_get("source_slug").map_err(db)?,
                        workspace_name: row.try_get("source_name").map_err(db)?,
                    });
                } else {
                    summary.connection_sources.push(ConnectionSource::Personal {
                        workspace_id: workspace,
                    });
                }
            }
            applications.push(summary);
        }
        Ok(applications)
    }

    pub async fn get_application(
        &self,
        workspace: WorkspaceId,
        id: ConnectorId,
    ) -> Result<Option<Application>, DomainError> {
        let mut tx = self.pool.begin().await.map_err(db)?;
        let application = get_application_tx(&mut tx, workspace, id).await?;
        drop(tx);
        Ok(application)
    }

    /// Operations this application exposes in the requested space. For a
    /// shared application these are the same operations as the source.
    pub async fn application_visible_operations(
        &self,
        workspace: WorkspaceId,
        id: ConnectorId,
    ) -> Result<Vec<String>, DomainError> {
        self.get_application(workspace, id)
            .await?
            .map(|application| application.operations)
            .ok_or_else(|| DomainError::not_found("application not found"))
    }

    /// Resolve the application owner independently of the legacy workspace
    /// column. Rows created before owner backfill fall back to `created_by`.
    pub async fn application_owner(&self, id: ConnectorId) -> Result<Option<UserId>, DomainError> {
        let row = sqlx::query("SELECT owner_user_id, created_by FROM applications WHERE id = $1")
            .bind(id.to_string())
            .fetch_optional(&self.pool)
            .await
            .map_err(db)?;
        let Some(row) = row else {
            return Ok(None);
        };
        let owner: Option<String> = row.try_get(0).map_err(|_| DomainError::internal())?;
        let created_by: Option<String> = row.try_get(1).map_err(|_| DomainError::internal())?;
        Ok(owner.or(created_by).and_then(|value| value.parse().ok()))
    }

    /// Share one owned application into a shared space. The application is not
    /// copied; all of its operations are available to the space.
    pub async fn create_application_share(
        &self,
        application: ConnectorId,
        workspace: WorkspaceId,
        actor: UserId,
    ) -> Result<ApplicationShare, DomainError> {
        let mut tx = self.application_transaction(workspace).await?;
        // Lock the application for the duration of the share transaction.
        let changed = sqlx::query("UPDATE applications SET id = id WHERE id = $1")
            .bind(application.to_string())
            .execute(&mut *tx)
            .await
            .map_err(db)?
            .rows_affected();
        if changed != 1 {
            return Err(DomainError::not_found("application not found"));
        }
        let row = sqlx::query("SELECT owner_user_id, created_by FROM applications WHERE id = $1")
            .bind(application.to_string())
            .fetch_one(&mut *tx)
            .await
            .map_err(db)?;
        let owner: Option<String> = row.try_get(0).map_err(|_| DomainError::internal())?;
        let created_by: Option<String> = row.try_get(1).map_err(|_| DomainError::internal())?;
        let owner = owner
            .or(created_by)
            .and_then(|value| value.parse::<UserId>().ok())
            .ok_or_else(|| DomainError::validation("application has no owner"))?;
        if owner != actor {
            return Err(DomainError::capability_denied(
                "only the application owner may share it",
            ));
        }
        let role = crate::workspace_members::member_role_tx(&mut tx, workspace, actor).await?;
        if !role.can_edit() {
            return Err(DomainError::capability_denied(
                "editing permission is required to share this application",
            ));
        }
        let slug: String = sqlx::query_scalar("SELECT slug FROM workspaces WHERE id = $1")
            .bind(workspace.to_string())
            .fetch_one(&mut *tx)
            .await
            .map_err(db)?;
        if slug
            .strip_prefix("ws-")
            .is_some_and(|id| id.parse::<UserId>().is_ok())
        {
            return Err(DomainError::validation("Choose a shared space"));
        }

        let share = ApplicationShare {
            id: ApplicationShareId::new(),
            application_id: application,
            workspace_id: workspace,
            shared_by_user_id: actor,
            created_at: time::OffsetDateTime::now_utc(),
            updated_at: time::OffsetDateTime::now_utc(),
        };
        sqlx::query(
            "INSERT INTO application_shares
             (id, application_id, workspace_id, shared_by_user_id, created_at, updated_at)
             VALUES ($1,$2,$3,$4,$5,$6)",
        )
        .bind(share.id.to_string())
        .bind(share.application_id.to_string())
        .bind(share.workspace_id.to_string())
        .bind(share.shared_by_user_id.to_string())
        .bind(crate::store::fmt_time(&share.created_at))
        .bind(crate::store::fmt_time(&share.updated_at))
        .execute(&mut *tx)
        .await
        .map_err(share_db_error)?;
        record_share_event(&mut tx, &share, actor, true).await?;
        tx.commit().await.map_err(db)?;
        Ok(share)
    }

    pub async fn list_application_shares(
        &self,
        application: ConnectorId,
    ) -> Result<Vec<ApplicationShare>, DomainError> {
        let rows = sqlx::query(
            "SELECT id, application_id, workspace_id, shared_by_user_id, created_at, updated_at
             FROM application_shares WHERE application_id = $1 ORDER BY created_at, id",
        )
        .bind(application.to_string())
        .fetch_all(&self.pool)
        .await
        .map_err(db)?;
        rows.iter().map(row_to_application_share).collect()
    }

    pub async fn list_application_shares_in_workspace(
        &self,
        application: ConnectorId,
        workspace: WorkspaceId,
    ) -> Result<Vec<ApplicationShare>, DomainError> {
        let rows = sqlx::query(
            "SELECT id, application_id, workspace_id, shared_by_user_id, created_at, updated_at
             FROM application_shares WHERE application_id = $1 AND workspace_id = $2
             ORDER BY created_at, id",
        )
        .bind(application.to_string())
        .bind(workspace.to_string())
        .fetch_all(&self.pool)
        .await
        .map_err(db)?;
        rows.iter().map(row_to_application_share).collect()
    }

    pub async fn delete_application_share(
        &self,
        application: ConnectorId,
        workspace: WorkspaceId,
        share: ApplicationShareId,
        actor: UserId,
    ) -> Result<(), DomainError> {
        let mut tx = self.application_transaction(workspace).await?;
        let row = sqlx::query(
            "SELECT id, application_id, workspace_id, shared_by_user_id, created_at, updated_at
             FROM application_shares WHERE id = $1 AND application_id = $2 AND workspace_id = $3",
        )
        .bind(share.to_string())
        .bind(application.to_string())
        .bind(workspace.to_string())
        .fetch_optional(&mut *tx)
        .await
        .map_err(db)?
        .ok_or_else(|| DomainError::not_found("application share not found"))?;
        let share = row_to_application_share(&row)?;
        let owner: Option<String> = sqlx::query_scalar(
            "SELECT COALESCE(owner_user_id, created_by) FROM applications WHERE id = $1",
        )
        .bind(application.to_string())
        .fetch_one(&mut *tx)
        .await
        .map_err(db)?;
        if owner.as_deref() != Some(actor.to_string().as_str()) {
            let role = crate::workspace_members::member_role_tx(&mut tx, workspace, actor).await?;
            if !role.can_edit() {
                return Err(DomainError::capability_denied(
                    "editing permission is required to remove this application from the space",
                ));
            }
        }
        sqlx::query("DELETE FROM application_shares WHERE id = $1")
            .bind(share.id.to_string())
            .execute(&mut *tx)
            .await
            .map_err(db)?;
        record_share_event(&mut tx, &share, actor, false).await?;
        tx.commit().await.map_err(db)?;
        Ok(())
    }

    /// Workspace application groups in creation order, each with its current
    /// membership count.
    pub async fn list_application_groups(
        &self,
        workspace: WorkspaceId,
    ) -> Result<Vec<ApplicationGroupSummary>, DomainError> {
        let rows = sqlx::query(&format!(
            "SELECT {GROUP_SUMMARY_COLUMNS} FROM application_groups g WHERE g.workspace_id = $1 ORDER BY g.created_at, g.name"
        ))
        .bind(workspace.to_string())
        .fetch_all(&self.pool)
        .await
        .map_err(db)?;
        rows.iter().map(row_to_group_summary).collect()
    }

    /// Create a group. Names are trimmed, bounded and unique per workspace.
    pub async fn create_application_group(
        &self,
        workspace: WorkspaceId,
        name: &str,
    ) -> Result<ApplicationGroupSummary, DomainError> {
        let name = validate_application_group_name(name)?;
        let mut tx = self.application_transaction(workspace).await?;
        // Check first for a clear conflict; the UNIQUE constraint remains the
        // race-proof guard and maps to the same conflict.
        if group_name_taken_tx(&mut tx, workspace, &name, None).await? {
            return Err(DomainError::conflict(
                "a group with this name already exists",
            ));
        }
        let id = ApplicationGroupId::new();
        let now = time::OffsetDateTime::now_utc();
        sqlx::query(
            "INSERT INTO application_groups (id, workspace_id, name, created_at, updated_at) VALUES ($1,$2,$3,$4,$5)",
        )
        .bind(id.to_string())
        .bind(workspace.to_string())
        .bind(&name)
        .bind(crate::store::fmt_time(&now))
        .bind(crate::store::fmt_time(&now))
        .execute(&mut *tx)
        .await
        .map_err(group_db_error)?;
        tx.commit().await.map_err(db)?;
        Ok(ApplicationGroupSummary {
            id,
            name,
            application_count: 0,
            created_at: now,
            updated_at: now,
        })
    }

    /// Rename a group without touching its membership.
    pub async fn rename_application_group(
        &self,
        workspace: WorkspaceId,
        id: ApplicationGroupId,
        name: &str,
    ) -> Result<ApplicationGroupSummary, DomainError> {
        let name = validate_application_group_name(name)?;
        let mut tx = self.application_transaction(workspace).await?;
        let existing: Option<String> = sqlx::query_scalar(
            "SELECT id FROM application_groups WHERE workspace_id = $1 AND id = $2",
        )
        .bind(workspace.to_string())
        .bind(id.to_string())
        .fetch_optional(&mut *tx)
        .await
        .map_err(db)?;
        if existing.is_none() {
            return Err(DomainError::not_found("application group not found"));
        }
        if group_name_taken_tx(&mut tx, workspace, &name, Some(id)).await? {
            return Err(DomainError::conflict(
                "a group with this name already exists",
            ));
        }
        let now = time::OffsetDateTime::now_utc();
        sqlx::query(
            "UPDATE application_groups SET name = $3, updated_at = $4 WHERE workspace_id = $1 AND id = $2",
        )
        .bind(workspace.to_string())
        .bind(id.to_string())
        .bind(&name)
        .bind(crate::store::fmt_time(&now))
        .execute(&mut *tx)
        .await
        .map_err(group_db_error)?;
        let summary = group_summary_tx(&mut tx, workspace, id)
            .await?
            .ok_or_else(DomainError::internal)?;
        tx.commit().await.map_err(db)?;
        Ok(summary)
    }

    /// Delete a group and drop its membership rows. The applications
    /// themselves are never deleted; they simply become ungrouped.
    pub async fn delete_application_group(
        &self,
        workspace: WorkspaceId,
        id: ApplicationGroupId,
    ) -> Result<(), DomainError> {
        let mut tx = self.application_transaction(workspace).await?;
        let existing: Option<String> = sqlx::query_scalar(
            "SELECT id FROM application_groups WHERE workspace_id = $1 AND id = $2",
        )
        .bind(workspace.to_string())
        .bind(id.to_string())
        .fetch_optional(&mut *tx)
        .await
        .map_err(db)?;
        if existing.is_none() {
            return Err(DomainError::not_found("application group not found"));
        }
        sqlx::query(
            "DELETE FROM application_group_members WHERE workspace_id = $1 AND group_id = $2",
        )
        .bind(workspace.to_string())
        .bind(id.to_string())
        .execute(&mut *tx)
        .await
        .map_err(db)?;
        sqlx::query("DELETE FROM application_groups WHERE workspace_id = $1 AND id = $2")
            .bind(workspace.to_string())
            .bind(id.to_string())
            .execute(&mut *tx)
            .await
            .map_err(db)?;
        tx.commit().await.map_err(db)
    }

    /// Move one application into a group, or clear its membership with `None`.
    /// Both the application and the target group must belong to the workspace.
    pub async fn set_application_group(
        &self,
        workspace: WorkspaceId,
        application_id: ConnectorId,
        group_id: Option<ApplicationGroupId>,
    ) -> Result<(), DomainError> {
        let mut tx = self.application_transaction(workspace).await?;
        get_application_tx(&mut tx, workspace, application_id)
            .await?
            .ok_or_else(|| DomainError::not_found("application not found"))?;
        match group_id {
            Some(group) => {
                let group_exists: Option<String> = sqlx::query_scalar(
                    "SELECT id FROM application_groups WHERE workspace_id = $1 AND id = $2",
                )
                .bind(workspace.to_string())
                .bind(group.to_string())
                .fetch_optional(&mut *tx)
                .await
                .map_err(db)?;
                if group_exists.is_none() {
                    return Err(DomainError::not_found("application group not found"));
                }
                sqlx::query(
                    "INSERT INTO application_group_members (application_id, group_id, workspace_id, created_at) VALUES ($1,$2,$3,$4) ON CONFLICT (application_id) DO UPDATE SET group_id = excluded.group_id, workspace_id = excluded.workspace_id, created_at = excluded.created_at",
                )
                .bind(application_id.to_string())
                .bind(group.to_string())
                .bind(workspace.to_string())
                .bind(crate::store::fmt_time(&time::OffsetDateTime::now_utc()))
                .execute(&mut *tx)
                .await
                .map_err(db)?;
            }
            None => {
                sqlx::query(
                    "DELETE FROM application_group_members WHERE application_id = $1 AND workspace_id = $2",
                )
                .bind(application_id.to_string())
                .bind(workspace.to_string())
                .execute(&mut *tx)
                .await
                .map_err(db)?;
            }
        }
        tx.commit().await.map_err(db)
    }

    pub async fn find_application_by_name(
        &self,
        workspace: WorkspaceId,
        name: &str,
    ) -> Result<Option<Application>, DomainError> {
        let id: Option<String> =
            sqlx::query_scalar("SELECT id FROM applications WHERE workspace_id = $1 AND name = $2")
                .bind(workspace.to_string())
                .bind(name)
                .fetch_optional(&self.pool)
                .await
                .map_err(db)?;
        match id {
            Some(id) => {
                let id = id.parse().map_err(|_| DomainError::internal())?;
                self.get_application(workspace, id).await
            }
            None => Ok(None),
        }
    }

    /// Persist a fully validated application. The caller resolves its
    /// type, verifies credential references and computes the operation
    /// snapshot; this method enforces storage invariants.
    pub async fn create_application(
        &self,
        application: &Application,
        created_by: Option<UserId>,
        audit: Option<&crate::AdminAuthEvent>,
    ) -> Result<(), DomainError> {
        self.create_application_with_inline_credentials(application, &[], created_by, audit)
            .await
    }

    pub async fn create_application_with_inline_credentials(
        &self,
        application: &Application,
        inline_credentials: &[(CredentialId, CredentialData)],
        created_by: Option<UserId>,
        audit: Option<&crate::AdminAuthEvent>,
    ) -> Result<(), DomainError> {
        let mut application = application.clone();
        if application.owner_user_id.is_none() {
            application.owner_user_id = created_by.or(application.created_by);
        }
        let mut tx = self
            .application_transaction(application.workspace_id)
            .await?;
        let existing: Option<String> =
            sqlx::query_scalar("SELECT id FROM applications WHERE workspace_id = $1 AND name = $2")
                .bind(application.workspace_id.to_string())
                .bind(&application.name)
                .fetch_optional(&mut *tx)
                .await
                .map_err(db)?;
        if existing.is_some() {
            return Err(DomainError::conflict(
                "an application with this name already exists",
            ));
        }
        insert_application_row_tx(&mut tx, &application).await?;
        let created_by_label = match created_by.or(application.created_by) {
            Some(user) => format!("user:{user}"),
            None => audit
                .and_then(|event| event.subject.as_deref())
                .map_or_else(|| "system".to_string(), |subject| format!("user:{subject}")),
        };
        for (cred_id, data) in inline_credentials {
            self.insert_inline_credential_tx(
                &mut tx,
                (application.workspace_id, application.id),
                *cred_id,
                data,
                &created_by_label,
                application.created_at,
            )
            .await?;
        }
        ensure_local_bindings_tx(&mut tx, &application).await?;
        insert_application_bindings_tx(&mut tx, &application).await?;
        if let Some(user) = created_by.or(application.created_by) {
            sqlx::query(
                "INSERT INTO workspace_resource_creators(workspace_id,resource_id,user_id) VALUES($1,$2,$3)",
            )
            .bind(application.workspace_id.to_string())
            .bind(application.id.to_string())
            .bind(user.to_string())
            .execute(&mut *tx)
            .await
            .map_err(db)?;
        }
        if let Some(event) = audit {
            crate::admin_auth::insert_admin_event(&mut tx, event).await?;
        }
        tx.commit().await.map_err(db)
    }

    /// Save an application; connection changes advance the config version and
    /// invalidate the previous check. Names and policy do not affect connectivity.
    pub async fn update_application(
        &self,
        application: &Application,
        expected_config_version: Option<u64>,
        audit: Option<&crate::AdminAuthEvent>,
    ) -> Result<Application, DomainError> {
        self.update_application_with_inline_credentials(
            application,
            &[],
            None,
            expected_config_version,
            audit,
        )
        .await
    }

    pub async fn update_application_with_inline_credentials(
        &self,
        application: &Application,
        inline_credentials: &[(CredentialId, CredentialData)],
        actor: Option<UserId>,
        expected_config_version: Option<u64>,
        audit: Option<&crate::AdminAuthEvent>,
    ) -> Result<Application, DomainError> {
        let mut tx = self
            .application_transaction(application.workspace_id)
            .await?;
        let current = get_application_tx(&mut tx, application.workspace_id, application.id)
            .await?
            .ok_or_else(|| DomainError::not_found("application not found"))?;
        if let Some(expected) = expected_config_version
            && expected != current.config_version
        {
            return Err(DomainError::conflict(
                "application changed; refresh before saving",
            ));
        }
        let mut updated = application.clone();
        let configuration_changed = current.config != updated.config
            || current.credential_bindings != updated.credential_bindings
            || current.network_bindings != updated.network_bindings
            || current.operations != updated.operations;
        // Name and policy changes do not invalidate a connection check: the
        // check proves the upstream binding, not the administrative toggle.
        if configuration_changed {
            updated.config_version = current.config_version + 1;
            updated.connection_state = ApplicationConnectionState::Draft;
        } else {
            updated.config_version = current.config_version;
            updated.connection_state = current.connection_state.clone();
        }
        updated.created_at = current.created_at;
        updated.created_by = current.created_by;
        updated.legacy_kind = current.legacy_kind.clone();
        updated.updated_at = time::OffsetDateTime::now_utc();
        let same_name: Option<String> = sqlx::query_scalar(
            "SELECT id FROM applications WHERE workspace_id = $1 AND name = $2 AND id <> $3",
        )
        .bind(application.workspace_id.to_string())
        .bind(&updated.name)
        .bind(application.id.to_string())
        .fetch_optional(&mut *tx)
        .await
        .map_err(db)?;
        if same_name.is_some() {
            return Err(DomainError::conflict(
                "an application with this name already exists",
            ));
        }
        let created_by_label = match actor.or(current.owner_user_id).or(current.created_by) {
            Some(user) => format!("user:{user}"),
            None => audit
                .and_then(|event| event.subject.as_deref())
                .map_or_else(|| "system".to_string(), |subject| format!("user:{subject}")),
        };
        for (cred_id, data) in inline_credentials {
            self.insert_inline_credential_tx(
                &mut tx,
                (updated.workspace_id, updated.id),
                *cred_id,
                data,
                &created_by_label,
                updated.updated_at,
            )
            .await?;
        }
        update_application_tx(&mut tx, &updated).await?;
        sqlx::query(
            "DELETE FROM credentials
             WHERE workspace_id = $1
               AND bound_application_id = $2
               AND ('cred_' || id) NOT IN (
                 SELECT credential_ref FROM application_credential_bindings WHERE application_id = $2
               )",
        )
        .bind(updated.workspace_id.to_string())
        .bind(updated.id.to_string())
        .execute(&mut *tx)
        .await
        .map_err(db)?;
        if let Some(event) = audit {
            crate::admin_auth::insert_admin_event(&mut tx, event).await?;
        }
        tx.commit().await.map_err(db)?;
        Ok(updated)
    }

    pub async fn set_application_policy(
        &self,
        workspace: WorkspaceId,
        id: ConnectorId,
        policy: &ApplicationPolicy,
        audit: Option<&crate::AdminAuthEvent>,
    ) -> Result<(), DomainError> {
        let mut tx = self.application_transaction(workspace).await?;
        let mut application = get_application_tx(&mut tx, workspace, id)
            .await?
            .ok_or_else(|| DomainError::not_found("application not found"))?;
        policy.validate_for_type(&application.type_id)?;
        if policy.enabled && application.legacy_kind.as_deref() == Some("ssh") {
            // The SSH host-trust gate is authorization policy, not a template
            // detail: an unchecked or review-pending SSH application cannot be
            // enabled through any policy endpoint.
            crate::ssh_console::ensure_can_enable(&mut tx, workspace, id).await?;
        }
        application.policy = policy.clone();
        application.updated_at = time::OffsetDateTime::now_utc();
        update_application_tx(&mut tx, &application).await?;
        if let Some(kind) = application.legacy_kind.as_deref() {
            let table = match kind {
                "ssh" => "ssh_application_policies",
                "mysql" => "mysql_application_policies",
                _ => "redis_application_policies",
            };
            sqlx::query(&format!(
                "INSERT INTO {table} (target_id, workspace_id, policy) VALUES ($1,$2,$3) ON CONFLICT (target_id) DO UPDATE SET policy = excluded.policy"
            ))
            .bind(id.to_string())
            .bind(workspace.to_string())
            .bind(encode(policy)?)
            .execute(&mut *tx)
            .await
            .map_err(db)?;
        }
        if let Some(event) = audit {
            crate::admin_auth::insert_admin_event(&mut tx, event).await?;
        }
        tx.commit().await.map_err(db)
    }

    pub async fn set_application_connection_state(
        &self,
        workspace: WorkspaceId,
        id: ConnectorId,
        expected_config_version: u64,
        state: ApplicationConnectionState,
    ) -> Result<(), DomainError> {
        self.set_checked_application_connection_state(
            workspace,
            id,
            expected_config_version,
            None,
            state,
        )
        .await
    }

    /// Compare both the application version and the credential ciphertext
    /// versions under the same locks used by credential rotation/disable.
    pub async fn set_checked_application_connection_state(
        &self,
        workspace: WorkspaceId,
        id: ConnectorId,
        expected_config_version: u64,
        expected_credentials: Option<&BTreeMap<String, String>>,
        state: ApplicationConnectionState,
    ) -> Result<(), DomainError> {
        let mut tx = self.application_transaction(workspace).await?;
        let mut application = get_application_tx(&mut tx, workspace, id)
            .await?
            .ok_or_else(|| DomainError::not_found("application not found"))?;
        if application.config_version != expected_config_version {
            return Err(DomainError::conflict(
                "application configuration changed; run the check again",
            ));
        }
        if let Some(expected) = expected_credentials {
            let current =
                credential_versions_tx(&mut tx, workspace, &application.credential_bindings)
                    .await?;
            if &current != expected {
                return Err(DomainError::conflict(
                    "application credentials changed; run the check again",
                ));
            }
        }
        application.connection_state = state;
        application.updated_at = time::OffsetDateTime::now_utc();
        update_application_tx(&mut tx, &application).await?;
        tx.commit().await.map_err(db)
    }

    /// Delete an application, its bindings and grants, and the legacy target
    /// projection. Workspace credentials are not deleted with it.
    pub async fn delete_application(
        &self,
        workspace: WorkspaceId,
        id: ConnectorId,
        audit: Option<&crate::AdminAuthEvent>,
    ) -> Result<(), DomainError> {
        let mut tx = self.application_transaction(workspace).await?;
        let application = get_application_tx(&mut tx, workspace, id)
            .await?
            .ok_or_else(|| DomainError::not_found("application not found"))?;
        sqlx::query(
            "DELETE FROM application_group_members WHERE workspace_id = $1 AND application_id = $2",
        )
        .bind(workspace.to_string())
        .bind(id.to_string())
        .execute(&mut *tx)
        .await
        .map_err(db)?;

        sqlx::query(
            "DELETE FROM workspace_resource_creators WHERE workspace_id = $1 AND resource_id = $2",
        )
        .bind(workspace.to_string())
        .bind(id.to_string())
        .execute(&mut *tx)
        .await
        .map_err(db)?;
        sqlx::query("DELETE FROM applications WHERE workspace_id = $1 AND id = $2")
            .bind(workspace.to_string())
            .bind(id.to_string())
            .execute(&mut *tx)
            .await
            .map_err(db)?;
        sqlx::query(
            "DELETE FROM credentials WHERE workspace_id = $1 AND bound_application_id = $2",
        )
        .bind(workspace.to_string())
        .bind(id.to_string())
        .execute(&mut *tx)
        .await
        .map_err(db)?;
        if let Some(kind) = application.legacy_kind.as_deref() {
            let (targets, policies) = match kind {
                "ssh" => ("ssh_targets", "ssh_application_policies"),
                "mysql" => ("mysql_targets", "mysql_application_policies"),
                _ => ("redis_targets", "redis_application_policies"),
            };
            sqlx::query(&format!(
                "DELETE FROM {policies} WHERE workspace_id = $1 AND target_id = $2"
            ))
            .bind(workspace.to_string())
            .bind(id.to_string())
            .execute(&mut *tx)
            .await
            .map_err(db)?;
            sqlx::query(&format!(
                "DELETE FROM {targets} WHERE workspace_id = $1 AND id = $2"
            ))
            .bind(workspace.to_string())
            .bind(id.to_string())
            .execute(&mut *tx)
            .await
            .map_err(db)?;
        }
        if let Some(event) = audit {
            crate::admin_auth::insert_admin_event(&mut tx, event).await?;
        }
        tx.commit().await.map_err(db)
    }

    /// Bound credential kinds for validation. Only local workspace
    /// credentials are resolvable here; external provider references remain
    /// available to deployment targets.
    pub async fn application_credential_kinds(
        &self,
        application: &Application,
    ) -> Result<BTreeMap<String, CredentialKind>, DomainError> {
        let mut kinds = BTreeMap::new();
        for (alias, reference) in &application.credential_bindings {
            if let Some(kind) = self
                .credential_binding_kind(application.workspace_id, reference)
                .await?
            {
                kinds.insert(alias.clone(), kind);
            }
        }
        Ok(kinds)
    }

    /// Resolve the kind of one local workspace credential reference. Returns
    /// `None` for external provider references and unknown references; the
    /// management API rejects those for native application bindings so a
    /// cross-workspace or fabricated reference cannot be stored.
    pub async fn credential_binding_kind(
        &self,
        workspace: WorkspaceId,
        reference: &str,
    ) -> Result<Option<CredentialKind>, DomainError> {
        Ok(self
            .credential_binding_meta(workspace, reference)
            .await?
            .map(|(kind, _)| kind))
    }

    pub async fn credential_binding_meta(
        &self,
        workspace: WorkspaceId,
        reference: &str,
    ) -> Result<Option<(CredentialKind, Option<ConnectorId>)>, DomainError> {
        let clean = reference.strip_prefix("cred_").unwrap_or(reference);
        let Ok(id) = clean.parse::<CredentialId>() else {
            return Ok(None);
        };
        let row = sqlx::query(
            "SELECT kind, bound_application_id FROM credentials WHERE workspace_id = $1 AND id = $2",
        )
        .bind(workspace.to_string())
        .bind(id.to_string())
        .fetch_optional(&self.pool)
        .await
        .map_err(db)?;
        let Some(row) = row else {
            return Ok(None);
        };
        let kind: String = row.try_get(0).map_err(db)?;
        let bound_app: Option<ConnectorId> = row
            .try_get::<Option<String>, _>(1)
            .map_err(db)?
            .map(|value| value.parse().map_err(|_| DomainError::internal()))
            .transpose()?;
        let parsed_kind = match kind.as_str() {
            "password" => CredentialKind::Password,
            "keypair" => CredentialKind::Keypair,
            "token" => CredentialKind::Token,
            "ssh_ca" => CredentialKind::SshCa,
            _ => CredentialKind::Certificate,
        };
        Ok(Some((parsed_kind, bound_app)))
    }

    /// Fingerprint encrypted records, never password bytes. Rotation changes
    /// the ciphertext/nonce even when timestamp precision is insufficient.
    pub async fn application_credential_versions(
        &self,
        application: &Application,
    ) -> Result<BTreeMap<String, String>, DomainError> {
        self.credential_binding_versions(application.workspace_id, &application.credential_bindings)
            .await
    }

    pub async fn credential_binding_versions(
        &self,
        workspace: WorkspaceId,
        bindings: &BTreeMap<String, String>,
    ) -> Result<BTreeMap<String, String>, DomainError> {
        let mut tx = self.pool.begin().await.map_err(db)?;
        let result = credential_versions_tx(&mut tx, workspace, bindings).await?;
        tx.commit().await.map_err(db)?;
        Ok(result)
    }

    /// Resolve the bound credential material for an application connection. It is
    /// called only after authorization and connection-state checks, and the
    /// result is delivered over the private worker channel.
    pub async fn application_secret_material(
        &self,
        application: &Application,
    ) -> Result<BTreeMap<String, CredentialData>, DomainError> {
        // Re-read the application before using its bindings: a concurrent
        // workspace move or rebind must not be served from a stale snapshot.
        let current = self
            .get_application(application.workspace_id, application.id)
            .await?
            .ok_or_else(|| {
                DomainError::capability_denied(
                    "the application is no longer available in this workspace",
                )
            })?;
        if current.config_version != application.config_version {
            return Err(DomainError::conflict(
                "the application configuration changed; retry the invocation",
            ));
        }
        let mut material = BTreeMap::new();
        for (alias, reference) in &current.credential_bindings {
            let data = self
                .resolve_credential_by_id(current.workspace_id, reference)
                .await?
                .ok_or_else(|| {
                    DomainError::capability_denied(
                        "a bound application credential is not available in this workspace",
                    )
                })?;
            material.insert(alias.clone(), data);
        }
        Ok(material)
    }

    pub async fn list_ssh_applications(
        &self,
        workspace: WorkspaceId,
    ) -> Result<Vec<ApplicationSummary>, DomainError> {
        self.list_applications_of_kind(workspace, "ssh").await
    }

    pub async fn list_redis_applications(
        &self,
        workspace: WorkspaceId,
    ) -> Result<Vec<ApplicationSummary>, DomainError> {
        self.list_applications_of_kind(workspace, "redis").await
    }

    pub async fn list_mysql_applications(
        &self,
        workspace: WorkspaceId,
    ) -> Result<Vec<ApplicationSummary>, DomainError> {
        self.list_applications_of_kind(workspace, "mysql").await
    }

    async fn list_applications_of_kind(
        &self,
        workspace: WorkspaceId,
        kind: &str,
    ) -> Result<Vec<ApplicationSummary>, DomainError> {
        let applications = self.list_applications(workspace).await?;
        Ok(applications
            .into_iter()
            .filter(|application| application.type_id == kind)
            .collect())
    }
}

// ---------------------------------------------------------------------------
// Legacy data migration
// ---------------------------------------------------------------------------

struct LegacyRow {
    kind: &'static str,
    id: ConnectorId,
    workspace: WorkspaceId,
    name: String,
    config: serde_json::Value,
    credential_ref: String,
    host: String,
    port: u16,
    policy: ApplicationPolicy,
    state: ApplicationConnectionState,
    created_at: time::OffsetDateTime,
    created_by: Option<UserId>,
}

fn legacy_state(
    kind: &str,
    console: Option<crate::ssh_console::SshConsoleState>,
) -> ApplicationConnectionState {
    let now = time::OffsetDateTime::now_utc();
    if kind == "ssh" {
        let Some(console) = console else {
            return ApplicationConnectionState::Migrated {
                migrated_at: now,
                message: Some("migrated without a connection check record".into()),
            };
        };
        return match console.phase.as_str() {
            "ready" => ApplicationConnectionState::Connected {
                checked_config_version: 1,
                checked_at: console
                    .checked_at
                    .and_then(|at| time::OffsetDateTime::from_unix_timestamp(at).ok())
                    .unwrap_or(now),
                latency_ms: console.latency_ms,
                message: Some("migrated from the SSH connection check".into()),
            },
            "draft" => ApplicationConnectionState::Draft,
            _ => ApplicationConnectionState::Migrated {
                migrated_at: now,
                message: Some("migrated legacy SSH application".into()),
            },
        };
    }
    ApplicationConnectionState::Migrated {
        migrated_at: now,
        message: Some("migrated legacy application; no new connection check was performed".into()),
    }
}

async fn collect_legacy_rows(pool: &sqlx::Pool<Any>) -> Result<Vec<LegacyRow>, DomainError> {
    let mut rows = Vec::new();
    let ssh = sqlx::query(
        "SELECT t.id, t.workspace_id, t.name, t.host, t.port, t.\"user\", t.credential_ref, t.created_at, t.authentication, t.host_key_sha256, t.connection_route, t.image_repo_allowlist, t.description,
                p.policy, s.record, c.user_id
         FROM ssh_targets t
         LEFT JOIN ssh_application_policies p ON p.target_id = t.id AND p.workspace_id = t.workspace_id
         LEFT JOIN ssh_console_states s ON s.target_id = t.id
         LEFT JOIN workspace_resource_creators c ON c.workspace_id = t.workspace_id AND c.resource_id = t.id",
    )
    .fetch_all(pool)
    .await
    .map_err(db)?;
    for row in ssh {
        let policy: Option<String> = row.try_get(13).map_err(|_| DomainError::internal())?;
        let console: Option<String> = row.try_get(14).map_err(|_| DomainError::internal())?;
        let console = console
            .as_deref()
            .map(decode::<crate::ssh_console::SshConsoleState>)
            .transpose()?;
        let host: String = row.try_get(3).map_err(|_| DomainError::internal())?;
        let port = u16::try_from(
            row.try_get::<i64, _>(4)
                .map_err(|_| DomainError::internal())?,
        )
        .unwrap_or(22);
        rows.push(LegacyRow {
            kind: "ssh",
            id: row
                .try_get::<String, _>(0)
                .map_err(|_| DomainError::internal())?
                .parse()
                .map_err(|_| DomainError::internal())?,
            workspace: row
                .try_get::<String, _>(1)
                .map_err(|_| DomainError::internal())?
                .parse()
                .map_err(|_| DomainError::internal())?,
            name: row.try_get(2).map_err(|_| DomainError::internal())?,
            config: serde_json::json!({
                "host": host,
                "port": port,
                "user": row.try_get::<String, _>(5).map_err(|_| DomainError::internal())?,
                "authentication": row.try_get::<String, _>(8).map_err(|_| DomainError::internal())?,
                "host_key_sha256": row.try_get::<String, _>(9).map_err(|_| DomainError::internal())?,
                "connection_route": row.try_get::<String, _>(10).ok().and_then(|value| serde_json::from_str::<serde_json::Value>(&value).ok()).unwrap_or(serde_json::Value::Null),
                "image_repo_allowlist": row.try_get::<String, _>(11).ok().and_then(|value| serde_json::from_str::<serde_json::Value>(&value).ok()).unwrap_or(serde_json::Value::Null),
                "description": row.try_get::<Option<String>, _>(12).map_err(|_| DomainError::internal())?,
            }),
            credential_ref: row.try_get(6).map_err(|_| DomainError::internal())?,
            host,
            port,
            policy: policy.as_deref().map(decode).transpose()?.unwrap_or_default(),
            state: legacy_state("ssh", console),
            created_at: time::OffsetDateTime::parse(
                &row.try_get::<String, _>(7).map_err(|_| DomainError::internal())?,
                &time::format_description::well_known::Rfc3339,
            )
            .unwrap_or(time::OffsetDateTime::UNIX_EPOCH),
            created_by: row
                .try_get::<Option<String>, _>(15)
                .map_err(|_| DomainError::internal())?
                .map(|value| value.parse().map_err(|_| DomainError::internal()))
                .transpose()?,
        });
    }
    for (kind, targets, policies) in [
        ("mysql", "mysql_targets", "mysql_application_policies"),
        ("redis", "redis_targets", "redis_application_policies"),
    ] {
        let rows_raw = sqlx::query(&format!(
            "SELECT t.id, t.workspace_id, t.name, t.connection, t.credential_ref, t.created_at, p.policy, c.user_id
             FROM {targets} t
             LEFT JOIN {policies} p ON p.target_id = t.id AND p.workspace_id = t.workspace_id
             LEFT JOIN workspace_resource_creators c ON c.workspace_id = t.workspace_id AND c.resource_id = t.id"
        ))
        .fetch_all(pool)
        .await
        .map_err(db)?;
        for row in rows_raw {
            let connection: String = row.try_get(3).map_err(|_| DomainError::internal())?;
            let connection: serde_json::Value =
                serde_json::from_str(&connection).map_err(|_| DomainError::internal())?;
            let endpoint = connection
                .get("endpoint")
                .cloned()
                .unwrap_or(serde_json::Value::Null);
            let host = endpoint
                .get("host")
                .and_then(|value| value.as_str())
                .unwrap_or_default()
                .to_string();
            let port = endpoint
                .get("port")
                .and_then(Value::as_u64)
                .and_then(|port| u16::try_from(port).ok())
                .unwrap_or(if kind == "mysql" { 3306 } else { 6379 });
            let policy: Option<String> = row.try_get(6).map_err(|_| DomainError::internal())?;
            let mut config = serde_json::Map::new();
            config.insert("host".into(), serde_json::json!(host));
            config.insert("port".into(), serde_json::json!(port));
            if let Some(object) = connection.as_object() {
                for (key, value) in object {
                    if key != "endpoint" {
                        config.insert(key.clone(), value.clone());
                    }
                }
            }
            rows.push(LegacyRow {
                kind: if kind == "mysql" { "mysql" } else { "redis" },
                id: row
                    .try_get::<String, _>(0)
                    .map_err(|_| DomainError::internal())?
                    .parse()
                    .map_err(|_| DomainError::internal())?,
                workspace: row
                    .try_get::<String, _>(1)
                    .map_err(|_| DomainError::internal())?
                    .parse()
                    .map_err(|_| DomainError::internal())?,
                name: row.try_get(2).map_err(|_| DomainError::internal())?,
                config: serde_json::Value::Object(config),
                credential_ref: row.try_get(4).map_err(|_| DomainError::internal())?,
                host,
                port,
                policy: policy
                    .as_deref()
                    .map(decode)
                    .transpose()?
                    .unwrap_or_default(),
                state: legacy_state(kind, None),
                created_at: time::OffsetDateTime::parse(
                    &row.try_get::<String, _>(5)
                        .map_err(|_| DomainError::internal())?,
                    &time::format_description::well_known::Rfc3339,
                )
                .unwrap_or(time::OffsetDateTime::UNIX_EPOCH),
                created_by: row
                    .try_get::<Option<String>, _>(7)
                    .map_err(|_| DomainError::internal())?
                    .map(|value| value.parse().map_err(|_| DomainError::internal()))
                    .transpose()?,
            });
        }
    }
    rows.sort_by(|left, right| {
        left.created_at
            .cmp(&right.created_at)
            .then_with(|| left.id.cmp(&right.id))
    });
    Ok(rows)
}

/// Idempotent backfill of the generic table from the legacy target tables.
/// Re-running it never duplicates an application id or changes a name that
/// already exists.
pub async fn backfill_legacy_applications(pool: &sqlx::Pool<Any>) -> Result<(), DomainError> {
    const MIGRATION: &str = "0030_generic_application_backfill";
    let already: Option<String> =
        sqlx::query_scalar("SELECT name FROM application_migrations WHERE name = $1")
            .bind(MIGRATION)
            .fetch_optional(pool)
            .await
            .map_err(db)?;
    if already.is_some() {
        return Ok(());
    }
    let rows = collect_legacy_rows(pool).await?;
    let mut tx = pool.begin().await.map_err(db)?;
    let existing_ids: Vec<String> = sqlx::query_scalar("SELECT id FROM applications")
        .fetch_all(&mut *tx)
        .await
        .map_err(db)?;
    let existing_ids: BTreeSet<String> = existing_ids.into_iter().collect();
    for row in rows {
        if existing_ids.contains(&row.id.to_string()) {
            continue;
        }
        // Resolve a cross-protocol name collision deterministically instead
        // of failing the whole migration.
        let mut name = row.name.clone();
        let mut suffix = 1;
        loop {
            let taken: Option<String> = sqlx::query_scalar(
                "SELECT id FROM applications WHERE workspace_id = $1 AND name = $2",
            )
            .bind(row.workspace.to_string())
            .bind(&name)
            .fetch_optional(&mut *tx)
            .await
            .map_err(db)?;
            if taken.is_none() {
                break;
            }
            name = if suffix == 1 {
                format!("{} ({})", row.name, row.kind)
            } else {
                format!("{} ({}) {}", row.name, row.kind, suffix)
            };
            suffix += 1;
        }
        let application = Application {
            id: row.id,
            workspace_id: row.workspace,
            name,

            type_id: row.kind.to_string(),

            config_schema_version: 1,
            config: row.config,
            credential_bindings: BTreeMap::from([("primary".to_string(), row.credential_ref)]),
            network_bindings: BTreeMap::from([(
                "primary".to_string(),
                NetworkBinding {
                    transport: NetworkTransport::Tcp,
                    host: row.host,
                    port: row.port,
                },
            )]),
            operations: legacy_operations(row.kind),
            policy: row.policy,
            config_version: 1,
            connection_state: row.state,
            legacy_kind: Some(row.kind.to_string()),
            owner_user_id: row.created_by,
            created_by: row.created_by,
            created_at: row.created_at,
            updated_at: time::OffsetDateTime::now_utc(),
        };
        insert_application_tx(&mut tx, &application).await?;
    }
    sqlx::query("INSERT INTO application_migrations (name, completed_at) VALUES ($1, $2)")
        .bind(MIGRATION)
        .bind(crate::store::fmt_time(&time::OffsetDateTime::now_utc()))
        .execute(&mut *tx)
        .await
        .map_err(db)?;
    tx.commit().await.map_err(db)
}

// ---------------------------------------------------------------------------
// Authorization
// ---------------------------------------------------------------------------

async fn record_share_event(
    tx: &mut Transaction<'_, Any>,
    share: &ApplicationShare,
    actor: UserId,
    created: bool,
) -> Result<(), DomainError> {
    let event = crate::AdminAuthEvent {
        id: uuid::Uuid::now_v7().to_string(),
        issuer: Some("veilway:local".into()),
        subject: Some(actor.to_string()),
        session_id: None,
        action: if created {
            "application.share.create"
        } else {
            "application.share.revoke"
        }
        .into(),
        outcome: "success".into(),
        method: Some(if created { "POST" } else { "DELETE" }.into()),
        route: Some(format!(
            "/api/v1/workspaces/{{slug}}/applications/{}/shares/{}",
            share.application_id, share.id
        )),
        request_id: uuid::Uuid::now_v7().to_string(),
        occurred_at: time::OffsetDateTime::now_utc().unix_timestamp(),
        workspace_id: Some(share.workspace_id),
        capability_id: None,
    };
    crate::admin_auth::insert_admin_event(&mut *tx, &event).await
}

pub(crate) const DEVICE_VISIBLE_APPLICATION: &str = "
    (a.workspace_id = $1
     OR EXISTS (SELECT 1 FROM application_shares s WHERE s.application_id = a.id AND s.workspace_id = $1)
     OR EXISTS (
         SELECT 1 FROM workspace_members m
         WHERE m.user_id = $2 AND m.active = 1
           AND (m.workspace_id = a.workspace_id OR EXISTS (
               SELECT 1 FROM application_shares s
               WHERE s.application_id = a.id AND s.workspace_id = m.workspace_id
           ))
     ))";

async fn installation_account_tx(
    tx: &mut Transaction<'_, Any>,
    principal: &Principal,
) -> Result<Option<String>, DomainError> {
    let now: i64 = sqlx::query_scalar("SELECT epoch_seconds FROM agent_auth_clock")
        .fetch_one(&mut **tx)
        .await
        .map_err(db)?;
    crate::device_enrollments::validate_installation(tx, principal.agent_id, now).await?;
    let raw: Option<String> = sqlx::query_scalar(
        "SELECT record FROM agent_installations WHERE workspace_id=$1 AND id=$2",
    )
    .bind(principal.workspace_id.to_string())
    .bind(principal.agent_id.to_string())
    .fetch_optional(&mut **tx)
    .await
    .map_err(db)?;
    let Some(raw) = raw else {
        return Err(DomainError::capability_denied(
            "An enrolled device is required",
        ));
    };
    let installation: InstallationRecord = decode(&raw)?;
    let owner = installation
        .installation
        .owner_user_id
        .filter(|user| installation.installation.workspace_slug == format!("ws-{user}"));
    Ok(owner.map(|id| id.to_string()))
}

async fn visible_application_tx(
    tx: &mut Transaction<'_, Any>,
    principal: &Principal,
    id: ConnectorId,
    account: &str,
) -> Result<Application, DomainError> {
    let workspace: Option<String> = sqlx::query_scalar(&format!(
        "SELECT a.workspace_id FROM applications a WHERE a.id = $3 AND {DEVICE_VISIBLE_APPLICATION}"
    ))
    .bind(principal.workspace_id.to_string())
    .bind(account)
    .bind(id.to_string())
    .fetch_optional(&mut **tx)
    .await
    .map_err(db)?;
    let denied = || DomainError::capability_denied("application is unavailable or not authorized");
    let workspace: WorkspaceId = workspace
        .ok_or_else(denied)?
        .parse()
        .map_err(|_| DomainError::internal())?;
    let application = get_application_tx(tx, workspace, id)
        .await?
        .ok_or_else(denied)?;
    if !application.policy.enabled || !is_connection_type(&application.type_id) {
        return Err(denied());
    }
    if !application
        .connection_state
        .permits_execution(application.config_version)
    {
        return Err(DomainError::capability_denied(
            "application is awaiting a connection check",
        ));
    }
    Ok(application)
}

async fn connection_sources_tx(
    tx: &mut Transaction<'_, Any>,
    principal: &Principal,
    user: UserId,
    application: &Application,
) -> Result<Vec<ConnectionSource>, DomainError> {
    let mut sources = Vec::new();
    if application.owner_user_id == Some(user) && application.workspace_id == principal.workspace_id
    {
        sources.push(ConnectionSource::Personal {
            workspace_id: application.workspace_id,
        });
    }
    let shared = sqlx::query(
        "SELECT s.id, w.id, w.slug, w.display_name
         FROM application_shares s
         JOIN workspaces w ON w.id = s.workspace_id
         JOIN workspace_members m ON m.workspace_id = w.id
         WHERE s.application_id = $1 AND m.user_id = $2 AND m.active = 1
         ORDER BY w.display_name, w.id",
    )
    .bind(application.id.to_string())
    .bind(user.to_string())
    .fetch_all(&mut **tx)
    .await
    .map_err(db)?;
    for row in shared {
        sources.push(ConnectionSource::Shared {
            share_id: row
                .try_get::<String, _>(0)
                .map_err(db)?
                .parse()
                .map_err(|_| DomainError::internal())?,
            workspace_id: row
                .try_get::<String, _>(1)
                .map_err(db)?
                .parse()
                .map_err(|_| DomainError::internal())?,
            workspace_slug: row.try_get(2).map_err(db)?,
            workspace_name: row.try_get(3).map_err(db)?,
        });
    }
    Ok(sources)
}

impl DatabaseStore {
    pub async fn authorize_native_connection(
        &self,
        principal: &Principal,
        application_id: ConnectorId,
        share: Option<ApplicationShareId>,
    ) -> Result<AuthorizedConnection, DomainError> {
        let denied = || {
            DomainError::capability_denied("The application or connection source is unavailable")
        };
        let mut tx = self.pool.begin().await.map_err(db)?;
        let account = installation_account_tx(&mut tx, principal)
            .await?
            .ok_or_else(denied)?;
        let user = account.parse().map_err(|_| DomainError::internal())?;
        let application =
            visible_application_tx(&mut tx, principal, application_id, &account).await?;
        if !is_connection_type(&application.type_id) {
            return Err(denied());
        }
        let owner = application.owner_user_id.ok_or_else(denied)?;
        let source = connection_sources_tx(&mut tx, principal, user, &application)
            .await?
            .into_iter()
            .find(|source| match source {
                ConnectionSource::Personal { .. } => share.is_none(),
                ConnectionSource::Shared { share_id, .. } => share == Some(*share_id),
            })
            .ok_or_else(denied)?;
        tx.commit().await.map_err(db)?;
        Ok(AuthorizedConnection {
            application,
            user_id: user,
            resource_owner_user_id: owner,
            source,
        })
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
        let granted: Option<String> = sqlx::query_scalar(
            "SELECT id FROM capabilities WHERE id=$1 AND workspace_id=$2 AND agent_id=$3 AND revoked_at IS NULL AND expires_at>$4",
        )
        .bind(record.capability_id.to_string())
        .bind(principal.workspace_id.to_string())
        .bind(principal.agent_id.to_string())
        .bind(timestamp(now)?)
        .fetch_optional(&self.pool)
        .await
        .map_err(db)?;
        if granted.is_none() {
            return Ok(vec![]);
        }
        let mut tx = self.pool.begin().await.map_err(db)?;
        let Some(account) = installation_account_tx(&mut tx, principal).await? else {
            return Ok(vec![]);
        };
        let user = account.parse().map_err(|_| DomainError::internal())?;
        let rows = sqlx::query(&format!(
            "SELECT a.id, a.workspace_id, a.name, a.type_id,
                    a.config_schema_version, a.config, a.operations, a.policy, a.config_version,
                    a.connection_state, a.legacy_kind, a.created_by, a.created_at, a.updated_at,
                    a.owner_user_id
             , owner.display_name AS owner_display_name
             FROM applications a LEFT JOIN local_users owner ON owner.id = a.owner_user_id
             WHERE {DEVICE_VISIBLE_APPLICATION} ORDER BY a.name, a.id"
        ))
        .bind(principal.workspace_id.to_string())
        .bind(&account)
        .fetch_all(&mut *tx)
        .await
        .map_err(db)?;
        let mut applications = Vec::new();
        for row in &rows {
            let application = row_to_application(row)?;
            if !application.policy.enabled
                || !is_connection_type(&application.type_id)
                || !application
                    .connection_state
                    .permits_execution(application.config_version)
            {
                continue;
            }
            let mut summary = ApplicationSummary::from_application(&application);
            summary.connection_sources =
                connection_sources_tx(&mut tx, principal, user, &application).await?;
            if summary.connection_sources.is_empty() {
                continue;
            }
            summary.owner_display_name = row.try_get("owner_display_name").map_err(db)?;
            applications.push(summary);
        }
        Ok(applications)
    }
}

impl DatabaseStore {
    /// Compatibility setters for the legacy SSH/MySQL/Redis policy endpoints.
    /// Every setter writes the unified record first and then the legacy
    /// projection.
    pub async fn set_ssh_application_policy(
        &self,
        workspace: WorkspaceId,
        id: ConnectorId,
        policy: &ApplicationPolicy,
    ) -> Result<(), DomainError> {
        self.set_typed_application_policy(workspace, id, policy, "ssh")
            .await
    }

    pub async fn set_redis_application_policy(
        &self,
        workspace: WorkspaceId,
        id: ConnectorId,
        policy: &ApplicationPolicy,
    ) -> Result<(), DomainError> {
        self.set_typed_application_policy(workspace, id, policy, "redis")
            .await
    }

    pub async fn set_mysql_application_policy(
        &self,
        workspace: WorkspaceId,
        id: ConnectorId,
        policy: &ApplicationPolicy,
    ) -> Result<(), DomainError> {
        self.set_typed_application_policy(workspace, id, policy, "mysql")
            .await
    }

    async fn set_typed_application_policy(
        &self,
        workspace: WorkspaceId,
        id: ConnectorId,
        policy: &ApplicationPolicy,
        expected_type: &str,
    ) -> Result<(), DomainError> {
        policy.validate()?;
        let mut tx = self.application_transaction(workspace).await?;
        let application = get_application_tx(&mut tx, workspace, id)
            .await?
            .ok_or_else(|| DomainError::not_found("application not found"))?;
        if application.type_id != expected_type {
            return Err(DomainError::not_found("application not found"));
        }
        if policy.enabled && expected_type == "ssh" {
            crate::ssh_console::ensure_can_enable(&mut tx, workspace, id).await?;
        }
        let mut updated = application;
        updated.policy = policy.clone();
        updated.updated_at = time::OffsetDateTime::now_utc();
        update_application_tx(&mut tx, &updated).await?;
        let table = match expected_type {
            "ssh" => "ssh_application_policies",
            "mysql" => "mysql_application_policies",
            _ => "redis_application_policies",
        };
        sqlx::query(&format!(
            "INSERT INTO {table} (target_id, workspace_id, policy) VALUES ($1, $2, $3) ON CONFLICT (target_id) DO UPDATE SET policy = excluded.policy"
        ))
        .bind(id.to_string())
        .bind(workspace.to_string())
        .bind(encode(policy)?)
        .execute(&mut *tx)
        .await
        .map_err(db)?;
        tx.commit().await.map_err(db)
    }
}

async fn credential_versions_tx(
    tx: &mut Transaction<'_, Any>,
    workspace: WorkspaceId,
    bindings: &BTreeMap<String, String>,
) -> Result<BTreeMap<String, String>, DomainError> {
    use sha2::{Digest, Sha256};
    let mut versions = BTreeMap::new();
    for (alias, reference) in bindings {
        let id: CredentialId = reference
            .strip_prefix("cred_")
            .unwrap_or(reference)
            .parse()
            .map_err(|_| DomainError::validation("invalid bound credential"))?;
        let row: Option<(String, String, i64, i64)> = sqlx::query_as(
                "SELECT encrypted_payload, nonce, enabled, revision FROM credentials WHERE workspace_id=$1 AND id=$2",
            )
            .bind(workspace.to_string())
            .bind(id.to_string())
            .fetch_optional(&mut **tx)
            .await
            .map_err(db)?;
        let row =
            row.ok_or_else(|| DomainError::capability_denied("bound credential is unavailable"))?;
        if row.2 == 0 {
            return Err(DomainError::credential_disabled());
        }
        versions.insert(
            alias.clone(),
            format!(
                "{:x}",
                Sha256::digest(encode(&(row.0, row.1, row.3))?.as_bytes())
            ),
        );
    }
    Ok(versions)
}
