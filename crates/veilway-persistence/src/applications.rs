//! Application configuration, access sources and management operations.
//! SSH deployment targets also retain their separate connection projection.

pub(crate) mod jump_assets;
pub mod templates;

use crate::DatabaseStore;
use crate::agent_identity::lock_guard;
use crate::capability_quota::lock_workspace;
use serde::Serialize;
use sqlx::{Any, Row, Transaction};
use std::collections::BTreeMap;
use veilway_domain::application::is_connection_type;
use veilway_domain::*;

fn db(_: sqlx::Error) -> DomainError {
    DomainError::internal()
}

// Older records without any of these fields retain their existing behavior,
// including imported rows that have not yet been through a configuration check.
fn interactive_profile(
    type_id: &str,
    config: &serde_json::Value,
) -> Result<Option<SshProfile>, DomainError> {
    if type_id != "ssh-tunnel"
        || ![
            "profile",
            "jumpserver",
            "interactive_auth",
            "totp_mode",
            "interactive_timeout_seconds",
            "ssh_reuse",
        ]
        .iter()
        .any(|key| config.get(*key).is_some())
    {
        return Ok(None);
    }
    Ok(Some(SshProfile::parse(config)?).filter(SshProfile::is_interactive))
}

async fn ensure_private_ssh_tx(
    tx: &mut Transaction<'_, Any>,
    app: &Application,
) -> Result<(), DomainError> {
    let owner = app
        .owner_user_id
        .ok_or_else(|| DomainError::validation("Interactive SSH requires a local owner"))?;
    let personal: Option<String> = sqlx::query_scalar(
        "SELECT w.id FROM workspaces w JOIN local_users u ON u.id=$2
         WHERE w.id=$1 AND w.slug=('ws-' || u.id)
           AND NOT EXISTS (SELECT 1 FROM application_shares s WHERE s.application_id=$3)",
    )
    .bind(app.workspace_id.to_string())
    .bind(owner.to_string())
    .bind(app.id.to_string())
    .fetch_optional(&mut **tx)
    .await
    .map_err(db)?;
    if personal.is_none() {
        return Err(DomainError::capability_denied(
            "Interactive SSH requires an unshared personal application",
        ));
    }
    Ok(())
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
/// external provider references and are exempt until they enable interactive SSH.
async fn ensure_local_bindings_tx(
    tx: &mut Transaction<'_, Any>,
    application: &Application,
) -> Result<(), DomainError> {
    let profile = interactive_profile(&application.type_id, &application.config)?;
    let interactive = profile.is_some();
    if interactive {
        ensure_private_ssh_tx(tx, application).await?;
    }
    let generated = profile.is_some_and(|p| p.totp_mode != TotpMode::Manual);
    if generated != application.credential_bindings.contains_key("totp") {
        return Err(DomainError::validation(
            "Invalid TOTP binding for this application",
        ));
    }
    let mut seen_inline = std::collections::HashSet::new();
    for (alias, reference) in &application.credential_bindings {
        let id: CredentialId = if let Some(clean) = reference.strip_prefix("cred_") {
            clean
                .parse()
                .map_err(|_| DomainError::workspace_mismatch())?
        } else if application.legacy_kind.is_some() && !interactive {
            continue;
        } else {
            reference
                .parse()
                .map_err(|_| DomainError::workspace_mismatch())?
        };
        if alias == "totp" {
            let owner = application
                .owner_user_id
                .ok_or_else(DomainError::workspace_mismatch)?;
            let eligible: Option<String> = sqlx::query_scalar(
                "SELECT id FROM credentials WHERE workspace_id=$1 AND id=$2 AND owner_user_id=$3
                 AND material_owner_id=$3 AND kind='totp' AND enabled=1 AND bound_application_id IS NULL",
            )
            .bind(application.workspace_id.to_string())
            .bind(id.to_string())
            .bind(owner.to_string())
            .fetch_optional(&mut **tx)
            .await.map_err(db)?;
            if eligible.is_none() {
                return Err(DomainError::capability_denied(
                    "Select an enabled personal TOTP credential",
                ));
            }
            continue;
        }
        let bound_app: Option<Option<String>> = sqlx::query_scalar(
            "SELECT bound_application_id FROM credentials WHERE workspace_id = $1 AND id = $2 AND kind <> 'totp'",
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

async fn insert_application_row_tx(
    tx: &mut Transaction<'_, Any>,
    application: &Application,
) -> Result<(), DomainError> {
    application.validate_shape()?;
    templates::resolve(tx, application).await?;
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
    // A schedule authorizes one verified connection configuration. Invalidate
    // in-flight work on every update path, including the policy-only endpoint.
    if application.type_id == "ssh-tunnel"
        && (!application.policy.enabled
            || !application
                .connection_state
                .permits_execution(application.config_version))
    {
        sqlx::query(
            "UPDATE jump_sync_schedules SET paused=1, last_error='configuration',
                     lease_id=NULL, lease_until=0 WHERE application_id=$1",
        )
        .bind(application.id.to_string())
        .execute(&mut **tx)
        .await
        .map_err(db)?;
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

impl DatabaseStore {
    pub(crate) async fn application_transaction(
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

    /// A previous check may become stale after a credential rotation.
    pub async fn access_policy_current(&self, app: &Application) -> bool {
        let Ok(mut tx) = self.pool.begin().await else {
            return false;
        };
        access_policy_current_tx(&mut tx, app).await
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
            "SELECT a.id, a.workspace_id, a.name, a.type_id, a.config_schema_version, a.config, a.operations, a.policy, a.config_version, a.connection_state, a.legacy_kind, a.created_by, a.created_at, a.updated_at, a.owner_user_id, g.id AS group_id, s.id AS share_id, w.slug AS source_slug, w.display_name AS source_name, owner.display_name AS owner_display_name,
                    (SELECT CAST(1 AS BIGINT) FROM jump_assets j WHERE j.application_id = a.id AND j.unavailable = 0 AND j.grant_id IS NOT NULL LIMIT 1) AS granted_asset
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
            let mut application = row_to_application(&row)?;
            if veilway_domain::application::is_connection_type(&application.type_id)
                && application
                    .connection_state
                    .permits_execution(application.config_version)
                && !self.access_policy_current(&application).await
            {
                application.connection_state = ApplicationConnectionState::Draft;
            }
            let mut summary = ApplicationSummary::from_application(&application);
            summary.shared = application.workspace_id != workspace;
            summary.owner_display_name = row.try_get("owner_display_name").map_err(db)?;
            summary.group_id = row
                .try_get::<Option<String>, _>("group_id")
                .map_err(|_| DomainError::internal())?;
            if is_connection_type(&application.type_id)
                && summary.jumpserver_mode.as_deref() != Some("menu")
                && (summary.jumpserver_mode.as_deref() != Some("inventory")
                    || row
                        .try_get::<Option<i64>, _>("granted_asset")
                        .map_err(db)?
                        .is_some())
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
        let row = sqlx::query(
            "SELECT owner_user_id, created_by, type_id, config FROM applications WHERE id = $1",
        )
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
        let type_id: String = row.try_get("type_id").map_err(db)?;
        if type_id == "ssh-tunnel" {
            let config = decode(&row.try_get::<String, _>("config").map_err(db)?)?;
            if interactive_profile(&type_id, &config)?.is_some() {
                return Err(DomainError::capability_denied(
                    "Interactive SSH applications cannot be shared",
                ));
            }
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
        let _writer = self.writer.lock().await;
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
        self.revocations.unshare(share.id);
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
        let _writer = self.writer.lock().await;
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
        if current.type_id != updated.type_id || current.workspace_id != updated.workspace_id {
            return Err(DomainError::validation(
                "Application type and scope cannot change",
            ));
        }
        updated.owner_user_id = current.owner_user_id;
        if current.config.get("permission_template").is_some()
            && updated.config.get("permission_template").is_none()
        {
            return Err(DomainError::conflict(
                "Detach the permission template before editing with an older client",
            ));
        }
        templates::resolve(&mut tx, &updated).await?;
        if let Some(previous) = interactive_profile(&current.type_id, &current.config)? {
            if updated.config.get("interactive_auth").is_none() && updated.config != current.config
            {
                return Err(DomainError::validation(
                    "Explicit SSH interaction policy required when updating this application",
                ));
            }
            let replacement = SshProfile::parse(&updated.config)?;
            previous.validate_update(&replacement)?;
            if previous.is_inventory() {
                jump_assets::check_target_change(&mut tx, &current, &updated, &replacement).await?;
            }
        }
        let before = current.access_policy()?;
        let after = updated.access_policy()?;
        if before.is_some() && after.is_none() {
            return Err(DomainError::conflict(
                "A protected application cannot switch to transparent access",
            ));
        }
        if (before.is_some() || after.is_some())
            && expected_config_version != Some(current.config_version)
        {
            return Err(DomainError::conflict(
                "Refresh the Application access policy before editing",
            ));
        }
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
        if !updated.policy.enabled {
            self.revocations.disable(updated.id);
        } else if configuration_changed
            || (current.policy.enabled && current.policy != updated.policy)
        {
            self.revocations.changed(updated.id);
        }
        Ok(updated)
    }

    pub async fn set_application_policy(
        &self,
        workspace: WorkspaceId,
        id: ConnectorId,
        policy: &ApplicationPolicy,
        audit: Option<&crate::AdminAuthEvent>,
    ) -> Result<(), DomainError> {
        let _writer = self.writer.lock().await;
        let mut tx = self.application_transaction(workspace).await?;
        let mut application = get_application_tx(&mut tx, workspace, id)
            .await?
            .ok_or_else(|| DomainError::not_found("application not found"))?;
        policy.validate_for_type(&application.type_id)?;
        if policy.enabled
            && application.access_policy()?.is_some()
            && (!application
                .connection_state
                .permits_execution(application.config_version)
                || !access_policy_current_tx(&mut tx, &application).await)
        {
            return Err(DomainError::conflict(
                "Check the protected application first",
            ));
        }
        let changed = application.policy.enabled && application.policy != *policy;
        application.policy = policy.clone();
        application.updated_at = time::OffsetDateTime::now_utc();
        update_application_tx(&mut tx, &application).await?;
        if let Some(event) = audit {
            crate::admin_auth::insert_admin_event(&mut tx, event).await?;
        }
        tx.commit().await.map_err(db)?;
        if !policy.enabled {
            self.revocations.disable(id);
        } else if changed {
            self.revocations.changed(id);
        }
        Ok(())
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
        self.publish_checked_state(
            workspace,
            id,
            expected_config_version,
            expected_credentials,
            state,
            None,
        )
        .await
    }

    pub async fn publish_checked_state(
        &self,
        workspace: WorkspaceId,
        id: ConnectorId,
        expected_config_version: u64,
        expected_credentials: Option<&BTreeMap<String, String>>,
        state: ApplicationConnectionState,
        policy_check: Option<(&str, Option<&str>)>,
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
        if let Some(policy) = application.access_policy()? {
            let (check_id, fingerprint) = policy_check
                .ok_or_else(|| DomainError::conflict("An application policy check is required"))?;
            let versions = expected_credentials.ok_or_else(DomainError::internal)?;
            if state.permits_execution(expected_config_version) {
                if policy.empty() || fingerprint.is_none_or(str::is_empty) {
                    return Err(DomainError::conflict(
                        "Verify the selected policy before publishing",
                    ));
                }
                let active:i64=sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM connection_sessions WHERE application_id=$1 AND status='active' AND config_version<>$2)")
                    .bind(id.to_string()).bind(expected_config_version as i64).fetch_one(&mut *tx).await.map_err(db)?;
                if active != 0 {
                    return Err(DomainError::conflict(
                        "Previous connections are closing. Run the check again",
                    ));
                }
            }
            let result = sqlx::query("UPDATE application_policy_versions SET fingerprint=$1,checked_credentials=$2,check_id=NULL
                WHERE application_id=$3 AND revision=$4 AND check_id=$5")
                .bind(fingerprint).bind(encode(versions)?).bind(id.to_string()).bind(expected_config_version as i64)
                .bind(check_id).execute(&mut *tx).await.map_err(db)?;
            if result.rows_affected() != 1 {
                return Err(DomainError::conflict("Application policy check superseded"));
            }
        }
        application.connection_state = state;
        application.updated_at = time::OffsetDateTime::now_utc();
        update_application_tx(&mut tx, &application).await?;
        tx.commit().await.map_err(db)
    }

    /// Delete an application, its bindings, and inline bound credentials.
    /// Reusable workspace credentials are not deleted with it.
    pub async fn delete_application(
        &self,
        workspace: WorkspaceId,
        id: ConnectorId,
        audit: Option<&crate::AdminAuthEvent>,
    ) -> Result<(), DomainError> {
        let _writer = self.writer.lock().await;
        let mut tx = self.application_transaction(workspace).await?;
        get_application_tx(&mut tx, workspace, id)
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
        if let Some(event) = audit {
            crate::admin_auth::insert_admin_event(&mut tx, event).await?;
        }
        tx.commit().await.map_err(db)?;
        self.revocations.removed(id);
        Ok(())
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
        let parsed_kind = crate::store::parse_credential_kind(&kind)?;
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
            // This reference participates in version and revocation checks, but
            // only the login's challenge responder may request a generated code.
            if current.type_id == "ssh-tunnel" && alias == "totp" {
                continue;
            }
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
    if veilway_domain::application::is_connection_type(&application.type_id) {
        let versions = if application.access_policy()?.is_some() {
            Some(credential_versions_tx(tx, workspace, &application.credential_bindings).await?)
        } else {
            None
        };
        crate::operation_audit::published_policy_tx(tx, &application, versions.as_ref()).await?;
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
    // This function is shared by MCP discovery and explicit tunnel admission,
    // including renewals. Menu sessions are exclusively human controlled.
    if let Some(profile) = interactive_profile(&application.type_id, &application.config)? {
        if profile.is_menu()
            || (profile.is_inventory() && !jump_assets::has_grant(tx, application.id).await?)
        {
            sources.clear();
        }
        return Ok(sources);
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
            if veilway_domain::application::is_connection_type(&application.type_id)
                && !access_policy_current_tx(&mut tx, &application).await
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

async fn access_policy_current_tx(tx: &mut Transaction<'_, Any>, app: &Application) -> bool {
    let versions = if app.config.get("access_policy").is_some() {
        let Ok((bindings, _)) = bindings_tx(tx, app.id).await else {
            return false;
        };
        let Ok(versions) = credential_versions_tx(tx, app.workspace_id, &bindings).await else {
            return false;
        };
        Some(versions)
    } else {
        None
    };
    crate::operation_audit::published_policy_tx(tx, app, versions.as_ref())
        .await
        .is_ok()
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
