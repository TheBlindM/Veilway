//! Persistence, 300-second mutual-exclusion lease, and atomic flat-application
//! snapshot merge for generic Resource Sync Sources (`ADR-0033`).

mod folders;
pub use folders::{FolderMapping, SourceFolder};

use std::collections::{BTreeMap, HashMap, HashSet};

use serde_json::json;
use sqlx::{Acquire, Any, Row, Transaction};
use veilway_domain::*;

use crate::{
    AdminAuthEvent, DatabaseStore,
    agent_identity::lock_guard,
    applications::{
        get_application_tx, insert_application_bindings_tx, insert_application_row_tx,
        load_group_tree_tx, update_application_tx,
    },
    capability_quota::lock_workspace,
};

pub const RESOURCE_SYNC_LEASE_DURATION_SECONDS: i64 = 300;

fn db(err: sqlx::Error) -> DomainError {
    tracing::error!(error = %err, "resource sync database error");
    DomainError::internal()
}

fn source_db_error(error: sqlx::Error) -> DomainError {
    if error
        .as_database_error()
        .is_some_and(|database| database.is_unique_violation())
    {
        DomainError::conflict("a resource sync source with this name already exists")
    } else {
        db(error)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResourceSyncSourceRecord {
    pub id: ResourceSyncSourceId,
    pub workspace_id: WorkspaceId,
    pub owner_user_id: Option<UserId>,
    pub created_by: String,
    pub created_by_issuer: Option<String>,
    pub name: String,
    pub provider_kind: String,
    pub api_base_url: String,
    pub allow_insecure_http: bool,
    pub tls_ca_pem: Option<String>,
    pub gateway_host: String,
    pub gateway_port: u16,
    pub gateway_host_key_sha256: String,
    pub ssh_credential_id: CredentialId,
    pub totp_credential_id: Option<CredentialId>,
    pub access_key_credential_id: Option<CredentialId>,
    pub organization_id: Option<String>,
    pub organization_name: Option<String>,
    pub root_group_name: Option<String>,
    pub folder_mappings: Vec<FolderMapping>,
    pub default_enabled: bool,
    pub schedule_enabled: bool,
    pub schedule_interval_minutes: Option<u32>,
    pub synced_application_count: u64,
    pub unavailable_application_count: u64,
    pub last_synced_at: Option<i64>,
    pub next_run_at: Option<i64>,
    pub lease_token: Option<String>,
    pub lease_expires_at: Option<i64>,
    pub last_error_code: Option<String>,
    pub last_error_message: Option<String>,
    pub created_at: i64,
    pub updated_at: i64,
}

impl ResourceSyncSourceRecord {
    pub fn sync_in_progress(&self, now_epoch: i64) -> bool {
        self.lease_token.is_some() && self.lease_expires_at.is_some_and(|exp| exp > now_epoch)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ApplicationSyncMetadata {
    pub sync_source_id: String,
    pub sync_source_name: String,
    pub sync_provider_kind: String,
    pub upstream_unavailable: bool,
    pub out_of_scope: bool,
}

#[derive(Debug, Clone)]
pub struct NewResourceSyncSource {
    pub id: ResourceSyncSourceId,
    pub workspace_id: WorkspaceId,
    pub owner_user_id: Option<UserId>,
    pub created_by: String,
    pub name: String,
    pub provider_kind: String,
    pub api_base_url: String,
    pub allow_insecure_http: bool,
    pub tls_ca_pem: Option<String>,
    pub gateway_host: String,
    pub gateway_port: u16,
    pub gateway_host_key_sha256: String,
    pub ssh_credential_id: CredentialId,
    pub totp_credential_id: Option<CredentialId>,
    pub access_key_credential_id: Option<CredentialId>,
    pub organization_id: Option<String>,
    pub organization_name: Option<String>,
    pub root_group_name: Option<String>,
    pub default_enabled: bool,
    pub schedule_enabled: bool,
    pub schedule_interval_minutes: Option<u32>,
    pub now_epoch: i64,
}

#[derive(Debug, Clone, Default)]
pub struct ResourceSyncSourcePatch {
    pub name: Option<String>,
    pub api_base_url: Option<String>,
    pub allow_insecure_http: Option<bool>,
    pub tls_ca_pem: Option<Option<String>>,
    pub gateway_host: Option<String>,
    pub gateway_port: Option<u16>,
    pub gateway_host_key_sha256: Option<String>,
    pub ssh_credential_id: Option<CredentialId>,
    pub totp_credential_id: Option<Option<CredentialId>>,
    pub access_key_credential_id: Option<Option<CredentialId>>,
    pub organization_id: Option<Option<String>>,
    pub organization_name: Option<Option<String>>,
    pub root_group_name: Option<Option<String>>,
    pub default_enabled: Option<bool>,
    pub schedule_enabled: Option<bool>,
    pub schedule_interval_minutes: Option<Option<u32>>,
    pub now_epoch: i64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DeleteResourceSyncMode {
    Detach,
    DeleteApplications,
}

#[derive(Debug, Clone)]
pub struct SyncedApplicationCandidate {
    pub external_id: String,
    pub display_name: String,
    pub target_host: Option<String>,
    pub target_port: Option<u16>,
    pub ssh_user: String,
    pub primary_folder_segments: Vec<String>,
    pub node_ids: Vec<String>,
    pub extra_paths: Vec<String>,
    pub description: Option<String>,
    pub metadata: serde_json::Value,
}

pub struct CommitResourceSyncInput<'a> {
    pub workspace_id: WorkspaceId,
    pub source_id: ResourceSyncSourceId,
    pub lease_token: &'a str,
    pub organization_id: Option<String>,
    pub organization_name: Option<String>,
    pub save_organization: bool,
    pub candidates: &'a [SyncedApplicationCandidate],
    pub folders: &'a [SourceFolder],
    pub folder_mappings: Option<&'a [FolderMapping]>,
    pub preview: bool,
    pub skipped_count: usize,
    pub now_epoch: i64,
    pub audit: Option<&'a AdminAuthEvent>,
}

#[derive(Debug, Clone)]
pub struct CommittedResourceSync {
    pub source: ResourceSyncSourceRecord,
    pub matched_count: usize,
    pub guarded_count: usize,
    pub moved_count: usize,
    pub manual_override_count: usize,
    pub out_of_scope_count: usize,
    pub created_count: usize,
    pub updated_count: usize,
    pub unchanged_count: usize,
    pub restored_count: usize,
    pub deactivated_count: usize,
    pub groups_created_count: usize,
    pub skipped_count: usize,
    pub synced_at: i64,
}

const SOURCE_SELECT_COLUMNS: &str = "
    s.id,
    s.workspace_id,
    s.owner_user_id,
    s.created_by,
    s.name,
    s.provider_kind,
    s.api_base_url,
    s.allow_insecure_http,
    s.tls_ca_pem,
    s.gateway_host,
    s.gateway_port,
    s.gateway_host_key_sha256,
    s.ssh_credential_id,
    s.totp_credential_id,
    s.access_key_credential_id,
    s.organization_id,
    s.organization_name,
    s.root_group_name,
    s.default_enabled,
    s.schedule_enabled,
    s.schedule_interval_minutes,
    (SELECT COUNT(*) FROM application_sync_bindings b WHERE b.source_id = s.id) AS synced_count,
    (SELECT COUNT(*) FROM application_sync_bindings b WHERE b.source_id = s.id AND b.upstream_unavailable = 1) AS unavailable_count,
    s.last_synced_at,
    s.next_run_at,
    s.lease_token,
    s.lease_expires_at,
    s.last_error_code,
    s.last_error_message,
    s.created_at,
    s.updated_at,
    (SELECT json_group_array(json_object('source_node_id', m.source_node_id,
                                         'destination_group_id', m.destination_group_id))
     FROM resource_sync_folder_mappings m WHERE m.source_id = s.id),
    s.created_by_issuer
";

fn row_to_source(row: &sqlx::any::AnyRow) -> Result<ResourceSyncSourceRecord, DomainError> {
    let parse_opt_cred = |idx: usize| -> Result<Option<CredentialId>, DomainError> {
        row.try_get::<Option<String>, _>(idx)
            .map_err(db)?
            .map(|raw| raw.parse().map_err(|_| DomainError::internal()))
            .transpose()
    };
    let port_raw: i64 = row.try_get(10).map_err(db)?;
    let interval_raw: Option<i64> = row.try_get(20).map_err(db)?;
    let synced_raw: i64 = row.try_get(21).map_err(db)?;
    let unavailable_raw: i64 = row.try_get(22).map_err(db)?;
    Ok(ResourceSyncSourceRecord {
        id: row
            .try_get::<String, _>(0)
            .map_err(db)?
            .parse()
            .map_err(|_| DomainError::internal())?,
        workspace_id: row
            .try_get::<String, _>(1)
            .map_err(db)?
            .parse()
            .map_err(|_| DomainError::internal())?,
        owner_user_id: row
            .try_get::<Option<String>, _>(2)
            .map_err(db)?
            .map(|raw| raw.parse().map_err(|_| DomainError::internal()))
            .transpose()?,
        created_by: row.try_get(3).map_err(db)?,
        created_by_issuer: row.try_get(32).map_err(db)?,
        name: row.try_get(4).map_err(db)?,
        provider_kind: row.try_get(5).map_err(db)?,
        api_base_url: row.try_get(6).map_err(db)?,
        allow_insecure_http: row.try_get::<i64, _>(7).map_err(db)? != 0,
        tls_ca_pem: row.try_get(8).map_err(db)?,
        gateway_host: row.try_get(9).map_err(db)?,
        gateway_port: u16::try_from(port_raw).map_err(|_| DomainError::internal())?,
        gateway_host_key_sha256: row.try_get(11).map_err(db)?,
        ssh_credential_id: row
            .try_get::<String, _>(12)
            .map_err(db)?
            .parse()
            .map_err(|_| DomainError::internal())?,
        totp_credential_id: parse_opt_cred(13)?,
        access_key_credential_id: parse_opt_cred(14)?,
        organization_id: row.try_get(15).map_err(db)?,
        organization_name: row.try_get(16).map_err(db)?,
        root_group_name: row.try_get(17).map_err(db)?,
        default_enabled: row.try_get::<i64, _>(18).map_err(db)? != 0,
        schedule_enabled: row.try_get::<i64, _>(19).map_err(db)? != 0,
        schedule_interval_minutes: interval_raw
            .map(|v| u32::try_from(v).map_err(|_| DomainError::internal()))
            .transpose()?,
        synced_application_count: u64::try_from(synced_raw).unwrap_or(0),
        unavailable_application_count: u64::try_from(unavailable_raw).unwrap_or(0),
        last_synced_at: row.try_get(23).map_err(db)?,
        next_run_at: row.try_get(24).map_err(db)?,
        lease_token: row.try_get(25).map_err(db)?,
        lease_expires_at: row.try_get(26).map_err(db)?,
        last_error_code: row.try_get(27).map_err(db)?,
        last_error_message: row.try_get(28).map_err(db)?,
        created_at: row.try_get(29).map_err(db)?,
        updated_at: row.try_get(30).map_err(db)?,
        folder_mappings: serde_json::from_str(&row.try_get::<String, _>(31).map_err(db)?)
            .map_err(|_| DomainError::internal())?,
    })
}

async fn get_source_tx(
    tx: &mut Transaction<'_, Any>,
    workspace_id: WorkspaceId,
    id: ResourceSyncSourceId,
) -> Result<Option<ResourceSyncSourceRecord>, DomainError> {
    let query = format!(
        "SELECT {SOURCE_SELECT_COLUMNS}
         FROM resource_sync_sources s
         WHERE s.workspace_id = $1 AND s.id = $2"
    );
    let row = sqlx::query(&query)
        .bind(workspace_id.to_string())
        .bind(id.to_string())
        .fetch_optional(&mut **tx)
        .await
        .map_err(db)?;
    row.as_ref().map(row_to_source).transpose()
}

/// Validate that a reusable workspace credential exists, is not an inline
/// application credential, matches one of `accepted_kinds`, and optionally is enabled.
async fn verify_sync_credential_tx(
    tx: &mut Transaction<'_, Any>,
    workspace_id: WorkspaceId,
    credential_id: CredentialId,
    accepted_kinds: &[CredentialKind],
    require_enabled: bool,
    role_label: &str,
) -> Result<CredentialKind, DomainError> {
    let row = sqlx::query(
        "SELECT kind, enabled, bound_application_id
         FROM credentials
         WHERE workspace_id = $1 AND id = $2",
    )
    .bind(workspace_id.to_string())
    .bind(credential_id.to_string())
    .fetch_optional(&mut **tx)
    .await
    .map_err(db)?
    .ok_or_else(|| {
        DomainError::validation(format!(
            "{role_label} credential must exist in this workspace"
        ))
    })?;

    let bound_app: Option<String> = row.try_get(2).map_err(db)?;
    if bound_app.is_some() {
        return Err(DomainError::validation(format!(
            "{role_label} credential must be a reusable workspace credential"
        )));
    }
    let kind_str: String = row.try_get(0).map_err(db)?;
    let kind: CredentialKind = kind_str
        .parse()
        .map_err(|_| DomainError::validation("unsupported credential kind"))?;
    if !accepted_kinds.contains(&kind) {
        return Err(DomainError::validation(format!(
            "{role_label} credential kind '{kind}' is not accepted"
        )));
    }
    let enabled = row.try_get::<i64, _>(1).map_err(db)? != 0;
    if require_enabled && !enabled {
        return Err(DomainError::credential_disabled());
    }
    Ok(kind)
}

fn ssh_auth_for_credential_kind(kind: CredentialKind) -> Result<SshAuthentication, DomainError> {
    match kind {
        CredentialKind::Password => Ok(SshAuthentication::Password),
        CredentialKind::Keypair => Ok(SshAuthentication::PrivateKey),
        CredentialKind::Certificate | CredentialKind::SshCa => Ok(SshAuthentication::Certificate),
        _ => Err(DomainError::validation(
            "SSH login credential must be password, keypair, certificate, or ssh_ca",
        )),
    }
}

fn validate_schedule_config(
    schedule_enabled: bool,
    interval: Option<u32>,
    access_key_id: Option<CredentialId>,
) -> Result<(), DomainError> {
    if let Some(minutes) = interval
        && !(5..=1440).contains(&minutes)
    {
        return Err(DomainError::validation(
            "schedule_interval_minutes must be between 5 and 1440",
        ));
    }
    if schedule_enabled {
        if access_key_id.is_none() {
            return Err(DomainError::validation(
                "scheduled resource sync requires a bound access_key credential",
            ));
        }
        if interval.is_none() {
            return Err(DomainError::validation(
                "scheduled resource sync requires schedule_interval_minutes between 5 and 1440",
            ));
        }
    }
    Ok(())
}

fn disambiguate_app_name(base: &str, external_id: &str, used_names: &HashSet<String>) -> String {
    let cleaned: String = base
        .trim()
        .chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .take(APPLICATION_NAME_MAX)
        .collect();
    let cleaned = cleaned.trim();
    let base_name = if cleaned.is_empty() {
        "synced-ssh"
    } else {
        cleaned
    };

    if !used_names.contains(base_name) {
        return base_name.to_owned();
    }

    let short_ext: String = external_id
        .split(':')
        .next()
        .unwrap_or(external_id)
        .chars()
        .filter(|c| !c.is_control())
        .take(8)
        .collect();
    let short_ext = if short_ext.is_empty() {
        "sync"
    } else {
        short_ext.as_str()
    };

    let first_suffix = format!(" [{short_ext}]");
    let prefix_limit = APPLICATION_NAME_MAX.saturating_sub(first_suffix.chars().count());
    let prefix: String = base_name.chars().take(prefix_limit).collect();
    let candidate = format!("{}{first_suffix}", prefix.trim_end());
    if !used_names.contains(&candidate) {
        return candidate;
    }

    for index in 2usize..=100_000 {
        let suffix = format!(" [{short_ext}-{index}]");
        let max_prefix = APPLICATION_NAME_MAX.saturating_sub(suffix.chars().count());
        let p: String = base_name.chars().take(max_prefix).collect();
        let next = format!("{}{suffix}", p.trim_end());
        if !used_names.contains(&next) {
            return next;
        }
    }
    format!("synced-{}", uuid::Uuid::now_v7())
}

async fn ensure_folder_path_tx(
    tx: &mut Transaction<'_, Any>,
    workspace_id: WorkspaceId,
    segments: &[String],
    folder_cache: &mut HashMap<(Option<ApplicationGroupId>, String), ApplicationGroupId>,
    now_rfc3339: &str,
) -> Result<Option<ApplicationGroupId>, DomainError> {
    if segments.is_empty() {
        return Ok(None);
    }
    if segments.len() > APPLICATION_GROUP_MAX_DEPTH as usize {
        return Err(DomainError::validation(
            "synced folder hierarchy exceeds maximum 8-level depth",
        ));
    }
    let mut parent: Option<ApplicationGroupId> = None;
    for raw_seg in segments {
        let sanitized = raw_seg.replace('/', "·");
        let name = validate_application_group_name(&sanitized)?;
        let key = (parent, name.clone());
        let gid = if let Some(&existing) = folder_cache.get(&key) {
            existing
        } else {
            let new_id = ApplicationGroupId::new();
            sqlx::query(
                "INSERT INTO application_groups (id, workspace_id, parent_id, name, created_at, updated_at)
                 VALUES ($1, $2, $3, $4, $5, $6)",
            )
            .bind(new_id.to_string())
            .bind(workspace_id.to_string())
            .bind(parent.map(|p| p.to_string()))
            .bind(&name)
            .bind(now_rfc3339)
            .bind(now_rfc3339)
            .execute(&mut **tx)
            .await
            .map_err(db)?;
            folder_cache.insert(key, new_id);
            new_id
        };
        parent = Some(gid);
    }
    Ok(parent)
}

struct PendingSync {
    result: CommittedResourceSync,
    disabled_revocations: Vec<ConnectorId>,
    changed_active_revocations: HashSet<ConnectorId>,
}

struct ExistingBinding {
    application_id: ConnectorId,
    upstream_unavailable: bool,
    out_of_scope: bool,
    group_manual_override: bool,
    extra_paths_json: String,
}

async fn deactivate_missing_tx(
    tx: &mut Transaction<'_, Any>,
    input: &CommitResourceSyncInput<'_>,
    existing_bindings: &HashMap<String, ExistingBinding>,
    seen_external_ids: &HashSet<String>,
    excluded: &HashSet<String>,
) -> Result<(usize, usize, Vec<ConnectorId>), DomainError> {
    let mut deactivated_count = 0;
    let mut out_of_scope_count = 0;
    let mut disabled_revocations = Vec::new();
    // Handle vanished bound applications absent from this complete snapshot.
    for (ext_id, existing) in existing_bindings {
        // All accounts were observed before applying mappings. A change of
        // scope disables the target without claiming that upstream revoked it.
        let out_of_scope = excluded.contains(ext_id);
        if seen_external_ids.contains(ext_id) && !out_of_scope {
            continue;
        }
        let Some(mut app) =
            get_application_tx(tx, input.workspace_id, existing.application_id).await?
        else {
            continue;
        };
        let was_enabled = app.policy.enabled;
        if existing.out_of_scope != out_of_scope
            || existing.upstream_unavailable == out_of_scope
            || was_enabled
        {
            if was_enabled {
                app.policy.enabled = false;
                app.updated_at = time::OffsetDateTime::from_unix_timestamp(input.now_epoch)
                    .map_err(|_| DomainError::internal())?;
                update_application_tx(tx, &app).await?;
                disabled_revocations.push(app.id);
            }
            sqlx::query(
                "UPDATE application_sync_bindings
                     SET upstream_unavailable = $3,
                         out_of_scope = $4,
                         updated_at = $2
                     WHERE application_id = $1",
            )
            .bind(app.id.to_string())
            .bind(input.now_epoch)
            .bind(i64::from(!out_of_scope))
            .bind(i64::from(out_of_scope))
            .execute(&mut **tx)
            .await
            .map_err(db)?;
            if out_of_scope {
                out_of_scope_count += 1;
            } else {
                deactivated_count += 1;
            }
        }
    }

    Ok((deactivated_count, out_of_scope_count, disabled_revocations))
}

impl DatabaseStore {
    pub async fn get_application_sync_metadata(
        &self,
        workspace_id: WorkspaceId,
        application_id: ConnectorId,
    ) -> Result<Option<ApplicationSyncMetadata>, DomainError> {
        let row = sqlx::query(
            "SELECT sb.source_id, rss.name, rss.provider_kind, sb.upstream_unavailable, sb.out_of_scope
             FROM application_sync_bindings sb
             JOIN resource_sync_sources rss
               ON rss.id = sb.source_id AND rss.workspace_id = $1
             JOIN applications a
               ON a.id = sb.application_id AND a.workspace_id = $1
             WHERE sb.application_id = $2",
        )
        .bind(workspace_id.to_string())
        .bind(application_id.to_string())
        .fetch_optional(&self.pool)
        .await
        .map_err(db)?;
        let Some(row) = row else {
            return Ok(None);
        };
        Ok(Some(ApplicationSyncMetadata {
            sync_source_id: row.try_get(0).map_err(db)?,
            sync_source_name: row.try_get(1).map_err(db)?,
            sync_provider_kind: row.try_get(2).map_err(db)?,
            upstream_unavailable: row.try_get::<i64, _>(3).map_err(db)? != 0,
            out_of_scope: row.try_get::<i64, _>(4).map_err(db)? != 0,
        }))
    }

    pub async fn list_resource_sync_sources(
        &self,
        workspace_id: WorkspaceId,
    ) -> Result<Vec<ResourceSyncSourceRecord>, DomainError> {
        let query = format!(
            "SELECT {SOURCE_SELECT_COLUMNS}
             FROM resource_sync_sources s
             WHERE s.workspace_id = $1
             ORDER BY s.created_at ASC, s.name ASC, s.id ASC"
        );
        let rows = sqlx::query(&query)
            .bind(workspace_id.to_string())
            .fetch_all(&self.pool)
            .await
            .map_err(db)?;
        rows.iter().map(row_to_source).collect()
    }

    pub async fn get_resource_sync_source(
        &self,
        workspace_id: WorkspaceId,
        id: ResourceSyncSourceId,
    ) -> Result<Option<ResourceSyncSourceRecord>, DomainError> {
        let query = format!(
            "SELECT {SOURCE_SELECT_COLUMNS}
             FROM resource_sync_sources s
             WHERE s.workspace_id = $1 AND s.id = $2"
        );
        let row = sqlx::query(&query)
            .bind(workspace_id.to_string())
            .bind(id.to_string())
            .fetch_optional(&self.pool)
            .await
            .map_err(db)?;
        row.as_ref().map(row_to_source).transpose()
    }

    pub async fn create_resource_sync_source(
        &self,
        input: &NewResourceSyncSource,
        audit: Option<&AdminAuthEvent>,
    ) -> Result<ResourceSyncSourceRecord, DomainError> {
        validate_schedule_config(
            input.schedule_enabled,
            input.schedule_interval_minutes,
            input.access_key_credential_id,
        )?;
        let _writer = self.writer.lock().await;
        let mut tx = self.application_transaction(input.workspace_id).await?;

        verify_sync_credential_tx(
            &mut tx,
            input.workspace_id,
            input.ssh_credential_id,
            &[
                CredentialKind::Password,
                CredentialKind::Keypair,
                CredentialKind::Certificate,
                CredentialKind::SshCa,
            ],
            true,
            "SSH",
        )
        .await?;
        if let Some(totp_id) = input.totp_credential_id {
            verify_sync_credential_tx(
                &mut tx,
                input.workspace_id,
                totp_id,
                &[CredentialKind::Totp],
                true,
                "TOTP",
            )
            .await?;
        }
        if let Some(ak_id) = input.access_key_credential_id {
            verify_sync_credential_tx(
                &mut tx,
                input.workspace_id,
                ak_id,
                &[CredentialKind::AccessKey],
                input.schedule_enabled,
                "Access key",
            )
            .await?;
        }

        let next_run_at = if input.schedule_enabled {
            input
                .schedule_interval_minutes
                .map(|m| input.now_epoch + i64::from(m) * 60)
        } else {
            None
        };

        sqlx::query(
            "INSERT INTO resource_sync_sources (
                id, workspace_id, owner_user_id, created_by, created_by_issuer, name, provider_kind,
                api_base_url, allow_insecure_http, tls_ca_pem,
                gateway_host, gateway_port, gateway_host_key_sha256,
                ssh_credential_id, totp_credential_id, access_key_credential_id,
                organization_id, organization_name, root_group_name,
                default_enabled, schedule_enabled, schedule_interval_minutes,
                next_run_at, created_at, updated_at
             ) VALUES (
                $1, $2, $3, $4, $5, $6, $7,
                $8, $9, $10,
                $11, $12, $13,
                $14, $15, $16,
                $17, $18, $19,
                $20, $21, $22,
                $23, $24, $25
             )",
        )
        .bind(input.id.to_string())
        .bind(input.workspace_id.to_string())
        .bind(input.owner_user_id.map(|u| u.to_string()))
        .bind(&input.created_by)
        .bind(audit.and_then(|e| e.issuer.as_deref()))
        .bind(&input.name)
        .bind(&input.provider_kind)
        .bind(&input.api_base_url)
        .bind(i64::from(input.allow_insecure_http))
        .bind(&input.tls_ca_pem)
        .bind(&input.gateway_host)
        .bind(i64::from(input.gateway_port))
        .bind(&input.gateway_host_key_sha256)
        .bind(input.ssh_credential_id.to_string())
        .bind(input.totp_credential_id.map(|c| c.to_string()))
        .bind(input.access_key_credential_id.map(|c| c.to_string()))
        .bind(&input.organization_id)
        .bind(&input.organization_name)
        .bind(&input.root_group_name)
        .bind(i64::from(input.default_enabled))
        .bind(i64::from(input.schedule_enabled))
        .bind(input.schedule_interval_minutes.map(i64::from))
        .bind(next_run_at)
        .bind(input.now_epoch)
        .bind(input.now_epoch)
        .execute(&mut *tx)
        .await
        .map_err(source_db_error)?;

        if let Some(event) = audit {
            crate::admin_auth::insert_admin_event(&mut tx, event).await?;
        }
        let created = get_source_tx(&mut tx, input.workspace_id, input.id)
            .await?
            .ok_or_else(DomainError::internal)?;
        tx.commit().await.map_err(db)?;
        Ok(created)
    }

    pub async fn update_resource_sync_source(
        &self,
        workspace_id: WorkspaceId,
        id: ResourceSyncSourceId,
        patch: &ResourceSyncSourcePatch,
        audit: Option<&AdminAuthEvent>,
    ) -> Result<ResourceSyncSourceRecord, DomainError> {
        let _writer = self.writer.lock().await;
        let mut tx = self.application_transaction(workspace_id).await?;
        let current = get_source_tx(&mut tx, workspace_id, id)
            .await?
            .ok_or_else(|| DomainError::not_found("resource sync source not found"))?;

        let name = patch.name.clone().unwrap_or_else(|| current.name.clone());
        let api_base_url = patch
            .api_base_url
            .clone()
            .unwrap_or_else(|| current.api_base_url.clone());
        let allow_insecure_http = patch
            .allow_insecure_http
            .unwrap_or(current.allow_insecure_http);
        let tls_ca_pem = match &patch.tls_ca_pem {
            Some(v) => v.clone(),
            None => current.tls_ca_pem.clone(),
        };
        let gateway_host = patch
            .gateway_host
            .clone()
            .unwrap_or_else(|| current.gateway_host.clone());
        let gateway_port = patch.gateway_port.unwrap_or(current.gateway_port);
        let gateway_host_key_sha256 = patch
            .gateway_host_key_sha256
            .clone()
            .unwrap_or_else(|| current.gateway_host_key_sha256.clone());
        let ssh_credential_id = patch.ssh_credential_id.unwrap_or(current.ssh_credential_id);
        let totp_credential_id = match patch.totp_credential_id {
            Some(v) => v,
            None => current.totp_credential_id,
        };
        let access_key_credential_id = match patch.access_key_credential_id {
            Some(v) => v,
            None => current.access_key_credential_id,
        };
        let organization_id = match &patch.organization_id {
            Some(v) => v.clone(),
            None => current.organization_id.clone(),
        };
        let organization_name = match &patch.organization_name {
            Some(v) => v.clone(),
            None => current.organization_name.clone(),
        };
        let root_group_name = match &patch.root_group_name {
            Some(v) => v.clone(),
            None => current.root_group_name.clone(),
        };
        let default_enabled = patch.default_enabled.unwrap_or(current.default_enabled);
        let schedule_interval_minutes = match patch.schedule_interval_minutes {
            Some(v) => v,
            None => current.schedule_interval_minutes,
        };

        if current.sync_in_progress(patch.now_epoch) {
            return Err(DomainError::conflict(
                "Cannot edit a sync source during synchronization",
            ));
        }
        if !current.folder_mappings.is_empty()
            && (organization_id != current.organization_id || api_base_url != current.api_base_url)
        {
            return Err(DomainError::conflict(
                "Clear folder mappings before changing the upstream site or organization",
            ));
        }

        if api_base_url != current.api_base_url {
            // After a return to full sync, another installation may reuse
            // upstream organization and node IDs. Leave the local folders intact.
            sqlx::query("DELETE FROM resource_sync_folders WHERE source_id = $1")
                .bind(id.to_string())
                .execute(&mut *tx)
                .await
                .map_err(db)?;
        }

        let connection_config_changed = api_base_url != current.api_base_url
            || allow_insecure_http != current.allow_insecure_http
            || tls_ca_pem != current.tls_ca_pem
            || gateway_host != current.gateway_host
            || gateway_port != current.gateway_port
            || gateway_host_key_sha256 != current.gateway_host_key_sha256
            || ssh_credential_id != current.ssh_credential_id
            || totp_credential_id != current.totp_credential_id
            || access_key_credential_id != current.access_key_credential_id
            || organization_id != current.organization_id;

        let (schedule_enabled, next_run_at, last_error_code, last_error_message) = if current
            .schedule_enabled
            && connection_config_changed
            && patch.schedule_enabled != Some(false)
        {
            if let Some(minutes) = schedule_interval_minutes
                && !(5..=1440).contains(&minutes)
            {
                return Err(DomainError::validation(
                    "schedule_interval_minutes must be between 5 and 1440",
                ));
            }
            (
                false,
                None,
                Some("config_changed".to_string()),
                Some("Scheduled sync paused because sync source configuration changed".to_string()),
            )
        } else {
            let desired_schedule = patch.schedule_enabled.unwrap_or(current.schedule_enabled);
            validate_schedule_config(
                desired_schedule,
                schedule_interval_minutes,
                access_key_credential_id,
            )?;
            if desired_schedule {
                let interval = schedule_interval_minutes.expect("validated interval");
                let next = if !current.schedule_enabled
                    || current.schedule_interval_minutes != schedule_interval_minutes
                    || current.next_run_at.is_none()
                {
                    Some(patch.now_epoch + i64::from(interval) * 60)
                } else {
                    current.next_run_at
                };
                let (err_code, err_msg) = if !current.schedule_enabled {
                    (None, None)
                } else {
                    (
                        current.last_error_code.clone(),
                        current.last_error_message.clone(),
                    )
                };
                (true, next, err_code, err_msg)
            } else {
                let (err_code, err_msg) = if patch.schedule_enabled == Some(false) {
                    (None, None)
                } else {
                    (
                        current.last_error_code.clone(),
                        current.last_error_message.clone(),
                    )
                };
                (false, None, err_code, err_msg)
            }
        };

        verify_sync_credential_tx(
            &mut tx,
            workspace_id,
            ssh_credential_id,
            &[
                CredentialKind::Password,
                CredentialKind::Keypair,
                CredentialKind::Certificate,
                CredentialKind::SshCa,
            ],
            ssh_credential_id != current.ssh_credential_id || schedule_enabled,
            "SSH",
        )
        .await?;
        if let Some(totp_id) = totp_credential_id {
            verify_sync_credential_tx(
                &mut tx,
                workspace_id,
                totp_id,
                &[CredentialKind::Totp],
                Some(totp_id) != current.totp_credential_id || schedule_enabled,
                "TOTP",
            )
            .await?;
        }
        if let Some(ak_id) = access_key_credential_id {
            verify_sync_credential_tx(
                &mut tx,
                workspace_id,
                ak_id,
                &[CredentialKind::AccessKey],
                schedule_enabled,
                "Access key",
            )
            .await?;
        }

        sqlx::query(
            "UPDATE resource_sync_sources
             SET name = $3,
                 api_base_url = $4,
                 allow_insecure_http = $5,
                 tls_ca_pem = $6,
                 gateway_host = $7,
                 gateway_port = $8,
                 gateway_host_key_sha256 = $9,
                 ssh_credential_id = $10,
                 totp_credential_id = $11,
                 access_key_credential_id = $12,
                 organization_id = $13,
                 organization_name = $14,
                 root_group_name = $15,
                 default_enabled = $16,
                 schedule_enabled = $17,
                 schedule_interval_minutes = $18,
                 next_run_at = $19,
                 last_error_code = $20,
                 last_error_message = $21,
                 updated_at = $22
             WHERE workspace_id = $1 AND id = $2",
        )
        .bind(workspace_id.to_string())
        .bind(id.to_string())
        .bind(&name)
        .bind(&api_base_url)
        .bind(i64::from(allow_insecure_http))
        .bind(&tls_ca_pem)
        .bind(&gateway_host)
        .bind(i64::from(gateway_port))
        .bind(&gateway_host_key_sha256)
        .bind(ssh_credential_id.to_string())
        .bind(totp_credential_id.map(|c| c.to_string()))
        .bind(access_key_credential_id.map(|c| c.to_string()))
        .bind(&organization_id)
        .bind(&organization_name)
        .bind(&root_group_name)
        .bind(i64::from(default_enabled))
        .bind(i64::from(schedule_enabled))
        .bind(schedule_interval_minutes.map(i64::from))
        .bind(next_run_at)
        .bind(&last_error_code)
        .bind(&last_error_message)
        .bind(patch.now_epoch)
        .execute(&mut *tx)
        .await
        .map_err(source_db_error)?;

        if let Some(event) = audit {
            crate::admin_auth::insert_admin_event(&mut tx, event).await?;
        }
        let updated = get_source_tx(&mut tx, workspace_id, id)
            .await?
            .ok_or_else(DomainError::internal)?;
        tx.commit().await.map_err(db)?;
        Ok(updated)
    }

    pub async fn delete_resource_sync_source(
        &self,
        workspace_id: WorkspaceId,
        id: ResourceSyncSourceId,
        mode: DeleteResourceSyncMode,
        audit: Option<&AdminAuthEvent>,
    ) -> Result<(), DomainError> {
        let _writer = self.writer.lock().await;
        let mut tx = self.application_transaction(workspace_id).await?;
        get_source_tx(&mut tx, workspace_id, id)
            .await?
            .ok_or_else(|| DomainError::not_found("resource sync source not found"))?;

        let mut deleted_apps: Vec<ConnectorId> = Vec::new();
        if mode == DeleteResourceSyncMode::DeleteApplications {
            let app_id_rows: Vec<String> = sqlx::query_scalar(
                "SELECT application_id FROM application_sync_bindings WHERE source_id = $1",
            )
            .bind(id.to_string())
            .fetch_all(&mut *tx)
            .await
            .map_err(db)?;

            for raw_app_id in app_id_rows {
                let app_id: ConnectorId =
                    raw_app_id.parse().map_err(|_| DomainError::internal())?;
                sqlx::query(
                    "DELETE FROM application_group_members WHERE workspace_id = $1 AND application_id = $2",
                )
                .bind(workspace_id.to_string())
                .bind(&raw_app_id)
                .execute(&mut *tx)
                .await
                .map_err(db)?;
                sqlx::query(
                    "DELETE FROM workspace_resource_creators WHERE workspace_id = $1 AND resource_id = $2",
                )
                .bind(workspace_id.to_string())
                .bind(&raw_app_id)
                .execute(&mut *tx)
                .await
                .map_err(db)?;
                sqlx::query("DELETE FROM applications WHERE workspace_id = $1 AND id = $2")
                    .bind(workspace_id.to_string())
                    .bind(&raw_app_id)
                    .execute(&mut *tx)
                    .await
                    .map_err(db)?;
                sqlx::query(
                    "DELETE FROM credentials WHERE workspace_id = $1 AND bound_application_id = $2",
                )
                .bind(workspace_id.to_string())
                .bind(&raw_app_id)
                .execute(&mut *tx)
                .await
                .map_err(db)?;
                deleted_apps.push(app_id);
            }
        }

        sqlx::query("DELETE FROM resource_sync_sources WHERE workspace_id = $1 AND id = $2")
            .bind(workspace_id.to_string())
            .bind(id.to_string())
            .execute(&mut *tx)
            .await
            .map_err(db)?;

        if let Some(event) = audit {
            crate::admin_auth::insert_admin_event(&mut tx, event).await?;
        }
        tx.commit().await.map_err(db)?;
        for app_id in deleted_apps {
            self.revocations.removed(app_id);
        }
        drop(_writer);
        Ok(())
    }

    pub async fn list_due_resource_sync_sources(
        &self,
        now_epoch: i64,
        limit: u32,
    ) -> Result<Vec<(WorkspaceId, ResourceSyncSourceId)>, DomainError> {
        let rows = sqlx::query(
            "SELECT workspace_id, id
             FROM resource_sync_sources
             WHERE schedule_enabled = 1
               AND (next_run_at IS NULL OR next_run_at <= $1)
               AND (lease_token IS NULL OR lease_expires_at IS NULL OR lease_expires_at <= $1)
             ORDER BY COALESCE(next_run_at, 0) ASC, id ASC
             LIMIT $2",
        )
        .bind(now_epoch)
        .bind(i64::from(limit))
        .fetch_all(&self.pool)
        .await
        .map_err(db)?;

        let mut out = Vec::with_capacity(rows.len());
        for row in rows {
            let ws_id: WorkspaceId = row
                .try_get::<String, _>(0)
                .map_err(db)?
                .parse()
                .map_err(|_| DomainError::internal())?;
            let src_id: ResourceSyncSourceId = row
                .try_get::<String, _>(1)
                .map_err(db)?
                .parse()
                .map_err(|_| DomainError::internal())?;
            out.push((ws_id, src_id));
        }
        Ok(out)
    }

    /// Claim the 300-second mutual-exclusion execution lease on a sync source.
    pub async fn acquire_resource_sync_lease(
        &self,
        workspace_id: WorkspaceId,
        id: ResourceSyncSourceId,
        now_epoch: i64,
        lease_duration_seconds: i64,
    ) -> Result<(ResourceSyncSourceRecord, String), DomainError> {
        let _writer = self.writer.lock().await;
        let mut tx = self.pool.begin().await.map_err(db)?;
        lock_guard(&mut tx).await?;
        if !lock_workspace(&mut tx, workspace_id).await? {
            return Err(DomainError::not_found("workspace not found"));
        }

        let current = get_source_tx(&mut tx, workspace_id, id)
            .await?
            .ok_or_else(|| DomainError::not_found("resource sync source not found"))?;
        if current.sync_in_progress(now_epoch) {
            return Err(DomainError::conflict(
                "A sync is already in progress for this resource sync source",
            ));
        }

        let token = uuid::Uuid::now_v7().to_string();
        let expires_at = now_epoch + lease_duration_seconds;
        let res = sqlx::query(
            "UPDATE resource_sync_sources
             SET lease_token = $3,
                 lease_expires_at = $4
             WHERE workspace_id = $1
               AND id = $2
               AND (lease_token IS NULL OR lease_expires_at IS NULL OR lease_expires_at <= $5)",
        )
        .bind(workspace_id.to_string())
        .bind(id.to_string())
        .bind(&token)
        .bind(expires_at)
        .bind(now_epoch)
        .execute(&mut *tx)
        .await
        .map_err(db)?;

        if res.rows_affected() == 0 {
            return Err(DomainError::conflict(
                "A sync is already in progress for this resource sync source",
            ));
        }

        let updated = get_source_tx(&mut tx, workspace_id, id)
            .await?
            .ok_or_else(DomainError::internal)?;
        tx.commit().await.map_err(db)?;
        Ok((updated, token))
    }

    /// Release an active lease without modifying error or schedule fields
    /// (used for interactive wizard prompts such as multi-organization selection).
    pub async fn release_resource_sync_lease(
        &self,
        workspace_id: WorkspaceId,
        id: ResourceSyncSourceId,
        lease_token: &str,
    ) -> Result<(), DomainError> {
        let _writer = self.writer.lock().await;
        sqlx::query(
            "UPDATE resource_sync_sources
             SET lease_token = NULL,
                 lease_expires_at = NULL
             WHERE workspace_id = $1 AND id = $2 AND lease_token = $3",
        )
        .bind(workspace_id.to_string())
        .bind(id.to_string())
        .bind(lease_token)
        .execute(&self.pool)
        .await
        .map_err(db)?;
        Ok(())
    }

    /// Record a sync failure while verifying the caller still holds the active,
    /// unexpired lease token. Stale lease tokens are silently ignored so an
    /// expired background run can never clobber a subsequent run.
    #[allow(clippy::too_many_arguments)]
    pub async fn fail_resource_sync_lease(
        &self,
        workspace_id: WorkspaceId,
        id: ResourceSyncSourceId,
        lease_token: &str,
        error_code: &str,
        error_message: &str,
        auto_pause_schedule: bool,
        reschedule_run: bool,
        now_epoch: i64,
    ) -> Result<(), DomainError> {
        let _writer = self.writer.lock().await;
        let mut tx = self.pool.begin().await.map_err(db)?;
        lock_guard(&mut tx).await?;
        if !lock_workspace(&mut tx, workspace_id).await? {
            return Ok(());
        }
        let Some(current) = get_source_tx(&mut tx, workspace_id, id).await? else {
            return Ok(());
        };
        if current.lease_token.as_deref() != Some(lease_token)
            || current.lease_expires_at.is_none_or(|exp| exp < now_epoch)
        {
            return Ok(());
        }

        let safe_msg: String = error_message.chars().take(512).collect();
        let (schedule_enabled, next_run_at) = if auto_pause_schedule {
            (false, None)
        } else if reschedule_run && current.schedule_enabled {
            let next = current
                .schedule_interval_minutes
                .map(|m| now_epoch + i64::from(m) * 60);
            (true, next)
        } else {
            (current.schedule_enabled, current.next_run_at)
        };

        sqlx::query(
            "UPDATE resource_sync_sources
             SET schedule_enabled = $4,
                 next_run_at = $5,
                 lease_token = NULL,
                 lease_expires_at = NULL,
                 last_error_code = $6,
                 last_error_message = $7,
                 updated_at = $8
             WHERE workspace_id = $1 AND id = $2 AND lease_token = $3",
        )
        .bind(workspace_id.to_string())
        .bind(id.to_string())
        .bind(lease_token)
        .bind(i64::from(schedule_enabled))
        .bind(next_run_at)
        .bind(error_code)
        .bind(&safe_msg)
        .bind(now_epoch)
        .execute(&mut *tx)
        .await
        .map_err(db)?;

        tx.commit().await.map_err(db)?;
        Ok(())
    }

    /// Atomically merge a complete upstream snapshot into flat `ssh-tunnel`
    /// `Application` rows, auto-creating up-to-8-level folder hierarchies,
    /// preserving local policy/shares/manual group overrides, deactivating
    /// vanished targets, and firing post-commit live tunnel revocations.
    pub async fn commit_resource_sync_snapshot(
        &self,
        input: CommitResourceSyncInput<'_>,
    ) -> Result<CommittedResourceSync, DomainError> {
        let _writer = self.writer.lock().await;
        let mut tx = self.application_transaction(input.workspace_id).await?;

        let source = get_source_tx(&mut tx, input.workspace_id, input.source_id)
            .await?
            .ok_or_else(|| DomainError::not_found("resource sync source not found"))?;

        if source.lease_token.as_deref() != Some(input.lease_token)
            || source
                .lease_expires_at
                .is_none_or(|exp| exp < input.now_epoch)
        {
            return Err(DomainError::conflict(
                "Resource sync lease expired or was superseded before commit",
            ));
        }

        let ssh_kind = verify_sync_credential_tx(
            &mut tx,
            input.workspace_id,
            source.ssh_credential_id,
            &[
                CredentialKind::Password,
                CredentialKind::Keypair,
                CredentialKind::Certificate,
                CredentialKind::SshCa,
            ],
            true,
            "SSH",
        )
        .await?;
        let ssh_auth = ssh_auth_for_credential_kind(ssh_kind)?;

        if let Some(totp_id) = source.totp_credential_id {
            verify_sync_credential_tx(
                &mut tx,
                input.workspace_id,
                totp_id,
                &[CredentialKind::Totp],
                true,
                "TOTP",
            )
            .await?;
        }

        // Load existing bindings for this sync source.
        let binding_rows = sqlx::query(
            "SELECT external_id, application_id, upstream_unavailable, group_manual_override, extra_paths_json, out_of_scope
             FROM application_sync_bindings
             WHERE source_id = $1",
        )
        .bind(input.source_id.to_string())
        .fetch_all(&mut *tx)
        .await
        .map_err(db)?;
        let mut existing_bindings: HashMap<String, ExistingBinding> =
            HashMap::with_capacity(binding_rows.len());
        for row in binding_rows {
            let ext_id: String = row.try_get(0).map_err(db)?;
            let app_id: ConnectorId = row
                .try_get::<String, _>(1)
                .map_err(db)?
                .parse()
                .map_err(|_| DomainError::internal())?;
            let unavailable = row.try_get::<i64, _>(2).map_err(db)? != 0;
            let group_override = row.try_get::<i64, _>(3).map_err(db)? != 0;
            let extra_json: String = row.try_get(4).map_err(db)?;
            existing_bindings.insert(
                ext_id,
                ExistingBinding {
                    application_id: app_id,
                    upstream_unavailable: unavailable,
                    out_of_scope: row.try_get::<i64, _>(5).map_err(db)? != 0,
                    group_manual_override: group_override,
                    extra_paths_json: extra_json,
                },
            );
        }

        // Keep verified upstream revocations even if another asset or folder
        // conflicts with an existing mapping. A preview or an attempt to change
        // the selection must never have side effects on failure.
        let mut changes = tx.begin().await.map_err(db)?;
        let PendingSync {
            result,
            disabled_revocations,
            mut changed_active_revocations,
        } = match Self::merge_inventory_tx(
            &mut changes,
            &input,
            &source,
            &existing_bindings,
            ssh_auth,
        )
        .await
        {
            Ok(pending) => {
                changes.commit().await.map_err(db)?;
                pending
            }
            Err(error)
                if !input.preview
                    && input.folder_mappings.is_none()
                    && !source.folder_mappings.is_empty()
                    && source.organization_id == input.organization_id
                    && matches!(
                        error.code,
                        ErrorCode::Conflict
                            | ErrorCode::ValidationFailed
                            | ErrorCode::CapabilityDenied
                    ) =>
            {
                changes.rollback().await.map_err(db)?;
                let seen = input
                    .candidates
                    .iter()
                    .map(|c| c.external_id.clone())
                    .collect();
                let (deactivated, _, revoked) = deactivate_missing_tx(
                    &mut tx,
                    &input,
                    &existing_bindings,
                    &seen,
                    &HashSet::new(),
                )
                .await?;
                if deactivated > 0
                    && let Some(event) = input.audit
                {
                    let mut fallback_event = event.clone();
                    fallback_event.action = "resource_sync_source.conflict_revoked".into();
                    fallback_event.outcome = "failure".into();
                    crate::admin_auth::insert_admin_event(&mut tx, &fallback_event).await?;
                }
                tx.commit().await.map_err(db)?;
                for app in revoked {
                    self.notify_policy_revocation(app, false, false);
                }
                return Err(error);
            }
            Err(error) => return Err(error),
        };

        if input.preview {
            // Simulate exactly the same validation, identity reconciliation
            // and application changes. No audit event or notification escapes.
            tx.rollback().await.map_err(db)?;
        } else {
            tx.commit().await.map_err(db)?;
            for app_id in disabled_revocations {
                changed_active_revocations.remove(&app_id);
                self.notify_policy_revocation(app_id, false, false);
            }
            for app_id in changed_active_revocations {
                self.notify_policy_revocation(app_id, true, true);
            }
        }
        Ok(result)
    }

    async fn merge_inventory_tx(
        tx: &mut Transaction<'_, Any>,
        input: &CommitResourceSyncInput<'_>,
        source: &ResourceSyncSourceRecord,
        existing_bindings: &HashMap<String, ExistingBinding>,
        ssh_auth: SshAuthentication,
    ) -> Result<PendingSync, DomainError> {
        let now_dt = time::OffsetDateTime::from_unix_timestamp(input.now_epoch)
            .unwrap_or_else(|_| time::OffsetDateTime::now_utc());
        let now_rfc3339 = crate::store::fmt_time(&now_dt);

        // Load existing workspace groups into a fast `(parent_id, name) -> id` cache.
        let group_tree = load_group_tree_tx(tx, input.workspace_id).await?;
        let mut folder_cache: HashMap<(Option<ApplicationGroupId>, String), ApplicationGroupId> =
            HashMap::with_capacity(group_tree.rows.len());
        for g in &group_tree.rows {
            folder_cache.insert((g.parent_id, g.name.clone()), g.id);
        }
        let initial_folder_count = folder_cache.len();
        // Load all existing workspace application names to prevent collisions.
        let existing_name_rows =
            sqlx::query("SELECT id, name FROM applications WHERE workspace_id = $1")
                .bind(input.workspace_id.to_string())
                .fetch_all(&mut **tx)
                .await
                .map_err(db)?;
        let mut used_names: HashSet<String> = HashSet::with_capacity(existing_name_rows.len());
        for row in existing_name_rows {
            let app_name: String = row.try_get(1).map_err(db)?;
            used_names.insert(app_name);
        }

        // Load existing group memberships & manual_override flags in this workspace.
        let member_rows = sqlx::query(
            "SELECT application_id, group_id, manual_override
             FROM application_group_members
             WHERE workspace_id = $1",
        )
        .bind(input.workspace_id.to_string())
        .fetch_all(&mut **tx)
        .await
        .map_err(db)?;
        let mut group_memberships: HashMap<ConnectorId, (ApplicationGroupId, bool)> =
            HashMap::with_capacity(member_rows.len());
        for row in member_rows {
            if let (Ok(app_id), Ok(gid)) = (
                row.try_get::<String, _>(0)
                    .map_err(db)?
                    .parse::<ConnectorId>(),
                row.try_get::<String, _>(1)
                    .map_err(db)?
                    .parse::<ApplicationGroupId>(),
            ) {
                let manual = row.try_get::<i64, _>(2).map_err(db)? != 0;
                group_memberships.insert(app_id, (gid, manual));
            }
        }

        let mapped = folders::reconcile(
            tx,
            input,
            source,
            &group_tree,
            &mut folder_cache,
            &now_rfc3339,
        )
        .await?;

        let mut desired_cred_bindings = BTreeMap::new();
        desired_cred_bindings.insert(
            "primary".to_string(),
            format!("cred_{}", source.ssh_credential_id),
        );
        if let Some(totp_id) = source.totp_credential_id {
            desired_cred_bindings.insert("totp".to_string(), format!("cred_{totp_id}"));
        }

        let mut seen_external_ids: HashSet<String> = HashSet::with_capacity(input.candidates.len());
        let mut created_count = 0usize;
        let mut updated_count = 0usize;
        let mut unchanged_count = 0usize;
        let mut restored_count = 0usize;
        let mut changed_active_revocations = HashSet::new();
        let mut moved = HashSet::new();
        let mut manual_override_count = 0;
        let mut guarded_count = 0;
        // Resolve the preset once per destination after the folder tree has
        // been reconciled. This cache never survives the current merge.
        let mut ssh_presets = HashMap::new();
        let mut excluded = HashSet::new();
        if let Some(mapping) = &mapped {
            for (&app_id, &(group, _)) in &group_memberships {
                if mapping.moved_subtree.contains(&group) {
                    moved.insert(app_id);
                    if let Some(app) = get_application_tx(tx, input.workspace_id, app_id).await?
                        && app.policy.enabled
                        && app.config["experimental_approval"]["enabled"].as_bool() == Some(true)
                    {
                        changed_active_revocations.insert(app_id);
                    }
                }
            }
        }

        for candidate in input.candidates {
            if !seen_external_ids.insert(candidate.external_id.clone()) {
                continue;
            }
            validate_ssh_user(&candidate.ssh_user)?;
            let binding = existing_bindings.get(&candidate.external_id);
            let current_membership = binding
                .and_then(|b| group_memberships.get(&b.application_id))
                .copied();
            let current_gid = current_membership.map(|(gid, _)| gid);
            let is_manual_override = binding.is_some_and(|b| b.group_manual_override)
                || current_membership.is_some_and(|(_, manual)| manual);
            let (target_group_id, extra_paths_json) = if let Some(mapping) = &mapped {
                let Some((group, extra)) = mapping
                    .placement(
                        tx,
                        input.workspace_id,
                        &candidate.node_ids,
                        current_gid,
                        is_manual_override,
                    )
                    .await?
                else {
                    excluded.insert(candidate.external_id.clone());
                    continue;
                };
                (Some(group), serde_json::to_string(&extra))
            } else {
                (
                    ensure_folder_path_tx(
                        tx,
                        input.workspace_id,
                        &candidate.primary_folder_segments,
                        &mut folder_cache,
                        &now_rfc3339,
                    )
                    .await?,
                    serde_json::to_string(&candidate.extra_paths),
                )
            };
            let extra_paths_json = extra_paths_json.map_err(|_| DomainError::internal())?;
            if is_manual_override {
                manual_override_count += 1;
            }

            let effective_host = candidate
                .target_host
                .as_deref()
                .map(str::trim)
                .filter(|h| !h.is_empty())
                .unwrap_or(&source.gateway_host)
                .to_owned();
            let effective_port = candidate.target_port.unwrap_or(source.gateway_port);
            let mut candidate_net_bindings = BTreeMap::new();
            candidate_net_bindings.insert(
                "database".to_string(),
                NetworkBinding {
                    transport: NetworkTransport::Tcp,
                    host: effective_host.clone(),
                    port: effective_port,
                },
            );

            if let Some(existing) = existing_bindings.get(&candidate.external_id)
                && let Some(mut app) =
                    get_application_tx(tx, input.workspace_id, existing.application_id).await?
            {
                let was_unavailable = existing.upstream_unavailable || existing.out_of_scope;
                if was_unavailable {
                    // Never silently re-enable an application returning from upstream revocation.
                    app.policy.enabled = false;
                }

                let prev_config = app.config.clone();
                let prev_creds = app.credential_bindings.clone();
                let prev_nets = app.network_bindings.clone();

                if !app.config.is_object() {
                    app.config = json!({});
                }
                if let Some(obj) = app.config.as_object_mut() {
                    obj.insert("host".into(), json!(effective_host));
                    obj.insert("port".into(), json!(effective_port));
                    obj.insert("user".into(), json!(candidate.ssh_user));
                    obj.insert(
                        "host_key_sha256".into(),
                        json!(source.gateway_host_key_sha256),
                    );
                    obj.insert("authentication".into(), json!(ssh_auth.as_str()));
                    if let Some(desc) = &candidate.description {
                        obj.insert("description".into(), json!(desc));
                    }
                    if source.totp_credential_id.is_some() {
                        if !obj.contains_key("totp_mode") {
                            obj.insert("totp_mode".into(), json!("auto"));
                        }
                        if !obj.contains_key("ssh_reuse") {
                            obj.insert("ssh_reuse".into(), json!(true));
                        }
                    } else {
                        obj.remove("totp_mode");
                    }
                }
                app.credential_bindings = desired_cred_bindings.clone();
                app.network_bindings = candidate_net_bindings;

                let config_or_binding_changed = app.config != prev_config
                    || app.credential_bindings != prev_creds
                    || app.network_bindings != prev_nets;
                if config_or_binding_changed {
                    app.config_version += 1;
                }
                let needs_connected_state = config_or_binding_changed
                    || !app.connection_state.permits_execution(app.config_version);
                if needs_connected_state {
                    app.connection_state = ApplicationConnectionState::Connected {
                        checked_config_version: app.config_version,
                        checked_at: now_dt,
                        latency_ms: None,
                        message: Some("Verified via resource sync gateway".into()),
                    };
                }

                if config_or_binding_changed || needs_connected_state || was_unavailable {
                    app.updated_at = now_dt;
                    update_application_tx(tx, &app).await?;
                    if app.policy.enabled && config_or_binding_changed {
                        changed_active_revocations.insert(app.id);
                    }
                }

                // Update folder placement only if user has not manually overridden it (`manual_override == 0`).
                let group_changed = !is_manual_override && current_gid != target_group_id;
                if group_changed {
                    moved.insert(app.id);
                    if app.config["experimental_approval"]["enabled"].as_bool() == Some(true) {
                        crate::group_guards::check_group_transition_tx(
                            tx,
                            input.workspace_id,
                            current_gid,
                            target_group_id,
                        )
                        .await?;
                        crate::group_guards::check_application_target_owner_tx(
                            tx,
                            input.workspace_id,
                            &app,
                            target_group_id,
                        )
                        .await?;
                        if app.policy.enabled {
                            changed_active_revocations.insert(app.id);
                        }
                    }
                    match target_group_id {
                        Some(gid) => {
                            sqlx::query(
                                    "INSERT INTO application_group_members (application_id, group_id, workspace_id, manual_override, created_at)
                                     VALUES ($1, $2, $3, 0, $4)
                                     ON CONFLICT (application_id) DO UPDATE SET
                                       group_id = excluded.group_id,
                                       workspace_id = excluded.workspace_id,
                                       manual_override = 0,
                                       created_at = excluded.created_at",
                                )
                                .bind(app.id.to_string())
                                .bind(gid.to_string())
                                .bind(input.workspace_id.to_string())
                                .bind(&now_rfc3339)
                                .execute(&mut **tx)
                                .await
                                .map_err(db)?;
                            group_memberships.insert(app.id, (gid, false));
                        }
                        None => {
                            sqlx::query(
                                    "DELETE FROM application_group_members WHERE application_id = $1 AND workspace_id = $2",
                                )
                                .bind(app.id.to_string())
                                .bind(input.workspace_id.to_string())
                                .execute(&mut **tx)
                                .await
                                .map_err(db)?;
                            group_memberships.remove(&app.id);
                        }
                    }
                }

                let extra_changed = existing.extra_paths_json != extra_paths_json;
                if was_unavailable || extra_changed {
                    sqlx::query(
                        "UPDATE application_sync_bindings
                         SET upstream_unavailable = 0, out_of_scope = 0,
                             extra_paths_json = $2,
                             updated_at = $3
                         WHERE application_id = $1",
                    )
                    .bind(app.id.to_string())
                    .bind(&extra_paths_json)
                    .bind(input.now_epoch)
                    .execute(&mut **tx)
                    .await
                    .map_err(db)?;
                }

                if was_unavailable {
                    restored_count += 1;
                } else if config_or_binding_changed || group_changed || extra_changed {
                    updated_count += 1;
                } else {
                    unchanged_count += 1;
                }
                continue;
            }

            // Materialize new standard `ssh-tunnel` Application.
            let app_id = ConnectorId::new();
            let app_name =
                disambiguate_app_name(&candidate.display_name, &candidate.external_id, &used_names);
            used_names.insert(app_name.clone());

            let mut config = json!({
                "host": effective_host,
                "port": effective_port,
                "user": candidate.ssh_user,
                "host_key_sha256": source.gateway_host_key_sha256,
                "authentication": ssh_auth.as_str(),
                "allow_tcp_forwarding": false,
                "allow_remote_tcp_forwarding": false,
                "allow_streamlocal_forwarding": false,
                "allow_agent_forwarding": false,
                "allow_x11_forwarding": false,
                "allow_sftp": false,
            });
            if let Some(desc) = &candidate.description
                && let Some(obj) = config.as_object_mut()
            {
                obj.insert("description".into(), json!(desc));
            }
            if source.totp_credential_id.is_some()
                && let Some(obj) = config.as_object_mut()
            {
                obj.insert("totp_mode".into(), json!("auto"));
                obj.insert("ssh_reuse".into(), json!(true));
            }

            let preset = match ssh_presets.entry(target_group_id) {
                std::collections::hash_map::Entry::Occupied(entry) => entry.into_mut(),
                std::collections::hash_map::Entry::Vacant(entry) => entry
                    .insert(crate::group_guards::sync_guard_tx(tx, source, target_group_id).await?),
            };
            if let Some(guard) = preset {
                config["experimental_approval"] = guard.clone();
                guarded_count += 1;
            }
            let new_app = Application {
                id: app_id,
                workspace_id: input.workspace_id,
                name: app_name,
                type_id: "ssh-tunnel".into(),
                config_schema_version: 1,
                config,
                credential_bindings: desired_cred_bindings.clone(),
                network_bindings: candidate_net_bindings,
                operations: vec!["ssh.connect".into()],
                policy: ApplicationPolicy {
                    enabled: source.default_enabled,
                    max_duration_seconds: 300,
                },
                config_version: 1,
                connection_state: ApplicationConnectionState::Connected {
                    checked_config_version: 1,
                    checked_at: now_dt,
                    latency_ms: None,
                    message: Some("Verified via resource sync gateway".into()),
                },
                legacy_kind: None,
                owner_user_id: source.owner_user_id,
                created_by: source.owner_user_id,
                created_at: now_dt,
                updated_at: now_dt,
            };

            insert_application_row_tx(tx, &new_app).await?;
            insert_application_bindings_tx(tx, &new_app).await?;
            if let Some(owner) = source.owner_user_id {
                sqlx::query(
                    "INSERT INTO workspace_resource_creators (workspace_id, resource_id, user_id)
                     VALUES ($1, $2, $3)",
                )
                .bind(input.workspace_id.to_string())
                .bind(app_id.to_string())
                .bind(owner.to_string())
                .execute(&mut **tx)
                .await
                .map_err(db)?;
            }
            if let Some(gid) = target_group_id {
                sqlx::query(
                    "INSERT INTO application_group_members (application_id, group_id, workspace_id, manual_override, created_at)
                     VALUES ($1, $2, $3, 0, $4)",
                )
                .bind(app_id.to_string())
                .bind(gid.to_string())
                .bind(input.workspace_id.to_string())
                .bind(&now_rfc3339)
                .execute(&mut **tx)
                .await
                .map_err(db)?;
            }
            sqlx::query(
                "INSERT INTO application_sync_bindings (
                    application_id, source_id, external_id, upstream_unavailable,
                    extra_paths_json, created_at, updated_at
                 ) VALUES ($1, $2, $3, 0, $4, $5, $6)",
            )
            .bind(app_id.to_string())
            .bind(input.source_id.to_string())
            .bind(&candidate.external_id)
            .bind(&extra_paths_json)
            .bind(input.now_epoch)
            .bind(input.now_epoch)
            .execute(&mut **tx)
            .await
            .map_err(db)?;

            created_count += 1;
        }

        let (deactivated_count, out_of_scope_count, disabled_revocations) =
            deactivate_missing_tx(tx, input, existing_bindings, &seen_external_ids, &excluded)
                .await?;

        let effective_org_id = if input.save_organization && input.organization_id.is_some() {
            input.organization_id.clone()
        } else {
            source.organization_id.clone()
        };
        let effective_org_name = if input.save_organization && input.organization_name.is_some() {
            input.organization_name.clone()
        } else {
            source.organization_name.clone()
        };
        let next_run_at = if source.schedule_enabled {
            source
                .schedule_interval_minutes
                .map(|m| input.now_epoch + i64::from(m) * 60)
        } else {
            None
        };

        let update_res = sqlx::query(
            "UPDATE resource_sync_sources
             SET organization_id = $4,
                 organization_name = $5,
                 last_synced_at = $6,
                 next_run_at = $7,
                 lease_token = NULL,
                 lease_expires_at = NULL,
                 last_error_code = NULL,
                 last_error_message = NULL,
                 updated_at = $6
             WHERE workspace_id = $1 AND id = $2 AND lease_token = $3",
        )
        .bind(input.workspace_id.to_string())
        .bind(input.source_id.to_string())
        .bind(input.lease_token)
        .bind(&effective_org_id)
        .bind(&effective_org_name)
        .bind(input.now_epoch)
        .bind(next_run_at)
        .execute(&mut **tx)
        .await
        .map_err(db)?;

        if update_res.rows_affected() == 0 {
            return Err(DomainError::conflict(
                "Resource sync lease expired or was superseded before commit",
            ));
        }

        if let Some(event) = input.audit {
            crate::admin_auth::insert_admin_event(tx, event).await?;
        }

        let refreshed_source = get_source_tx(tx, input.workspace_id, input.source_id)
            .await?
            .ok_or_else(DomainError::internal)?;

        let groups_created_count = folder_cache.len().saturating_sub(initial_folder_count);

        Ok(PendingSync {
            disabled_revocations,
            changed_active_revocations,
            result: CommittedResourceSync {
                source: refreshed_source,
                matched_count: seen_external_ids.len() - excluded.len(),
                guarded_count,
                moved_count: moved.len(),
                manual_override_count,
                out_of_scope_count,
                created_count,
                updated_count,
                unchanged_count,
                restored_count,
                deactivated_count,
                groups_created_count,
                skipped_count: input.skipped_count,
                synced_at: input.now_epoch,
            },
        })
    }
}
