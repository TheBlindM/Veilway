//! Independent Sidecar SQLite (`experimental_approval.db`) store with its own WAL
//! connection pool, bounded async write mutex, migrations, and `Keyring` AEAD encryption.
//!
//! Invariant (`ADR-0034`):
//! - Never creates tables or `TRIGGER`s in main `veilway.db`.
//! - Never acquires main `DatabaseStore`'s write lock.

use std::{str::FromStr, sync::Arc, time::Duration};

use serde::{Deserialize, Serialize};
use serde_json::Value;
use sqlx::{
    Any, Pool, Row,
    any::{AnyConnectOptions, AnyPoolOptions},
    sqlite::SqliteConnectOptions,
};
use time::OffsetDateTime;
use tokio::{sync::Mutex, time::timeout};
use uuid::Uuid;
use veilway_domain::{ConnectorId, DomainError, WorkspaceId};
use veilway_persistence::{Keyring, MasterKey};
use zeroize::Zeroizing;

use crate::{
    EffectiveRules,
    ai_reviewer::AiReviewerConfig,
    policy::{
        ApprovalPrincipal, DeniedObject, ExperimentalApprovalConfig, PermissionRules,
        PermissionTemplate, TemplateBinding, builtin_templates,
    },
};

const WRITE_LOCK_TIMEOUT: Duration = Duration::from_millis(1500);
const QUERY_TIMEOUT: Duration = Duration::from_millis(2500);
const AI_KEY_AAD: &[u8] = b"veilway:experimental-approval:ai-api-key:v1";

const SCHEMA_SQL: &[&str] = &[
    r#"
    CREATE TABLE IF NOT EXISTS approval_settings (
        id INTEGER PRIMARY KEY CHECK (id = 1),
        enabled INTEGER NOT NULL DEFAULT 0,
        ai_enabled INTEGER NOT NULL DEFAULT 0,
        ai_endpoint_url TEXT NOT NULL DEFAULT '',
        ai_model TEXT NOT NULL DEFAULT '',
        ai_api_key_ciphertext TEXT,
        ai_api_key_nonce TEXT,
        ai_include_redacted_summary INTEGER NOT NULL DEFAULT 0,
        updated_at TEXT NOT NULL
    )
    "#,
    r#"
    CREATE TABLE IF NOT EXISTS policy_versions (
        application_id TEXT NOT NULL,
        revision INTEGER NOT NULL,
        workspace_id TEXT NOT NULL,
        owner_issuer TEXT NOT NULL,
        owner_subject TEXT NOT NULL,
        policy_json TEXT NOT NULL,
        template_binding_json TEXT,
        effective_rules_json TEXT NOT NULL,
        created_at TEXT NOT NULL,
        PRIMARY KEY (application_id, revision)
    )
    "#,
    r#"
    CREATE TABLE IF NOT EXISTS session_group_snapshots (
        session_id TEXT PRIMARY KEY,
        owner_workspace_id TEXT NOT NULL,
        application_id TEXT NOT NULL,
        effective_json TEXT NOT NULL
    )
    "#,
    r#"
    CREATE TABLE IF NOT EXISTS permission_templates (
        owner_issuer TEXT NOT NULL,
        owner_subject TEXT NOT NULL,
        template_id TEXT NOT NULL,
        family TEXT NOT NULL,
        name TEXT NOT NULL,
        latest_version INTEGER NOT NULL,
        created_at TEXT NOT NULL,
        updated_at TEXT NOT NULL,
        PRIMARY KEY (owner_issuer, owner_subject, template_id)
    )
    "#,
    r#"
    CREATE TABLE IF NOT EXISTS permission_template_versions (
        owner_issuer TEXT NOT NULL,
        owner_subject TEXT NOT NULL,
        template_id TEXT NOT NULL,
        version INTEGER NOT NULL,
        name TEXT NOT NULL,
        family TEXT NOT NULL,
        rules_json TEXT NOT NULL,
        created_at TEXT NOT NULL,
        PRIMARY KEY (owner_issuer, owner_subject, template_id, version)
    )
    "#,
    r#"
    CREATE TABLE IF NOT EXISTS operation_decisions (
        id TEXT PRIMARY KEY,
        workspace_id TEXT NOT NULL,
        session_id TEXT NOT NULL,
        sequence INTEGER NOT NULL,
        application_id TEXT NOT NULL,
        application_name TEXT NOT NULL,
        policy_revision INTEGER NOT NULL,
        protocol TEXT NOT NULL,
        operation TEXT NOT NULL,
        operation_group TEXT NOT NULL,
        statement_kind TEXT,
        decision TEXT NOT NULL CHECK (decision IN ('allow', 'deny')),
        reason TEXT NOT NULL,
        template_id TEXT,
        template_version INTEGER,
        review_json TEXT,
        actor_issuer TEXT,
        actor_subject TEXT,
        device_id TEXT,
        denied_object_ciphertext TEXT,
        denied_object_nonce TEXT,
        occurred_at TEXT NOT NULL,
        occurred_at_unix INTEGER NOT NULL,
        UNIQUE (session_id, sequence)
    )
    "#,
    "CREATE INDEX IF NOT EXISTS idx_exp_op_decisions_ws_time ON operation_decisions(workspace_id, occurred_at_unix DESC, id DESC)",
    "CREATE INDEX IF NOT EXISTS idx_exp_op_decisions_app ON operation_decisions(workspace_id, application_id, occurred_at_unix DESC)",
    r#"
    CREATE TABLE IF NOT EXISTS operation_outcomes (
        operation_id TEXT PRIMARY KEY REFERENCES operation_decisions(id) ON DELETE CASCADE,
        outcome TEXT NOT NULL,
        row_count INTEGER NOT NULL,
        byte_count INTEGER NOT NULL,
        latency_ms INTEGER NOT NULL,
        delivery_interrupted INTEGER NOT NULL DEFAULT 0
    )
    "#,
];

fn fmt_now() -> (String, i64) {
    let now = OffsetDateTime::now_utc();
    let formatted = now
        .format(&time::format_description::well_known::Rfc3339)
        .unwrap_or_default();
    (formatted, now.unix_timestamp())
}

fn db_err(_: sqlx::Error) -> DomainError {
    DomainError::internal()
}

fn denied_object_aad(workspace_id: WorkspaceId, decision_id: Uuid) -> String {
    format!("veilway:experimental-denied-object:v1:{workspace_id}:{decision_id}")
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExperimentalApprovalSettingsView {
    pub enabled: bool,
    pub ai_enabled: bool,
    pub endpoint_url: String,
    pub model: String,
    pub has_api_key: bool,
    pub include_redacted_summary: bool,
    #[serde(default)]
    pub env_fallback_configured: bool,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UpdateExperimentalApprovalSettings {
    pub enabled: Option<bool>,
    pub ai_enabled: Option<bool>,
    pub endpoint_url: Option<String>,
    pub model: Option<String>,
    pub api_key: Option<String>,
    #[serde(default)]
    pub clear_api_key: bool,
    pub include_redacted_summary: Option<bool>,
}

pub struct NewOperationDecision<'a> {
    pub workspace_id: WorkspaceId,
    pub session_id: Uuid,
    pub sequence: u64,
    pub application_id: ConnectorId,
    pub application_name: &'a str,
    pub policy_revision: u64,
    pub protocol: &'a str,
    pub operation: &'a str,
    pub operation_group: &'a str,
    pub statement_kind: Option<&'a str>,
    pub decision: &'a str,
    pub reason: &'a str,
    pub template_id: Option<&'a str>,
    pub template_version: Option<u32>,
    pub review: Option<&'a Value>,
    pub actor: &'a ApprovalPrincipal,
    pub device_id: &'a str,
    pub denied_object: Option<&'a DeniedObject>,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OperationAuditFilter {
    pub operation_id: Option<String>,
    pub application_id: Option<String>,
    pub session_id: Option<Uuid>,
    pub decision: Option<String>,
    pub protocol: Option<String>,
    pub limit: Option<u32>,
    pub offset: Option<u32>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OperationAuditRecord {
    pub id: String,
    pub workspace_id: String,
    pub session_id: String,
    pub sequence: i64,
    pub application_id: String,
    pub application_name: String,
    pub policy_revision: i64,
    pub protocol: String,
    pub operation: String,
    pub operation_group: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub statement_kind: Option<String>,
    pub decision: String,
    pub reason: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub template_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub template_version: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub effective: Option<EffectiveRules>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub review: Option<Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub actor_issuer: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub actor_subject: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub device_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub denied_object: Option<DeniedObject>,
    pub outcome: String,
    pub row_count: Option<i64>,
    pub byte_count: Option<i64>,
    pub latency_ms: Option<i64>,
    pub delivery_interrupted: bool,
    pub occurred_at: String,
}

#[derive(Clone)]
pub struct ApprovalStore {
    pool: Pool<Any>,
    writer: Arc<Mutex<()>>,
    keyring: Keyring,
}

impl ApprovalStore {
    pub async fn connect_and_migrate(
        url: &str,
        keyring: Option<Keyring>,
    ) -> Result<Self, DomainError> {
        if !url.starts_with("sqlite:") {
            return Err(DomainError::validation(
                "experimental approval sidecar requires a SQLite URL",
            ));
        }
        sqlx::any::install_default_drivers();
        let native = SqliteConnectOptions::from_str(url)
            .map_err(|_| DomainError::validation("invalid sidecar SQLite URL"))?;
        if !matches!(
            url.split('?').next(),
            Some("sqlite::memory:" | "sqlite://:memory:")
        ) && !native.get_filename().to_string_lossy().starts_with("file:")
            && let Some(parent) = native.get_filename().parent()
            && !parent.as_os_str().is_empty()
        {
            let _ = tokio::fs::create_dir_all(parent).await;
        }
        let mut options = if matches!(
            url.split('?').next(),
            Some("sqlite::memory:" | "sqlite://:memory:")
        ) {
            AnyConnectOptions::from_str(&format!(
                "sqlite:file:veilway-approval-{}?mode=memory&cache=shared",
                Uuid::new_v4()
            ))
            .map_err(|_| DomainError::internal())?
        } else {
            AnyConnectOptions::from_str(url)
                .map_err(|_| DomainError::validation("invalid sidecar SQLite URL"))?
        };
        let memory = options
            .database_url
            .query_pairs()
            .any(|(k, v)| k == "mode" && v == "memory");
        if memory && !native.get_filename().to_string_lossy().starts_with("file:") {
            let raw_name = url
                .trim_start_matches("sqlite://")
                .trim_start_matches("sqlite:")
                .split('?')
                .next()
                .unwrap_or_default();
            let filename = if raw_name.is_empty() {
                format!("veilway-approval-{}", Uuid::new_v4())
            } else {
                raw_name.to_owned()
            };
            options = AnyConnectOptions::from_str(&format!(
                "sqlite:file:{filename}?{}",
                options.database_url.query().unwrap_or_default()
            ))
            .map_err(|_| DomainError::validation("invalid sidecar SQLite URL"))?;
        } else if !options.database_url.query_pairs().any(|(k, _)| k == "mode") {
            options
                .database_url
                .query_pairs_mut()
                .append_pair("mode", "rwc");
        }
        let memory = options
            .database_url
            .query_pairs()
            .any(|(k, v)| k == "mode" && v == "memory");
        let mut pool_opts = AnyPoolOptions::new()
            .max_connections(4)
            .acquire_timeout(Duration::from_millis(2500))
            .after_connect(move |conn, _| {
                Box::pin(async move {
                    sqlx::query("PRAGMA foreign_keys = ON")
                        .execute(&mut *conn)
                        .await?;
                    sqlx::query("PRAGMA busy_timeout = 1000")
                        .execute(&mut *conn)
                        .await?;
                    if !memory {
                        sqlx::query("PRAGMA synchronous = NORMAL")
                            .execute(&mut *conn)
                            .await?;
                    }
                    Ok(())
                })
            });
        if memory {
            pool_opts = pool_opts
                .min_connections(1)
                .idle_timeout(None)
                .max_lifetime(None);
        }
        let pool = pool_opts
            .connect_with(options)
            .await
            .map_err(|_| DomainError::internal())?;
        if !memory {
            sqlx::query("PRAGMA journal_mode = WAL")
                .execute(&pool)
                .await
                .map_err(db_err)?;
        }
        for ddl in SCHEMA_SQL {
            sqlx::query(ddl).execute(&pool).await.map_err(db_err)?;
        }
        let (now, _) = fmt_now();
        sqlx::query(
            "INSERT OR IGNORE INTO approval_settings (id, enabled, ai_enabled, ai_endpoint_url, ai_model, ai_include_redacted_summary, updated_at) VALUES (1, 0, 0, '', '', 0, $1)",
        )
        .bind(&now)
        .execute(&pool)
        .await
        .map_err(db_err)?;

        let keyring =
            keyring.unwrap_or_else(|| Keyring::from_single(MasterKey::generate_ephemeral()));
        Ok(Self {
            pool,
            writer: Arc::new(Mutex::new(())),
            keyring,
        })
    }

    pub fn pool(&self) -> &Pool<Any> {
        &self.pool
    }

    pub async fn load_settings(
        &self,
    ) -> Result<(ExperimentalApprovalSettingsView, Option<Zeroizing<String>>), DomainError> {
        let row = timeout(
            QUERY_TIMEOUT,
            sqlx::query(
                "SELECT enabled, ai_enabled, ai_endpoint_url, ai_model, ai_api_key_ciphertext, ai_api_key_nonce, ai_include_redacted_summary FROM approval_settings WHERE id = 1",
            )
            .fetch_one(&self.pool),
        )
        .await
        .map_err(|_| DomainError::internal())?
        .map_err(db_err)?;

        let enabled = row.try_get::<i64, _>(0).map_err(db_err)? != 0;
        let ai_enabled = row.try_get::<i64, _>(1).map_err(db_err)? != 0;
        let endpoint_url: String = row.try_get(2).map_err(db_err)?;
        let model: String = row.try_get(3).map_err(db_err)?;
        let ct: Option<String> = row.try_get(4).map_err(db_err)?;
        let nonce: Option<String> = row.try_get(5).map_err(db_err)?;
        let include_redacted_summary = row.try_get::<i64, _>(6).map_err(db_err)? != 0;

        let decrypted_key = match (ct.as_deref(), nonce.as_deref()) {
            (Some(c), Some(n)) if !c.is_empty() && !n.is_empty() => {
                let (plain, _) = self.keyring.decrypt_text_envelope(c, n, AI_KEY_AAD)?;
                let text =
                    String::from_utf8(plain.to_vec()).map_err(|_| DomainError::internal())?;
                Some(Zeroizing::new(text))
            }
            _ => None,
        };
        let has_api_key = decrypted_key.is_some();
        let (env_u, env_m, _) = crate::ai_reviewer::resolve_ai_env_fallback();
        let env_fallback_configured = env_u.is_some() && env_m.is_some();
        Ok((
            ExperimentalApprovalSettingsView {
                enabled,
                ai_enabled,
                endpoint_url,
                model,
                has_api_key,
                include_redacted_summary,
                env_fallback_configured,
            },
            decrypted_key,
        ))
    }

    pub async fn update_settings(
        &self,
        input: &UpdateExperimentalApprovalSettings,
    ) -> Result<ExperimentalApprovalSettingsView, DomainError> {
        if let Some(url) = &input.endpoint_url
            && !url.trim().is_empty()
        {
            let parsed = url::Url::parse(url.trim())
                .map_err(|_| DomainError::validation("Invalid AI reviewer endpoint URL"))?;
            let loopback = matches!(parsed.host_str(), Some("127.0.0.1" | "localhost" | "[::1]"));
            if !parsed.username().is_empty()
                || parsed.password().is_some()
                || !(parsed.scheme() == "https" || (parsed.scheme() == "http" && loopback))
            {
                return Err(DomainError::validation(
                    "AI reviewer endpoint URL must use HTTPS (or loopback HTTP) without embedded credentials",
                ));
            }
        }
        if let Some(model) = &input.model
            && (model.len() > 128 || model.chars().any(char::is_control))
        {
            return Err(DomainError::validation("Invalid AI reviewer model name"));
        }

        let _guard = timeout(WRITE_LOCK_TIMEOUT, self.writer.lock())
            .await
            .map_err(|_| DomainError::internal())?;
        let (current, existing_key) = self.load_settings().await?;
        let enabled = input.enabled.unwrap_or(current.enabled);
        let ai_enabled = input.ai_enabled.unwrap_or(current.ai_enabled);
        let endpoint_url = input
            .endpoint_url
            .as_ref()
            .map(|s| s.trim().to_owned())
            .unwrap_or(current.endpoint_url);
        let model = input
            .model
            .as_ref()
            .map(|s| s.trim().to_owned())
            .unwrap_or(current.model);
        let include_redacted_summary = input
            .include_redacted_summary
            .unwrap_or(current.include_redacted_summary);

        let next_key: Option<Zeroizing<String>> = if input.clear_api_key {
            None
        } else if let Some(provided) = &input.api_key {
            if provided.trim().is_empty() {
                None
            } else {
                Some(Zeroizing::new(provided.trim().to_owned()))
            }
        } else {
            existing_key
        };

        let (ct, nonce) = if let Some(secret) = &next_key {
            let (c, n) = self
                .keyring
                .encrypt_text_envelope(secret.as_bytes(), AI_KEY_AAD)?;
            (Some(c), Some(n))
        } else {
            (None, None)
        };

        let (now, _) = fmt_now();
        timeout(
            QUERY_TIMEOUT,
            sqlx::query(
                "UPDATE approval_settings SET enabled = $1, ai_enabled = $2, ai_endpoint_url = $3, ai_model = $4, ai_api_key_ciphertext = $5, ai_api_key_nonce = $6, ai_include_redacted_summary = $7, updated_at = $8 WHERE id = 1",
            )
            .bind(i64::from(enabled))
            .bind(i64::from(ai_enabled))
            .bind(&endpoint_url)
            .bind(&model)
            .bind(ct)
            .bind(nonce)
            .bind(i64::from(include_redacted_summary))
            .bind(&now)
            .execute(&self.pool),
        )
        .await
        .map_err(|_| DomainError::internal())?
        .map_err(db_err)?;

        let (env_u, env_m, _) = crate::ai_reviewer::resolve_ai_env_fallback();
        let env_fallback_configured = env_u.is_some() && env_m.is_some();
        Ok(ExperimentalApprovalSettingsView {
            enabled,
            ai_enabled,
            endpoint_url,
            model,
            has_api_key: next_key.is_some(),
            include_redacted_summary,
            env_fallback_configured,
        })
    }

    pub async fn ai_config(
        &self,
    ) -> Result<(AiReviewerConfig, Option<Zeroizing<String>>), DomainError> {
        let (view, key) = self.load_settings().await?;
        Ok((
            AiReviewerConfig {
                ai_enabled: view.ai_enabled,
                endpoint_url: view.endpoint_url,
                model: view.model,
                include_redacted_summary: view.include_redacted_summary,
            },
            key,
        ))
    }

    pub async fn list_templates(
        &self,
        owner: &ApprovalPrincipal,
    ) -> Result<Vec<PermissionTemplate>, DomainError> {
        let mut out = builtin_templates();
        let rows = timeout(
            QUERY_TIMEOUT,
            sqlx::query(
                "SELECT template_id, version, name, family, rules_json, created_at FROM permission_template_versions WHERE owner_issuer = $1 AND owner_subject = $2 ORDER BY template_id ASC, version DESC",
            )
            .bind(&owner.issuer)
            .bind(&owner.subject)
            .fetch_all(&self.pool),
        )
        .await
        .map_err(|_| DomainError::internal())?
        .map_err(db_err)?;

        for row in rows {
            let id: String = row.try_get(0).map_err(db_err)?;
            let version = row.try_get::<i64, _>(1).map_err(db_err)? as u32;
            let name: String = row.try_get(2).map_err(db_err)?;
            let family: String = row.try_get(3).map_err(db_err)?;
            let rules_raw: String = row.try_get(4).map_err(db_err)?;
            let created_at: String = row.try_get(5).map_err(db_err)?;
            let rules: PermissionRules =
                serde_json::from_str(&rules_raw).map_err(|_| DomainError::internal())?;
            out.push(PermissionTemplate {
                id,
                family,
                name,
                version,
                builtin: false,
                created_at: Some(created_at),
                rules,
            });
        }
        Ok(out)
    }

    pub async fn publish_template(
        &self,
        owner: &ApprovalPrincipal,
        template_id: Option<&str>,
        name: &str,
        family: &str,
        rules: &PermissionRules,
    ) -> Result<PermissionTemplate, DomainError> {
        let trimmed_name = name.trim();
        if trimmed_name.is_empty()
            || trimmed_name.chars().count() > 80
            || trimmed_name.chars().any(char::is_control)
        {
            return Err(DomainError::validation(
                "Template name must be 1..=80 characters without control characters",
            ));
        }
        rules.validate(family)?;
        if let Some(id) = template_id
            && builtin_templates().iter().any(|b| b.id == id)
        {
            return Err(DomainError::conflict(
                "Built-in permission templates cannot be overwritten",
            ));
        }

        let _guard = timeout(WRITE_LOCK_TIMEOUT, self.writer.lock())
            .await
            .map_err(|_| DomainError::internal())?;
        let mut tx = timeout(QUERY_TIMEOUT, self.pool.begin())
            .await
            .map_err(|_| DomainError::internal())?
            .map_err(db_err)?;

        let (id, next_version, created_at) = if let Some(existing_id) = template_id {
            let row = sqlx::query(
                "SELECT family, latest_version, created_at FROM permission_templates WHERE owner_issuer = $1 AND owner_subject = $2 AND template_id = $3",
            )
            .bind(&owner.issuer)
            .bind(&owner.subject)
            .bind(existing_id)
            .fetch_optional(&mut *tx)
            .await
            .map_err(db_err)?
            .ok_or_else(|| DomainError::not_found("Permission template not found"))?;
            let existing_family: String = row.try_get(0).map_err(db_err)?;
            if existing_family != family {
                return Err(DomainError::validation(
                    "Cannot change protocol family of an existing permission template",
                ));
            }
            let latest = row.try_get::<i64, _>(1).map_err(db_err)? as u32;
            let created: String = row.try_get(2).map_err(db_err)?;
            let (now, _) = fmt_now();
            sqlx::query(
                "UPDATE permission_templates SET name = $1, latest_version = $2, updated_at = $3 WHERE owner_issuer = $4 AND owner_subject = $5 AND template_id = $6",
            )
            .bind(trimmed_name)
            .bind(i64::from(latest + 1))
            .bind(&now)
            .bind(&owner.issuer)
            .bind(&owner.subject)
            .bind(existing_id)
            .execute(&mut *tx)
            .await
            .map_err(db_err)?;
            (existing_id.to_owned(), latest + 1, created)
        } else {
            let new_id = Uuid::now_v7().to_string();
            let (now, _) = fmt_now();
            sqlx::query(
                "INSERT INTO permission_templates (owner_issuer, owner_subject, template_id, family, name, latest_version, created_at, updated_at) VALUES ($1, $2, $3, $4, $5, 1, $6, $6)",
            )
            .bind(&owner.issuer)
            .bind(&owner.subject)
            .bind(&new_id)
            .bind(family)
            .bind(trimmed_name)
            .bind(&now)
            .execute(&mut *tx)
            .await
            .map_err(db_err)?;
            (new_id, 1, now)
        };

        let (version_time, _) = fmt_now();
        let rules_json = serde_json::to_string(rules).map_err(|_| DomainError::internal())?;
        sqlx::query(
            "INSERT INTO permission_template_versions (owner_issuer, owner_subject, template_id, version, name, family, rules_json, created_at) VALUES ($1, $2, $3, $4, $5, $6, $7, $8)",
        )
        .bind(&owner.issuer)
        .bind(&owner.subject)
        .bind(&id)
        .bind(i64::from(next_version))
        .bind(trimmed_name)
        .bind(family)
        .bind(&rules_json)
        .bind(&version_time)
        .execute(&mut *tx)
        .await
        .map_err(db_err)?;

        tx.commit().await.map_err(db_err)?;
        let _ = created_at;
        Ok(PermissionTemplate {
            id,
            family: family.to_owned(),
            name: trimmed_name.to_owned(),
            version: next_version,
            builtin: false,
            created_at: Some(version_time),
            rules: rules.clone(),
        })
    }

    pub async fn resolve_template(
        &self,
        owner: &ApprovalPrincipal,
        binding: &TemplateBinding,
        expected_family: &str,
    ) -> Result<PermissionTemplate, DomainError> {
        if binding.version == 0
            || binding.template_id.trim().is_empty()
            || binding.template_id.len() > 128
        {
            return Err(DomainError::validation(
                "Invalid permission template binding",
            ));
        }
        if let Some(builtin) = builtin_templates()
            .into_iter()
            .find(|t| t.id == binding.template_id)
        {
            if builtin.version != binding.version {
                return Err(DomainError::validation("Invalid built-in template version"));
            }
            if builtin.family != expected_family {
                return Err(DomainError::validation(
                    "Bound permission template family does not match application protocol",
                ));
            }
            return Ok(builtin);
        }

        let row = if binding.follow_latest {
            timeout(
                QUERY_TIMEOUT,
                sqlx::query(
                    "SELECT version, name, family, rules_json, created_at FROM permission_template_versions WHERE owner_issuer = $1 AND owner_subject = $2 AND template_id = $3 ORDER BY version DESC LIMIT 1",
                )
                .bind(&owner.issuer)
                .bind(&owner.subject)
                .bind(&binding.template_id)
                .fetch_optional(&self.pool),
            )
            .await
            .map_err(|_| DomainError::internal())?
            .map_err(db_err)?
        } else {
            timeout(
                QUERY_TIMEOUT,
                sqlx::query(
                    "SELECT version, name, family, rules_json, created_at FROM permission_template_versions WHERE owner_issuer = $1 AND owner_subject = $2 AND template_id = $3 AND version = $4",
                )
                .bind(&owner.issuer)
                .bind(&owner.subject)
                .bind(&binding.template_id)
                .bind(i64::from(binding.version))
                .fetch_optional(&self.pool),
            )
            .await
            .map_err(|_| DomainError::internal())?
            .map_err(db_err)?
        }
        .ok_or_else(|| DomainError::not_found("Bound permission template version not found"))?;

        let version = row.try_get::<i64, _>(0).map_err(db_err)? as u32;
        if version < binding.version {
            return Err(DomainError::validation(
                "Invalid permission template version",
            ));
        }
        let name: String = row.try_get(1).map_err(db_err)?;
        let family: String = row.try_get(2).map_err(db_err)?;
        if family != expected_family {
            return Err(DomainError::validation(
                "Bound permission template family does not match application protocol",
            ));
        }
        let rules_raw: String = row.try_get(3).map_err(db_err)?;
        let created_at: String = row.try_get(4).map_err(db_err)?;
        let rules: PermissionRules =
            serde_json::from_str(&rules_raw).map_err(|_| DomainError::internal())?;
        Ok(PermissionTemplate {
            id: binding.template_id.clone(),
            family,
            name,
            version,
            builtin: false,
            created_at: Some(created_at),
            rules,
        })
    }

    pub async fn record_policy_version(
        &self,
        application_id: ConnectorId,
        revision: u64,
        workspace_id: WorkspaceId,
        owner: &ApprovalPrincipal,
        guard_cfg: &ExperimentalApprovalConfig,
    ) -> Result<(), DomainError> {
        let Some(policy) = &guard_cfg.policy else {
            return Ok(());
        };
        let family = policy.family();
        let mut effective = guard_cfg.rules.clone();
        if let Some(binding) = &guard_cfg.template_binding {
            let tpl = self.resolve_template(owner, binding, family).await?;
            effective = effective.tighten(&tpl.rules);
        }
        let policy_json = serde_json::to_string(policy).map_err(|_| DomainError::internal())?;
        let binding_json = guard_cfg
            .template_binding
            .as_ref()
            .map(serde_json::to_string)
            .transpose()
            .map_err(|_| DomainError::internal())?;
        let effective_json =
            serde_json::to_string(&effective).map_err(|_| DomainError::internal())?;
        let (now, _) = fmt_now();

        let _guard = timeout(WRITE_LOCK_TIMEOUT, self.writer.lock())
            .await
            .map_err(|_| DomainError::internal())?;
        timeout(
            QUERY_TIMEOUT,
            sqlx::query(
                "INSERT OR REPLACE INTO policy_versions (application_id, revision, workspace_id, owner_issuer, owner_subject, policy_json, template_binding_json, effective_rules_json, created_at) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)",
            )
            .bind(application_id.to_string())
            .bind(revision as i64)
            .bind(workspace_id.to_string())
            .bind(&owner.issuer)
            .bind(&owner.subject)
            .bind(&policy_json)
            .bind(binding_json)
            .bind(&effective_json)
            .bind(&now)
            .execute(&self.pool),
        )
        .await
        .map_err(|_| DomainError::internal())?
        .map_err(db_err)?;
        Ok(())
    }

    pub async fn policy_owner(
        &self,
        application_id: ConnectorId,
        revision: u64,
    ) -> Option<ApprovalPrincipal> {
        let row = timeout(
            QUERY_TIMEOUT,
            sqlx::query(
                "SELECT owner_issuer, owner_subject FROM policy_versions WHERE application_id = $1 AND revision = $2",
            )
            .bind(application_id.to_string())
            .bind(revision as i64)
            .fetch_optional(&self.pool),
        )
        .await
        .ok()?
        .ok()??;
        let issuer: String = row.try_get(0).ok()?;
        let subject: String = row.try_get(1).ok()?;
        Some(ApprovalPrincipal { issuer, subject })
    }

    /// Group revisions can change independently of an application's connection settings.
    /// Keep one immutable snapshot per guarded session, not one copy per operation.
    pub(crate) async fn record_group_snapshot(
        &self,
        session_id: Uuid,
        owner_workspace_id: WorkspaceId,
        application_id: ConnectorId,
        effective: &EffectiveRules,
    ) -> Result<(), DomainError> {
        let encoded = serde_json::to_string(effective).map_err(|_| DomainError::internal())?;
        let _guard = timeout(WRITE_LOCK_TIMEOUT, self.writer.lock())
            .await
            .map_err(|_| DomainError::internal())?;
        timeout(
            QUERY_TIMEOUT,
            sqlx::query(
                "INSERT INTO session_group_snapshots
                    (session_id, owner_workspace_id, application_id, effective_json)
                 VALUES ($1, $2, $3, $4)",
            )
            .bind(session_id.to_string())
            .bind(owner_workspace_id.to_string())
            .bind(application_id.to_string())
            .bind(encoded)
            .execute(&self.pool),
        )
        .await
        .map_err(|_| DomainError::internal())?
        .map_err(db_err)?;
        Ok(())
    }

    pub async fn record_decision(
        &self,
        input: NewOperationDecision<'_>,
    ) -> Result<Uuid, &'static str> {
        let id = Uuid::now_v7();
        let (ct, nonce) = if let Some(denied_obj) = input.denied_object {
            let plain = serde_json::to_vec(denied_obj).map_err(|_| "audit_write_failed")?;
            let aad = denied_object_aad(input.workspace_id, id);
            let (c, n) = self
                .keyring
                .encrypt_text_envelope(&plain, aad.as_bytes())
                .map_err(|_| "audit_write_failed")?;
            (Some(c), Some(n))
        } else {
            (None, None)
        };
        let review_json = input
            .review
            .map(serde_json::to_string)
            .transpose()
            .map_err(|_| "audit_write_failed")?;
        let (occurred_at, occurred_at_unix) = fmt_now();

        let _guard = timeout(WRITE_LOCK_TIMEOUT, self.writer.lock())
            .await
            .map_err(|_| "audit_write_timeout")?;
        timeout(
            QUERY_TIMEOUT,
            sqlx::query(
                "INSERT INTO operation_decisions (
                    id, workspace_id, session_id, sequence, application_id, application_name,
                    policy_revision, protocol, operation, operation_group, statement_kind,
                    decision, reason, template_id, template_version, review_json,
                    actor_issuer, actor_subject, device_id,
                    denied_object_ciphertext, denied_object_nonce, occurred_at, occurred_at_unix
                ) VALUES (
                    $1, $2, $3, $4, $5, $6,
                    $7, $8, $9, $10, $11,
                    $12, $13, $14, $15, $16,
                    $17, $18, $19,
                    $20, $21, $22, $23
                )",
            )
            .bind(id.to_string())
            .bind(input.workspace_id.to_string())
            .bind(input.session_id.to_string())
            .bind(input.sequence as i64)
            .bind(input.application_id.to_string())
            .bind(input.application_name)
            .bind(input.policy_revision as i64)
            .bind(input.protocol)
            .bind(input.operation)
            .bind(input.operation_group)
            .bind(input.statement_kind)
            .bind(input.decision)
            .bind(input.reason)
            .bind(input.template_id)
            .bind(input.template_version.map(i64::from))
            .bind(review_json)
            .bind(&input.actor.issuer)
            .bind(&input.actor.subject)
            .bind(input.device_id)
            .bind(ct)
            .bind(nonce)
            .bind(&occurred_at)
            .bind(occurred_at_unix)
            .execute(&self.pool),
        )
        .await
        .map_err(|_| "audit_write_timeout")?
        .map_err(|_| "audit_write_failed")?;
        Ok(id)
    }

    pub async fn record_outcome(
        &self,
        operation_id: Uuid,
        outcome: &str,
        row_count: u64,
        byte_count: u64,
        latency_ms: u64,
        delivery_interrupted: bool,
    ) -> Result<(), &'static str> {
        let _guard = timeout(WRITE_LOCK_TIMEOUT, self.writer.lock())
            .await
            .map_err(|_| "audit_write_timeout")?;
        timeout(
            QUERY_TIMEOUT,
            sqlx::query(
                "INSERT OR REPLACE INTO operation_outcomes (operation_id, outcome, row_count, byte_count, latency_ms, delivery_interrupted) VALUES ($1, $2, $3, $4, $5, $6)",
            )
            .bind(operation_id.to_string())
            .bind(outcome)
            .bind(row_count as i64)
            .bind(byte_count as i64)
            .bind(latency_ms as i64)
            .bind(i64::from(delivery_interrupted))
            .execute(&self.pool),
        )
        .await
        .map_err(|_| "audit_write_timeout")?
        .map_err(|_| "audit_write_failed")?;
        Ok(())
    }

    pub async fn list_operations(
        &self,
        workspace_id: WorkspaceId,
        filter: &OperationAuditFilter,
        decrypt_denied_objects: bool,
    ) -> Result<Vec<OperationAuditRecord>, DomainError> {
        self.list_operations_for_viewer(
            workspace_id,
            filter,
            decrypt_denied_objects,
            Some(workspace_id),
        )
        .await
    }

    pub async fn list_operations_for_viewer(
        &self,
        workspace_id: WorkspaceId,
        filter: &OperationAuditFilter,
        decrypt_denied_objects: bool,
        viewer_personal_workspace_id: Option<WorkspaceId>,
    ) -> Result<Vec<OperationAuditRecord>, DomainError> {
        let limit = filter.limit.unwrap_or(50).clamp(1, 200) as i64;
        let offset = filter.offset.unwrap_or(0).min(100_000) as i64;
        let session_str = filter.session_id.map(|s| s.to_string());
        let ws_str = workspace_id.to_string();
        let viewer_ws_str = viewer_personal_workspace_id.map(|w| w.to_string());

        let rows = timeout(
            QUERY_TIMEOUT,
            sqlx::query(
                "SELECT
                    d.id, d.workspace_id, d.session_id, d.sequence, d.application_id, d.application_name,
                    d.policy_revision, d.protocol, d.operation, d.operation_group, d.statement_kind,
                    d.decision, d.reason, d.template_id, d.template_version, d.review_json,
                    d.actor_issuer, d.actor_subject, d.device_id,
                    d.denied_object_ciphertext, d.denied_object_nonce, d.occurred_at,
                    o.outcome, o.row_count, o.byte_count, o.latency_ms, o.delivery_interrupted,
                    g.effective_json, g.owner_workspace_id
                 FROM operation_decisions d
                 LEFT JOIN operation_outcomes o ON o.operation_id = d.id
                 LEFT JOIN session_group_snapshots g ON g.session_id = d.session_id
                     AND g.application_id = d.application_id
                 WHERE d.workspace_id = $1
                   AND (CAST($2 AS TEXT) IS NULL OR d.application_id = $2)
                   AND (CAST($3 AS TEXT) IS NULL OR d.session_id = $3)
                   AND (CAST($4 AS TEXT) IS NULL OR d.decision = $4)
                   AND (CAST($5 AS TEXT) IS NULL OR d.protocol = $5)
                   AND (CAST($6 AS TEXT) IS NULL OR d.id = $6)
                 ORDER BY d.occurred_at_unix DESC, d.sequence DESC
                 LIMIT $7 OFFSET $8",
            )
            .bind(&ws_str)
            .bind(filter.application_id.as_deref())
            .bind(session_str.as_deref())
            .bind(filter.decision.as_deref())
            .bind(filter.protocol.as_deref())
            .bind(filter.operation_id.as_deref().filter(|s| !s.trim().is_empty()))
            .bind(limit)
            .bind(offset)
            .fetch_all(&self.pool),
        )
        .await
        .map_err(|_| DomainError::internal())?
        .map_err(db_err)?;

        let mut records = Vec::with_capacity(rows.len());
        for row in rows {
            let id_str: String = row.try_get(0).map_err(db_err)?;
            let denied_ct: Option<String> = row.try_get(19).map_err(db_err)?;
            let denied_nonce: Option<String> = row.try_get(20).map_err(db_err)?;
            let denied_object = if decrypt_denied_objects
                && let (Some(ct), Some(nonce), Ok(parsed_id)) = (
                    denied_ct.as_deref(),
                    denied_nonce.as_deref(),
                    Uuid::parse_str(&id_str),
                ) {
                let aad = denied_object_aad(workspace_id, parsed_id);
                self.keyring
                    .decrypt_text_envelope(ct, nonce, aad.as_bytes())
                    .ok()
                    .and_then(|(plain, _)| serde_json::from_slice::<DeniedObject>(&plain).ok())
            } else {
                None
            };
            let review = row
                .try_get::<Option<String>, _>(15)
                .map_err(db_err)?
                .and_then(|s| serde_json::from_str::<Value>(&s).ok());
            let outcome = row
                .try_get::<Option<String>, _>(22)
                .map_err(db_err)?
                .unwrap_or_else(|| {
                    if row.try_get::<String, _>(11).unwrap_or_default() == "deny" {
                        "not_sent".into()
                    } else {
                        "pending".into()
                    }
                });
            let delivery_interrupted = row
                .try_get::<Option<i64>, _>(26)
                .map_err(db_err)?
                .unwrap_or(0)
                != 0;
            let owner_ws_str: Option<String> = row.try_get(28).map_err(db_err)?;
            let mut effective: Option<EffectiveRules> = row
                .try_get::<Option<String>, _>(27)
                .map_err(db_err)?
                .map(|s| serde_json::from_str(&s))
                .transpose()
                .map_err(|_| DomainError::internal())?;
            if let (Some(eff), Some(owner_ws)) = (&mut effective, owner_ws_str.as_deref())
                && owner_ws != ws_str
                && viewer_ws_str.as_deref() != Some(owner_ws)
            {
                for src in &mut eff.sources {
                    if src.group_id.is_some() {
                        src.group_name = None;
                    }
                }
            }
            records.push(OperationAuditRecord {
                id: id_str,
                workspace_id: row.try_get(1).map_err(db_err)?,
                session_id: row.try_get(2).map_err(db_err)?,
                sequence: row.try_get(3).map_err(db_err)?,
                application_id: row.try_get(4).map_err(db_err)?,
                application_name: row.try_get(5).map_err(db_err)?,
                policy_revision: row.try_get(6).map_err(db_err)?,
                protocol: row.try_get(7).map_err(db_err)?,
                operation: row.try_get(8).map_err(db_err)?,
                operation_group: row.try_get(9).map_err(db_err)?,
                statement_kind: row.try_get(10).map_err(db_err)?,
                decision: row.try_get(11).map_err(db_err)?,
                reason: row.try_get(12).map_err(db_err)?,
                template_id: row.try_get(13).map_err(db_err)?,
                template_version: row.try_get(14).map_err(db_err)?,
                effective,
                review,
                actor_issuer: row.try_get(16).map_err(db_err)?,
                actor_subject: row.try_get(17).map_err(db_err)?,
                device_id: row.try_get(18).map_err(db_err)?,
                denied_object,
                outcome,
                row_count: row.try_get(23).map_err(db_err)?,
                byte_count: row.try_get(24).map_err(db_err)?,
                latency_ms: row.try_get(25).map_err(db_err)?,
                delivery_interrupted,
                occurred_at: row.try_get(21).map_err(db_err)?,
            });
        }
        Ok(records)
    }
}
