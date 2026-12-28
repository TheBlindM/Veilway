//! SQLite repositories for control-plane resources and audit.
//!
//! Repositories never return secret material: client keys and legacy opaque
//! credentials use SHA-256 hashes; JWT grants retain claims, never raw tokens.

pub mod account_security;
pub mod admin_auth;
mod agent_identity;
mod audit_context;
pub mod connection_audit;
pub mod execution_logs;
pub mod live_feed;
pub mod onboarding;
pub use audit_context::AuditFilter;
pub mod applications;
mod capability_quota;
pub mod credential_encryption;
mod migration_lock;
pub mod operation_audit;
mod revocations;
pub use migration_lock::lock_gateway;
pub mod secret_backends;
pub mod session_recording;
pub mod store;
mod workspace_authority;
pub mod workspace_members;

pub use admin_auth::{AdminAuthEvent, AdminLogin, AdminMutationContext, AdminSession};
pub use applications::jump_assets::schedule::{
    JumpSyncCredential, JumpSyncPlan, JumpSyncSchedule, JumpSyncWrite,
};
pub use applications::jump_assets::{
    JumpAsset, JumpAssetChange, JumpAssetInput, JumpAssetSyncResult,
};
pub use credential_encryption::{Keyring, MASTER_KEY_ENV, MASTER_KEY_OLD_ENV, MasterKey};
pub use store::DatabaseStore;
/// Compatibility name for existing local deployments and integration tests.
pub type SqliteStore = DatabaseStore;

use sqlx::any::{AnyConnectOptions, AnyPoolOptions};
use sqlx::sqlite::SqliteConnectOptions;
use sqlx::{Any, Pool};
use std::str::FromStr;
use std::time::Duration;
use veilway_domain::DomainError;

/// Create a bounded SQLite pool and apply the control-plane migrations.
/// URLs and driver errors are never returned because they may contain secrets.
/// PostgreSQL control-plane storage was retired by ADR-0023; PostgreSQL
/// applications accessed through the native proxy are independent of this store.
pub async fn connect_and_migrate(url: &str) -> Result<Pool<Any>, DomainError> {
    if !url.starts_with("sqlite:") {
        return Err(DomainError::validation(
            "control-plane storage requires a SQLite database URL",
        ));
    }
    sqlx::any::install_default_drivers();
    // Validate with the native parser. Do not use to_url_lossy(): SQLx
    // 0.8 panics when serializing its generated `file:...` memory name.
    let native = SqliteConnectOptions::from_str(url)
        .map_err(|_| DomainError::validation("invalid SQLite database URL"))?;
    let mut options = if matches!(
        url.split('?').next(),
        Some("sqlite::memory:" | "sqlite://:memory:")
    ) {
        // Any reconnects from a URL for every pool connection. An unnamed
        // :memory: URL would create a different database per connection.
        AnyConnectOptions::from_str(&format!(
            "sqlite:file:veilway-memory-{}?mode=memory&cache=shared",
            uuid::Uuid::new_v4()
        ))
        .map_err(|_| DomainError::internal())?
    } else {
        AnyConnectOptions::from_str(url)
            .map_err(|_| DomainError::validation("invalid SQLite database URL"))?
    };
    let memory = options
        .database_url
        .query_pairs()
        .any(|(key, value)| key == "mode" && value == "memory");
    if memory && !native.get_filename().to_string_lossy().starts_with("file:") {
        // Named memory URLs need SQLite's file: URI syntax too; merely
        // setting SQLITE_OPEN_MEMORY does not share a plain filename.
        let raw_filename = url
            .trim_start_matches("sqlite://")
            .trim_start_matches("sqlite:")
            .split('?')
            .next()
            .unwrap_or_default();
        let filename = if raw_filename.is_empty() {
            format!("veilway-memory-{}", uuid::Uuid::new_v4())
        } else {
            raw_filename.to_string()
        };
        options = AnyConnectOptions::from_str(&format!(
            "sqlite:file:{filename}?{}",
            options.database_url.query().unwrap_or_default()
        ))
        .map_err(|_| DomainError::validation("invalid SQLite database URL"))?;
    } else if !options
        .database_url
        .query_pairs()
        .any(|(key, _)| key == "mode")
    {
        options
            .database_url
            .query_pairs_mut()
            .append_pair("mode", "rwc");
    }
    let memory = options
        .database_url
        .query_pairs()
        .any(|(key, value)| key == "mode" && value == "memory");
    let private_memory = memory
        && options
            .database_url
            .query_pairs()
            .any(|(key, value)| key == "cache" && value == "private");
    let mut pool_options = AnyPoolOptions::new()
        .max_connections(5)
        .acquire_timeout(Duration::from_secs(10))
        .after_connect(move |connection, _| {
            Box::pin(async move {
                // Apply to replacements opened after migration as well.
                sqlx::query("PRAGMA foreign_keys = ON")
                    .execute(&mut *connection)
                    .await?;
                sqlx::query("PRAGMA busy_timeout = 5000")
                    .execute(&mut *connection)
                    .await?;
                if !memory {
                    sqlx::query("PRAGMA synchronous = FULL")
                        .execute(&mut *connection)
                        .await?;
                }
                Ok(())
            })
        });
    if memory {
        // A memory database vanishes with its last connection. Do not let the
        // pool's background idle/lifetime reaper erase a running local server.
        pool_options = pool_options
            .min_connections(1)
            .idle_timeout(None)
            .max_lifetime(None);
        if private_memory {
            pool_options = pool_options.max_connections(1);
        }
    }
    // SQLx's SQLite migration lock is a no-op. Serialize initialization and
    // migrations with the existing cross-process file lock.
    let _migration_lock = migration_lock::MigrationLock::acquire(&options, memory).await?;
    let pool = pool_options.connect_with(options).await.map_err(|_| {
        tracing::error!("failed to connect to database");
        DomainError::internal()
    })?;
    if !memory {
        sqlx::query("PRAGMA journal_mode = WAL")
            .execute(&pool)
            .await
            .map_err(|_| {
                tracing::error!("failed to enable SQLite WAL journal mode");
                DomainError::internal()
            })?;
    }

    let migrations = sqlx::migrate!("./migrations");
    migrations.run(&pool).await.map_err(|_| {
        tracing::error!("database migration failed");
        DomainError::internal()
    })?;

    workspace_members::backfill_missing_personal_scopes(&pool).await?;
    Ok(pool)
}

pub mod device_enrollments;
