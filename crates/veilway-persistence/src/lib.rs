//! SQLite and PostgreSQL repositories for control-plane resources and audit.
//!
//! Repositories never return secret material: client keys and legacy opaque
//! credentials use SHA-256 hashes; JWT grants retain claims, never raw tokens.

pub mod admin_auth;
mod agent_identity;
mod audit_context;
pub mod execution_logs;
pub use audit_context::AuditFilter;
pub mod applications;
mod capability_quota;
pub mod credential_encryption;
mod migration_lock;
pub mod proposals;
pub mod ssh_console;
pub mod store;
mod workspace_authority;
pub mod workspace_members;

pub use admin_auth::{
    AdminAuthEvent, AdminLogin, AdminMutationContext, AdminSession, CapabilityRevocation,
};
pub use credential_encryption::MasterKey;
pub use store::DatabaseStore;
/// Compatibility name for existing local deployments and integration tests.
pub type SqliteStore = DatabaseStore;

use sqlx::any::{AnyConnectOptions, AnyPoolOptions};
use sqlx::sqlite::SqliteConnectOptions;
use sqlx::{Any, Pool};
use std::str::FromStr;
use std::time::Duration;
use veilway_domain::DomainError;

/// Create a bounded pool and apply the selected database's migrations.
///
/// Accepts SQLite development URLs and `postgres://`/`postgresql://` URLs.
/// PostgreSQL TLS options (including `sslmode=verify-full` and `sslrootcert`)
/// are passed to SQLx unchanged. URLs and driver errors are never included in
/// public errors or logs because they can contain database credentials.
pub async fn connect_and_migrate(url: &str) -> Result<Pool<Any>, DomainError> {
    sqlx::any::install_default_drivers();
    let sqlite = url.starts_with("sqlite:");
    let options = if sqlite {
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
        Ok(options)
    } else if url.starts_with("postgres://") || url.starts_with("postgresql://") {
        AnyConnectOptions::from_str(url)
    } else {
        return Err(DomainError::validation(
            "database URL must use sqlite, postgres or postgresql",
        ));
    }
    .map_err(|_| DomainError::validation("invalid database URL"))?;

    let memory = sqlite
        && options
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
                if sqlite {
                    // Apply per connection, including replacements opened by
                    // the pool after migration. These are not serialized in
                    // SqliteConnectOptions::to_url_lossy().
                    sqlx::query("PRAGMA foreign_keys = ON")
                        .execute(&mut *connection)
                        .await?;
                    sqlx::query("PRAGMA busy_timeout = 5000")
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
    // PostgreSQL uses SQLx's advisory migration lock. SQLite's SQLx lock is a
    // no-op, so serialize connection initialization and migrations ourselves.
    let _migration_lock = if sqlite {
        Some(migration_lock::MigrationLock::acquire(&options, memory).await?)
    } else {
        None
    };
    let pool = pool_options.connect_with(options).await.map_err(|_| {
        tracing::error!("failed to connect to database");
        DomainError::internal()
    })?;

    let migrations = if sqlite {
        sqlx::migrate!("./migrations")
    } else {
        sqlx::migrate!("./migrations-postgres")
    };
    migrations.run(&pool).await.map_err(|_| {
        tracing::error!("database migration failed");
        DomainError::internal()
    })?;

    Ok(pool)
}

pub mod device_enrollments;
