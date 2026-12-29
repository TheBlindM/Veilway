//! SQLx's SQLite migrator has no locking of its own. Hold a lock before
//! connecting, because connection initialization can also write to a new file.

use std::fs::{File, OpenOptions, TryLockError};
use std::io;
use std::path::{Path, PathBuf};
use std::str::FromStr;
use std::time::Duration;

use sqlx::any::AnyConnectOptions;
use sqlx::sqlite::SqliteConnectOptions;
use tokio::sync::{Mutex, MutexGuard};
use veilway_domain::DomainError;

const LOCK_TIMEOUT: Duration = Duration::from_secs(10);
const LOCK_POLL_INTERVAL: Duration = Duration::from_millis(25);
static MEMORY_MIGRATIONS: Mutex<()> = Mutex::const_new(());

pub(crate) enum MigrationLock {
    File { _file: File },
    Memory { _guard: MutexGuard<'static, ()> },
}

impl MigrationLock {
    pub(crate) async fn acquire(
        options: &AnyConnectOptions,
        memory: bool,
    ) -> Result<Self, DomainError> {
        let native = SqliteConnectOptions::from_str(options.database_url.as_str())
            .map_err(|_| DomainError::validation("invalid SQLite database URL"))?;
        // SQLx wraps filenames in a new file: URI when these options are set.
        // Its percent-encoding then preserves any original file: prefix as a
        // literal part of the filename, instead of interpreting it as a URI.
        let wrapped_uri = options.database_url.query_pairs().any(|(key, value)| {
            key == "vfs" || (key == "immutable" && matches!(value.as_ref(), "1" | "true"))
        });
        let path = database_path(native.get_filename(), wrapped_uri).map_err(lock_error)?;
        if memory || path.as_deref() == Some(Path::new(":memory:")) {
            let guard = tokio::time::timeout(LOCK_TIMEOUT, MEMORY_MIGRATIONS.lock())
                .await
                .map_err(|_| lock_error(io::ErrorKind::TimedOut.into()))?;
            return Ok(Self::Memory { _guard: guard });
        }
        let path = path.ok_or_else(|| lock_error(io::ErrorKind::InvalidInput.into()))?;
        let path = sidecar_path(&path).map_err(lock_error)?;
        let file = open_private_lock(&path).map_err(lock_error)?;
        tokio::time::timeout(LOCK_TIMEOUT, async {
            loop {
                match file.try_lock() {
                    Ok(()) => return Ok(()),
                    Err(TryLockError::WouldBlock) => tokio::time::sleep(LOCK_POLL_INTERVAL).await,
                    Err(TryLockError::Error(error)) => return Err(error),
                }
            }
        })
        .await
        .map_err(|_| lock_error(io::ErrorKind::TimedOut.into()))?
        .map_err(lock_error)?;
        // Closing the descriptor releases the lock, including on cancellation.
        // Never unlink the sidecar: a waiter may already hold its inode open.
        Ok(Self::File { _file: file })
    }
}

/// Hold an exclusive sidecar lock for the lifetime of a running gateway process,
/// ensuring startup recording-size reconciliation and live revocation belong to
/// a single active gateway instance per SQLite database file.
pub async fn lock_gateway(pool: &sqlx::Pool<sqlx::Any>) -> Result<Option<File>, DomainError> {
    let path: String =
        sqlx::query_scalar("SELECT file FROM pragma_database_list WHERE name = 'main'")
            .fetch_one(pool)
            .await
            .map_err(|_| DomainError::internal())?;
    if path.is_empty() || path == ":memory:" {
        return Ok(None);
    }
    let mut name = Path::new(&path)
        .canonicalize()
        .map_err(gateway_lock_error)?
        .into_os_string();
    name.push(".veilway-gateway.lock");
    let file = open_private_lock(Path::new(&name)).map_err(gateway_lock_error)?;
    file.try_lock().map_err(|err| match err {
        std::fs::TryLockError::WouldBlock => {
            DomainError::conflict("This database already has a running Veilway gateway")
        }
        std::fs::TryLockError::Error(io_err) => gateway_lock_error(io_err),
    })?;
    Ok(Some(file))
}

fn lock_error(_: io::Error) -> DomainError {
    // Both paths and OS errors can contain operator-supplied credentials.
    tracing::error!("failed to acquire SQLite migration lock");
    DomainError::internal()
}

fn gateway_lock_error(_: io::Error) -> DomainError {
    tracing::error!("failed to acquire gateway process lock");
    DomainError::internal()
}

fn database_path(filename: &Path, wrapped_uri: bool) -> io::Result<Option<PathBuf>> {
    let filename = filename.to_str().ok_or(io::ErrorKind::InvalidInput)?;
    let Some(uri) = filename.strip_prefix("file:").filter(|_| !wrapped_uri) else {
        return Ok(Some(PathBuf::from(filename)));
    };
    // SQLx already decoded the outer SQLite URL. SQLite itself decodes the
    // remaining file: URI once more, and ignores its query and fragment.
    let uri = uri.split(['?', '#']).next().unwrap_or_default();
    let path = if let Some(authority_and_path) = uri.strip_prefix("//") {
        let (authority, path) = authority_and_path
            .split_once('/')
            .ok_or(io::ErrorKind::InvalidInput)?;
        if !authority.is_empty() && authority != "localhost" {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        format!("/{path}")
    } else {
        uri.to_owned()
    };
    if path.is_empty() {
        return Ok(None);
    }
    // Reuse the native parser's percent-decoder without treating the decoded
    // filename's query characters as options. The input was split above.
    let decoded = SqliteConnectOptions::from_str(&format!("sqlite:{path}"))
        .map_err(|_| io::ErrorKind::InvalidInput)?;
    if path == ":memory:" {
        return Ok(Some(PathBuf::from(":memory:")));
    }
    Ok(Some(decoded.get_filename().to_path_buf()))
}

fn sidecar_path(database: &Path) -> io::Result<PathBuf> {
    let canonical = match database.canonicalize() {
        Ok(path) => path,
        Err(error) if error.kind() == io::ErrorKind::NotFound => {
            // Resolve a configured, existing parent; never create directories
            // as a side effect of interpreting an operator's database URL.
            let parent = database
                .parent()
                .filter(|parent| !parent.as_os_str().is_empty())
                .unwrap_or(Path::new("."))
                .canonicalize()?;
            parent.join(database.file_name().ok_or(io::ErrorKind::InvalidInput)?)
        }
        Err(error) => return Err(error),
    };
    let mut name = canonical.into_os_string();
    name.push(".veilway-migration.lock");
    Ok(PathBuf::from(name))
}

fn open_private_lock(path: &Path) -> io::Result<File> {
    let mut options = OpenOptions::new();
    options.read(true).write(true).create(true).truncate(false);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    }
    let file = options.open(path)?;
    let metadata = file.metadata()?;
    if !metadata.is_file() {
        return Err(io::ErrorKind::PermissionDenied.into());
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        // SAFETY: geteuid takes no arguments and has no preconditions.
        let owner = unsafe { libc::geteuid() };
        if metadata.uid() != owner || metadata.permissions().mode() & 0o077 != 0 {
            return Err(io::ErrorKind::PermissionDenied.into());
        }
    }
    Ok(file)
}
