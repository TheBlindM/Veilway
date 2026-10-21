//! Trusted Core ownership. This state is never mounted into a plugin.
use std::{
    collections::BTreeSet,
    fs::File,
    path::{Path, PathBuf},
    process::Stdio,
    sync::{Arc, Mutex},
    time::Duration,
};
use tokio::io::AsyncReadExt;
use veilway_domain::{DomainError, ErrorCode};

const OWNER_LABEL: &str = "dev.veilway.owner";
const GENERATION_LABEL: &str = "dev.veilway.generation";
const MANAGED_LABEL: &str = "dev.veilway.managed";
const MAX_OUTPUT_BYTES: u64 = 1024 * 1024;

pub(crate) struct ContainerOwner {
    _lock: File,
    #[cfg(unix)]
    process_id: u32,
    id: uuid::Uuid,
    generation: uuid::Uuid,
    runtime: PathBuf,
    active: Mutex<BTreeSet<String>>,
}

#[cfg(unix)]
impl Drop for ContainerOwner {
    fn drop(&mut self) {
        use std::os::fd::AsRawFd;
        // Only the last strong owner reference reaches this destructor:
        // in-flight reconciliation and cleanup retain their own Arc leases.
        // A concurrent fork can copy this descriptor before CLOEXEC closes
        // it, so close alone need not release our flock synchronously.
        // A forked child's copied Rust owner must never unlock the parent's
        // still-live lease if that child drops the copy before exec.
        if self.process_id != std::process::id() {
            return;
        }
        loop {
            // SAFETY: this owner still owns a valid file descriptor. Unlock
            // uses the same flock API as acquisition and does not unlink it.
            if unsafe { libc::flock(self._lock.as_raw_fd(), libc::LOCK_UN) } == 0 {
                break;
            }
            if std::io::Error::last_os_error().kind() != std::io::ErrorKind::Interrupted {
                tracing::warn!("container recovery lease could not be explicitly unlocked");
                break;
            }
        }
    }
}

impl ContainerOwner {
    #[cfg(unix)]
    pub(crate) fn open(directory: &Path, runtime: PathBuf) -> Result<Self, DomainError> {
        use std::{
            fs::{self, DirBuilder, OpenOptions},
            io::{Read, Write},
            os::{
                fd::AsRawFd,
                unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt},
            },
        };
        let invalid = || {
            DomainError::validation(
                "container recovery state must be a private, owned directory and regular file",
            )
        };
        DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(directory)
            .map_err(|_| invalid())?;
        let metadata = fs::symlink_metadata(directory).map_err(|_| invalid())?;
        // SAFETY: geteuid has no preconditions.
        let uid = unsafe { libc::geteuid() };
        if !metadata.is_dir() || metadata.uid() != uid || metadata.mode() & 0o077 != 0 {
            return Err(invalid());
        }
        let path = directory.join("owner.json");
        let mut options = OpenOptions::new();
        options
            .read(true)
            .write(true)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
        let (mut file, created) = match options.clone().create_new(true).open(&path) {
            Ok(file) => (file, true),
            Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {
                (options.open(&path).map_err(|_| invalid())?, false)
            }
            Err(_) => return Err(invalid()),
        };
        let metadata = file.metadata().map_err(|_| invalid())?;
        if !metadata.is_file()
            || metadata.uid() != uid
            || metadata.mode() & 0o077 != 0
            || metadata.nlink() != 1
            || metadata.len() > 1024
        {
            return Err(invalid());
        }
        // SAFETY: file owns a valid descriptor for the entire lease. Explicit
        // unlock in Drop handles forked duplicates; process death closes the
        // descriptor as a crash fallback. Never unlink this inode.
        if unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } != 0 {
            return Err(DomainError::validation(
                "container recovery state is already in use or cannot be locked",
            ));
        }
        let id = if created {
            let id = uuid::Uuid::new_v4();
            let bytes = serde_json::to_vec(&id).map_err(|_| DomainError::internal())?;
            file.write_all(&bytes)
                .and_then(|()| file.sync_all())
                .map_err(|_| invalid())?;
            File::open(directory)
                .and_then(|parent| parent.sync_all())
                .map_err(|_| invalid())?;
            id
        } else {
            let mut bytes = Vec::new();
            Read::by_ref(&mut file)
                .take(1025)
                .read_to_end(&mut bytes)
                .map_err(|_| invalid())?;
            // Truncated/corrupt state must not silently become a new owner.
            serde_json::from_slice::<uuid::Uuid>(&bytes).map_err(|_| {
                DomainError::validation("container recovery owner identity is corrupt")
            })?
        };
        if id.is_nil() || runtime.as_os_str().is_empty() {
            return Err(DomainError::validation(
                "container recovery owner or runtime is invalid",
            ));
        }
        Ok(Self {
            _lock: file,
            process_id: std::process::id(),
            id,
            generation: uuid::Uuid::new_v4(),
            runtime,
            active: Mutex::new(BTreeSet::new()),
        })
    }

    #[cfg(not(unix))]
    pub(crate) fn open(_directory: &Path, _runtime: PathBuf) -> Result<Self, DomainError> {
        Err(DomainError::validation(
            "container recovery requires Unix ownership and file locks",
        ))
    }

    pub(crate) fn register(&self, runtime: &Path, name: &str) -> Result<Vec<String>, DomainError> {
        if runtime != self.runtime {
            return Err(DomainError::validation(
                "container runtime must match the recovery owner runtime",
            ));
        }
        self.active
            .lock()
            .map_err(|_| DomainError::internal())?
            .insert(name.to_owned());
        Ok(vec![
            format!("--label={MANAGED_LABEL}=v1"),
            format!("--label={OWNER_LABEL}={}", self.id),
            format!("--label={GENERATION_LABEL}={}", self.generation),
        ])
    }

    pub(crate) fn retire(self: Arc<Self>, name: String) {
        if let Ok(mut active) = self.active.lock() {
            active.remove(&name);
        }
        // Keep the file lock until cleanup finishes, even if Host and Tokio
        // are dropped. No new Core may claim this owner during the worker.
        let _ = std::thread::Builder::new().name("owned-container-cleanup".into()).spawn(move || {
            let Ok(runtime) = tokio::runtime::Builder::new_current_thread().enable_all().build() else { return; };
            if runtime.block_on(self.remove_owned(&name)).is_err() {
                tracing::warn!(container = %name, "owned container cleanup deferred to reconciliation");
            }
        });
    }

    pub(crate) fn start_reconciler(self: &Arc<Self>) {
        let owner = Arc::downgrade(self);
        tokio::spawn(async move {
            loop {
                // Only a Weak is held while idle. Never create a Host/task
                // cycle or keep an unused owner lock indefinitely.
                tokio::time::sleep(Duration::from_secs(5)).await;
                let Some(owner) = owner.upgrade() else {
                    break;
                };
                if let Err(error) = owner.reconcile().await {
                    tracing::warn!(error = %error, "plugin container reconciliation will retry");
                }
            }
        });
    }

    pub(crate) async fn reconcile(&self) -> Result<(), DomainError> {
        tokio::time::timeout(Duration::from_secs(30), async {
            let bytes = self
                .command(&[
                    "ps",
                    "--all",
                    "--quiet",
                    "--no-trunc",
                    "--filter",
                    &format!("label={OWNER_LABEL}={}", self.id),
                    "--filter",
                    &format!("label={MANAGED_LABEL}=v1"),
                ])
                .await?;
            let text = std::str::from_utf8(&bytes).map_err(|_| unavailable())?;
            let ids = text.split_whitespace().collect::<Vec<_>>();
            if ids.len() > 4096 || ids.iter().any(|id| !valid_id(id)) {
                return Err(unavailable());
            }
            for id in ids {
                self.remove_owned(id).await?;
            }
            Ok(())
        })
        .await
        .map_err(|_| unavailable())?
    }

    async fn remove_owned(&self, reference: &str) -> Result<(), DomainError> {
        let bytes = match self
            .command(&["inspect", "--format", "{{json .}}", reference])
            .await
        {
            Ok(bytes) => bytes,
            Err(error) => {
                // --rm may win the race. Confirm absence; a daemon outage
                // is not evidence of removal and must fail/retry.
                return if self.is_absent(reference).await? {
                    Ok(())
                } else {
                    Err(error)
                };
            }
        };
        let data: serde_json::Value = serde_json::from_slice(&bytes).map_err(|_| unavailable())?;
        let labels = &data["Config"]["Labels"];
        let id = data["Id"].as_str().ok_or_else(unavailable)?;
        let name = data["Name"]
            .as_str()
            // Docker prefixes names with `/`; Podman returns the bare name.
            // Strip at most one slash so malformed names still fail below.
            .map(|value| value.strip_prefix('/').unwrap_or(value))
            .ok_or_else(unavailable)?;
        let uuid = name
            .strip_prefix("veilway-plugin-")
            .and_then(|value| uuid::Uuid::parse_str(value).ok());
        let generation = labels[GENERATION_LABEL]
            .as_str()
            .and_then(|value| uuid::Uuid::parse_str(value).ok());
        if !valid_id(id)
            || (valid_id(reference) && id != reference)
            || (!valid_id(reference) && name != reference)
            || uuid.is_none_or(|uuid| name != format!("veilway-plugin-{uuid}"))
            || generation.is_none_or(|value| value.is_nil())
            || labels[MANAGED_LABEL].as_str() != Some("v1")
            || labels[OWNER_LABEL].as_str() != Some(self.id.to_string().as_str())
        {
            // Labels are defense in depth, not an authentication boundary
            // against operators who already control the container daemon.
            return Ok(());
        }
        if self
            .active
            .lock()
            .map_err(|_| DomainError::internal())?
            .contains(name)
        {
            return Ok(());
        }
        // Names can be reused; immutable full IDs cannot. Never rm by a
        // broad filter, label alone, guessed prefix, or global prune.
        match self.command(&["rm", "--force", "--volumes", id]).await {
            Ok(_) => Ok(()),
            Err(error) => {
                if self.is_absent(id).await? {
                    Ok(())
                } else {
                    Err(error)
                }
            }
        }
    }

    async fn is_absent(&self, reference: &str) -> Result<bool, DomainError> {
        let filter = if valid_id(reference) {
            format!("id={reference}")
        } else {
            format!("name=^/{reference}$")
        };
        let bytes = self
            .command(&["ps", "--all", "--quiet", "--no-trunc", "--filter", &filter])
            .await?;
        Ok(bytes.iter().all(u8::is_ascii_whitespace))
    }

    async fn command(&self, args: &[&str]) -> Result<Vec<u8>, DomainError> {
        let mut child = tokio::process::Command::new(&self.runtime)
            .args(args)
            .env_clear()
            .env("PATH", "/usr/local/bin:/usr/bin:/bin")
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .kill_on_drop(true)
            .spawn()
            .map_err(|_| unavailable())?;
        let mut stdout = child
            .stdout
            .take()
            .ok_or_else(unavailable)?
            .take(MAX_OUTPUT_BYTES + 1);
        let result = tokio::time::timeout(Duration::from_secs(5), async {
            let mut bytes = Vec::new();
            stdout
                .read_to_end(&mut bytes)
                .await
                .map_err(|_| unavailable())?;
            if bytes.len() > MAX_OUTPUT_BYTES as usize {
                return Err(unavailable());
            }
            if !child.wait().await.map_err(|_| unavailable())?.success() {
                return Err(unavailable());
            }
            Ok(bytes)
        })
        .await
        .unwrap_or_else(|_| Err(unavailable()));
        if result.is_err() {
            let _ = child.kill().await;
            let _ = child.wait().await;
        }
        result
    }
}

fn valid_id(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}
fn unavailable() -> DomainError {
    DomainError::new(
        ErrorCode::RetryLater,
        "container recovery could not verify the configured daemon state",
    )
}
