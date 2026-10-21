//! Local out-of-process PluginHost using versioned newline-delimited JSON over
//! stdio. This is the development/runtime adapter; production package
//! verification and sandbox orchestration can resolve a signed OCI artifact
//! to the same executable seam.

use crate::container_owner::ContainerOwner;
use crate::rpc::{PLUGIN_RPC_VERSION, PluginInvocationStep, PluginRpcRequest, PluginRpcResponse};
use crate::{
    MAX_PLUGIN_ACTION_TIMEOUT_MS, PLUGIN_API_VERSION, PluginBrokerExecution, PluginBrokerRequest,
    PluginBrokerResponse, PluginCredentialBroker, PluginHandle, PluginHealth, PluginHealthStatus,
    PluginHost, PluginInvocationContext, PluginManifest, PluginPackageProvenance, PluginResult,
    sha256_digest,
};
use async_trait::async_trait;
use serde_json::{Value, json};
use std::collections::BTreeMap;
use std::ffi::OsString;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::process::{Child, ChildStdin, ChildStdout, Command};
use tokio::sync::{Mutex, RwLock};
use veilway_domain::{DomainError, ErrorCode};

const MAX_RPC_RESPONSE_BYTES: usize = 1024 * 1024;
const CIRCUIT_FAILURE_THRESHOLD: u32 = 3;
const CIRCUIT_OPEN_DURATION: Duration = Duration::from_secs(30);
const MAX_BROKER_ROUNDS: usize = 8;
const MAX_BROKER_REQUEST_ID_BYTES: usize = 128;
const MAX_BROKER_OPERATION_BYTES: usize = 128;
const MAX_BROKER_TARGET_BYTES: usize = 2048;
const MAX_BROKER_PARAMS: usize = 64;
const MAX_BROKER_PARAM_BYTES: usize = 16 * 1024;

/// Limits applied to every local plugin process.  These are process-level
/// guardrails, not a replacement for a container/VM sandbox: production
/// deployments should still add filesystem, network and syscall isolation.
/// Keeping the policy on the host seam means that a container-backed host can
/// enforce the same contract without changing the plugin registry or MCP
/// gateway.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PluginSandboxPolicy {
    /// CPU time before the kernel terminates the process, when supported.
    pub max_cpu_seconds: Option<u64>,
    /// Address-space limit, when supported.
    pub max_memory_bytes: Option<u64>,
    /// Maximum number of processes/threads, when supported by the platform.
    pub max_processes: Option<u64>,
    /// Request Linux `no_new_privs` before executing plugin code.
    pub no_new_privileges: bool,
    /// Put the child in a new process session where the platform supports it.
    pub isolated_session: bool,
    /// Optional container launcher. `None` preserves the local development
    /// adapter; when set, the launcher is an operator-selected Docker/Podman
    /// runtime and the plugin executable is mounted read-only into a
    /// non-root, network-isolated container.
    pub container: Option<ContainerSandboxPolicy>,
}

impl Default for PluginSandboxPolicy {
    fn default() -> Self {
        #[cfg(target_os = "macos")]
        let max_memory_bytes = None;
        #[cfg(not(target_os = "macos"))]
        let max_memory_bytes = Some(512 * 1024 * 1024);
        Self {
            max_cpu_seconds: Some(60),
            max_memory_bytes,
            max_processes: Some(32),
            no_new_privileges: true,
            isolated_session: true,
            container: None,
        }
    }
}

impl PluginSandboxPolicy {
    fn validate(&self) -> Result<(), DomainError> {
        if self.max_cpu_seconds == Some(0)
            || self.max_memory_bytes == Some(0)
            || self.max_processes == Some(0)
        {
            return Err(DomainError::validation(
                "plugin sandbox limits must be greater than zero",
            ));
        }
        if self
            .max_memory_bytes
            .is_some_and(|bytes| bytes < 16 * 1024 * 1024)
        {
            return Err(DomainError::validation(
                "plugin sandbox memory limit is too small",
            ));
        }
        if let Some(container) = &self.container {
            container.validate()?;
        }
        Ok(())
    }
}

/// Operator-controlled container launcher settings. These values are never
/// accepted from plugin manifests or Agent input. The default profile is
/// deliberately deny-by-default for network, filesystem writes and Linux
/// capabilities; the plugin's only mounted input is its verified executable.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ContainerSandboxPolicy {
    /// Docker, Podman, or an absolute path to an equivalent OCI runtime.
    pub runtime: PathBuf,
    /// Require the selected Docker/Podman daemon to report rootless mode.
    /// Disabled by default; enabled policies recheck before every container start.
    pub require_rootless: bool,
    /// Trusted base image selected by the server operator. It must not be a
    /// mutable tag in production deployment configuration.
    pub image: String,
    /// Numeric uid[:gid] used inside the container. Root is rejected.
    pub user: String,
    /// Disable container networking. Plugin HTTP must use the Core broker.
    pub network_none: bool,
    /// Mount the container root filesystem read-only.
    pub read_only_root: bool,
    /// Optional host seccomp profile passed to the OCI runtime.
    pub seccomp_profile: Option<PathBuf>,
    /// Optional AppArmor profile name.
    pub apparmor_profile: Option<String>,
    /// Writable, bounded tmpfs mounted at `/tmp` for runtimes that require it.
    pub tmpfs_size_bytes: u64,
}

impl ContainerSandboxPolicy {
    pub fn new(runtime: impl Into<PathBuf>, image: impl Into<String>) -> Self {
        Self {
            runtime: runtime.into(),
            require_rootless: false,
            image: image.into(),
            user: "65532:65532".into(),
            network_none: true,
            read_only_root: true,
            seccomp_profile: None,
            apparmor_profile: None,
            tmpfs_size_bytes: 16 * 1024 * 1024,
        }
    }

    /// Verify operator-required runtime security before container operations.
    /// When rootless is required, inspect the configured runtime with the same
    /// cleared environment and fixed PATH used for launch/recovery. Inspection
    /// is bounded to three seconds and 256 KiB; unknown reports fail closed.
    /// Disabled policies return without starting the CLI.
    pub async fn verify_runtime(&self) -> Result<(), DomainError> {
        if self.require_rootless {
            crate::runtime_preflight::verify_rootless(&self.runtime).await?;
        }
        Ok(())
    }

    fn validate(&self) -> Result<(), DomainError> {
        if self.image.trim().is_empty()
            || self.image.chars().any(char::is_control)
            || self.image.chars().any(char::is_whitespace)
            || !is_immutable_image_reference(&self.image)
        {
            return Err(DomainError::validation(
                "container sandbox image is invalid",
            ));
        }
        if self.runtime.as_os_str().is_empty() {
            return Err(DomainError::validation(
                "container sandbox runtime is empty",
            ));
        }
        if !valid_container_user(&self.user) {
            return Err(DomainError::validation(
                "container sandbox user must be a non-root numeric uid[:gid]",
            ));
        }
        if self.tmpfs_size_bytes < 1024 * 1024 {
            return Err(DomainError::validation(
                "container sandbox tmpfs is too small",
            ));
        }
        if self
            .seccomp_profile
            .as_ref()
            .is_some_and(|path| path.as_os_str().is_empty() || !path.is_absolute())
        {
            return Err(DomainError::validation(
                "container sandbox seccomp profile must be an absolute path",
            ));
        }
        if self.apparmor_profile.as_ref().is_some_and(|profile| {
            profile.trim().is_empty() || profile.chars().any(char::is_control)
        }) {
            return Err(DomainError::validation(
                "container sandbox AppArmor profile is invalid",
            ));
        }
        Ok(())
    }

    /// Build argv for `runtime run`. No shell interpolation is involved.
    /// This method is public so deployment adapters and conformance tests can
    /// inspect the security contract without launching a container.
    pub fn args_for(
        &self,
        verified_program: &Path,
        plugin_args: &[OsString],
        limits: &PluginSandboxPolicy,
    ) -> Result<Vec<OsString>, DomainError> {
        self.validate()?;
        if !verified_program.is_absolute() || !verified_program.is_file() {
            return Err(DomainError::validation(
                "container plugin executable must be an absolute file",
            ));
        }
        let mut args = vec![
            OsString::from("run"),
            OsString::from("--rm"),
            OsString::from("--init"),
            OsString::from("-i"),
            OsString::from("--user"),
            OsString::from(&self.user),
            OsString::from("--cap-drop=ALL"),
            OsString::from("--security-opt=no-new-privileges"),
        ];
        if self.network_none {
            args.push(OsString::from("--network=none"));
        }
        if self.read_only_root {
            args.push(OsString::from("--read-only"));
        }
        if let Some(memory) = limits.max_memory_bytes {
            args.extend([
                OsString::from("--memory"),
                OsString::from(format!("{memory}b")),
            ]);
        }
        if let Some(processes) = limits.max_processes {
            args.extend([
                OsString::from("--pids-limit"),
                OsString::from(processes.to_string()),
            ]);
        }
        if let Some(cpu_seconds) = limits.max_cpu_seconds {
            args.extend([
                OsString::from("--ulimit"),
                OsString::from(format!("cpu={cpu_seconds}")),
            ]);
        }
        args.extend([
            OsString::from("--tmpfs"),
            OsString::from(format!(
                "/tmp:rw,noexec,nosuid,nodev,size={}",
                self.tmpfs_size_bytes
            )),
            OsString::from("--mount"),
            OsString::from(format!(
                "type=bind,source={},target=/veilway/plugin,readonly",
                verified_program.display()
            )),
        ]);
        if let Some(profile) = &self.seccomp_profile {
            args.extend([
                OsString::from("--security-opt"),
                OsString::from(format!("seccomp={}", profile.display())),
            ]);
        }
        if let Some(profile) = &self.apparmor_profile {
            args.extend([
                OsString::from("--security-opt"),
                OsString::from(format!("apparmor={profile}")),
            ]);
        }
        args.extend([
            OsString::from("--entrypoint"),
            OsString::from("/veilway/plugin"),
            OsString::from(&self.image),
        ]);
        args.extend(plugin_args.iter().cloned());
        Ok(args)
    }
}

fn valid_container_user(value: &str) -> bool {
    fn non_root_id(value: &str) -> bool {
        !value.is_empty()
            && value.bytes().all(|byte| byte.is_ascii_digit())
            && value.parse::<u32>().is_ok_and(|id| id > 0 && id < u32::MAX)
    }
    let mut parts = value.split(':');
    let Some(uid) = parts.next() else {
        return false;
    };
    let gid = parts.next();
    parts.next().is_none() && non_root_id(uid) && gid.is_none_or(non_root_id)
}

fn is_immutable_image_reference(value: &str) -> bool {
    let Some((name, digest)) = value.rsplit_once("@sha256:") else {
        return false;
    };
    !name.is_empty()
        && digest.len() == 64
        && digest
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

#[derive(Debug, Clone)]
pub struct ProcessPluginSpec {
    pub program: PathBuf,
    pub args: Vec<OsString>,
    pub startup_timeout: Duration,
    pub request_timeout: Duration,
    pub sandbox: PluginSandboxPolicy,
}

impl ProcessPluginSpec {
    pub fn new(program: impl Into<PathBuf>) -> Self {
        Self {
            program: program.into(),
            args: Vec::new(),
            startup_timeout: Duration::from_secs(10),
            request_timeout: Duration::from_secs(30),
            sandbox: PluginSandboxPolicy::default(),
        }
    }

    pub fn with_args(mut self, args: impl IntoIterator<Item = OsString>) -> Self {
        self.args = args.into_iter().collect();
        self
    }

    pub fn with_sandbox(mut self, sandbox: PluginSandboxPolicy) -> Result<Self, DomainError> {
        sandbox.validate()?;
        self.sandbox = sandbox;
        Ok(self)
    }
}

struct ProcessRuntime {
    child: Child,
    stdin: ChildStdin,
    stdout: BufReader<ChildStdout>,
    next_request_id: u64,
    request_timeout: Duration,
    // The OCI daemon, not the CLI child, owns the actual plugin process.
    // Keep this last so child kill-on-drop runs before container cleanup.
    _container_cleanup: Option<ContainerCleanup>,
}

struct ContainerCleanup {
    runtime: PathBuf,
    name: String,
    owner: Option<Arc<ContainerOwner>>,
}

impl Drop for ContainerCleanup {
    fn drop(&mut self) {
        if let Some(owner) = self.owner.take() {
            owner.retire(self.name.clone());
            return;
        }
        let runtime = self.runtime.clone();
        let name = self.name.clone();
        // Drop must work when a caller cancels the future, including outside a
        // Tokio runtime. A bounded OS worker survives async task cancellation.
        // Only our random container name is ever removed; never prune a daemon.
        let _ = std::thread::Builder::new()
            .name("plugin-container-cleanup".into())
            .spawn(move || {
                for attempt in 0..3 {
                    let result = std::process::Command::new(&runtime)
                        .args(["rm", "--force", "--volumes", &name])
                        .env_clear()
                        .env("PATH", "/usr/local/bin:/usr/bin:/bin")
                        .stdin(Stdio::null())
                        .stdout(Stdio::null())
                        .stderr(Stdio::null())
                        .spawn();
                    let Ok(mut child) = result else {
                        tracing::warn!(container = %name, "could not start plugin container cleanup");
                        return;
                    };
                    let deadline = Instant::now() + Duration::from_secs(5);
                    loop {
                        match child.try_wait() {
                            Ok(Some(status)) if status.success() => return,
                            Ok(Some(_)) => break,
                            Ok(None) if Instant::now() < deadline => {
                                std::thread::sleep(Duration::from_millis(20));
                            }
                            _ => {
                                let _ = child.kill();
                                let _ = child.wait();
                                break;
                            }
                        }
                    }
                    if attempt < 2 {
                        // A cancelled launcher may still have an in-flight
                        // create request; retry after it has had time to finish.
                        std::thread::sleep(Duration::from_millis(100));
                    }
                }
                // Auto-removal can also make rm return nonzero. Do not report
                // success here: daemon outages require operator reconciliation.
                tracing::debug!(container = %name, "container cleanup completed without removal acknowledgement");
            });
    }
}

impl ProcessRuntime {
    async fn read_response_line(&mut self) -> Result<Vec<u8>, DomainError> {
        let mut line = Vec::new();
        loop {
            let (consume, complete, overflow) = {
                let available = self.stdout.fill_buf().await.map_err(rpc_io_error)?;
                if available.is_empty() {
                    if line.is_empty() {
                        return Err(runtime_unavailable("plugin runtime closed its RPC stream"));
                    }
                    return Err(runtime_unavailable(
                        "plugin runtime returned a truncated RPC response",
                    ));
                }
                let newline = available.iter().position(|byte| *byte == b'\n');
                let consume = newline.map_or(available.len(), |index| index + 1);
                let overflow = line.len().saturating_add(consume) > MAX_RPC_RESPONSE_BYTES;
                if !overflow {
                    line.extend_from_slice(&available[..consume]);
                }
                (consume, newline.is_some(), overflow)
            };
            if overflow {
                let _ = self.child.kill().await;
                return Err(runtime_unavailable(
                    "plugin RPC response exceeded size limit",
                ));
            }
            self.stdout.consume(consume);
            if complete {
                return Ok(line);
            }
        }
    }

    async fn call(
        &mut self,
        method: &str,
        params: Value,
        timeout: Duration,
    ) -> Result<Value, DomainError> {
        self.next_request_id = self.next_request_id.saturating_add(1);
        let id = self.next_request_id;
        let request = PluginRpcRequest::new(id, method, params);
        let encoded = serde_json::to_vec(&request).map_err(|_| DomainError::internal())?;

        let exchange = async {
            self.stdin.write_all(&encoded).await.map_err(rpc_io_error)?;
            self.stdin.write_all(b"\n").await.map_err(rpc_io_error)?;
            self.stdin.flush().await.map_err(rpc_io_error)?;

            let line = self.read_response_line().await?;
            let response: PluginRpcResponse = serde_json::from_slice(&line)
                .map_err(|_| runtime_unavailable("plugin runtime returned invalid RPC JSON"))?;
            if response.plugin_rpc != PLUGIN_RPC_VERSION || response.id != id {
                return Err(runtime_unavailable(
                    "plugin RPC version or request id mismatch",
                ));
            }
            if let Some(error) = response.error {
                tracing::warn!(rpc_error_code = %error.code, "plugin runtime returned an RPC error");
                return Err(runtime_unavailable("plugin runtime rejected the operation"));
            }
            response
                .result
                .ok_or_else(|| runtime_unavailable("plugin RPC response had no result"))
        };

        match tokio::time::timeout(timeout, exchange).await {
            Ok(result) => result,
            Err(_) => {
                // A late response would desynchronize the next request id, so
                // a timed-out runtime is terminated and must be restarted.
                let _ = self.child.kill().await;
                Err(runtime_unavailable("plugin RPC operation timed out"))
            }
        }
    }
}

struct ManagedRuntime {
    manifest: PluginManifest,
    provenance: PluginPackageProvenance,
    spec: ProcessPluginSpec,
    runtime: Option<ProcessRuntime>,
    consecutive_failures: u32,
    circuit_open_until: Option<Instant>,
    container_owner: Option<Arc<ContainerOwner>>,
}

/// An abandoned operation may leave a partial RPC frame or a pending broker
/// continuation. Dropping its runtime closes both pipes and triggers the
/// child's kill_on_drop policy immediately, even when nobody calls us again.
/// Caller cancellation is not counted as a fault of the shared plugin.
struct RuntimeOperation<'a> {
    managed: &'a mut ManagedRuntime,
    completed: bool,
}

impl<'a> RuntimeOperation<'a> {
    fn new(managed: &'a mut ManagedRuntime) -> Self {
        Self {
            managed,
            completed: false,
        }
    }

    fn complete(&mut self) {
        self.completed = true;
    }
}

impl std::ops::Deref for RuntimeOperation<'_> {
    type Target = ManagedRuntime;

    fn deref(&self) -> &Self::Target {
        self.managed
    }
}

impl std::ops::DerefMut for RuntimeOperation<'_> {
    fn deref_mut(&mut self) -> &mut Self::Target {
        self.managed
    }
}

impl Drop for RuntimeOperation<'_> {
    fn drop(&mut self) {
        if !self.completed {
            drop(self.managed.runtime.take());
        }
    }
}

impl ManagedRuntime {
    fn circuit_is_open(&self) -> bool {
        self.circuit_open_until
            .is_some_and(|until| until > Instant::now())
    }

    async fn ensure_started(&mut self) -> Result<(), DomainError> {
        if let Some(runtime) = self.runtime.as_mut() {
            if runtime.child.try_wait().map_err(rpc_io_error)?.is_none() {
                return Ok(());
            }
            self.runtime = None;
            self.record_failure_count();
        }
        if self.circuit_is_open() {
            return Err(DomainError::new(
                ErrorCode::RetryLater,
                "plugin runtime circuit breaker is open",
            ));
        }
        match spawn_runtime(
            &self.manifest,
            &self.provenance,
            &self.spec,
            self.container_owner.as_ref(),
        )
        .await
        {
            Ok(runtime) => {
                self.runtime = Some(runtime);
                Ok(())
            }
            Err(error) => {
                self.record_failure_count();
                Err(error)
            }
        }
    }

    async fn discard_runtime(&mut self) {
        if let Some(mut runtime) = self.runtime.take() {
            let _ = runtime.child.kill().await;
            let _ = runtime.child.wait().await;
        }
    }

    async fn mark_failed(&mut self) {
        self.discard_runtime().await;
        self.record_failure_count();
    }

    fn record_failure_count(&mut self) {
        self.consecutive_failures = self.consecutive_failures.saturating_add(1);
        if self.consecutive_failures >= CIRCUIT_FAILURE_THRESHOLD {
            self.circuit_open_until = Some(Instant::now() + CIRCUIT_OPEN_DURATION);
        }
    }

    fn mark_success(&mut self) {
        self.consecutive_failures = 0;
        self.circuit_open_until = None;
    }
}

/// Process-backed host. Specs may be registered by a trusted package manager,
/// or resolved from `<root>/<plugin-id>/<artifact-digest-hex>/plugin`. The
/// manifest itself can never choose an arbitrary executable path.
pub struct ProcessPluginHost {
    specs: RwLock<BTreeMap<String, ProcessPluginSpec>>,
    plugin_root: Option<PathBuf>,
    default_sandbox: PluginSandboxPolicy,
    runtimes: RwLock<BTreeMap<String, Arc<Mutex<ManagedRuntime>>>>,
    broker: Option<Arc<dyn PluginCredentialBroker>>,
    container_owner: Option<Arc<ContainerOwner>>,
}

impl ProcessPluginHost {
    pub fn new() -> Self {
        Self {
            specs: RwLock::new(BTreeMap::new()),
            plugin_root: None,
            default_sandbox: PluginSandboxPolicy::default(),
            runtimes: RwLock::new(BTreeMap::new()),
            broker: None,
            container_owner: None,
        }
    }

    /// Attach the Core-side broker used by plugin runtimes.  The broker is
    /// optional so a process host can still run read-only plugins that do not
    /// request outbound operations in local conformance tests.
    pub fn with_broker(mut self, broker: Arc<dyn PluginCredentialBroker>) -> Self {
        self.broker = Some(broker);
        self
    }

    /// Reserve a private, persistent ownership directory for one Core. The
    /// operator must keep it across restarts and must not share/copy it to
    /// another live deployment. It must never be exposed to plugins.
    /// Dropping an idle host releases its lease synchronously. In-flight
    /// reconciliation and container cleanup retain the lease until they finish.
    pub async fn with_container_recovery(
        mut self,
        directory: impl AsRef<Path>,
        runtime: impl Into<PathBuf>,
    ) -> Result<Self, DomainError> {
        if self.container_owner.is_some() {
            return Err(DomainError::validation(
                "container recovery is already configured",
            ));
        }
        let directory = directory.as_ref().to_path_buf();
        let runtime = runtime.into();
        let owner = tokio::task::spawn_blocking(move || ContainerOwner::open(&directory, runtime))
            .await
            .map_err(|_| DomainError::internal())??;
        let owner = Arc::new(owner);
        // Recover before admitting any new runtimes. Unreachable/ambiguous
        // daemon state fails startup instead of silently assuming success.
        owner.reconcile().await?;
        owner.start_reconciler();
        self.container_owner = Some(owner);
        Ok(self)
    }

    /// Set the policy used for package-directory runtimes whose spec is
    /// resolved automatically. Explicitly registered development specs keep
    /// their own policy. Production callers should select the container mode
    /// here rather than mutating a manifest-derived value.
    pub fn with_default_sandbox(
        mut self,
        sandbox: PluginSandboxPolicy,
    ) -> Result<Self, DomainError> {
        sandbox.validate()?;
        self.default_sandbox = sandbox;
        Ok(self)
    }

    pub fn from_directory(root: impl AsRef<Path>) -> Result<Self, DomainError> {
        let root = std::fs::canonicalize(root.as_ref())
            .map_err(|_| DomainError::validation("plugin executable directory does not exist"))?;
        if !root.is_dir() {
            return Err(DomainError::validation(
                "plugin executable directory must be a directory",
            ));
        }
        Ok(Self {
            specs: RwLock::new(BTreeMap::new()),
            plugin_root: Some(root),
            default_sandbox: PluginSandboxPolicy::default(),
            runtimes: RwLock::new(BTreeMap::new()),
            broker: None,
            container_owner: None,
        })
    }

    /// Configure a package-directory host with the Core-side credential
    /// broker. This keeps package resolution and secret access as separate
    /// concerns while preserving the same runtime seam.
    pub fn from_directory_with_broker(
        root: impl AsRef<Path>,
        broker: Arc<dyn PluginCredentialBroker>,
    ) -> Result<Self, DomainError> {
        let mut host = Self::from_directory(root)?;
        host.broker = Some(broker);
        Ok(host)
    }

    pub async fn register(
        &self,
        plugin_id: impl Into<String>,
        spec: ProcessPluginSpec,
    ) -> Result<(), DomainError> {
        let plugin_id = plugin_id.into();
        if plugin_id.trim().is_empty() {
            return Err(DomainError::validation("plugin id must not be empty"));
        }
        self.specs.write().await.insert(plugin_id, spec);
        Ok(())
    }

    async fn resolve_spec(
        &self,
        plugin_id: &str,
        provenance: &PluginPackageProvenance,
    ) -> Result<ProcessPluginSpec, DomainError> {
        if let Some(spec) = self.specs.read().await.get(plugin_id).cloned() {
            return Ok(spec);
        }
        let root = self
            .plugin_root
            .as_ref()
            .ok_or_else(|| DomainError::not_found("plugin runtime package is not installed"))?;
        let digest = provenance
            .artifact_digest
            .strip_prefix("sha256:")
            .ok_or_else(|| DomainError::validation("plugin artifact digest is invalid"))?;
        if digest.len() != 64 || !digest.bytes().all(|byte| byte.is_ascii_hexdigit()) {
            return Err(DomainError::validation("plugin artifact digest is invalid"));
        }
        let candidate = root.join(plugin_id).join(digest).join("plugin");
        let program = std::fs::canonicalize(candidate)
            .map_err(|_| DomainError::not_found("plugin runtime executable is not installed"))?;
        if !program.starts_with(root) || !program.is_file() {
            return Err(DomainError::capability_denied(
                "plugin runtime executable is outside the configured directory",
            ));
        }
        ProcessPluginSpec::new(program).with_sandbox(self.default_sandbox.clone())
    }

    async fn runtime(
        &self,
        handle: &PluginHandle,
    ) -> Result<Arc<Mutex<ManagedRuntime>>, DomainError> {
        self.runtimes
            .read()
            .await
            .get(&handle.0)
            .cloned()
            .ok_or_else(|| DomainError::not_found("plugin runtime handle is not active"))
    }
}

impl Default for ProcessPluginHost {
    fn default() -> Self {
        Self::new()
    }
}

#[async_trait]
impl PluginHost for ProcessPluginHost {
    async fn start(
        &self,
        manifest: &PluginManifest,
        provenance: &PluginPackageProvenance,
    ) -> Result<PluginHandle, DomainError> {
        let spec = self.resolve_spec(&manifest.id, provenance).await?;
        let runtime =
            spawn_runtime(manifest, provenance, &spec, self.container_owner.as_ref()).await?;

        let handle = PluginHandle(format!(
            "{}@{}#{}",
            manifest.id,
            manifest.version,
            uuid::Uuid::new_v4()
        ));
        self.runtimes.write().await.insert(
            handle.0.clone(),
            Arc::new(Mutex::new(ManagedRuntime {
                manifest: manifest.clone(),
                provenance: provenance.clone(),
                spec,
                runtime: Some(runtime),
                consecutive_failures: 0,
                circuit_open_until: None,
                container_owner: self.container_owner.clone(),
            })),
        );
        Ok(handle)
    }

    async fn invoke(
        &self,
        handle: &PluginHandle,
        action: &str,
        input: Value,
        context: PluginInvocationContext,
    ) -> Result<PluginResult, DomainError> {
        let managed = self.runtime(handle).await?;
        let mut managed = managed.lock().await;
        let action_timeout = managed
            .manifest
            .actions
            .iter()
            .find(|candidate| candidate.id == action)
            .ok_or_else(|| DomainError::not_found("plugin action is not declared"))?
            .timeout_ms
            .min(MAX_PLUGIN_ACTION_TIMEOUT_MS);
        let mut managed = RuntimeOperation::new(&mut managed);
        let mut phase = InvocationPhase::Runtime;
        let result =
            tokio::time::timeout(Duration::from_millis(u64::from(action_timeout)), async {
                managed.ensure_started().await?;
                invoke_with_broker(
                    &mut managed,
                    action,
                    input,
                    context,
                    self.broker.as_deref(),
                    &mut phase,
                )
                .await
            })
            .await;
        let result = match result {
            Ok(Ok(result)) => {
                managed.mark_success();
                Ok(result)
            }
            Ok(Err(InvocationFailure::Broker(error))) => {
                // The runtime produced a valid, authorized broker request.
                // A workspace's credentials/upstream failure is not a crash
                // of the shared plugin and must not deny other workspaces.
                // Discard its pending continuation without counting a fault.
                managed.discard_runtime().await;
                managed.mark_success();
                Err(error)
            }
            Ok(Err(InvocationFailure::Runtime(error))) => {
                managed.mark_failed().await;
                Err(error)
            }
            Err(_) => {
                // A late RPC reply would desynchronize the stream; discard
                // this runtime before another invocation can use the handle.
                if phase == InvocationPhase::Broker {
                    managed.discard_runtime().await;
                    managed.mark_success();
                } else {
                    managed.mark_failed().await;
                }
                Err(runtime_unavailable("plugin action exceeded its timeout"))
            }
        };
        managed.complete();
        result
    }

    async fn health(&self, handle: &PluginHandle) -> Result<PluginHealth, DomainError> {
        let managed = self.runtime(handle).await?;
        let mut managed = managed.lock().await;
        if managed.circuit_is_open() {
            return Ok(PluginHealth {
                status: PluginHealthStatus::Unhealthy,
                detail: Some("plugin runtime circuit breaker is open".into()),
            });
        }
        let Some(runtime) = managed.runtime.as_mut() else {
            return Ok(PluginHealth {
                status: PluginHealthStatus::Unhealthy,
                detail: Some("plugin runtime stopped; next invocation will restart it".into()),
            });
        };
        if runtime.child.try_wait().map_err(rpc_io_error)?.is_some() {
            managed.runtime = None;
            managed.record_failure_count();
            return Ok(PluginHealth {
                status: PluginHealthStatus::Unhealthy,
                detail: Some("plugin runtime exited; next invocation will restart it".into()),
            });
        }
        let timeout = runtime.request_timeout;
        let mut managed = RuntimeOperation::new(&mut managed);
        let runtime = managed.runtime.as_mut().expect("checked above");
        let result = runtime.call("health", json!({}), timeout).await;
        let result = match result {
            Ok(result) => {
                let health = serde_json::from_value(result).map_err(|_| {
                    runtime_unavailable("plugin runtime returned an invalid health envelope")
                })?;
                managed.mark_success();
                Ok(health)
            }
            Err(_) => {
                managed.mark_failed().await;
                Ok(PluginHealth {
                    status: PluginHealthStatus::Unhealthy,
                    detail: Some("plugin runtime did not answer its health check".into()),
                })
            }
        };
        managed.complete();
        result
    }

    async fn stop(&self, handle: &PluginHandle) -> Result<(), DomainError> {
        let managed = self.runtimes.write().await.remove(&handle.0);
        let Some(managed) = managed else {
            return Ok(());
        };
        let mut managed = managed.lock().await;
        let Some(mut runtime) = managed.runtime.take() else {
            return Ok(());
        };
        let timeout = runtime.request_timeout.min(Duration::from_secs(5));
        let _ = runtime.call("shutdown", json!({}), timeout).await;
        let _ = runtime.child.kill().await;
        let _ = runtime.child.wait().await;
        Ok(())
    }
}

/// Drive a plugin invocation until it returns a final result.  Broker work is
/// a request/response continuation on the existing Plugin RPC stream: the
/// plugin asks for an operation, Core authorizes and executes it, and the
/// plugin receives only the sanitized application response.  This avoids
/// exposing a socket that would otherwise become an unrestricted secret API.
enum InvocationFailure {
    Runtime(DomainError),
    Broker(DomainError),
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum InvocationPhase {
    Runtime,
    Broker,
}

impl From<DomainError> for InvocationFailure {
    fn from(error: DomainError) -> Self {
        Self::Runtime(error)
    }
}

async fn invoke_with_broker(
    managed: &mut ManagedRuntime,
    action: &str,
    input: Value,
    context: PluginInvocationContext,
    broker: Option<&dyn PluginCredentialBroker>,
    phase: &mut InvocationPhase,
) -> Result<PluginResult, InvocationFailure> {
    let mut value = {
        let runtime = managed.runtime.as_mut().expect("ensured above");
        let timeout = runtime.request_timeout;
        runtime
            .call(
                "invoke",
                json!({ "action": action, "input": input, "context": context }),
                timeout,
            )
            .await?
    };

    for _round in 0..MAX_BROKER_ROUNDS {
        match parse_invocation_step(value)? {
            InvocationStep::Completed(result) => return Ok(result),
            InvocationStep::BrokerRequest(request) => {
                let response = execute_broker_request(
                    &managed.manifest,
                    action,
                    &context,
                    request,
                    broker,
                    phase,
                )
                .await?;
                value = {
                    let runtime = managed.runtime.as_mut().expect("runtime remains active");
                    let timeout = runtime.request_timeout;
                    runtime
                        .call("resume", json!({ "broker_response": response }), timeout)
                        .await?
                };
            }
        }
    }
    Err(runtime_unavailable("plugin exceeded the broker continuation limit").into())
}

enum InvocationStep {
    Completed(PluginResult),
    BrokerRequest(PluginBrokerRequest),
}

fn parse_invocation_step(value: Value) -> Result<InvocationStep, DomainError> {
    // A 1.0 runtime may still return the original `{body: ...}` envelope.
    if value.get("kind").is_none() && value.get("body").is_some() {
        let result = serde_json::from_value::<PluginResult>(value)
            .map_err(|_| runtime_unavailable("plugin runtime returned an invalid result"))?;
        return Ok(InvocationStep::Completed(result));
    }
    let step = serde_json::from_value::<PluginInvocationStep>(value)
        .map_err(|_| runtime_unavailable("plugin runtime returned an invalid invocation step"))?;
    match step {
        PluginInvocationStep::Completed { body } => {
            Ok(InvocationStep::Completed(PluginResult { body }))
        }
        PluginInvocationStep::BrokerRequest {
            request_id,
            credential_alias,
            operation,
            target,
            params,
        } => Ok(InvocationStep::BrokerRequest(PluginBrokerRequest {
            request_id,
            credential_alias,
            operation,
            target,
            params,
        })),
    }
}

async fn execute_broker_request(
    manifest: &PluginManifest,
    action: &str,
    context: &PluginInvocationContext,
    request: PluginBrokerRequest,
    broker: Option<&dyn PluginCredentialBroker>,
    phase: &mut InvocationPhase,
) -> Result<PluginBrokerResponse, InvocationFailure> {
    validate_broker_request(manifest, action, context, &request)?;
    let broker = broker.ok_or_else(|| {
        DomainError::capability_denied("plugin credential broker is not configured")
    })?;
    let credential_ref = context
        .credential_refs
        .get(&request.credential_alias)
        .ok_or_else(|| DomainError::capability_denied("plugin credential alias is not bound"))?;
    let request_id = request.request_id.clone();
    let expected_request_id = request_id.clone();
    // Only an already validated request enters the trusted broker phase.
    // The outer deadline drops this future; retain the boundary reached so
    // its cancellation is not mistaken for a fault in the plugin process.
    *phase = InvocationPhase::Broker;
    let response = broker
        .execute(PluginBrokerExecution {
            plugin_id: manifest.id.clone(),
            action: context.action.clone(),
            principal: context.principal.clone(),
            request_id,
            credential_ref: credential_ref.clone(),
            operation: request.operation,
            target: request.target,
            params: request.params,
            allowed_network_hosts: manifest.permissions.network_hosts.clone(),
            connection: context.connections.get(&request.credential_alias).cloned(),
        })
        .await;
    *phase = InvocationPhase::Runtime;
    let response = response.map_err(InvocationFailure::Broker)?;
    validate_broker_response(&response)?;
    if response.request_id != expected_request_id {
        return Err(
            runtime_unavailable("plugin broker response id did not match the request").into(),
        );
    }
    Ok(response)
}

fn validate_broker_request(
    manifest: &PluginManifest,
    action: &str,
    context: &PluginInvocationContext,
    request: &PluginBrokerRequest,
) -> Result<(), DomainError> {
    // Defense in depth for restored/older manifests and alternative brokers:
    // no signed permission can authorize raw credential resolution for a plugin.
    if request.operation.eq_ignore_ascii_case("resolve_secret") {
        return Err(DomainError::capability_denied(
            "raw credential resolution is reserved for trusted Core executors",
        ));
    }
    if request.request_id.trim().is_empty()
        || request.request_id.len() > MAX_BROKER_REQUEST_ID_BYTES
        || request.request_id.chars().any(char::is_control)
    {
        return Err(DomainError::validation(
            "plugin broker request id is invalid",
        ));
    }
    if request.credential_alias.trim().is_empty()
        || request.credential_alias.len() > 128
        || request.credential_alias.chars().any(char::is_control)
        || !manifest
            .permissions
            .credential_aliases
            .iter()
            .any(|alias| alias == &request.credential_alias)
        || !context
            .credential_refs
            .contains_key(&request.credential_alias)
    {
        return Err(DomainError::capability_denied(
            "plugin credential alias is not bound",
        ));
    }
    if request.operation.len() > MAX_BROKER_OPERATION_BYTES
        || request.operation.trim().is_empty()
        || request.operation.chars().any(char::is_control)
        || !manifest
            .permissions
            .broker_operations
            .iter()
            .any(|allowed| allowed == &request.operation)
    {
        return Err(DomainError::capability_denied(
            "plugin broker operation is not declared",
        ));
    }
    if !manifest
        .actions
        .iter()
        .any(|declared| declared.id == action)
    {
        return Err(DomainError::validation(
            "plugin broker action is not declared in the manifest",
        ));
    }
    if request.target.len() > MAX_BROKER_TARGET_BYTES
        || request.target.is_empty()
        || request.target.chars().any(char::is_control)
        || request.target.contains("://")
        || request.target.starts_with("//")
        || request
            .target
            .split(['/', '\\'])
            .any(|segment| segment == "..")
    {
        return Err(DomainError::capability_denied(
            "plugin broker target must be a bounded relative target",
        ));
    }
    if request.params.len() > MAX_BROKER_PARAMS
        || request.params.iter().any(|(key, value)| {
            key.len() > MAX_BROKER_PARAM_BYTES || value.len() > MAX_BROKER_PARAM_BYTES
        })
    {
        return Err(DomainError::validation(
            "plugin broker parameters exceed their limits",
        ));
    }
    if request.operation == "mysql.read" {
        let Some(crate::PluginConnection::Mysql(connection)) =
            context.connections.get(&request.credential_alias)
        else {
            return Err(DomainError::capability_denied(
                "MySQL broker requires a bound connection",
            ));
        };
        connection.validate()?;
        if request.target != context.action
            || context.action != format!("{}.{}", manifest.namespace, action)
        {
            return Err(DomainError::capability_denied(
                "MySQL read must match the authorized action",
            ));
        }
        let query = connection.queries.get(&request.target).ok_or_else(|| {
            DomainError::capability_denied("MySQL action has no approved read plan")
        })?;
        let limit = request
            .params
            .get("limit")
            .and_then(|limit| limit.parse::<u16>().ok());
        if limit.is_none_or(|limit| limit == 0 || limit > query.max_rows)
            || request.params.len() != query.filters.len() + 1
            || query
                .filters
                .keys()
                .any(|name| !request.params.contains_key(name))
            || request
                .params
                .values()
                .any(|value| value.is_empty() || value.len() > 1024)
        {
            return Err(DomainError::capability_denied(
                "MySQL parameters do not match the approved read plan",
            ));
        }
        return Ok(());
    }
    if request.operation == "redis.get" {
        crate::validate_cache_key(&request.target)?;
        if !request.params.is_empty()
            || !matches!(
                context.connections.get(&request.credential_alias),
                Some(crate::PluginConnection::Redis(_))
            )
        {
            return Err(DomainError::capability_denied(
                "Redis broker requires a bound connection and no runtime parameters",
            ));
        }
        return Ok(());
    }
    let method = request
        .params
        .get("method")
        .map(String::as_str)
        .unwrap_or("GET");
    if !manifest
        .permissions
        .network_methods
        .iter()
        .any(|allowed| allowed == method)
    {
        return Err(DomainError::capability_denied(
            "plugin broker HTTP method is not declared",
        ));
    }
    let target = crate::normalize_plugin_http_target(&request.target)?;
    if !manifest
        .permissions
        .network_path_prefixes
        .iter()
        .any(|prefix| target == *prefix || target.starts_with(&format!("{prefix}/")))
    {
        return Err(DomainError::capability_denied(
            "plugin broker target is outside the declared path prefixes",
        ));
    }
    Ok(())
}

fn validate_broker_response(response: &PluginBrokerResponse) -> Result<(), DomainError> {
    if !(100..=599).contains(&response.status)
        || response.request_id.len() > MAX_BROKER_REQUEST_ID_BYTES
    {
        return Err(DomainError::validation("plugin broker response is invalid"));
    }
    let bytes = serde_json::to_vec(&response.body).map_err(|_| DomainError::internal())?;
    if bytes.len() > MAX_RPC_RESPONSE_BYTES {
        return Err(DomainError::validation(
            "plugin broker response exceeds the size limit",
        ));
    }
    if contains_secret_shaped_data(&response.body) {
        return Err(DomainError::capability_denied(
            "plugin broker response contains credential material",
        ));
    }
    Ok(())
}

fn contains_secret_shaped_data(value: &Value) -> bool {
    match value {
        Value::Object(map) => map.iter().any(|(key, value)| {
            let normalized = key.to_ascii_lowercase().replace(['-', '_'], "");
            matches!(
                normalized.as_str(),
                "secret"
                    | "token"
                    | "password"
                    | "authorization"
                    | "cookie"
                    | "apikey"
                    | "privatekey"
                    | "refreshtoken"
            ) || contains_secret_shaped_data(value)
        }),
        Value::Array(values) => values.iter().any(contains_secret_shaped_data),
        Value::String(text) => {
            let lower = text.to_ascii_lowercase();
            lower.contains("bearer ")
                || lower.contains("api_key=")
                || lower.contains("password=")
                || lower.starts_with("sk-")
                || lower.starts_with("ghp_")
        }
        Value::Null | Value::Bool(_) | Value::Number(_) => false,
    }
}

async fn spawn_runtime(
    manifest: &PluginManifest,
    provenance: &PluginPackageProvenance,
    spec: &ProcessPluginSpec,
    owner: Option<&Arc<ContainerOwner>>,
) -> Result<ProcessRuntime, DomainError> {
    spec.sandbox.validate()?;
    // Re-hash at every restart. Verification during package admission is not
    // enough because bytes on disk could be replaced before a later spawn.
    let runtime_bytes = tokio::fs::read(&spec.program).await.map_err(|error| {
        tracing::warn!(
            plugin_id = %manifest.id,
            error = %error,
            "failed to read verified plugin runtime"
        );
        DomainError::not_found("plugin runtime package is not installed")
    })?;
    if sha256_digest(&runtime_bytes) != provenance.runtime_digest {
        return Err(DomainError::capability_denied(
            "plugin runtime digest verification failed",
        ));
    }
    let mut container_cleanup = None;
    let mut command = if let Some(container) = &spec.sandbox.container {
        let mut args = container.args_for(&spec.program, &spec.args, &spec.sandbox)?;
        container.verify_runtime().await?;
        let name = format!("veilway-plugin-{}", uuid::Uuid::new_v4());
        if let Some(owner) = owner {
            let labels = owner.register(&container.runtime, &name)?;
            args.splice(1..1, labels.into_iter().map(OsString::from));
        }
        args.insert(1, OsString::from(format!("--name={name}")));
        container_cleanup = Some(ContainerCleanup {
            runtime: container.runtime.clone(),
            name,
            owner: owner.cloned(),
        });
        let mut command = Command::new(&container.runtime);
        command.args(args);
        command
    } else {
        let mut command = Command::new(&spec.program);
        command.args(&spec.args);
        command
    };
    command
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .kill_on_drop(true)
        .env_clear()
        .env("PATH", "/usr/local/bin:/usr/bin:/bin");
    // These are limits for untrusted plugin code, not for the trusted OCI CLI.
    // Applying RLIMIT_DATA/AS to Docker/Podman can prevent launcher startup
    // (and does not constrain the daemon-owned plugin in any case). The
    // container receives the limits through args_for and enforces cgroups.
    if spec.sandbox.container.is_none() {
        install_process_sandbox(&mut command, &spec.sandbox)?;
    }
    if spec.sandbox.container.is_none()
        && let Some(parent) = spec.program.parent()
    {
        command.current_dir(parent);
    }
    let mut child = command.spawn().map_err(|error| {
        tracing::warn!(error = %error, "failed to start plugin runtime after sandbox setup");
        runtime_unavailable("failed to start plugin runtime")
    })?;
    let stdin = child
        .stdin
        .take()
        .ok_or_else(|| runtime_unavailable("plugin runtime stdin was unavailable"))?;
    let stdout = child
        .stdout
        .take()
        .ok_or_else(|| runtime_unavailable("plugin runtime stdout was unavailable"))?;
    let mut runtime = ProcessRuntime {
        child,
        stdin,
        stdout: BufReader::new(stdout),
        next_request_id: 0,
        request_timeout: spec.request_timeout,
        _container_cleanup: container_cleanup,
    };
    let handshake = runtime
        .call(
            "initialize",
            json!({
                "plugin_api": PLUGIN_API_VERSION,
                "plugin_id": manifest.id,
                "plugin_version": manifest.version,
            }),
            spec.startup_timeout,
        )
        .await;
    let handshake = match handshake {
        Ok(value) => value,
        Err(error) => {
            let _ = runtime.child.kill().await;
            let _ = runtime.child.wait().await;
            return Err(error);
        }
    };
    if handshake.get("plugin_api").and_then(Value::as_str) != Some(PLUGIN_API_VERSION)
        || handshake.get("plugin_id").and_then(Value::as_str) != Some(manifest.id.as_str())
    {
        let _ = runtime.child.kill().await;
        let _ = runtime.child.wait().await;
        return Err(runtime_unavailable(
            "plugin runtime handshake identity mismatch",
        ));
    }
    Ok(runtime)
}

fn install_process_sandbox(
    command: &mut Command,
    policy: &PluginSandboxPolicy,
) -> Result<(), DomainError> {
    #[cfg(unix)]
    {
        let policy = policy.clone();
        // `pre_exec` runs after fork and immediately before exec.  Keep the
        // closure limited to async-signal-safe libc calls and avoid touching
        // locks, allocation-heavy code or tracing from inside it.
        unsafe {
            command.pre_exec(move || apply_unix_limits(&policy));
        }
    }
    #[cfg(not(unix))]
    {
        let _ = (command, policy);
    }
    Ok(())
}

#[cfg(unix)]
fn apply_unix_limits(policy: &PluginSandboxPolicy) -> std::io::Result<()> {
    use std::io;

    // Infer the resource type from libc: GNU/Linux uses an unsigned enum,
    // while Darwin and other Unix targets use c_int.
    let set_limit = |resource, value: u64, label: &str| -> std::io::Result<()> {
        let value = value as libc::rlim_t;
        let limit = libc::rlimit {
            rlim_cur: value,
            rlim_max: value,
        };
        // SAFETY: `limit` is an initialized value and the resource is a
        // platform-provided RLIMIT constant.
        let result = unsafe { libc::setrlimit(resource, &limit) };
        if result == 0 {
            Ok(())
        } else {
            let error = io::Error::last_os_error();
            Err(io::Error::new(error.kind(), format!("{label}: {error}")))
        }
    };

    if let Some(seconds) = policy.max_cpu_seconds {
        set_limit(libc::RLIMIT_CPU, seconds, "cpu")?;
    }
    if let Some(bytes) = policy.max_memory_bytes {
        #[cfg(target_os = "macos")]
        let memory_resource = libc::RLIMIT_DATA;
        #[cfg(not(target_os = "macos"))]
        let memory_resource = libc::RLIMIT_AS;
        set_limit(memory_resource, bytes, "memory")?;
    }
    #[cfg(target_os = "linux")]
    if let Some(processes) = policy.max_processes {
        set_limit(libc::RLIMIT_NPROC, processes, "processes")?;
    }
    #[cfg(target_os = "linux")]
    if policy.no_new_privileges {
        // SAFETY: prctl is called with the documented no_new_privs operation;
        // the remaining arguments are required zeroes.
        let result = unsafe { libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) };
        if result != 0 {
            return Err(io::Error::last_os_error());
        }
    }
    if policy.isolated_session {
        // A child which is already a session leader can return EPERM.  That
        // state is already isolated, so preserve it rather than rejecting a
        // valid runtime on platforms with different fork semantics.
        // SAFETY: setsid has no pointer arguments and affects only this child.
        let result = unsafe { libc::setsid() };
        if result == -1 {
            let error = io::Error::last_os_error();
            if error.raw_os_error() != Some(libc::EPERM) {
                return Err(error);
            }
        }
    }
    Ok(())
}

fn rpc_io_error(error: std::io::Error) -> DomainError {
    tracing::warn!(error_kind = ?error.kind(), "plugin RPC I/O failed");
    runtime_unavailable("plugin runtime communication failed")
}

fn runtime_unavailable(message: &'static str) -> DomainError {
    DomainError::new(ErrorCode::UpstreamUnavailable, message)
}
