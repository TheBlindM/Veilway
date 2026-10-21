//! SSH executor for fixed deploy actions.
//!
//! The executor opens a password- or private-key-authenticated SSH session to a configured
//! `SshTarget` and runs the fixed three-step template:
//!   1. `docker login <registry> -u <user> --password-stdin`  (ACR secret via stdin)
//!   2. `docker pull <image>`
//!   3. `docker logout <registry>`
//!
//! The SSH credential and ACR `username:password` are both resolved by the
//! Credential Broker inside the trust domain and never appear in logs,
//! results or agent-visible output. Stdout/stderr are truncated and
//! secret-scrubbed by the caller's result projector.

use async_trait::async_trait;
use std::sync::Arc;
use veilway_connect::{ConnectionDialer, SshConnection};
use veilway_credential::CredentialProvider;
use veilway_domain::{DomainError, ErrorCode, NetworkEndpoint, SshTarget};

/// Outcome of a deploy step, already truncated. The *caller* (MCP
/// projector) applies the final secret scrub.
#[derive(Debug, Clone)]
pub struct DeployOutput {
    pub step: &'static str,
    pub exit_ok: bool,
    pub stdout_tail: String,
    pub stderr_tail: String,
}

#[async_trait]
pub trait SshExecutor: Send + Sync {
    /// Run the fixed image-pull template on `target`.
    ///
    /// `ssh_secret` is the password, private key, or encrypted-key bundle selected by
    /// `target.authentication`; `acr_secret` is
    /// `registry_username:registry_password`. Both come straight from the
    /// Credential Broker — the executor treats them as opaque bytes and
    /// never logs them.
    async fn pull_image(
        &self,
        target: &SshTarget,
        ssh_secret: &str,
        registry: &str,
        acr_secret: &str,
        image: &str,
    ) -> Result<DeployOutput, DomainError>;
}

/// Real russh-backed executor.
pub struct RusshExecutor {
    dialer: ConnectionDialer,
}

impl Default for RusshExecutor {
    fn default() -> Self {
        Self::new()
    }
}

impl RusshExecutor {
    /// Execute on a server-selected SSH target. No local shell is involved.
    pub async fn run_command(
        &self,
        target: &SshTarget,
        secret: &str,
        command: &str,
        timeout_seconds: u32,
    ) -> Result<serde_json::Value, DomainError> {
        if command.is_empty()
            || command.len() > 8192
            || command.contains('\0')
            || !(1..=120).contains(&timeout_seconds)
        {
            return Err(DomainError::validation("invalid SSH command or duration"));
        }
        tokio::time::timeout(std::time::Duration::from_secs(u64::from(timeout_seconds)), async {
            let session = Arc::new(self.dialer.for_workspace(target.workspace_id).connect_ssh(&NetworkEndpoint { host: target.host.clone(), port: target.port }, &target.connection_route, &target.host_key_sha256, &target.user, target.authentication, secret).await?);
            let result = exec_capture(session.clone(), command, &[]).await?;
            Ok(serde_json::json!({"exit_code":result.exit_status,"stdout":session.redact_output(&tail(&result.stdout, MAX_CAPTURE_BYTES)),"stderr":session.redact_output(&tail(&result.stderr, MAX_CAPTURE_BYTES)),"truncated":result.truncated}))
        }).await.map_err(|_| DomainError::new(ErrorCode::UpstreamUnavailable, "SSH command timed out; remote completion may be unknown"))?
    }

    pub fn new() -> Self {
        Self {
            dialer: ConnectionDialer::default(),
        }
    }

    pub fn with_credential_provider(mut self, provider: Arc<dyn CredentialProvider>) -> Self {
        self.dialer = ConnectionDialer::with_provider(provider);
        self
    }
}

const MAX_CAPTURE_BYTES: usize = 16 * 1024;

fn tail(s: &[u8], max: usize) -> String {
    let start = s.len().saturating_sub(max);
    String::from_utf8_lossy(&s[start..]).into_owned()
}

impl RusshExecutor {
    /// Direct method (no trait) so callers can use it without async-trait
    /// lifetime friction; the trait impl below forwards here.
    pub async fn run_pull_image(
        &self,
        target: &SshTarget,
        ssh_secret: &str,
        registry: &str,
        acr_secret: &str,
        image: &str,
    ) -> Result<DeployOutput, DomainError> {
        tokio::time::timeout(
            std::time::Duration::from_secs(120),
            self.pull_image_impl(target, ssh_secret, registry, acr_secret, image),
        )
        .await
        .map_err(|_| DomainError::new(ErrorCode::UpstreamUnavailable, "SSH deployment timed out"))?
    }
}

#[async_trait]
impl SshExecutor for RusshExecutor {
    async fn pull_image(
        &self,
        target: &SshTarget,
        ssh_secret: &str,
        registry: &str,
        acr_secret: &str,
        image: &str,
    ) -> Result<DeployOutput, DomainError> {
        self.run_pull_image(target, ssh_secret, registry, acr_secret, image)
            .await
    }
}

impl RusshExecutor {
    async fn pull_image_impl(
        &self,
        target: &SshTarget,
        ssh_secret: &str,
        registry: &str,
        acr_secret: &str,
        image: &str,
    ) -> Result<DeployOutput, DomainError> {
        veilway_domain::validate_image_ref(image).map_err(DomainError::validation)?;
        if !target.image_allowed(image) {
            return Err(DomainError::capability_denied(
                "image repository is not allowed on this target",
            ));
        }
        let session = self
            .dialer
            .connect_ssh(
                &NetworkEndpoint {
                    host: target.host.clone(),
                    port: target.port,
                },
                &target.connection_route,
                &target.host_key_sha256,
                &target.user,
                target.authentication,
                ssh_secret,
            )
            .await?;
        let session = Arc::new(session);

        // Split the ACR `username:password` secret (first `:` only — the
        // password itself may contain colons).
        let (acr_user, acr_pass) = acr_secret
            .split_once(':')
            .ok_or_else(DomainError::internal)?;

        // The password is SSH channel data, never part of the command. Each
        // invocation uses a private temporary Docker config with shell-trap
        // cleanup so concurrent pulls do not share registry credentials.
        let script = pull_script(registry, acr_user, image);
        let result = exec_capture(session.clone(), &script, acr_pass.as_bytes()).await?;
        let scrub = |bytes: &[u8]| {
            let mut output = session.redact_output(&tail(bytes, MAX_CAPTURE_BYTES));
            for secret in [acr_secret, acr_pass] {
                if !secret.is_empty() {
                    output = output.replace(secret, "[REDACTED]");
                }
            }
            output
        };
        Ok(DeployOutput {
            step: match result.exit_status {
                Some(70) => "login",
                Some(72) => "prepare",
                _ => "pull",
            },
            exit_ok: result.exit_status == Some(0),
            stdout_tail: scrub(&result.stdout),
            stderr_tail: scrub(&result.stderr),
        })
    }
}

struct StepResult {
    exit_status: Option<u32>,
    stdout: Vec<u8>,
    stderr: Vec<u8>,
    truncated: bool,
}

/// Own the channel and its entire proxy/jump route until remote termination has
/// been requested. Dropping only the session can strand a non-PTY command and
/// its private Docker config. Cleanup is best-effort if the peer is unreachable.
struct ActiveCommand {
    channel: Option<russh::Channel<russh::client::Msg>>,
    session: Arc<SshConnection>,
    exited: bool,
}

impl Drop for ActiveCommand {
    fn drop(&mut self) {
        if self.exited {
            return;
        }
        let Some(mut channel) = self.channel.take() else {
            return;
        };
        let Ok(runtime) = tokio::runtime::Handle::try_current() else {
            return;
        };
        let session = self.session.clone();
        runtime.spawn(async move {
            // Keep the transport alive while TERM is delivered and the target's
            // trap runs; sending a signal merely queues it in russh.
            let _session = session;
            let _ = tokio::time::timeout(std::time::Duration::from_secs(3), async {
                channel.signal(russh::Sig::TERM).await?;
                while let Some(message) = channel.wait().await {
                    if matches!(
                        message,
                        russh::ChannelMsg::ExitStatus { .. }
                            | russh::ChannelMsg::ExitSignal { .. }
                            | russh::ChannelMsg::Close
                    ) {
                        break;
                    }
                }
                channel.close().await
            })
            .await;
        });
    }
}

/// Execute a command on an open session, capturing bounded output.
async fn exec_capture(
    session: Arc<SshConnection>,
    cmd: &str,
    stdin: &[u8],
) -> Result<StepResult, DomainError> {
    let channel = session.open_session().await?;
    let mut command = ActiveCommand {
        channel: Some(channel),
        session,
        exited: false,
    };
    // The channel is only taken by Drop, after this borrow has ended.
    let channel = command.channel.as_mut().expect("active SSH channel");
    channel
        .exec(true, cmd)
        .await
        .map_err(|_| DomainError::new(ErrorCode::UpstreamUnavailable, "ssh exec failed"))?;
    channel
        .data(stdin)
        .await
        .map_err(|_| DomainError::new(ErrorCode::UpstreamUnavailable, "ssh input failed"))?;
    channel
        .eof()
        .await
        .map_err(|_| DomainError::new(ErrorCode::UpstreamUnavailable, "ssh input close failed"))?;

    let mut stdout = Vec::new();
    let mut stderr = Vec::new();
    let mut exit_status: Option<u32> = None;
    let mut truncated = false;

    while let Some(msg) = channel.wait().await {
        match msg {
            russh::ChannelMsg::Data { ref data } => {
                truncated |= stdout.len().saturating_add(data.len()) > MAX_CAPTURE_BYTES;
                append_tail(&mut stdout, data);
            }
            russh::ChannelMsg::ExtendedData { ref data, ext: 1 } => {
                truncated |= stderr.len().saturating_add(data.len()) > MAX_CAPTURE_BYTES;
                append_tail(&mut stderr, data);
            }
            russh::ChannelMsg::ExitStatus { exit_status: code } => {
                exit_status = Some(code);
                command.exited = true;
            }
            russh::ChannelMsg::Close | russh::ChannelMsg::ExitSignal { .. } => break,
            _ => {}
        }
    }
    // EOF alone does not end the command; reaching here means the channel
    // closed, or the peer explicitly reported an exit signal.
    command.exited = true;

    Ok(StepResult {
        exit_status,
        stdout,
        stderr,
        truncated,
    })
}

fn append_tail(buffer: &mut Vec<u8>, bytes: &[u8]) {
    if bytes.len() >= MAX_CAPTURE_BYTES {
        buffer.clear();
        buffer.extend_from_slice(&bytes[bytes.len() - MAX_CAPTURE_BYTES..]);
    } else {
        let excess = (buffer.len() + bytes.len()).saturating_sub(MAX_CAPTURE_BYTES);
        buffer.drain(..excess);
        buffer.extend_from_slice(bytes);
    }
}

fn pull_script(registry: &str, user: &str, image: &str) -> String {
    format!(
        "set -eu\nconfig_dir=$(mktemp -d /tmp/veilway-docker.XXXXXXXX) || exit 72\ncleanup() {{ docker --config \"$config_dir\" logout {registry} >/dev/null 2>&1 || :; rm -rf -- \"$config_dir\"; }}\ntrap cleanup EXIT\ntrap 'exit 73' HUP INT TERM\ndocker --config \"$config_dir\" login --username {user} --password-stdin {registry} || exit 70\ndocker --config \"$config_dir\" pull -- {image} || exit 71\n",
        registry = shell_quote_arg(registry),
        user = shell_quote_arg(user),
        image = shell_quote_arg(image),
    )
}

/// Single-quote a shell argument safely: `a'b` → `'a'\''b'`.
/// Inputs are pre-validated (registry/image allowlists), this is defense in
/// depth for values that pass through shell templates.
pub fn shell_quote_arg(arg: &str) -> String {
    format!("'{}'", arg.replace('\'', "'\\''"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn shell_quoting_escapes_single_quotes() {
        assert_eq!(shell_quote_arg("plain"), "'plain'");
        assert_eq!(shell_quote_arg("it's"), "'it'\\''s'");
        assert_eq!(shell_quote_arg("a b"), "'a b'");
    }
}
