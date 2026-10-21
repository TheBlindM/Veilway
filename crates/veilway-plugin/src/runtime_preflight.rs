//! Bounded, cancellation-safe inspection of the operator-selected OCI runtime.

use serde_json::Value;
use std::{path::Path, process::Stdio, time::Duration};
use tokio::{io::AsyncReadExt, process::Command};
use veilway_domain::DomainError;

const INFO_TIMEOUT: Duration = Duration::from_secs(3);
const MAX_INFO_BYTES: u64 = 256 * 1024;

pub(crate) async fn verify_rootless(runtime: &Path) -> Result<(), DomainError> {
    let mut child = Command::new(runtime)
        .args(["info", "--format", "{{json .}}"])
        .env_clear()
        .env("PATH", "/usr/local/bin:/usr/bin:/bin")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .kill_on_drop(true)
        .spawn()
        .map_err(|_| denied("container rootless preflight could not start"))?;
    let stdout = child
        .stdout
        .take()
        .ok_or_else(|| denied("container rootless preflight output was unavailable"))?;
    let read = async {
        let mut bytes = Vec::new();
        stdout
            .take(MAX_INFO_BYTES + 1)
            .read_to_end(&mut bytes)
            .await
            .map_err(|_| denied("container rootless preflight output could not be read"))?;
        if bytes.len() as u64 > MAX_INFO_BYTES {
            return Err(denied(
                "container rootless preflight output exceeded size limit",
            ));
        }
        Ok(bytes)
    };
    // Drain stdout while waiting: runtime info may exceed a pipe's capacity.
    // Timeout, overflow, and caller cancellation all drop the kill-on-drop child.
    let inspect = async {
        tokio::try_join!(read, async {
            child
                .wait()
                .await
                .map_err(|_| denied("container rootless preflight failed"))
        })
    };
    let (bytes, status) = tokio::time::timeout(INFO_TIMEOUT, inspect)
        .await
        .map_err(|_| denied("container rootless preflight timed out"))??;
    if !status.success() {
        return Err(denied("container rootless preflight failed"));
    }
    let info: Value = serde_json::from_slice(&bytes)
        .map_err(|_| denied("container rootless preflight returned invalid JSON"))?;
    let rootless_error = || denied("container runtime did not establish rootless mode");
    let info = info.as_object().ok_or_else(rootless_error)?;
    let docker = info
        .get("SecurityOptions")
        .map(|options| {
            let options = options.as_array().ok_or_else(rootless_error)?;
            if options.iter().any(|value| !value.is_string()) {
                return Err(rootless_error());
            }
            Ok(options
                .iter()
                .any(|value| value.as_str() == Some("name=rootless")))
        })
        .transpose()?;
    let podman = info
        .get("host")
        .map(|host| {
            host.get("security")
                .and_then(|security| security.get("rootless"))
                .and_then(Value::as_bool)
                .ok_or_else(rootless_error)
        })
        .transpose()?;
    // A report containing both schemas must agree; a malformed or rootful
    // second claim cannot be masked by a rootless claim from the first one.
    if docker == Some(false)
        || podman == Some(false)
        || (docker != Some(true) && podman != Some(true))
    {
        return Err(denied("container runtime did not establish rootless mode"));
    }
    Ok(())
}

fn denied(message: &'static str) -> DomainError {
    // Never include runtime paths, CLI output, or OS/JSON errors: they can
    // contain endpoint credentials or other operator secrets.
    DomainError::capability_denied(message)
}
