//! Public, credential-free Agent launcher and runtime packages.
use crate::AppState;
use axum::{
    Json,
    extract::{Path, State},
    http::{StatusCode, header},
    response::IntoResponse,
};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::{fs::OpenOptions, io::Read, path::Path as FsPath, sync::LazyLock};

const PACKAGE: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/veilway-agent.tgz"));
const LAUNCHER: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/veilway-launcher.tgz"));
const STABLE_LAUNCHER_NAME: &str = "launcher.tgz";
const PUBLIC_CA_CERT_ENV: &str = "VEILWAY_PUBLIC_CA_CERT_PATH";
const PUBLIC_CA_CERT_LIMIT: usize = 32 * 1024;

static RUNTIME_NAME: LazyLock<String> =
    LazyLock::new(|| format!("{:x}.tgz", Sha256::digest(PACKAGE)));
static LAUNCHER_NAME: LazyLock<String> =
    LazyLock::new(|| format!("launcher-{:x}.tgz", Sha256::digest(LAUNCHER)));

fn is_legacy_launcher_digest_name(id: &str) -> bool {
    let Some(hex) = id
        .strip_prefix("launcher-")
        .and_then(|rest| rest.strip_suffix(".tgz"))
    else {
        return false;
    };
    hex.len() == 64
        && hex
            .bytes()
            .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
}

struct PublicCaCert {
    pem: String,
    sha256: String,
}

fn load_public_ca_cert() -> Option<PublicCaCert> {
    let raw_path = std::env::var(PUBLIC_CA_CERT_ENV).ok()?;
    load_public_ca_cert_from_path(&raw_path)
}

fn load_public_ca_cert_from_path(raw_path: &str) -> Option<PublicCaCert> {
    let trimmed_path = raw_path.trim();
    if trimmed_path.is_empty() {
        return None;
    }
    let path = FsPath::new(trimmed_path);
    if !path.is_absolute() {
        tracing::warn!(
            env = PUBLIC_CA_CERT_ENV,
            "ignoring non-absolute public CA path"
        );
        return None;
    }
    let mut options = OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.custom_flags(libc::O_NONBLOCK);
    }
    let file = options.open(path).ok()?;
    let metadata = file.metadata().ok()?;
    if !metadata.is_file() || metadata.len() == 0 || metadata.len() > PUBLIC_CA_CERT_LIMIT as u64 {
        return None;
    }
    let mut bytes = Vec::new();
    file.take(PUBLIC_CA_CERT_LIMIT as u64 + 1)
        .read_to_end(&mut bytes)
        .ok()?;
    if bytes.is_empty() || bytes.len() > PUBLIC_CA_CERT_LIMIT {
        return None;
    }
    let text = std::str::from_utf8(&bytes).ok()?;
    let normalized = text.replace("\r\n", "\n");
    let pem = format!("{}\n", normalized.trim());
    if !pem.contains("-----BEGIN CERTIFICATE-----")
        || !pem.contains("-----END CERTIFICATE-----")
        || pem.contains("PRIVATE KEY")
        || !pem
            .bytes()
            .all(|b| b == b'\n' || (0x20..=0x7e).contains(&b))
    {
        tracing::warn!(
            env = PUBLIC_CA_CERT_ENV,
            "public CA file is not a valid PEM certificate"
        );
        return None;
    }
    let sha256 = format!("{:x}", Sha256::digest(pem.as_bytes()));
    Some(PublicCaCert { pem, sha256 })
}

pub async fn ca_cert() -> axum::response::Response {
    let Some(ca) = load_public_ca_cert() else {
        return StatusCode::NOT_FOUND.into_response();
    };
    (
        [
            ("content-type", "application/x-x509-ca-cert; charset=utf-8"),
            (
                "content-disposition",
                "attachment; filename=\"veilway-root.crt\"",
            ),
            ("x-content-type-options", "nosniff"),
            ("cache-control", "no-store"),
        ],
        ca.pem,
    )
        .into_response()
}

pub async fn package(Path(id): Path<String>) -> axum::response::Response {
    let (content, cache_control) = if id == *LAUNCHER_NAME {
        (LAUNCHER, "public, max-age=31536000, immutable")
    } else if id == STABLE_LAUNCHER_NAME || is_legacy_launcher_digest_name(&id) {
        // Stable `launcher.tgz` and any historical `launcher-<sha256>.tgz` pinned in existing
        // `mcp_config.json` files always resolve to the current launcher without 404 breakage.
        (LAUNCHER, "no-cache")
    } else if id == *RUNTIME_NAME {
        (PACKAGE, "public, max-age=31536000, immutable")
    } else {
        return StatusCode::NOT_FOUND.into_response();
    };
    (
        [
            ("content-type", "application/gzip"),
            ("x-content-type-options", "nosniff"),
            ("cache-control", cache_control),
        ],
        content,
    )
        .into_response()
}
pub async fn settings(
    State(state): State<AppState>,
) -> ([(header::HeaderName, &'static str); 1], Json<Value>) {
    let origin = state.agent_auth.public_origin();
    let ready = origin.starts_with("https://")
        || url::Url::parse(origin)
            .ok()
            .and_then(|u| u.host_str().map(str::to_owned))
            .is_some_and(|host| {
                matches!(host.as_str(), "127.0.0.1" | "[::1]" | "::1" | "localhost")
            });
    let mut payload = json!({
        "public_origin": origin,
        "audience": state.agent_auth.issuer_policy().audience(),
        "runtime_package_url": format!("{origin}/api/v1/agent-runtime/{}", *RUNTIME_NAME),
        "launcher_package_url": format!("{origin}/api/v1/agent-runtime/{STABLE_LAUNCHER_NAME}"),
        "launcher_digest_package_url": format!("{origin}/api/v1/agent-runtime/{}", *LAUNCHER_NAME),
        "runtime_version": env!("VEILWAY_RUNTIME_VERSION"),
        "export_ready": ready,
    });
    if let (Some(ca), Some(object)) = (load_public_ca_cert(), payload.as_object_mut()) {
        object.insert("ca_cert_pem".into(), Value::String(ca.pem));
        object.insert("ca_cert_sha256".into(), Value::String(ca.sha256));
        object.insert(
            "ca_cert_url".into(),
            Value::String(format!("{origin}/api/v1/agent-runtime/ca.crt")),
        );
    }
    ([(header::CACHE_CONTROL, "no-store")], Json(payload))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validates_pem_certificate_and_rejects_private_keys() {
        let dir = tempfile::tempdir().expect("tempdir");
        let valid_path = dir.path().join("root.crt");
        std::fs::write(
            &valid_path,
            "-----BEGIN CERTIFICATE-----\r\nMIIB+TCCAWCgAwIBAgIUTest==\r\n-----END CERTIFICATE-----\r\n",
        )
        .expect("write cert");
        let parsed = load_public_ca_cert_from_path(valid_path.to_str().expect("utf8"))
            .expect("valid cert should load");
        assert!(parsed.pem.starts_with("-----BEGIN CERTIFICATE-----\n"));
        assert!(!parsed.pem.contains('\r'));
        assert_eq!(parsed.sha256.len(), 64);

        let key_path = dir.path().join("bad.pem");
        std::fs::write(
            &key_path,
            "-----BEGIN CERTIFICATE-----\nAAA\n-----END CERTIFICATE-----\n-----BEGIN PRIVATE KEY-----\nBBB\n-----END PRIVATE KEY-----\n",
        )
        .expect("write key");
        assert!(load_public_ca_cert_from_path(key_path.to_str().expect("utf8")).is_none());
        assert!(load_public_ca_cert_from_path("relative/root.crt").is_none());
    }

    #[test]
    fn matches_legacy_launcher_digest_names_strictly() {
        assert!(is_legacy_launcher_digest_name(
            "launcher-95cbdee90123456789abcdef0123456789abcdef0123456789abcdef01a3de28.tgz"
        ));
        assert!(!is_legacy_launcher_digest_name(
            "launcher-95CBDEE90123456789abcdef0123456789abcdef0123456789abcdef01a3de28.tgz"
        ));
        assert!(!is_legacy_launcher_digest_name("launcher-short.tgz"));
        assert!(!is_legacy_launcher_digest_name(
            "95cbdee90123456789abcdef0123456789abcdef0123456789abcdef01a3de28.tgz"
        ));
    }
}
