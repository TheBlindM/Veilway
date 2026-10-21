//! Deployment-facing domain types: SSH targets and registry credentials.
//!
//! Secrets (passwords, keys) are NEVER stored in these structs — only opaque
//! references resolved by the Credential Broker inside the trust domain.

use crate::ids::{ConnectorId, WorkspaceId};
use serde::{Deserialize, Serialize};
use time::OffsetDateTime;

/// An SSH-reachable host the gateway may connect to on behalf of agents.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SshTarget {
    pub id: ConnectorId,
    pub workspace_id: WorkspaceId,
    /// Agent-facing name, e.g. `prod-gpu-1`. Capability pattern
    /// `deploy.image.pull` binds to this via resource_constraints.
    pub name: String,
    /// host:port (default port 22).
    pub host: String,
    pub port: u16,
    /// SSH username (not secret).
    pub user: String,
    /// Credential ref for the configured SSH authentication material.
    pub credential_ref: String,
    #[serde(default)]
    pub authentication: crate::SshAuthentication,
    /// OpenSSH SHA256 fingerprint; required before establishing a session.
    #[serde(default)]
    pub host_key_sha256: String,
    #[serde(default)]
    pub connection_route: crate::ConnectionRoute,
    /// Image repo prefixes this target may pull, e.g.
    /// `registry.cn-hangzhou.aliyuncs.com/alg/`. Empty = any.
    pub image_repo_allowlist: Vec<String>,
    #[serde(default)]
    pub description: Option<String>,
    pub created_at: OffsetDateTime,
}

impl SshTarget {
    /// Whether `image` (repo:tag) is within this target's allowlist.
    /// Matching is prefix-based on the repository portion before `:`.
    pub fn image_allowed(&self, image: &str) -> bool {
        if self.image_repo_allowlist.is_empty() {
            return true;
        }
        let repo = image
            .rsplit_once(':')
            .filter(|(_, suffix)| !suffix.contains('/'))
            .map_or(image, |(repository, _)| repository);
        self.image_repo_allowlist.iter().any(|prefix| {
            let prefix = prefix.trim_end_matches('/');
            repo == prefix
                || repo
                    .strip_prefix(prefix)
                    .is_some_and(|suffix| suffix.starts_with('/'))
        })
    }
}

/// A container-registry credential (ACR personal edition: fixed username +
/// password). Only the credential ref is stored — the actual secret lives in
/// the Credential Broker backend (`VEILWAY_SECRET__<REF>`).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AcrCredential {
    pub id: ConnectorId,
    pub workspace_id: WorkspaceId,
    /// Human label, e.g. `acr-personal`.
    pub name: String,
    /// Registry authority, e.g. `registry.cn-hangzhou.aliyuncs.com` or
    /// `registry.internal:5000`. No scheme, userinfo or path.
    pub registry: String,
    /// Credential ref resolved by the broker; expected secret format is
    /// `username:password`.
    pub credential_ref: String,
    pub created_at: OffsetDateTime,
}

/// Strict image reference validation: `[registry/]repo[:tag]` with a
/// conservative character set. Rejects shell metacharacters by construction.
pub fn validate_image_ref(image: &str) -> Result<(), String> {
    if image.is_empty() || image.len() > 256 {
        return Err("image reference must be 1-256 chars".into());
    }
    let valid = image
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '/' | ':' | '.' | '-' | '_'));
    if !valid {
        return Err("image contains invalid characters".into());
    }
    if image.contains("..") || image.starts_with('/') || image.contains("//") {
        return Err("image reference contains path traversal".into());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ids::WorkspaceId;

    fn target(allowlist: Vec<&str>) -> SshTarget {
        SshTarget {
            id: ConnectorId::new(),
            workspace_id: WorkspaceId::new(),
            name: "prod-gpu-1".into(),
            description: None,
            host: "10.0.0.5".into(),
            port: 22,
            user: "deploy".into(),
            credential_ref: "ssh-prod-gpu-1".into(),
            authentication: crate::SshAuthentication::Password,
            host_key_sha256: format!("SHA256:{}", "A".repeat(43)),
            connection_route: crate::ConnectionRoute::default(),
            image_repo_allowlist: allowlist.into_iter().map(String::from).collect(),
            created_at: OffsetDateTime::now_utc(),
        }
    }

    #[test]
    fn image_allowlist_prefix_matching() {
        let t = target(vec!["registry.cn-hangzhou.aliyuncs.com/alg"]);
        assert!(t.image_allowed("registry.cn-hangzhou.aliyuncs.com/alg/infer:v1"));
        assert!(!t.image_allowed("registry.cn-hangzhou.aliyuncs.com/other/infer:v1"));
        assert!(!t.image_allowed("docker.io/library/alpine:latest"));
        assert!(!t.image_allowed("registry.cn-hangzhou.aliyuncs.com/alg-other/infer:v1"));
        let with_port = target(vec!["registry.internal:5000/alg"]);
        assert!(with_port.image_allowed("registry.internal:5000/alg/infer:v1"));
        assert!(with_port.image_allowed("registry.internal:5000/alg/infer"));
    }

    #[test]
    fn empty_allowlist_allows_anything() {
        let t = target(vec![]);
        assert!(t.image_allowed("anything:v1"));
    }

    #[test]
    fn image_ref_validation() {
        assert!(validate_image_ref("registry.cn-hangzhou.aliyuncs.com/alg/infer:v1.2.3").is_ok());
        assert!(validate_image_ref("alpine:latest").is_ok());
        assert!(validate_image_ref("repo/name").is_ok());
        assert!(validate_image_ref("repo;rm -rf /").is_err());
        assert!(validate_image_ref("repo$(whoami)").is_err());
        assert!(validate_image_ref("repo`id`").is_err());
        assert!(validate_image_ref("repo name").is_err());
        assert!(validate_image_ref("../etc").is_err());
        assert!(validate_image_ref("").is_err());
        assert!(validate_image_ref(&"a".repeat(300)).is_err());
    }
}
