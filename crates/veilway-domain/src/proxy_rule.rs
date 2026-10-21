//! HTTPS proxy rules (docs/03-architecture-design.md §3.1, docs/04-task-plan.md §P3).
//!
//! An agent never picks a host: it may only address a server-configured rule
//! by slug. Upstream host, method, path-prefix and header allowlists are
//! fixed by administrators — this is what keeps the proxy from becoming an
//! SSRF amplifier.

use crate::ids::{ConnectorId, WorkspaceId};
use serde::{Deserialize, Serialize};
use time::OffsetDateTime;

/// How the upstream credential is injected into the outbound request.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum InjectionMode {
    /// `Authorization: Bearer <secret>`
    Bearer,
    /// `<header_name>: <secret>`
    Header,
    /// `?param=<secret>`
    QueryParam,
}

impl InjectionMode {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Bearer => "bearer",
            Self::Header => "header",
            Self::QueryParam => "query_param",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "bearer" => Some(Self::Bearer),
            "header" => Some(Self::Header),
            "query_param" => Some(Self::QueryParam),
            _ => None,
        }
    }
}

/// One fixed upstream rule, addressable by agents as `proxy.<slug>`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProxyRule {
    pub id: ConnectorId,
    pub workspace_id: WorkspaceId,
    /// Agent-facing rule name; capability pattern `proxy.<slug>`.
    pub slug: String,
    /// Upstream origin, e.g. `https://api.example.com`. Must be a
    /// scheme + host (+ optional port), no path.
    pub upstream_base_url: String,
    /// Allowed HTTP methods (uppercase).
    pub allowed_methods: Vec<String>,
    /// Outbound paths must start with this prefix.
    pub allowed_path_prefix: String,
    /// Agent request headers forwarded upstream (lowercase).
    pub allowed_headers: Vec<String>,
    /// Credential reference resolved by the Credential Broker.
    pub credential_ref: String,
    pub injection_mode: InjectionMode,
    /// Header/param name used when injection_mode is header/query_param.
    pub injection_name: Option<String>,
    pub timeout_ms: u32,
    pub max_response_bytes: u32,
    pub created_at: OffsetDateTime,
}

impl ProxyRule {
    /// Capability tool name this rule answers to.
    pub fn tool_name(&self) -> String {
        format!("proxy.{}", self.slug)
    }

    /// Whether an agent request for `method` + `path` is within the rule.
    pub fn allows(&self, method: &str, path: &str) -> Result<(), String> {
        if !self.allowed_methods.iter().any(|m| m == method) {
            return Err(format!("method '{method}' is not allowed for this rule"));
        }
        let prefix = &self.allowed_path_prefix;
        if !(path == prefix || path.starts_with(&format!("{prefix}/")) || prefix == "/") {
            return Err(format!(
                "path '{path}' is outside the allowed prefix '{prefix}'"
            ));
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rule() -> ProxyRule {
        ProxyRule {
            id: ConnectorId::new(),
            workspace_id: crate::ids::WorkspaceId::new(),
            slug: "gh".into(),
            upstream_base_url: "https://api.github.com".into(),
            allowed_methods: vec!["GET".into(), "POST".into()],
            allowed_path_prefix: "/repos".into(),
            allowed_headers: vec!["accept".into()],
            credential_ref: "github-token".into(),
            injection_mode: InjectionMode::Bearer,
            injection_name: None,
            timeout_ms: 10_000,
            max_response_bytes: 1_000_000,
            created_at: OffsetDateTime::now_utc(),
        }
    }

    #[test]
    fn method_must_be_listed() {
        assert!(rule().allows("GET", "/repos/a").is_ok());
        assert!(rule().allows("DELETE", "/repos/a").is_err());
    }

    #[test]
    fn path_must_stay_under_prefix() {
        let r = rule();
        assert!(r.allows("GET", "/repos").is_ok());
        assert!(r.allows("GET", "/repos/veilway/veilway").is_ok());
        assert!(r.allows("GET", "/user").is_err());
        assert!(r.allows("GET", "/reposevil").is_err()); // prefix confusion
    }

    #[test]
    fn root_prefix_allows_everything_below() {
        let mut r = rule();
        r.allowed_path_prefix = "/".into();
        assert!(r.allows("GET", "/anything").is_ok());
    }
}
