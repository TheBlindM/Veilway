//! Capability grants and authorization decisions (see CONTEXT.md:
//! "Capability：允许某个主体在限定资源、动作、时间、配额和审批条件下执行能力的授权授予").

use crate::DomainError;
use crate::ids::{AgentId, CapabilityId, WorkspaceId};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use time::OffsetDateTime;

/// A persisted grant: subject (workspace + optional agent) may invoke tools
/// matching `tool_patterns` within the declared constraints until expiry.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Capability {
    pub id: CapabilityId,
    pub workspace_id: WorkspaceId,
    /// When `Some`, only sessions of this agent may use the grant.
    pub agent_id: Option<AgentId>,
    /// Glob-ish patterns matched against tool names, e.g.
    /// `customer.summary.read` or `orders.*`.
    pub tool_patterns: Vec<String>,
    /// Resource constraint name → allowed values (e.g. `customer_id` →
    /// specific ids). Empty means "no resource constraint beyond tools".
    #[serde(default)]
    pub resource_constraints: BTreeMap<String, Vec<String>>,
    /// Max admitted executions per database UTC minute for this capability,
    /// shared by all matching actions and sessions. `None` means unlimited.
    pub rate_limit_per_minute: Option<u32>,
    /// Names of actions requiring an approval before execution.
    #[serde(default)]
    pub approval_required: Vec<String>,
    pub expires_at: OffsetDateTime,
    pub created_at: OffsetDateTime,
    /// A one-way administrative revocation. Every valid timestamp excludes
    /// this grant, independently of its expiry or remaining quota.
    #[serde(default)]
    pub revoked_at: Option<OffsetDateTime>,
}

/// A failed execution admission, retaining the selected grant for audit.
/// This is an internal result, never a caller-supplied authorization assertion.
#[derive(Debug, Clone)]
pub struct ExecutionDenied {
    pub error: DomainError,
    pub capability_id: Option<CapabilityId>,
}

impl ExecutionDenied {
    pub fn new(error: DomainError, capability_id: Option<CapabilityId>) -> Self {
        Self {
            error,
            capability_id,
        }
    }
}

/// An authorization decision. Read-only decisions do not authorize execution;
/// an allowed execution admission is returned only after quota commit.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Decision {
    pub allow: bool,
    pub capability_id: Option<CapabilityId>,
    /// Tool the decision applies to (echo of the intent).
    pub tool_name: String,
    /// Whether an explicit approval is required before execution.
    pub approval_required: bool,
    /// Safe deny reason; `None` when allowed.
    pub deny_reason: Option<String>,
    pub decided_at: OffsetDateTime,
}

impl Decision {
    pub fn allow(
        capability_id: CapabilityId,
        tool_name: impl Into<String>,
        approval_required: bool,
    ) -> Self {
        Self {
            allow: true,
            capability_id: Some(capability_id),
            tool_name: tool_name.into(),
            approval_required,
            deny_reason: None,
            decided_at: OffsetDateTime::now_utc(),
        }
    }

    pub fn deny(tool_name: impl Into<String>, reason: impl Into<String>) -> Self {
        Self {
            allow: false,
            capability_id: None,
            tool_name: tool_name.into(),
            approval_required: false,
            deny_reason: Some(reason.into()),
            decided_at: OffsetDateTime::now_utc(),
        }
    }
}

/// Whether a `pattern` matches a concrete tool name.
///
/// Supported forms: exact match (`customer.summary.read`), prefix wildcard
/// (`orders.*` matches `orders.recent.list`), and `*` (matches everything —
/// intended for admin/testing only).
pub fn tool_pattern_matches(pattern: &str, tool_name: &str) -> bool {
    if pattern == "*" {
        return true;
    }
    if let Some(prefix) = pattern.strip_suffix(".*") {
        return tool_name == prefix || tool_name.starts_with(&format!("{prefix}."));
    }
    pattern == tool_name
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn exact_match() {
        assert!(tool_pattern_matches(
            "customer.summary.read",
            "customer.summary.read"
        ));
        assert!(!tool_pattern_matches(
            "customer.summary.read",
            "customer.summary.write"
        ));
    }

    #[test]
    fn prefix_wildcard() {
        assert!(tool_pattern_matches("orders.*", "orders.recent.list"));
        assert!(!tool_pattern_matches("orders.*", "customers.summary.read"));
        // Wildcard must not match sibling namespaces.
        assert!(!tool_pattern_matches("orders.*", "ordersx.recent.list"));
    }

    #[test]
    fn star_matches_all() {
        assert!(tool_pattern_matches("*", "anything.at.all"));
    }
}
