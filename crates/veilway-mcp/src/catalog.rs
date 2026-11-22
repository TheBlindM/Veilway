//! Tool catalog: the set of ToolContracts an agent session may see.
//!
//! Discovery filtering is a usability optimization only — `tools/call`
//! always re-authorizes (docs/05-mcp-design.md §6.1).

use async_trait::async_trait;
use serde_json::json;
use sha2::{Digest, Sha256};
use std::sync::Arc;
use veilway_domain::{DomainError, Principal, ToolContract, tool_pattern_matches};
use veilway_policy::{CapabilityStore, ToolContractRegistry};

#[async_trait]
pub trait ToolCatalog: Send + Sync {
    /// The active contracts visible to this principal under its current
    /// capabilities (name/description/schema only — no connector detail).
    async fn visible_tools(&self, principal: &Principal) -> Result<Vec<ToolContract>, DomainError>;

    /// Full action set available through scoped Discovery. Core-only
    /// catalogs default to the same contracts as Direct mode.
    async fn searchable_tools(
        &self,
        principal: &Principal,
    ) -> Result<Vec<ToolContract>, DomainError> {
        self.visible_tools(principal).await
    }

    /// Resolve a contract by name for call-time authorization.
    async fn resolve(&self, name: &str) -> Result<Option<ToolContract>, DomainError>;

    /// Resolve a contract in the caller's workspace.  Core-only catalogs use
    /// the global registry.
    async fn resolve_for(
        &self,
        _principal: &Principal,
        name: &str,
    ) -> Result<Option<ToolContract>, DomainError> {
        self.resolve(name).await
    }
}

/// Stable cache key for an Agent-visible catalog. Runtime handles, database
/// ids and timestamps are deliberately excluded; contract/schema/risk and
/// implementation provenance are enough to invalidate stale tool lists.
pub fn catalog_revision(contracts: &[ToolContract]) -> String {
    let mut material: Vec<_> = contracts
        .iter()
        .map(|contract| {
            json!({
                "name": contract.name,
                "contractVersion": contract.contract_version,
                "title": contract.title,
                "description": contract.description,
                "inputSchema": contract.input_schema,
                "outputSchema": contract.output_schema,
                "risk": contract.risk,
                "sideEffect": contract.side_effect,
                "idempotency": contract.idempotency,
                "timeoutMs": contract.timeout_ms,
                "maxOutputBytes": contract.max_output_bytes,
                "resourceBinding": contract.resource_binding,
                "implementation": contract.implementation,
                "status": contract.status,
            })
        })
        .collect();
    material.sort_by(|left, right| left["name"].as_str().cmp(&right["name"].as_str()));
    let encoded = serde_json::to_vec(&material).unwrap_or_default();
    format!("{:x}", Sha256::digest(encoded))
}

/// Catalog backed by the persistence layer.
pub struct StoreToolCatalog {
    caps: Arc<dyn CapabilityStore>,
    contracts: Arc<dyn ToolContractRegistry>,
}

impl StoreToolCatalog {
    pub fn new(caps: Arc<dyn CapabilityStore>, contracts: Arc<dyn ToolContractRegistry>) -> Self {
        Self { caps, contracts }
    }
}

#[async_trait]
impl ToolCatalog for StoreToolCatalog {
    async fn visible_tools(&self, principal: &Principal) -> Result<Vec<ToolContract>, DomainError> {
        let caps = self.caps.capabilities_for_principal(principal).await?;
        let now = time::OffsetDateTime::now_utc();
        let contracts = self.contracts.list_active_contracts().await?;
        Ok(contracts
            .into_iter()
            .filter(|c| {
                caps.iter().any(|cap| {
                    cap.revoked_at.is_none()
                        && cap.expires_at > now
                        && cap
                            .agent_id
                            .map(|a| a == principal.agent_id)
                            .unwrap_or(true)
                        && cap
                            .tool_patterns
                            .iter()
                            .any(|p| tool_pattern_matches(p, &c.name))
                })
            })
            .collect())
    }

    async fn resolve(&self, name: &str) -> Result<Option<ToolContract>, DomainError> {
        self.contracts.get_contract_by_name(name).await
    }
}
