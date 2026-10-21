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
    /// the global registry; plugin-aware catalogs override this so an action
    /// that was disabled or unbound after discovery fails at call time.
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
/// immutable plugin provenance are enough to invalidate stale tool lists.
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

/// Merge stable Core contracts with the contracts contributed by installed,
/// enabled and workspace-bound application plugins.
pub struct PluginAwareCatalog {
    core: Arc<dyn ToolCatalog>,
    plugins: Arc<dyn veilway_plugin::PluginActionSource>,
    capabilities: Arc<dyn CapabilityStore>,
}

impl PluginAwareCatalog {
    pub fn new(
        core: Arc<dyn ToolCatalog>,
        plugins: Arc<dyn veilway_plugin::PluginActionSource>,
        capabilities: Arc<dyn CapabilityStore>,
    ) -> Self {
        Self {
            core,
            plugins,
            capabilities,
        }
    }

    async fn filter_by_capability(
        &self,
        principal: &Principal,
        candidates: Vec<ToolContract>,
    ) -> Result<Vec<ToolContract>, DomainError> {
        let caps = self
            .capabilities
            .capabilities_for_principal(principal)
            .await?;
        let now = time::OffsetDateTime::now_utc();
        Ok(candidates
            .into_iter()
            .filter(|contract| {
                caps.iter().any(|cap| {
                    cap.revoked_at.is_none()
                        && cap.expires_at > now
                        && cap
                            .agent_id
                            .map(|id| id == principal.agent_id)
                            .unwrap_or(true)
                        && cap
                            .tool_patterns
                            .iter()
                            .any(|pattern| tool_pattern_matches(pattern, &contract.name))
                })
            })
            .collect())
    }

    fn merge_contracts(
        mut core: Vec<ToolContract>,
        plugins: Vec<ToolContract>,
    ) -> Vec<ToolContract> {
        core.extend(plugins);
        core.sort_by(|a, b| a.name.cmp(&b.name));
        core.dedup_by(|a, b| a.name == b.name);
        core
    }
}

#[async_trait]
impl ToolCatalog for PluginAwareCatalog {
    async fn visible_tools(&self, principal: &Principal) -> Result<Vec<ToolContract>, DomainError> {
        let core = self.core.visible_tools(principal).await?;
        let plugin_contracts = self
            .plugins
            .direct_contracts(principal.workspace_id)
            .await?;
        let plugins = self
            .filter_by_capability(principal, plugin_contracts)
            .await?;
        Ok(Self::merge_contracts(core, plugins))
    }

    async fn searchable_tools(
        &self,
        principal: &Principal,
    ) -> Result<Vec<ToolContract>, DomainError> {
        let core = self.core.searchable_tools(principal).await?;
        let plugin_contracts = self
            .plugins
            .visible_contracts(principal.workspace_id)
            .await?;
        let plugins = self
            .filter_by_capability(principal, plugin_contracts)
            .await?;
        Ok(Self::merge_contracts(core, plugins))
    }

    async fn resolve(&self, name: &str) -> Result<Option<ToolContract>, DomainError> {
        self.core.resolve(name).await
    }

    async fn resolve_for(
        &self,
        principal: &Principal,
        name: &str,
    ) -> Result<Option<ToolContract>, DomainError> {
        if let Some(core) = self.core.resolve_for(principal, name).await? {
            return Ok(Some(core));
        }
        self.plugins
            .resolve_for_workspace(principal.workspace_id, name)
            .await
    }
}
