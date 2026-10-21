//! Application plugin contracts and the small seam used by Core to host them.
//!
//! Plugins are deliberately not MCP servers.  A plugin contributes validated
//! `ToolContract`s and an invocation implementation; the Core MCP gateway
//! remains responsible for session authentication, capability authorization,
//! result projection and audit.  The first implementation includes an
//! in-memory/mock host for development and conformance tests. OCI download,
//! signature verification and an out-of-process RPC host implement the same
//! traits without changing the gateway.

mod catalog;
mod connections;
mod container_owner;
mod http_target;
mod package;
mod process_host;
mod registry;
pub mod rpc;
mod runtime_preflight;

pub use catalog::{
    JsonPluginCatalogSource, PluginCatalogEntry, PluginCatalogSource,
    SignedHttpPluginCatalogSource, SignedOciPluginCatalogSource, catalog_signing_payload,
};
pub use connections::{
    MysqlConnection, MysqlOrderBy, MysqlOrderDirection, MysqlReadQuery, PluginConnection,
    RedisConnection, validate_cache_key,
};
pub use http_target::normalize_plugin_http_target;
pub use package::{
    DirectoryPluginPackageSource, PluginAdmissionPolicy, PluginArtifactDescriptor,
    PluginPackageEnvelope, PluginPackageProvenance, PluginPackageSource, PluginSecurity,
    PluginSecurityStatus, PluginSignature, PluginTrustStore, SbomSeverity, VerifiedPluginPackage,
    package_signing_payload, sha256_digest, verify_package, verify_package_with_policy,
};
pub use process_host::{
    ContainerSandboxPolicy, PluginSandboxPolicy, ProcessPluginHost, ProcessPluginSpec,
};
pub use registry::{OciRegistryConfig, OciRegistryPackageSource};
pub use rpc::{PluginBrokerRequest, PluginBrokerResponse, PluginInvocationStep};

use async_trait::async_trait;
use regex::Regex;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use tokio::sync::{RwLock, broadcast};
use veilway_domain::{
    ContractStatus, DomainError, Idempotency, ImplementationProvenance, Principal, Risk,
    SideEffect, ToolContract, WorkspaceId,
};

/// Version of the Core ↔ plugin RPC/host contract.
pub const PLUGIN_API_VERSION: &str = "1.0";
/// Hard upper bound for a Direct pack. Larger application catalogs must use a
/// Discovery pack or be split by domain/permission so a workspace never
/// receives an unbounded tool list by accident.
pub const MAX_DIRECT_PACK_TOOLS: usize = 20;
/// Synchronous plugin actions must finish within this bound. Longer work
/// should return an invocation id and expose progress as a resource.
pub const MAX_PLUGIN_ACTION_TIMEOUT_MS: u32 = 120_000;

/// Catalog invalidation may affect every workspace or one specific workspace.
/// SSE consumers still compare their visible catalog before notifying Agents.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PluginCatalogChange {
    pub revision: u64,
    pub workspace_id: Option<WorkspaceId>,
}

/// A package's public, secret-free description.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PluginManifest {
    /// Globally unique publisher id, e.g. `com.veilway.github`.
    pub id: String,
    /// Application implementation version.  This is not a tool contract
    /// version and may be upgraded independently.
    pub version: String,
    /// Semver-compatible API range understood by the plugin runtime.
    pub plugin_api: String,
    /// Lower-case namespace used in agent-visible action names.
    pub namespace: String,
    pub display_name: String,
    pub publisher: String,
    #[serde(default)]
    pub permissions: PluginPermissions,
    pub packs: Vec<PluginPack>,
    pub actions: Vec<PluginAction>,
}

/// Secret-free, operator-facing description of the contract and permission
/// changes between two plugin revisions. It is used by the admin upgrade
/// preview; it is never an Agent authorization token.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct PluginManifestDiff {
    pub from_version: String,
    pub to_version: String,
    pub added_actions: Vec<String>,
    pub removed_actions: Vec<String>,
    pub changed_actions: Vec<PluginActionDiff>,
    pub added_packs: Vec<String>,
    pub removed_packs: Vec<String>,
    pub changed_packs: Vec<String>,
    pub permission_changes: Vec<PluginPermissionDiff>,
}

impl PluginManifestDiff {
    pub fn is_empty(&self) -> bool {
        self.added_actions.is_empty()
            && self.removed_actions.is_empty()
            && self.changed_actions.is_empty()
            && self.added_packs.is_empty()
            && self.removed_packs.is_empty()
            && self.changed_packs.is_empty()
            && self.permission_changes.is_empty()
    }

    /// Any contract, pack or permission change requires an explicit operator
    /// review before an HTTP upgrade endpoint may switch the active revision.
    pub fn requires_reapproval(&self) -> bool {
        !self.is_empty()
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PluginActionDiff {
    pub id: String,
    pub old_contract_version: u32,
    pub new_contract_version: u32,
    pub schema_changed: bool,
    pub risk_changed: bool,
    pub side_effect_changed: bool,
    pub idempotency_changed: bool,
    pub resource_binding_changed: bool,
    pub connector_changed: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PluginPermissionDiff {
    pub field: String,
    pub added: Vec<String>,
    pub removed: Vec<String>,
    pub old_max_concurrency: Option<u32>,
    pub new_max_concurrency: Option<u32>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct PluginPermissions {
    #[serde(default)]
    pub network_hosts: Vec<String>,
    /// Relative path prefixes a broker request may target. Empty means that
    /// the plugin has no broker egress paths, even if a host is declared.
    #[serde(default)]
    pub network_path_prefixes: Vec<String>,
    /// HTTP methods allowed for the broker's `http` operation. Empty means
    /// no method is allowed; plugins should explicitly declare `GET`, `POST`,
    /// etc. in the signed manifest.
    #[serde(default)]
    pub network_methods: Vec<String>,
    #[serde(default)]
    pub credential_types: Vec<String>,
    /// Credential aliases that plugin actions may ask the broker to use. A
    /// broker-capable plugin must declare these aliases explicitly; a
    /// workspace binding cannot silently add a new credential name.
    #[serde(default)]
    pub credential_aliases: Vec<String>,
    #[serde(default)]
    pub max_concurrency: Option<u32>,
    /// Operation names that may be submitted to the Core credential broker.
    /// An empty list means that the plugin cannot request broker work. The
    /// list is deliberately part of the signed manifest so a runtime cannot
    /// silently broaden its outbound authority.
    #[serde(default)]
    pub broker_operations: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PluginPack {
    pub id: String,
    pub surface: PluginSurface,
    /// Action ids (`issue.read`), not full names.  The Core expands and
    /// validates these against this manifest's namespace.
    #[serde(default)]
    pub tools: Vec<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum PluginSurface {
    Direct,
    Discovery,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PluginAction {
    /// Stable action id inside the plugin namespace, e.g. `issue.read`.
    pub id: String,
    pub contract_version: u32,
    pub title: String,
    pub description: String,
    pub input_schema: Value,
    pub output_schema: Value,
    pub risk: Risk,
    pub side_effect: SideEffect,
    pub idempotency: Idempotency,
    pub timeout_ms: u32,
    pub max_output_bytes: u32,
    #[serde(default)]
    pub resource_binding: Option<String>,
    /// Opaque connector name interpreted by the plugin runtime.  It is never
    /// accepted from Agent input.
    pub connector: String,
    #[serde(default)]
    pub output_profile: Option<String>,
}

impl PluginAction {
    pub fn tool_name(&self, namespace: &str) -> String {
        format!("{namespace}.{}", self.id)
    }

    pub fn to_contract(
        &self,
        manifest: &PluginManifest,
        implementation: ImplementationProvenance,
    ) -> ToolContract {
        ToolContract {
            id: veilway_domain::ToolContractId::new(),
            name: self.tool_name(&manifest.namespace),
            pack: format!("plugin:{}", manifest.id),
            contract_version: self.contract_version,
            title: self.title.clone(),
            description: self.description.clone(),
            input_schema: self.input_schema.clone(),
            output_schema: self.output_schema.clone(),
            risk: self.risk,
            side_effect: self.side_effect,
            idempotency: self.idempotency,
            timeout_ms: self.timeout_ms,
            max_output_bytes: self.max_output_bytes,
            resource_binding: self.resource_binding.clone(),
            connector_ref: format!("plugin:{}:{}", manifest.id, self.connector),
            output_profile: self.output_profile.clone(),
            implementation: Some(implementation),
            status: ContractStatus::Active,
            published_at: time::OffsetDateTime::now_utc(),
        }
    }
}

/// Compare two validated manifests without including runtime bytes or
/// credentials. The result is deterministic so it can be displayed in the
/// admin UI and included in an audit event.
pub fn diff_plugin_manifests(
    current: &PluginManifest,
    candidate: &PluginManifest,
) -> Result<PluginManifestDiff, DomainError> {
    if current.id != candidate.id || current.namespace != candidate.namespace {
        return Err(DomainError::validation(
            "plugin id and namespace cannot change during an upgrade",
        ));
    }
    validate_manifest(current)?;
    validate_manifest(candidate)?;

    let current_actions: BTreeMap<&str, &PluginAction> = current
        .actions
        .iter()
        .map(|action| (action.id.as_str(), action))
        .collect();
    let candidate_actions: BTreeMap<&str, &PluginAction> = candidate
        .actions
        .iter()
        .map(|action| (action.id.as_str(), action))
        .collect();
    let action_ids: BTreeSet<&str> = current_actions
        .keys()
        .chain(candidate_actions.keys())
        .copied()
        .collect();
    let mut diff = PluginManifestDiff {
        from_version: current.version.clone(),
        to_version: candidate.version.clone(),
        ..PluginManifestDiff::default()
    };
    for action_id in action_ids {
        match (
            current_actions.get(action_id),
            candidate_actions.get(action_id),
        ) {
            (None, Some(_)) => diff.added_actions.push(action_id.to_owned()),
            (Some(_), None) => diff.removed_actions.push(action_id.to_owned()),
            (Some(old), Some(new)) => {
                let schema_changed =
                    old.input_schema != new.input_schema || old.output_schema != new.output_schema;
                let risk_changed = old.risk != new.risk;
                let side_effect_changed = old.side_effect != new.side_effect;
                let idempotency_changed = old.idempotency != new.idempotency;
                let resource_binding_changed = old.resource_binding != new.resource_binding;
                let connector_changed = old.connector != new.connector;
                let contract_metadata_changed = old.title != new.title
                    || old.description != new.description
                    || old.timeout_ms != new.timeout_ms
                    || old.max_output_bytes != new.max_output_bytes
                    || old.output_profile != new.output_profile;
                if old.contract_version != new.contract_version
                    || schema_changed
                    || risk_changed
                    || side_effect_changed
                    || idempotency_changed
                    || resource_binding_changed
                    || connector_changed
                    || contract_metadata_changed
                {
                    diff.changed_actions.push(PluginActionDiff {
                        id: action_id.to_owned(),
                        old_contract_version: old.contract_version,
                        new_contract_version: new.contract_version,
                        schema_changed,
                        risk_changed,
                        side_effect_changed,
                        idempotency_changed,
                        resource_binding_changed,
                        connector_changed,
                    });
                }
            }
            (None, None) => unreachable!("action id came from a union of action maps"),
        }
    }

    let current_packs: BTreeMap<&str, &PluginPack> = current
        .packs
        .iter()
        .map(|pack| (pack.id.as_str(), pack))
        .collect();
    let candidate_packs: BTreeMap<&str, &PluginPack> = candidate
        .packs
        .iter()
        .map(|pack| (pack.id.as_str(), pack))
        .collect();
    let pack_ids: BTreeSet<&str> = current_packs
        .keys()
        .chain(candidate_packs.keys())
        .copied()
        .collect();
    for pack_id in pack_ids {
        match (current_packs.get(pack_id), candidate_packs.get(pack_id)) {
            (None, Some(_)) => diff.added_packs.push(pack_id.to_owned()),
            (Some(_), None) => diff.removed_packs.push(pack_id.to_owned()),
            (Some(old), Some(new)) => {
                if old.surface != new.surface || old.tools != new.tools {
                    diff.changed_packs.push(pack_id.to_owned());
                }
            }
            (None, None) => unreachable!("pack id came from a union of pack maps"),
        }
    }

    diff_permission_field(
        &mut diff.permission_changes,
        "network_hosts",
        &current.permissions.network_hosts,
        &candidate.permissions.network_hosts,
        None,
        None,
    );
    diff_permission_field(
        &mut diff.permission_changes,
        "network_path_prefixes",
        &current.permissions.network_path_prefixes,
        &candidate.permissions.network_path_prefixes,
        None,
        None,
    );
    diff_permission_field(
        &mut diff.permission_changes,
        "network_methods",
        &current.permissions.network_methods,
        &candidate.permissions.network_methods,
        None,
        None,
    );
    diff_permission_field(
        &mut diff.permission_changes,
        "credential_types",
        &current.permissions.credential_types,
        &candidate.permissions.credential_types,
        None,
        None,
    );
    diff_permission_field(
        &mut diff.permission_changes,
        "credential_aliases",
        &current.permissions.credential_aliases,
        &candidate.permissions.credential_aliases,
        None,
        None,
    );
    diff_permission_field(
        &mut diff.permission_changes,
        "broker_operations",
        &current.permissions.broker_operations,
        &candidate.permissions.broker_operations,
        None,
        None,
    );
    diff_permission_field(
        &mut diff.permission_changes,
        "max_concurrency",
        &[],
        &[],
        Some(current.permissions.max_concurrency),
        Some(candidate.permissions.max_concurrency),
    );
    Ok(diff)
}

fn diff_permission_field(
    changes: &mut Vec<PluginPermissionDiff>,
    field: &str,
    old: &[String],
    new: &[String],
    old_max_concurrency: Option<Option<u32>>,
    new_max_concurrency: Option<Option<u32>>,
) {
    let old_set: BTreeSet<&str> = old.iter().map(String::as_str).collect();
    let new_set: BTreeSet<&str> = new.iter().map(String::as_str).collect();
    let mut added: Vec<String> = new_set
        .difference(&old_set)
        .map(|value| (*value).to_owned())
        .collect();
    let mut removed: Vec<String> = old_set
        .difference(&new_set)
        .map(|value| (*value).to_owned())
        .collect();
    let old_max = old_max_concurrency.flatten();
    let new_max = new_max_concurrency.flatten();
    if added.is_empty() && removed.is_empty() && old_max == new_max {
        return;
    }
    added.sort();
    removed.sort();
    changes.push(PluginPermissionDiff {
        field: field.to_owned(),
        added,
        removed,
        old_max_concurrency: old_max,
        new_max_concurrency: new_max,
    });
}

/// Lifecycle is intentionally separate from workspace binding.  Installing a
/// package never makes its actions visible to an Agent.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum PluginLifecycle {
    Installed,
    Enabled,
    Bound,
    Disabled,
}

impl PluginLifecycle {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Installed => "installed",
            Self::Enabled => "enabled",
            Self::Bound => "bound",
            Self::Disabled => "disabled",
        }
    }

    pub fn parse(value: &str) -> Option<Self> {
        match value {
            "installed" => Some(Self::Installed),
            "enabled" => Some(Self::Enabled),
            "bound" => Some(Self::Bound),
            "disabled" => Some(Self::Disabled),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PluginBinding {
    pub workspace_id: WorkspaceId,
    /// Selected pack ids.  A binding with no packs is invalid and cannot
    /// expose an action surface.
    pub packs: Vec<String>,
    #[serde(default)]
    pub credential_refs: BTreeMap<String, String>,
    #[serde(default)]
    pub connections: BTreeMap<String, PluginConnection>,
}

/// Durable representation used by a control-plane persistence adapter.
/// Handles and process state are intentionally absent and are reconstructed
/// by [`PluginRegistry::restore`] on service startup.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PluginSnapshot {
    pub manifest: PluginManifest,
    pub lifecycle: PluginLifecycle,
    #[serde(default)]
    pub security: PluginSecurity,
    #[serde(default)]
    pub bindings: Vec<PluginBinding>,
}

/// A previously verified implementation kept for a controlled rollback. It
/// intentionally contains only the public manifest and package evidence; the
/// runtime handle is always recreated through `PluginHost`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PluginRevision {
    pub manifest: PluginManifest,
    pub security: PluginSecurity,
}

/// Secret-free control-plane view used by the admin API.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PluginInstallation {
    pub manifest: PluginManifest,
    pub lifecycle: PluginLifecycle,
    pub security: PluginSecurity,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PluginInvocationContext {
    pub principal: Principal,
    pub action: String,
    /// The plugin receives references, never credential bytes or bearer
    /// tokens.  The host may use this to select a broker operation.
    #[serde(default)]
    pub credential_refs: BTreeMap<String, String>,
    /// Core-only configuration: never serialize endpoints or routes to a plugin.
    #[serde(skip)]
    pub connections: BTreeMap<String, PluginConnection>,
}

/// Context passed to the Core-side credential broker.  `credential_ref` is
/// resolved from a workspace binding after the plugin supplied only an alias;
/// the plugin process never receives this struct or the resolved reference.
#[derive(Debug, Clone)]
pub struct PluginBrokerExecution {
    pub plugin_id: String,
    pub action: String,
    pub principal: Principal,
    pub request_id: String,
    pub credential_ref: String,
    pub operation: String,
    pub target: String,
    pub params: BTreeMap<String, String>,
    pub allowed_network_hosts: Vec<String>,
    pub connection: Option<PluginConnection>,
}

/// The only callback a PluginHost may use for plugin outbound work. Concrete
/// adapters may wrap Vault, Infisical, an HTTP connector, or a test provider,
/// but they must return application data rather than credential bytes.
#[async_trait]
pub trait PluginCredentialBroker: Send + Sync {
    async fn execute(
        &self,
        request: PluginBrokerExecution,
    ) -> Result<PluginBrokerResponse, DomainError>;
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PluginResult {
    pub body: Value,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PluginHealth {
    pub status: PluginHealthStatus,
    pub detail: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum PluginHealthStatus {
    Healthy,
    Unhealthy,
    Starting,
    Stopped,
}

/// Opaque runtime handle.  It prevents Core from depending on process/socket
/// details and makes side-by-side versions possible.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct PluginHandle(pub String);

/// Versioned host seam.  A production implementation can launch a sandboxed
/// process and speak Plugin RPC; the gateway only sees this interface.
#[async_trait]
pub trait PluginHost: Send + Sync {
    async fn start(
        &self,
        manifest: &PluginManifest,
        provenance: &PluginPackageProvenance,
    ) -> Result<PluginHandle, DomainError>;
    async fn invoke(
        &self,
        handle: &PluginHandle,
        action: &str,
        input: Value,
        context: PluginInvocationContext,
    ) -> Result<PluginResult, DomainError>;
    async fn health(&self, handle: &PluginHandle) -> Result<PluginHealth, DomainError>;
    async fn stop(&self, handle: &PluginHandle) -> Result<(), DomainError>;
}

/// Persistence seam for plugin control-plane state. Implementations store
/// only manifests, lifecycle and opaque credential references—never runtime
/// handles or secret bytes.
#[async_trait]
pub trait PluginStateStore: Send + Sync {
    async fn insert_plugin(
        &self,
        manifest: &PluginManifest,
        lifecycle: PluginLifecycle,
        security: &PluginSecurity,
    ) -> Result<(), DomainError>;
    async fn update_plugin_lifecycle(
        &self,
        plugin_id: &str,
        lifecycle: PluginLifecycle,
    ) -> Result<(), DomainError>;
    async fn update_plugin_security(
        &self,
        plugin_id: &str,
        security: &PluginSecurity,
    ) -> Result<(), DomainError>;
    async fn upsert_plugin_binding(
        &self,
        plugin_id: &str,
        binding: &PluginBinding,
    ) -> Result<(), DomainError>;
    async fn delete_plugin_binding(
        &self,
        plugin_id: &str,
        workspace_id: WorkspaceId,
    ) -> Result<(), DomainError>;
    async fn load_plugins(&self) -> Result<Vec<PluginSnapshot>, DomainError>;

    /// Persist a new active revision while retaining the previous verified
    /// revision for rollback. Implementations should make this operation
    /// atomic with the active installation update.
    async fn upgrade_plugin(
        &self,
        _plugin_id: &str,
        _manifest: &PluginManifest,
        _security: &PluginSecurity,
    ) -> Result<(), DomainError> {
        Err(DomainError::internal())
    }

    /// Return the most recently active revision that is not the current one.
    async fn previous_plugin_revision(
        &self,
        _plugin_id: &str,
    ) -> Result<Option<PluginRevision>, DomainError> {
        Ok(None)
    }

    /// Atomically activate the persisted previous revision during rollback.
    async fn rollback_plugin(&self, _plugin_id: &str) -> Result<PluginRevision, DomainError> {
        Err(DomainError::internal())
    }
}

/// Source of plugin-provided contracts and invocation.  This trait lives in
/// the plugin crate so an alternative registry (OCI, database, or test) can
/// be used by MCP without depending on a concrete host.
#[async_trait]
pub trait PluginActionSource: Send + Sync {
    /// Contracts from selected Direct packs. These may be preloaded into the
    /// Agent's `tools/list` surface.
    async fn direct_contracts(
        &self,
        workspace_id: WorkspaceId,
    ) -> Result<Vec<ToolContract>, DomainError> {
        self.visible_contracts(workspace_id).await
    }

    /// All contracts from selected Direct and Discovery packs. This powers
    /// scoped search/guide/execute without preloading every schema.
    async fn visible_contracts(
        &self,
        workspace_id: WorkspaceId,
    ) -> Result<Vec<ToolContract>, DomainError>;
    async fn resolve_for_workspace(
        &self,
        workspace_id: WorkspaceId,
        name: &str,
    ) -> Result<Option<ToolContract>, DomainError>;
    async fn invoke(
        &self,
        principal: &Principal,
        contract: &ToolContract,
        input: Value,
    ) -> Result<Value, DomainError>;
}

struct RegisteredPlugin {
    manifest: PluginManifest,
    lifecycle: PluginLifecycle,
    security: PluginSecurity,
    handle: Option<PluginHandle>,
    // A read permit is acquired while the registry read lock still pins the
    // current handle. Replacing this gate at a revision switch lets the old
    // process finish existing calls while new calls use the new process.
    in_flight: Arc<RwLock<()>>,
    bindings: BTreeMap<WorkspaceId, PluginBinding>,
    previous: Option<PluginRevision>,
}

/// In-memory registry used by the server seam and tests.  Persistence and OCI
/// catalog adapters can replace the storage while preserving this behavior.
pub struct PluginRegistry {
    host: Arc<dyn PluginHost>,
    state_store: Option<Arc<dyn PluginStateStore>>,
    plugins: RwLock<BTreeMap<String, RegisteredPlugin>>,
    catalog_revision: AtomicU64,
    catalog_changes: broadcast::Sender<PluginCatalogChange>,
}

impl PluginRegistry {
    async fn stop_after_drain(
        host: Arc<dyn PluginHost>,
        handle: PluginHandle,
        in_flight: Arc<RwLock<()>>,
    ) -> Result<(), DomainError> {
        let _drained = in_flight.write_owned().await;
        host.stop(&handle).await
    }

    fn retire_runtime(&self, handle: PluginHandle, in_flight: Arc<RwLock<()>>) {
        let host = Arc::clone(&self.host);
        tokio::spawn(async move {
            if let Err(error) = Self::stop_after_drain(host, handle, in_flight).await {
                tracing::warn!(error = %error, "failed to stop drained plugin runtime");
            }
        });
    }

    pub fn new(host: Arc<dyn PluginHost>) -> Self {
        let (catalog_changes, _) = broadcast::channel(32);
        Self {
            host,
            state_store: None,
            plugins: RwLock::new(BTreeMap::new()),
            catalog_revision: AtomicU64::new(0),
            catalog_changes,
        }
    }

    pub fn persistent(host: Arc<dyn PluginHost>, state_store: Arc<dyn PluginStateStore>) -> Self {
        let (catalog_changes, _) = broadcast::channel(32);
        Self {
            host,
            state_store: Some(state_store),
            plugins: RwLock::new(BTreeMap::new()),
            catalog_revision: AtomicU64::new(0),
            catalog_changes,
        }
    }

    /// Revision and notification stream for MCP clients that maintain a
    /// long-lived stream. Notifications are advisory only; clients must call
    /// `tools/list` again and every `tools/call` still authorizes at call time.
    pub fn catalog_revision(&self) -> u64 {
        self.catalog_revision.load(Ordering::Acquire)
    }

    pub fn subscribe_catalog_changes(&self) -> broadcast::Receiver<PluginCatalogChange> {
        self.catalog_changes.subscribe()
    }

    pub fn notify_catalog_changed(&self) {
        self.publish_catalog_change(None);
    }

    pub fn notify_workspace_catalog_changed(&self, workspace_id: WorkspaceId) {
        self.publish_catalog_change(Some(workspace_id));
    }

    fn publish_catalog_change(&self, workspace_id: Option<WorkspaceId>) {
        let revision = self.catalog_revision.fetch_add(1, Ordering::AcqRel) + 1;
        let _ = self.catalog_changes.send(PluginCatalogChange {
            revision,
            workspace_id,
        });
    }

    /// Rehydrate persisted manifests and bindings, then restart runtimes that
    /// were enabled before shutdown. Any incompatible/corrupt manifest or
    /// failed runtime start fails startup instead of silently exposing a
    /// partial tool surface.
    pub async fn restore(&self) -> Result<(), DomainError> {
        let Some(store) = &self.state_store else {
            return Ok(());
        };
        let snapshots = store.load_plugins().await?;
        let mut restored = BTreeMap::new();
        for snapshot in snapshots {
            validate_manifest(&snapshot.manifest)?;
            if restored.contains_key(&snapshot.manifest.id)
                || restored.values().any(|plugin: &RegisteredPlugin| {
                    plugin.manifest.namespace == snapshot.manifest.namespace
                })
            {
                return Err(DomainError::validation(
                    "persisted plugin id or namespace is duplicated",
                ));
            }
            let valid_packs: BTreeSet<&str> = snapshot
                .manifest
                .packs
                .iter()
                .map(|pack| pack.id.as_str())
                .collect();
            for binding in &snapshot.bindings {
                validate_credential_refs(&binding.credential_refs)?;
                validate_connections(&snapshot.manifest, binding)?;
                if binding.packs.is_empty()
                    || binding
                        .packs
                        .iter()
                        .any(|pack| !valid_packs.contains(pack.as_str()))
                {
                    return Err(DomainError::validation(
                        "persisted plugin binding references an invalid pack",
                    ));
                }
            }
            let binding_count = snapshot.bindings.len();
            let bindings: BTreeMap<WorkspaceId, PluginBinding> = snapshot
                .bindings
                .into_iter()
                .map(|binding| (binding.workspace_id, binding))
                .collect();
            if bindings.len() != binding_count {
                return Err(DomainError::validation(
                    "persisted plugin has duplicate workspace bindings",
                ));
            }
            if snapshot.lifecycle == PluginLifecycle::Installed && !bindings.is_empty() {
                return Err(DomainError::validation(
                    "installed plugin cannot have workspace bindings",
                ));
            }
            let mut expected_lifecycle = match snapshot.lifecycle {
                PluginLifecycle::Bound if bindings.is_empty() => PluginLifecycle::Enabled,
                PluginLifecycle::Enabled if !bindings.is_empty() => PluginLifecycle::Bound,
                other => other,
            };
            // Older databases may contain enabled manifest-only records from
            // before package admission existed. Never restart those records.
            if matches!(
                expected_lifecycle,
                PluginLifecycle::Enabled | PluginLifecycle::Bound
            ) && !snapshot.security.is_verified()
            {
                expected_lifecycle = PluginLifecycle::Disabled;
                store
                    .update_plugin_lifecycle(&snapshot.manifest.id, expected_lifecycle)
                    .await?;
            }
            let mut security = snapshot.security;
            let handle = if matches!(
                expected_lifecycle,
                PluginLifecycle::Enabled | PluginLifecycle::Bound
            ) {
                let provenance = security.verified_provenance()?;
                match self.host.start(&snapshot.manifest, provenance).await {
                    Ok(handle) => Some(handle),
                    Err(_) => {
                        // A broken plugin must not prevent Core from
                        // starting or leave stale Agent tools visible. Keep
                        // the manifest/provenance for operator diagnostics,
                        // but require a fresh package admission to recover.
                        security = security
                            .quarantined_from("plugin runtime failed to start during restore");
                        expected_lifecycle = PluginLifecycle::Disabled;
                        store
                            .update_plugin_security(&snapshot.manifest.id, &security)
                            .await?;
                        store
                            .update_plugin_lifecycle(
                                &snapshot.manifest.id,
                                PluginLifecycle::Disabled,
                            )
                            .await?;
                        None
                    }
                }
            } else {
                None
            };
            restored.insert(
                snapshot.manifest.id.clone(),
                RegisteredPlugin {
                    manifest: snapshot.manifest,
                    lifecycle: expected_lifecycle,
                    security,
                    handle,
                    in_flight: Arc::new(RwLock::new(())),
                    bindings,
                    previous: None,
                },
            );
        }
        let restored_any = !restored.is_empty();
        *self.plugins.write().await = restored;
        if restored_any {
            self.notify_catalog_changed();
        }
        Ok(())
    }

    /// Register manifest metadata for review. It cannot be enabled until a
    /// verified package replaces this unverified admission record.
    pub async fn register_manifest(&self, manifest: PluginManifest) -> Result<(), DomainError> {
        self.install_with_security(manifest, PluginSecurity::unverified())
            .await
    }

    /// Install a package capability produced by [`verify_package`].
    pub async fn install_verified(
        &self,
        package: VerifiedPluginPackage,
    ) -> Result<(), DomainError> {
        let (manifest, security) = package.into_parts();
        validate_manifest(&manifest)?;
        {
            let mut plugins = self.plugins.write().await;
            if let Some(existing) = plugins.get_mut(&manifest.id) {
                if existing.handle.is_some()
                    || matches!(
                        existing.lifecycle,
                        PluginLifecycle::Enabled | PluginLifecycle::Bound
                    )
                {
                    return Err(DomainError::validation(
                        "an active plugin cannot be replaced during package admission",
                    ));
                }
                let registered = serde_json::to_value(&existing.manifest)
                    .map_err(|_| DomainError::internal())?;
                let verified =
                    serde_json::to_value(&manifest).map_err(|_| DomainError::internal())?;
                if registered != verified {
                    return Err(DomainError::validation(
                        "verified package manifest does not match the registered manifest",
                    ));
                }
                if existing.security.is_verified() {
                    if existing.security.is_same_verified_artifact(&security) {
                        return Ok(());
                    }
                    return Err(DomainError::validation(
                        "a different verified artifact is already installed for this plugin version",
                    ));
                }
                if let Some(store) = &self.state_store {
                    store
                        .update_plugin_security(&manifest.id, &security)
                        .await?;
                }
                existing.security = security;
                drop(plugins);
                self.notify_catalog_changed();
                return Ok(());
            }
        }
        self.install_with_security(manifest, security).await
    }

    /// Start and health-check a candidate implementation before it receives
    /// any traffic. The old runtime remains alive until persistence and the
    /// in-memory catalog have switched to the candidate.
    async fn start_checked(
        &self,
        manifest: &PluginManifest,
        security: &PluginSecurity,
    ) -> Result<PluginHandle, DomainError> {
        let provenance = security.verified_provenance()?;
        let handle = self.host.start(manifest, provenance).await?;
        let health = self.host.health(&handle).await;
        match health {
            Ok(PluginHealth {
                status: PluginHealthStatus::Healthy | PluginHealthStatus::Starting,
                ..
            }) => Ok(handle),
            Ok(_) => {
                let _ = self.host.stop(&handle).await;
                Err(DomainError::new(
                    veilway_domain::ErrorCode::UpstreamUnavailable,
                    "plugin upgrade candidate failed its health check",
                ))
            }
            Err(error) => {
                let _ = self.host.stop(&handle).await;
                Err(error)
            }
        }
    }

    /// Activate a new verified artifact side-by-side with the current
    /// implementation. Existing workspace bindings are retained only when
    /// every selected pack and action still exists in the candidate manifest.
    pub async fn upgrade_verified(
        &self,
        package: VerifiedPluginPackage,
    ) -> Result<(), DomainError> {
        let (manifest, security) = package.into_parts();
        validate_manifest(&manifest)?;
        let mut plugins = self.plugins.write().await;
        let plugin = plugins
            .get_mut(&manifest.id)
            .ok_or_else(|| DomainError::not_found("plugin not found"))?;
        if plugin.manifest.namespace != manifest.namespace {
            return Err(DomainError::validation(
                "plugin namespace cannot change during an upgrade",
            ));
        }
        if !security.is_verified() {
            return Err(DomainError::capability_denied(
                "plugin upgrade package is not verified",
            ));
        }
        if plugin.security.is_same_verified_artifact(&security) {
            if serde_json::to_value(&plugin.manifest).map_err(|_| DomainError::internal())?
                == serde_json::to_value(&manifest).map_err(|_| DomainError::internal())?
            {
                return Ok(());
            }
            return Err(DomainError::validation(
                "verified artifact is already active with a different manifest",
            ));
        }
        if plugin.security.verified_provenance()?.artifact_digest
            == security.verified_provenance()?.artifact_digest
        {
            return Err(DomainError::validation(
                "a plugin upgrade must use a different immutable artifact digest",
            ));
        }
        if plugin.manifest.version == manifest.version {
            return Err(DomainError::validation(
                "a different artifact cannot replace the active plugin version",
            ));
        }
        validate_bound_packs(&manifest, &plugin.bindings)?;
        validate_upgrade_contracts(&plugin.manifest, &manifest, &plugin.bindings)?;

        let previous = PluginRevision {
            manifest: plugin.manifest.clone(),
            security: plugin.security.clone(),
        };
        let should_run = plugin.handle.is_some()
            || matches!(
                plugin.lifecycle,
                PluginLifecycle::Enabled | PluginLifecycle::Bound
            );
        let candidate_handle = if should_run {
            Some(self.start_checked(&manifest, &security).await?)
        } else {
            None
        };

        if let Some(store) = &self.state_store
            && let Err(error) = store
                .upgrade_plugin(&manifest.id, &manifest, &security)
                .await
        {
            if let Some(handle) = &candidate_handle {
                let _ = self.host.stop(handle).await;
            }
            return Err(error);
        }

        let old_handle = std::mem::replace(&mut plugin.handle, candidate_handle);
        let old_in_flight = std::mem::replace(&mut plugin.in_flight, Arc::new(RwLock::new(())));
        plugin.previous = Some(previous);
        plugin.manifest = manifest;
        plugin.security = security;
        drop(plugins);
        self.notify_catalog_changed();
        if let Some(handle) = old_handle {
            self.retire_runtime(handle, old_in_flight);
        }
        Ok(())
    }

    /// Switch back to the last verified revision. The candidate is started
    /// and health-checked before the durable active pointer changes.
    pub async fn rollback(&self, plugin_id: &str) -> Result<(), DomainError> {
        let mut plugins = self.plugins.write().await;
        let plugin = plugins
            .get_mut(plugin_id)
            .ok_or_else(|| DomainError::not_found("plugin not found"))?;
        let previous = if let Some(store) = &self.state_store {
            store
                .previous_plugin_revision(plugin_id)
                .await?
                .ok_or_else(|| DomainError::not_found("plugin has no previous revision"))?
        } else {
            plugin
                .previous
                .clone()
                .ok_or_else(|| DomainError::not_found("plugin has no previous revision"))?
        };
        if previous.manifest.namespace != plugin.manifest.namespace {
            return Err(DomainError::validation(
                "previous plugin namespace is incompatible with the active binding",
            ));
        }
        previous.security.verified_provenance()?;
        validate_bound_packs(&previous.manifest, &plugin.bindings)?;

        let should_run = plugin.handle.is_some()
            || matches!(
                plugin.lifecycle,
                PluginLifecycle::Enabled | PluginLifecycle::Bound
            );
        let candidate_handle = if should_run {
            Some(
                self.start_checked(&previous.manifest, &previous.security)
                    .await?,
            )
        } else {
            None
        };
        if let Some(store) = &self.state_store
            && let Err(error) = store.rollback_plugin(plugin_id).await
        {
            if let Some(handle) = &candidate_handle {
                let _ = self.host.stop(handle).await;
            }
            return Err(error);
        }

        let current = PluginRevision {
            manifest: plugin.manifest.clone(),
            security: plugin.security.clone(),
        };
        let old_handle = std::mem::replace(&mut plugin.handle, candidate_handle);
        let old_in_flight = std::mem::replace(&mut plugin.in_flight, Arc::new(RwLock::new(())));
        plugin.previous = Some(current);
        plugin.manifest = previous.manifest;
        plugin.security = previous.security;
        drop(plugins);
        self.notify_catalog_changed();
        if let Some(handle) = old_handle {
            self.retire_runtime(handle, old_in_flight);
        }
        Ok(())
    }

    async fn install_with_security(
        &self,
        manifest: PluginManifest,
        security: PluginSecurity,
    ) -> Result<(), DomainError> {
        validate_manifest(&manifest)?;
        if security.status == PluginSecurityStatus::Verified && !security.is_verified() {
            return Err(DomainError::validation(
                "verified plugin package is missing provenance",
            ));
        }
        let mut plugins = self.plugins.write().await;
        if plugins.contains_key(&manifest.id) {
            return Err(DomainError::validation("plugin id is already installed"));
        }
        // Namespace collisions are rejected before a plugin can be enabled;
        // this keeps Agent-facing names globally unambiguous.
        for existing in plugins.values() {
            if existing.manifest.namespace == manifest.namespace {
                return Err(DomainError::validation(
                    "plugin namespace is already installed",
                ));
            }
            if existing.manifest.actions.iter().any(|a| {
                manifest.actions.iter().any(|b| {
                    a.tool_name(&existing.manifest.namespace) == b.tool_name(&manifest.namespace)
                })
            }) {
                return Err(DomainError::validation(
                    "plugin action name collides with installed plugin",
                ));
            }
        }
        if let Some(store) = &self.state_store {
            store
                .insert_plugin(&manifest, PluginLifecycle::Installed, &security)
                .await?;
        }
        plugins.insert(
            manifest.id.clone(),
            RegisteredPlugin {
                manifest,
                lifecycle: PluginLifecycle::Installed,
                security,
                handle: None,
                in_flight: Arc::new(RwLock::new(())),
                bindings: BTreeMap::new(),
                previous: None,
            },
        );
        drop(plugins);
        self.notify_catalog_changed();
        Ok(())
    }

    pub async fn enable(&self, plugin_id: &str) -> Result<(), DomainError> {
        let mut plugins = self.plugins.write().await;
        let plugin = plugins
            .get_mut(plugin_id)
            .ok_or_else(|| DomainError::not_found("plugin not found"))?;
        if matches!(
            plugin.lifecycle,
            PluginLifecycle::Enabled | PluginLifecycle::Bound
        ) && plugin.handle.is_some()
        {
            return Ok(());
        }
        plugin.security.verified_provenance().map_err(|_| {
            DomainError::capability_denied("plugin package is not verified and cannot be enabled")
        })?;
        if plugin.handle.is_none() {
            let handle = match self.start_checked(&plugin.manifest, &plugin.security).await {
                Ok(handle) => handle,
                Err(error) => {
                    drop(plugins);
                    let _ = self
                        .quarantine_runtime_failure(
                            plugin_id,
                            "plugin runtime failed its startup or health check",
                        )
                        .await;
                    return Err(error);
                }
            };
            plugin.handle = Some(handle);
        }
        let lifecycle = if plugin.bindings.is_empty() {
            PluginLifecycle::Enabled
        } else {
            PluginLifecycle::Bound
        };
        if let Some(store) = &self.state_store
            && let Err(error) = store.update_plugin_lifecycle(plugin_id, lifecycle).await
        {
            if let Some(handle) = plugin.handle.take() {
                let _ = self.host.stop(&handle).await;
            }
            return Err(error);
        }
        plugin.lifecycle = lifecycle;
        drop(plugins);
        self.notify_catalog_changed();
        Ok(())
    }

    /// Quarantine a verified plugin after a runtime start/health failure.
    /// Quarantine is deliberately stronger than `Disabled`: it records that
    /// the artifact itself needs operator re-admission before it can run
    /// again. The in-memory surface is revoked before persistence or process
    /// shutdown so a failed storage write cannot leave tools callable.
    async fn quarantine_runtime_failure(
        &self,
        plugin_id: &str,
        reason: &str,
    ) -> Result<(), DomainError> {
        let (handle, in_flight, security) = {
            let mut plugins = self.plugins.write().await;
            let plugin = plugins
                .get_mut(plugin_id)
                .ok_or_else(|| DomainError::not_found("plugin not found"))?;
            plugin.lifecycle = PluginLifecycle::Disabled;
            let security = plugin.security.quarantined_from(reason);
            plugin.security = security.clone();
            let handle = plugin.handle.take();
            let in_flight = std::mem::replace(&mut plugin.in_flight, Arc::new(RwLock::new(())));
            (handle, in_flight, security)
        };

        let mut persistence_error = None;
        if let Some(store) = &self.state_store {
            if let Err(error) = store.update_plugin_security(plugin_id, &security).await {
                persistence_error = Some(error);
            } else if let Err(error) = store
                .update_plugin_lifecycle(plugin_id, PluginLifecycle::Disabled)
                .await
            {
                persistence_error = Some(error);
            }
        }
        if let Some(handle) = handle {
            let _ = Self::stop_after_drain(Arc::clone(&self.host), handle, in_flight).await;
        }
        self.notify_catalog_changed();
        if let Some(error) = persistence_error {
            return Err(error);
        }
        Ok(())
    }

    pub async fn bind_workspace_for(
        &self,
        plugin_id: &str,
        binding: PluginBinding,
    ) -> Result<(), DomainError> {
        if binding.packs.is_empty() {
            return Err(DomainError::validation(
                "plugin binding must select at least one pack",
            ));
        }
        validate_credential_refs(&binding.credential_refs)?;
        let mut plugins = self.plugins.write().await;
        let plugin = plugins
            .get_mut(plugin_id)
            .ok_or_else(|| DomainError::not_found("plugin not found"))?;
        if plugin.lifecycle != PluginLifecycle::Enabled
            && plugin.lifecycle != PluginLifecycle::Bound
        {
            return Err(DomainError::capability_denied("plugin is not enabled"));
        }
        let valid_packs: BTreeSet<&str> = plugin
            .manifest
            .packs
            .iter()
            .map(|p| p.id.as_str())
            .collect();
        validate_connections(&plugin.manifest, &binding)?;
        if binding
            .packs
            .iter()
            .any(|p| !valid_packs.contains(p.as_str()))
        {
            return Err(DomainError::validation(
                "plugin binding references an unknown pack",
            ));
        }
        if let Some(store) = &self.state_store {
            store.upsert_plugin_binding(plugin_id, &binding).await?;
            store
                .update_plugin_lifecycle(plugin_id, PluginLifecycle::Bound)
                .await?;
        }
        let workspace_id = binding.workspace_id;
        plugin.bindings.insert(workspace_id, binding);
        plugin.lifecycle = PluginLifecycle::Bound;
        drop(plugins);
        self.notify_workspace_catalog_changed(workspace_id);
        Ok(())
    }

    pub async fn unbind_workspace(
        &self,
        plugin_id: &str,
        workspace_id: WorkspaceId,
    ) -> Result<(), DomainError> {
        let mut plugins = self.plugins.write().await;
        let plugin = plugins
            .get_mut(plugin_id)
            .ok_or_else(|| DomainError::not_found("plugin not found"))?;
        if !plugin.bindings.contains_key(&workspace_id) {
            return Err(DomainError::not_found(
                "plugin is not bound to this workspace",
            ));
        }
        let next_lifecycle =
            if plugin.bindings.len() <= 1 && plugin.lifecycle == PluginLifecycle::Bound {
                PluginLifecycle::Enabled
            } else {
                plugin.lifecycle
            };
        if let Some(store) = &self.state_store {
            store.delete_plugin_binding(plugin_id, workspace_id).await?;
            if next_lifecycle != plugin.lifecycle {
                store
                    .update_plugin_lifecycle(plugin_id, next_lifecycle)
                    .await?;
            }
        }
        plugin.bindings.remove(&workspace_id);
        plugin.lifecycle = next_lifecycle;
        drop(plugins);
        self.notify_workspace_catalog_changed(workspace_id);
        Ok(())
    }

    pub async fn disable(&self, plugin_id: &str) -> Result<(), DomainError> {
        let mut plugins = self.plugins.write().await;
        let plugin = plugins
            .get_mut(plugin_id)
            .ok_or_else(|| DomainError::not_found("plugin not found"))?;
        // Revoke the in-memory surface before any fallible I/O so a failed
        // persistence or process-stop operation cannot leave calls enabled.
        plugin.lifecycle = PluginLifecycle::Disabled;
        let handle = plugin.handle.take();
        let in_flight = std::mem::replace(&mut plugin.in_flight, Arc::new(RwLock::new(())));
        let persisted = if let Some(store) = &self.state_store {
            store
                .update_plugin_lifecycle(plugin_id, PluginLifecycle::Disabled)
                .await
        } else {
            Ok(())
        };
        // A storage failure must not leave the old runtime running after
        // in-memory visibility has already been revoked.
        let stopped = if let Some(handle) = handle {
            Self::stop_after_drain(Arc::clone(&self.host), handle, in_flight).await
        } else {
            Ok(())
        };
        drop(plugins);
        self.notify_catalog_changed();
        persisted?;
        stopped?;
        Ok(())
    }

    /// Record failed package admission for a manifest-only installation. A
    /// failed candidate can never replace or quarantine an already verified
    /// artifact; upgrades require a separate side-by-side workflow.
    pub async fn quarantine_unverified(
        &self,
        plugin_id: &str,
        reason: impl Into<String>,
    ) -> Result<(), DomainError> {
        let mut plugins = self.plugins.write().await;
        let plugin = plugins
            .get_mut(plugin_id)
            .ok_or_else(|| DomainError::not_found("plugin not found"))?;
        if plugin.security.is_verified() {
            return Err(DomainError::validation(
                "a verified plugin cannot be quarantined by a failed candidate admission",
            ));
        }
        if matches!(
            plugin.lifecycle,
            PluginLifecycle::Enabled | PluginLifecycle::Bound
        ) || plugin.handle.is_some()
        {
            return Err(DomainError::validation(
                "an active plugin cannot be quarantined by package admission",
            ));
        }
        let security = PluginSecurity::quarantined(reason);
        if let Some(store) = &self.state_store {
            store.update_plugin_security(plugin_id, &security).await?;
        }
        plugin.security = security;
        drop(plugins);
        self.notify_catalog_changed();
        Ok(())
    }

    pub async fn manifests(&self) -> Vec<PluginManifest> {
        self.plugins
            .read()
            .await
            .values()
            .map(|p| p.manifest.clone())
            .collect()
    }

    pub async fn installations(&self) -> Vec<PluginInstallation> {
        self.plugins
            .read()
            .await
            .values()
            .map(|plugin| PluginInstallation {
                manifest: plugin.manifest.clone(),
                lifecycle: plugin.lifecycle,
                security: plugin.security.clone(),
            })
            .collect()
    }

    pub async fn lifecycle(&self, plugin_id: &str) -> Option<PluginLifecycle> {
        self.plugins
            .read()
            .await
            .get(plugin_id)
            .map(|p| p.lifecycle)
    }

    pub async fn health(&self, plugin_id: &str) -> Result<PluginHealth, DomainError> {
        let handle = self
            .plugins
            .read()
            .await
            .get(plugin_id)
            .ok_or_else(|| DomainError::not_found("plugin not found"))?
            .handle
            .clone();
        match handle {
            Some(handle) => self.host.health(&handle).await,
            None => Ok(PluginHealth {
                status: PluginHealthStatus::Stopped,
                detail: None,
            }),
        }
    }

    async fn contracts_for_workspace(
        &self,
        workspace_id: WorkspaceId,
        surface: Option<PluginSurface>,
    ) -> Vec<ToolContract> {
        let plugins = self.plugins.read().await;
        let mut contracts = Vec::new();
        for plugin in plugins.values() {
            if plugin.lifecycle != PluginLifecycle::Bound {
                continue;
            }
            let Some(binding) = plugin.bindings.get(&workspace_id) else {
                continue;
            };
            let Ok(provenance) = plugin.security.verified_provenance() else {
                // A corrupt or downgraded package can never contribute an
                // Agent-visible contract, even if stale lifecycle data says
                // it is bound.
                continue;
            };
            let implementation = ImplementationProvenance {
                kind: "plugin".into(),
                id: plugin.manifest.id.clone(),
                version: plugin.manifest.version.clone(),
                artifact_digest: Some(provenance.artifact_digest.clone()),
                signer_key_id: Some(provenance.signer_key_id.clone()),
            };
            for pack in &plugin.manifest.packs {
                if surface.is_some_and(|wanted| pack.surface != wanted)
                    || !binding.packs.iter().any(|id| id == &pack.id)
                {
                    continue;
                }
                for action_id in &pack.tools {
                    if let Some(action) =
                        plugin.manifest.actions.iter().find(|a| &a.id == action_id)
                    {
                        contracts
                            .push(action.to_contract(&plugin.manifest, implementation.clone()));
                    }
                }
            }
        }
        contracts.sort_by(|a, b| a.name.cmp(&b.name));
        contracts.dedup_by(|a, b| a.name == b.name);
        contracts
    }
}

fn validate_credential_refs(credential_refs: &BTreeMap<String, String>) -> Result<(), DomainError> {
    if credential_refs.len() > 32 {
        return Err(DomainError::validation(
            "plugin binding has too many credential references",
        ));
    }
    for (alias, reference) in credential_refs {
        if alias.is_empty()
            || alias.len() > 64
            || !alias.bytes().enumerate().all(|(index, byte)| {
                byte.is_ascii_lowercase()
                    || byte.is_ascii_digit()
                    || byte == b'_'
                    || byte == b'-'
                    || (index > 0 && byte == b'.')
            })
            || !alias.as_bytes()[0].is_ascii_lowercase()
        {
            return Err(DomainError::validation(
                "plugin credential aliases must be lower-case identifiers",
            ));
        }
        if reference.is_empty()
            || reference.len() > 256
            || reference
                .chars()
                .any(|character| character.is_control() || character.is_whitespace())
        {
            return Err(DomainError::validation(
                "plugin credential references must be bounded opaque identifiers",
            ));
        }
    }
    Ok(())
}

fn validate_connections(
    manifest: &PluginManifest,
    binding: &PluginBinding,
) -> Result<(), DomainError> {
    let redis_enabled = manifest
        .permissions
        .broker_operations
        .iter()
        .any(|op| op == "redis.get");
    let mysql_enabled = manifest
        .permissions
        .broker_operations
        .iter()
        .any(|op| op == "mysql.read");
    if binding.connections.len() > 32
        || ((redis_enabled || mysql_enabled) && binding.connections.is_empty())
    {
        return Err(DomainError::validation(
            "Database plugin requires an explicitly approved connection binding",
        ));
    }
    for (alias, connection) in &binding.connections {
        if !binding.credential_refs.contains_key(alias)
            || !manifest.permissions.credential_aliases.contains(alias)
        {
            return Err(DomainError::validation(
                "connection alias must be declared and credential-bound",
            ));
        }
        match connection {
            PluginConnection::Redis(connection) if redis_enabled => connection.validate()?,
            PluginConnection::Mysql(connection) if mysql_enabled => {
                connection.validate()?;
                if connection.queries.keys().any(|name| {
                    !manifest
                        .actions
                        .iter()
                        .any(|action| *name == format!("{}.{}", manifest.namespace, action.id))
                }) {
                    return Err(DomainError::validation(
                        "MySQL read plan must name a declared plugin action",
                    ));
                }
            }
            _ => {
                return Err(DomainError::validation(
                    "connection protocol is not declared by this plugin",
                ));
            }
        }
    }
    Ok(())
}

fn validate_bound_packs(
    manifest: &PluginManifest,
    bindings: &BTreeMap<WorkspaceId, PluginBinding>,
) -> Result<(), DomainError> {
    let packs: BTreeMap<&str, &PluginPack> = manifest
        .packs
        .iter()
        .map(|pack| (pack.id.as_str(), pack))
        .collect();
    let actions: BTreeSet<&str> = manifest
        .actions
        .iter()
        .map(|action| action.id.as_str())
        .collect();
    for binding in bindings.values() {
        validate_connections(manifest, binding)?;
        for pack_id in &binding.packs {
            let pack = packs.get(pack_id.as_str()).ok_or_else(|| {
                DomainError::validation("upgrade removes a pack selected by a workspace")
            })?;
            if pack
                .tools
                .iter()
                .any(|action| !actions.contains(action.as_str()))
            {
                return Err(DomainError::validation(
                    "upgrade leaves a selected pack with an unknown action",
                ));
            }
        }
    }
    Ok(())
}

fn validate_upgrade_contracts(
    current: &PluginManifest,
    candidate: &PluginManifest,
    bindings: &BTreeMap<WorkspaceId, PluginBinding>,
) -> Result<(), DomainError> {
    let current_actions: BTreeMap<&str, &PluginAction> = current
        .actions
        .iter()
        .map(|action| (action.id.as_str(), action))
        .collect();
    let candidate_actions: BTreeMap<&str, &PluginAction> = candidate
        .actions
        .iter()
        .map(|action| (action.id.as_str(), action))
        .collect();
    let selected: BTreeSet<&str> = bindings
        .values()
        .flat_map(|binding| binding.packs.iter())
        .filter_map(|pack_id| {
            candidate
                .packs
                .iter()
                .find(|pack| &pack.id == pack_id)
                .or_else(|| current.packs.iter().find(|pack| &pack.id == pack_id))
        })
        .flat_map(|pack| pack.tools.iter().map(String::as_str))
        .collect();
    for action_id in selected {
        let Some(old) = current_actions.get(action_id) else {
            continue;
        };
        let Some(new) = candidate_actions.get(action_id) else {
            return Err(DomainError::validation(
                "upgrade removes an action selected by a workspace",
            ));
        };
        if new.contract_version < old.contract_version {
            return Err(DomainError::validation(
                "upgrade cannot decrease a selected action contract version",
            ));
        }
        if new.contract_version == old.contract_version
            && (new.input_schema != old.input_schema
                || new.output_schema != old.output_schema
                || new.risk != old.risk
                || new.side_effect != old.side_effect
                || new.idempotency != old.idempotency
                || new.resource_binding != old.resource_binding)
        {
            return Err(DomainError::validation(
                "selected action schema or risk changed without a new contract version",
            ));
        }
    }
    Ok(())
}

#[async_trait]
impl PluginActionSource for PluginRegistry {
    async fn direct_contracts(
        &self,
        workspace_id: WorkspaceId,
    ) -> Result<Vec<ToolContract>, DomainError> {
        Ok(self
            .contracts_for_workspace(workspace_id, Some(PluginSurface::Direct))
            .await)
    }

    async fn visible_contracts(
        &self,
        workspace_id: WorkspaceId,
    ) -> Result<Vec<ToolContract>, DomainError> {
        Ok(self.contracts_for_workspace(workspace_id, None).await)
    }

    async fn resolve_for_workspace(
        &self,
        workspace_id: WorkspaceId,
        name: &str,
    ) -> Result<Option<ToolContract>, DomainError> {
        Ok(self
            .visible_contracts(workspace_id)
            .await?
            .into_iter()
            .find(|c| c.name == name))
    }

    async fn invoke(
        &self,
        principal: &Principal,
        contract: &ToolContract,
        input: Value,
    ) -> Result<Value, DomainError> {
        let plugins = self.plugins.read().await;
        let plugin = plugins
            .values()
            .find(|p| contract.pack == format!("plugin:{}", p.manifest.id))
            .ok_or_else(|| DomainError::not_found("plugin is not installed"))?;
        if plugin.lifecycle != PluginLifecycle::Bound
            || !plugin.bindings.contains_key(&principal.workspace_id)
        {
            return Err(DomainError::capability_denied(
                "plugin is not bound to this workspace",
            ));
        }
        let handle = plugin.handle.clone().ok_or_else(DomainError::internal)?;
        let _in_flight = plugin.in_flight.clone().read_owned().await;
        let action = contract
            .name
            .strip_prefix(&format!("{}.", plugin.manifest.namespace))
            .ok_or_else(|| DomainError::validation("plugin action namespace mismatch"))?;
        let binding = plugin
            .bindings
            .get(&principal.workspace_id)
            .expect("checked above");
        let context = PluginInvocationContext {
            principal: principal.clone(),
            action: contract.name.clone(),
            credential_refs: binding.credential_refs.clone(),
            connections: binding.connections.clone(),
        };
        drop(plugins);
        Ok(self
            .host
            .invoke(&handle, action, input, context)
            .await?
            .body)
    }
}

/// A deterministic host useful for local development and conformance tests.
pub struct MockPluginHost {
    results: RwLock<BTreeMap<(String, String), Value>>,
    started: RwLock<BTreeSet<String>>,
}

impl MockPluginHost {
    pub fn new() -> Self {
        Self {
            results: RwLock::new(BTreeMap::new()),
            started: RwLock::new(BTreeSet::new()),
        }
    }

    pub async fn set_result(&self, plugin_id: &str, action: &str, body: Value) {
        self.results
            .write()
            .await
            .insert((plugin_id.to_string(), action.to_string()), body);
    }
}

impl Default for MockPluginHost {
    fn default() -> Self {
        Self::new()
    }
}

#[async_trait]
impl PluginHost for MockPluginHost {
    async fn start(
        &self,
        manifest: &PluginManifest,
        _provenance: &PluginPackageProvenance,
    ) -> Result<PluginHandle, DomainError> {
        let handle = PluginHandle(format!(
            "{}@{}#{}",
            manifest.id,
            manifest.version,
            uuid::Uuid::new_v4()
        ));
        self.started.write().await.insert(handle.0.clone());
        Ok(handle)
    }

    async fn invoke(
        &self,
        handle: &PluginHandle,
        action: &str,
        _input: Value,
        _context: PluginInvocationContext,
    ) -> Result<PluginResult, DomainError> {
        let plugin_id = handle.0.split('@').next().unwrap_or_default();
        let body = self
            .results
            .read()
            .await
            .get(&(plugin_id.to_string(), action.to_string()))
            .cloned()
            .ok_or_else(|| DomainError::not_found("mock plugin action result is not configured"))?;
        Ok(PluginResult { body })
    }

    async fn health(&self, handle: &PluginHandle) -> Result<PluginHealth, DomainError> {
        let started = self.started.read().await.contains(&handle.0);
        Ok(PluginHealth {
            status: if started {
                PluginHealthStatus::Healthy
            } else {
                PluginHealthStatus::Stopped
            },
            detail: None,
        })
    }

    async fn stop(&self, handle: &PluginHandle) -> Result<(), DomainError> {
        self.started.write().await.remove(&handle.0);
        Ok(())
    }
}

/// Validate a plugin manifest without installing or starting its runtime.
/// SDKs and CI conformance checks can use this before producing a signed
/// package; the control plane repeats the validation during admission.
pub fn validate_manifest(manifest: &PluginManifest) -> Result<(), DomainError> {
    static SEGMENT: std::sync::OnceLock<Regex> = std::sync::OnceLock::new();
    static ACTION: std::sync::OnceLock<Regex> = std::sync::OnceLock::new();
    static PLUGIN_ID: std::sync::OnceLock<Regex> = std::sync::OnceLock::new();
    let segment =
        SEGMENT.get_or_init(|| Regex::new(r"^[a-z][a-z0-9_-]{0,63}$").expect("regex compiles"));
    let action_ident = ACTION.get_or_init(|| {
        Regex::new(r"^[a-z][a-z0-9_-]{0,63}(\.[a-z][a-z0-9_-]{0,63})*$").expect("regex compiles")
    });
    let plugin_id = PLUGIN_ID.get_or_init(|| {
        Regex::new(r"^[a-z][a-z0-9-]{0,62}(\.[a-z][a-z0-9-]{0,62})+$").expect("regex compiles")
    });
    if manifest.id.len() > 128 || !plugin_id.is_match(&manifest.id) {
        return Err(DomainError::validation(
            "plugin id must be a lower-case reverse-DNS identifier",
        ));
    }
    if !segment.is_match(&manifest.namespace) {
        return Err(DomainError::validation(
            "plugin namespace must be lower-case identifier",
        ));
    }
    if manifest.plugin_api != PLUGIN_API_VERSION {
        return Err(DomainError::validation(
            "plugin_api is incompatible with this Core",
        ));
    }
    if manifest.actions.is_empty() {
        return Err(DomainError::validation(
            "plugin must declare at least one action",
        ));
    }
    let mut broker_operations = BTreeSet::new();
    for operation in &manifest.permissions.broker_operations {
        if operation.eq_ignore_ascii_case("resolve_secret") {
            return Err(DomainError::validation(
                "raw credential resolution is reserved for trusted Core executors",
            ));
        }
        if operation.is_empty()
            || operation.len() > 128
            || operation.chars().any(char::is_control)
            || !broker_operations.insert(operation)
        {
            return Err(DomainError::validation(
                "plugin broker operations must be unique printable identifiers",
            ));
        }
    }
    let mut credential_aliases = BTreeSet::new();
    for alias in &manifest.permissions.credential_aliases {
        if !is_credential_alias(alias) || !credential_aliases.insert(alias) {
            return Err(DomainError::validation(
                "plugin credential aliases must be unique lower-case identifiers",
            ));
        }
    }
    let mut path_prefixes = BTreeSet::new();
    for prefix in &manifest.permissions.network_path_prefixes {
        if prefix.is_empty()
            || prefix.len() > 512
            || !prefix.starts_with('/')
            || normalize_plugin_http_target(prefix).is_err()
            || !path_prefixes.insert(prefix)
        {
            return Err(DomainError::validation(
                "plugin network path prefixes are invalid or duplicated",
            ));
        }
    }
    let mut methods = BTreeSet::new();
    for method in &manifest.permissions.network_methods {
        if method.is_empty()
            || method.len() > 16
            || method != &method.to_ascii_uppercase()
            || !matches!(method.as_str(), "GET" | "POST" | "PUT" | "PATCH" | "DELETE")
            || !methods.insert(method)
        {
            return Err(DomainError::validation(
                "plugin network methods must be unique supported uppercase methods",
            ));
        }
    }
    if broker_operations
        .iter()
        .any(|op| !matches!(op.as_str(), "redis.get" | "mysql.read"))
        && (manifest.permissions.network_hosts.is_empty()
            || manifest.permissions.network_path_prefixes.is_empty()
            || manifest.permissions.network_methods.is_empty())
    {
        return Err(DomainError::validation(
            "plugin broker permissions require hosts, paths and methods",
        ));
    }
    if !broker_operations.is_empty() && credential_aliases.is_empty() {
        return Err(DomainError::validation(
            "plugin broker permissions require at least one credential alias",
        ));
    }
    let mut names = BTreeSet::new();
    for action in &manifest.actions {
        if action.contract_version == 0
            || action.timeout_ms == 0
            || action.timeout_ms > MAX_PLUGIN_ACTION_TIMEOUT_MS
            || action.max_output_bytes == 0
        {
            return Err(DomainError::validation(
                "action version and output limit must be positive; timeout must be 1–120000 ms",
            ));
        }
        if !action_ident.is_match(&action.id) || !names.insert(action.id.clone()) {
            return Err(DomainError::validation(
                "action ids must be unique lower-case identifiers",
            ));
        }
        if action.input_schema.get("type").and_then(Value::as_str) != Some("object")
            || action
                .input_schema
                .get("additionalProperties")
                .and_then(Value::as_bool)
                != Some(false)
        {
            return Err(DomainError::validation(
                "plugin action input schema must be an object with additionalProperties=false",
            ));
        }
        if action.connector.is_empty() || action.connector.contains(char::is_whitespace) {
            return Err(DomainError::validation(
                "plugin action connector must be a non-empty opaque identifier",
            ));
        }
        for schema in [&action.input_schema, &action.output_schema] {
            let validator = jsonschema::validator_for(schema)
                .map_err(|_| DomainError::validation("plugin action schema is invalid"))?;
            if !validator.is_valid(&serde_json::json!({})) && schema.get("type").is_none() {
                return Err(DomainError::validation(
                    "plugin action schema must declare a type",
                ));
            }
        }
    }
    let action_ids: BTreeSet<&str> = manifest.actions.iter().map(|a| a.id.as_str()).collect();
    let mut pack_ids = BTreeSet::new();
    for pack in &manifest.packs {
        if !segment.is_match(&pack.id)
            || !pack_ids.insert(pack.id.as_str())
            || pack.tools.is_empty()
        {
            return Err(DomainError::validation(
                "plugin packs must be unique and non-empty",
            ));
        }
        if pack
            .tools
            .iter()
            .any(|id| !action_ids.contains(id.as_str()))
        {
            return Err(DomainError::validation(
                "plugin pack references an unknown action",
            ));
        }
        if pack.tools.iter().collect::<BTreeSet<_>>().len() != pack.tools.len() {
            return Err(DomainError::validation(
                "plugin pack must not contain duplicate actions",
            ));
        }
        if pack.surface == PluginSurface::Direct && pack.tools.len() > MAX_DIRECT_PACK_TOOLS {
            return Err(DomainError::validation(
                "direct plugin pack exceeds the 20-tool limit; split it or use discovery",
            ));
        }
    }
    if manifest.packs.is_empty() {
        return Err(DomainError::validation(
            "plugin must declare at least one pack",
        ));
    }
    Ok(())
}

fn is_credential_alias(alias: &str) -> bool {
    !alias.is_empty()
        && alias.len() <= 64
        && alias.as_bytes()[0].is_ascii_lowercase()
        && alias.bytes().all(|byte| {
            byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'_' || byte == b'-'
        })
}

#[cfg(test)]
mod tests {
    use super::*;
    use base64::Engine;
    use ed25519_dalek::{Signer, SigningKey};
    use tokio::sync::{Mutex, Notify, oneshot};
    use veilway_domain::{AgentId, SessionId};

    struct BlockingRevisionHost {
        blocked_version: &'static str,
        entered: Mutex<Option<oneshot::Sender<()>>>,
        release: Mutex<Option<oneshot::Receiver<()>>>,
        stopped: Mutex<Vec<String>>,
        stop_event: Notify,
    }

    #[async_trait]
    impl PluginHost for BlockingRevisionHost {
        async fn start(
            &self,
            manifest: &PluginManifest,
            _provenance: &PluginPackageProvenance,
        ) -> Result<PluginHandle, DomainError> {
            Ok(PluginHandle(manifest.version.clone()))
        }

        async fn invoke(
            &self,
            handle: &PluginHandle,
            _action: &str,
            _input: Value,
            _context: PluginInvocationContext,
        ) -> Result<PluginResult, DomainError> {
            if handle.0 == self.blocked_version {
                if let Some(entered) = self.entered.lock().await.take() {
                    let _ = entered.send(());
                }
                let release = self.release.lock().await.take();
                if let Some(release) = release {
                    let _ = release.await;
                }
            }
            Ok(PluginResult {
                body: serde_json::json!({"id": handle.0}),
            })
        }

        async fn health(&self, _handle: &PluginHandle) -> Result<PluginHealth, DomainError> {
            Ok(PluginHealth {
                status: PluginHealthStatus::Healthy,
                detail: None,
            })
        }

        async fn stop(&self, handle: &PluginHandle) -> Result<(), DomainError> {
            self.stopped.lock().await.push(handle.0.clone());
            self.stop_event.notify_one();
            Ok(())
        }
    }

    #[derive(Default)]
    struct MemoryStateStore {
        snapshots: RwLock<Vec<PluginSnapshot>>,
        revisions: RwLock<Vec<(String, PluginRevision, bool)>>,
    }

    #[async_trait]
    impl PluginStateStore for MemoryStateStore {
        async fn insert_plugin(
            &self,
            manifest: &PluginManifest,
            lifecycle: PluginLifecycle,
            security: &PluginSecurity,
        ) -> Result<(), DomainError> {
            self.snapshots.write().await.push(PluginSnapshot {
                manifest: manifest.clone(),
                lifecycle,
                security: security.clone(),
                bindings: Vec::new(),
            });
            if security.is_verified() {
                self.revisions.write().await.push((
                    manifest.id.clone(),
                    PluginRevision {
                        manifest: manifest.clone(),
                        security: security.clone(),
                    },
                    true,
                ));
            }
            Ok(())
        }

        async fn update_plugin_lifecycle(
            &self,
            plugin_id: &str,
            lifecycle: PluginLifecycle,
        ) -> Result<(), DomainError> {
            let mut snapshots = self.snapshots.write().await;
            let snapshot = snapshots
                .iter_mut()
                .find(|snapshot| snapshot.manifest.id == plugin_id)
                .ok_or_else(|| DomainError::not_found("plugin not found"))?;
            snapshot.lifecycle = lifecycle;
            Ok(())
        }

        async fn update_plugin_security(
            &self,
            plugin_id: &str,
            security: &PluginSecurity,
        ) -> Result<(), DomainError> {
            let mut snapshots = self.snapshots.write().await;
            let snapshot = snapshots
                .iter_mut()
                .find(|snapshot| snapshot.manifest.id == plugin_id)
                .ok_or_else(|| DomainError::not_found("plugin not found"))?;
            snapshot.security = security.clone();
            if security.is_verified() {
                let mut revisions = self.revisions.write().await;
                for (_, _, active) in revisions.iter_mut().filter(|(id, _, _)| id == plugin_id) {
                    *active = false;
                }
                revisions.push((
                    plugin_id.to_string(),
                    PluginRevision {
                        manifest: snapshot.manifest.clone(),
                        security: security.clone(),
                    },
                    true,
                ));
            }
            Ok(())
        }

        async fn upsert_plugin_binding(
            &self,
            plugin_id: &str,
            binding: &PluginBinding,
        ) -> Result<(), DomainError> {
            let mut snapshots = self.snapshots.write().await;
            let snapshot = snapshots
                .iter_mut()
                .find(|snapshot| snapshot.manifest.id == plugin_id)
                .ok_or_else(|| DomainError::not_found("plugin not found"))?;
            snapshot
                .bindings
                .retain(|existing| existing.workspace_id != binding.workspace_id);
            snapshot.bindings.push(binding.clone());
            Ok(())
        }

        async fn delete_plugin_binding(
            &self,
            plugin_id: &str,
            workspace_id: WorkspaceId,
        ) -> Result<(), DomainError> {
            let mut snapshots = self.snapshots.write().await;
            let snapshot = snapshots
                .iter_mut()
                .find(|snapshot| snapshot.manifest.id == plugin_id)
                .ok_or_else(|| DomainError::not_found("plugin not found"))?;
            snapshot
                .bindings
                .retain(|binding| binding.workspace_id != workspace_id);
            Ok(())
        }

        async fn load_plugins(&self) -> Result<Vec<PluginSnapshot>, DomainError> {
            Ok(self.snapshots.read().await.clone())
        }

        async fn upgrade_plugin(
            &self,
            plugin_id: &str,
            manifest: &PluginManifest,
            security: &PluginSecurity,
        ) -> Result<(), DomainError> {
            let mut snapshots = self.snapshots.write().await;
            let snapshot = snapshots
                .iter_mut()
                .find(|snapshot| snapshot.manifest.id == plugin_id)
                .ok_or_else(|| DomainError::not_found("plugin not found"))?;
            let mut revisions = self.revisions.write().await;
            for (_, _, active) in revisions.iter_mut().filter(|(id, _, _)| id == plugin_id) {
                *active = false;
            }
            revisions.push((
                plugin_id.to_string(),
                PluginRevision {
                    manifest: manifest.clone(),
                    security: security.clone(),
                },
                true,
            ));
            snapshot.manifest = manifest.clone();
            snapshot.security = security.clone();
            Ok(())
        }

        async fn previous_plugin_revision(
            &self,
            plugin_id: &str,
        ) -> Result<Option<PluginRevision>, DomainError> {
            Ok(self
                .revisions
                .read()
                .await
                .iter()
                .rev()
                .find(|(id, _, active)| id == plugin_id && !*active)
                .map(|(_, revision, _)| revision.clone()))
        }

        async fn rollback_plugin(&self, plugin_id: &str) -> Result<PluginRevision, DomainError> {
            let mut snapshots = self.snapshots.write().await;
            let snapshot = snapshots
                .iter_mut()
                .find(|snapshot| snapshot.manifest.id == plugin_id)
                .ok_or_else(|| DomainError::not_found("plugin not found"))?;
            let mut revisions = self.revisions.write().await;
            let previous_index = revisions
                .iter()
                .enumerate()
                .rev()
                .find(|(_, (id, _, active))| id == plugin_id && !*active)
                .map(|(index, _)| index)
                .ok_or_else(|| DomainError::not_found("plugin has no previous revision"))?;
            let current = PluginRevision {
                manifest: snapshot.manifest.clone(),
                security: snapshot.security.clone(),
            };
            for (_, _, active) in revisions.iter_mut().filter(|(id, _, _)| id == plugin_id) {
                if *active {
                    *active = false;
                }
            }
            revisions[previous_index].2 = true;
            let previous = revisions[previous_index].1.clone();
            revisions.push((plugin_id.to_string(), current, false));
            snapshot.manifest = previous.manifest.clone();
            snapshot.security = previous.security.clone();
            Ok(previous)
        }
    }

    struct FailingStartHost;

    #[async_trait]
    impl PluginHost for FailingStartHost {
        async fn start(
            &self,
            _manifest: &PluginManifest,
            _provenance: &PluginPackageProvenance,
        ) -> Result<PluginHandle, DomainError> {
            Err(DomainError::new(
                veilway_domain::ErrorCode::UpstreamUnavailable,
                "test runtime failed",
            ))
        }

        async fn invoke(
            &self,
            _handle: &PluginHandle,
            _action: &str,
            _input: Value,
            _context: PluginInvocationContext,
        ) -> Result<PluginResult, DomainError> {
            Err(DomainError::internal())
        }

        async fn health(&self, _handle: &PluginHandle) -> Result<PluginHealth, DomainError> {
            Ok(PluginHealth {
                status: PluginHealthStatus::Unhealthy,
                detail: Some("test runtime failed".into()),
            })
        }

        async fn stop(&self, _handle: &PluginHandle) -> Result<(), DomainError> {
            Ok(())
        }
    }

    fn manifest() -> PluginManifest {
        PluginManifest {
            id: "com.example.crm".into(),
            version: "1.0.0".into(),
            plugin_api: PLUGIN_API_VERSION.into(),
            namespace: "crm".into(),
            display_name: "CRM".into(),
            publisher: "example".into(),
            permissions: PluginPermissions::default(),
            packs: vec![PluginPack {
                id: "reader".into(),
                surface: PluginSurface::Direct,
                tools: vec!["customer.read".into()],
            }],
            actions: vec![PluginAction {
                id: "customer.read".into(),
                contract_version: 1,
                title: "Read customer".into(),
                description: "Read one customer".into(),
                input_schema: serde_json::json!({"type":"object", "additionalProperties":false}),
                output_schema: serde_json::json!({"type":"object", "required":["id"], "properties":{"id":{"type":"string"}}}),
                risk: Risk::Read,
                side_effect: SideEffect::None,
                idempotency: Idempotency::NaturallyIdempotent,
                timeout_ms: 1000,
                max_output_bytes: 4096,
                resource_binding: None,
                connector: "crm".into(),
                output_profile: None,
            }],
        }
    }

    #[test]
    fn manifest_diff_reports_action_pack_and_permission_changes() {
        let current = manifest();
        let mut candidate = current.clone();
        candidate.version = "1.1.0".into();
        candidate.permissions.network_hosts = vec!["api.example.com".into()];
        candidate.permissions.network_methods = vec!["GET".into()];
        candidate.packs[0].tools.push("customer.list".into());
        candidate.actions.push(PluginAction {
            id: "customer.list".into(),
            contract_version: 1,
            title: "List customers".into(),
            description: "List bounded customers".into(),
            input_schema: serde_json::json!({"type":"object", "additionalProperties":false}),
            output_schema: serde_json::json!({"type":"object"}),
            risk: Risk::Read,
            side_effect: SideEffect::None,
            idempotency: Idempotency::NaturallyIdempotent,
            timeout_ms: 1000,
            max_output_bytes: 4096,
            resource_binding: None,
            connector: "crm".into(),
            output_profile: None,
        });

        let diff = diff_plugin_manifests(&current, &candidate).unwrap();

        assert_eq!(diff.added_actions, vec!["customer.list"]);
        assert_eq!(diff.changed_packs, vec!["reader"]);
        assert_eq!(diff.permission_changes[0].field, "network_hosts");
        assert!(diff.requires_reapproval());
    }

    #[test]
    fn manifest_rejects_unbounded_synchronous_action_timeout() {
        let mut oversized = manifest();
        oversized.actions[0].timeout_ms = MAX_PLUGIN_ACTION_TIMEOUT_MS + 1;
        assert_eq!(
            validate_manifest(&oversized).unwrap_err().code,
            veilway_domain::ErrorCode::ValidationFailed
        );
    }

    fn verified_package(manifest: PluginManifest) -> VerifiedPluginPackage {
        verified_package_with_digest(manifest, '2')
    }

    fn verified_package_with_digest(
        manifest: PluginManifest,
        digest_character: char,
    ) -> VerifiedPluginPackage {
        let runtime = b"mock-runtime";
        let sbom = br#"{"bomFormat":"CycloneDX","specVersion":"1.5"}"#;
        let manifest_bytes = serde_json::to_vec(&manifest).unwrap();
        let artifact_digest = format!("sha256:{}", digest_character.to_string().repeat(64));
        let artifact = PluginArtifactDescriptor {
            reference: format!("oci://registry.example.test/plugins/crm@{artifact_digest}"),
            artifact_digest,
            manifest_digest: sha256_digest(&manifest_bytes),
            runtime_digest: sha256_digest(runtime),
            sbom_digest: sha256_digest(sbom),
        };
        let signing_key = SigningKey::from_bytes(&[9; 32]);
        let signature = signing_key.sign(&package_signing_payload(&manifest, &artifact).unwrap());
        let envelope = PluginPackageEnvelope {
            manifest,
            artifact,
            signature: PluginSignature {
                key_id: "test-key".into(),
                algorithm: "ed25519".into(),
                value: base64::engine::general_purpose::STANDARD.encode(signature.to_bytes()),
            },
        };
        let mut trust = PluginTrustStore::new();
        trust
            .add_ed25519_key("test-key", signing_key.verifying_key().as_bytes())
            .unwrap();
        verify_package(envelope, runtime, sbom, &trust).unwrap()
    }

    #[tokio::test]
    async fn manifest_only_registration_cannot_be_enabled() {
        let registry = PluginRegistry::new(Arc::new(MockPluginHost::new()));
        registry.register_manifest(manifest()).await.unwrap();

        let error = registry.enable("com.example.crm").await.unwrap_err();

        assert_eq!(error.code, veilway_domain::ErrorCode::CapabilityDenied);
        assert_eq!(
            registry.lifecycle("com.example.crm").await,
            Some(PluginLifecycle::Installed)
        );
    }

    #[tokio::test]
    async fn runtime_start_failure_quarantines_verified_plugin() {
        let registry = PluginRegistry::new(Arc::new(FailingStartHost));
        registry
            .install_verified(verified_package(manifest()))
            .await
            .unwrap();

        let error = registry.enable("com.example.crm").await.unwrap_err();

        assert_eq!(error.code, veilway_domain::ErrorCode::UpstreamUnavailable);
        assert_eq!(
            registry.lifecycle("com.example.crm").await,
            Some(PluginLifecycle::Disabled)
        );
        let installation = registry
            .installations()
            .await
            .into_iter()
            .find(|plugin| plugin.manifest.id == "com.example.crm")
            .unwrap();
        assert_eq!(
            installation.security.status,
            PluginSecurityStatus::Quarantined
        );
        assert_eq!(
            installation
                .security
                .provenance
                .as_ref()
                .unwrap()
                .artifact_digest,
            "sha256:2222222222222222222222222222222222222222222222222222222222222222"
        );
        assert!(
            registry
                .visible_contracts(WorkspaceId::new())
                .await
                .unwrap()
                .is_empty()
        );
    }

    #[tokio::test]
    async fn restore_quarantines_a_persisted_plugin_that_cannot_start() {
        let package = verified_package(manifest());
        let store = Arc::new(MemoryStateStore::default());
        store.snapshots.write().await.push(PluginSnapshot {
            manifest: package.manifest().clone(),
            lifecycle: PluginLifecycle::Enabled,
            security: package.security().clone(),
            bindings: Vec::new(),
        });
        let registry = PluginRegistry::persistent(Arc::new(FailingStartHost), store.clone());

        registry.restore().await.unwrap();

        assert_eq!(
            registry.lifecycle("com.example.crm").await,
            Some(PluginLifecycle::Disabled)
        );
        let installation = registry
            .installations()
            .await
            .into_iter()
            .find(|plugin| plugin.manifest.id == "com.example.crm")
            .unwrap();
        assert_eq!(
            installation.security.status,
            PluginSecurityStatus::Quarantined
        );
        assert_eq!(
            store.snapshots.read().await[0].lifecycle,
            PluginLifecycle::Disabled
        );
    }

    #[tokio::test]
    async fn lifecycle_changes_publish_catalog_revision_events() {
        let registry = PluginRegistry::new(Arc::new(MockPluginHost::new()));
        let mut changes = registry.subscribe_catalog_changes();
        registry
            .install_verified(verified_package(manifest()))
            .await
            .unwrap();
        assert_eq!(
            changes.recv().await.unwrap(),
            PluginCatalogChange {
                revision: 1,
                workspace_id: None,
            }
        );
        registry.enable("com.example.crm").await.unwrap();
        assert_eq!(changes.recv().await.unwrap().revision, 2);
        registry.disable("com.example.crm").await.unwrap();
        assert_eq!(changes.recv().await.unwrap().revision, 3);
        assert_eq!(registry.catalog_revision(), 3);
    }

    #[tokio::test]
    async fn binding_changes_only_invalidate_their_workspace_catalog() {
        let registry = PluginRegistry::new(Arc::new(MockPluginHost::new()));
        registry
            .install_verified(verified_package(manifest()))
            .await
            .unwrap();
        registry.enable("com.example.crm").await.unwrap();
        let mut changes = registry.subscribe_catalog_changes();
        let first_workspace = WorkspaceId::new();
        let second_workspace = WorkspaceId::new();
        for workspace_id in [first_workspace, second_workspace] {
            registry
                .bind_workspace_for(
                    "com.example.crm",
                    PluginBinding {
                        workspace_id,
                        packs: vec!["reader".into()],
                        connections: Default::default(),
                        credential_refs: BTreeMap::new(),
                    },
                )
                .await
                .unwrap();
            assert_eq!(
                changes.recv().await.unwrap().workspace_id,
                Some(workspace_id)
            );
        }
        registry
            .unbind_workspace("com.example.crm", first_workspace)
            .await
            .unwrap();
        assert_eq!(
            changes.recv().await.unwrap().workspace_id,
            Some(first_workspace)
        );
    }

    #[tokio::test]
    async fn verified_artifact_is_idempotent_but_cannot_be_silently_replaced() {
        let registry = PluginRegistry::new(Arc::new(MockPluginHost::new()));
        registry
            .install_verified(verified_package(manifest()))
            .await
            .unwrap();
        registry
            .install_verified(verified_package(manifest()))
            .await
            .unwrap();

        let error = registry
            .install_verified(verified_package_with_digest(manifest(), '5'))
            .await
            .unwrap_err();

        assert_eq!(error.code, veilway_domain::ErrorCode::ValidationFailed);
    }

    #[tokio::test]
    async fn upgrade_health_checks_side_by_side_and_rolls_back() {
        let host = Arc::new(MockPluginHost::new());
        let registry = PluginRegistry::new(host);
        registry
            .install_verified(verified_package(manifest()))
            .await
            .unwrap();
        registry.enable("com.example.crm").await.unwrap();

        let mut next = manifest();
        next.version = "1.1.0".into();
        registry
            .upgrade_verified(verified_package_with_digest(next, '4'))
            .await
            .unwrap();
        let current = registry.manifests().await;
        assert_eq!(current[0].version, "1.1.0");
        assert_eq!(
            registry.health("com.example.crm").await.unwrap().status,
            PluginHealthStatus::Healthy
        );

        registry.rollback("com.example.crm").await.unwrap();
        let current = registry.manifests().await;
        assert_eq!(current[0].version, "1.0.0");
        assert_eq!(
            registry.health("com.example.crm").await.unwrap().status,
            PluginHealthStatus::Healthy
        );
    }

    #[tokio::test]
    async fn upgrade_drains_old_calls_and_routes_new_calls_to_the_candidate() {
        let (entered, old_started) = oneshot::channel();
        let (release_old, release) = oneshot::channel();
        let host = Arc::new(BlockingRevisionHost {
            blocked_version: "1.0.0",
            entered: Mutex::new(Some(entered)),
            release: Mutex::new(Some(release)),
            stopped: Mutex::new(Vec::new()),
            stop_event: Notify::new(),
        });
        let registry = Arc::new(PluginRegistry::new(host.clone()));
        registry
            .install_verified(verified_package(manifest()))
            .await
            .unwrap();
        registry.enable("com.example.crm").await.unwrap();
        let workspace_id = WorkspaceId::new();
        registry
            .bind_workspace_for(
                "com.example.crm",
                PluginBinding {
                    workspace_id,
                    packs: vec!["reader".into()],
                    connections: Default::default(),
                    credential_refs: BTreeMap::new(),
                },
            )
            .await
            .unwrap();
        let contract = registry
            .visible_contracts(workspace_id)
            .await
            .unwrap()
            .remove(0);
        let old_call = {
            let registry = registry.clone();
            let contract = contract.clone();
            tokio::spawn(async move {
                registry
                    .invoke(&principal(workspace_id), &contract, serde_json::json!({}))
                    .await
            })
        };
        tokio::time::timeout(std::time::Duration::from_secs(2), old_started)
            .await
            .unwrap()
            .unwrap();

        let mut candidate = manifest();
        candidate.version = "1.1.0".into();
        tokio::time::timeout(
            std::time::Duration::from_secs(2),
            registry.upgrade_verified(verified_package_with_digest(candidate, '4')),
        )
        .await
        .unwrap()
        .unwrap();
        assert!(host.stopped.lock().await.is_empty());
        let new_result = registry
            .invoke(&principal(workspace_id), &contract, serde_json::json!({}))
            .await
            .unwrap();
        assert_eq!(new_result["id"], "1.1.0");

        release_old.send(()).unwrap();
        assert_eq!(old_call.await.unwrap().unwrap()["id"], "1.0.0");
        tokio::time::timeout(std::time::Duration::from_secs(2), async {
            loop {
                let stopped = host.stop_event.notified();
                if !host.stopped.lock().await.is_empty() {
                    break;
                }
                stopped.await;
            }
        })
        .await
        .unwrap();
        assert_eq!(*host.stopped.lock().await, vec!["1.0.0"]);
    }

    #[tokio::test]
    async fn rollback_drains_the_upgraded_revision_before_stopping_it() {
        let (entered, upgraded_started) = oneshot::channel();
        let (release_upgraded, release) = oneshot::channel();
        let host = Arc::new(BlockingRevisionHost {
            blocked_version: "1.1.0",
            entered: Mutex::new(Some(entered)),
            release: Mutex::new(Some(release)),
            stopped: Mutex::new(Vec::new()),
            stop_event: Notify::new(),
        });
        let registry = Arc::new(PluginRegistry::new(host.clone()));
        registry
            .install_verified(verified_package(manifest()))
            .await
            .unwrap();
        registry.enable("com.example.crm").await.unwrap();
        let workspace_id = WorkspaceId::new();
        registry
            .bind_workspace_for(
                "com.example.crm",
                PluginBinding {
                    workspace_id,
                    packs: vec!["reader".into()],
                    connections: Default::default(),
                    credential_refs: BTreeMap::new(),
                },
            )
            .await
            .unwrap();
        let mut candidate = manifest();
        candidate.version = "1.1.0".into();
        registry
            .upgrade_verified(verified_package_with_digest(candidate, '4'))
            .await
            .unwrap();
        let contract = registry
            .visible_contracts(workspace_id)
            .await
            .unwrap()
            .remove(0);
        let upgraded_call = {
            let registry = registry.clone();
            let contract = contract.clone();
            tokio::spawn(async move {
                registry
                    .invoke(&principal(workspace_id), &contract, serde_json::json!({}))
                    .await
            })
        };
        tokio::time::timeout(std::time::Duration::from_secs(2), upgraded_started)
            .await
            .unwrap()
            .unwrap();

        tokio::time::timeout(
            std::time::Duration::from_secs(2),
            registry.rollback("com.example.crm"),
        )
        .await
        .unwrap()
        .unwrap();
        assert!(!host.stopped.lock().await.contains(&"1.1.0".into()));
        let restored = registry
            .invoke(&principal(workspace_id), &contract, serde_json::json!({}))
            .await
            .unwrap();
        assert_eq!(restored["id"], "1.0.0");
        release_upgraded.send(()).unwrap();
        assert_eq!(upgraded_call.await.unwrap().unwrap()["id"], "1.1.0");
        tokio::time::timeout(std::time::Duration::from_secs(2), async {
            loop {
                let stopped = host.stop_event.notified();
                if host.stopped.lock().await.contains(&"1.1.0".into()) {
                    break;
                }
                stopped.await;
            }
        })
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn disable_waits_for_in_flight_call_before_stopping_runtime() {
        let (entered, old_started) = oneshot::channel();
        let (release_old, release) = oneshot::channel();
        let host = Arc::new(BlockingRevisionHost {
            blocked_version: "1.0.0",
            entered: Mutex::new(Some(entered)),
            release: Mutex::new(Some(release)),
            stopped: Mutex::new(Vec::new()),
            stop_event: Notify::new(),
        });
        let registry = Arc::new(PluginRegistry::new(host.clone()));
        registry
            .install_verified(verified_package(manifest()))
            .await
            .unwrap();
        registry.enable("com.example.crm").await.unwrap();
        let workspace_id = WorkspaceId::new();
        registry
            .bind_workspace_for(
                "com.example.crm",
                PluginBinding {
                    workspace_id,
                    packs: vec!["reader".into()],
                    connections: Default::default(),
                    credential_refs: BTreeMap::new(),
                },
            )
            .await
            .unwrap();
        let contract = registry
            .visible_contracts(workspace_id)
            .await
            .unwrap()
            .remove(0);
        let old_call = {
            let registry = registry.clone();
            tokio::spawn(async move {
                registry
                    .invoke(&principal(workspace_id), &contract, serde_json::json!({}))
                    .await
            })
        };
        tokio::time::timeout(std::time::Duration::from_secs(2), old_started)
            .await
            .unwrap()
            .unwrap();
        let mut disabling = {
            let registry = registry.clone();
            tokio::spawn(async move { registry.disable("com.example.crm").await })
        };
        assert!(
            tokio::time::timeout(std::time::Duration::from_millis(100), &mut disabling)
                .await
                .is_err()
        );
        assert!(host.stopped.lock().await.is_empty());
        release_old.send(()).unwrap();
        assert_eq!(old_call.await.unwrap().unwrap()["id"], "1.0.0");
        tokio::time::timeout(std::time::Duration::from_secs(2), disabling)
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        assert_eq!(*host.stopped.lock().await, vec!["1.0.0"]);
        assert!(
            registry
                .visible_contracts(workspace_id)
                .await
                .unwrap()
                .is_empty()
        );
    }

    fn principal(workspace_id: WorkspaceId) -> Principal {
        Principal {
            session_id: SessionId::new(),
            agent_id: AgentId::new(),
            workspace_id,
            run_id: None,
            session_expires_at: time::OffsetDateTime::now_utc() + time::Duration::minutes(1),
        }
    }

    #[tokio::test]
    async fn install_enable_bind_controls_visibility_and_invocation() {
        let host = Arc::new(MockPluginHost::new());
        host.set_result(
            "com.example.crm",
            "customer.read",
            serde_json::json!({"id":"c1", "secret":"drop"}),
        )
        .await;
        let registry = PluginRegistry::new(host);
        registry
            .install_verified(verified_package(manifest()))
            .await
            .unwrap();
        let ws = WorkspaceId::new();
        assert!(registry.visible_contracts(ws).await.unwrap().is_empty());
        registry.enable("com.example.crm").await.unwrap();
        registry
            .bind_workspace_for(
                "com.example.crm",
                PluginBinding {
                    workspace_id: ws,
                    packs: vec!["reader".into()],
                    connections: Default::default(),
                    credential_refs: BTreeMap::new(),
                },
            )
            .await
            .unwrap();
        let contracts = registry.visible_contracts(ws).await.unwrap();
        assert_eq!(contracts[0].name, "crm.customer.read");
        let result = registry
            .invoke(&principal(ws), &contracts[0], serde_json::json!({}))
            .await
            .unwrap();
        assert_eq!(result["id"], "c1");
        registry.disable("com.example.crm").await.unwrap();
        assert!(registry.visible_contracts(ws).await.unwrap().is_empty());
        assert_eq!(
            registry.health("com.example.crm").await.unwrap().status,
            PluginHealthStatus::Stopped
        );
        // Disable preserves the workspace configuration but immediately
        // removes visibility. Re-enable starts the runtime and restores it.
        registry.enable("com.example.crm").await.unwrap();
        assert_eq!(
            registry.lifecycle("com.example.crm").await,
            Some(PluginLifecycle::Bound)
        );
        assert_eq!(registry.visible_contracts(ws).await.unwrap().len(), 1);
    }

    #[tokio::test]
    async fn unbind_requires_an_existing_workspace_binding() {
        let registry = PluginRegistry::new(Arc::new(MockPluginHost::new()));
        registry
            .install_verified(verified_package(manifest()))
            .await
            .unwrap();
        registry.enable("com.example.crm").await.unwrap();

        let error = registry
            .unbind_workspace("com.example.crm", WorkspaceId::new())
            .await
            .unwrap_err();

        assert_eq!(error.code, veilway_domain::ErrorCode::ResourceNotFound);
        assert_eq!(
            registry.lifecycle("com.example.crm").await,
            Some(PluginLifecycle::Enabled)
        );
    }

    #[tokio::test]
    async fn binding_rejects_unbounded_or_secret_like_credential_reference_input() {
        let registry = PluginRegistry::new(Arc::new(MockPluginHost::new()));
        registry
            .install_verified(verified_package(manifest()))
            .await
            .unwrap();
        registry.enable("com.example.crm").await.unwrap();

        let error = registry
            .bind_workspace_for(
                "com.example.crm",
                PluginBinding {
                    workspace_id: WorkspaceId::new(),
                    packs: vec!["reader".into()],
                    connections: Default::default(),
                    credential_refs: BTreeMap::from([("GitHub-Token".into(), "opaque-ref".into())]),
                },
            )
            .await
            .unwrap_err();
        assert_eq!(error.code, veilway_domain::ErrorCode::ValidationFailed);

        let error = registry
            .bind_workspace_for(
                "com.example.crm",
                PluginBinding {
                    workspace_id: WorkspaceId::new(),
                    packs: vec!["reader".into()],
                    connections: Default::default(),
                    credential_refs: BTreeMap::from([(
                        "github".into(),
                        "opaque ref with whitespace".into(),
                    )]),
                },
            )
            .await
            .unwrap_err();
        assert_eq!(error.code, veilway_domain::ErrorCode::ValidationFailed);
    }

    #[tokio::test]
    async fn unbinding_one_of_multiple_workspaces_keeps_plugin_bound() {
        let registry = PluginRegistry::new(Arc::new(MockPluginHost::new()));
        registry
            .install_verified(verified_package(manifest()))
            .await
            .unwrap();
        registry.enable("com.example.crm").await.unwrap();
        let first_workspace = WorkspaceId::new();
        let second_workspace = WorkspaceId::new();
        for workspace_id in [first_workspace, second_workspace] {
            registry
                .bind_workspace_for(
                    "com.example.crm",
                    PluginBinding {
                        workspace_id,
                        packs: vec!["reader".into()],
                        connections: Default::default(),
                        credential_refs: BTreeMap::new(),
                    },
                )
                .await
                .unwrap();
        }

        registry
            .unbind_workspace("com.example.crm", first_workspace)
            .await
            .unwrap();

        assert_eq!(
            registry.lifecycle("com.example.crm").await,
            Some(PluginLifecycle::Bound)
        );
        assert!(
            registry
                .visible_contracts(first_workspace)
                .await
                .unwrap()
                .is_empty()
        );
        assert_eq!(
            registry
                .visible_contracts(second_workspace)
                .await
                .unwrap()
                .len(),
            1
        );
    }

    #[tokio::test]
    async fn persisted_bound_plugin_is_restarted_and_visible_after_restore() {
        let workspace_id = WorkspaceId::new();
        let store = Arc::new(MemoryStateStore::default());
        let original = PluginRegistry::persistent(Arc::new(MockPluginHost::new()), store.clone());
        original
            .install_verified(verified_package(manifest()))
            .await
            .unwrap();
        original.enable("com.example.crm").await.unwrap();
        original
            .bind_workspace_for(
                "com.example.crm",
                PluginBinding {
                    workspace_id,
                    packs: vec!["reader".into()],
                    connections: Default::default(),
                    credential_refs: BTreeMap::new(),
                },
            )
            .await
            .unwrap();

        let registry = PluginRegistry::persistent(Arc::new(MockPluginHost::new()), store);

        registry.restore().await.unwrap();

        assert_eq!(
            registry.lifecycle("com.example.crm").await,
            Some(PluginLifecycle::Bound)
        );
        assert_eq!(
            registry.health("com.example.crm").await.unwrap().status,
            PluginHealthStatus::Healthy
        );
        assert_eq!(
            registry
                .visible_contracts(workspace_id)
                .await
                .unwrap()
                .len(),
            1
        );
    }

    #[test]
    fn invalid_pack_reference_is_rejected() {
        let mut m = manifest();
        m.packs[0].tools = vec!["missing.action".into()];
        assert!(validate_manifest(&m).is_err());
    }

    #[test]
    fn direct_pack_tool_budget_is_enforced() {
        let mut m = manifest();
        m.actions = (0..=MAX_DIRECT_PACK_TOOLS)
            .map(|index| PluginAction {
                id: format!("record.{index}"),
                contract_version: 1,
                title: "Read record".into(),
                description: "Read a bounded record".into(),
                input_schema: serde_json::json!({
                    "type": "object",
                    "additionalProperties": false
                }),
                output_schema: serde_json::json!({"type": "object"}),
                risk: Risk::Read,
                side_effect: SideEffect::None,
                idempotency: Idempotency::NaturallyIdempotent,
                timeout_ms: 1000,
                max_output_bytes: 4096,
                resource_binding: None,
                connector: "crm".into(),
                output_profile: None,
            })
            .collect();
        m.packs[0].tools = m.actions.iter().map(|action| action.id.clone()).collect();
        assert!(validate_manifest(&m).is_err());
    }

    #[test]
    fn broker_permission_requires_declared_credential_alias() {
        let mut m = manifest();
        m.permissions.broker_operations = vec!["http".into()];
        m.permissions.network_hosts = vec!["api.example.test".into()];
        m.permissions.network_path_prefixes = vec!["/customers".into()];
        m.permissions.network_methods = vec!["GET".into()];
        assert!(validate_manifest(&m).is_err());
        m.permissions.credential_aliases = vec!["crm".into()];
        assert!(validate_manifest(&m).is_ok());
    }
}
