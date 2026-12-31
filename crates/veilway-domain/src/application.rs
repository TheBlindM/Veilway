//! Built-in application definitions, configuration and shared access.

use crate::{
    ApplicationGroupId, ApplicationShareId, ConnectorId, CredentialKind, DomainError, UserId,
    WorkspaceId,
};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet};
use time::OffsetDateTime;

/// Maximum size of an application configuration schema.
pub const APPLICATION_SCHEMA_MAX_BYTES: usize = 64 * 1024;
/// Maximum nesting depth of the supported configuration-schema subset.
pub const APPLICATION_SCHEMA_MAX_DEPTH: usize = 8;
/// Maximum number of properties in one object schema.
pub const APPLICATION_SCHEMA_MAX_PROPERTIES: usize = 64;
/// Maximum number of operations a single application type may declare.
pub const APPLICATION_MAX_OPERATIONS: usize = 32;
/// Maximum number of credential slots a single application type may declare.
pub const APPLICATION_MAX_CREDENTIAL_SLOTS: usize = 16;
/// Maximum number of network slots a single application type may declare.
pub const APPLICATION_MAX_NETWORK_SLOTS: usize = 8;
/// Maximum size of a stored non-secret application configuration.
pub const APPLICATION_CONFIG_MAX_BYTES: usize = 64 * 1024;
/// Maximum length of an application display name.
pub const APPLICATION_NAME_MAX: usize = 80;
/// Maximum length of an application group name.
pub const APPLICATION_GROUP_NAME_MAX: usize = 64;
/// Maximum nesting depth of hierarchical application groups (`root` = 1).
pub const APPLICATION_GROUP_MAX_DEPTH: u32 = 8;
/// Maximum length of a globally unique application type id.
pub const APPLICATION_TYPE_ID_MAX: usize = 128;
/// Maximum length of an operation id inside an application type.
pub const APPLICATION_OPERATION_ID_MAX: usize = 64;
/// Maximum accepted application check or operation timeout.
pub const APPLICATION_ACTION_TIMEOUT_MAX_MS: u32 = 120_000;

/// Icon identifiers supported by the console.
pub const APPLICATION_ICONS: &[&str] = &[
    "database", "server", "cache", "terminal", "network", "cloud", "key", "box",
];

/// Administrative policy carried by every application regardless of type.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct ApplicationPolicy {
    pub enabled: bool,
    pub max_duration_seconds: u32,
}

pub type SshApplicationPolicy = ApplicationPolicy;

impl Default for ApplicationPolicy {
    fn default() -> Self {
        Self {
            enabled: false,
            max_duration_seconds: 30,
        }
    }
}

impl ApplicationPolicy {
    pub fn validate(&self) -> Result<(), DomainError> {
        self.validate_duration(120)
    }

    pub fn validate_for_type(&self, type_id: &str) -> Result<(), DomainError> {
        match type_id {
            "ssh-tunnel" => self.validate_duration(28_800),
            "http-tunnel" => self.validate_duration(600),
            _ => self.validate(),
        }
    }

    fn validate_duration(&self, max: u32) -> Result<(), DomainError> {
        if !(1..=max).contains(&self.max_duration_seconds) {
            return Err(DomainError::validation(format!(
                "application execution duration must be between 1 and {max} seconds"
            )));
        }
        Ok(())
    }
}

/// Transport a network slot may use. Version 1 deliberately supports plain
/// TCP transport for protocol-specific connections.
#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq, PartialOrd, Ord)]
#[serde(rename_all = "snake_case")]
pub enum NetworkTransport {
    Tcp,
}

impl NetworkTransport {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Tcp => "tcp",
        }
    }
}

impl std::str::FromStr for NetworkTransport {
    type Err = DomainError;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        match value {
            "tcp" => Ok(Self::Tcp),
            _ => Err(DomainError::validation("unsupported network transport")),
        }
    }
}

/// A credential role an application type expects, e.g. `database`.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct ApplicationCredentialSlot {
    pub alias: String,
    pub accepted_kinds: Vec<CredentialKind>,
    #[serde(default = "default_true")]
    pub required: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub display_name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
}

fn default_true() -> bool {
    true
}

impl ApplicationCredentialSlot {
    fn validate(&self) -> Result<(), DomainError> {
        validate_alias(&self.alias, "credential slot")?;
        if self.accepted_kinds.is_empty() || self.accepted_kinds.len() > 4 {
            return Err(DomainError::validation(
                "credential slot must accept between 1 and 4 credential kinds",
            ));
        }
        let distinct: BTreeSet<CredentialKind> = self.accepted_kinds.iter().copied().collect();
        if distinct.len() != self.accepted_kinds.len() {
            return Err(DomainError::validation(
                "credential slot kinds must be distinct",
            ));
        }
        validate_optional_text(self.display_name.as_deref(), 80, "credential slot title")?;
        validate_optional_text(
            self.description.as_deref(),
            256,
            "credential slot description",
        )?;
        Ok(())
    }
}

/// A network role an application type expects. The host/port values are read
/// from the non-secret configuration through declared JSON Pointers when a
/// configuration is validated or checked.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct ApplicationNetworkSlot {
    pub alias: String,
    pub transport: NetworkTransport,
    pub host_pointer: String,
    pub port_pointer: String,
    #[serde(default = "default_true")]
    pub required: bool,
}

impl ApplicationNetworkSlot {
    fn validate(&self) -> Result<(), DomainError> {
        validate_alias(&self.alias, "network slot")?;
        validate_json_pointer(&self.host_pointer)?;
        validate_json_pointer(&self.port_pointer)?;
        Ok(())
    }
}

/// Administrator-facing connection check.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct ApplicationConnectionCheck {
    pub action: String,
    #[serde(default = "default_check_timeout")]
    pub timeout_ms: u32,
}

fn default_check_timeout() -> u32 {
    10_000
}

/// One callable operation. `action` must reference an action of the same
/// manifest revision; `id` is the stable, application-scoped operation id.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct ApplicationOperationDeclaration {
    pub id: String,
    pub action: String,
    #[serde(default = "default_contract_version")]
    pub contract_version: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub title: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
}

fn default_contract_version() -> u32 {
    1
}

impl ApplicationOperationDeclaration {
    fn validate(&self) -> Result<(), DomainError> {
        validate_operation_id(&self.id)?;
        validate_action_id(&self.action)?;
        if self.contract_version == 0 || self.contract_version > 1_000_000 {
            return Err(DomainError::validation(
                "operation contract version must be a positive bounded integer",
            ));
        }
        validate_optional_text(self.title.as_deref(), 120, "operation title")?;
        validate_optional_text(self.description.as_deref(), 2048, "operation description")?;
        Ok(())
    }
}

/// Presentation metadata for the application form.
#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct ApplicationUi {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub icon: Option<String>,
    #[serde(default)]
    pub field_order: Vec<String>,
}

impl ApplicationUi {
    fn validate(&self) -> Result<(), DomainError> {
        if let Some(icon) = &self.icon
            && !APPLICATION_ICONS.contains(&icon.as_str())
        {
            return Err(DomainError::validation(
                "application icon must be a built-in platform identifier",
            ));
        }
        if self.field_order.len() > APPLICATION_SCHEMA_MAX_PROPERTIES {
            return Err(DomainError::validation(
                "application field order is too long",
            ));
        }
        let mut seen = BTreeSet::new();
        for field in &self.field_order {
            validate_property_name(field)?;
            if !seen.insert(field.as_str()) {
                return Err(DomainError::validation(
                    "application field order contains duplicates",
                ));
            }
        }
        Ok(())
    }
}

/// A complete, versioned application type declaration.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct ApplicationType {
    /// Stable application type identifier.
    pub id: String,
    pub display_name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    pub config_schema_version: u32,
    pub config_schema: Value,
    #[serde(default)]
    pub credential_slots: Vec<ApplicationCredentialSlot>,
    #[serde(default)]
    pub network_slots: Vec<ApplicationNetworkSlot>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub connection_check: Option<ApplicationConnectionCheck>,
    #[serde(default)]
    pub operations: Vec<ApplicationOperationDeclaration>,
    #[serde(default)]
    pub ui: ApplicationUi,
}

impl ApplicationType {
    pub fn validate(&self) -> Result<(), DomainError> {
        validate_application_type_id(&self.id)?;
        validate_text(&self.display_name, 80, "application type display name")?;
        validate_optional_text(
            self.description.as_deref(),
            512,
            "application type description",
        )?;
        if self.config_schema_version == 0 || self.config_schema_version > 1_000_000 {
            return Err(DomainError::validation(
                "application config schema version must be a positive bounded integer",
            ));
        }
        if self.operations.is_empty() {
            return Err(DomainError::validation(
                "application type must declare at least one operation",
            ));
        }
        if self.operations.len() > APPLICATION_MAX_OPERATIONS {
            return Err(DomainError::validation(
                "application type declares too many operations",
            ));
        }
        if self.credential_slots.len() > APPLICATION_MAX_CREDENTIAL_SLOTS {
            return Err(DomainError::validation(
                "application type declares too many credential slots",
            ));
        }
        if self.network_slots.len() > APPLICATION_MAX_NETWORK_SLOTS {
            return Err(DomainError::validation(
                "application type declares too many network slots",
            ));
        }
        let mut aliases = BTreeSet::new();
        for slot in &self.credential_slots {
            slot.validate()?;
            if slot.accepted_kinds.contains(&CredentialKind::AccessKey)
                && !(self.id == "http-tunnel" && slot.alias == "primary")
            {
                return Err(DomainError::validation(
                    "access_key credentials can only be bound to the http-tunnel primary credential slot",
                ));
            }
            if !aliases.insert(slot.alias.as_str()) {
                return Err(DomainError::validation(
                    "application credential slot aliases must be distinct",
                ));
            }
        }
        let mut network_aliases = BTreeSet::new();
        for slot in &self.network_slots {
            slot.validate()?;
            if !network_aliases.insert(slot.alias.as_str()) {
                return Err(DomainError::validation(
                    "application network slot aliases must be distinct",
                ));
            }
        }
        let mut operations = BTreeSet::new();
        let mut actions = BTreeSet::new();
        for operation in &self.operations {
            operation.validate()?;
            if !operations.insert(operation.id.as_str()) {
                return Err(DomainError::validation(
                    "application operation ids must be distinct",
                ));
            }
            // Two operations sharing one action would be indistinguishable in
            // authorization and audit, so bind one operation to one action.
            if !actions.insert(operation.action.as_str()) {
                return Err(DomainError::validation(
                    "application operations must reference distinct actions",
                ));
            }
        }
        if let Some(check) = &self.connection_check {
            validate_action_id(&check.action)?;
            if check.timeout_ms == 0 || check.timeout_ms > APPLICATION_ACTION_TIMEOUT_MAX_MS {
                return Err(DomainError::validation(
                    "application connection check timeout is out of bounds",
                ));
            }
            if operations.contains(check.action.as_str()) {
                return Err(DomainError::validation(
                    "connection check action must not be exposed as a callable operation",
                ));
            }
        }
        self.ui.validate()?;
        validate_config_schema(&self.config_schema)?;
        let root = self
            .config_schema
            .as_object()
            .expect("validated configuration schema is an object");
        let properties = root
            .get("properties")
            .and_then(Value::as_object)
            .expect("validated configuration schema declares properties");
        for field in &self.ui.field_order {
            if !properties.contains_key(field) {
                return Err(DomainError::validation(
                    "application field order references an unknown property",
                ));
            }
        }
        for slot in &self.network_slots {
            if !schema_pointer_exists(&self.config_schema, &slot.host_pointer) {
                return Err(DomainError::validation(
                    "network slot host pointer does not resolve in the configuration schema",
                ));
            }
            if !schema_pointer_exists(&self.config_schema, &slot.port_pointer) {
                return Err(DomainError::validation(
                    "network slot port pointer does not resolve in the configuration schema",
                ));
            }
        }
        Ok(())
    }

    pub fn operation(&self, id: &str) -> Option<&ApplicationOperationDeclaration> {
        self.operations.iter().find(|operation| operation.id == id)
    }

    pub fn credential_slot(&self, alias: &str) -> Option<&ApplicationCredentialSlot> {
        self.credential_slots
            .iter()
            .find(|slot| slot.alias == alias)
    }

    pub fn network_slot(&self, alias: &str) -> Option<&ApplicationNetworkSlot> {
        self.network_slots.iter().find(|slot| slot.alias == alias)
    }

    pub fn operation_ids(&self) -> Vec<String> {
        self.operations
            .iter()
            .map(|operation| operation.id.clone())
            .collect()
    }

    /// Extract the approved endpoint for each declared network slot from the
    /// non-secret configuration. Core never parses protocol URIs or database
    /// names here: only the declared JSON Pointers.
    pub fn network_endpoints(
        &self,
        config: &Value,
    ) -> Result<BTreeMap<String, NetworkBinding>, DomainError> {
        let mut endpoints = BTreeMap::new();
        for slot in &self.network_slots {
            let host_val = resolve_json_pointer(config, &slot.host_pointer);
            if !slot.required
                && host_val
                    .and_then(Value::as_str)
                    .map(str::trim)
                    .is_none_or(str::is_empty)
            {
                continue;
            }
            let host = host_val.and_then(Value::as_str).ok_or_else(|| {
                DomainError::validation("application configuration is missing a network host value")
            })?;
            let port = resolve_json_pointer(config, &slot.port_pointer)
                .and_then(Value::as_u64)
                .or_else(|| {
                    if !slot.required {
                        resolve_schema_default(&self.config_schema, &slot.port_pointer)
                            .and_then(|v| v.as_u64())
                    } else {
                        None
                    }
                })
                .filter(|port| (1..=65535).contains(port))
                .ok_or_else(|| {
                    DomainError::validation(
                        "application configuration is missing a valid network port",
                    )
                })?;
            endpoints.insert(
                slot.alias.clone(),
                NetworkBinding {
                    transport: slot.transport,
                    host: host.to_string(),
                    port: port as u16,
                },
            );
        }
        Ok(endpoints)
    }
}

/// One administrator-approved outbound target. It is stored on the
/// application; Agent input can never add or override one.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct NetworkBinding {
    pub transport: NetworkTransport,
    pub host: String,
    pub port: u16,
}

impl NetworkBinding {
    pub fn validate(&self) -> Result<(), DomainError> {
        let is_ip = self.host.parse::<std::net::IpAddr>().is_ok();
        let is_hostname = !self.host.is_empty()
            && self.host.len() <= 253
            && self
                .host
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'-')
            && !self.host.starts_with(['.', '-']);
        if self.port == 0 || (!is_ip && !is_hostname) {
            return Err(DomainError::validation(
                "network binding requires a valid host and nonzero port",
            ));
        }
        Ok(())
    }

    pub fn authority(&self) -> String {
        if self.host.contains(':') {
            format!("[{}]:{}", self.host, self.port)
        } else {
            format!("{}:{}", self.host, self.port)
        }
    }
}

/// Result of the last administrator-triggered connection check (or a legacy
/// migration state). A successful check never grants Agent access.
#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(tag = "state", rename_all = "snake_case")]
pub enum ApplicationConnectionState {
    /// Saved without a completed check.
    #[default]
    Draft,
    /// The declared check succeeded for the recorded configuration version.
    Connected {
        checked_config_version: u64,
        checked_at: OffsetDateTime,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        latency_ms: Option<u64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        message: Option<String>,
    },
    /// The declared check failed for the recorded configuration version.
    Failed {
        checked_config_version: u64,
        checked_at: OffsetDateTime,
        message: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        connection: Option<crate::ConnectionFailure>,
    },
    /// Migrated from a pre-generic application. The application was usable
    /// before the migration but no new connection check has run; it stays
    /// executable until its configuration changes and must not be presented as
    /// a successful check.
    Migrated {
        migrated_at: OffsetDateTime,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        message: Option<String>,
    },
    /// No runnable implementation or a broken binding; data is retained.
    Unavailable {
        since: OffsetDateTime,
        reason: String,
    },
}

impl ApplicationConnectionState {
    /// Stable wire name used by the management API.
    pub fn kind(&self) -> &'static str {
        match self {
            Self::Draft => "draft",
            Self::Migrated { .. } => "migrated",
            Self::Connected { .. } => "connected",
            Self::Failed { .. } => "failed",
            Self::Unavailable { .. } => "unavailable",
        }
    }

    /// Whether the recorded state permits new execution for `config_version`.
    pub fn permits_execution(&self, config_version: u64) -> bool {
        match self {
            Self::Connected {
                checked_config_version,
                ..
            } => *checked_config_version == config_version,
            // Legacy availability is preserved, but a check is still required
            // after the next configuration change.
            Self::Migrated { .. } => config_version > 0,
            _ => false,
        }
    }
}

/// A configured application in its owner's workspace.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Application {
    pub id: ConnectorId,
    pub workspace_id: WorkspaceId,
    pub name: String,
    pub type_id: String,
    pub config_schema_version: u32,
    pub config: Value,
    /// `alias -> credential reference`; references, never credential bytes.
    pub credential_bindings: BTreeMap<String, String>,
    pub network_bindings: BTreeMap<String, NetworkBinding>,
    pub operations: Vec<String>,
    pub policy: ApplicationPolicy,
    /// Incremented whenever non-secret configuration, bindings or policy
    /// change. It is not derived from secret material.
    pub config_version: u64,
    pub connection_state: ApplicationConnectionState,
    /// Migration provenance (`ssh`, `mysql`, `redis`) for compatibility
    /// projections for the separate deployment tools.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub legacy_kind: Option<String>,
    /// Owner of the application. The legacy workspace is only a compatibility
    /// home until every read/write path uses the owner and share relations.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub owner_user_id: Option<UserId>,
    pub created_by: Option<UserId>,
    pub created_at: OffsetDateTime,
    pub updated_at: OffsetDateTime,
}

/// One explicit share of an application into a shared space. The application
/// is not copied: every share points at the same owner-controlled record.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct ApplicationShare {
    pub id: ApplicationShareId,
    pub application_id: ConnectorId,
    pub workspace_id: WorkspaceId,
    pub shared_by_user_id: UserId,
    pub created_at: OffsetDateTime,
    pub updated_at: OffsetDateTime,
}

/// A specific authorization path available to an account device.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum ConnectionSource {
    Personal {
        workspace_id: WorkspaceId,
    },
    Shared {
        share_id: ApplicationShareId,
        workspace_id: WorkspaceId,
        workspace_slug: String,
        workspace_name: String,
    },
}

pub struct AuthorizedConnection {
    pub application: Application,
    pub user_id: UserId,
    pub resource_owner_user_id: UserId,
    pub source: ConnectionSource,
}

impl ConnectionSource {
    pub fn workspace_id(&self) -> WorkspaceId {
        match self {
            Self::Personal { workspace_id } | Self::Shared { workspace_id, .. } => *workspace_id,
        }
    }
}

pub const CONNECTION_TYPES: [&str; 5] = [
    "mysql-tunnel",
    "postgres-tunnel",
    "redis-tunnel",
    "http-tunnel",
    "ssh-tunnel",
];

pub fn is_connection_type(type_id: &str) -> bool {
    CONNECTION_TYPES.contains(&type_id)
}

impl Application {
    pub fn validate_shape(&self) -> Result<(), DomainError> {
        validate_text(&self.name, APPLICATION_NAME_MAX, "application name")?;
        validate_application_type_id(&self.type_id)?;
        if self.config_schema_version == 0 {
            return Err(DomainError::validation(
                "application config schema version must be positive",
            ));
        }
        if self.config_version == 0 {
            return Err(DomainError::validation(
                "application config version must be positive",
            ));
        }
        self.policy.validate_for_type(&self.type_id)?;
        if serde_json::to_vec(&self.config)
            .map_err(|_| DomainError::internal())?
            .len()
            > APPLICATION_CONFIG_MAX_BYTES
        {
            return Err(DomainError::validation(
                "application configuration exceeds the size limit",
            ));
        }
        for binding in self.network_bindings.values() {
            binding.validate()?;
        }
        if self.operations.len() > APPLICATION_MAX_OPERATIONS {
            return Err(DomainError::validation(
                "application declares too many operations",
            ));
        }
        let mut operations = BTreeSet::new();
        for operation in &self.operations {
            validate_operation_id(operation)?;
            if !operations.insert(operation.as_str()) {
                return Err(DomainError::validation(
                    "application operations must be distinct",
                ));
            }
        }
        Ok(())
    }

    /// Validate a configuration and its bindings against the type contract.
    /// `require_credentials` is false while saving a draft that is not yet
    /// executable; the connection check and execution paths always require
    /// every required slot.
    pub fn validate_against_type(
        &self,
        application_type: &ApplicationType,
        credential_kinds: &BTreeMap<String, CredentialKind>,
        require_credentials: bool,
    ) -> Result<(), DomainError> {
        self.validate_shape()?;
        if application_type.id != self.type_id {
            return Err(DomainError::validation(
                "application does not match the selected type",
            ));
        }
        if application_type.config_schema_version != self.config_schema_version {
            return Err(DomainError::validation(
                "application config schema version does not match the plugin contract",
            ));
        }
        validate_instance(&application_type.config_schema, &self.config, "$")?;

        for alias in self.credential_bindings.keys() {
            if application_type.credential_slot(alias).is_none() {
                return Err(DomainError::validation(
                    "application binds a credential alias the type does not declare",
                ));
            }
        }
        for alias in credential_kinds.keys() {
            if application_type.credential_slot(alias).is_none() {
                return Err(DomainError::validation(
                    "application supplied an unknown credential slot",
                ));
            }
        }
        for slot in &application_type.credential_slots {
            match (
                self.credential_bindings.get(&slot.alias),
                credential_kinds.get(&slot.alias),
            ) {
                (Some(_), Some(kind)) if !slot.accepted_kinds.contains(kind) => {
                    return Err(DomainError::validation(
                        "bound credential kind is not accepted by the application slot",
                    ));
                }
                (Some(_), None) if require_credentials => {
                    return Err(DomainError::validation(
                        "bound credential could not be resolved in this workspace",
                    ));
                }
                (None, _) if slot.required && require_credentials => {
                    return Err(DomainError::validation(
                        "a required application credential slot is not bound",
                    ));
                }
                _ => {}
            }
        }

        let derived = application_type.network_endpoints(&self.config)?;
        for alias in self.network_bindings.keys() {
            if !derived.contains_key(alias) {
                return Err(DomainError::validation(
                    "application binds a network alias the type does not declare",
                ));
            }
        }
        for (alias, endpoint) in derived {
            if require_credentials {
                let binding = self.network_bindings.get(&alias).ok_or_else(|| {
                    DomainError::validation(
                        "application is missing a required administrator-approved network binding",
                    )
                })?;
                if binding != &endpoint {
                    return Err(DomainError::validation(
                        "application network binding does not match the configured target",
                    ));
                }
            }
        }

        for operation in &self.operations {
            if application_type.operation(operation).is_none() {
                return Err(DomainError::validation(
                    "application lists an operation the type does not declare",
                ));
            }
        }
        Ok(())
    }
}

/// Public directory entry. It never contains configuration or secrets.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct ApplicationSummary {
    pub id: ConnectorId,
    pub name: String,
    pub type_id: String,
    pub operations: Vec<String>,
    pub policy: ApplicationPolicy,
    /// This directory entry is a share into the requested space.
    #[serde(default)]
    pub shared: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub config_version: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub connection_state: Option<String>,
    /// Owner of the application; the console uses it to gate share controls.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub owner_user_id: Option<UserId>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub owner_display_name: Option<String>,
    /// Group this application belongs to. Membership lives in its own table so
    /// the application record stays independent of the console's organization.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub group_id: Option<String>,
    /// Canonical `/`-separated folder path within the workspace that owns the group.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub group_path: Option<String>,
    /// Resource sync source provenance (populated solely inside the owning workspace).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sync_source_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sync_source_name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sync_provider_kind: Option<String>,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub upstream_unavailable: bool,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub out_of_scope: bool,
    /// In-memory description extracted for same-workspace MCP `applications.list`
    /// filtering; never serialized onto public directory responses.
    #[serde(skip)]
    pub description: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub connection_sources: Vec<ConnectionSource>,
}

impl ApplicationSummary {
    pub fn from_application(application: &Application) -> Self {
        Self {
            id: application.id,
            name: application.name.clone(),
            type_id: application.type_id.clone(),
            operations: application.operations.clone(),
            policy: application.policy.clone(),
            shared: false,

            config_version: Some(application.config_version),
            connection_state: Some(application.connection_state.kind().into()),
            owner_user_id: application.owner_user_id,
            owner_display_name: None,
            group_id: None,
            group_path: None,
            sync_source_id: None,
            sync_source_name: None,
            sync_provider_kind: None,
            upstream_unavailable: false,
            out_of_scope: false,
            description: application
                .config
                .get("description")
                .and_then(Value::as_str)
                .map(str::to_owned),
            connection_sources: Vec::new(),
        }
    }
}

/// A workspace-scoped folder that organizes applications in the console.
/// Membership grants no access. A guarded application can inherit additional
/// operation restrictions from its ancestors.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct ApplicationGroup {
    pub id: ApplicationGroupId,
    pub workspace_id: WorkspaceId,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub parent_id: Option<ApplicationGroupId>,
    pub name: String,
    pub created_at: OffsetDateTime,
    pub updated_at: OffsetDateTime,
}

/// Group listing entry with hierarchy metadata and direct/subtree counts.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct ApplicationGroupSummary {
    pub id: ApplicationGroupId,
    #[serde(default)]
    pub parent_id: Option<ApplicationGroupId>,
    pub name: String,
    pub path: String,
    pub depth: u32,
    pub application_count: u64,
    pub subtree_application_count: u64,
    // RFC 3339 on the wire, matching every other admin response.
    #[serde(with = "time::serde::rfc3339")]
    pub created_at: OffsetDateTime,
    #[serde(with = "time::serde::rfc3339")]
    pub updated_at: OffsetDateTime,
}

// ---------------------------------------------------------------------------
// Identifier and text validation
// ---------------------------------------------------------------------------

fn validate_text(value: &str, max: usize, label: &str) -> Result<(), DomainError> {
    let trimmed = value.trim();
    if trimmed.is_empty() || value.len() > max || value.chars().any(char::is_control) {
        return Err(DomainError::validation(format!(
            "{label} must be between 1 and {max} characters without control characters"
        )));
    }
    Ok(())
}

/// Validate an application group name and return its trimmed form. Group names
/// are human labels scoped to one workspace, so they are trimmed rather than
/// rejected for surrounding whitespace. `/` is forbidden so canonical folder
/// paths (`"生产环境/订单域/核心节点"`) are unambiguous.
pub fn validate_application_group_name(value: &str) -> Result<String, DomainError> {
    let trimmed = value.trim();
    if trimmed.is_empty()
        || trimmed.chars().count() > APPLICATION_GROUP_NAME_MAX
        || trimmed.chars().any(char::is_control)
    {
        return Err(DomainError::validation(format!(
            "group name must be between 1 and {APPLICATION_GROUP_NAME_MAX} characters without control characters"
        )));
    }
    if trimmed.contains('/') {
        return Err(DomainError::validation("group name must not contain '/'"));
    }
    Ok(trimmed.to_string())
}

/// Validate a single-segment or `/`-delimited hierarchical application group
/// path (`1..=APPLICATION_GROUP_MAX_DEPTH` segments, each a valid group name).
pub fn validate_application_group_path(value: &str) -> Result<Vec<String>, DomainError> {
    let trimmed = value.trim();
    if trimmed.is_empty() {
        return Err(DomainError::validation("group path must not be empty"));
    }
    let raw_segments: Vec<&str> = trimmed.split('/').collect();
    if raw_segments.len() > APPLICATION_GROUP_MAX_DEPTH as usize {
        return Err(DomainError::validation(format!(
            "group path depth must not exceed {APPLICATION_GROUP_MAX_DEPTH} levels"
        )));
    }
    let mut out = Vec::with_capacity(raw_segments.len());
    for seg in raw_segments {
        out.push(validate_application_group_name(seg)?);
    }
    Ok(out)
}

fn validate_optional_text(value: Option<&str>, max: usize, label: &str) -> Result<(), DomainError> {
    if let Some(value) = value
        && (value.len() > max || value.chars().any(char::is_control))
    {
        return Err(DomainError::validation(format!(
            "{label} must not exceed {max} characters or contain control characters"
        )));
    }
    Ok(())
}

fn validate_action_id(value: &str) -> Result<(), DomainError> {
    if value.is_empty()
        || value.len() > 128
        || !value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-'))
        || !value.contains('.')
    {
        return Err(DomainError::validation(
            "application action reference is not a bounded namespaced action id",
        ));
    }
    Ok(())
}

fn validate_operation_id(value: &str) -> Result<(), DomainError> {
    if value.is_empty()
        || value.len() > APPLICATION_OPERATION_ID_MAX
        || !value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-'))
    {
        return Err(DomainError::validation(
            "application operation id must be a bounded identifier",
        ));
    }
    Ok(())
}

fn validate_alias(value: &str, label: &str) -> Result<(), DomainError> {
    if value.is_empty()
        || value.len() > 32
        || !value
            .bytes()
            .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'_')
        || value.as_bytes()[0].is_ascii_digit()
    {
        return Err(DomainError::validation(format!(
            "{label} alias must be a lower-case identifier"
        )));
    }
    Ok(())
}

fn validate_property_name(value: &str) -> Result<(), DomainError> {
    if value.is_empty()
        || value.len() > 64
        || !value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-'))
    {
        return Err(DomainError::validation(
            "configuration property names must be bounded identifiers",
        ));
    }
    Ok(())
}

/// Validate the globally unique type id. Legacy official ids are short
/// protocol names; new ids must be `<publisher>/<type>`.
pub fn validate_application_type_id(value: &str) -> Result<(), DomainError> {
    if value.is_empty() || value.len() > APPLICATION_TYPE_ID_MAX {
        return Err(DomainError::validation(
            "application type id must be between 1 and 128 characters",
        ));
    }
    let valid_char = |byte: u8| {
        byte.is_ascii_lowercase() || byte.is_ascii_digit() || matches!(byte, b'.' | b'_' | b'-')
    };
    match value.split_once('/') {
        Some((publisher, name)) => {
            if publisher.len() < 3
                || publisher.len() > 96
                || name.is_empty()
                || name.len() > 64
                || !publisher.bytes().all(valid_char)
                || !name.bytes().all(valid_char)
                || !publisher.contains('.')
                || publisher.starts_with('.')
                || publisher.ends_with('.')
            {
                return Err(DomainError::validation(
                    "application type id must be `<publisher.domain>/<type>`",
                ));
            }
        }
        None => {
            if value.len() > 32 || !value.bytes().all(valid_char) {
                return Err(DomainError::validation(
                    "application type id must be a publisher-scoped identifier",
                ));
            }
        }
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Configuration schema subset
// ---------------------------------------------------------------------------

/// JSON Schema keywords accepted in a configuration schema. Everything else
/// is rejected at installation time instead of being silently ignored.
const ALLOWED_SCHEMA_KEYWORDS: &[&str] = &[
    "type",
    "title",
    "description",
    "properties",
    "required",
    "additionalProperties",
    "items",
    "enum",
    "default",
    "minimum",
    "maximum",
    "exclusiveMinimum",
    "exclusiveMaximum",
    "multipleOf",
    "minLength",
    "maxLength",
    "pattern",
    "minItems",
    "maxItems",
    "uniqueItems",
    "format",
    "x-veilway-group",
    "x-veilway-placeholder",
    "x-veilway-unit",
];

const ALLOWED_FORMATS: &[&str] = &["hostname", "ipv4", "ipv6", "uri", "date-time", "email"];

static EMPTY_SCHEMA_PROPERTIES: std::sync::LazyLock<serde_json::Map<String, Value>> =
    std::sync::LazyLock::new(serde_json::Map::new);

/// Validate the supported configuration-schema subset. The first version
/// covers objects, strings, numbers, integers, booleans and arrays with
/// enums, defaults, bounds, patterns and descriptions.
pub fn validate_config_schema(schema: &Value) -> Result<(), DomainError> {
    let encoded = serde_json::to_vec(schema).map_err(|_| DomainError::internal())?;
    if encoded.len() > APPLICATION_SCHEMA_MAX_BYTES {
        return Err(DomainError::validation(
            "application configuration schema exceeds the size limit",
        ));
    }
    let root = schema
        .as_object()
        .ok_or_else(|| DomainError::validation("configuration schema must be an object"))?;
    if root.get("type").and_then(Value::as_str) != Some("object") {
        return Err(DomainError::validation(
            "configuration schema root must be an object schema",
        ));
    }
    validate_schema_node(schema, 1, true)
}

/// Validate an operation input/output schema. The supported subset is the
/// same as for configuration schemas, but the root value may be any supported
/// type (for example a result object or an array of rows) and object schemas
/// may omit `properties` when they only declare `additionalProperties`.
pub fn validate_operation_schema(schema: &Value) -> Result<(), DomainError> {
    let encoded = serde_json::to_vec(schema).map_err(|_| DomainError::internal())?;
    if encoded.len() > APPLICATION_SCHEMA_MAX_BYTES {
        return Err(DomainError::validation(
            "application operation schema exceeds the size limit",
        ));
    }
    validate_schema_node(schema, 1, false)
}

fn validate_schema_node(
    schema: &Value,
    depth: usize,
    configuration_root: bool,
) -> Result<(), DomainError> {
    if depth > APPLICATION_SCHEMA_MAX_DEPTH {
        return Err(DomainError::validation(
            "configuration schema nesting is too deep",
        ));
    }
    let node = schema
        .as_object()
        .ok_or_else(|| DomainError::validation("configuration schema node must be an object"))?;
    for keyword in node.keys() {
        if !ALLOWED_SCHEMA_KEYWORDS.contains(&keyword.as_str()) {
            return Err(DomainError::validation(format!(
                "configuration schema keyword `{keyword}` is not supported"
            )));
        }
    }
    let kind = node
        .get("type")
        .and_then(Value::as_str)
        .ok_or_else(|| DomainError::validation("configuration schema node requires a type"))?;
    if !matches!(
        kind,
        "object" | "string" | "number" | "integer" | "boolean" | "array"
    ) {
        return Err(DomainError::validation(
            "configuration schema type is not supported",
        ));
    }
    if let Some(enum_values) = node.get("enum") {
        let values = enum_values
            .as_array()
            .filter(|values| !values.is_empty() && values.len() <= 64)
            .ok_or_else(|| {
                DomainError::validation("configuration schema enum must be a bounded array")
            })?;
        let mut seen = BTreeSet::new();
        for value in values {
            if !value.is_string() && !value.is_number() && !value.is_boolean() {
                return Err(DomainError::validation(
                    "configuration schema enum values must be primitives",
                ));
            }
            if !seen.insert(value.to_string()) {
                return Err(DomainError::validation(
                    "configuration schema enum values must be distinct",
                ));
            }
        }
    }
    if let Some(group) = node.get("x-veilway-group") {
        let group = group
            .as_str()
            .ok_or_else(|| DomainError::validation("field group must be a string"))?;
        validate_text(group, 64, "field group")?;
    }
    if let Some(placeholder) = node.get("x-veilway-placeholder") {
        let placeholder = placeholder
            .as_str()
            .ok_or_else(|| DomainError::validation("field placeholder must be a string"))?;
        validate_optional_text(Some(placeholder), 120, "field placeholder")?;
    }
    if let Some(unit) = node.get("x-veilway-unit") {
        let unit = unit
            .as_str()
            .ok_or_else(|| DomainError::validation("field unit must be a string"))?;
        validate_optional_text(Some(unit), 16, "field unit")?;
    }
    if let Some(format) = node.get("format") {
        let format = format
            .as_str()
            .ok_or_else(|| DomainError::validation("format must be a string"))?;
        if !ALLOWED_FORMATS.contains(&format) {
            return Err(DomainError::validation(
                "configuration schema format is not supported",
            ));
        }
    }
    if let Some(pattern) = node.get("pattern") {
        let pattern = pattern
            .as_str()
            .filter(|pattern| !pattern.is_empty() && pattern.len() <= 256)
            .ok_or_else(|| {
                DomainError::validation("configuration schema pattern is not bounded")
            })?;
        regex::Regex::new(pattern).map_err(|_| {
            DomainError::validation(
                "configuration schema pattern is not a valid regular expression",
            )
        })?;
    }
    for number_keyword in [
        "minimum",
        "maximum",
        "exclusiveMinimum",
        "exclusiveMaximum",
        "multipleOf",
    ] {
        if let Some(value) = node.get(number_keyword)
            && value.as_f64().is_none()
        {
            return Err(DomainError::validation(
                "configuration schema numeric bound must be a number",
            ));
        }
    }
    for length_keyword in ["minLength", "maxLength", "minItems", "maxItems"] {
        if let Some(value) = node.get(length_keyword)
            && value.as_u64().is_none()
        {
            return Err(DomainError::validation(
                "configuration schema length bound must be a non-negative integer",
            ));
        }
    }
    if let Some(unique) = node.get("uniqueItems")
        && !unique.is_boolean()
    {
        return Err(DomainError::validation(
            "configuration schema uniqueItems must be a boolean",
        ));
    }
    match kind {
        "object" => {
            let properties = match node.get("properties") {
                Some(properties) => properties.as_object().ok_or_else(|| {
                    DomainError::validation("object schema properties must be an object")
                })?,
                None if configuration_root => {
                    return Err(DomainError::validation(
                        "configuration object schema must declare properties",
                    ));
                }
                None => &EMPTY_SCHEMA_PROPERTIES,
            };
            if properties.len() > APPLICATION_SCHEMA_MAX_PROPERTIES {
                return Err(DomainError::validation(
                    "configuration schema declares too many properties",
                ));
            }
            for (name, property) in properties {
                validate_property_name(name)?;
                validate_schema_node(property, depth + 1, false)?;
            }
            if let Some(required) = node.get("required") {
                let required = required.as_array().ok_or_else(|| {
                    DomainError::validation("configuration schema required must be an array")
                })?;
                let mut seen = BTreeSet::new();
                for name in required {
                    let name = name.as_str().ok_or_else(|| {
                        DomainError::validation(
                            "configuration schema required names must be strings",
                        )
                    })?;
                    if !properties.contains_key(name) {
                        return Err(DomainError::validation(
                            "configuration schema requires an unknown property",
                        ));
                    }
                    if !seen.insert(name) {
                        return Err(DomainError::validation(
                            "configuration schema required names must be distinct",
                        ));
                    }
                }
            }
            match node.get("additionalProperties") {
                Some(Value::Bool(_)) => {}
                Some(_) => {
                    return Err(DomainError::validation(
                        "configuration schema additionalProperties must be a boolean",
                    ));
                }
                None => {
                    return Err(DomainError::validation(
                        "configuration object schemas must declare additionalProperties",
                    ));
                }
            }
        }
        "array" => {
            let items = node.get("items").ok_or_else(|| {
                DomainError::validation("configuration array schema requires items")
            })?;
            validate_schema_node(items, depth + 1, false)?;
        }
        _ => {}
    }
    if let Some(default) = node.get("default") {
        validate_instance(schema, default, "$default")?;
    }
    Ok(())
}

/// Validate a value against the supported schema subset. Error messages name
/// the field path and the rule, never the submitted value, so a value typed
/// into a non-secret field cannot be echoed into a log or response.
pub fn validate_instance(schema: &Value, value: &Value, path: &str) -> Result<(), DomainError> {
    let node = schema
        .as_object()
        .ok_or_else(DomainError::internal)?
        .clone();
    let kind = node
        .get("type")
        .and_then(Value::as_str)
        .ok_or_else(DomainError::internal)?;
    let type_matches = match kind {
        "object" => value.is_object(),
        "array" => value.is_array(),
        "string" => value.is_string(),
        "boolean" => value.is_boolean(),
        "number" => value.is_number(),
        "integer" => value.as_i64().is_some() || value.as_u64().is_some(),
        _ => false,
    };
    if !type_matches {
        return Err(DomainError::validation(format!(
            "{path} must be of type {kind}"
        )));
    }
    if let Some(enum_values) = node.get("enum").and_then(Value::as_array)
        && !enum_values.iter().any(|candidate| candidate == value)
    {
        return Err(DomainError::validation(format!(
            "{path} must be one of the declared options"
        )));
    }
    match kind {
        "string" => {
            let text = value.as_str().unwrap_or_default();
            if let Some(min) = node.get("minLength").and_then(Value::as_u64)
                && (text.chars().count() as u64) < min
            {
                return Err(DomainError::validation(format!(
                    "{path} is shorter than the minimum length"
                )));
            }
            if let Some(max) = node.get("maxLength").and_then(Value::as_u64)
                && (text.chars().count() as u64) > max
            {
                return Err(DomainError::validation(format!(
                    "{path} exceeds the maximum length"
                )));
            }
            if let Some(pattern) = node.get("pattern").and_then(Value::as_str) {
                let compiled = regex::Regex::new(pattern).map_err(|_| DomainError::internal())?;
                if !compiled.is_match(text) {
                    return Err(DomainError::validation(format!(
                        "{path} does not match the required pattern"
                    )));
                }
            }
            if let Some(format) = node.get("format").and_then(Value::as_str)
                && !format_matches(format, text)
            {
                return Err(DomainError::validation(format!(
                    "{path} is not a valid {format}"
                )));
            }
        }
        "number" | "integer" => {
            let numeric = value
                .as_f64()
                .ok_or_else(|| DomainError::validation(format!("{path} must be numeric")))?;
            if let Some(min) = node.get("minimum").and_then(Value::as_f64)
                && numeric < min
            {
                return Err(DomainError::validation(format!(
                    "{path} is below the minimum"
                )));
            }
            if let Some(max) = node.get("maximum").and_then(Value::as_f64)
                && numeric > max
            {
                return Err(DomainError::validation(format!(
                    "{path} is above the maximum"
                )));
            }
            if let Some(min) = node.get("exclusiveMinimum").and_then(Value::as_f64)
                && numeric <= min
            {
                return Err(DomainError::validation(format!(
                    "{path} must be greater than the exclusive minimum"
                )));
            }
            if let Some(max) = node.get("exclusiveMaximum").and_then(Value::as_f64)
                && numeric >= max
            {
                return Err(DomainError::validation(format!(
                    "{path} must be less than the exclusive maximum"
                )));
            }
            if let Some(step) = node.get("multipleOf").and_then(Value::as_f64)
                && step > 0.0
                && (numeric / step).fract().abs() > f64::EPSILON
            {
                return Err(DomainError::validation(format!(
                    "{path} must be a multiple of the declared step"
                )));
            }
        }
        "array" => {
            let values: &[Value] = value.as_array().map(Vec::as_slice).unwrap_or(&[]);
            if let Some(min) = node.get("minItems").and_then(Value::as_u64)
                && (values.len() as u64) < min
            {
                return Err(DomainError::validation(format!(
                    "{path} has fewer items than allowed"
                )));
            }
            if let Some(max) = node.get("maxItems").and_then(Value::as_u64)
                && (values.len() as u64) > max
            {
                return Err(DomainError::validation(format!(
                    "{path} has more items than allowed"
                )));
            }
            if node.get("uniqueItems").and_then(Value::as_bool) == Some(true) {
                let mut seen = BTreeSet::new();
                for item in values {
                    if !seen.insert(item.to_string()) {
                        return Err(DomainError::validation(format!(
                            "{path} must not contain duplicate items"
                        )));
                    }
                }
            }
            if let Some(items) = node.get("items") {
                for (index, item) in values.iter().enumerate() {
                    validate_instance(items, item, &format!("{path}[{index}]"))?;
                }
            }
        }
        "object" => {
            let empty = serde_json::Map::new();
            let object = value.as_object().unwrap_or(&empty);
            let properties = node
                .get("properties")
                .and_then(Value::as_object)
                .cloned()
                .unwrap_or_default();
            if let Some(required) = node.get("required").and_then(Value::as_array) {
                for name in required {
                    if let Some(name) = name.as_str()
                        && !object.contains_key(name)
                    {
                        return Err(DomainError::validation(format!(
                            "{path}.{name} is required"
                        )));
                    }
                }
            }
            let additional = node
                .get("additionalProperties")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            for (name, item) in object {
                match properties.get(name) {
                    Some(property) => validate_instance(property, item, &format!("{path}.{name}"))?,
                    None if !additional => {
                        return Err(DomainError::validation(format!(
                            "{path}.{name} is not a declared configuration field"
                        )));
                    }
                    None => {}
                }
            }
        }
        _ => {}
    }
    Ok(())
}

fn format_matches(format: &str, value: &str) -> bool {
    match format {
        "hostname" => {
            !value.is_empty()
                && value.len() <= 253
                && value
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || byte == b'.' || byte == b'-')
                && !value.starts_with(['.', '-'])
        }
        "ipv4" => value.parse::<std::net::Ipv4Addr>().is_ok(),
        "ipv6" => value.parse::<std::net::Ipv6Addr>().is_ok(),
        "uri" => {
            value.contains("://") && value.len() <= 2048 && !value.contains(char::is_whitespace)
        }
        "email" => {
            value.len() <= 320
                && value.split_once('@').is_some_and(|(local, domain)| {
                    !local.is_empty() && !domain.is_empty() && !domain.contains('@')
                })
        }
        "date-time" => {
            time::OffsetDateTime::parse(value, &time::format_description::well_known::Rfc3339)
                .is_ok()
        }
        _ => false,
    }
}

// ---------------------------------------------------------------------------
// JSON Pointer helpers (RFC 6901 subset: object members, arrays, ~0/~1)
// ---------------------------------------------------------------------------

/// Validate a bounded absolute JSON Pointer.
pub fn validate_json_pointer(pointer: &str) -> Result<(), DomainError> {
    if pointer.is_empty() || pointer.len() > 256 || !pointer.starts_with('/') {
        return Err(DomainError::validation(
            "network slot pointer must be a bounded absolute JSON Pointer",
        ));
    }
    for segment in pointer.split('/').skip(1) {
        if segment.len() > 64 || segment.chars().any(char::is_control) {
            return Err(DomainError::validation(
                "network slot pointer segment is not bounded",
            ));
        }
    }
    Ok(())
}

/// Resolve a JSON Pointer against a JSON document.
pub fn resolve_json_pointer<'a>(document: &'a Value, pointer: &str) -> Option<&'a Value> {
    if pointer.is_empty() {
        return Some(document);
    }
    if !pointer.starts_with('/') {
        return None;
    }
    let mut current = document;
    for raw in pointer.split('/').skip(1) {
        let segment = raw.replace("~1", "/").replace("~0", "~");
        current = match current {
            Value::Object(map) => map.get(&segment)?,
            Value::Array(items) => items.get(segment.parse::<usize>().ok()?)?,
            _ => return None,
        };
    }
    Some(current)
}

/// Whether a pointer resolves to a declared property in a schema tree.
pub fn schema_pointer_exists(schema: &Value, pointer: &str) -> bool {
    resolve_schema_node(schema, pointer).is_some()
}

fn resolve_schema_node(schema: &Value, pointer: &str) -> Option<Value> {
    if !pointer.starts_with('/') {
        return None;
    }
    let segments: Vec<String> = pointer
        .split('/')
        .skip(1)
        .map(|segment| segment.replace("~1", "/").replace("~0", "~"))
        .collect();
    let mut node = schema.clone();
    for segment in segments {
        node = node
            .as_object()
            .and_then(|object| object.get("properties"))
            .and_then(Value::as_object)
            .and_then(|properties| properties.get(&segment))
            .cloned()?;
    }
    Some(node)
}

fn resolve_schema_default(schema: &Value, pointer: &str) -> Option<Value> {
    resolve_schema_node(schema, pointer)?
        .get("default")
        .cloned()
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn mongodb_type() -> ApplicationType {
        serde_json::from_value(json!({
            "id": "org.example.mongodb/database",
            "display_name": "MongoDB",
            "config_schema_version": 1,
            "config_schema": {
                "type": "object",
                "additionalProperties": false,
                "required": ["host", "port", "database"],
                "properties": {
                    "host": {"type": "string", "minLength": 1},
                    "port": {"type": "integer", "minimum": 1, "maximum": 65535, "default": 27017},
                    "database": {"type": "string", "minLength": 1},
                    "auth_database": {"type": "string", "default": "admin"},
                    "tls": {"type": "boolean", "default": true}
                }
            },
            "credential_slots": [{"alias": "database", "accepted_kinds": ["password"], "required": true}],
            "network_slots": [{"alias": "primary", "transport": "tcp", "host_pointer": "/host", "port_pointer": "/port"}],
            "connection_check": {"action": "mongodb.check", "timeout_ms": 10000},
            "operations": [{"id": "mongodb.exec", "action": "mongodb.exec", "contract_version": 1}],
            "ui": {"icon": "database", "field_order": ["host", "port", "database"]}
        }))
        .unwrap()
    }

    fn application(application_type: &ApplicationType) -> Application {
        Application {
            id: ConnectorId::new(),
            workspace_id: WorkspaceId::new(),
            name: "analytics".into(),

            type_id: application_type.id.clone(),

            config_schema_version: 1,
            config: json!({"host": "db.internal", "port": 27017, "database": "analytics"}),
            credential_bindings: BTreeMap::from([("database".into(), "cred_123".into())]),
            network_bindings: BTreeMap::from([(
                "primary".into(),
                NetworkBinding {
                    transport: NetworkTransport::Tcp,
                    host: "db.internal".into(),
                    port: 27017,
                },
            )]),
            operations: vec!["mongodb.exec".into()],
            policy: ApplicationPolicy::default(),
            config_version: 1,
            connection_state: ApplicationConnectionState::Draft,
            legacy_kind: None,
            owner_user_id: None,
            created_by: None,
            created_at: OffsetDateTime::now_utc(),
            updated_at: OffsetDateTime::now_utc(),
        }
    }

    #[test]
    fn legacy_policy_still_deserializes() {
        let policy: ApplicationPolicy =
            serde_json::from_str(r#"{"enabled":true,"max_duration_seconds":10}"#).unwrap();
        assert!(policy.enabled);
        assert_eq!(policy.max_duration_seconds, 10);
        assert!(policy.validate().is_ok());
    }

    #[test]
    fn accepts_a_fictional_application_type() {
        let declared = mongodb_type();
        declared.validate().unwrap();
        assert_eq!(declared.operation_ids(), vec!["mongodb.exec"]);
        assert_eq!(
            declared
                .network_endpoints(&json!({"host": "10.0.0.2", "port": 27017}))
                .unwrap()["primary"]
                .authority(),
            "10.0.0.2:27017"
        );
    }

    #[test]
    fn rejects_remote_refs_and_unknown_keywords() {
        let mut declared = mongodb_type();
        declared.config_schema = json!({
            "type": "object",
            "additionalProperties": false,
            "properties": {"host": {"$ref": "https://evil.example/schema.json"}}
        });
        let error = declared.validate().unwrap_err();
        assert!(error.message.contains("not supported"), "{}", error.message);

        let mut declared = mongodb_type();
        declared.config_schema["properties"]["host"]["oneOf"] = json!([{"type": "string"}]);
        assert!(declared.validate().is_err());
    }

    #[test]
    fn rejects_deep_schemas_and_invalid_pointers() {
        let mut schema = json!({"type": "string"});
        for _ in 0..APPLICATION_SCHEMA_MAX_DEPTH {
            schema = json!({
                "type": "object",
                "additionalProperties": false,
                "properties": {"nested": schema}
            });
        }
        let mut declared = mongodb_type();
        declared.config_schema = schema;
        assert!(declared.validate().is_err());

        let mut declared = mongodb_type();
        declared.network_slots[0].host_pointer = "/missing/value".into();
        assert!(declared.validate().is_err());
    }

    #[test]
    fn requires_unique_operations_and_valid_action_references() {
        let mut declared = mongodb_type();
        declared.operations.push(declared.operations[0].clone());
        assert!(declared.validate().is_err());

        let mut declared = mongodb_type();
        declared.operations[0].action = "not-namespaced".into();
        assert!(declared.validate().is_err());

        let mut declared = mongodb_type();
        declared.connection_check = Some(ApplicationConnectionCheck {
            action: "mongodb.exec".into(),
            timeout_ms: 1000,
        });
        assert!(declared.validate().is_err());
    }

    #[test]
    fn rejects_unknown_icons() {
        let mut declared = mongodb_type();
        declared.ui.icon = Some("<svg onload=alert(1)>".into());
        assert!(declared.validate().is_err());
    }

    #[test]
    fn validates_configuration_and_bindings() {
        let declared = mongodb_type();
        declared.validate().unwrap();
        let app = application(&declared);
        let kinds = BTreeMap::from([("database".to_string(), CredentialKind::Password)]);
        app.validate_against_type(&declared, &kinds, true).unwrap();

        let mut missing = app.clone();
        missing.credential_bindings.clear();
        assert!(
            missing
                .validate_against_type(&declared, &kinds, true)
                .is_err()
        );
        assert!(
            missing
                .validate_against_type(&declared, &BTreeMap::new(), false)
                .is_ok()
        );

        let mut wrong_kind = app.clone();
        let token = BTreeMap::from([("database".to_string(), CredentialKind::Token)]);
        assert!(
            wrong_kind
                .validate_against_type(&declared, &token, true)
                .is_err()
        );

        // Credential values are never echoed in the error.
        wrong_kind.config =
            json!({"host": "db", "port": 27017, "database": "analytics", "tls": "yes"});
        let error = wrong_kind
            .validate_against_type(&declared, &kinds, true)
            .unwrap_err();
        assert!(error.message.contains("$.tls"));
        assert!(!error.message.contains("yes"));
    }

    #[test]
    fn network_binding_must_match_configuration() {
        let declared = mongodb_type();
        let mut app = application(&declared);
        let kinds = BTreeMap::from([("database".to_string(), CredentialKind::Password)]);
        app.network_bindings.get_mut("primary").unwrap().port = 27018;
        assert!(app.validate_against_type(&declared, &kinds, true).is_err());
    }

    #[test]
    fn connection_state_requires_matching_version() {
        let state = ApplicationConnectionState::Connected {
            checked_config_version: 3,
            checked_at: OffsetDateTime::now_utc(),
            latency_ms: None,
            message: None,
        };
        assert!(state.permits_execution(3));
        assert!(!state.permits_execution(4));
        assert!(!ApplicationConnectionState::Draft.permits_execution(1));
    }

    #[test]
    fn only_native_ssh_and_http_can_opt_into_longer_execution_limits() {
        let mut policy = ApplicationPolicy {
            enabled: true,
            max_duration_seconds: 600,
        };
        assert!(policy.validate_for_type("ssh-tunnel").is_ok());
        assert!(policy.validate_for_type("http-tunnel").is_ok());
        assert!(policy.validate_for_type("ssh").is_err());
        assert!(policy.validate_for_type("mysql-tcp").is_err());
        policy.max_duration_seconds = 601;
        assert!(policy.validate_for_type("http-tunnel").is_err());
        assert!(policy.validate_for_type("ssh-tunnel").is_ok());
        policy.max_duration_seconds = 28_801;
        assert!(policy.validate_for_type("ssh-tunnel").is_err());
    }

    #[test]
    fn access_key_slot_only_permitted_on_http_tunnel_primary_and_optional_network_slots_resolve() {
        let mut non_http = mongodb_type();
        non_http.credential_slots[0]
            .accepted_kinds
            .push(CredentialKind::AccessKey);
        assert!(non_http.validate().is_err());

        let mut http_type = mongodb_type();
        http_type.id = "http-tunnel".into();
        http_type.config_schema["properties"]["token_exchange"] = json!({
            "type": "object",
            "additionalProperties": false,
            "properties": {
                "host": {"type": "string"},
                "port": {"type": "integer", "minimum": 1, "maximum": 65535, "default": 443}
            }
        });
        http_type.credential_slots = vec![
            ApplicationCredentialSlot {
                alias: "primary".into(),
                accepted_kinds: vec![
                    CredentialKind::Password,
                    CredentialKind::Token,
                    CredentialKind::AccessKey,
                ],
                required: false,
                display_name: None,
                description: None,
            },
            ApplicationCredentialSlot {
                alias: "tls_client".into(),
                accepted_kinds: vec![CredentialKind::Certificate],
                required: false,
                display_name: None,
                description: None,
            },
        ];
        http_type.network_slots.push(ApplicationNetworkSlot {
            alias: "token_endpoint".into(),
            transport: NetworkTransport::Tcp,
            host_pointer: "/token_exchange/host".into(),
            port_pointer: "/token_exchange/port".into(),
            required: false,
        });
        http_type.validate().unwrap();

        let without_token_host = http_type
            .network_endpoints(&json!({"host": "api.example.test", "port": 443, "database": "d"}))
            .unwrap();
        assert_eq!(without_token_host.len(), 1);
        assert!(without_token_host.contains_key("primary"));

        let with_token_host = http_type
            .network_endpoints(&json!({
                "host": "api.example.test",
                "port": 443,
                "database": "d",
                "token_exchange": {"host": "sso.example.test"}
            }))
            .unwrap();
        assert_eq!(with_token_host.len(), 2);
        assert_eq!(
            with_token_host["token_endpoint"].authority(),
            "sso.example.test:443"
        );

        http_type.credential_slots[1]
            .accepted_kinds
            .push(CredentialKind::AccessKey);
        assert!(http_type.validate().is_err());
    }

    #[test]
    fn failed_connection_state_accepts_legacy_json_and_uses_safe_diagnostics() {
        let checked_at = OffsetDateTime::UNIX_EPOCH;
        let legacy = serde_json::json!({
            "state": "failed",
            "checked_config_version": 3,
            "checked_at": checked_at,
            "message": "SSH connection check failed",
        });
        let decoded: ApplicationConnectionState = serde_json::from_value(legacy.clone()).unwrap();
        assert!(matches!(
            decoded,
            ApplicationConnectionState::Failed {
                connection: None,
                ..
            }
        ));
        assert_eq!(serde_json::to_value(decoded).unwrap(), legacy);

        let state = ApplicationConnectionState::Failed {
            checked_config_version: 3,
            checked_at,
            message: "SSH connection check failed".into(),
            connection: Some(crate::ConnectionFailure {
                stage: crate::ConnectionStage::HostKey,
                jump: Some(2),
            }),
        };
        let encoded = serde_json::to_value(&state).unwrap();
        assert_eq!(
            encoded["connection"],
            serde_json::json!({"stage":"host_key","jump":2})
        );
        assert_eq!(
            serde_json::from_value::<ApplicationConnectionState>(encoded).unwrap(),
            state
        );
    }

    #[test]
    fn application_summary_is_secret_free() {
        let declared = mongodb_type();
        let app = application(&declared);
        let summary = ApplicationSummary::from_application(&app);
        let encoded = serde_json::to_string(&summary).unwrap();
        assert!(!encoded.contains("cred_123"));
        assert!(!encoded.contains("db.internal"));
        assert_eq!(summary.config_version, Some(1));
    }

    #[test]
    fn type_ids_enforce_publisher_scope() {
        assert!(validate_application_type_id("org.example.mongodb/database").is_ok());
        assert!(validate_application_type_id("ssh").is_ok());
        assert!(validate_application_type_id("MongoDB").is_err());
        assert!(validate_application_type_id("example/database").is_err());
        assert!(validate_application_type_id("org.example/db/extra").is_err());
    }

    #[test]
    fn schema_defaults_are_validated() {
        let mut declared = mongodb_type();
        declared.config_schema["properties"]["port"]["default"] = json!(70000);
        assert!(declared.validate().is_err());
    }

    #[test]
    fn pointer_resolution_handles_escapes() {
        let document = json!({"a/b": {"~c": 42}});
        assert_eq!(
            resolve_json_pointer(&document, "/a~1b/~0c").and_then(Value::as_i64),
            Some(42)
        );
        assert!(resolve_json_pointer(&document, "/missing").is_none());
        assert!(validate_json_pointer("not-a-pointer").is_err());

        let schema = json!({
            "type": "object",
            "additionalProperties": false,
            "properties": {"nested": {
                "type": "object",
                "additionalProperties": false,
                "properties": {"port": {"type": "integer"}}
            }}
        });
        assert!(schema_pointer_exists(&schema, "/nested/port"));
        assert!(!schema_pointer_exists(&schema, "/nested/other"));
    }

    #[test]
    fn group_names_trim_whitespace_and_reject_slashes() {
        assert_eq!(
            validate_application_group_name("  生产环境  ").unwrap(),
            "生产环境"
        );
        assert!(validate_application_group_name("   ").is_err());
        assert!(validate_application_group_name("Prod/Orders").is_err());
        assert!(validate_application_group_name("/root").is_err());
        assert!(validate_application_group_name("trailing/").is_err());
    }

    #[test]
    fn group_paths_validate_multi_level_segments_and_depth_cap() {
        assert_eq!(
            validate_application_group_path(" 生产环境 / 订单域 / 核心节点 ").unwrap(),
            vec!["生产环境", "订单域", "核心节点"]
        );
        assert!(validate_application_group_path("   ").is_err());
        assert!(validate_application_group_path("/root").is_err());
        assert!(validate_application_group_path("Prod//Orders").is_err());
        assert!(validate_application_group_path("a/b/c/d/e/f/g/h").is_ok());
        assert!(validate_application_group_path("a/b/c/d/e/f/g/h/i").is_err());
    }
}
