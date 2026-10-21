//! Tool Contracts: the stable, agent-visible description of a fixed business
//! action (see docs/05-mcp-design.md §4.1).

use crate::ids::ToolContractId;
use serde::{Deserialize, Serialize};
use time::OffsetDateTime;

/// Risk classification of a tool.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Risk {
    Read,
    Write,
    Destructive,
}

impl std::fmt::Display for Risk {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::Read => "read",
            Self::Write => "write",
            Self::Destructive => "destructive",
        })
    }
}

/// Whether invoking the tool changes upstream state.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SideEffect {
    None,
    External,
}

/// Idempotency semantics of a tool.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Idempotency {
    NaturallyIdempotent,
    IdempotencyKeyRequired,
    NotIdempotent,
}

/// Immutable identity of the implementation behind a contract. This is
/// control-plane/audit metadata and is never accepted from Agent input.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ImplementationProvenance {
    /// Stable implementation kind, currently `plugin`.
    pub kind: String,
    /// Publisher-scoped implementation id, e.g. `com.veilway.github`.
    pub id: String,
    pub version: String,
    /// Immutable artifact digest when the implementation is packaged.
    pub artifact_digest: Option<String>,
    /// Trust-root key that admitted the artifact, when applicable.
    pub signer_key_id: Option<String>,
}

/// Lifecycle status: draft → active → deprecated → retired.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ContractStatus {
    Draft,
    Active,
    Deprecated,
    Retired,
}

impl ContractStatus {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Draft => "draft",
            Self::Active => "active",
            Self::Deprecated => "deprecated",
            Self::Retired => "retired",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "draft" => Some(Self::Draft),
            "active" => Some(Self::Active),
            "deprecated" => Some(Self::Deprecated),
            "retired" => Some(Self::Retired),
            _ => None,
        }
    }
}

/// The registered contract for one fixed business action.
///
/// Contains no secrets and no agent-overridable connector configuration:
/// `connector_ref` and `output_profile` are resolved server-side only.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ToolContract {
    pub id: ToolContractId,
    /// `<domain>.<object>.<verb>`, e.g. `customer.summary.read`.
    pub name: String,
    /// Capability pack this contract belongs to.
    pub pack: String,
    pub contract_version: u32,
    pub title: String,
    pub description: String,
    pub input_schema: serde_json::Value,
    pub output_schema: serde_json::Value,
    pub risk: Risk,
    pub side_effect: SideEffect,
    pub idempotency: Idempotency,
    pub timeout_ms: u32,
    pub max_output_bytes: u32,
    /// Name of the input field the resource constraint binds to, if any.
    pub resource_binding: Option<String>,
    /// Server-side connector reference; never accepted as tool input.
    pub connector_ref: String,
    /// Output redaction profile; resolved server-side.
    pub output_profile: Option<String>,
    #[serde(default)]
    pub implementation: Option<ImplementationProvenance>,
    pub status: ContractStatus,
    pub published_at: OffsetDateTime,
}
