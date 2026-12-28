//! Audit events: the minimal traceable facts of one decision/execution.
//!
//! Never contains secrets, full Authorization headers, cookies or raw
//! upstream bodies — only hashes, sizes, statuses and identifiers. Optional
//! redacted execution content has a separate retention and authorization boundary.
//! (docs/03-architecture-design.md §4.6).

use crate::error::{DomainError, ErrorCode};
use crate::ids::{AgentId, CapabilityId, InvocationId, SessionId, WorkspaceId};
use crate::tool_contract::ImplementationProvenance;
use serde::{Deserialize, Serialize};
use time::OffsetDateTime;

/// Outcome of one invocation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum AuditStatus {
    Success,
    Denied,
    Error,
}

impl AuditStatus {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Success => "success",
            Self::Denied => "denied",
            Self::Error => "error",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuditResource {
    pub application_id: crate::ConnectorId,
    pub operation: String,
}
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuditContext {
    pub user_id: Option<crate::UserId>,
    pub user_name: Option<String>,
    pub device_name: Option<String>,
    pub runtime_session_id: Option<String>,
    pub client_type: Option<String>,
    pub application_id: Option<crate::ConnectorId>,
    pub application_name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub application_type: Option<String>,
    pub operation: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub connection: Option<ConnectionAuditContext>,
}
/// Identity and outcome of one native connection, without protocol content.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ConnectionAuditContext {
    pub id: uuid::Uuid,
    pub config_version: u64,
    #[serde(default)]
    pub credential_versions: std::collections::BTreeMap<String, String>,
    pub source: crate::ConnectionSource,
    pub resource_owner_user_id: crate::UserId,
    pub close_reason: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub budget_scope: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub established: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub http_request: Option<HttpRequestAudit>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub jumpserver_asset: Option<JumpAssetAudit>,
}

/// The exact target of a multi-asset login, independent of future catalog edits.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct JumpAssetAudit {
    pub id: uuid::Uuid,
    pub asset_id: uuid::Uuid,
    pub name: String,
    pub account: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HttpRequestAudit {
    pub route_id: String,
    pub authentication: String,
    pub status: Option<u16>,
    pub outcome: String,
}

/// One immutable audit record.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuditEvent {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub context: Option<AuditContext>,
    pub id: InvocationId,
    pub workspace_id: WorkspaceId,
    pub agent_id: AgentId,
    pub session_id: SessionId,
    pub run_id: Option<String>,
    /// MCP request id supplied by the client, for correlation.
    pub mcp_request_id: Option<String>,
    pub tool_name: String,
    pub contract_version: Option<u32>,
    pub capability_id: Option<CapabilityId>,
    /// SHA-256 of the normalized (schema-validated) input; raw input is not
    /// persisted.
    pub normalized_input_hash: String,
    pub decision_allow: bool,
    pub status: AuditStatus,
    pub error_code: Option<ErrorCode>,
    pub latency_ms: u64,
    pub bytes_in: u64,
    pub bytes_out: u64,
    pub connector_ref: Option<String>,
    /// Exact implementation that handled the call. Kept on denied/error
    /// events whenever contract resolution succeeded.
    pub implementation: Option<ImplementationProvenance>,
    pub occurred_at: OffsetDateTime,
}

/// Append-only audit metadata.
#[async_trait::async_trait]
pub trait AuditSink: Send + Sync {
    async fn snapshot(
        &self,
        _principal: &crate::Principal,
        _resource: Option<&AuditResource>,
    ) -> Result<Option<AuditContext>, DomainError> {
        Ok(None)
    }
    async fn record(&self, event: AuditEvent) -> Result<(), DomainError>;
}

#[async_trait::async_trait]
impl<T: AuditSink + ?Sized> AuditSink for std::sync::Arc<T> {
    async fn snapshot(
        &self,
        principal: &crate::Principal,
        resource: Option<&AuditResource>,
    ) -> Result<Option<AuditContext>, DomainError> {
        (**self).snapshot(principal, resource).await
    }
    async fn record(&self, event: AuditEvent) -> Result<(), DomainError> {
        (**self).record(event).await
    }
}
