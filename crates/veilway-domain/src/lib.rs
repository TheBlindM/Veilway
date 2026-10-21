//! Veilway domain: pure types, errors and contracts.
//!
//! This crate has no dependency on HTTP, databases or secret backends, so
//! the core invariants (deny-by-default, no-secret-in-contracts) stay
//! testable in isolation.

pub mod agent_identity;
pub mod application;
pub mod audit;
pub mod capability;
pub mod connection;
pub mod credential;
pub mod deploy;
pub mod error;
pub mod ids;
pub mod principal;
pub mod proposal;
pub mod proxy_rule;
pub mod session;
pub mod target;
pub mod tool_contract;

pub use agent_identity::{
    AgentJwtClaims, AgentJwtConfirmation, DPOP_FUTURE_SKEW_SECONDS, DPOP_MAX_PROOF_AGE_SECONDS,
    DPOP_NONCE_TTL_SECONDS, DPOP_REPLAY_RETENTION_SECONDS, DeviceRuntimeRequest,
    DpopCapacityLimits, DpopNonceChallenge, DpopOutcome, DpopProofReceipt, DpopPurgeResult,
    DpopReplayPolicy, JwtIssuerPolicy, JwtSessionGrant, JwtSessionIssueRequest, validate_dpop_jkt,
};
pub use application::{ApplicationPolicy, ApplicationSummary, SshApplicationPolicy};
pub use audit::{AuditContext, AuditEvent, AuditResource, AuditSink, AuditStatus};
pub use capability::{Capability, Decision, ExecutionDenied, tool_pattern_matches};
pub use connection::{
    ConnectionProxy, ConnectionRoute, NetworkEndpoint, ParsedProxy, ProxyProtocol,
    SshAuthentication, SshJumpHost, validate_credential_reference, validate_host_key_pin,
    validate_ssh_user,
};
pub use credential::{
    Credential, CredentialData, CredentialKind, CredentialSummary, validate_credential_name,
};
pub use deploy::{AcrCredential, SshTarget, validate_image_ref};
pub use error::{DomainError, ErrorCode};
pub use ids::{
    AgentId, CapabilityId, ClientKeyId, ConnectorId, CredentialId, InvocationId, ProposalId,
    SessionId, ToolContractId, UserId, WorkspaceId,
};
pub use principal::Principal;
pub use proposal::{ConnectionProposalStatus, SshConnectionChange, SshConnectionProposal};
pub use proxy_rule::{InjectionMode, ProxyRule};
pub use session::{
    AgentSession, ClientKey, ClientKeySessionPolicy, SessionIssueRequest, SessionIssuerPolicy,
    SessionRequirement, SessionScope, SessionStatus, ValidatedSession, hash_token,
    validate_session_audience, validate_session_scopes,
};
pub use target::{
    MysqlConnection, MysqlOrderBy, MysqlOrderDirection, MysqlReadQuery, MysqlTarget,
    RedisConnection, RedisTarget, validate_cache_key,
};
pub use tool_contract::{
    ContractStatus, Idempotency, ImplementationProvenance, Risk, SideEffect, ToolContract,
};

/// A named workspace: the isolation scope for resources, policy and audit.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct Workspace {
    pub id: WorkspaceId,
    pub slug: String,
    pub display_name: String,
    pub created_at: time::OffsetDateTime,
}

/// A registered agent identity within a workspace.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct Agent {
    pub id: AgentId,
    pub workspace_id: WorkspaceId,
    pub name: String,
    pub created_at: time::OffsetDateTime,
}

pub mod device_enrollment;
pub use device_enrollment::*;

pub mod workspace_member;
pub use workspace_member::*;
