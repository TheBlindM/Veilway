//! Veilway domain: pure types, errors and contracts.
//!
//! This crate has no dependency on HTTP, databases or secret backends, so
//! the core invariants (deny-by-default, no-secret-in-contracts) stay
//! testable in isolation.

pub mod access_policy;
pub mod agent_identity;
pub mod application;
pub mod audit;
pub mod capability;
pub mod connection;
pub mod controlled_shell;
pub mod credential;
pub mod denial;
pub mod error;
pub mod ids;
pub use access_policy::{
    AccessPolicy, HttpRoute, HttpRoutePolicy, RedisReadPolicy, SshAccessPolicy,
};
pub mod mysql_access;
pub use mysql_access::{MysqlLimits, MysqlReadPolicy, MysqlTable};
pub mod onboarding;
pub mod principal;
pub mod recording;
pub mod secret_backend;
pub mod session;
mod ssh_profile;
pub mod tool_contract;

pub use agent_identity::{
    AgentJwtClaims, AgentJwtConfirmation, DPOP_FUTURE_SKEW_SECONDS, DPOP_MAX_PROOF_AGE_SECONDS,
    DPOP_NONCE_TTL_SECONDS, DPOP_REPLAY_RETENTION_SECONDS, DeviceRuntimeRequest,
    DpopCapacityLimits, DpopNonceChallenge, DpopOutcome, DpopProofReceipt, DpopPurgeResult,
    DpopReplayPolicy, JwtIssuerPolicy, JwtSessionGrant, JwtSessionIssueRequest, validate_dpop_jkt,
};
pub use application::{
    APPLICATION_ACTION_TIMEOUT_MAX_MS, APPLICATION_CONFIG_MAX_BYTES, APPLICATION_ICONS,
    APPLICATION_MAX_CREDENTIAL_SLOTS, APPLICATION_MAX_NETWORK_SLOTS, APPLICATION_MAX_OPERATIONS,
    APPLICATION_NAME_MAX, APPLICATION_OPERATION_ID_MAX, APPLICATION_SCHEMA_MAX_BYTES,
    APPLICATION_SCHEMA_MAX_DEPTH, APPLICATION_SCHEMA_MAX_PROPERTIES, APPLICATION_TYPE_ID_MAX,
    Application, ApplicationConnectionCheck, ApplicationConnectionState, ApplicationCredentialSlot,
    ApplicationGroup, ApplicationGroupSummary, ApplicationNetworkSlot,
    ApplicationOperationDeclaration, ApplicationPolicy, ApplicationShare, ApplicationSummary,
    ApplicationType, ApplicationUi, AuthorizedConnection, ConnectionSource, NetworkBinding,
    NetworkTransport, SshApplicationPolicy, resolve_json_pointer, schema_pointer_exists,
    validate_application_group_name, validate_application_type_id, validate_config_schema,
    validate_instance, validate_json_pointer, validate_operation_schema,
};
pub use audit::{
    AuditContext, AuditEvent, AuditResource, AuditSink, AuditStatus, ConnectionAuditContext,
    HttpRequestAudit, JumpAssetAudit,
};
pub use capability::{Capability, Decision, ExecutionDenied, tool_pattern_matches};
pub use connection::{
    ConnectionProxy, ConnectionRoute, NetworkEndpoint, ParsedProxy, ProxyProtocol,
    SshAuthentication, SshInteractionPolicy, SshJumpHost, validate_credential_reference,
    validate_host_key_pin, validate_ssh_user,
};
pub use credential::{
    Credential, CredentialData, CredentialKind, CredentialSummary, CredentialUsage,
    CredentialUsageApplication, validate_access_key, validate_credential_name,
};
pub use error::{ConnectionFailure, ConnectionStage, DomainError, ErrorCode};
pub use ids::{
    AgentId, ApplicationGroupId, ApplicationShareId, CapabilityId, ClientKeyId, ConnectorId,
    CredentialId, InvocationId, OnboardingBatchId, SecretBackendId, SessionId, ToolContractId,
    UserId, WorkspaceId,
};
pub use onboarding::*;
pub use principal::Principal;
pub use recording::{
    ActivityAudit, ActivityContent, BackpressureMode, DEFAULT_MAX_SUMMARY_BYTES,
    MAX_MAX_SUMMARY_BYTES, MIN_MAX_SUMMARY_BYTES, RecordingKind, SessionActivityEvent,
    SessionActivityPayload, SessionRecordingSummary, TerminalFrame,
};
pub use secret_backend::{
    SECRET_REFERENCE_SCHEME, SecretBackend, SecretBackendSummary, SecretBackendType, SecretRef,
    VaultAuthConfig, path_allowed, validate_allowed_path_prefix, validate_backend_address,
    validate_secret_backend_name, validate_ssh_ca_segment,
};
pub use session::{
    AgentSession, ClientKey, ClientKeySessionPolicy, SessionIssueRequest, SessionIssuerPolicy,
    SessionRequirement, SessionScope, SessionStatus, ValidatedSession, hash_token,
    validate_session_audience, validate_session_scopes,
};
pub use ssh_profile::{SshProfile, TotpMode};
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
pub mod permission_template;
