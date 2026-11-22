//! Stable Veilway error codes and the shared domain error type.
//!
//! Error payloads returned to agents only ever contain a safe code, a
//! human-readable message, a request id and retry hints — never upstream
//! urls, headers, stack traces or secrets (see docs/05-mcp-design.md §2.5).

use serde::{Deserialize, Serialize};

/// Stable, agent-visible error codes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum ErrorCode {
    AuthRequired,
    SessionExpired,
    SessionRevoked,
    InstallationRevoked,
    InstallationExpired,
    CapabilityDenied,
    ResourceNotFound,
    ValidationFailed,
    UpstreamUnavailable,
    InvocationCancelled,
    ApprovalRequired,
    RateLimited,
    RetryLater,
    Internal,
    Conflict,
    /// A credential exists in the expected workspace but is administratively
    /// disabled, so a new authentication must not use it.
    CredentialDisabled,
    /// Deleting or moving a credential was refused because live references
    /// still depend on it.
    CredentialInUse,
    /// A resource belongs to a different workspace than the operation scope.
    WorkspaceMismatch,
    /// A password was accepted but the account requires a second factor before
    /// a session may be issued. The client must retry with a one-time code.
    TwoFactorRequired,
}

impl ErrorCode {
    /// Stable wire string, e.g. `"CAPABILITY_DENIED"`.
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::AuthRequired => "AUTH_REQUIRED",
            Self::SessionExpired => "SESSION_EXPIRED",
            Self::SessionRevoked => "SESSION_REVOKED",
            Self::InstallationRevoked => "INSTALLATION_REVOKED",
            Self::InstallationExpired => "INSTALLATION_EXPIRED",
            Self::CapabilityDenied => "CAPABILITY_DENIED",
            Self::ResourceNotFound => "RESOURCE_NOT_FOUND",
            Self::ValidationFailed => "VALIDATION_FAILED",
            Self::UpstreamUnavailable => "UPSTREAM_UNAVAILABLE",
            Self::InvocationCancelled => "INVOCATION_CANCELLED",
            Self::ApprovalRequired => "APPROVAL_REQUIRED",
            Self::RateLimited => "RATE_LIMITED",
            Self::RetryLater => "RETRY_LATER",
            Self::Internal => "INTERNAL",
            Self::Conflict => "CONFLICT",
            Self::CredentialDisabled => "CREDENTIAL_DISABLED",
            Self::CredentialInUse => "CREDENTIAL_IN_USE",
            Self::WorkspaceMismatch => "WORKSPACE_MISMATCH",
            Self::TwoFactorRequired => "TWO_FACTOR_REQUIRED",
        }
    }

    /// Whether the caller may retry the same invocation later.
    pub fn retryable(&self) -> bool {
        matches!(
            self,
            Self::UpstreamUnavailable | Self::RateLimited | Self::RetryLater
        )
    }
}

impl std::fmt::Display for ErrorCode {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Domain-level error. The `message` must always be safe to show to agents:
/// no secrets, no internal URLs, no stack traces.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ConnectionStage {
    Resolve,
    Connect,
    Proxy,
    HostKey,
    Handshake,
    Authentication,
    Channel,
    Timeout,
}

/// Safe connection diagnostics. Jump numbers start at one; no endpoints or
/// credential material are exposed in this payload.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConnectionFailure {
    pub stage: ConnectionStage,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub jump: Option<usize>,
}

#[derive(Debug, Clone, thiserror::Error)]
#[error("{code}: {message}")]
pub struct DomainError {
    pub code: ErrorCode,
    pub message: String,
    pub connection: Option<ConnectionFailure>,
}

impl DomainError {
    pub fn new(code: ErrorCode, message: impl Into<String>) -> Self {
        Self {
            code,
            message: message.into(),
            connection: None,
        }
    }

    pub fn at_connection_stage(mut self, stage: ConnectionStage) -> Self {
        if self.connection.is_none() {
            self.connection = Some(ConnectionFailure { stage, jump: None });
        }
        self
    }

    pub fn at_ssh_jump(mut self, number: usize) -> Self {
        if let Some(failure) = &mut self.connection
            && failure.jump.is_none()
            && failure.stage != ConnectionStage::Proxy
        {
            failure.jump = Some(number);
        }
        self
    }

    pub fn auth_required(msg: impl Into<String>) -> Self {
        Self::new(ErrorCode::AuthRequired, msg)
    }

    pub fn session_expired() -> Self {
        Self::new(ErrorCode::SessionExpired, "agent session has expired")
    }

    pub fn session_revoked() -> Self {
        Self::new(ErrorCode::SessionRevoked, "agent session has been revoked")
    }

    pub fn capability_denied(msg: impl Into<String>) -> Self {
        Self::new(ErrorCode::CapabilityDenied, msg)
    }

    pub fn not_found(msg: impl Into<String>) -> Self {
        Self::new(ErrorCode::ResourceNotFound, msg)
    }

    pub fn validation(msg: impl Into<String>) -> Self {
        Self::new(ErrorCode::ValidationFailed, msg)
    }

    pub fn conflict(msg: impl Into<String>) -> Self {
        Self::new(ErrorCode::Conflict, msg)
    }

    pub fn internal() -> Self {
        Self::new(ErrorCode::Internal, "an internal error occurred")
    }

    pub fn credential_disabled() -> Self {
        Self::new(
            ErrorCode::CredentialDisabled,
            "the credential is disabled; enable it or bind an enabled credential",
        )
    }

    pub fn credential_in_use(count: usize) -> Self {
        Self::new(
            ErrorCode::CredentialInUse,
            format!(
                "the credential is still referenced by {count} application or binding; rebind or remove the references first"
            ),
        )
    }

    pub fn workspace_mismatch() -> Self {
        Self::new(
            ErrorCode::WorkspaceMismatch,
            "the resource belongs to a different workspace",
        )
    }
}
