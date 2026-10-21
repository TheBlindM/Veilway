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
#[derive(Debug, Clone, thiserror::Error)]
#[error("{code}: {message}")]
pub struct DomainError {
    pub code: ErrorCode,
    pub message: String,
}

impl DomainError {
    pub fn new(code: ErrorCode, message: impl Into<String>) -> Self {
        Self {
            code,
            message: message.into(),
        }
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
}
