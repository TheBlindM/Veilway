//! Uniform error envelope for the admin/control API.
//!
//! Shape: `{ "error": { "code": "CAPABILITY_DENIED", "message": "...",
//! "request_id": "...", "retryable": false } }` — never stack traces,
//! internal URLs or secrets.

use axum::Json;
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use serde::Serialize;
use veilway_domain::{DomainError, ErrorCode};

#[derive(Debug, Serialize)]
pub struct ErrorEnvelope {
    pub error: ErrorBody,
}

#[derive(Debug, Serialize)]
pub struct ErrorBody {
    pub code: &'static str,
    pub message: String,
    pub request_id: String,
    pub retryable: bool,
    /// Optional safe structured hints (for example the applications that still
    /// reference a credential). Never contains secrets or unreadable resources.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub details: Option<Box<serde_json::Value>>,
}

/// An API error: a safe `DomainError` plus the request id for correlation.
pub struct ApiError {
    pub domain: DomainError,
    pub request_id: String,
    pub details: Option<Box<serde_json::Value>>,
}

impl ApiError {
    pub fn new(domain: DomainError, request_id: impl Into<String>) -> Self {
        let details = domain
            .connection
            .as_ref()
            .map(|failure| Box::new(serde_json::json!({ "connection": failure })));
        Self {
            domain,
            request_id: request_id.into(),
            details,
        }
    }

    /// Attach safe, permission-filtered context to an error response.
    pub fn with_details(mut self, details: serde_json::Value) -> Self {
        self.details = Some(Box::new(details));
        self
    }
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        let status = status_for(self.domain.code);
        (
            status,
            Json(ErrorEnvelope {
                error: ErrorBody {
                    code: self.domain.code.as_str(),
                    message: self.domain.message.clone(),
                    request_id: self.request_id,
                    retryable: self.domain.code.retryable(),
                    details: self.details,
                },
            }),
        )
            .into_response()
    }
}

pub fn status_for(code: ErrorCode) -> StatusCode {
    match code {
        ErrorCode::AuthRequired | ErrorCode::TwoFactorRequired => StatusCode::UNAUTHORIZED,
        ErrorCode::SessionExpired
        | ErrorCode::SessionRevoked
        | ErrorCode::InstallationRevoked
        | ErrorCode::InstallationExpired => StatusCode::UNAUTHORIZED,
        ErrorCode::CapabilityDenied => StatusCode::FORBIDDEN,
        ErrorCode::ResourceNotFound => StatusCode::NOT_FOUND,
        ErrorCode::ValidationFailed => StatusCode::BAD_REQUEST,
        ErrorCode::ApprovalRequired => StatusCode::CONFLICT,
        ErrorCode::InvocationCancelled => StatusCode::CONFLICT,
        ErrorCode::Conflict => StatusCode::CONFLICT,
        ErrorCode::RateLimited => StatusCode::TOO_MANY_REQUESTS,
        ErrorCode::UpstreamUnavailable => StatusCode::BAD_GATEWAY,
        ErrorCode::RetryLater => StatusCode::SERVICE_UNAVAILABLE,
        ErrorCode::Internal => StatusCode::INTERNAL_SERVER_ERROR,
        ErrorCode::CredentialDisabled | ErrorCode::CredentialInUse => StatusCode::CONFLICT,
        ErrorCode::WorkspaceMismatch => StatusCode::BAD_REQUEST,
    }
}

/// Extract a stable request id: prefer the incoming `x-request-id` header,
/// otherwise generate one.
pub fn request_id_from(headers: &axum::http::HeaderMap) -> String {
    headers
        .get("x-request-id")
        .and_then(|v| v.to_str().ok())
        .map(|s| s.chars().take(64).collect())
        .filter(|s: &String| !s.is_empty())
        .unwrap_or_else(|| uuid::Uuid::now_v7().to_string())
}
