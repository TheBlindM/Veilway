//! Streamable HTTP transport adapter for the MCP endpoint.
//!
//! This module deliberately contains no policy or execution logic: it
//! validates the transport, authenticates the session and hands a JSON-RPC
//! message to `McpGateway::handle` (docs/05-mcp-design.md §3.1, §5.2).

use axum::extract::State;
use axum::http::{HeaderValue, StatusCode};
use axum::response::sse::{Event, KeepAlive, Sse};
use axum::response::{IntoResponse, Response};
use axum::{Extension, Json};
use serde_json::Value;
use std::collections::HashMap;
use std::convert::Infallible;
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio_stream::StreamExt;
use tokio_stream::wrappers::{BroadcastStream, IntervalStream};
use veilway_domain::{
    DomainError, ErrorCode, Principal, SessionId, SessionRequirement, SessionScope,
};
use veilway_mcp::JsonRpcRequest;
use veilway_mcp::gateway::ProtocolVersion;
use veilway_mcp::jsonrpc::{INVALID_REQUEST, PARSE_ERROR};

use crate::auth::McpSessionAuth;
use crate::error::{ApiError, request_id_from};
use crate::state::AppState;

/// Request body limit for MCP messages (defense against oversized payloads).
pub const MAX_MCP_BODY_BYTES: usize = 256 * 1024;

pub async fn mcp_endpoint(
    State(state): State<AppState>,
    Extension(sessions): Extension<Arc<McpHttpSessions>>,
    headers: axum::http::HeaderMap,
    auth: McpSessionAuth,
    body: String,
) -> Result<Response, ApiError> {
    let request_id = request_id_from(&headers);
    let requested_protocol = protocol_header(&headers)
        .map_err(|message| transport_error(ErrorCode::ValidationFailed, message, &request_id))?;

    if body.len() > MAX_MCP_BODY_BYTES {
        return Err(ApiError::new(
            veilway_domain::DomainError::new(ErrorCode::ValidationFailed, "request body too large"),
            &request_id,
        ));
    }

    let request: JsonRpcRequest = serde_json::from_str(&body).map_err(|_| {
        ApiError::new(
            veilway_domain::DomainError::new(
                ErrorCode::ValidationFailed,
                "invalid JSON-RPC payload",
            ),
            &request_id,
        )
    })?;

    // Guard: reject a body whose jsonrpc/id we cannot attribute.
    if request.jsonrpc != "2.0" {
        return Ok(mcp_json_error(
            value_or_null(&request.id),
            INVALID_REQUEST,
            "jsonrpc must be \"2.0\"",
        ));
    }

    let initializing = request.method == "initialize";
    if initializing && !request.has_valid_request_id() {
        return Ok(mcp_json_error(
            Value::Null,
            INVALID_REQUEST,
            "initialize requires a valid request id",
        ));
    }
    let session_id = session_header(&headers)
        .map_err(|message| transport_error(ErrorCode::ValidationFailed, message, &request_id))?;
    let protocol = sessions
        .accept(&auth.0, session_id, requested_protocol, Some(&request))
        .map_err(|error| ApiError::new(error, &request_id))?;
    // accept() already verified that any supplied id belongs to this principal.
    // Retain the authorization principal for policy/audit, and scope only the
    // request-id/cancellation namespace to the independent protocol session.
    let protocol_session = session_id.and_then(|id| uuid::Uuid::parse_str(id).ok());
    let mut response = match state
        .gateway
        .handle_with_protocol(&auth.0, request, protocol, protocol_session)
        .await
    {
        // Notification: 202 Accepted with no body, per MCP streamable HTTP.
        None => StatusCode::ACCEPTED.into_response(),
        Some(response) if initializing && response.error.is_none() => {
            let negotiated = response
                .result
                .as_ref()
                .and_then(|value| value["protocolVersion"].as_str())
                .and_then(ProtocolVersion::parse)
                .ok_or_else(|| ApiError::new(DomainError::internal(), &request_id))?;
            let id = sessions
                .create(&auth.0, negotiated, auth.2)
                .map_err(|error| ApiError::new(error, &request_id))?;
            let mut response = (StatusCode::OK, Json(response)).into_response();
            response.headers_mut().insert(
                "mcp-session-id",
                HeaderValue::from_str(&id)
                    .map_err(|_| ApiError::new(DomainError::internal(), &request_id))?,
            );
            response.headers_mut().insert(
                "mcp-protocol-version",
                HeaderValue::from_static(negotiated.as_str()),
            );
            return Ok(response);
        }
        Some(response) => (StatusCode::OK, Json(response)).into_response(),
    };
    response.headers_mut().insert(
        "mcp-protocol-version",
        HeaderValue::from_static(protocol.as_str()),
    );
    Ok(response)
}

/// Long-lived MCP notification stream. Only changes to this session's
/// authorized Direct/Discovery catalog produce `tools/list_changed`. A
/// periodic session check closes revoked/expired streams even when plugins
/// remain idle; the event never contains tools, permissions or credentials.
pub async fn mcp_event_stream(
    State(state): State<AppState>,
    Extension(sessions): Extension<Arc<McpHttpSessions>>,
    headers: axum::http::HeaderMap,
    auth: McpSessionAuth,
) -> Result<Response, ApiError> {
    let request_id = request_id_from(&headers);
    let requested_protocol = protocol_header(&headers)
        .map_err(|message| transport_error(ErrorCode::ValidationFailed, message, &request_id))?;
    let session_id = session_header(&headers)
        .map_err(|message| transport_error(ErrorCode::ValidationFailed, message, &request_id))?;
    let protocol = sessions
        .accept(&auth.0, session_id, requested_protocol, None)
        .map_err(|error| ApiError::new(error, &request_id))?;
    let admitted_claims = auth.1;
    // Subscribe first so changes during the initial catalog read are queued
    // and compared against that read on the first stream poll.
    let workspace_id = auth.0.workspace_id;
    let changes =
        BroadcastStream::new(state.plugins.subscribe_catalog_changes()).filter_map(move |event| {
            match event {
                Ok(change) if change.workspace_id.is_some_and(|id| id != workspace_id) => None,
                // Lagged receivers must recompute to recover the visible catalog.
                _ => Some(()),
            }
        });
    let initial = state
        .gateway
        .visible_catalog_revision(&auth.0)
        .await
        .map_err(|e| ApiError::new(e, &request_id))?;
    let last_seen = Arc::new(tokio::sync::Mutex::new(initial));
    let checks = IntervalStream::new(tokio::time::interval_at(
        tokio::time::Instant::now() + Duration::from_secs(30),
        Duration::from_secs(30),
    ))
    .map(|_| ());
    let session_id = auth.0.session_id;
    let expiry_deadline = auth.2;
    let stream = changes
        .merge(checks)
        .then(move |_| {
            let state = state.clone();
            let admitted_claims = admitted_claims.clone();
            let last_seen = Arc::clone(&last_seen);
            async move {
                let principal = match state
                    .store
                    .revalidate_existing_session(
                        &admitted_claims,
                        &SessionRequirement {
                            expected_audience: state.agent_auth.issuer_policy().audience(),
                            required_scope: SessionScope::McpAccess,
                        },
                    )
                    .await
                {
                    Ok(session) if session.principal.session_id == session_id => session.principal,
                    _ => return None, // Expired or revoked: close the SSE connection.
                };
                if state
                    .check_device_approver(principal.agent_id)
                    .await
                    .is_err()
                {
                    return None;
                }
                let Ok(revision) = state.gateway.visible_catalog_revision(&principal).await else {
                    return Some(None); // Retry on the next event or interval.
                };
                let mut last_seen = last_seen.lock().await;
                if *last_seen == revision {
                    return Some(None);
                }
                *last_seen = revision;
                Some(Some(Ok::<_, Infallible>(
                    Event::default().event("message").data(
                        serde_json::json!({
                            "jsonrpc": "2.0",
                            "method": "notifications/tools/list_changed",
                            "params": {}
                        })
                        .to_string(),
                    ),
                )))
            }
        })
        .take_while(|event| event.is_some())
        .filter_map(|event| event.flatten());
    // This deadline also closes an idle stream at expiry; the periodic and
    // event-triggered checks above cover revocation and stored authorization.
    let stream =
        futures_util::StreamExt::take_until(stream, tokio::time::sleep_until(expiry_deadline));
    let mut response = Sse::new(stream)
        .keep_alive(KeepAlive::default())
        .into_response();
    response.headers_mut().insert(
        "mcp-protocol-version",
        HeaderValue::from_static(protocol.as_str()),
    );
    Ok(response)
}

/// Explicit parse-failure response for bodies that are not JSON at all.
pub fn parse_error_response() -> Response {
    mcp_json_error(Value::Null, PARSE_ERROR, "parse error")
}

fn mcp_json_error(id: Value, code: i64, message: &str) -> Response {
    let body = serde_json::json!({
        "jsonrpc": "2.0",
        "id": id,
        "error": { "code": code, "message": message }
    });
    (StatusCode::BAD_REQUEST, Json(body)).into_response()
}

fn value_or_null(id: &Option<Value>) -> Value {
    id.clone().unwrap_or(Value::Null)
}

fn protocol_header(
    headers: &axum::http::HeaderMap,
) -> Result<Option<ProtocolVersion>, &'static str> {
    let mut values = headers.get_all("mcp-protocol-version").iter();
    let Some(value) = values.next() else {
        return Ok(None);
    };
    if values.next().is_some() {
        return Err("invalid MCP protocol version header");
    }
    value
        .to_str()
        .ok()
        .and_then(ProtocolVersion::parse)
        .map(Some)
        .ok_or("invalid or unsupported MCP protocol version header")
}

fn transport_error(code: ErrorCode, message: &'static str, request_id: &str) -> ApiError {
    ApiError::new(veilway_domain::DomainError::new(code, message), request_id)
}

fn session_header(headers: &axum::http::HeaderMap) -> Result<Option<&str>, &'static str> {
    let mut values = headers.get_all("mcp-session-id").iter();
    let Some(value) = values.next() else {
        return Ok(None);
    };
    let id = value
        .to_str()
        .map_err(|_| "invalid MCP session id header")?;
    if values.next().is_some()
        || id.is_empty()
        || id.len() > 128
        || !id.bytes().all(|byte| (0x21..=0x7e).contains(&byte))
    {
        return Err("invalid MCP session id header");
    }
    Ok(Some(id))
}

struct NegotiatedSession {
    authorization_session: SessionId,
    protocol: ProtocolVersion,
    expires_at: tokio::time::Instant,
    initialized: bool,
}

/// Transport sessions are deliberately independent of authorization sessions:
/// two MCP clients may share an authorization session while negotiating different versions.
/// The router owns this bounded, ephemeral state; restart requires initialize.
#[derive(Default)]
pub struct McpHttpSessions {
    sessions: Mutex<HashMap<String, NegotiatedSession>>,
}

impl McpHttpSessions {
    fn create(
        &self,
        principal: &Principal,
        protocol: ProtocolVersion,
        expiry_deadline: tokio::time::Instant,
    ) -> Result<String, DomainError> {
        let now = tokio::time::Instant::now();
        if expiry_deadline <= now {
            return Err(DomainError::new(
                ErrorCode::SessionExpired,
                "session expired",
            ));
        }
        let mut sessions = self.sessions.lock().map_err(|_| DomainError::internal())?;
        sessions.retain(|_, session| session.expires_at > now);
        if sessions.len() >= 2048
            || sessions
                .values()
                .filter(|session| session.authorization_session == principal.session_id)
                .count()
                >= 32
        {
            return Err(DomainError::new(
                ErrorCode::RateLimited,
                "MCP session limit reached",
            ));
        }
        let id = uuid::Uuid::new_v4().to_string();
        sessions.insert(
            id.clone(),
            NegotiatedSession {
                authorization_session: principal.session_id,
                protocol,
                expires_at: expiry_deadline,
                initialized: false,
            },
        );
        Ok(id)
    }

    fn accept(
        &self,
        principal: &Principal,
        id: Option<&str>,
        requested_protocol: Option<ProtocolVersion>,
        request: Option<&JsonRpcRequest>,
    ) -> Result<ProtocolVersion, DomainError> {
        let Some(id) = id else {
            // Compatibility path for existing stateless clients. No claimed
            // negotiation exists; versionless requests follow the spec default.
            return Ok(requested_protocol.unwrap_or(ProtocolVersion::V2025_03_26));
        };
        let now = tokio::time::Instant::now();
        let mut sessions = self.sessions.lock().map_err(|_| DomainError::internal())?;
        sessions.retain(|_, session| session.expires_at > now);
        let session = sessions
            .get_mut(id)
            .filter(|session| session.authorization_session == principal.session_id)
            .ok_or_else(|| {
                DomainError::new(ErrorCode::ResourceNotFound, "MCP session not found")
            })?;
        if requested_protocol.is_some_and(|version| version != session.protocol) {
            return Err(DomainError::new(
                ErrorCode::ValidationFailed,
                "MCP protocol version does not match the negotiated session",
            ));
        }
        match request.map(|request| request.method.as_str()) {
            Some("initialize") => {
                return Err(DomainError::new(
                    ErrorCode::ValidationFailed,
                    "MCP session is already initialized",
                ));
            }
            Some("notifications/initialized") => {
                let request = request.expect("request method was present");
                if !request.is_notification()
                    || !(request.params.is_null() || request.params.is_object())
                {
                    return Err(DomainError::new(
                        ErrorCode::ValidationFailed,
                        "invalid initialized notification",
                    ));
                }
                session.initialized = true;
            }
            Some("ping") => {}
            _ if !session.initialized => {
                return Err(DomainError::new(
                    ErrorCode::ValidationFailed,
                    "MCP initialized notification required",
                ));
            }
            _ => {}
        }
        Ok(session.protocol)
    }
}
