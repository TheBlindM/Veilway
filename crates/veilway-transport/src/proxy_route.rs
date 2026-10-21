//! The agent-facing HTTPS proxy route: `ANY /proxy/{slug}/{*path}`.
//!
//! Flow: session auth → rule lookup → capability check (`proxy.<slug>`) →
//! rule allowlist validation → atomic quota admission → brokered call → secret
//! scrub → audit. The agent can never pick a host or see the injected
//! credential.

use axum::body::Bytes;
use axum::extract::{Path, RawQuery, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use std::time::Instant;
use veilway_domain::{AuditEvent, AuditStatus, DomainError, ErrorCode, InvocationId};
use veilway_policy::{ExecutionContext, Intent};
use veilway_proxy::ProxyRequest;

use crate::auth::ProxySessionAuth;
use crate::error::ApiError;
use crate::state::AppState;

pub async fn proxy_handler(
    State(state): State<AppState>,
    auth: ProxySessionAuth,
    Path((slug, rest)): Path<(String, String)>,
    RawQuery(query): RawQuery,
    method: axum::http::Method,
    headers: HeaderMap,
    body: Bytes,
) -> Result<Response, ApiError> {
    let request_id = crate::error::request_id_from(&headers);
    let started = Instant::now();
    let principal = &auth.0;
    let tool_name = format!("proxy.{slug}");
    let bytes_in = body.len() as u64;
    let rest = rest.trim_start_matches('/');

    // 1. Resolve the rule (workspace-scoped).
    let rule = state
        .store
        .get_proxy_rule(principal.workspace_id, &slug)
        .await
        .map_err(|e| ApiError::new(e, &request_id))?
        .ok_or_else(|| {
            ApiError::new(
                DomainError::not_found(format!("no proxy rule '{slug}'")),
                &request_id,
            )
        })?;

    // 2. Capability check: the session needs a grant for `proxy.<slug>`.
    let path = if rest.is_empty() {
        "/".to_string()
    } else {
        format!("/{rest}")
    };
    let intent = Intent {
        tool_name: tool_name.clone(),
        input: serde_json::json!({ "path": path, "method": method.as_str() }),
    };
    // 3. Collect allowlisted agent headers. An empty rest means the agent
    //    hit `/proxy/{slug}` — treat it as the rule's prefix root.
    let agent_headers: Vec<(String, String)> = headers
        .iter()
        .filter(|(name, _)| name.as_str() != "dpop")
        .filter_map(|(name, value)| {
            value
                .to_str()
                .ok()
                .map(|v| (name.as_str().to_string(), v.to_string()))
        })
        .collect();

    let proxy_req = ProxyRequest {
        method: method.as_str().to_string(),
        path: path.clone(),
        query,
        headers: agent_headers,
        body: body.to_vec(),
    };

    // Validate without network activity before consuming a business invocation.
    if let Err(error) = veilway_proxy::ProxyService::plan(&rule, &proxy_req) {
        record_proxy_audit(
            &state,
            principal,
            &tool_name,
            &path,
            false,
            AuditStatus::Denied,
            Some(error.code),
            started.elapsed().as_millis() as u64,
            bytes_in,
            0,
            None,
            None,
        )
        .await;
        return Err(ApiError::new(error, &request_id));
    }

    // Select and admit under the shared database clock, including approval
    // and the capability's quota. A read-only policy decision cannot spend it.
    let decision = match state
        .authorizer
        .admit_execution(principal, &intent, ExecutionContext::Proxy)
        .await
    {
        Ok(decision) => decision,
        Err(denied) => {
            let status = match denied.error.code {
                ErrorCode::Internal | ErrorCode::UpstreamUnavailable | ErrorCode::RetryLater => {
                    AuditStatus::Error
                }
                _ => AuditStatus::Denied,
            };
            record_proxy_audit(
                &state,
                principal,
                &tool_name,
                &path,
                false,
                status,
                Some(denied.error.code),
                started.elapsed().as_millis() as u64,
                bytes_in,
                0,
                None,
                denied.capability_id,
            )
            .await;
            return Err(ApiError::new(denied.error, &request_id));
        }
    };

    // 4. Execute via the credential broker.
    let outcome = state
        .proxy
        .forward(&state.proxy_credential, &rule, proxy_req)
        .await;

    match outcome {
        Ok(resp) => {
            // 5. Scrub secrets from text bodies before anything leaves;
            // binary payloads pass through untouched (no pattern to match
            // meaningfully, and re-encoding would corrupt them).
            let body = match std::str::from_utf8(&resp.body) {
                Ok(text) => veilway_mcp::sanitizer::scrub_str(text.to_string()).into_bytes(),
                Err(_) => resp.body,
            };
            let bytes_out = body.len() as u64;
            record_proxy_audit(
                &state,
                principal,
                &tool_name,
                &path,
                true,
                AuditStatus::Success,
                None,
                started.elapsed().as_millis() as u64,
                bytes_in,
                bytes_out,
                Some(rule.credential_ref.clone()),
                decision.capability_id,
            )
            .await;

            let mut builder = axum::http::Response::builder()
                .status(StatusCode::from_u16(resp.status).unwrap_or(StatusCode::BAD_GATEWAY));
            if let Some(ct) = resp.content_type {
                builder = builder.header(axum::http::header::CONTENT_TYPE, ct);
            }
            Ok(builder
                .body(axum::body::Body::from(body))
                .unwrap()
                .into_response())
        }
        Err(e) => {
            record_proxy_audit(
                &state,
                principal,
                &tool_name,
                &path,
                true,
                AuditStatus::Error,
                Some(e.code),
                started.elapsed().as_millis() as u64,
                bytes_in,
                0,
                Some(rule.credential_ref.clone()),
                decision.capability_id,
            )
            .await;
            Err(ApiError::new(e, &request_id))
        }
    }
}

#[allow(clippy::too_many_arguments)]
async fn record_proxy_audit(
    state: &AppState,
    principal: &veilway_domain::Principal,
    tool_name: &str,
    path: &str,
    decision_allow: bool,
    status: AuditStatus,
    error_code: Option<ErrorCode>,
    latency_ms: u64,
    bytes_in: u64,
    bytes_out: u64,
    connector_ref: Option<String>,
    capability_id: Option<veilway_domain::CapabilityId>,
) {
    use sha2::{Digest, Sha256};
    let input_hash = format!("{:x}", Sha256::digest(path.as_bytes()));
    let event = AuditEvent {
        context: None,
        id: InvocationId::new(),
        workspace_id: principal.workspace_id,
        agent_id: principal.agent_id,
        session_id: principal.session_id,
        run_id: principal.run_id.clone(),
        mcp_request_id: None,
        tool_name: tool_name.to_string(),
        contract_version: None,
        capability_id,
        normalized_input_hash: input_hash,
        decision_allow,
        status,
        error_code,
        latency_ms,
        bytes_in,
        bytes_out,
        connector_ref,
        implementation: None,
        occurred_at: time::OffsetDateTime::now_utc(),
    };
    if let Err(e) = state.audit.record(event).await {
        tracing::error!(error = %e, "failed to record proxy audit event");
    }
}
