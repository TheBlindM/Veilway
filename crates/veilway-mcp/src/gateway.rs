//! The `McpGateway`: a deep interface hiding initialize, capability
//! negotiation, tools/list, tools/call, validation, authorization, execution,
//! projection and audit (docs/05-mcp-design.md §3.1).

use crate::cancellation::{Invocation, Invocations};
use crate::catalog::{ToolCatalog, catalog_revision};
use crate::executor::ActionExecutor;
use crate::jsonrpc::{
    INVALID_PARAMS, INVALID_REQUEST, JsonRpcRequest, JsonRpcResponse, METHOD_NOT_FOUND,
};
use crate::projector::ResultProjector;
use base64::Engine;
use hmac::{Hmac, Mac};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::sync::Arc;
use std::time::Instant;
use veilway_domain::{
    AuditEvent, AuditSink, AuditStatus, ContractStatus, DomainError, ErrorCode, InvocationId,
    Principal,
};
use veilway_policy::{Authorize, ExecutionContext, ExecutionDenied, Intent};

/// MCP protocol revision this gateway negotiates.
pub const MCP_PROTOCOL_VERSION: &str = "2025-06-18";
pub const SERVER_NAME: &str = "veilway";
pub const SERVER_VERSION: &str = env!("CARGO_PKG_VERSION");

/// Versions supported by the implemented tools surface. Optional client
/// capabilities never grant access or enable unimplemented server features.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ProtocolVersion {
    V2025_03_26,
    V2025_06_18,
}

impl ProtocolVersion {
    pub fn parse(version: &str) -> Option<Self> {
        match version {
            "2025-03-26" => Some(Self::V2025_03_26),
            MCP_PROTOCOL_VERSION => Some(Self::V2025_06_18),
            _ => None,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::V2025_03_26 => "2025-03-26",
            Self::V2025_06_18 => MCP_PROTOCOL_VERSION,
        }
    }
}

fn initialize_version(params: &Value) -> Option<ProtocolVersion> {
    let params = params.as_object()?;
    let requested = params.get("protocolVersion")?.as_str()?;
    let client = params.get("clientInfo")?.as_object()?;
    client.get("name")?.as_str()?;
    client.get("version")?.as_str()?;
    if let Some(title) = client.get("title") {
        title.as_str()?;
    }
    let capabilities = params.get("capabilities")?.as_object()?;
    // Capabilities are extensible. Validate the published optional fields,
    // ignore unknown ones, and advertise only our implemented tools surface.
    for name in ["roots", "sampling", "elicitation", "experimental"] {
        if let Some(value) = capabilities.get(name) {
            value.as_object()?;
        }
    }
    if let Some(value) = capabilities.get("roots").and_then(|v| v.get("listChanged")) {
        value.as_bool()?;
    }
    if let Some(experimental) = capabilities.get("experimental") {
        for value in experimental.as_object()?.values() {
            value.as_object()?;
        }
    }
    if let Some(meta) = params.get("_meta") {
        meta.as_object()?;
    }
    Some(ProtocolVersion::parse(requested).unwrap_or(ProtocolVersion::V2025_06_18))
}

pub struct McpGateway {
    catalog: Arc<dyn ToolCatalog>,
    authorizer: Arc<dyn Authorize>,
    executor: Arc<dyn ActionExecutor>,
    audit: Arc<dyn AuditSink>,
    cursor_secret: [u8; 32],
    invocations: Invocations,
}

#[derive(Clone, Copy)]
struct InvocationContext<'a> {
    principal: &'a Principal,
    protocol_session: Option<uuid::Uuid>,
}

impl McpGateway {
    /// Fingerprint the contracts currently available to this session.
    /// Management changes use this to avoid notifying unrelated workspaces
    /// or agents about changes they cannot see.
    pub async fn visible_catalog_revision(
        &self,
        principal: &Principal,
    ) -> Result<String, DomainError> {
        let direct = self.catalog.visible_tools(principal).await?;
        Ok(catalog_revision(&direct))
    }

    pub fn new(
        catalog: Arc<dyn ToolCatalog>,
        authorizer: Arc<dyn Authorize>,
        executor: Arc<dyn ActionExecutor>,
        audit: Arc<dyn AuditSink>,
    ) -> Self {
        let cursor_secret: [u8; 32] = Sha256::digest(uuid::Uuid::new_v4().as_bytes()).into();
        Self {
            catalog,
            authorizer,
            executor,
            audit,
            cursor_secret,
            invocations: Invocations::default(),
        }
    }

    /// Handle one JSON-RPC message on behalf of an authenticated principal.
    /// Notifications (no request id) and cancelled invocations return `None`.
    pub async fn handle(
        &self,
        principal: &Principal,
        request: JsonRpcRequest,
    ) -> Option<JsonRpcResponse> {
        self.handle_scoped(principal, request, None).await
    }

    async fn handle_scoped(
        &self,
        principal: &Principal,
        request: JsonRpcRequest,
        protocol_session: Option<uuid::Uuid>,
    ) -> Option<JsonRpcResponse> {
        let context = InvocationContext {
            principal,
            protocol_session,
        };
        let id = request.id.clone().unwrap_or(Value::Null);

        if request.jsonrpc != "2.0" {
            return Some(JsonRpcResponse::error(
                id,
                INVALID_REQUEST,
                "jsonrpc must be \"2.0\"",
            ));
        }

        if request.method == "initialize" && !request.has_valid_request_id() {
            return Some(JsonRpcResponse::error(
                Value::Null,
                INVALID_REQUEST,
                "initialize requires a valid request id",
            ));
        }

        if request.is_notification() {
            if request.method == "notifications/cancelled" {
                self.invocations
                    .cancel(principal, &request.params, protocol_session);
            }
            // Business actions are requests, not fire-and-forget notifications.
            return None;
        }

        match request.method.as_str() {
            "initialize" => Some(self.handle_initialize(id, &request.params)),
            "notifications/initialized" | "initialized" => None,
            "ping" => Some(JsonRpcResponse::result(id, json!({}))),
            "tools/list" => Some(self.handle_tools_list(principal, id, &request.params).await),
            "tools/call" => self.handle_tools_call(context, id, &request.params).await,
            _ if request.is_notification() => None,
            _ => Some(JsonRpcResponse::error(
                id,
                METHOD_NOT_FOUND,
                "method not found",
            )),
        }
    }

    /// Handle a message using the version selected by the transport's MCP
    /// session. Authorization and result projection are identical across
    /// versions; only the published wire representation changes.
    pub async fn handle_with_protocol(
        &self,
        principal: &Principal,
        request: JsonRpcRequest,
        protocol: ProtocolVersion,
        protocol_session: Option<uuid::Uuid>,
    ) -> Option<JsonRpcResponse> {
        let lists_tools = request.method == "tools/list";
        let mut response = self
            .handle_scoped(principal, request, protocol_session)
            .await?;
        if protocol == ProtocolVersion::V2025_03_26
            && let Some(result) = response.result.as_mut().and_then(Value::as_object_mut)
        {
            // The same already-projected data remains in the text content.
            result.remove("structuredContent");
            if lists_tools
                && let Some(tools) = result.get_mut("tools").and_then(Value::as_array_mut)
            {
                for tool in tools {
                    if let Some(tool) = tool.as_object_mut() {
                        tool.remove("outputSchema");
                        if let Some(title) = tool.remove("title") {
                            tool.entry("annotations").or_insert_with(|| json!({}))["title"] = title;
                        }
                    }
                }
            }
        }
        Some(response)
    }

    fn handle_initialize(&self, id: Value, params: &Value) -> JsonRpcResponse {
        let Some(version) = initialize_version(params) else {
            return JsonRpcResponse::error(id, INVALID_PARAMS, "invalid initialize parameters");
        };
        JsonRpcResponse::result(
            id,
            json!({
                "protocolVersion": version.as_str(),
                "capabilities": {
                    "tools": { "listChanged": true }
                },
                "serverInfo": {
                    "name": SERVER_NAME,
                    "version": SERVER_VERSION
                },
                "instructions": "Veilway capability gateway. You can only call tools granted to your session; upstream credentials are never exposed."
            }),
        )
    }

    async fn handle_tools_list(
        &self,
        principal: &Principal,
        id: Value,
        params: &Value,
    ) -> JsonRpcResponse {
        match self.catalog.visible_tools(principal).await {
            Ok(contracts) => {
                // Direct tools are ordinary MCP tools and therefore include
                // their input schema. Large catalogs use the three Discovery
                // tools below instead of omitting protocol-required schemas.
                let mut tools: Vec<Value> = contracts
                    .iter()
                    .filter(|c| c.status == ContractStatus::Active)
                    .map(|c| {
                        json!({
                            "name": c.name,
                            "title": c.title,
                            "description": c.description,
                            "inputSchema": c.input_schema,
                            "outputSchema": c.output_schema,
                            "risk": risk_str(&c.risk),
                            "sideEffect": side_effect_str(&c.side_effect),
                            "annotations": {
                                "readOnlyHint": c.risk == veilway_domain::Risk::Read
                                    && c.side_effect == veilway_domain::SideEffect::None,
                                "destructiveHint": c.risk == veilway_domain::Risk::Destructive,
                                "idempotentHint": c.idempotency
                                    != veilway_domain::Idempotency::NotIdempotent,
                                "openWorldHint": c.side_effect
                                    == veilway_domain::SideEffect::External
                            }
                        })
                    })
                    .collect();
                tools.sort_by(|left, right| {
                    left["name"]
                        .as_str()
                        .unwrap_or_default()
                        .cmp(right["name"].as_str().unwrap_or_default())
                });
                let revision = catalog_revision(&contracts);
                let offset = match params.get("cursor").and_then(Value::as_str) {
                    None => 0,
                    Some(cursor) => match self.decode_cursor(cursor, principal, &revision) {
                        Ok(offset) => offset,
                        Err(message) => return JsonRpcResponse::error(id, INVALID_PARAMS, message),
                    },
                };
                let limit = params
                    .get("limit")
                    .and_then(Value::as_u64)
                    .unwrap_or(50)
                    .clamp(1, 100) as usize;
                let end = offset.saturating_add(limit).min(tools.len());
                let page = tools.get(offset.min(tools.len())..end).unwrap_or_default();
                let next_cursor =
                    (end < tools.len()).then(|| self.encode_cursor(end, principal, &revision));
                let mut result = json!({
                    "tools": page,
                    "_meta": {
                        "veilway": {
                            "catalogRevision": revision
                        }
                    }
                });
                if let Some(cursor) = next_cursor {
                    result["nextCursor"] = Value::String(cursor);
                }
                JsonRpcResponse::result(id, result)
            }
            Err(e) => JsonRpcResponse::error(id, INVALID_PARAMS, safe_message(&e)),
        }
    }

    fn encode_cursor(&self, offset: usize, principal: &Principal, revision: &str) -> String {
        self.encode_cursor_with_expiry(
            offset,
            principal,
            revision,
            time::OffsetDateTime::now_utc().unix_timestamp() + 900,
        )
    }

    fn encode_cursor_with_expiry(
        &self,
        offset: usize,
        principal: &Principal,
        revision: &str,
        expires_at: i64,
    ) -> String {
        let payload = serde_json::json!({
            "offset": offset,
            "workspace": principal.workspace_id.to_string(),
            "agent": principal.agent_id.to_string(),
            "session": principal.session_id.to_string(),
            "revision": revision,
            "expires_at": expires_at,
        });
        let bytes = serde_json::to_vec(&payload).unwrap_or_default();
        let mut mac = Hmac::<Sha256>::new_from_slice(&self.cursor_secret)
            .expect("HMAC accepts a 32-byte key");
        mac.update(&bytes);
        let mut signed = bytes;
        signed.extend_from_slice(&mac.finalize().into_bytes());
        base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(signed)
    }

    fn decode_cursor(
        &self,
        cursor: &str,
        principal: &Principal,
        revision: &str,
    ) -> Result<usize, &'static str> {
        let signed = base64::engine::general_purpose::URL_SAFE_NO_PAD
            .decode(cursor)
            .map_err(|_| "invalid tools/list cursor")?;
        if signed.len() < 32 {
            return Err("invalid tools/list cursor");
        }
        let (bytes, signature) = signed.split_at(signed.len() - 32);
        let mut mac = Hmac::<Sha256>::new_from_slice(&self.cursor_secret)
            .expect("HMAC accepts a 32-byte key");
        mac.update(bytes);
        mac.verify_slice(signature)
            .map_err(|_| "invalid tools/list cursor")?;
        let payload: serde_json::Value =
            serde_json::from_slice(bytes).map_err(|_| "invalid tools/list cursor")?;
        if payload.get("workspace").and_then(Value::as_str)
            != Some(principal.workspace_id.to_string().as_str())
            || payload.get("agent").and_then(Value::as_str)
                != Some(principal.agent_id.to_string().as_str())
            || payload.get("session").and_then(Value::as_str)
                != Some(principal.session_id.to_string().as_str())
            || payload.get("revision").and_then(Value::as_str) != Some(revision)
            || payload
                .get("expires_at")
                .and_then(Value::as_i64)
                .is_none_or(|expires| expires <= time::OffsetDateTime::now_utc().unix_timestamp())
        {
            return Err("tools/list cursor is expired or no longer valid");
        }
        payload
            .get("offset")
            .and_then(Value::as_u64)
            .map(|offset| offset as usize)
            .ok_or("invalid tools/list cursor")
    }

    async fn handle_tools_call(
        &self,
        context: InvocationContext<'_>,
        id: Value,
        params: &Value,
    ) -> Option<JsonRpcResponse> {
        let tool_name = params
            .get("name")
            .and_then(|v| v.as_str())
            .unwrap_or_default()
            .to_string();
        let input = params
            .get("arguments")
            .cloned()
            .unwrap_or_else(|| json!({}));
        self.handle_action_call(context, id, params, &tool_name, input)
            .await
    }

    async fn handle_action_call(
        &self,
        context: InvocationContext<'_>,
        id: Value,
        original_params: &Value,
        tool_name: &str,
        input: Value,
    ) -> Option<JsonRpcResponse> {
        let principal = context.principal;
        let mut invocation =
            match self
                .invocations
                .register(principal, &id, context.protocol_session)
            {
                Ok(invocation) => invocation,
                Err(message) => return Some(JsonRpcResponse::error(id, INVALID_REQUEST, message)),
            };
        let started = Instant::now();
        let bytes_in = original_params.to_string().len() as u64;
        let mcp_request_id = match &id {
            Value::String(s) => Some(s.clone()),
            Value::Number(n) => Some(n.to_string()),
            _ => None,
        };

        let resource = if tool_name == "applications.describe" {
            input
                .get("application_id")
                .and_then(Value::as_str)
                .and_then(|value| value.parse().ok())
                .map(|application_id| veilway_domain::AuditResource {
                    application_id,
                    operation: "describe".into(),
                })
        } else {
            None
        };
        let snapshot = self.audit.snapshot(principal, resource.as_ref()).await;
        let audit_context = snapshot.as_ref().ok().cloned().flatten();
        let outcome = match snapshot {
            Ok(_) => {
                self.call_inner(principal, tool_name, input.clone(), &mut invocation)
                    .await
            }
            Err(_) => {
                tracing::error!("audit identity snapshot unavailable");
                Err(CallFailure::bare(DomainError::internal()))
            }
        };

        let latency_ms = started.elapsed().as_millis() as u64;

        match outcome {
            Ok(CallOutcome {
                projected,
                contract,
                decision,
            }) => {
                let bytes_out = projected.to_string().len() as u64;
                self.record_audit(
                    principal,
                    tool_name,
                    Some(contract.contract_version),
                    decision.capability_id,
                    &input,
                    true,
                    AuditStatus::Success,
                    None,
                    latency_ms,
                    bytes_in,
                    bytes_out,
                    Some(contract.connector_ref.clone()),
                    contract.implementation.clone(),
                    mcp_request_id,
                    audit_context,
                )
                .await;
                Some(JsonRpcResponse::result(
                    id,
                    json!({
                        "content": [{
                            "type": "text",
                            "text": serde_json::to_string_pretty(&projected).unwrap_or_default()
                        }],
                        "structuredContent": projected,
                        "isError": false
                    }),
                ))
            }
            Err(CallFailure {
                error,
                decision_allow,
                capability_id,
                contract_version,
                connector_ref,
                implementation,
            }) => {
                self.record_audit(
                    principal,
                    tool_name,
                    contract_version,
                    capability_id,
                    &input,
                    decision_allow,
                    if decision_allow
                        || matches!(
                            error.code,
                            ErrorCode::Internal
                                | ErrorCode::UpstreamUnavailable
                                | ErrorCode::RetryLater
                                | ErrorCode::InvocationCancelled
                        )
                    {
                        AuditStatus::Error
                    } else {
                        AuditStatus::Denied
                    },
                    Some(error.code),
                    latency_ms,
                    bytes_in,
                    0,
                    connector_ref,
                    implementation,
                    mcp_request_id,
                    audit_context,
                )
                .await;
                if error.code == ErrorCode::InvocationCancelled {
                    return None;
                }
                // Tool-level failures are reported as MCP tool errors with a
                // stable Veilway code — never upstream detail.
                Some(JsonRpcResponse::result(
                    id,
                    json!({
                        "content": [{
                            "type": "text",
                            "text": format!("{}: {}", error.code.as_str(), error.message)
                        }],
                        "isError": true
                    }),
                ))
            }
        }
    }

    async fn call_inner(
        &self,
        principal: &Principal,
        tool_name: &str,
        input: Value,
        invocation: &mut Invocation<'_>,
    ) -> Result<CallOutcome, CallFailure> {
        // 1. Resolve contract.
        let contract = self
            .catalog
            .resolve_for(principal, tool_name)
            .await
            .map_err(CallFailure::bare)?
            .ok_or_else(|| {
                CallFailure::bare(DomainError::not_found(format!(
                    "unknown tool '{tool_name}'"
                )))
            })?;

        if contract.status != ContractStatus::Active {
            return Err(CallFailure {
                error: DomainError::capability_denied("tool is not active"),
                decision_allow: false,
                capability_id: None,
                contract_version: Some(contract.contract_version),
                connector_ref: Some(contract.connector_ref.clone()),
                implementation: contract.implementation.clone(),
            });
        }

        // 2. Validate input against the declared schema (rejects unknown
        //    fields via additionalProperties=false in contracts).
        validate_input(&contract, &input).map_err(|e| CallFailure {
            error: e,
            decision_allow: false,
            capability_id: None,
            contract_version: Some(contract.contract_version),
            connector_ref: Some(contract.connector_ref.clone()),
            implementation: contract.implementation.clone(),
        })?;

        // 3. Revalidate and commit execution admission under database locks
        //    and time. This shared Direct/Discovery path consumes once;
        //    read-only discovery and host-clock previews cannot authorize it.
        let intent = Intent {
            tool_name: tool_name.to_string(),
            input: input.clone(),
        };
        // Dropping admission while it waits for a database lock rolls back
        // its uncommitted transaction. Cancellation can race a dispatched
        // commit, so it never promises to refund an already consumed unit.
        let decision = tokio::select! {
            biased;
            _ = invocation.cancelled() => Err(ExecutionDenied::new(
                DomainError::new(
                    ErrorCode::InvocationCancelled,
                    "invocation cancelled while awaiting execution admission",
                ),
                None,
            )),
            result = self.authorizer.admit_execution(
                principal,
                &intent,
                ExecutionContext::Tool(&contract),
            ) => result,
        }
        .map_err(|denied| CallFailure {
            error: denied.error,
            decision_allow: false,
            capability_id: denied.capability_id,
            contract_version: Some(contract.contract_version),
            connector_ref: Some(contract.connector_ref.clone()),
            implementation: contract.implementation.clone(),
        })?;

        // 4. Execute via the credential broker (secrets stay inside).
        let internal = tokio::select! {
            biased;
            _ = invocation.cancelled() => Err(DomainError::new(
                ErrorCode::InvocationCancelled,
                "invocation cancelled; external side effects may already have occurred",
            )),
            result = self.executor.execute(&contract, &input, principal) => result,
        }
        .map_err(|e| CallFailure {
            error: e,
            decision_allow: true,
            capability_id: decision.capability_id,
            contract_version: Some(contract.contract_version),
            connector_ref: Some(contract.connector_ref.clone()),
            implementation: contract.implementation.clone(),
        })?;

        // 5. Project: allowlist, output-schema validation, scrub, size cap.
        let projected = ResultProjector::project(&contract, internal).map_err(|e| CallFailure {
            error: e,
            decision_allow: true,
            capability_id: decision.capability_id,
            contract_version: Some(contract.contract_version),
            connector_ref: Some(contract.connector_ref.clone()),
            implementation: contract.implementation.clone(),
        })?;

        Ok(CallOutcome {
            projected,
            contract,
            decision,
        })
    }

    #[allow(clippy::too_many_arguments)]
    async fn record_audit(
        &self,
        principal: &Principal,
        tool_name: &str,
        contract_version: Option<u32>,
        capability_id: Option<veilway_domain::CapabilityId>,
        input: &Value,
        decision_allow: bool,
        status: AuditStatus,
        error_code: Option<ErrorCode>,
        latency_ms: u64,
        bytes_in: u64,
        bytes_out: u64,
        connector_ref: Option<String>,
        implementation: Option<veilway_domain::ImplementationProvenance>,
        mcp_request_id: Option<String>,
        audit_context: Option<veilway_domain::AuditContext>,
    ) {
        let event = AuditEvent {
            context: audit_context,
            id: InvocationId::new(),
            workspace_id: principal.workspace_id,
            agent_id: principal.agent_id,
            session_id: principal.session_id,
            run_id: principal.run_id.clone(),
            mcp_request_id,
            tool_name: tool_name.to_string(),
            contract_version,
            capability_id,
            normalized_input_hash: hash_input(input),
            decision_allow,
            status,
            error_code,
            latency_ms,
            bytes_in,
            bytes_out,
            connector_ref,
            implementation,
            occurred_at: time::OffsetDateTime::now_utc(),
        };
        if let Err(e) = self.audit.record(event).await {
            // Audit failure must not crash the data path, but it is logged.
            tracing::error!(error = %e, "failed to record audit event");
        }
    }
}

struct CallOutcome {
    projected: Value,
    contract: veilway_domain::ToolContract,
    decision: veilway_domain::Decision,
}

struct CallFailure {
    error: DomainError,
    /// True only after committed execution admission returned successfully.
    /// A selected grant on rejection is retained separately in capability_id.
    decision_allow: bool,
    capability_id: Option<veilway_domain::CapabilityId>,
    contract_version: Option<u32>,
    connector_ref: Option<String>,
    implementation: Option<veilway_domain::ImplementationProvenance>,
}

impl CallFailure {
    fn bare(error: DomainError) -> Self {
        Self {
            error,
            decision_allow: false,
            capability_id: None,
            contract_version: None,
            connector_ref: None,
            implementation: None,
        }
    }
}

fn validate_input(
    contract: &veilway_domain::ToolContract,
    input: &Value,
) -> Result<(), DomainError> {
    let validator = jsonschema::validator_for(&contract.input_schema).map_err(|e| {
        tracing::error!(error = %e, "invalid input schema on contract {}", contract.name);
        DomainError::internal()
    })?;
    match validator.validate(input) {
        Ok(()) => Ok(()),
        Err(first) => Err(DomainError::validation(format!(
            "input validation failed: {first}"
        ))),
    }
}

fn hash_input(input: &Value) -> String {
    format!("{:x}", Sha256::digest(input.to_string().as_bytes()))
}

fn safe_message(e: &DomainError) -> String {
    format!("{}: {}", e.code.as_str(), e.message)
}

fn risk_str(r: &veilway_domain::Risk) -> &'static str {
    match r {
        veilway_domain::Risk::Read => "read",
        veilway_domain::Risk::Write => "write",
        veilway_domain::Risk::Destructive => "destructive",
    }
}

fn side_effect_str(s: &veilway_domain::SideEffect) -> &'static str {
    match s {
        veilway_domain::SideEffect::None => "none",
        veilway_domain::SideEffect::External => "external",
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use async_trait::async_trait;
    use time::OffsetDateTime;
    use veilway_domain::{
        AgentId, AuditEvent, AuditSink, Decision, Principal, SessionId, ToolContract, WorkspaceId,
    };
    use veilway_policy::Intent;

    struct NoopCatalog;

    #[async_trait]
    impl ToolCatalog for NoopCatalog {
        async fn visible_tools(
            &self,
            _principal: &Principal,
        ) -> Result<Vec<ToolContract>, DomainError> {
            Ok(Vec::new())
        }

        async fn resolve(&self, _name: &str) -> Result<Option<ToolContract>, DomainError> {
            Ok(None)
        }
    }

    struct NoopAuthorizer;

    #[async_trait]
    impl Authorize for NoopAuthorizer {
        async fn admit_execution(
            &self,
            _principal: &Principal,
            _intent: &Intent,
            _context: veilway_policy::ExecutionContext<'_>,
        ) -> Result<Decision, veilway_domain::ExecutionDenied> {
            Err(veilway_domain::ExecutionDenied::new(
                DomainError::capability_denied("test"),
                None,
            ))
        }

        async fn authorize(
            &self,
            _principal: &Principal,
            intent: &Intent,
            _contract: &ToolContract,
        ) -> Result<Decision, DomainError> {
            Ok(Decision::deny(&intent.tool_name, "test"))
        }
    }

    struct NoopExecutor;

    #[async_trait]
    impl ActionExecutor for NoopExecutor {
        async fn execute(
            &self,
            _contract: &ToolContract,
            _input: &Value,
            _principal: &Principal,
        ) -> Result<Value, DomainError> {
            Err(DomainError::internal())
        }
    }

    struct NoopAudit;

    #[async_trait]
    impl AuditSink for NoopAudit {
        async fn record(&self, _event: AuditEvent) -> Result<(), DomainError> {
            Ok(())
        }
    }

    fn principal() -> Principal {
        Principal {
            session_id: SessionId::new(),
            agent_id: AgentId::new(),
            workspace_id: WorkspaceId::new(),
            run_id: Some("cursor-test".into()),
            session_expires_at: OffsetDateTime::now_utc() + time::Duration::minutes(10),
        }
    }

    #[test]
    fn expired_cursor_is_rejected() {
        let gateway = McpGateway::new(
            Arc::new(NoopCatalog),
            Arc::new(NoopAuthorizer),
            Arc::new(NoopExecutor),
            Arc::new(NoopAudit),
        );
        let principal = principal();
        let cursor = gateway.encode_cursor_with_expiry(
            1,
            &principal,
            "revision-1",
            OffsetDateTime::now_utc().unix_timestamp() - 1,
        );

        assert_eq!(
            gateway.decode_cursor(&cursor, &principal, "revision-1"),
            Err("tools/list cursor is expired or no longer valid")
        );
    }

    #[test]
    fn cursor_payload_contains_session_binding() {
        let gateway = McpGateway::new(
            Arc::new(NoopCatalog),
            Arc::new(NoopAuthorizer),
            Arc::new(NoopExecutor),
            Arc::new(NoopAudit),
        );
        let principal = principal();
        let cursor = gateway.encode_cursor(0, &principal, "revision-1");
        let mut other_session = principal.clone();
        other_session.session_id = SessionId::new();

        assert_eq!(
            gateway.decode_cursor(&cursor, &other_session, "revision-1"),
            Err("tools/list cursor is expired or no longer valid")
        );
    }
}
