//! Minimal runtime SDK for Veilway application plugins.
//!
//! The SDK intentionally contains only the versioned Plugin RPC loop and the
//! broker continuation types. It does not depend on Axum, MCP, Core storage,
//! or any secret backend, so a plugin can be built and shipped independently
//! from the gateway binary.

use async_trait::async_trait;
use serde_json::{Value, json};
use std::io;
use tokio::io::AsyncBufReadExt;
use veilway_plugin::rpc::{
    PLUGIN_RPC_VERSION, PluginBrokerRequest, PluginBrokerResponse, PluginInvocationStep,
    PluginRpcRequest, PluginRpcResponse,
};
use veilway_plugin::{PLUGIN_API_VERSION, PluginInvocationContext};

pub use veilway_plugin::rpc::{
    PluginBrokerRequest as BrokerRequest, PluginBrokerResponse as BrokerResponse,
};
pub use veilway_plugin::{
    PLUGIN_API_VERSION as CORE_PLUGIN_API_VERSION, PluginInvocationContext as InvocationContext,
};

/// Runtime result returned by a plugin handler. Broker requests never contain
/// credential bytes; the Core resolves the alias and sends back a
/// `PluginBrokerResponse` through `resume`.
#[derive(Debug, Clone)]
pub enum HandlerResult {
    Completed(Value),
    Broker(PluginBrokerRequest),
}

#[async_trait]
pub trait PluginHandler: Send {
    async fn invoke(
        &mut self,
        action: &str,
        input: Value,
        context: PluginInvocationContext,
    ) -> Result<HandlerResult, String>;

    async fn resume(&mut self, response: PluginBrokerResponse) -> Result<HandlerResult, String> {
        let _ = response;
        Err("plugin does not support broker continuation".into())
    }

    async fn health(&mut self) -> Result<Value, String> {
        Ok(json!({ "status": "healthy", "detail": Value::Null }))
    }
}

/// Configuration for the stdio runtime. The host supplies the identity in
/// the `initialize` request; the SDK checks protocol/API versions before
/// invoking application code.
#[derive(Debug, Clone)]
pub struct RuntimeConfig {
    pub plugin_id: String,
    pub plugin_version: String,
}

impl RuntimeConfig {
    pub fn new(plugin_id: impl Into<String>, plugin_version: impl Into<String>) -> Self {
        Self {
            plugin_id: plugin_id.into(),
            plugin_version: plugin_version.into(),
        }
    }
}

/// Run a plugin handler over newline-delimited JSON on stdin/stdout.
/// Stderr is intentionally left to the plugin process for diagnostics; the
/// Core host does not forward it to Agent responses.
pub async fn run_stdio<H: PluginHandler>(mut handler: H, config: RuntimeConfig) -> io::Result<()> {
    let stdin = tokio::io::stdin();
    let stdout = tokio::io::stdout();
    let mut lines = tokio::io::BufReader::new(stdin).lines();
    let mut stdout = tokio::io::BufWriter::new(stdout);

    while let Some(line) = lines.next_line().await? {
        let request: PluginRpcRequest = match serde_json::from_str(&line) {
            Ok(request) => request,
            Err(_) => continue,
        };
        let response = dispatch(&mut handler, &config, request).await;
        let encoded = serde_json::to_vec(&response)
            .map_err(|_| io::Error::other("plugin response serialization failed"))?;
        tokio::io::AsyncWriteExt::write_all(&mut stdout, &encoded).await?;
        tokio::io::AsyncWriteExt::write_all(&mut stdout, b"\n").await?;
        tokio::io::AsyncWriteExt::flush(&mut stdout).await?;
        if response
            .result
            .as_ref()
            .and_then(Value::as_object)
            .and_then(|value| value.get("shutdown"))
            .and_then(Value::as_bool)
            == Some(true)
        {
            break;
        }
    }
    Ok(())
}

async fn dispatch<H: PluginHandler>(
    handler: &mut H,
    config: &RuntimeConfig,
    request: PluginRpcRequest,
) -> PluginRpcResponse {
    if request.plugin_rpc != PLUGIN_RPC_VERSION {
        return PluginRpcResponse::error(request.id, "VERSION", "unsupported plugin RPC version");
    }
    match request.method.as_str() {
        "initialize" => {
            if request.params.get("plugin_api").and_then(Value::as_str) != Some(PLUGIN_API_VERSION)
                || request.params.get("plugin_id").and_then(Value::as_str)
                    != Some(config.plugin_id.as_str())
            {
                return PluginRpcResponse::error(
                    request.id,
                    "IDENTITY",
                    "plugin identity or API version mismatch",
                );
            }
            PluginRpcResponse::success(
                request.id,
                json!({
                    "plugin_api": PLUGIN_API_VERSION,
                    "plugin_id": config.plugin_id,
                    "plugin_version": config.plugin_version
                }),
            )
        }
        "invoke" => {
            let action = request
                .params
                .get("action")
                .and_then(Value::as_str)
                .unwrap_or_default();
            let input = request
                .params
                .get("input")
                .cloned()
                .unwrap_or_else(|| json!({}));
            let context = match serde_json::from_value::<PluginInvocationContext>(
                request
                    .params
                    .get("context")
                    .cloned()
                    .unwrap_or(Value::Null),
            ) {
                Ok(context) => context,
                Err(_) => {
                    return PluginRpcResponse::error(
                        request.id,
                        "PARAMS",
                        "invalid invocation context",
                    );
                }
            };
            handler_result(request.id, handler.invoke(action, input, context).await)
        }
        "resume" => {
            let response = match serde_json::from_value::<PluginBrokerResponse>(
                request
                    .params
                    .get("broker_response")
                    .cloned()
                    .unwrap_or(Value::Null),
            ) {
                Ok(response) => response,
                Err(_) => {
                    return PluginRpcResponse::error(
                        request.id,
                        "PARAMS",
                        "invalid broker response",
                    );
                }
            };
            handler_result(request.id, handler.resume(response).await)
        }
        "health" => match handler.health().await {
            Ok(value) => PluginRpcResponse::success(request.id, value),
            Err(error) => PluginRpcResponse::error(request.id, "HEALTH", safe_error(&error)),
        },
        "shutdown" => PluginRpcResponse::success(request.id, json!({ "shutdown": true })),
        _ => PluginRpcResponse::error(request.id, "METHOD", "unknown plugin RPC method"),
    }
}

fn handler_result(id: u64, result: Result<HandlerResult, String>) -> PluginRpcResponse {
    match result {
        Ok(HandlerResult::Completed(body)) => PluginRpcResponse::success(
            id,
            serde_json::to_value(PluginInvocationStep::Completed { body })
                .unwrap_or_else(|_| json!({"kind":"completed","body":null})),
        ),
        Ok(HandlerResult::Broker(request)) => PluginRpcResponse::success(
            id,
            serde_json::to_value(PluginInvocationStep::BrokerRequest {
                request_id: request.request_id,
                credential_alias: request.credential_alias,
                operation: request.operation,
                target: request.target,
                params: request.params,
            })
            .unwrap_or_else(|_| json!({"kind":"completed","body":null})),
        ),
        Err(error) => PluginRpcResponse::error(id, "HANDLER", safe_error(&error)),
    }
}

fn safe_error(error: &str) -> String {
    if error.is_empty() || error.len() > 256 || error.chars().any(char::is_control) {
        "plugin handler failed".into()
    } else {
        error.into()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeMap;
    use time::OffsetDateTime;
    use veilway_domain::{AgentId, Principal, SessionId, WorkspaceId};

    struct Handler;

    #[async_trait]
    impl PluginHandler for Handler {
        async fn invoke(
            &mut self,
            _action: &str,
            _input: Value,
            _context: PluginInvocationContext,
        ) -> Result<HandlerResult, String> {
            Ok(HandlerResult::Broker(PluginBrokerRequest {
                request_id: "req-1".into(),
                credential_alias: "github".into(),
                operation: "http".into(),
                target: "/repos/example/demo".into(),
                params: BTreeMap::from([(String::from("method"), String::from("GET"))]),
            }))
        }

        async fn resume(
            &mut self,
            response: PluginBrokerResponse,
        ) -> Result<HandlerResult, String> {
            Ok(HandlerResult::Completed(json!({
                "status": response.status,
                "body": response.body
            })))
        }
    }

    fn context() -> PluginInvocationContext {
        PluginInvocationContext {
            principal: Principal {
                session_id: SessionId::new(),
                agent_id: AgentId::new(),
                workspace_id: WorkspaceId::new(),
                run_id: None,
                session_expires_at: OffsetDateTime::now_utc() + time::Duration::minutes(1),
            },
            action: "github.repo.read".into(),
            connections: Default::default(),
            credential_refs: BTreeMap::new(),
        }
    }

    #[tokio::test]
    async fn dispatches_broker_request_and_resume_result() {
        let config = RuntimeConfig::new("com.example.test", "1.0.0");
        let initialize = dispatch(
            &mut Handler,
            &config,
            PluginRpcRequest::new(
                1,
                "initialize",
                json!({"plugin_api": PLUGIN_API_VERSION, "plugin_id": "com.example.test"}),
            ),
        )
        .await;
        assert!(initialize.error.is_none());

        let invoke = dispatch(
            &mut Handler,
            &config,
            PluginRpcRequest::new(
                2,
                "invoke",
                json!({"action":"github.repo.read", "input":{}, "context":context()}),
            ),
        )
        .await;
        assert_eq!(invoke.result.unwrap()["kind"], "broker_request");

        let resume = dispatch(
            &mut Handler,
            &config,
            PluginRpcRequest::new(
                3,
                "resume",
                json!({
                    "broker_response": {
                        "request_id":"req-1",
                        "status":200,
                        "body":{"id":"repo-1"}
                    }
                }),
            ),
        )
        .await;
        assert_eq!(resume.result.unwrap()["kind"], "completed");
    }

    #[tokio::test]
    async fn rejects_initialize_identity_mismatch() {
        let config = RuntimeConfig::new("com.example.test", "1.0.0");
        let response = dispatch(
            &mut Handler,
            &config,
            PluginRpcRequest::new(
                1,
                "initialize",
                json!({"plugin_api": PLUGIN_API_VERSION, "plugin_id": "evil.example"}),
            ),
        )
        .await;
        assert_eq!(response.error.unwrap().code, "IDENTITY");
    }
}
