//! Versioned, newline-delimited JSON protocol used between Core and an
//! out-of-process plugin runtime. The transport is intentionally small so
//! Rust, Go and TypeScript SDKs can implement it without carrying MCP.

use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::BTreeMap;

pub const PLUGIN_RPC_VERSION: &str = "1.0";

/// A plugin can ask the Core to perform a bounded outbound operation without
/// receiving credential bytes.  The request intentionally names a credential
/// alias from the workspace binding rather than carrying a credential
/// reference chosen by the plugin.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PluginBrokerRequest {
    pub request_id: String,
    pub credential_alias: String,
    pub operation: String,
    pub target: String,
    #[serde(default)]
    pub params: BTreeMap<String, String>,
}

/// The broker response is data returned by a policy-controlled connector. It
/// is checked for secret-shaped fields by the Core before being sent back to
/// the plugin runtime.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct PluginBrokerResponse {
    pub request_id: String,
    pub status: u16,
    pub body: Value,
}

/// Result of an invocation.  The legacy `{ "body": ... }` envelope remains
/// accepted by the host for compatibility with 1.0 runtimes; new runtimes
/// use the tagged broker request form when they need an outbound call.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum PluginInvocationStep {
    Completed {
        body: Value,
    },
    BrokerRequest {
        request_id: String,
        credential_alias: String,
        operation: String,
        target: String,
        #[serde(default)]
        params: BTreeMap<String, String>,
    },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PluginRpcRequest {
    pub plugin_rpc: String,
    pub id: u64,
    pub method: String,
    #[serde(default)]
    pub params: Value,
}

impl PluginRpcRequest {
    pub fn new(id: u64, method: impl Into<String>, params: Value) -> Self {
        Self {
            plugin_rpc: PLUGIN_RPC_VERSION.into(),
            id,
            method: method.into(),
            params,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PluginRpcResponse {
    pub plugin_rpc: String,
    pub id: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub result: Option<Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<PluginRpcError>,
}

impl PluginRpcResponse {
    pub fn success(id: u64, result: Value) -> Self {
        Self {
            plugin_rpc: PLUGIN_RPC_VERSION.into(),
            id,
            result: Some(result),
            error: None,
        }
    }

    pub fn error(id: u64, code: impl Into<String>, message: impl Into<String>) -> Self {
        Self {
            plugin_rpc: PLUGIN_RPC_VERSION.into(),
            id,
            result: None,
            error: Some(PluginRpcError {
                code: code.into(),
                message: message.into(),
            }),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PluginRpcError {
    pub code: String,
    pub message: String,
}
