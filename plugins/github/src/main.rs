//! Reference GitHub read-only application plugin.
//!
//! This binary is intentionally outside `veilway-server` and communicates
//! only through the versioned Plugin RPC. It asks the Core broker for a
//! bounded GET request and projects the response before returning it to MCP.

use base64::Engine;
use serde_json::{Value, json};
use std::collections::BTreeMap;
use veilway_plugin_sdk::{
    BrokerRequest, BrokerResponse, HandlerResult, InvocationContext, PluginHandler, RuntimeConfig,
    run_stdio,
};

struct GithubHandler;

#[tokio::main]
async fn main() -> std::io::Result<()> {
    run_stdio(
        GithubHandler,
        RuntimeConfig::new("com.veilway.github", env!("CARGO_PKG_VERSION")),
    )
    .await
}

#[async_trait::async_trait]
impl PluginHandler for GithubHandler {
    async fn invoke(
        &mut self,
        action: &str,
        input: Value,
        _context: InvocationContext,
    ) -> Result<HandlerResult, String> {
        if action != "repository.read" {
            return Err("unsupported GitHub action".into());
        }
        let owner = bounded_segment(&input, "owner")?;
        let repo = bounded_segment(&input, "repo")?;
        let mut params = BTreeMap::new();
        params.insert("method".into(), "GET".into());
        Ok(HandlerResult::Broker(BrokerRequest {
            request_id: "github-repository-read".into(),
            credential_alias: "github".into(),
            operation: "http".into(),
            target: format!("/repos/{owner}/{repo}"),
            params,
        }))
    }

    async fn resume(&mut self, response: BrokerResponse) -> Result<HandlerResult, String> {
        if response.status >= 400 {
            return Err("GitHub returned an unsuccessful response".into());
        }
        let upstream = decode_body(&response.body)?;
        Ok(HandlerResult::Completed(json!({
            "id": upstream.get("id").cloned().unwrap_or(Value::Null),
            "full_name": upstream.get("full_name").cloned().unwrap_or(Value::Null),
            "private": upstream.get("private").cloned().unwrap_or(Value::Null),
            "default_branch": upstream.get("default_branch").cloned().unwrap_or(Value::Null)
        })))
    }
}

fn bounded_segment(input: &Value, field: &str) -> Result<String, String> {
    let value = input
        .get(field)
        .and_then(Value::as_str)
        .ok_or_else(|| format!("{field} is required"))?;
    if value.is_empty()
        || value.len() > 100
        || value.chars().any(|character| {
            !(character.is_ascii_alphanumeric() || matches!(character, '-' | '_' | '.'))
        })
    {
        return Err(format!("{field} is invalid"));
    }
    Ok(value.to_owned())
}

fn decode_body(body: &Value) -> Result<Value, String> {
    if let Some(encoded) = body.get("body_b64").and_then(Value::as_str) {
        let bytes = base64::engine::general_purpose::STANDARD
            .decode(encoded)
            .map_err(|_| "GitHub response body is not valid base64".to_string())?;
        return serde_json::from_slice(&bytes)
            .map_err(|_| "GitHub response body is not valid JSON".to_string());
    }
    Ok(body.clone())
}
