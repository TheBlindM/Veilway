//! No sockets, passwords, Redis SDK or application code in Core: this
//! independent runtime projects one fixed action through the trusted broker.
use serde::Deserialize;
use serde_json::{Value, json};
use veilway_plugin_sdk::{
    BrokerRequest, BrokerResponse, HandlerResult, InvocationContext, PluginHandler, RuntimeConfig,
    run_stdio,
};

struct CacheReader;
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Input {
    key: String,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Output {
    found: bool,
    value: Option<String>,
}

#[tokio::main]
async fn main() -> std::io::Result<()> {
    run_stdio(
        CacheReader,
        RuntimeConfig::new("com.veilway.redis", env!("CARGO_PKG_VERSION")),
    )
    .await
}

#[async_trait::async_trait]
impl PluginHandler for CacheReader {
    async fn invoke(
        &mut self,
        action: &str,
        input: Value,
        _: InvocationContext,
    ) -> Result<HandlerResult, String> {
        if action != "cache.get" {
            return Err("unsupported cache action".into());
        }
        let input: Input = serde_json::from_value(input)
            .map_err(|_| "cache.get accepts only a key".to_string())?;
        if input.key.is_empty()
            || input.key.len() > 128
            || !input
                .key
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
        {
            return Err("invalid cache key".into());
        }
        Ok(HandlerResult::Broker(BrokerRequest {
            request_id: "cache-get".into(),
            credential_alias: "cache".into(),
            operation: "redis.get".into(),
            target: input.key,
            params: Default::default(),
        }))
    }
    async fn resume(&mut self, response: BrokerResponse) -> Result<HandlerResult, String> {
        if response.request_id != "cache-get" || response.status != 200 {
            return Err("cache read failed".into());
        }
        let output: Output = serde_json::from_value(response.body)
            .map_err(|_| "invalid cache response".to_string())?;
        if output.found != output.value.is_some()
            || output.value.as_ref().is_some_and(|v| v.len() > 16384)
        {
            return Err("invalid cache response".into());
        }
        Ok(HandlerResult::Completed(
            json!({"found": output.found, "value": output.value}),
        ))
    }
}
