use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use veilway_plugin_sdk::{
    BrokerRequest, BrokerResponse, HandlerResult, InvocationContext, PluginHandler, RuntimeConfig,
    run_stdio,
};

#[derive(Default)]
struct OrdersReader {
    pending_limit: Option<usize>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Input {
    customer_id: String,
    #[serde(default = "default_limit")]
    limit: u16,
}
fn default_limit() -> u16 {
    10
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Rows {
    rows: Vec<Order>,
}

// Additional administrator-selected columns stay outside the public result.
#[derive(Deserialize, Serialize)]
struct Order {
    order_id: String,
    status: String,
    created_at: String,
}

#[tokio::main]
async fn main() -> std::io::Result<()> {
    run_stdio(
        OrdersReader::default(),
        RuntimeConfig::new("com.veilway.mysql", env!("CARGO_PKG_VERSION")),
    )
    .await
}

#[async_trait::async_trait]
impl PluginHandler for OrdersReader {
    async fn invoke(
        &mut self,
        action: &str,
        input: Value,
        _: InvocationContext,
    ) -> Result<HandlerResult, String> {
        if action != "recent.list" || self.pending_limit.is_some() {
            return Err("unsupported or pending orders action".into());
        }
        let input: Input =
            serde_json::from_value(input).map_err(|_| "invalid recent orders input")?;
        if input.customer_id.is_empty()
            || input.customer_id.len() > 128
            || !input
                .customer_id
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || b"_-".contains(&byte))
            || !(1..=50).contains(&input.limit)
        {
            return Err("invalid recent orders input".into());
        }
        self.pending_limit = Some(usize::from(input.limit));
        Ok(HandlerResult::Broker(BrokerRequest {
            request_id: "recent-orders".into(),
            credential_alias: "orders".into(),
            operation: "mysql.read".into(),
            target: "orders.recent.list".into(),
            params: std::collections::BTreeMap::from([
                ("customer_id".into(), input.customer_id),
                ("limit".into(), input.limit.to_string()),
            ]),
        }))
    }

    async fn resume(&mut self, response: BrokerResponse) -> Result<HandlerResult, String> {
        let limit = self.pending_limit.take().ok_or("no pending orders read")?;
        if response.request_id != "recent-orders" || response.status != 200 {
            return Err("orders read failed".into());
        }
        let output: Rows =
            serde_json::from_value(response.body).map_err(|_| "invalid orders response")?;
        if output.rows.len() > limit
            || output.rows.iter().any(|order| {
                order.order_id.len() > 128 || order.status.len() > 64 || order.created_at.len() > 64
            })
        {
            return Err("orders response exceeds its bounds".into());
        }
        Ok(HandlerResult::Completed(json!({"orders": output.rows})))
    }
}
