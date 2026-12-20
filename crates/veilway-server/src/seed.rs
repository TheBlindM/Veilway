//! Built-in MCP tool contracts for application connection discovery.

use veilway_persistence::DatabaseStore;

/// Register the built-in tool contracts (idempotent upsert).
pub async fn seed_tool_contracts(store: &DatabaseStore) -> anyhow::Result<()> {
    for contract in veilway_mcp::applications::application_contracts() {
        store.upsert_tool_contract(&contract).await?;
        tracing::info!(tool = %contract.name, "seeded tool contract");
    }
    Ok(())
}
