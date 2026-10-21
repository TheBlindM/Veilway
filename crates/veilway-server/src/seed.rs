//! Seed data for the tracer bullet: the first fixed Tool Contract
//! (`customer.summary.read`) from docs/05-mcp-design.md §8.

use time::OffsetDateTime;
use veilway_domain::{
    ContractStatus, Idempotency, Risk, SideEffect, ToolContract, ids::ToolContractId,
};
use veilway_persistence::DatabaseStore;

/// Register the built-in tool contracts (idempotent upsert).
pub async fn seed_tool_contracts(store: &DatabaseStore) -> anyhow::Result<()> {
    for contract in veilway_mcp::applications::application_contracts() {
        store.upsert_tool_contract(&contract).await?;
    }
    for contract in veilway_mcp::credentials::credential_contracts() {
        store.upsert_tool_contract(&contract).await?;
    }
    let contract = ToolContract {
        id: ToolContractId::new(),
        name: "customer.summary.read".into(),
        pack: "crm-reader".into(),
        contract_version: 1,
        title: "Read customer summary".into(),
        description: "Read the authorized summary for one customer. Input: customer_id \
                      matching `^cust_[a-z0-9_]+$`. Returns the customer's id, display \
                      name, status and tier. Never returns credentials, tokens or \
                      internal notes."
            .into(),
        input_schema: serde_json::json!({
            "type": "object",
            "required": ["customer_id"],
            "additionalProperties": false,
            "properties": {
                "customer_id": {
                    "type": "string",
                    "pattern": "^cust_[a-z0-9_]+$"
                }
            }
        }),
        output_schema: serde_json::json!({
            "type": "object",
            "required": ["customer_id", "status"],
            "properties": {
                "customer_id": { "type": "string" },
                "display_name": { "type": "string" },
                "status": { "type": "string", "enum": ["active", "inactive", "unknown"] },
                "tier": { "type": "string" }
            }
        }),
        risk: Risk::Read,
        side_effect: SideEffect::None,
        idempotency: Idempotency::NaturallyIdempotent,
        timeout_ms: 3000,
        max_output_bytes: 8192,
        resource_binding: Some("customer_id".into()),
        connector_ref: "mock-customer-api".into(),
        output_profile: Some("redact-pii".into()),
        implementation: None,
        status: ContractStatus::Active,
        published_at: OffsetDateTime::now_utc(),
    };
    store.upsert_tool_contract(&contract).await?;
    tracing::info!(tool = %contract.name, "seeded tool contract");

    // deploy.image.pull: pull a container image on an SSH target using ACR
    // credentials held by the broker. Write-side operation.
    let deploy_contract = ToolContract {
        id: ToolContractId::new(),
        name: "deploy.image.pull".into(),
        pack: "deploy".into(),
        contract_version: 1,
        title: "Pull container image on a remote host".into(),
        description: "SSH to a configured target and run the fixed login/pull/logout \
                      template for an allow-listed container image. Both the SSH and \
                      registry credentials stay inside the trust domain."
            .into(),
        input_schema: serde_json::json!({
            "type": "object",
            "properties": {
                "target": {"type": "string", "description": "configured SSH target name"},
                "image": {"type": "string", "description": "registry/repo:tag"},
                "credential": {"type": "string", "description": "registry credential name (default: 'default')"}
            },
            "required": ["target", "image"],
            "additionalProperties": false
        }),
        output_schema: serde_json::json!({
            "type": "object",
            "properties": {
                "target": {"type": "string"},
                "image": {"type": "string"},
                "status": {"type": "string"},
                "step": {"type": "string"},
                "output_tail": {"type": "string"}
            },
            "required": ["target", "image", "status"]
        }),
        risk: Risk::Write,
        side_effect: SideEffect::External,
        idempotency: Idempotency::NaturallyIdempotent,
        timeout_ms: 120_000,
        max_output_bytes: 16_384,
        resource_binding: None,
        connector_ref: "ssh-executor".into(),
        output_profile: Some("scrub-secrets".into()),
        implementation: None,
        status: ContractStatus::Active,
        published_at: OffsetDateTime::now_utc(),
    };
    store.upsert_tool_contract(&deploy_contract).await?;
    tracing::info!(tool = %deploy_contract.name, "seeded tool contract");
    Ok(())
}
