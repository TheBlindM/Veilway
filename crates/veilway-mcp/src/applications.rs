//! Discovery for application connections authorized to the current device.

use crate::ActionExecutor;
use async_trait::async_trait;
use serde_json::{Value, json};
use std::sync::Arc;
use veilway_domain::*;
use veilway_policy::ApplicationStore;

/// Contract version for the generic application result envelope.
pub const APPLICATION_TOOL_CONTRACT_VERSION: u32 = 2;

pub fn application_contracts() -> Vec<ToolContract> {
    let connection_sources = json!({
        "type": "array",
        "items": {
            "type": "object",
            "required": ["kind", "workspace_id"],
            "properties": {
                "kind": {"enum": ["personal", "shared"]},
                "workspace_id": {"type": "string"},
                "share_id": {"type": "string"},
                "workspace_slug": {"type": "string"},
                "workspace_name": {"type": "string"}
            }
        }
    });
    let list = ToolContract {
        id: ToolContractId::new(),
        name: "applications.list".into(),
        pack: "applications".into(),
        contract_version: APPLICATION_TOOL_CONTRACT_VERSION,
        title: "List authorized applications".into(),
        description: "Find applications available to this account. Use the application ID, owner and connection source to distinguish applications with the same name. Pass --share with the selected shared source ID when opening a connection.".into(),
        input_schema: json!({"type":"object","additionalProperties":false}),
        output_schema: json!({"type":"object","required":["applications"],"properties":{"applications":{"type":"array","items":{"type":"object","required":["id","name","type_id","operations"],"properties":{"id":{"type":"string"},"name":{"type":"string"},"type_id":{"type":"string"},"access_summary":{"type":"object"},"operations":{"type":"array","items":{"type":"string"}},"connection_sources":connection_sources,"jumpserver_mode":{"type":"string","enum":["direct","inventory"]},"owner_user_id":{"type":"string"},"owner_display_name":{"type":"string"}}}}}}),
        risk: Risk::Read,
        side_effect: SideEffect::None,
        idempotency: Idempotency::NaturallyIdempotent,
        timeout_ms: 5000,
        max_output_bytes: 256 * 1024,
        resource_binding: None,
        connector_ref: "applications".into(),
        output_profile: None,
        implementation: None,
        status: ContractStatus::Active,
        published_at: time::OffsetDateTime::now_utc(),
    };
    let describe = ToolContract {
        id: ToolContractId::new(),
        name: "applications.describe".into(),
        pack: "applications".into(),
        contract_version: APPLICATION_TOOL_CONTRACT_VERSION,
        title: "Describe an authorized application".into(),
        description: "Describe the authorized connection sources for one application. Configuration and credentials are never returned.".into(),
        input_schema: json!({"type":"object","required":["application_id"],"additionalProperties":false,"properties":{"application_id":{"type":"string","minLength":1,"maxLength":64}}}),
        output_schema: json!({"type":"object","required":["application_id","config_version","operations"],"properties":{"application_id":{"type":"string"},"type_id":{"type":"string"},"config_version":{"type":"integer"},"connection_sources":connection_sources,"jumpserver_mode":{"type":"string","enum":["direct","inventory"]},"access_summary":{"type":"object"},"operations":{"type":"array","items":{"type":"object","required":["operation","title","input_schema","output_schema"],"properties":{"operation":{"type":"string"},"action":{"type":"string"},"title":{"type":"string"},"description":{"type":"string"},"input_schema":{},"output_schema":{},"risk":{"type":"string"},"timeout_ms":{"type":"integer"}}}}}}),
        risk: Risk::Read,
        side_effect: SideEffect::None,
        idempotency: Idempotency::NaturallyIdempotent,
        timeout_ms: 5000,
        max_output_bytes: 256 * 1024,
        resource_binding: Some("application_id".into()),
        connector_ref: "applications".into(),
        output_profile: None,
        implementation: None,
        status: ContractStatus::Active,
        published_at: time::OffsetDateTime::now_utc(),
    };
    vec![list, describe]
}

pub struct ApplicationExecutor {
    store: Arc<dyn ApplicationStore>,
}

impl ApplicationExecutor {
    pub fn new(store: Arc<dyn ApplicationStore>) -> Self {
        Self { store }
    }
}

impl ApplicationExecutor {
    async fn list(&self, principal: &Principal) -> Result<Value, DomainError> {
        let apps = self.store.accessible_applications(principal).await?;
        Ok(json!({"applications": apps.into_iter().map(|app| {
            let mut entry = json!({
                "id": app.id,
                "name": app.name,
                "type_id": app.type_id,
                "operations": [],
                "connection_sources": app.connection_sources,
                "owner_user_id": app.owner_user_id
            });
            if let Some(summary)=app.access_summary {
                entry["access_summary"]=summary;
            }
            if let Some(mode) = app.jumpserver_mode {
                entry["jumpserver_mode"] = json!(mode);
            }
            if let Some(display_name) = app.owner_display_name {
                entry["owner_display_name"] = json!(display_name);
            }
            entry
        }).collect::<Vec<_>>()}))
    }

    async fn describe(&self, input: &Value, principal: &Principal) -> Result<Value, DomainError> {
        let id: ConnectorId = input["application_id"]
            .as_str()
            .ok_or_else(|| DomainError::validation("application_id is required"))?
            .parse()
            .map_err(|_| DomainError::validation("invalid application_id"))?;
        let apps = self.store.accessible_applications(principal).await?;
        let app = apps.into_iter().find(|app| app.id == id).ok_or_else(|| {
            DomainError::capability_denied("application is unavailable or not authorized")
        })?;
        let mut entry = json!({
            "application_id": id,
            "type_id": app.type_id,
            "config_version": app.config_version.unwrap_or(1),
            "connection_sources": app.connection_sources,
            "operations": []
        });
        if let Some(mode) = app.jumpserver_mode {
            entry["jumpserver_mode"] = json!(mode);
        }
        if let Some(summary) = app.access_summary {
            entry["access_summary"] = summary;
        }
        Ok(entry)
    }
}

#[async_trait]
impl ActionExecutor for ApplicationExecutor {
    async fn execute(
        &self,
        contract: &ToolContract,
        input: &Value,
        principal: &Principal,
    ) -> Result<Value, DomainError> {
        match contract.name.as_str() {
            "applications.list" => self.list(principal).await,
            "applications.describe" => self.describe(input, principal).await,
            other => Err(DomainError::not_found(format!("unknown tool '{other}'"))),
        }
    }
}

#[cfg(test)]
mod boundary_tests {
    #[test]
    fn application_tools_only_discover_connections_and_never_execute_commands() {
        let contracts = super::application_contracts();
        let names: Vec<_> = contracts
            .iter()
            .map(|contract| contract.name.as_str())
            .collect();
        assert_eq!(names, ["applications.list", "applications.describe"]);
        for contract in contracts {
            assert!(contract.input_schema["properties"].get("command").is_none());
        }
    }
}
