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
        description: "Find applications available to this account. Supports optional keyword search (`query`), strict folder-segment prefix filtering (`group_prefix`), `type_id` filtering, and `limit`/`offset` pagination. Use the application ID, owner and connection source to distinguish applications with the same name. Pass --share with the selected shared source ID when opening a connection.".into(),
        input_schema: json!({
            "type": "object",
            "additionalProperties": false,
            "properties": {
                "query": {"type": "string", "maxLength": 128},
                "group_prefix": {"type": "string", "maxLength": 512},
                "type_id": {"type": "string", "maxLength": 128},
                "offset": {"type": "integer", "minimum": 0},
                "limit": {"type": "integer", "minimum": 1, "maximum": 200}
            }
        }),
        output_schema: json!({
            "type": "object",
            "required": ["applications"],
            "properties": {
                "applications": {
                    "type": "array",
                    "items": {
                        "type": "object",
                        "required": ["id", "name", "type_id", "operations"],
                        "properties": {
                            "id": {"type": "string"},
                            "name": {"type": "string"},
                            "type_id": {"type": "string"},
                            "operations": {"type": "array", "items": {"type": "string"}},
                            "connection_sources": connection_sources,
                            "owner_user_id": {"type": "string"},
                            "owner_display_name": {"type": "string"},
                            "group_path": {"type": "string"}
                        }
                    }
                }
            }
        }),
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
        output_schema: json!({"type":"object","required":["application_id","config_version","operations"],"properties":{"application_id":{"type":"string"},"type_id":{"type":"string"},"config_version":{"type":"integer"},"connection_sources":connection_sources,"operations":{"type":"array","items":{"type":"object","required":["operation","title","input_schema","output_schema"],"properties":{"operation":{"type":"string"},"action":{"type":"string"},"title":{"type":"string"},"description":{"type":"string"},"input_schema":{},"output_schema":{},"risk":{"type":"string"},"timeout_ms":{"type":"integer"}}}}}}),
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
    async fn list(&self, input: &Value, principal: &Principal) -> Result<Value, DomainError> {
        let obj = match input {
            Value::Null => None,
            Value::Object(map) => Some(map),
            _ => return Err(DomainError::validation("input must be an object")),
        };

        let query_needle = match obj.and_then(|map| map.get("query")) {
            None | Some(Value::Null) => None,
            Some(Value::String(raw)) => {
                if raw.chars().count() > 128 {
                    return Err(DomainError::validation(
                        "query must not exceed 128 characters",
                    ));
                }
                let trimmed = raw.trim();
                (!trimmed.is_empty()).then(|| trimmed.to_lowercase())
            }
            Some(_) => return Err(DomainError::validation("query must be a string")),
        };

        let group_prefix = match obj.and_then(|map| map.get("group_prefix")) {
            None | Some(Value::Null) => None,
            Some(Value::String(raw)) => {
                if raw.chars().count() > 512 {
                    return Err(DomainError::validation(
                        "group_prefix must not exceed 512 characters",
                    ));
                }
                let normalized = raw.trim().trim_matches('/');
                (!normalized.is_empty()).then(|| normalized.to_owned())
            }
            Some(_) => return Err(DomainError::validation("group_prefix must be a string")),
        };

        let type_id_filter = match obj.and_then(|map| map.get("type_id")) {
            None | Some(Value::Null) => None,
            Some(Value::String(raw)) => {
                if raw.chars().count() > APPLICATION_TYPE_ID_MAX {
                    return Err(DomainError::validation("type_id exceeds maximum length"));
                }
                let trimmed = raw.trim();
                (!trimmed.is_empty()).then(|| trimmed.to_owned())
            }
            Some(_) => return Err(DomainError::validation("type_id must be a string")),
        };

        let offset = match obj.and_then(|map| map.get("offset")) {
            None | Some(Value::Null) => 0usize,
            Some(value) => {
                let raw = value
                    .as_u64()
                    .ok_or_else(|| DomainError::validation("offset must be an integer >= 0"))?;
                usize::try_from(raw).unwrap_or(usize::MAX)
            }
        };

        let limit = match obj.and_then(|map| map.get("limit")) {
            None | Some(Value::Null) => None,
            Some(value) => {
                let raw = value.as_u64().ok_or_else(|| {
                    DomainError::validation("limit must be an integer between 1 and 200")
                })?;
                if !(1..=200).contains(&raw) {
                    return Err(DomainError::validation(
                        "limit must be an integer between 1 and 200",
                    ));
                }
                Some(raw as usize)
            }
        };

        let apps = self.store.accessible_applications(principal).await?;
        let filtered = apps.into_iter().filter(|app| {
            if let Some(expected_type) = &type_id_filter
                && &app.type_id != expected_type
            {
                return false;
            }
            if let Some(prefix) = &group_prefix {
                let matches_prefix = app
                    .group_path
                    .as_deref()
                    .is_some_and(|gp| gp == prefix || gp.starts_with(&format!("{prefix}/")));
                if !matches_prefix {
                    return false;
                }
            }
            if let Some(needle) = &query_needle {
                let matches_query = app.name.to_lowercase().contains(needle)
                    || app.type_id.to_lowercase().contains(needle)
                    || app
                        .group_path
                        .as_deref()
                        .is_some_and(|gp| gp.to_lowercase().contains(needle))
                    || app
                        .description
                        .as_deref()
                        .is_some_and(|desc| desc.to_lowercase().contains(needle));
                if !matches_query {
                    return false;
                }
            }
            true
        });

        let paged: Vec<ApplicationSummary> = match limit {
            Some(max_items) => filtered.skip(offset).take(max_items).collect(),
            None => filtered.skip(offset).collect(),
        };

        Ok(json!({"applications": paged.into_iter().map(|app| {
            let mut entry = json!({
                "id": app.id,
                "name": app.name,
                "type_id": app.type_id,
                "operations": [],
                "connection_sources": app.connection_sources,
                "owner_user_id": app.owner_user_id
            });
            if let Some(display_name) = app.owner_display_name {
                entry["owner_display_name"] = json!(display_name);
            }
            if let Some(group_path) = app.group_path {
                entry["group_path"] = json!(group_path);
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
        Ok(json!({
            "application_id": id,
            "type_id": app.type_id,
            "config_version": app.config_version.unwrap_or(1),
            "connection_sources": app.connection_sources,
            "operations": []
        }))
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
            "applications.list" => self.list(input, principal).await,
            "applications.describe" => self.describe(input, principal).await,
            other => Err(DomainError::not_found(format!("unknown tool '{other}'"))),
        }
    }
}

#[cfg(test)]
mod boundary_tests {
    use super::*;
    use crate::ResultProjector;

    struct FixtureStore {
        apps: Vec<ApplicationSummary>,
    }

    #[async_trait]
    impl ApplicationStore for FixtureStore {
        async fn accessible_applications(
            &self,
            _principal: &Principal,
        ) -> Result<Vec<ApplicationSummary>, DomainError> {
            Ok(self.apps.clone())
        }
    }

    fn principal() -> Principal {
        Principal {
            session_id: SessionId::new(),
            agent_id: AgentId::new(),
            workspace_id: WorkspaceId::new(),
            run_id: None,
            session_expires_at: time::OffsetDateTime::now_utc() + time::Duration::minutes(5),
        }
    }

    fn sample_app(
        name: &str,
        type_id: &str,
        group_path: Option<&str>,
        description: Option<&str>,
    ) -> ApplicationSummary {
        ApplicationSummary {
            id: ConnectorId::new(),
            name: name.into(),
            type_id: type_id.into(),
            operations: vec![],
            policy: ApplicationPolicy {
                enabled: true,
                max_duration_seconds: 60,
            },
            shared: false,
            config_version: Some(1),
            connection_state: Some("connected".into()),
            owner_user_id: Some(UserId::new()),
            owner_display_name: Some("Alice".into()),
            group_id: group_path.map(|_| ApplicationGroupId::new().to_string()),
            group_path: group_path.map(str::to_owned),
            description: description.map(str::to_owned),
            connection_sources: vec![ConnectionSource::Personal {
                workspace_id: WorkspaceId::new(),
            }],
            ..Default::default()
        }
    }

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

    #[tokio::test]
    async fn applications_list_supports_backward_compat_group_prefix_segment_boundary_query_type_and_pagination()
     {
        let list_contract = application_contracts()
            .into_iter()
            .find(|c| c.name == "applications.list")
            .unwrap();
        let store = Arc::new(FixtureStore {
            apps: vec![
                sample_app(
                    "prod-root-bastion",
                    "ssh-tunnel",
                    Some("Prod"),
                    Some("Primary entry bastion"),
                ),
                sample_app(
                    "orders-mysql",
                    "mysql-tunnel",
                    Some("Prod/Orders"),
                    Some("Core order ledger database"),
                ),
                sample_app(
                    "orders-core-ssh",
                    "ssh-tunnel",
                    Some("Prod/Orders/Core"),
                    None,
                ),
                sample_app(
                    "prod-backup-ssh",
                    "ssh-tunnel",
                    Some("ProdBackup"),
                    Some("Cold archive"),
                ),
                sample_app("ungrouped-redis", "redis-tunnel", None, None),
            ],
        });
        let executor = ApplicationExecutor::new(store);
        let p = principal();

        // 1. Empty `{}` returns all 5 items, omits `group_path` when ungrouped,
        //    never leaks `description`, and passes `ResultProjector`.
        let raw_all = executor
            .execute(&list_contract, &json!({}), &p)
            .await
            .unwrap();
        let projected_all = ResultProjector::project(&list_contract, raw_all).unwrap();
        let items = projected_all["applications"].as_array().unwrap();
        assert_eq!(items.len(), 5);
        assert_eq!(items[0]["group_path"], "Prod");
        assert_eq!(items[1]["group_path"], "Prod/Orders");
        assert!(items[4].get("group_path").is_none());
        assert!(!projected_all.to_string().contains("Core order ledger"));

        // 2. Strict path-segment boundary on `group_prefix` (with leading/trailing `/` trimmed):
        //    `"Prod"` and `"/Prod/"` match `"Prod"`, `"Prod/Orders"`, `"Prod/Orders/Core"`,
        //    and NEVER `"ProdBackup"`!
        for prefix in ["Prod", "/Prod/"] {
            let res = executor
                .execute(&list_contract, &json!({"group_prefix": prefix}), &p)
                .await
                .unwrap();
            let names: Vec<_> = res["applications"]
                .as_array()
                .unwrap()
                .iter()
                .map(|a| a["name"].as_str().unwrap())
                .collect();
            assert_eq!(
                names,
                vec!["prod-root-bastion", "orders-mysql", "orders-core-ssh"]
            );
        }

        // 3. `query` case-insensitive substring across name, group_path, type_id, and config.description.
        let by_desc = executor
            .execute(&list_contract, &json!({"query": "ORDER LEDGER"}), &p)
            .await
            .unwrap();
        assert_eq!(by_desc["applications"].as_array().unwrap().len(), 1);
        assert_eq!(by_desc["applications"][0]["name"], "orders-mysql");

        let by_group = executor
            .execute(&list_contract, &json!({"query": "orders/core"}), &p)
            .await
            .unwrap();
        assert_eq!(by_group["applications"].as_array().unwrap().len(), 1);
        assert_eq!(by_group["applications"][0]["name"], "orders-core-ssh");

        // Reject query > 128 chars.
        let too_long_query = "q".repeat(129);
        assert_eq!(
            executor
                .execute(&list_contract, &json!({"query": too_long_query}), &p)
                .await
                .unwrap_err()
                .code,
            ErrorCode::ValidationFailed
        );

        // 4. `type_id` exact match + `limit` & `offset` pagination.
        let ssh_page = executor
            .execute(
                &list_contract,
                &json!({"type_id": "ssh-tunnel", "offset": 1, "limit": 1}),
                &p,
            )
            .await
            .unwrap();
        let ssh_names: Vec<_> = ssh_page["applications"]
            .as_array()
            .unwrap()
            .iter()
            .map(|a| a["name"].as_str().unwrap())
            .collect();
        assert_eq!(ssh_names, vec!["orders-core-ssh"]);

        assert_eq!(
            executor
                .execute(&list_contract, &json!({"limit": 0}), &p)
                .await
                .unwrap_err()
                .code,
            ErrorCode::ValidationFailed
        );
        assert_eq!(
            executor
                .execute(&list_contract, &json!({"limit": 201}), &p)
                .await
                .unwrap_err()
                .code,
            ErrorCode::ValidationFailed
        );
    }
}
