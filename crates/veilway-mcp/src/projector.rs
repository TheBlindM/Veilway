//! Result projection: the single module allowed to turn internal execution
//! results into agent-visible MCP content.
//!
//! Pipeline (docs/05-mcp-design.md §2.5, §6.2):
//! 1. validate against the contract's output schema,
//! 2. keep only schema-declared properties (field allowlist),
//! 3. recursively scrub secret patterns,
//! 4. enforce `max_output_bytes`.

use crate::sanitizer::scrub_value;
use serde_json::Value;
use veilway_domain::{DomainError, ErrorCode, ToolContract};

pub struct ResultProjector;

impl ResultProjector {
    pub fn project(contract: &ToolContract, internal: Value) -> Result<Value, DomainError> {
        // 1. Field allowlist: keep only properties declared by the output
        //    schema. This drops upstream fields the contract never promised
        //    (e.g. `internal_note`) before they can leak.
        let mut projected = allowlist_fields(internal, &contract.output_schema);

        // 2. Validate against output schema.
        validate_output(contract, &projected)?;

        // 3. Scrub secrets in remaining values.
        scrub_value(&mut projected);

        // 4. Enforce size limit.
        let serialized = serde_json::to_vec(&projected).map_err(|_| DomainError::internal())?;
        if serialized.len() > contract.max_output_bytes as usize {
            return Err(DomainError::new(
                ErrorCode::Internal,
                "projected result exceeds size limit",
            ));
        }
        Ok(projected)
    }
}

fn allowlist_fields(value: Value, schema: &Value) -> Value {
    let Some(props) = schema.get("properties").and_then(|p| p.as_object()) else {
        return value;
    };
    let Value::Object(mut map) = value else {
        return value;
    };
    map.retain(|k, _| props.contains_key(k));
    Value::Object(map)
}

fn validate_output(contract: &ToolContract, value: &Value) -> Result<(), DomainError> {
    let validator = jsonschema::validator_for(&contract.output_schema).map_err(|e| {
        tracing::error!(error = %e, "invalid output schema on contract {}", contract.name);
        DomainError::internal()
    })?;
    if validator.is_valid(value) {
        Ok(())
    } else {
        tracing::warn!(tool = %contract.name, "upstream result failed output schema validation");
        Err(DomainError::new(
            ErrorCode::Internal,
            "upstream result did not match the declared output schema",
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use time::OffsetDateTime;
    use veilway_domain::ids::ToolContractId;
    use veilway_domain::*;

    fn contract() -> ToolContract {
        ToolContract {
            id: ToolContractId::new(),
            name: "customer.summary.read".into(),
            pack: "crm-reader".into(),
            contract_version: 1,
            title: "t".into(),
            description: "d".into(),
            input_schema: serde_json::json!({"type":"object"}),
            output_schema: serde_json::json!({
                "type": "object",
                "required": ["customer_id", "status"],
                "properties": {
                    "customer_id": {"type": "string"},
                    "display_name": {"type": "string"},
                    "status": {"type": "string", "enum": ["active","inactive","unknown"]},
                    "tier": {"type": "string"}
                }
            }),
            risk: Risk::Read,
            side_effect: SideEffect::None,
            idempotency: Idempotency::NaturallyIdempotent,
            timeout_ms: 3000,
            max_output_bytes: 4096,
            resource_binding: Some("customer_id".into()),
            connector_ref: "mock-customer-api".into(),
            output_profile: Some("redact-pii".into()),
            implementation: None,
            status: ContractStatus::Active,
            published_at: OffsetDateTime::now_utc(),
        }
    }

    #[test]
    fn projection_drops_undeclared_fields_and_scrubs() {
        let c = contract();
        let internal = serde_json::json!({
            "customer_id": "cust_001",
            "display_name": "Ada Lovelace",
            "status": "active",
            "tier": "enterprise",
            "email": "ada@example.com",
            "internal_note": "password=hunter2",
        });
        let out = ResultProjector::project(&c, internal).unwrap();
        let s = serde_json::to_string(&out).unwrap();
        assert!(s.contains("cust_001"));
        assert!(!s.contains("internal_note"));
        assert!(!s.contains("hunter2"));
        assert!(!s.contains("ada@example.com")); // not in schema -> dropped
    }

    #[test]
    fn projection_rejects_schema_violation() {
        let c = contract();
        let bad = serde_json::json!({
            "customer_id": "cust_001",
            "status": "not-a-valid-status",
        });
        let err = ResultProjector::project(&c, bad).unwrap_err();
        assert_eq!(err.code, ErrorCode::Internal);
    }
}
