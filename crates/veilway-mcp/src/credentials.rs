//! Credential management tools for Agent MCP discovery and blind enrollment.

use crate::ActionExecutor;
use async_trait::async_trait;
use serde_json::{Value, json};
use std::sync::Arc;
use veilway_domain::{
    ContractStatus, Credential, CredentialData, CredentialId, CredentialKind, DomainError,
    Idempotency, Principal, Risk, SideEffect, ToolContract, ids::ToolContractId,
    validate_credential_name,
};
use veilway_policy::CredentialVaultStore;

/// Built-in tool contracts for credential listing and enrollment.
pub fn credential_contracts() -> Vec<ToolContract> {
    vec![
        ToolContract {
            id: ToolContractId::new(),
            name: "credentials.list".into(),
            pack: "credentials".into(),
            contract_version: 1,
            title: "List available credentials in workspace".into(),
            description: "Fetch the list of stored credentials (id, name, kind, description) \
                          for the current workspace. Secret materials are never returned. \
                          Use this to discover reusable cluster keys or tokens before provisioning \
                          new targets."
                .into(),
            input_schema: json!({
                "type": "object",
                "additionalProperties": false
            }),
            output_schema: json!({
                "type": "object",
                "required": ["credentials"],
                "properties": {
                    "credentials": {
                        "type": "array",
                        "items": {
                            "type": "object",
                            "required": ["id", "name", "kind"],
                            "properties": {
                                "id": { "type": "string" },
                                "name": { "type": "string" },
                                "kind": { "type": "string" },
                                "description": { "type": ["string", "null"] }
                            }
                        }
                    }
                }
            }),
            risk: Risk::Read,
            side_effect: SideEffect::None,
            idempotency: Idempotency::NaturallyIdempotent,
            timeout_ms: 5000,
            max_output_bytes: 64 * 1024,
            resource_binding: None,
            connector_ref: "credentials".into(),
            output_profile: None,
            implementation: None,
            status: ContractStatus::Active,
            published_at: time::OffsetDateTime::now_utc(),
        },
        ToolContract {
            id: ToolContractId::new(),
            name: "credentials.create".into(),
            pack: "credentials".into(),
            contract_version: 1,
            title: "Store and enroll a new credential in workspace".into(),
            description: "Securely enroll a newly generated secret (password, keypair, token, or certificate) \
                          into the workspace vault. Returns the stable credential_id. The secret material is \
                          write-only and cannot be read back by agents. If a credential with the same name exists, \
                          returns a conflict error."
                .into(),
            input_schema: json!({
                "type": "object",
                "required": ["name", "kind", "data"],
                "additionalProperties": false,
                "properties": {
                    "name": { "type": "string", "minLength": 1, "maxLength": 80 },
                    "kind": {
                        "type": "string",
                        "enum": ["password", "keypair", "token", "certificate"]
                    },
                    "description": { "type": "string", "maxLength": 256 },
                    "data": {
                        "description": "Secret fields for the chosen kind. Password: password and optional username. Keypair: private_key, optional passphrase/public_key. Token: secret. Certificate: client_cert/private_key, optional ca_cert. This material is write-only.",
                        "oneOf": [
                            {"type":"object", "required":["password"], "additionalProperties":false, "properties": {
                                "type":{"const":"password"}, "password":{"type":"string","minLength":1}, "username":{"type":"string","maxLength":128}
                            }},
                            {"type":"object", "required":["private_key"], "additionalProperties":false, "properties": {
                                "type":{"const":"keypair"}, "private_key":{"type":"string","minLength":1}, "passphrase":{"type":"string","maxLength":512}, "public_key":{"type":"string","maxLength":8192}
                            }},
                            {"type":"object", "required":["secret"], "additionalProperties":false, "properties": {
                                "type":{"const":"token"}, "secret":{"type":"string","minLength":1}
                            }},
                            {"type":"object", "required":["client_cert","private_key"], "additionalProperties":false, "properties": {
                                "type":{"const":"certificate"}, "client_cert":{"type":"string","minLength":1}, "private_key":{"type":"string","minLength":1}, "ca_cert":{"type":"string"}
                            }}
                        ]
                    }
                }
            }),
            output_schema: json!({
                "type": "object",
                "required": ["credential_id", "name", "kind"],
                "properties": {
                    "credential_id": { "type": "string" },
                    "id": { "type": "string" },
                    "name": { "type": "string" },
                    "kind": { "type": "string" }
                }
            }),
            risk: Risk::Write,
            side_effect: SideEffect::None,
            idempotency: Idempotency::NotIdempotent,
            timeout_ms: 10000,
            max_output_bytes: 16 * 1024,
            resource_binding: None,
            connector_ref: "credentials".into(),
            output_profile: None,
            implementation: None,
            status: ContractStatus::Active,
            published_at: time::OffsetDateTime::now_utc(),
        },
    ]
}

/// Executor for credential tools (`credentials.list` and `credentials.create`).
pub struct CredentialExecutor {
    fallback: Arc<dyn ActionExecutor>,
    store: Arc<dyn CredentialVaultStore>,
}

impl CredentialExecutor {
    pub fn new(fallback: Arc<dyn ActionExecutor>, store: Arc<dyn CredentialVaultStore>) -> Self {
        Self { fallback, store }
    }
}

#[async_trait]
impl ActionExecutor for CredentialExecutor {
    async fn execute_audited(
        &self,
        contract: &ToolContract,
        input: &Value,
        principal: &Principal,
    ) -> Result<crate::executor::ExecutedAction, DomainError> {
        if contract.name.starts_with("credentials.") {
            return Ok(crate::executor::ExecutedAction {
                result: self.execute(contract, input, principal).await?,
                audit_input: None,
            });
        }
        self.fallback
            .execute_audited(contract, input, principal)
            .await
    }
    async fn execute(
        &self,
        contract: &ToolContract,
        input: &Value,
        principal: &Principal,
    ) -> Result<Value, DomainError> {
        if contract.name == "credentials.list" {
            let list = self.store.list_credentials(principal.workspace_id).await?;
            return Ok(json!({
                "credentials": list.into_iter().map(|c| json!({
                    "id": c.id.to_string(),
                    "name": c.name,
                    "kind": c.kind.to_string(),
                    "description": c.description,
                })).collect::<Vec<_>>()
            }));
        }

        if contract.name == "credentials.create" {
            let name = input
                .get("name")
                .and_then(|v| v.as_str())
                .ok_or_else(|| DomainError::validation("name is required"))?;
            validate_credential_name(name)?;

            let kind_str = input
                .get("kind")
                .and_then(|v| v.as_str())
                .ok_or_else(|| DomainError::validation("kind is required"))?;
            let kind = match kind_str {
                "password" => CredentialKind::Password,
                "keypair" => CredentialKind::Keypair,
                "token" => CredentialKind::Token,
                "certificate" => CredentialKind::Certificate,
                _ => return Err(DomainError::validation("invalid credential kind")),
            };

            let description = input
                .get("description")
                .and_then(|v| v.as_str())
                .map(String::from);

            let data_raw = input
                .get("data")
                .ok_or_else(|| DomainError::validation("data is required"))?;

            let mut data_val = data_raw.clone();
            if let Some(obj) = data_val.as_object_mut()
                && !obj.contains_key("type")
            {
                obj.insert("type".to_string(), Value::String(kind.to_string()));
            }

            let data: CredentialData = serde_json::from_value(data_val)
                .map_err(|_| DomainError::validation("invalid credential data"))?;

            if data.kind() != kind {
                return Err(DomainError::validation(
                    "data does not match specified credential kind",
                ));
            }
            data.validate()?;

            let now = time::OffsetDateTime::now_utc();
            let cred_id = CredentialId::new();
            let cred = Credential {
                id: cred_id,
                workspace_id: principal.workspace_id,
                name: name.to_string(),
                kind,
                description,
                created_by: format!("agent:{}", principal.agent_id),
                created_at: now,
                updated_at: now,
            };

            self.store.create_credential(&cred, &data).await?;

            return Ok(json!({
                "credential_id": format!("cred_{cred_id}"),
                "id": cred_id.to_string(),
                "name": cred.name,
                "kind": cred.kind.to_string(),
            }));
        }

        self.fallback.execute(contract, input, principal).await
    }
}
