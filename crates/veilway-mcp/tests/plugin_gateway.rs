use async_trait::async_trait;
use base64::Engine;
use ed25519_dalek::{Signer, SigningKey};
use serde_json::{Value, json};
use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};
use time::OffsetDateTime;
use veilway_domain::{
    AgentId, AuditEvent, AuditSink, Capability, CapabilityId, ContractStatus, Decision,
    DomainError, ErrorCode, ExecutionDenied, Idempotency, Principal, Risk, SessionId, SideEffect,
    ToolContract, ToolContractId, WorkspaceId,
};
use veilway_mcp::{
    ActionExecutor, JsonRpcRequest, McpGateway, PluginAwareCatalog, PluginAwareExecutor,
    ToolCatalog,
};
use veilway_plugin::{
    MockPluginHost, PLUGIN_API_VERSION, PluginAction, PluginArtifactDescriptor, PluginBinding,
    PluginManifest, PluginPack, PluginPackageEnvelope, PluginPermissions, PluginRegistry,
    PluginSignature, PluginSurface, PluginTrustStore, VerifiedPluginPackage,
    package_signing_payload, sha256_digest, verify_package,
};
use veilway_policy::{CapabilityAuthorizer, CapabilityStore, ExecutionContext, Intent, evaluate};

#[derive(Clone)]
struct TestCapabilities(Arc<Mutex<Vec<Capability>>>);

#[async_trait]
impl CapabilityStore for TestCapabilities {
    async fn admit_execution(
        &self,
        principal: &Principal,
        intent: &Intent,
        context: ExecutionContext<'_>,
    ) -> Result<Decision, ExecutionDenied> {
        let capabilities = self.0.lock().expect("capability lock");
        let decision = evaluate(
            principal,
            intent,
            context,
            &capabilities,
            OffsetDateTime::now_utc(),
        );
        if !decision.allow {
            return Err(ExecutionDenied::new(
                DomainError::capability_denied("test capability denied"),
                decision.capability_id,
            ));
        }
        if decision.approval_required {
            return Err(ExecutionDenied::new(
                DomainError::new(ErrorCode::ApprovalRequired, "approval required"),
                decision.capability_id,
            ));
        }
        if capabilities.iter().any(|cap| {
            Some(cap.id) == decision.capability_id && cap.rate_limit_per_minute.is_some()
        }) {
            // This plugin fixture has only unlimited grants. A finite budget
            // requires the real database contract; never fake quota admission.
            return Err(ExecutionDenied::new(
                DomainError::internal(),
                decision.capability_id,
            ));
        }
        Ok(decision)
    }

    async fn capabilities_for_workspace(
        &self,
        workspace_id: WorkspaceId,
    ) -> Result<Vec<Capability>, DomainError> {
        Ok(self
            .0
            .lock()
            .expect("capability lock")
            .iter()
            .filter(|c| c.workspace_id == workspace_id)
            .cloned()
            .collect())
    }
}

struct EmptyCatalog;

#[async_trait]
impl ToolCatalog for EmptyCatalog {
    async fn visible_tools(
        &self,
        _principal: &Principal,
    ) -> Result<Vec<ToolContract>, DomainError> {
        Ok(Vec::new())
    }

    async fn resolve(&self, _name: &str) -> Result<Option<ToolContract>, DomainError> {
        Ok(None)
    }
}

#[derive(Clone)]
struct MutableCatalog(Arc<Mutex<Vec<ToolContract>>>);

#[async_trait]
impl ToolCatalog for MutableCatalog {
    async fn visible_tools(
        &self,
        _principal: &Principal,
    ) -> Result<Vec<ToolContract>, DomainError> {
        Ok(self.0.lock().expect("catalog lock").clone())
    }

    async fn resolve(&self, name: &str) -> Result<Option<ToolContract>, DomainError> {
        Ok(self
            .0
            .lock()
            .expect("catalog lock")
            .iter()
            .find(|contract| contract.name == name)
            .cloned())
    }
}

fn test_principal() -> Principal {
    Principal {
        session_id: SessionId::new(),
        agent_id: AgentId::new(),
        workspace_id: WorkspaceId::new(),
        run_id: Some("pagination-test".into()),
        session_expires_at: OffsetDateTime::now_utc() + time::Duration::minutes(10),
    }
}

fn test_contract(name: &str) -> ToolContract {
    ToolContract {
        id: ToolContractId::new(),
        name: name.into(),
        pack: "test".into(),
        contract_version: 1,
        title: name.into(),
        description: "test contract".into(),
        input_schema: json!({"type": "object"}),
        output_schema: json!({"type": "object"}),
        risk: Risk::Read,
        side_effect: SideEffect::None,
        idempotency: Idempotency::NaturallyIdempotent,
        timeout_ms: 1_000,
        max_output_bytes: 4_096,
        resource_binding: None,
        connector_ref: "test".into(),
        output_profile: None,
        implementation: None,
        status: ContractStatus::Active,
        published_at: OffsetDateTime::now_utc(),
    }
}

struct UnusedCoreExecutor;

#[async_trait]
impl ActionExecutor for UnusedCoreExecutor {
    async fn execute(
        &self,
        _contract: &ToolContract,
        _input: &Value,
        _principal: &Principal,
    ) -> Result<Value, DomainError> {
        Err(DomainError::internal())
    }
}

#[derive(Default)]
struct CollectAudit(Mutex<Vec<AuditEvent>>);

#[async_trait]
impl AuditSink for CollectAudit {
    async fn record(&self, event: AuditEvent) -> Result<(), DomainError> {
        self.0.lock().expect("audit lock").push(event);
        Ok(())
    }
}

fn plugin_manifest() -> PluginManifest {
    PluginManifest {
        id: "com.example.crm".into(),
        version: "1.0.0".into(),
        plugin_api: PLUGIN_API_VERSION.into(),
        namespace: "crm".into(),
        display_name: "Example CRM".into(),
        publisher: "example".into(),
        permissions: PluginPermissions::default(),
        packs: vec![PluginPack {
            id: "reader".into(),
            surface: PluginSurface::Direct,
            tools: vec!["customer.read".into()],
        }],
        actions: vec![PluginAction {
            id: "customer.read".into(),
            contract_version: 1,
            title: "Read customer".into(),
            description: "Read one bounded customer record.".into(),
            input_schema: json!({
                "type": "object",
                "required": ["customer_id"],
                "additionalProperties": false,
                "properties": { "customer_id": { "type": "string" } }
            }),
            output_schema: json!({
                "type": "object",
                "required": ["customer_id", "status"],
                "properties": {
                    "customer_id": { "type": "string" },
                    "status": { "type": "string" }
                }
            }),
            risk: Risk::Read,
            side_effect: SideEffect::None,
            idempotency: Idempotency::NaturallyIdempotent,
            timeout_ms: 1_000,
            max_output_bytes: 4_096,
            resource_binding: Some("customer_id".into()),
            connector: "crm-api".into(),
            output_profile: Some("allowlisted-customer".into()),
        }],
    }
}

fn verified_package(manifest: PluginManifest) -> VerifiedPluginPackage {
    let runtime = b"mock-runtime";
    let sbom = br#"{"bomFormat":"CycloneDX","specVersion":"1.5"}"#;
    let artifact_digest = format!("sha256:{}", "3".repeat(64));
    let artifact = PluginArtifactDescriptor {
        reference: format!("oci://registry.example.test/plugins/crm@{artifact_digest}"),
        artifact_digest,
        manifest_digest: sha256_digest(&serde_json::to_vec(&manifest).unwrap()),
        runtime_digest: sha256_digest(runtime),
        sbom_digest: sha256_digest(sbom),
    };
    let key = SigningKey::from_bytes(&[5; 32]);
    let signature = key.sign(&package_signing_payload(&manifest, &artifact).unwrap());
    let envelope = PluginPackageEnvelope {
        manifest,
        artifact,
        signature: PluginSignature {
            key_id: "test-key".into(),
            algorithm: "ed25519".into(),
            value: base64::engine::general_purpose::STANDARD.encode(signature.to_bytes()),
        },
    };
    let mut trust = PluginTrustStore::new();
    trust
        .add_ed25519_key("test-key", key.verifying_key().as_bytes())
        .unwrap();
    verify_package(envelope, runtime, sbom, &trust).unwrap()
}

fn request(id: i64, method: &str, params: Value) -> JsonRpcRequest {
    JsonRpcRequest {
        jsonrpc: "2.0".into(),
        id: Some(json!(id)),
        method: method.into(),
        params,
    }
}

#[tokio::test]
async fn plugin_action_is_bound_authorized_projected_and_revoked_at_call_time() {
    let workspace_id = WorkspaceId::new();
    let principal = Principal {
        session_id: SessionId::new(),
        agent_id: AgentId::new(),
        workspace_id,
        run_id: Some("plugin-tracer".into()),
        session_expires_at: OffsetDateTime::now_utc() + time::Duration::minutes(10),
    };
    let capabilities = TestCapabilities(Arc::new(Mutex::new(vec![Capability {
        revoked_at: None,
        id: CapabilityId::new(),
        workspace_id,
        agent_id: Some(principal.agent_id),
        tool_patterns: vec!["crm.customer.read".into()],
        resource_constraints: BTreeMap::from([("customer_id".into(), vec!["cust_1".into()])]),
        rate_limit_per_minute: None,
        approval_required: Vec::new(),
        expires_at: OffsetDateTime::now_utc() + time::Duration::minutes(10),
        created_at: OffsetDateTime::now_utc(),
    }])));

    let host = Arc::new(MockPluginHost::new());
    host.set_result(
        "com.example.crm",
        "customer.read",
        json!({
            "customer_id": "cust_1",
            "status": "active",
            "access_token": "sk-this-must-never-reach-the-agent"
        }),
    )
    .await;
    let plugins = Arc::new(PluginRegistry::new(host));
    plugins
        .install_verified(verified_package(plugin_manifest()))
        .await
        .unwrap();
    plugins.enable("com.example.crm").await.unwrap();
    plugins
        .bind_workspace_for(
            "com.example.crm",
            PluginBinding {
                workspace_id,
                packs: vec!["reader".into()],
                connections: Default::default(),
                credential_refs: BTreeMap::from([(
                    "crm-account".into(),
                    "credential-ref-only".into(),
                )]),
            },
        )
        .await
        .unwrap();

    let plugin_source: Arc<dyn veilway_plugin::PluginActionSource> = plugins.clone();
    let caps_port: Arc<dyn CapabilityStore> = Arc::new(capabilities.clone());
    let catalog: Arc<dyn ToolCatalog> = Arc::new(PluginAwareCatalog::new(
        Arc::new(EmptyCatalog),
        plugin_source.clone(),
        caps_port,
    ));
    let executor: Arc<dyn ActionExecutor> = Arc::new(PluginAwareExecutor::new(
        Arc::new(UnusedCoreExecutor),
        plugin_source,
    ));
    let audit = Arc::new(CollectAudit::default());
    let gateway = McpGateway::new(
        catalog,
        Arc::new(CapabilityAuthorizer::new(capabilities)),
        executor,
        audit.clone(),
    );

    let listed = gateway
        .handle(&principal, request(1, "tools/list", json!({})))
        .await
        .unwrap();
    let listed_value = serde_json::to_value(listed).unwrap();
    assert_eq!(
        listed_value["result"]["tools"][0]["name"],
        "crm.customer.read"
    );
    let initial_revision = listed_value["result"]["_meta"]["veilway"]["catalogRevision"]
        .as_str()
        .unwrap()
        .to_string();

    let called = gateway
        .handle(
            &principal,
            request(
                2,
                "tools/call",
                json!({
                    "name": "crm.customer.read",
                    "arguments": { "customer_id": "cust_1" }
                }),
            ),
        )
        .await
        .unwrap();
    let called_value = serde_json::to_value(called).unwrap();
    assert_eq!(called_value["result"]["isError"], false);
    assert_eq!(
        called_value["result"]["structuredContent"]["customer_id"],
        "cust_1"
    );
    let encoded = called_value.to_string();
    assert!(!encoded.contains("access_token"));
    assert!(!encoded.contains("sk-this-must-never"));
    let implementation = audit.0.lock().unwrap()[0].implementation.clone().unwrap();
    assert_eq!(implementation.kind, "plugin");
    assert_eq!(implementation.id, "com.example.crm");
    assert_eq!(implementation.version, "1.0.0");
    assert_eq!(
        implementation.artifact_digest.as_deref(),
        Some(format!("sha256:{}", "3".repeat(64)).as_str())
    );
    assert_eq!(implementation.signer_key_id.as_deref(), Some("test-key"));

    // The Agent may cache the old tool name. Disabling must revoke both
    // discovery and execution immediately, independently of that cache.
    plugins.disable("com.example.crm").await.unwrap();
    let listed_after_disable = gateway
        .handle(&principal, request(3, "tools/list", json!({})))
        .await
        .unwrap();
    let listed_after_disable_value = serde_json::to_value(listed_after_disable).unwrap();
    assert_ne!(
        listed_after_disable_value["result"]["_meta"]["veilway"]["catalogRevision"],
        initial_revision
    );
    let stale_call = gateway
        .handle(
            &principal,
            request(
                4,
                "tools/call",
                json!({
                    "name": "crm.customer.read",
                    "arguments": { "customer_id": "cust_1" }
                }),
            ),
        )
        .await
        .unwrap();
    let stale_value = serde_json::to_value(stale_call).unwrap();
    assert_eq!(stale_value["result"]["isError"], true);
    assert_eq!(audit.0.lock().unwrap().len(), 2);
}

#[tokio::test]
async fn tools_list_cursor_is_opaque_paged_and_bound_to_principal_and_catalog_revision() {
    let principal = test_principal();
    let contracts = Arc::new(Mutex::new(vec![
        test_contract("alpha.read"),
        test_contract("beta.read"),
    ]));
    let catalog: Arc<dyn ToolCatalog> = Arc::new(MutableCatalog(contracts.clone()));
    let capabilities = Arc::new(TestCapabilities(Arc::new(Mutex::new(Vec::new()))));
    let gateway = McpGateway::new(
        catalog,
        Arc::new(CapabilityAuthorizer::new(capabilities)),
        Arc::new(UnusedCoreExecutor),
        Arc::new(CollectAudit::default()),
    );

    let first = gateway
        .handle(&principal, request(10, "tools/list", json!({ "limit": 1 })))
        .await
        .unwrap();
    let first_value = serde_json::to_value(first).unwrap();
    assert_eq!(first_value["result"]["tools"].as_array().unwrap().len(), 1);
    assert_eq!(first_value["result"]["tools"][0]["name"], "alpha.read");
    let cursor = first_value["result"]["nextCursor"]
        .as_str()
        .expect("first page has a next cursor")
        .to_owned();
    let revision = first_value["result"]["_meta"]["veilway"]["catalogRevision"]
        .as_str()
        .unwrap()
        .to_owned();

    let second = gateway
        .handle(
            &principal,
            request(11, "tools/list", json!({ "limit": 1, "cursor": cursor })),
        )
        .await
        .unwrap();
    let second_value = serde_json::to_value(second).unwrap();
    assert_eq!(second_value["result"]["tools"][0]["name"], "beta.read");
    assert!(second_value["result"].get("nextCursor").is_none());
    assert_eq!(
        second_value["result"]["_meta"]["veilway"]["catalogRevision"],
        revision
    );

    let mut different_session = principal.clone();
    different_session.session_id = SessionId::new();
    let wrong_principal = gateway
        .handle(
            &different_session,
            request(
                12,
                "tools/list",
                json!({ "limit": 1, "cursor": first_value["result"]["nextCursor"] }),
            ),
        )
        .await
        .unwrap();
    let wrong_principal_value = serde_json::to_value(wrong_principal).unwrap();
    assert_eq!(wrong_principal_value["error"]["code"], -32602);
    assert!(
        wrong_principal_value["error"]["message"]
            .as_str()
            .unwrap()
            .contains("no longer valid")
    );

    contracts
        .lock()
        .expect("catalog lock")
        .push(test_contract("gamma.read"));
    let changed_catalog = gateway
        .handle(
            &principal,
            request(
                13,
                "tools/list",
                json!({ "limit": 1, "cursor": first_value["result"]["nextCursor"] }),
            ),
        )
        .await
        .unwrap();
    let changed_catalog_value = serde_json::to_value(changed_catalog).unwrap();
    assert_eq!(changed_catalog_value["error"]["code"], -32602);
    assert!(
        changed_catalog_value["error"]["message"]
            .as_str()
            .unwrap()
            .contains("no longer valid")
    );
}
