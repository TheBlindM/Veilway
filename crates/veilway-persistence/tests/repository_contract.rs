#[path = "support/postgres.rs"]
mod postgres;

use std::collections::BTreeMap;
use time::OffsetDateTime;
use veilway_domain::*;
use veilway_persistence::{DatabaseStore, connect_and_migrate};

#[tokio::test]
async fn sqlite_repository_preserves_nullable_values_constraints_and_workspace_scope() {
    repository_contract("sqlite::memory:").await;
}

#[tokio::test]
// Obsolete PostgreSQL control-plane contract; see ADR-0023.
#[cfg(any())]
#[ignore = "obsolete: PostgreSQL control-plane storage was retired"]
async fn postgres_repository_preserves_nullable_values_constraints_and_workspace_scope() {
    let postgres = postgres::Postgres::start().await;
    repository_contract(&postgres.url).await;
}

async fn repository_contract(url: &str) {
    let pool = connect_and_migrate(url).await.unwrap();
    let store = DatabaseStore::new(pool.clone());
    let now = OffsetDateTime::now_utc();
    let workspace = Workspace {
        id: WorkspaceId::new(),
        slug: "ops".into(),
        display_name: "Ops ' ? $1 --".into(),
        created_at: now,
    };
    let other = Workspace {
        id: WorkspaceId::new(),
        slug: "other".into(),
        display_name: "Other".into(),
        created_at: now,
    };
    store.create_workspace(&workspace).await.unwrap();
    store.create_workspace(&other).await.unwrap();
    assert_eq!(
        store
            .get_workspace_by_slug("ops")
            .await
            .unwrap()
            .display_name,
        "Ops ' ? $1 --"
    );
    assert!(store.create_workspace(&workspace).await.is_err());
    assert_eq!(store.list_workspaces().await.unwrap().len(), 2);
    let mut agent = Agent {
        id: AgentId::new(),
        workspace_id: WorkspaceId::new(),
        name: "Reader".into(),
        created_at: now,
    };
    assert!(
        store.create_agent(&agent).await.is_err(),
        "foreign keys must reject unknown workspaces"
    );
    agent.workspace_id = workspace.id;
    store.create_agent(&agent).await.unwrap();
    assert_eq!(
        store.list_agents(workspace.id).await.unwrap()[0].id,
        agent.id
    );
    assert!(store.list_agents(other.id).await.unwrap().is_empty());

    let mut key = ClientKey {
        id: ClientKeyId::new(),
        workspace_id: workspace.id,
        agent_id: None,
        label: "nullable agent".into(),
        key_hash: hash_token("disposable-client-key"),
        created_at: now,
        revoked_at: None,
        last_used_at: None,
        session_policy: Some(ClientKeySessionPolicy {
            audience: "https://veilway.example.com".into(),
            scopes: vec![SessionScope::McpAccess],
            max_session_ttl_minutes: 30,
        }),
        dpop_jkt: Some("CiSBz8ElOGCeQEKjOp6W_O_ldnUEF8b7DfKPIxvOa-o".into()),
    };
    store.create_client_key(&key).await.unwrap();
    let found = store
        .find_client_key_by_hash(&key.key_hash)
        .await
        .unwrap()
        .unwrap();
    assert!(found.agent_id.is_none() && found.revoked_at.is_none() && found.last_used_at.is_none());
    store.touch_client_key(key.id).await.unwrap();
    assert!(
        store
            .find_client_key_by_hash(&key.key_hash)
            .await
            .unwrap()
            .unwrap()
            .last_used_at
            .is_some()
    );
    key.id = ClientKeyId::new();
    key.agent_id = Some(agent.id);
    key.key_hash = hash_token("another-disposable-client-key");
    store.create_client_key(&key).await.unwrap();
    assert_eq!(
        store
            .find_client_key_by_hash(&key.key_hash)
            .await
            .unwrap()
            .unwrap()
            .agent_id,
        Some(agent.id)
    );
    assert!(
        store
            .find_client_key_by_hash("unknown")
            .await
            .unwrap()
            .is_none()
    );

    let mut session = AgentSession {
        id: SessionId::new(),
        agent_id: agent.id,
        workspace_id: workspace.id,
        run_id: None,
        token_hash: hash_token("session"),
        audience: "https://veilway.example.com".into(),
        scopes: vec![SessionScope::McpAccess],
        status: SessionStatus::Active,
        expires_at: now + time::Duration::minutes(15),
        created_at: now,
        revoked_at: None,
    };
    store.create_session(&session).await.unwrap();
    let principal = store
        .validate_session_token(
            &session.token_hash,
            &SessionRequirement {
                expected_audience: "https://veilway.example.com",
                required_scope: SessionScope::McpAccess,
            },
        )
        .await
        .unwrap()
        .unwrap();
    assert!(principal.principal.run_id.is_none());
    assert_eq!(principal.principal.workspace_id, workspace.id);
    store.revoke_session(session.id).await.unwrap();
    assert_eq!(
        store
            .validate_session_token(
                &session.token_hash,
                &SessionRequirement {
                    expected_audience: "https://veilway.example.com",
                    required_scope: SessionScope::McpAccess
                }
            )
            .await
            .unwrap_err()
            .code,
        ErrorCode::SessionRevoked
    );
    session.id = SessionId::new();
    session.token_hash = hash_token("expired");
    session.run_id = Some("run-2".into());
    session.status = SessionStatus::Expired;
    session.created_at = now - time::Duration::minutes(15);
    session.expires_at = now - time::Duration::seconds(1);
    store.create_session(&session).await.unwrap();
    assert_eq!(
        store
            .validate_session_token(
                &session.token_hash,
                &SessionRequirement {
                    expected_audience: "https://veilway.example.com",
                    required_scope: SessionScope::McpAccess
                }
            )
            .await
            .unwrap_err()
            .code,
        ErrorCode::SessionExpired
    );
    assert!(
        store
            .validate_session_token(
                "unknown",
                &SessionRequirement {
                    expected_audience: "https://veilway.example.com",
                    required_scope: SessionScope::McpAccess
                }
            )
            .await
            .unwrap()
            .is_none()
    );

    let mut capability = Capability {
        revoked_at: None,
        id: CapabilityId::new(),
        workspace_id: workspace.id,
        agent_id: None,
        tool_patterns: vec!["project.cache.get".into()],
        resource_constraints: BTreeMap::from([("key".into(), vec!["build".into()])]),
        rate_limit_per_minute: None,
        approval_required: vec![],
        expires_at: now + time::Duration::hours(1),
        created_at: now,
    };
    store.create_capability(&capability).await.unwrap();
    capability.id = CapabilityId::new();
    capability.agent_id = Some(agent.id);
    capability.rate_limit_per_minute = Some(u32::MAX);
    store.create_capability(&capability).await.unwrap();
    let capabilities = store.list_capabilities(workspace.id).await.unwrap();
    assert_eq!(capabilities.len(), 2);
    assert!(
        capabilities
            .iter()
            .any(|c| c.agent_id.is_none() && c.rate_limit_per_minute.is_none())
    );
    assert!(
        capabilities
            .iter()
            .any(|c| c.agent_id == Some(agent.id) && c.rate_limit_per_minute == Some(u32::MAX))
    );
    assert_eq!(capabilities[0].resource_constraints["key"], ["build"]);
    assert!(store.list_capabilities(other.id).await.unwrap().is_empty());

    let mut contract = ToolContract {
        id: ToolContractId::new(),
        name: "project.cache.get".into(),
        pack: "cache-reader".into(),
        contract_version: 1,
        title: "Read cache".into(),
        description: "Before update".into(),
        input_schema: serde_json::json!({"type":"object"}),
        output_schema: serde_json::json!({"type":"object"}),
        risk: Risk::Read,
        side_effect: SideEffect::None,
        idempotency: Idempotency::NaturallyIdempotent,
        timeout_ms: u32::MAX,
        max_output_bytes: u32::MAX,
        resource_binding: None,
        connector_ref: "redis-ref".into(),
        output_profile: None,
        implementation: None,
        status: ContractStatus::Active,
        published_at: now,
    };
    store.upsert_tool_contract(&contract).await.unwrap();
    contract.description = "After update".into();
    store.upsert_tool_contract(&contract).await.unwrap();
    let loaded = store
        .get_tool_contract(&contract.name)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(loaded.description, "After update");
    assert_eq!(loaded.timeout_ms, u32::MAX);
    assert!(
        loaded.resource_binding.is_none()
            && loaded.output_profile.is_none()
            && loaded.implementation.is_none()
    );
    assert_eq!(store.list_tool_contracts().await.unwrap().len(), 1);

    let mut audit = AuditEvent {
        context: None,
        id: InvocationId::new(),
        workspace_id: workspace.id,
        agent_id: agent.id,
        session_id: session.id,
        run_id: None,
        mcp_request_id: None,
        tool_name: contract.name.clone(),
        contract_version: None,
        capability_id: None,
        normalized_input_hash: "input-hash".into(),
        decision_allow: true,
        status: AuditStatus::Success,
        error_code: None,
        latency_ms: 4_294_967_300,
        bytes_in: 4_294_967_301,
        bytes_out: 4_294_967_302,
        connector_ref: None,
        implementation: None,
        occurred_at: now,
    };
    store.record_audit(&audit).await.unwrap();
    audit.id = InvocationId::new();
    audit.decision_allow = false;
    audit.status = AuditStatus::Denied;
    audit.error_code = Some(ErrorCode::CapabilityDenied);
    audit.contract_version = Some(1);
    audit.capability_id = Some(capability.id);
    audit.run_id = Some("run-2".into());
    audit.mcp_request_id = Some("request-2".into());
    audit.connector_ref = Some("redis-ref".into());
    audit.occurred_at += time::Duration::seconds(1);
    store.record_audit(&audit).await.unwrap();
    let events = store.list_audit_events(workspace.id, 10).await.unwrap();
    assert_eq!(events.len(), 2);
    assert!(!events[0].decision_allow);
    assert!(events[1].decision_allow);
    assert_eq!(events[0].error_code, Some(ErrorCode::CapabilityDenied));
    assert_eq!(events[0].capability_id, Some(capability.id));
    assert_eq!(events[1].latency_ms, 4_294_967_300);
    assert_eq!(events[1].bytes_out, 4_294_967_302);
    assert!(
        events[1].run_id.is_none()
            && events[1].error_code.is_none()
            && events[1].implementation.is_none()
    );
    assert_eq!(
        store
            .list_audit_events(workspace.id, 1)
            .await
            .unwrap()
            .len(),
        1
    );
    assert!(
        store
            .list_audit_events(other.id, 10)
            .await
            .unwrap()
            .is_empty()
    );

    // Counts and text filtering back the paginated audit views. LIKE wildcards
    // in operator input are matched literally.
    let all = veilway_persistence::AuditFilter {
        limit: 10,
        ..Default::default()
    };
    assert_eq!(
        store
            .count_audit_events_filtered(workspace.id, &all)
            .await
            .unwrap(),
        2
    );
    let second_page = veilway_persistence::AuditFilter {
        limit: 1,
        offset: 1,
        ..Default::default()
    };
    let page = store
        .list_audit_events_filtered(workspace.id, &second_page)
        .await
        .unwrap();
    assert_eq!(page.len(), 1);
    assert_eq!(page[0].id, events[1].id);
    let denied = veilway_persistence::AuditFilter {
        status: Some(AuditStatus::Denied),
        ..Default::default()
    };
    assert_eq!(
        store
            .count_audit_events_filtered(workspace.id, &denied)
            .await
            .unwrap(),
        1
    );
    let text = veilway_persistence::AuditFilter {
        query: Some("  Redis-REF ".into()),
        ..Default::default()
    };
    let text_matches = store
        .list_audit_events_filtered(workspace.id, &text)
        .await
        .unwrap();
    assert_eq!(text_matches.len(), 1);
    assert_eq!(
        store
            .count_audit_events_filtered(workspace.id, &text)
            .await
            .unwrap(),
        1
    );
    let literal_wildcard = veilway_persistence::AuditFilter {
        query: Some("%".into()),
        ..Default::default()
    };
    assert_eq!(
        store
            .count_audit_events_filtered(workspace.id, &literal_wildcard)
            .await
            .unwrap(),
        0
    );
    let invalid = veilway_persistence::AuditFilter {
        query: Some("x".repeat(129)),
        ..Default::default()
    };
    assert!(
        store
            .list_audit_events_filtered(workspace.id, &invalid)
            .await
            .is_err()
    );
    assert!(
        store
            .count_audit_events_filtered(workspace.id, &invalid)
            .await
            .is_err()
    );

    let target = SshTarget {
        id: ConnectorId::new(),
        workspace_id: workspace.id,
        name: "production".into(),
        description: Some("production ssh target".into()),
        host: "target.internal".into(),
        port: 65535,
        user: "deploy".into(),
        credential_ref: "ssh-certificate-ref".into(),
        authentication: SshAuthentication::Certificate,
        host_key_sha256: format!("SHA256:{}", "A".repeat(43)),
        connection_route: ConnectionRoute::default(),
        image_repo_allowlist: vec!["registry.internal/app".into()],
        created_at: now,
    };
    store.create_ssh_target(&target).await.unwrap();
    let loaded = store
        .get_ssh_target(workspace.id, &target.name)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(loaded.description.as_deref(), Some("production ssh target"));
    assert_eq!(loaded.port, 65535);
    assert_eq!(loaded.user, "deploy");
    assert_eq!(loaded.authentication, SshAuthentication::Certificate);
    store
        .update_ssh_connection(
            workspace.id,
            &target.name,
            &target.host_key_sha256,
            &target.connection_route,
            Some(SshAuthentication::PrivateKey),
            Some("rotated-ssh-ref"),
        )
        .await
        .unwrap();
    let loaded = store.list_ssh_targets(workspace.id).await.unwrap();
    assert_eq!(loaded[0].credential_ref, "rotated-ssh-ref");
    assert_eq!(loaded[0].authentication, SshAuthentication::PrivateKey);
    assert!(
        store
            .get_ssh_target(other.id, &target.name)
            .await
            .unwrap()
            .is_none()
    );
    assert!(
        store
            .update_ssh_connection(
                other.id,
                &target.name,
                &target.host_key_sha256,
                &target.connection_route,
                None,
                None
            )
            .await
            .is_err()
    );
    let acr = AcrCredential {
        id: ConnectorId::new(),
        workspace_id: workspace.id,
        name: "registry".into(),
        registry: "registry.internal".into(),
        credential_ref: "registry-account".into(),
        created_at: now,
    };
    store.create_acr_credential(&acr).await.unwrap();
    assert_eq!(
        store
            .get_acr_credential(workspace.id, &acr.name)
            .await
            .unwrap()
            .unwrap()
            .credential_ref,
        "registry-account"
    );
    assert_eq!(
        store
            .list_acr_credentials(workspace.id)
            .await
            .unwrap()
            .len(),
        1
    );
    assert!(
        store
            .list_acr_credentials(other.id)
            .await
            .unwrap()
            .is_empty()
    );
    let proxy = ProxyRule {
        id: ConnectorId::new(),
        workspace_id: workspace.id,
        slug: "crm".into(),
        upstream_base_url: "https://crm.example".into(),
        allowed_methods: vec!["GET".into()],
        allowed_path_prefix: "/customers".into(),
        allowed_headers: vec![],
        credential_ref: "crm-account".into(),
        injection_mode: InjectionMode::Bearer,
        injection_name: None,
        timeout_ms: u32::MAX,
        max_response_bytes: u32::MAX,
        created_at: now,
    };
    store.create_proxy_rule(&proxy).await.unwrap();
    let loaded = store
        .get_proxy_rule(workspace.id, &proxy.slug)
        .await
        .unwrap()
        .unwrap();
    assert!(loaded.injection_name.is_none());
    assert_eq!(loaded.max_response_bytes, u32::MAX);
    assert_eq!(store.list_proxy_rules(workspace.id).await.unwrap().len(), 1);
    assert!(
        store
            .get_proxy_rule(other.id, &proxy.slug)
            .await
            .unwrap()
            .is_none()
    );
    assert!(store.list_proxy_rules(other.id).await.unwrap().is_empty());
}

#[tokio::test]
async fn list_active_contracts_returns_only_latest_version_per_tool_name() {
    use veilway_policy::ToolContractRegistry;

    let pool = connect_and_migrate("sqlite::memory:").await.unwrap();
    let store = DatabaseStore::new(pool);
    let now = OffsetDateTime::now_utc();
    let make = |name: &str, version: u32, status: ContractStatus| ToolContract {
        id: ToolContractId::new(),
        name: name.into(),
        pack: "applications".into(),
        contract_version: version,
        title: format!("{name} v{version}"),
        description: format!("Version {version}"),
        input_schema: serde_json::json!({"type":"object"}),
        output_schema: serde_json::json!({"type":"object"}),
        risk: Risk::Read,
        side_effect: SideEffect::None,
        idempotency: Idempotency::NaturallyIdempotent,
        timeout_ms: 5000,
        max_output_bytes: 4096,
        resource_binding: None,
        connector_ref: "applications".into(),
        output_profile: None,
        implementation: None,
        status,
        published_at: now,
    };

    store
        .upsert_tool_contract(&make("applications.list", 1, ContractStatus::Active))
        .await
        .unwrap();
    store
        .upsert_tool_contract(&make("applications.list", 2, ContractStatus::Active))
        .await
        .unwrap();
    store
        .upsert_tool_contract(&make("applications.retired", 1, ContractStatus::Active))
        .await
        .unwrap();
    store
        .upsert_tool_contract(&make("applications.retired", 2, ContractStatus::Retired))
        .await
        .unwrap();

    let active = store.list_active_contracts().await.unwrap();
    let names_and_versions: Vec<_> = active
        .iter()
        .map(|c| (c.name.as_str(), c.contract_version))
        .collect();
    assert_eq!(names_and_versions, vec![("applications.list", 2)]);
}
