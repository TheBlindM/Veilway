#[path = "support/postgres.rs"]
mod postgres;

use std::{collections::BTreeMap, sync::Arc};
use time::OffsetDateTime;
use veilway_domain::*;
use veilway_persistence::{DatabaseStore, connect_and_migrate};
use veilway_plugin::*;

#[tokio::test]
async fn sqlite_repository_preserves_nullable_values_constraints_and_workspace_scope() {
    repository_contract("sqlite::memory:").await;
}

#[tokio::test]
#[ignore = "starts its own Docker PostgreSQL 17 container; run with --ignored"]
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

    let manifest = manifest("1.0.0");
    store
        .insert_plugin(&manifest, PluginLifecycle::Installed, &security('1'))
        .await
        .unwrap();
    store
        .update_plugin_lifecycle(&manifest.id, PluginLifecycle::Enabled)
        .await
        .unwrap();
    let binding = PluginBinding {
        workspace_id: workspace.id,
        packs: vec!["cache-reader".into()],
        credential_refs: BTreeMap::from([("cache".into(), "opaque-cache-ref".into())]),
        connections: BTreeMap::from([(
            "cache".into(),
            PluginConnection::Redis(RedisConnection {
                endpoint: NetworkEndpoint {
                    host: "redis.internal".into(),
                    port: 6379,
                },
                key_prefix: "ops:".into(),
                database: 0,
                tls: true,
                tls_ca_ref: None,
                tls_client_identity_ref: None,
                route: ConnectionRoute::default(),
            }),
        )]),
    };
    store
        .upsert_plugin_binding(&manifest.id, &binding)
        .await
        .unwrap();
    let mut changed = binding.clone();
    changed
        .credential_refs
        .insert("cache".into(), "rotated-cache-ref".into());
    store
        .upsert_plugin_binding(&manifest.id, &changed)
        .await
        .unwrap();
    let snapshot = store.load_plugins().await.unwrap();
    assert_eq!(snapshot.len(), 1);
    assert_eq!(snapshot[0].bindings.len(), 1);
    assert_eq!(snapshot[0].bindings[0].workspace_id, workspace.id);
    assert_eq!(
        snapshot[0].bindings[0].credential_refs["cache"],
        "rotated-cache-ref"
    );
    assert_eq!(
        serde_json::to_value(&snapshot[0].bindings[0].connections).unwrap(),
        serde_json::to_value(&binding.connections).unwrap()
    );
    changed.workspace_id = WorkspaceId::new();
    assert!(
        store
            .upsert_plugin_binding(&manifest.id, &changed)
            .await
            .is_err()
    );
    store
        .upgrade_plugin(&manifest.id, &self::manifest("2.0.0"), &security('2'))
        .await
        .unwrap();
    assert_eq!(
        store
            .previous_plugin_revision(&manifest.id)
            .await
            .unwrap()
            .unwrap()
            .manifest
            .version,
        "1.0.0"
    );
    assert_eq!(
        store
            .rollback_plugin(&manifest.id)
            .await
            .unwrap()
            .manifest
            .version,
        "1.0.0"
    );
    assert_eq!(
        store
            .rollback_plugin(&manifest.id)
            .await
            .unwrap()
            .manifest
            .version,
        "2.0.0"
    );
    store
        .upgrade_plugin(&manifest.id, &self::manifest("3.0.0"), &security('3'))
        .await
        .unwrap();
    assert_eq!(
        store
            .previous_plugin_revision(&manifest.id)
            .await
            .unwrap()
            .unwrap()
            .manifest
            .version,
        "2.0.0",
        "the previous revision must follow repeated rollbacks, not timestamp ties"
    );
    let registry =
        PluginRegistry::persistent(Arc::new(MockPluginHost::new()), Arc::new(store.clone()));
    registry.restore().await.unwrap();
    assert_eq!(
        registry
            .visible_contracts(workspace.id)
            .await
            .unwrap()
            .len(),
        1
    );
    assert!(
        registry
            .visible_contracts(other.id)
            .await
            .unwrap()
            .is_empty()
    );
    store
        .delete_plugin_binding(&manifest.id, workspace.id)
        .await
        .unwrap();
    assert!(store.load_plugins().await.unwrap()[0].bindings.is_empty());
    pool.close().await;
}

fn manifest(version: &str) -> PluginManifest {
    let mut manifest: PluginManifest =
        serde_json::from_str(include_str!("../../../plugins/redis/manifest.json")).unwrap();
    manifest.version = version.into();
    manifest
}

fn security(digit: char) -> PluginSecurity {
    let digest = format!("sha256:{}", digit.to_string().repeat(64));
    PluginSecurity {
        status: PluginSecurityStatus::Verified,
        provenance: Some(PluginPackageProvenance {
            artifact_ref: format!("oci://registry.example/redis@{digest}"),
            artifact_digest: digest,
            manifest_digest: format!("sha256:{}", "a".repeat(64)),
            runtime_digest: format!("sha256:{}", "b".repeat(64)),
            sbom_digest: format!("sha256:{}", "c".repeat(64)),
            signer_key_id: "fixture-key".into(),
            verified_at: OffsetDateTime::now_utc(),
        }),
        quarantine_reason: None,
    }
}

#[tokio::test]
#[ignore = "starts its own Docker PostgreSQL 17 container; run with --ignored"]
async fn postgres_concurrent_upgrades_keep_the_immediate_predecessor_and_admission_state() {
    let postgres = postgres::Postgres::start().await;
    let pool = connect_and_migrate(&postgres.url).await.unwrap();
    let store = Arc::new(DatabaseStore::new(pool.clone()));
    for round in 0..8 {
        let mut original = manifest("1.0.0");
        original.id = format!("com.veilway.redis.r{round}");
        original.namespace = format!("cache{round}");
        store
            .insert_plugin(&original, PluginLifecycle::Enabled, &security('1'))
            .await
            .unwrap();
        let barrier = Arc::new(tokio::sync::Barrier::new(5));
        let mut tasks = tokio::task::JoinSet::new();
        for version in 2..=5 {
            let store = store.clone();
            let barrier = barrier.clone();
            let mut upgraded = original.clone();
            upgraded.version = format!("{version}.0.0");
            tasks.spawn(async move {
                barrier.wait().await;
                store
                    .upgrade_plugin(
                        &upgraded.id,
                        &upgraded,
                        &security(char::from_digit(version, 16).unwrap()),
                    )
                    .await
            });
        }
        barrier.wait().await;
        while let Some(result) = tasks.join_next().await {
            result.unwrap().unwrap();
        }
        let snapshots = store.load_plugins().await.unwrap();
        let current = snapshots
            .iter()
            .find(|s| s.manifest.id == original.id)
            .unwrap();
        let previous = store
            .previous_plugin_revision(&original.id)
            .await
            .unwrap()
            .unwrap();
        assert_ne!(
            previous.manifest.version, "1.0.0",
            "concurrent upgrades must preserve a recently superseded revision"
        );
        assert_ne!(current.manifest.version, previous.manifest.version);
        let rolled_back = store.rollback_plugin(&original.id).await.unwrap();
        assert_eq!(rolled_back.manifest.version, previous.manifest.version);
        let snapshots = store.load_plugins().await.unwrap();
        let after = snapshots
            .iter()
            .find(|s| s.manifest.id == original.id)
            .unwrap();
        assert_eq!(after.manifest.version, previous.manifest.version);
        assert_eq!(after.security, previous.security);
        let pending = PluginSecurity {
            status: PluginSecurityStatus::Unverified,
            provenance: None,
            quarantine_reason: None,
        };
        store
            .update_plugin_security(&original.id, &pending)
            .await
            .unwrap();
        let snapshots = store.load_plugins().await.unwrap();
        let after = snapshots
            .iter()
            .find(|s| s.manifest.id == original.id)
            .unwrap();
        assert_eq!(after.security.status, PluginSecurityStatus::Unverified);
        let registry = PluginRegistry::persistent(Arc::new(MockPluginHost::new()), store.clone());
        registry.restore().await.unwrap();
        assert_eq!(
            registry.lifecycle(&original.id).await,
            Some(PluginLifecycle::Disabled)
        );
    }
    pool.close().await;
}

#[tokio::test]
async fn sqlite_revision_migration_preserves_history_and_orders_the_known_active_last() {
    revision_migration_contract("sqlite::memory:", true).await;
}

#[tokio::test]
#[ignore = "starts its own Docker PostgreSQL 17 container; run with --ignored"]
async fn postgres_revision_migration_preserves_history_and_orders_the_known_active_last() {
    let postgres = postgres::Postgres::start().await;
    revision_migration_contract(&postgres.url, false).await;
}

async fn revision_migration_contract(url: &str, sqlite: bool) {
    sqlx::any::install_default_drivers();
    let pool = sqlx::any::AnyPoolOptions::new()
        .max_connections(1)
        .connect(url)
        .await
        .unwrap();
    let (migrations, sequence_version) = if sqlite {
        (sqlx::migrate!("./migrations"), 12)
    } else {
        (sqlx::migrate!("./migrations-postgres"), 2)
    };
    for migration in migrations.iter().filter(|m| m.version < sequence_version) {
        sqlx::raw_sql(&migration.sql).execute(&pool).await.unwrap();
    }
    let current = manifest("2.0.0");
    sqlx::query("INSERT INTO plugin_installations (plugin_id, manifest_json, lifecycle, security_json, installed_at, updated_at) VALUES ($1, $2, 'enabled', $3, '2020-01-01T00:00:00Z', '2020-01-01T00:00:00Z')")
        .bind(&current.id).bind(serde_json::to_string(&current).unwrap()).bind(serde_json::to_string(&security('2')).unwrap())
        .execute(&pool).await.unwrap();
    // The old concurrent implementation could leave two active rows; an old
    // wall-clock value can also be newer than the known current installation.
    for (version, state, time) in [
        (1, "active", "2030-01-01T00:00:00Z"),
        (2, "active", "2020-01-01T00:00:00Z"),
        (3, "previous", "2030-01-01T00:00:00Z"),
    ] {
        let manifest = manifest(&format!("{version}.0.0"));
        let security = security(char::from_digit(version, 16).unwrap());
        sqlx::query("INSERT INTO plugin_revisions (plugin_id, artifact_digest, version, manifest_json, security_json, state, activated_at) VALUES ($1, $2, $3, $4, $5, $6, $7)")
            .bind(&manifest.id).bind(&security.provenance.as_ref().unwrap().artifact_digest).bind(&manifest.version)
            .bind(serde_json::to_string(&manifest).unwrap()).bind(serde_json::to_string(&security).unwrap()).bind(state).bind(time)
            .execute(&pool).await.unwrap();
    }
    let migration = migrations
        .iter()
        .find(|m| m.version == sequence_version)
        .unwrap();
    sqlx::raw_sql(&migration.sql).execute(&pool).await.unwrap();
    let count: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM plugin_revisions")
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(count, 3, "migration must retain every artifact");
    let store = DatabaseStore::new(pool.clone());
    assert_eq!(
        store.load_plugins().await.unwrap()[0].manifest.version,
        "2.0.0"
    );
    store
        .upgrade_plugin(&current.id, &manifest("4.0.0"), &security('4'))
        .await
        .unwrap();
    assert_eq!(
        store
            .previous_plugin_revision(&current.id)
            .await
            .unwrap()
            .unwrap()
            .manifest
            .version,
        "2.0.0"
    );
    assert_eq!(
        store
            .rollback_plugin(&current.id)
            .await
            .unwrap()
            .manifest
            .version,
        "2.0.0"
    );
    pool.close().await;
}
