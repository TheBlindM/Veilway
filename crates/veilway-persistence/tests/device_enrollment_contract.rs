//! Public repository behavior for sender-bound browser pairing.
use serde_json::json;
use time::OffsetDateTime;
use veilway_domain::*;
use veilway_persistence::{
    AdminMutationContext, DatabaseStore, MasterKey, device_enrollments::StartEnrollment,
};

/// Add a member through the invite-code door so the fixture matches production.
async fn add_member(
    store: &DatabaseStore,
    ws: WorkspaceId,
    owner: UserId,
    username: &str,
    role: WorkspaceRole,
) -> User {
    let current = store.workspace_join_settings(ws, owner).await.unwrap();
    store
        .update_workspace_join_settings(
            ws,
            owner,
            JoinSettingsUpdate {
                require_approval: false,
                discoverable: false,
                member_limit: 0,
                link_ttl_seconds: 3600,
                invite_role: role,
                version: current.version,
            },
        )
        .await
        .unwrap();
    store
        .rotate_workspace_invite_code(ws, owner, "0123456789abcdef")
        .await
        .unwrap();
    let (user, _) = store
        .register_with_join_code("0123456789abcdef", username, username, "$argon2id$fixture")
        .await
        .unwrap();
    user
}

fn actor() -> AdminMutationContext {
    AdminMutationContext {
        issuer: "https://idp.example".into(),
        subject: "oidc-admin".into(),
        session_id: None,
        request_id: uuid::Uuid::new_v4().to_string(),
        method: "POST".into(),
        route_template: "/api/v1/device-enrollments/{id}/approve".into(),
    }
}
fn proof(nonce: Option<String>) -> DpopProofReceipt {
    DpopProofReceipt {
        jkt: "A".repeat(43),
        jti_hash: hash_token(&uuid::Uuid::new_v4().to_string()),
        issued_at: OffsetDateTime::now_utc().unix_timestamp(),
        nonce,
    }
}
async fn fixture_with_pool() -> (
    std::sync::Arc<DatabaseStore>,
    Workspace,
    Application,
    sqlx::AnyPool,
) {
    let pool = veilway_persistence::connect_and_migrate("sqlite::memory:")
        .await
        .unwrap();
    let store = std::sync::Arc::new(DatabaseStore::with_master_key(
        pool.clone(),
        MasterKey::from_bytes([42; 32]),
    ));
    let ws = Workspace {
        id: WorkspaceId::new(),
        slug: "devices".into(),
        display_name: "Devices".into(),
        created_at: OffsetDateTime::now_utc(),
    };
    store.create_workspace(&ws).await.unwrap();
    let target = build_ssh_application(ws.id);
    enable_target(&store, &target).await;
    (store, ws, target, pool)
}
fn build_ssh_application(workspace_id: WorkspaceId) -> Application {
    let now = OffsetDateTime::now_utc();
    Application {
        id: ConnectorId::new(),
        workspace_id,
        name: "host".into(),
        type_id: "ssh-tunnel".into(),
        config_schema_version: 1,
        config: json!({
            "host": "127.0.0.1",
            "port": 22,
            "user": "test",
            "authentication": "password",
            "host_key_sha256": format!("SHA256:{}", "A".repeat(43)),
        }),
        credential_bindings: Default::default(),
        network_bindings: std::collections::BTreeMap::from([(
            "database".into(),
            NetworkBinding {
                transport: NetworkTransport::Tcp,
                host: "127.0.0.1".into(),
                port: 22,
            },
        )]),
        operations: vec!["ssh.connect".into()],
        policy: ApplicationPolicy {
            enabled: true,
            max_duration_seconds: 30,
        },
        config_version: 1,
        connection_state: ApplicationConnectionState::Connected {
            checked_config_version: 1,
            checked_at: now,
            latency_ms: Some(5),
            message: None,
        },
        legacy_kind: None,
        owner_user_id: None,
        created_by: None,
        created_at: now,
        updated_at: now,
    }
}
async fn enable_target(store: &DatabaseStore, target: &Application) {
    store.create_application(target, None, None).await.unwrap();
}
async fn fixture() -> (std::sync::Arc<DatabaseStore>, Workspace, Application) {
    let (store, ws, target, _) = fixture_with_pool().await;
    (store, ws, target)
}
async fn start(store: &DatabaseStore, ws: Workspace) -> DeviceEnrollment {
    start_for(store, ws, None).await
}
async fn start_for(store: &DatabaseStore, ws: Workspace, user: Option<UserId>) -> DeviceEnrollment {
    let input = StartEnrollment {
        workspace: ws,
        registration_id: uuid::Uuid::new_v4().to_string(),
        device_name: "Computer".into(),
        client_name: "codex".into(),
        public_key_jwk: json!({"kty":"EC"}),
        device_code_hash: hash_token("private-poll-credential"),
        requested_user_id: user,
    };
    let nonce = match store
        .start_device_enrollment(input.clone(), &proof(None), &DpopReplayPolicy::default())
        .await
        .unwrap()
    {
        DpopOutcome::UseNonce(n) => n.nonce,
        _ => panic!("nonce required"),
    };
    match store
        .start_device_enrollment(input, &proof(Some(nonce)), &DpopReplayPolicy::default())
        .await
        .unwrap()
    {
        DpopOutcome::Granted(v) => v,
        _ => panic!("request expected"),
    }
}
fn policy() -> ClientKeySessionPolicy {
    ClientKeySessionPolicy {
        audience: "https://gateway.test".into(),
        scopes: vec![SessionScope::McpAccess],
        max_session_ttl_minutes: 5,
    }
}

#[tokio::test]
async fn rejection_is_terminal_and_public_identifiers_cannot_consume_an_identity() {
    let (store, ws, _target) = fixture().await;
    let e = start(&store, ws.clone()).await;
    assert!(store.list_installations(ws.id).await.unwrap().is_empty());
    assert!(
        store
            .poll_device_enrollment(
                &e.id,
                &hash_token("wrong-credential"),
                &proof(None),
                &DpopReplayPolicy::default(),
                &policy()
            )
            .await
            .is_err()
    );
    assert!(
        store
            .decide_device_enrollment(&e.id, e.version + 1, true, None, &actor())
            .await
            .is_err(),
        "a stale review cannot approve the device"
    );
    let rejected = store
        .decide_device_enrollment(&e.id, e.version, false, None, &actor())
        .await
        .unwrap();
    assert!(
        store
            .decide_device_enrollment(&e.id, rejected.version, true, None, &actor())
            .await
            .is_err()
    );
    let nonce = match store
        .poll_device_enrollment(
            &e.id,
            &hash_token("private-poll-credential"),
            &proof(None),
            &DpopReplayPolicy::default(),
            &policy(),
        )
        .await
        .unwrap()
    {
        DpopOutcome::UseNonce(n) => n.nonce,
        _ => panic!("nonce required"),
    };
    let result = store
        .poll_device_enrollment(
            &e.id,
            &hash_token("private-poll-credential"),
            &proof(Some(nonce)),
            &DpopReplayPolicy::default(),
            &policy(),
        )
        .await
        .unwrap();
    assert!(matches!(result,DpopOutcome::Granted(v) if v["status"]=="rejected"));
    assert!(store.list_installations(ws.id).await.unwrap().is_empty());
}

#[tokio::test]
async fn concurrent_consumption_recovers_the_same_installation_and_never_revives_revoked_access() {
    let (store, ws, _target) = fixture().await;
    let e = start(&store, ws.clone()).await;
    store
        .decide_device_enrollment(&e.id, e.version, true, None, &actor())
        .await
        .unwrap();
    let nonce = match store
        .poll_device_enrollment(
            &e.id,
            &hash_token("private-poll-credential"),
            &proof(None),
            &DpopReplayPolicy::default(),
            &policy(),
        )
        .await
        .unwrap()
    {
        DpopOutcome::UseNonce(n) => n.nonce,
        _ => panic!("nonce required"),
    };
    let mut handles = vec![];
    for _ in 0..2 {
        let store = store.clone();
        let id = e.id.clone();
        let nonce = nonce.clone();
        handles.push(tokio::spawn(async move {
            store
                .poll_device_enrollment(
                    &id,
                    &hash_token("private-poll-credential"),
                    &proof(Some(nonce)),
                    &DpopReplayPolicy::default(),
                    &policy(),
                )
                .await
                .unwrap()
        }));
    }
    let mut ids = vec![];
    for h in handles {
        if let DpopOutcome::Granted(v) = h.await.unwrap() {
            ids.push(v["installation"]["id"].as_str().unwrap().to_owned());
        }
    }
    assert_eq!(ids.len(), 2);
    assert_eq!(ids[0], ids[1]);
    let devices = store.list_installations(ws.id).await.unwrap();
    assert_eq!(devices.len(), 1);
    assert_eq!(devices[0].expires_at, None);
    let app = ConnectorId::new();
    let mut old = store.watch_native_revocation(app, devices[0].id, None);
    let mut other = store.watch_native_revocation(app, AgentId::new(), None);
    store
        .revoke_installation(ws.id, devices[0].id, &actor())
        .await
        .unwrap();
    assert_eq!(old.try_recv().unwrap(), "device_revoked");
    assert_eq!(
        other.try_recv(),
        Err(tokio::sync::oneshot::error::TryRecvError::Empty)
    );
    assert!(
        store
            .poll_device_enrollment(
                &e.id,
                &hash_token("private-poll-credential"),
                &proof(None),
                &DpopReplayPolicy::default(),
                &policy()
            )
            .await
            .is_ok()
    );
    let nonce = match store
        .poll_device_enrollment(
            &e.id,
            &hash_token("private-poll-credential"),
            &proof(None),
            &DpopReplayPolicy::default(),
            &policy(),
        )
        .await
        .unwrap()
    {
        DpopOutcome::UseNonce(n) => n.nonce,
        _ => panic!("nonce required"),
    };
    assert!(
        store
            .poll_device_enrollment(
                &e.id,
                &hash_token("private-poll-credential"),
                &proof(Some(nonce)),
                &DpopReplayPolicy::default(),
                &policy()
            )
            .await
            .is_err()
    );
}

#[tokio::test]
async fn installation_expiry_denial_commits_time_without_issuing_a_session() {
    let (store, ws, _target, pool) = fixture_with_pool().await;
    let now = OffsetDateTime::now_utc().unix_timestamp();
    sqlx::query("CREATE TABLE fixture_device_clock (epoch_seconds BIGINT NOT NULL)")
        .execute(&pool)
        .await
        .unwrap();
    sqlx::query("INSERT INTO fixture_device_clock VALUES ($1)")
        .bind(now)
        .execute(&pool)
        .await
        .unwrap();
    sqlx::query("DROP VIEW agent_auth_clock")
        .execute(&pool)
        .await
        .unwrap();
    sqlx::query("CREATE VIEW agent_auth_clock AS SELECT epoch_seconds FROM fixture_device_clock")
        .execute(&pool)
        .await
        .unwrap();
    let e = start(&store, ws.clone()).await;
    store
        .decide_device_enrollment(&e.id, e.version, true, Some(1), &actor())
        .await
        .unwrap();
    let nonce = match store
        .poll_device_enrollment(
            &e.id,
            &hash_token("private-poll-credential"),
            &proof(None),
            &DpopReplayPolicy::default(),
            &policy(),
        )
        .await
        .unwrap()
    {
        DpopOutcome::UseNonce(n) => n.nonce,
        _ => panic!("nonce required"),
    };
    store
        .poll_device_enrollment(
            &e.id,
            &hash_token("private-poll-credential"),
            &proof(Some(nonce)),
            &DpopReplayPolicy::default(),
            &policy(),
        )
        .await
        .unwrap();
    let installation = store.list_installations(ws.id).await.unwrap().remove(0);
    let record = store.get_installation(installation.id).await.unwrap();
    let request = JwtSessionIssueRequest {
        runtime: None,
        id: SessionId::new(),
        agent_id: installation.id,
        workspace_id: ws.id,
        run_id: None,
        audience: policy().audience,
        scopes: policy().scopes,
        ttl_minutes: Some(1),
    };
    let issuer = JwtIssuerPolicy::new("https://issuer.test", &policy().audience, 5).unwrap();
    sqlx::query("UPDATE fixture_device_clock SET epoch_seconds=$1")
        .bind(now + 86401)
        .execute(&pool)
        .await
        .unwrap();
    let error = store
        .issue_dpop_session(
            record.key_id,
            &request,
            &issuer,
            &proof(None),
            &DpopReplayPolicy::default(),
        )
        .await
        .unwrap_err();
    assert_eq!(error.code, ErrorCode::InstallationExpired);
    assert_eq!(
        sqlx::query_scalar::<_, i64>("SELECT COUNT(*) FROM agent_sessions")
            .fetch_one(&pool)
            .await
            .unwrap(),
        0
    );
    sqlx::query("UPDATE fixture_device_clock SET epoch_seconds=$1")
        .bind(now + 86400)
        .execute(&pool)
        .await
        .unwrap();
    let error = store
        .lookup_device_enrollment("AAAA-BBBB", &actor())
        .await
        .unwrap_err();
    assert_eq!(
        error.code,
        ErrorCode::UpstreamUnavailable,
        "a denied exchange still detects later clock rollback"
    );
}

#[tokio::test]
async fn workspace_pairing_cannot_be_claimed_after_local_account_setup() {
    let (store, ws, _) = fixture().await;
    let e = start(&store, ws.clone()).await;
    let owner = store
        .initialize_local_user("owner", "Owner", "$argon2id$fixture")
        .await
        .unwrap();
    let mut local = actor();
    local.issuer = "veilway:local".into();
    local.subject = owner.id.to_string();
    let code = store
        .enrollment_user_code(ws.id, &e.registration_id, &e.jkt)
        .unwrap();
    for context in [&local, &actor()] {
        assert!(
            store
                .lookup_device_enrollment(&code, context)
                .await
                .is_err()
        );
        assert!(
            store
                .decide_device_enrollment(&e.id, e.version, true, None, context)
                .await
                .is_err()
        );
    }
}

#[tokio::test]
async fn removing_membership_retires_only_the_team_applications() {
    use veilway_policy::ApplicationStore;
    let (store, _, _) = fixture().await;
    let owner = store
        .initialize_local_user("owner", "Owner", "$argon2id$fixture")
        .await
        .unwrap();
    let now = OffsetDateTime::now_utc();
    let workspace = Workspace {
        id: WorkspaceId::new(),
        slug: "shared".into(),
        display_name: "Shared".into(),
        created_at: now,
    };
    store
        .create_user_workspace(&workspace, owner.id)
        .await
        .unwrap();
    let member = add_member(
        &store,
        workspace.id,
        owner.id,
        "member",
        WorkspaceRole::Member,
    )
    .await;
    let mut a = actor();
    a.issuer = "veilway:local".into();
    a.subject = member.id.to_string();
    let personal = store
        .get_workspace_by_slug(&format!("ws-{}", member.id))
        .await
        .unwrap();
    let owner_workspace = store
        .get_workspace_by_slug(&format!("ws-{}", owner.id))
        .await
        .unwrap();
    let native_application = |workspace_id, owner_id, name: &str| Application {
        id: ConnectorId::new(),
        workspace_id,
        name: name.into(),
        type_id: "ssh-tunnel".into(),
        config_schema_version: 1,
        config: json!({}),
        credential_bindings: Default::default(),
        network_bindings: Default::default(),
        operations: vec!["ssh.connect".into()],
        policy: ApplicationPolicy {
            enabled: true,
            max_duration_seconds: 30,
        },
        config_version: 1,
        connection_state: ApplicationConnectionState::Connected {
            checked_config_version: 1,
            checked_at: now,
            latency_ms: None,
            message: None,
        },
        legacy_kind: None,
        owner_user_id: Some(owner_id),
        created_by: Some(owner_id),
        created_at: now,
        updated_at: now,
    };
    let personal_app = native_application(personal.id, member.id, "personal");
    let shared_app = native_application(owner_workspace.id, owner.id, "shared");
    let mut menu = native_application(personal.id, member.id, "human-only");
    menu.config = json!({"user":"alice", "profile":"jumpserver", "jumpserver":{"mode":"menu"}});
    for app in [&personal_app, &shared_app, &menu] {
        store
            .create_application(app, app.owner_user_id, None)
            .await
            .unwrap();
    }
    let share = store
        .create_application_share(shared_app.id, workspace.id, owner.id)
        .await
        .unwrap();
    let e = start_for(&store, personal.clone(), Some(member.id)).await;
    store
        .decide_device_enrollment(&e.id, e.version, true, None, &a)
        .await
        .unwrap();
    let nonce = match store
        .poll_device_enrollment(
            &e.id,
            &hash_token("private-poll-credential"),
            &proof(None),
            &DpopReplayPolicy::default(),
            &policy(),
        )
        .await
        .unwrap()
    {
        DpopOutcome::UseNonce(n) => n.nonce,
        _ => panic!("nonce expected"),
    };
    let v = match store
        .poll_device_enrollment(
            &e.id,
            &hash_token("private-poll-credential"),
            &proof(Some(nonce)),
            &DpopReplayPolicy::default(),
            &policy(),
        )
        .await
        .unwrap()
    {
        DpopOutcome::Granted(v) => v,
        _ => panic!("installation expected"),
    };
    let id = v["installation"]["id"].as_str().unwrap().parse().unwrap();
    let principal = Principal {
        session_id: SessionId::new(),
        agent_id: id,
        workspace_id: personal.id,
        run_id: None,
        session_expires_at: OffsetDateTime::now_utc() + time::Duration::minutes(4),
    };
    let apps = store.accessible_applications(&principal).await.unwrap();
    assert_eq!(apps.len(), 2);
    assert!(!apps.iter().any(|app| app.id == menu.id));
    assert!(
        store
            .authorize_native_connection(&principal, menu.id, None)
            .await
            .is_err()
    );
    let console = store.list_applications(personal.id).await.unwrap();
    let item = console.iter().find(|a| a.id == menu.id).unwrap();
    assert_eq!(item.jumpserver_mode.as_deref(), Some("menu"));
    assert_eq!(
        item.interactive_auth,
        Some(SshInteractionPolicy::RequireInput)
    );
    assert!(item.connection_sources.is_empty());
    assert_eq!(
        store
            .authorize_native_connection(&principal, shared_app.id, Some(share.id))
            .await
            .unwrap()
            .source
            .workspace_id(),
        workspace.id
    );

    store
        .update_workspace_member(
            workspace.id,
            owner.id,
            member.id,
            1,
            WorkspaceRole::Member,
            false,
        )
        .await
        .unwrap();
    assert_eq!(
        store
            .get_installation(id)
            .await
            .unwrap()
            .installation
            .status,
        InstallationStatus::Active
    );
    let apps = store.accessible_applications(&principal).await.unwrap();
    assert_eq!(apps.len(), 1);
    assert_eq!(apps[0].id, personal_app.id);
    assert!(
        store
            .authorize_native_connection(&principal, shared_app.id, Some(share.id))
            .await
            .is_err()
    );
    store
        .authorize_native_connection(&principal, personal_app.id, None)
        .await
        .unwrap();
    let mut inventory = native_application(personal.id, member.id, "inventory");
    inventory.config =
        json!({"user":"alice", "profile":"jumpserver", "jumpserver":{"mode":"inventory"}});
    assert_inventory_discovery(&store, &principal, member.id, &inventory).await;
}

async fn assert_inventory_discovery(
    store: &DatabaseStore,
    principal: &Principal,
    user: UserId,
    app: &Application,
) {
    use uuid::Uuid;
    use veilway_persistence::{AdminAuthEvent, JumpAssetChange, JumpAssetInput};
    use veilway_policy::ApplicationStore;
    let event = || AdminAuthEvent {
        id: Uuid::new_v4().to_string(),
        issuer: Some("veilway:local".into()),
        subject: Some(user.to_string()),
        session_id: None,
        action: "jumpserver.assets.updated".into(),
        outcome: "success".into(),
        method: Some("PATCH".into()),
        route: Some("/assets".into()),
        request_id: Uuid::new_v4().to_string(),
        occurred_at: OffsetDateTime::now_utc().unix_timestamp(),
        workspace_id: Some(app.workspace_id),
        capability_id: None,
    };
    store
        .create_application(app, Some(user), None)
        .await
        .unwrap();
    let input: JumpAssetInput =
        serde_json::from_value(json!({"asset_id":Uuid::new_v4(), "account":"ops"})).unwrap();
    store
        .upsert_jump_assets(app, user, &[input], &event())
        .await
        .unwrap();
    let id = store.list_jump_assets(app, user).await.unwrap()[0].id;
    // A known application ID does not bypass the inventory's grant requirement.
    for state in [None, Some(true), Some(false)] {
        if let Some(allowed) = state {
            store
                .update_jump_assets(
                    app,
                    user,
                    &[id],
                    JumpAssetChange::AgentAllowed(allowed),
                    &event(),
                )
                .await
                .unwrap();
        }
        let enabled = state == Some(true);
        let directory = store.accessible_applications(principal).await.unwrap();
        assert_eq!(directory.iter().any(|item| item.id == app.id), enabled);
        assert_eq!(
            store
                .authorize_native_connection(principal, app.id, None)
                .await
                .is_ok(),
            enabled
        );
        let console = store.list_applications(app.workspace_id).await.unwrap();
        let item = console.iter().find(|item| item.id == app.id).unwrap();
        assert_eq!(item.jumpserver_mode.as_deref(), Some("inventory"));
        assert_eq!(!item.connection_sources.is_empty(), enabled);
    }
}

#[tokio::test]
async fn first_account_invalidates_devices_without_a_user_and_execution_admission_denies_them() {
    use veilway_policy::{ExecutionContext, Intent};
    let (store, ws, target) = fixture().await;
    let e = start(&store, ws.clone()).await;
    store
        .decide_device_enrollment(&e.id, e.version, true, None, &actor())
        .await
        .unwrap();
    let nonce = match store
        .poll_device_enrollment(
            &e.id,
            &hash_token("private-poll-credential"),
            &proof(None),
            &DpopReplayPolicy::default(),
            &policy(),
        )
        .await
        .unwrap()
    {
        DpopOutcome::UseNonce(n) => n.nonce,
        _ => panic!("nonce expected"),
    };
    let value = match store
        .poll_device_enrollment(
            &e.id,
            &hash_token("private-poll-credential"),
            &proof(Some(nonce)),
            &DpopReplayPolicy::default(),
            &policy(),
        )
        .await
        .unwrap()
    {
        DpopOutcome::Granted(v) => v,
        _ => panic!("installation expected"),
    };
    let id = value["installation"]["id"]
        .as_str()
        .unwrap()
        .parse()
        .unwrap();
    store
        .initialize_local_user("owner", "Owner", "$argon2id$fixture")
        .await
        .unwrap();
    let principal = Principal {
        session_id: SessionId::new(),
        agent_id: id,
        workspace_id: ws.id,
        run_id: None,
        session_expires_at: OffsetDateTime::now_utc() + time::Duration::minutes(4),
    };
    let contract = ToolContract {
        id: ToolContractId::new(),
        name: "applications.describe".into(),
        pack: "applications".into(),
        contract_version: 1,
        title: "Describe an application".into(),
        description: "Public fixture".into(),
        input_schema: json!({"type":"object"}),
        output_schema: json!({}),
        risk: Risk::Write,
        side_effect: SideEffect::External,
        idempotency: Idempotency::NotIdempotent,
        timeout_ms: 1000,
        max_output_bytes: 1024,
        resource_binding: Some("application_id".into()),
        connector_ref: "applications".into(),
        output_profile: None,
        implementation: None,
        status: ContractStatus::Active,
        published_at: OffsetDateTime::now_utc(),
    };
    let intent = Intent {
        tool_name: "applications.describe".into(),
        input: json!({"application_id":target.id}),
    };
    assert!(
        store
            .admit_execution(&principal, &intent, ExecutionContext::Tool(&contract))
            .await
            .is_err(),
        "unclaimed workspace devices close after account setup"
    );
    assert_eq!(
        store
            .get_installation(id)
            .await
            .unwrap()
            .installation
            .status,
        InstallationStatus::Revoked
    );
}

#[tokio::test]
async fn only_the_requested_account_can_review_or_decide_pairing() {
    let (store, ws, _target) = fixture().await;
    let owner = store
        .initialize_local_user("owner", "Owner", "$argon2id$fixture")
        .await
        .unwrap();
    let editor = add_member(&store, ws.id, owner.id, "editor", WorkspaceRole::Editor).await;
    let personal = store
        .get_workspace_by_slug(&format!("ws-{}", owner.id))
        .await
        .unwrap();
    let e = start_for(&store, personal.clone(), Some(owner.id)).await;
    let code = store
        .enrollment_user_code(personal.id, &e.registration_id, &e.jkt)
        .unwrap();
    let mut context = actor();
    context.issuer = "veilway:local".into();
    context.subject = editor.id.to_string();
    assert!(
        store
            .decide_device_enrollment(&e.id, e.version, true, None, &context)
            .await
            .is_err()
    );
    assert!(
        store
            .lookup_device_enrollment(&code, &context)
            .await
            .is_err()
    );
    assert!(
        store
            .decide_device_enrollment(&e.id, e.version, false, None, &context)
            .await
            .is_err()
    );
    context.subject = owner.id.to_string();
    assert_eq!(
        store
            .lookup_device_enrollment(&code, &context)
            .await
            .unwrap()
            .id,
        e.id
    );
    let approved = store
        .decide_device_enrollment(&e.id, e.version, true, None, &context)
        .await
        .unwrap();
    assert_eq!(approved.owner_user_id, Some(owner.id));
    let nonce = match store
        .poll_device_enrollment(
            &e.id,
            &hash_token("private-poll-credential"),
            &proof(None),
            &DpopReplayPolicy::default(),
            &policy(),
        )
        .await
        .unwrap()
    {
        DpopOutcome::UseNonce(n) => n.nonce,
        _ => panic!("nonce"),
    };
    let device = match store
        .poll_device_enrollment(
            &e.id,
            &hash_token("private-poll-credential"),
            &proof(Some(nonce)),
            &DpopReplayPolicy::default(),
            &policy(),
        )
        .await
        .unwrap()
    {
        DpopOutcome::Granted(v) => v,
        _ => panic!("device"),
    };
    assert_eq!(
        device["installation"]["owner_user_id"],
        owner.id.to_string()
    );
}

#[tokio::test]
async fn audit_preserves_account_device_and_application_facts_without_command_text() {
    let (store, _, mut target) = fixture().await;
    let owner = store
        .initialize_local_user("owner", "Owner", "$argon2id$fixture")
        .await
        .unwrap();
    let mut actor = actor();
    actor.issuer = "veilway:local".into();
    actor.subject = owner.id.to_string();
    let ws = store
        .get_workspace_by_slug(&format!("ws-{}", owner.id))
        .await
        .unwrap();
    target.id = ConnectorId::new();
    target.workspace_id = ws.id;
    enable_target(&store, &target).await;
    let e = start_for(&store, ws.clone(), Some(owner.id)).await;
    store
        .decide_device_enrollment(&e.id, e.version, true, None, &actor)
        .await
        .unwrap();
    let nonce = match store
        .poll_device_enrollment(
            &e.id,
            &hash_token("private-poll-credential"),
            &proof(None),
            &DpopReplayPolicy::default(),
            &policy(),
        )
        .await
        .unwrap()
    {
        DpopOutcome::UseNonce(n) => n.nonce,
        _ => panic!("nonce"),
    };
    let v = match store
        .poll_device_enrollment(
            &e.id,
            &hash_token("private-poll-credential"),
            &proof(Some(nonce)),
            &DpopReplayPolicy::default(),
            &policy(),
        )
        .await
        .unwrap()
    {
        DpopOutcome::Granted(v) => v,
        _ => panic!("device"),
    };
    let p = Principal {
        session_id: SessionId::new(),
        agent_id: v["installation"]["id"].as_str().unwrap().parse().unwrap(),
        workspace_id: ws.id,
        run_id: None,
        session_expires_at: OffsetDateTime::now_utc() + time::Duration::minutes(4),
    };
    let context = store
        .snapshot(
            &p,
            Some(&AuditResource {
                application_id: target.id,
                operation: "ssh.connect".into(),
            }),
        )
        .await
        .unwrap()
        .unwrap();
    assert_eq!(context.user_id, Some(owner.id));
    assert_eq!(context.device_name.as_deref(), Some("Computer"));
    assert_eq!(context.application_name.as_deref(), Some("host"));
    let event = AuditEvent {
        id: InvocationId::new(),
        workspace_id: ws.id,
        agent_id: p.agent_id,
        session_id: p.session_id,
        run_id: None,
        mcp_request_id: None,
        tool_name: "veilway.ssh.connect".into(),
        contract_version: Some(1),
        capability_id: None,
        normalized_input_hash: hash_token("never-store-this-command"),
        decision_allow: true,
        status: AuditStatus::Success,
        error_code: None,
        latency_ms: 25,
        bytes_in: 15,
        bytes_out: 12,
        connector_ref: Some("applications".into()),
        implementation: None,
        occurred_at: OffsetDateTime::now_utc(),
        context: Some(context),
    };
    store.record(event).await.unwrap();
    target.name = "renamed".into();
    store.update_application(&target, None, None).await.unwrap();
    let records = store.list_audit_events(ws.id, 10).await.unwrap();
    assert_eq!(
        records[0]
            .context
            .as_ref()
            .unwrap()
            .application_name
            .as_deref(),
        Some("host")
    );
    assert!(
        !serde_json::to_string(&records)
            .unwrap()
            .contains("never-store-this-command")
    );
}

#[tokio::test]
async fn list_installations_aggregates_recent_distinct_runtime_client_types_most_recent_first() {
    let (store, ws, _target, pool) = fixture_with_pool().await;
    let now = OffsetDateTime::now_utc().unix_timestamp();
    sqlx::query("CREATE TABLE fixture_client_types_clock (epoch_seconds BIGINT NOT NULL)")
        .execute(&pool)
        .await
        .unwrap();
    sqlx::query("INSERT INTO fixture_client_types_clock VALUES ($1)")
        .bind(now)
        .execute(&pool)
        .await
        .unwrap();
    sqlx::query("DROP VIEW agent_auth_clock")
        .execute(&pool)
        .await
        .unwrap();
    sqlx::query(
        "CREATE VIEW agent_auth_clock AS SELECT epoch_seconds FROM fixture_client_types_clock",
    )
    .execute(&pool)
    .await
    .unwrap();

    let enrollment = start(&store, ws.clone()).await;
    store
        .decide_device_enrollment(&enrollment.id, enrollment.version, true, None, &actor())
        .await
        .unwrap();
    let nonce = match store
        .poll_device_enrollment(
            &enrollment.id,
            &hash_token("private-poll-credential"),
            &proof(None),
            &DpopReplayPolicy::default(),
            &policy(),
        )
        .await
        .unwrap()
    {
        DpopOutcome::UseNonce(n) => n.nonce,
        _ => panic!("nonce required"),
    };
    store
        .poll_device_enrollment(
            &enrollment.id,
            &hash_token("private-poll-credential"),
            &proof(Some(nonce)),
            &DpopReplayPolicy::default(),
            &policy(),
        )
        .await
        .unwrap();

    let initial = store.list_installations(ws.id).await.unwrap();
    assert_eq!(initial.len(), 1);
    assert!(initial[0].recent_client_types.is_empty());

    let record = store.get_installation(initial[0].id).await.unwrap();
    let issuer = JwtIssuerPolicy::new("https://issuer.test", &policy().audience, 5).unwrap();

    let issue_for_client = |client_type: &str, runtime_id: &str| JwtSessionIssueRequest {
        runtime: Some(veilway_domain::DeviceRuntimeRequest {
            id: runtime_id.to_owned(),
            client_type: client_type.to_owned(),
        }),
        id: SessionId::new(),
        agent_id: initial[0].id,
        workspace_id: ws.id,
        run_id: None,
        audience: policy().audience,
        scopes: policy().scopes,
        ttl_minutes: Some(5),
    };

    let make_proof = |nonce: Option<String>, issued_at: i64| DpopProofReceipt {
        jkt: "A".repeat(43),
        jti_hash: hash_token(&uuid::Uuid::new_v4().to_string()),
        issued_at,
        nonce,
    };

    for (offset, client_type) in [
        (10_i64, "workbuddy"),
        (20_i64, "antigravity"),
        (30_i64, "workbuddy"),
    ] {
        let runtime_id = uuid::Uuid::new_v4().to_string();
        sqlx::query("UPDATE fixture_client_types_clock SET epoch_seconds=$1")
            .bind(now + offset)
            .execute(&pool)
            .await
            .unwrap();
        let req = issue_for_client(client_type, &runtime_id);
        let session_nonce = match store
            .issue_dpop_session(
                record.key_id,
                &req,
                &issuer,
                &make_proof(None, now + offset),
                &DpopReplayPolicy::default(),
            )
            .await
            .unwrap()
        {
            DpopOutcome::UseNonce(n) => n.nonce,
            _ => panic!("session nonce required"),
        };
        let outcome = store
            .issue_dpop_session(
                record.key_id,
                &req,
                &issuer,
                &make_proof(Some(session_nonce), now + offset),
                &DpopReplayPolicy::default(),
            )
            .await
            .unwrap();
        assert!(matches!(outcome, DpopOutcome::Granted(_)));
        let principal = veilway_domain::Principal {
            session_id: req.id,
            agent_id: initial[0].id,
            workspace_id: ws.id,
            run_id: None,
            session_expires_at: time::OffsetDateTime::now_utc(),
        };
        let audit_ctx = store
            .snapshot_audit_context(&principal, None)
            .await
            .unwrap()
            .expect("audit context snapshot");
        assert_eq!(
            audit_ctx.client_type.as_deref(),
            Some(client_type),
            "audit snapshot must preserve runtime client_type {client_type} instead of coercing to mcp"
        );
    }

    let updated = store.list_installations(ws.id).await.unwrap();
    assert_eq!(
        updated[0].recent_client_types,
        vec!["workbuddy".to_owned(), "antigravity".to_owned()]
    );
}
