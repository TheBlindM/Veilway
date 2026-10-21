//! Public repository behavior for sender-bound browser pairing.
use serde_json::json;
use time::OffsetDateTime;
use veilway_domain::*;
use veilway_persistence::{
    AdminMutationContext, DatabaseStore, MasterKey, device_enrollments::StartEnrollment,
};

fn actor() -> AdminMutationContext {
    AdminMutationContext {
        issuer: "veilway:bootstrap".into(),
        subject: "bootstrap".into(),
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
    SshTarget,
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
    let target = SshTarget {
        id: ConnectorId::new(),
        workspace_id: ws.id,
        name: "host".into(),
        description: None,
        host: "127.0.0.1".into(),
        port: 22,
        user: "test".into(),
        credential_ref: "fixture".into(),
        authentication: SshAuthentication::Password,
        host_key_sha256: format!("SHA256:{}", "A".repeat(43)),
        connection_route: ConnectionRoute::default(),
        image_repo_allowlist: vec![],
        created_at: OffsetDateTime::now_utc(),
    };
    store.create_ssh_target(&target).await.unwrap();
    store
        .set_ssh_application_policy(
            ws.id,
            target.id,
            &ApplicationPolicy {
                enabled: true,
                max_duration_seconds: 30,
            },
        )
        .await
        .unwrap();
    (store, ws, target, pool)
}
async fn fixture() -> (std::sync::Arc<DatabaseStore>, Workspace, SshTarget) {
    let (store, ws, target, _) = fixture_with_pool().await;
    (store, ws, target)
}
async fn start(store: &DatabaseStore, ws: Workspace) -> DeviceEnrollment {
    let input = StartEnrollment {
        workspace: ws,
        registration_id: uuid::Uuid::new_v4().to_string(),
        device_name: "Computer".into(),
        client_name: "codex".into(),
        public_key_jwk: json!({"kty":"EC"}),
        device_code_hash: hash_token("private-poll-credential"),
        requested_user_id: None,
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
    let (store, ws, target) = fixture().await;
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
            .decide_device_enrollment(&e.id, e.version, Some(vec![]), None, &actor())
            .await
            .is_err(),
        "no default or wildcard applications"
    );
    let rejected = store
        .decide_device_enrollment(&e.id, e.version, None, None, &actor())
        .await
        .unwrap();
    assert!(
        store
            .decide_device_enrollment(
                &e.id,
                rejected.version,
                Some(vec![target.id]),
                None,
                &actor()
            )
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
    let (store, ws, target) = fixture().await;
    let e = start(&store, ws.clone()).await;
    store
        .decide_device_enrollment(&e.id, e.version, Some(vec![target.id]), None, &actor())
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
    store
        .revoke_installation(ws.id, devices[0].id, &actor())
        .await
        .unwrap();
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
    let (store, ws, target, pool) = fixture_with_pool().await;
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
        .decide_device_enrollment(&e.id, e.version, Some(vec![target.id]), Some(1), &actor())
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
async fn local_pairing_rechecks_the_enrollment_workspace_and_does_not_allow_members_to_self_grant()
{
    let (store, ws, target) = fixture().await;
    let owner = store
        .initialize_local_user("owner@example.test", "Owner", "$argon2id$fixture")
        .await
        .unwrap();
    let hash = hash_token("pair-member-invitation");
    store
        .create_workspace_invitation(
            ws.id,
            owner.id,
            "viewer@example.test",
            WorkspaceRole::Viewer,
            &hash,
            3600,
        )
        .await
        .unwrap();
    let viewer = store
        .register_invited_user(&hash, "viewer@example.test", "Viewer", "$argon2id$fixture")
        .await
        .unwrap();
    let context = |id: UserId| {
        let mut a = actor();
        a.issuer = "veilway:local".into();
        a.subject = id.to_string();
        a
    };
    let e = start(&store, ws.clone()).await;
    assert!(
        store
            .decide_device_enrollment(
                &e.id,
                e.version,
                Some(vec![target.id]),
                None,
                &context(viewer.id)
            )
            .await
            .is_err(),
        "a member must not manufacture an operation grant by pairing"
    );
    store
        .update_workspace_member(ws.id, owner.id, viewer.id, 1, WorkspaceRole::Viewer, false)
        .await
        .unwrap();
    let code = store
        .enrollment_user_code(ws.id, &e.registration_id, &e.jkt)
        .unwrap();
    assert!(
        store
            .lookup_device_enrollment(&code, &context(viewer.id))
            .await
            .is_err()
    );
    assert!(
        store
            .decide_device_enrollment(&e.id, e.version, None, None, &context(viewer.id))
            .await
            .is_err()
    );
    assert!(
        store
            .decide_device_enrollment(&e.id, e.version, Some(vec![target.id]), None, &actor())
            .await
            .is_err(),
        "bootstrap authority closes after account setup"
    );
    assert!(
        store
            .decide_device_enrollment(
                &e.id,
                e.version,
                Some(vec![target.id]),
                None,
                &context(owner.id)
            )
            .await
            .is_ok()
    );
}

#[tokio::test]
async fn a_members_device_uses_only_explicit_operations_and_revocation_applies_to_the_existing_principal()
 {
    use veilway_policy::ApplicationStore;
    let (store, ws, target) = fixture().await;
    let owner = store
        .initialize_local_user("owner@example.test", "Owner", "$argon2id$fixture")
        .await
        .unwrap();
    let hash = hash_token("operation-member-invitation");
    store
        .create_workspace_invitation(
            ws.id,
            owner.id,
            "editor@example.test",
            WorkspaceRole::Editor,
            &hash,
            3600,
        )
        .await
        .unwrap();
    let member = store
        .register_invited_user(&hash, "editor@example.test", "Editor", "$argon2id$fixture")
        .await
        .unwrap();
    let mut a = actor();
    a.issuer = "veilway:local".into();
    a.subject = member.id.to_string();
    let e = start(&store, ws.clone()).await;
    assert!(
        store
            .decide_device_enrollment(&e.id, e.version, Some(vec![target.id]), None, &a)
            .await
            .is_err()
    );
    store
        .grant_member_application_operations(
            ws.id,
            owner.id,
            member.id,
            target.id,
            &["ssh.exec".into()],
        )
        .await
        .unwrap();
    store
        .decide_device_enrollment(&e.id, e.version, Some(vec![target.id]), None, &a)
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
        workspace_id: ws.id,
        run_id: None,
        session_expires_at: OffsetDateTime::now_utc() + time::Duration::minutes(4),
    };
    assert_eq!(
        store.accessible_applications(&principal).await.unwrap()[0].operations,
        vec!["ssh.exec"]
    );
    assert!(
        store
            .authorized_ssh_application(&principal, target.id)
            .await
            .is_ok()
    );
    store
        .update_workspace_member(ws.id, owner.id, member.id, 1, WorkspaceRole::Viewer, true)
        .await
        .unwrap();
    assert!(
        store
            .accessible_applications(&principal)
            .await
            .unwrap()
            .is_empty()
    );
    assert!(
        store
            .authorized_ssh_application(&principal, target.id)
            .await
            .is_err()
    );
    store
        .update_workspace_member(ws.id, owner.id, member.id, 2, WorkspaceRole::Editor, true)
        .await
        .unwrap();
    store
        .grant_member_application_operations(ws.id, owner.id, member.id, target.id, &[])
        .await
        .unwrap();
    assert!(
        store
            .accessible_applications(&principal)
            .await
            .unwrap()
            .is_empty()
    );
    assert!(
        store
            .authorized_ssh_application(&principal, target.id)
            .await
            .is_err()
    );
}

#[tokio::test]
async fn first_account_invalidates_devices_without_a_user_and_execution_admission_denies_them() {
    use veilway_policy::{ExecutionContext, Intent};
    let (store, ws, target) = fixture().await;
    let e = start(&store, ws.clone()).await;
    store
        .decide_device_enrollment(&e.id, e.version, Some(vec![target.id]), None, &actor())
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
        .initialize_local_user("owner@example.test", "Owner", "$argon2id$fixture")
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
        name: "applications.invoke".into(),
        pack: "applications".into(),
        contract_version: 1,
        title: "Application operation".into(),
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
        tool_name: "applications.invoke".into(),
        input: json!({"application_id":target.id,"operation":"ssh.exec","input":{"command":"public-fixture-no-execution"}}),
    };
    assert!(
        store
            .admit_execution(&principal, &intent, ExecutionContext::Tool(&contract))
            .await
            .is_err(),
        "unclaimed bootstrap devices close after account setup"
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
async fn pairing_binds_the_requested_account_and_keeps_owner_separate_from_the_approver() {
    let (store, ws, target) = fixture().await;
    let owner = store
        .initialize_local_user("owner@example.test", "Owner", "$argon2id$fixture")
        .await
        .unwrap();
    let hash = hash_token("profile-editor");
    store
        .create_workspace_invitation(
            ws.id,
            owner.id,
            "editor@example.test",
            WorkspaceRole::Editor,
            &hash,
            3600,
        )
        .await
        .unwrap();
    let editor = store
        .register_invited_user(&hash, "editor@example.test", "Editor", "$argon2id$fixture")
        .await
        .unwrap();
    store
        .grant_member_application_operations(
            ws.id,
            owner.id,
            editor.id,
            target.id,
            &["ssh.exec".into()],
        )
        .await
        .unwrap();
    let input = StartEnrollment {
        workspace: ws.clone(),
        registration_id: uuid::Uuid::new_v4().to_string(),
        device_name: "Account profile".into(),
        client_name: "workbuddy".into(),
        public_key_jwk: json!({"kty":"EC"}),
        device_code_hash: hash_token("profile-poll"),
        requested_user_id: Some(owner.id),
    };
    let nonce = match store
        .start_device_enrollment(input.clone(), &proof(None), &DpopReplayPolicy::default())
        .await
        .unwrap()
    {
        DpopOutcome::UseNonce(n) => n.nonce,
        _ => panic!("nonce"),
    };
    let e = match store
        .start_device_enrollment(input, &proof(Some(nonce)), &DpopReplayPolicy::default())
        .await
        .unwrap()
    {
        DpopOutcome::Granted(e) => e,
        _ => panic!("enrollment"),
    };
    let mut context = actor();
    context.issuer = "veilway:local".into();
    context.subject = editor.id.to_string();
    assert!(
        store
            .decide_device_enrollment(&e.id, e.version, Some(vec![target.id]), None, &context)
            .await
            .is_err()
    );
    context.subject = owner.id.to_string();
    let approved = store
        .decide_device_enrollment(&e.id, e.version, Some(vec![target.id]), None, &context)
        .await
        .unwrap();
    assert_eq!(approved.owner_user_id, Some(owner.id));
    let nonce = match store
        .poll_device_enrollment(
            &e.id,
            &hash_token("profile-poll"),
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
            &hash_token("profile-poll"),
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
    let (store, ws, mut target) = fixture().await;
    let owner = store
        .initialize_local_user("owner@example.test", "Owner", "$argon2id$fixture")
        .await
        .unwrap();
    let mut actor = actor();
    actor.issuer = "veilway:local".into();
    actor.subject = owner.id.to_string();
    let e = start(&store, ws.clone()).await;
    store
        .decide_device_enrollment(&e.id, e.version, Some(vec![target.id]), None, &actor)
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
                operation: "ssh.exec".into(),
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
        tool_name: "applications.invoke".into(),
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
    store
        .update_ssh_target_checked(ws.id, "host", &target, None)
        .await
        .unwrap();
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
async fn mysql_application_policy_selects_read_or_write_operation() {
    let pool = veilway_persistence::connect_and_migrate("sqlite::memory:")
        .await
        .unwrap();
    let store = DatabaseStore::with_master_key(pool, MasterKey::from_bytes([7; 32]));
    let ws = Workspace {
        id: WorkspaceId::new(),
        slug: "sql-apps".into(),
        display_name: "SQL apps".into(),
        created_at: OffsetDateTime::now_utc(),
    };
    store.create_workspace(&ws).await.unwrap();
    let target = MysqlTarget {
        id: ConnectorId::new(),
        workspace_id: ws.id,
        name: "ops-db".into(),
        connection: MysqlConnection {
            endpoint: NetworkEndpoint {
                host: "mysql.internal".into(),
                port: 3306,
            },
            database: "ops".into(),
            queries: std::collections::BTreeMap::new(),
            tls: false,
            tls_ca_ref: None,
            tls_client_identity_ref: None,
            route: ConnectionRoute::default(),
        },
        credential_ref: "ops-db".into(),
        created_at: OffsetDateTime::now_utc(),
    };
    target.validate().unwrap();
    store.create_mysql_target(&target).await.unwrap();

    let policy = ApplicationPolicy {
        enabled: true,
        max_duration_seconds: 30,
    };
    store
        .set_mysql_application_policy(ws.id, target.id, &policy)
        .await
        .unwrap();
    let apps = store.list_applications(ws.id).await.unwrap();
    let app = apps.iter().find(|app| app.id == target.id).unwrap();
    assert_eq!(app.operations, vec!["mysql.exec".to_string()]);
}

#[tokio::test]
async fn redis_application_policy_selects_read_or_write_operation() {
    let pool = veilway_persistence::connect_and_migrate("sqlite::memory:")
        .await
        .unwrap();
    let store = DatabaseStore::with_master_key(pool, MasterKey::from_bytes([8; 32]));
    let ws = Workspace {
        id: WorkspaceId::new(),
        slug: "cache-apps".into(),
        display_name: "Cache apps".into(),
        created_at: OffsetDateTime::now_utc(),
    };
    store.create_workspace(&ws).await.unwrap();
    let target = RedisTarget {
        id: ConnectorId::new(),
        workspace_id: ws.id,
        name: "jobs-cache".into(),
        connection: RedisConnection {
            endpoint: NetworkEndpoint {
                host: "redis.internal".into(),
                port: 6379,
            },
            key_prefix: "jobs:".into(),
            database: 0,
            tls: false,
            tls_ca_ref: None,
            tls_client_identity_ref: None,
            route: ConnectionRoute::default(),
        },
        credential_ref: "jobs-cache".into(),
        created_at: OffsetDateTime::now_utc(),
    };
    target.validate().unwrap();
    store.create_redis_target(&target).await.unwrap();

    let policy = ApplicationPolicy {
        enabled: true,
        max_duration_seconds: 30,
    };
    store
        .set_redis_application_policy(ws.id, target.id, &policy)
        .await
        .unwrap();
    let apps = store.list_applications(ws.id).await.unwrap();
    let app = apps.iter().find(|app| app.id == target.id).unwrap();
    assert_eq!(app.operations, vec!["redis.exec".to_string()]);
}
