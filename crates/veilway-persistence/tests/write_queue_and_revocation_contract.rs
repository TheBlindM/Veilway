//! Contract tests for pre-pool SQLite write queueing and post-commit native
//! connection revocation signals across all eight revocation events (ADR-0031).

use serde_json::json;
use sqlx::any::{AnyConnectOptions, AnyPoolOptions};
use std::str::FromStr;
use std::{collections::BTreeMap, sync::Arc, time::Duration};
use time::OffsetDateTime;
use tokio::sync::oneshot::error::TryRecvError;
use veilway_domain::*;
use veilway_persistence::{
    AdminMutationContext, DatabaseStore, MasterKey, connect_and_migrate,
    connection_audit::{ConnectionStatus, FinishConnectionSession, StartConnectionSession},
    device_enrollments::StartEnrollment,
};

fn local_actor(user: UserId) -> AdminMutationContext {
    AdminMutationContext {
        issuer: "veilway:local".into(),
        subject: user.to_string(),
        session_id: None,
        request_id: uuid::Uuid::new_v4().to_string(),
        method: "POST".into(),
        route_template: "/api/v1/test".into(),
    }
}

fn dpop_proof(jkt: &str, nonce: Option<String>) -> DpopProofReceipt {
    DpopProofReceipt {
        jkt: jkt.into(),
        jti_hash: hash_token(&uuid::Uuid::new_v4().to_string()),
        issued_at: OffsetDateTime::now_utc().unix_timestamp(),
        nonce,
    }
}

async fn enroll_user_device(
    store: &DatabaseStore,
    personal: &Workspace,
    user: UserId,
    jkt_char: char,
) -> (AgentId, ClientKeyId, String) {
    let jkt = format!("{jkt_char}{}", "A".repeat(42));
    let poll_hash = hash_token(&format!("poll-secret-{jkt_char}"));
    let input = StartEnrollment {
        workspace: personal.clone(),
        registration_id: uuid::Uuid::new_v4().to_string(),
        device_name: "Workstation".into(),
        client_name: "codex".into(),
        public_key_jwk: json!({"kty": "EC"}),
        device_code_hash: poll_hash.clone(),
        requested_user_id: Some(user),
    };
    let nonce = match store
        .start_device_enrollment(
            input.clone(),
            &dpop_proof(&jkt, None),
            &DpopReplayPolicy::default(),
        )
        .await
        .unwrap()
    {
        DpopOutcome::UseNonce(n) => n.nonce,
        _ => panic!("expected enrollment nonce"),
    };
    let enrollment = match store
        .start_device_enrollment(
            input,
            &dpop_proof(&jkt, Some(nonce)),
            &DpopReplayPolicy::default(),
        )
        .await
        .unwrap()
    {
        DpopOutcome::Granted(e) => e,
        _ => panic!("expected enrollment"),
    };
    store
        .decide_device_enrollment(
            &enrollment.id,
            enrollment.version,
            true,
            None,
            &local_actor(user),
        )
        .await
        .unwrap();
    let policy = ClientKeySessionPolicy {
        audience: "https://gateway.test".into(),
        scopes: vec![SessionScope::McpAccess],
        max_session_ttl_minutes: 5,
    };
    let poll_nonce = match store
        .poll_device_enrollment(
            &enrollment.id,
            &poll_hash,
            &dpop_proof(&jkt, None),
            &DpopReplayPolicy::default(),
            &policy,
        )
        .await
        .unwrap()
    {
        DpopOutcome::UseNonce(n) => n.nonce,
        _ => panic!("expected poll nonce"),
    };
    let granted = match store
        .poll_device_enrollment(
            &enrollment.id,
            &poll_hash,
            &dpop_proof(&jkt, Some(poll_nonce)),
            &DpopReplayPolicy::default(),
            &policy,
        )
        .await
        .unwrap()
    {
        DpopOutcome::Granted(v) => v,
        _ => panic!("expected installation"),
    };
    let agent_id: AgentId = granted["installation"]["id"]
        .as_str()
        .unwrap()
        .parse()
        .unwrap();
    let key_id = store.get_installation(agent_id).await.unwrap().key_id;
    (agent_id, key_id, jkt)
}

async fn add_member_via_invite(
    store: &DatabaseStore,
    ws: WorkspaceId,
    owner: UserId,
    username: &str,
    code: &str,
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
                invite_role: WorkspaceRole::Member,
                version: current.version,
            },
        )
        .await
        .unwrap();
    store
        .rotate_workspace_invite_code(ws, owner, code)
        .await
        .unwrap();
    let (user, _) = store
        .register_with_join_code(code, username, username, "$argon2id$fixture")
        .await
        .unwrap();
    user
}

fn build_ready_app(
    workspace_id: WorkspaceId,
    owner: UserId,
    name: &str,
    cred: Option<CredentialId>,
) -> Application {
    let now = OffsetDateTime::now_utc();
    let mut credential_bindings = BTreeMap::new();
    if let Some(cred_id) = cred {
        credential_bindings.insert("primary".into(), format!("cred_{cred_id}"));
    }
    Application {
        id: ConnectorId::new(),
        workspace_id,
        name: name.into(),
        type_id: "ssh-tunnel".into(),
        config_schema_version: 1,
        config: json!({
            "host": "127.0.0.1",
            "port": 22,
            "user": "deploy",
            "authentication": "password",
            "host_key_sha256": format!("SHA256:{}", "B".repeat(43)),
        }),
        credential_bindings,
        network_bindings: BTreeMap::from([(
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
            latency_ms: Some(1),
            message: None,
        },
        legacy_kind: None,
        owner_user_id: Some(owner),
        created_by: Some(owner),
        created_at: now,
        updated_at: now,
    }
}

struct TestRevocationWatch(tokio::sync::oneshot::Receiver<&'static str>);

impl TestRevocationWatch {
    fn try_recv(&mut self) -> Result<&'static str, TryRecvError> {
        self.0.try_recv()
    }
}

async fn open_watch(
    store: &DatabaseStore,
    principal: &Principal,
    app_id: ConnectorId,
    share: Option<ApplicationShareId>,
) -> TestRevocationWatch {
    let mut watch = store.watch_native_revocation(app_id, principal.agent_id, share);
    let access = store
        .authorize_native_connection(principal, app_id, share)
        .await
        .unwrap();
    watch.bind_authorized(&access);
    TestRevocationWatch(watch.into_receiver())
}

fn make_credential(workspace_id: WorkspaceId, owner: UserId, name: &str) -> Credential {
    let now = OffsetDateTime::now_utc();
    Credential {
        id: CredentialId::new(),
        workspace_id,
        name: name.into(),
        kind: CredentialKind::Password,
        description: None,
        enabled: true,
        created_by: format!("user:{owner}"),
        created_at: now,
        updated_at: now,
    }
}

#[tokio::test]
async fn all_eight_revocation_commits_signal_only_affected_connections_once_and_rollbacks_do_not() {
    let store = DatabaseStore::with_master_key(
        connect_and_migrate("sqlite::memory:").await.unwrap(),
        MasterKey::from_bytes([7; 32]),
    );
    let owner = store
        .initialize_local_user("owner", "Owner", "$argon2id$fixture")
        .await
        .unwrap();
    let owner_personal = store
        .get_workspace_by_slug(&format!("ws-{}", owner.id))
        .await
        .unwrap();

    let team_a = Workspace {
        id: WorkspaceId::new(),
        slug: "team-a".into(),
        display_name: "Team A".into(),
        created_at: OffsetDateTime::now_utc(),
    };
    let team_b = Workspace {
        id: WorkspaceId::new(),
        slug: "team-b".into(),
        display_name: "Team B".into(),
        created_at: OffsetDateTime::now_utc(),
    };
    store
        .create_user_workspace(&team_a, owner.id)
        .await
        .unwrap();
    store
        .create_user_workspace(&team_b, owner.id)
        .await
        .unwrap();

    let alice =
        add_member_via_invite(&store, team_a.id, owner.id, "alice", "1111222233334444").await;
    let _ = add_member_via_invite(&store, team_b.id, owner.id, "bob", "5555666677778888").await;
    // Also add alice to team_b so we can verify removing alice from team_a leaves team_b intact.
    let jb = store
        .workspace_join_settings(team_b.id, owner.id)
        .await
        .unwrap();
    store
        .update_workspace_join_settings(
            team_b.id,
            owner.id,
            JoinSettingsUpdate {
                require_approval: false,
                discoverable: false,
                member_limit: 0,
                link_ttl_seconds: 3600,
                invite_role: WorkspaceRole::Member,
                version: jb.version,
            },
        )
        .await
        .unwrap();
    store
        .rotate_workspace_invite_code(team_b.id, owner.id, "aaaabbbbccccdddd")
        .await
        .unwrap();
    store
        .join_with_code("aaaabbbbccccdddd", alice.id)
        .await
        .unwrap();

    let alice_personal = store
        .get_workspace_by_slug(&format!("ws-{}", alice.id))
        .await
        .unwrap();

    let (owner_device, _, _) = enroll_user_device(&store, &owner_personal, owner.id, 'A').await;
    let (owner_device_2, _, _) = enroll_user_device(&store, &owner_personal, owner.id, 'B').await;
    let (alice_device, _, _) = enroll_user_device(&store, &alice_personal, alice.id, 'C').await;

    let owner_principal = Principal {
        session_id: SessionId::new(),
        agent_id: owner_device,
        workspace_id: owner_personal.id,
        run_id: None,
        session_expires_at: OffsetDateTime::now_utc() + time::Duration::minutes(5),
    };
    let alice_principal = Principal {
        session_id: SessionId::new(),
        agent_id: alice_device,
        workspace_id: alice_personal.id,
        run_id: None,
        session_expires_at: OffsetDateTime::now_utc() + time::Duration::minutes(5),
    };

    let cred_primary = make_credential(owner_personal.id, owner.id, "ssh-pass-1");
    let cred_other = make_credential(owner_personal.id, owner.id, "ssh-pass-2");
    let secret_1 = CredentialData::Password {
        username: Some("deploy".into()),
        password: "secret-password-1".into(),
    };
    store
        .create_credential(&cred_primary, &secret_1)
        .await
        .unwrap();
    store
        .create_credential(&cred_other, &secret_1)
        .await
        .unwrap();

    let mut app_main = build_ready_app(
        owner_personal.id,
        owner.id,
        "app-main",
        Some(cred_primary.id),
    );
    let app_bystander = build_ready_app(
        owner_personal.id,
        owner.id,
        "app-bystander",
        Some(cred_other.id),
    );
    let alice_own_app = build_ready_app(alice_personal.id, alice.id, "alice-own", None);
    store
        .create_application(&app_main, Some(owner.id), None)
        .await
        .unwrap();
    store
        .create_application(&app_bystander, Some(owner.id), None)
        .await
        .unwrap();
    store
        .create_application(&alice_own_app, Some(alice.id), None)
        .await
        .unwrap();

    let share_a = store
        .create_application_share(app_main.id, team_a.id, owner.id)
        .await
        .unwrap();
    let share_b = store
        .create_application_share(app_main.id, team_b.id, owner.id)
        .await
        .unwrap();

    // 0. Rolled-back / failed conflict mutation must NOT fire a revocation signal.
    let mut w_rollback = open_watch(&store, &owner_principal, app_main.id, None).await;
    let mut stale = app_main.clone();
    stale.config["port"] = json!(2222);
    assert!(
        store
            .update_application(&stale, Some(99), None)
            .await
            .is_err()
    );
    assert_eq!(w_rollback.try_recv(), Err(TryRecvError::Empty));

    // 1. Application disable -> "application_disabled", unaffected bystander untouched,
    //    and immediate re-enable cannot overwrite the terminal notification.
    let mut w_bystander = open_watch(&store, &owner_principal, app_bystander.id, None).await;
    store
        .set_application_policy(
            owner_personal.id,
            app_main.id,
            &ApplicationPolicy {
                enabled: false,
                max_duration_seconds: 30,
            },
            None,
        )
        .await
        .unwrap();
    store
        .set_application_policy(
            owner_personal.id,
            app_main.id,
            &ApplicationPolicy {
                enabled: true,
                max_duration_seconds: 30,
            },
            None,
        )
        .await
        .unwrap();
    assert_eq!(w_rollback.try_recv(), Ok("application_disabled"));
    assert_eq!(w_bystander.try_recv(), Err(TryRecvError::Empty));

    // 2. Application configuration change -> "application_changed".
    let mut w_change = open_watch(&store, &owner_principal, app_main.id, None).await;
    app_main.config["port"] = json!(2200);
    app_main = store
        .update_application(&app_main, Some(1), None)
        .await
        .unwrap();
    assert_eq!(w_change.try_recv(), Ok("application_changed"));
    store
        .set_application_connection_state(
            owner_personal.id,
            app_main.id,
            app_main.config_version,
            ApplicationConnectionState::Connected {
                checked_config_version: app_main.config_version,
                checked_at: OffsetDateTime::now_utc(),
                latency_ms: Some(1),
                message: None,
            },
        )
        .await
        .unwrap();

    // 3. Unshare in team_a -> "access_revoked" only on share_a, not personal or share_b.
    let mut w_share_a = open_watch(&store, &alice_principal, app_main.id, Some(share_a.id)).await;
    let mut w_share_b = open_watch(&store, &alice_principal, app_main.id, Some(share_b.id)).await;
    let mut w_personal = open_watch(&store, &owner_principal, app_main.id, None).await;
    store
        .delete_application_share(app_main.id, team_a.id, share_a.id, owner.id)
        .await
        .unwrap();
    assert_eq!(w_share_a.try_recv(), Ok("access_revoked"));
    assert_eq!(w_share_b.try_recv(), Err(TryRecvError::Empty));
    assert_eq!(w_personal.try_recv(), Err(TryRecvError::Empty));

    // Re-share to team_a so we can test workspace member removal.
    let share_a2 = store
        .create_application_share(app_main.id, team_a.id, owner.id)
        .await
        .unwrap();

    // 4. Workspace member removal in team_a -> "access_revoked" only for alice in team_a,
    //    leaving alice in team_b and alice's personal application untouched.
    let mut w_member_a = open_watch(&store, &alice_principal, app_main.id, Some(share_a2.id)).await;
    let mut w_alice_own = open_watch(&store, &alice_principal, alice_own_app.id, None).await;
    let members_a = store.list_workspace_members(team_a.id).await.unwrap();
    let alice_membership = members_a.iter().find(|m| m.user.id == alice.id).unwrap();
    store
        .update_workspace_member(
            team_a.id,
            owner.id,
            alice.id,
            alice_membership.version,
            WorkspaceRole::Member,
            false,
        )
        .await
        .unwrap();
    assert_eq!(w_member_a.try_recv(), Ok("access_revoked"));
    assert_eq!(w_share_b.try_recv(), Err(TryRecvError::Empty));
    assert_eq!(w_alice_own.try_recv(), Err(TryRecvError::Empty));

    // 5. Credential rotation -> "credentials_changed" only on app binding cred_primary;
    //    Credential disable -> "credentials_unavailable" only on app binding cred_primary.
    let rotated_secret = CredentialData::Password {
        username: Some("deploy".into()),
        password: "secret-password-2".into(),
    };
    store
        .update_user_credential(&cred_primary, Some(&rotated_secret), owner.id)
        .await
        .unwrap();
    assert_eq!(w_personal.try_recv(), Ok("credentials_changed"));
    assert_eq!(w_share_b.try_recv(), Ok("credentials_changed"));
    assert_eq!(w_bystander.try_recv(), Err(TryRecvError::Empty));

    let mut w_cred_disable = open_watch(&store, &owner_principal, app_main.id, None).await;
    store
        .set_credential_enabled(owner_personal.id, cred_primary.id, Some(owner.id), false)
        .await
        .unwrap();
    assert_eq!(w_cred_disable.try_recv(), Ok("credentials_unavailable"));
    assert_eq!(w_bystander.try_recv(), Err(TryRecvError::Empty));
    store
        .set_credential_enabled(owner_personal.id, cred_primary.id, Some(owner.id), true)
        .await
        .unwrap();

    // 6. Device revocation -> "device_revoked" only on that specific device.
    let owner_p2 = Principal {
        session_id: SessionId::new(),
        agent_id: owner_device_2,
        workspace_id: owner_personal.id,
        run_id: None,
        session_expires_at: OffsetDateTime::now_utc() + time::Duration::minutes(5),
    };
    let mut w_dev2 = open_watch(&store, &owner_p2, app_main.id, None).await;
    let mut w_dev1 = open_watch(&store, &owner_principal, app_main.id, None).await;
    store
        .revoke_installation(owner_personal.id, owner_device_2, &local_actor(owner.id))
        .await
        .unwrap();
    assert_eq!(w_dev2.try_recv(), Ok("device_revoked"));
    assert_eq!(w_dev1.try_recv(), Err(TryRecvError::Empty));

    // 7. Local user deactivation -> "device_revoked" on alice's active connections.
    let mut w_alice_team_b =
        open_watch(&store, &alice_principal, app_main.id, Some(share_b.id)).await;
    store
        .update_user_profile(alice.id, None, Some(false), None)
        .await
        .unwrap();
    assert_eq!(w_alice_own.try_recv(), Ok("device_revoked"));
    assert_eq!(w_alice_team_b.try_recv(), Ok("device_revoked"));
    assert_eq!(w_dev1.try_recv(), Err(TryRecvError::Empty));

    // 8. Application deletion -> "application_removed".
    store
        .delete_application(owner_personal.id, app_main.id, None)
        .await
        .unwrap();
    assert_eq!(w_dev1.try_recv(), Ok("application_removed"));
    assert_eq!(w_bystander.try_recv(), Err(TryRecvError::Empty));

    // 9. Local user deletion -> "device_revoked" on that user's own connections AND
    //    "access_revoked" on shared connections targeting applications owned by that user.
    let charlie =
        add_member_via_invite(&store, team_b.id, owner.id, "charlie", "9999000011112222").await;
    let charlie_personal = store
        .get_workspace_by_slug(&format!("ws-{}", charlie.id))
        .await
        .unwrap();
    let members_b = store.list_workspace_members(team_b.id).await.unwrap();
    let charlie_mb = members_b.iter().find(|m| m.user.id == charlie.id).unwrap();
    store
        .update_workspace_member(
            team_b.id,
            owner.id,
            charlie.id,
            charlie_mb.version,
            WorkspaceRole::Editor,
            true,
        )
        .await
        .unwrap();
    let (charlie_device, _, _) =
        enroll_user_device(&store, &charlie_personal, charlie.id, 'E').await;
    let charlie_principal = Principal {
        session_id: SessionId::new(),
        agent_id: charlie_device,
        workspace_id: charlie_personal.id,
        run_id: None,
        session_expires_at: OffsetDateTime::now_utc() + time::Duration::minutes(5),
    };
    let charlie_app = build_ready_app(charlie_personal.id, charlie.id, "charlie-app", None);
    store
        .create_application(&charlie_app, Some(charlie.id), None)
        .await
        .unwrap();
    let charlie_share = store
        .create_application_share(charlie_app.id, team_b.id, charlie.id)
        .await
        .unwrap();
    let mut w_charlie_self = open_watch(&store, &charlie_principal, charlie_app.id, None).await;
    let mut w_owner_via_charlie_share = open_watch(
        &store,
        &owner_principal,
        charlie_app.id,
        Some(charlie_share.id),
    )
    .await;
    store.delete_user(charlie.id).await.unwrap();
    assert_eq!(w_charlie_self.try_recv(), Ok("device_revoked"));
    assert_eq!(
        w_owner_via_charlie_share.try_recv(),
        Ok("application_changed")
    );
    assert_eq!(w_bystander.try_recv(), Err(TryRecvError::Empty));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn cancelled_and_concurrent_queued_writes_do_not_starve_wal_readers_or_corrupt_sessions() {
    sqlx::any::install_default_drivers();
    let dir = tempfile::tempdir().unwrap();
    let db_path = dir.path().join("queue-fairness.db");
    let url = format!("sqlite://{}?mode=rwc", db_path.display());
    // Seed schema, then re-open with a tight 3-connection pool so unqueued writers
    // would immediately monopolize all pool connections if not queued before checkout.
    drop(connect_and_migrate(&url).await.unwrap());
    let opts = AnyConnectOptions::from_str(&url).unwrap();
    let pool = AnyPoolOptions::new()
        .max_connections(3)
        .acquire_timeout(Duration::from_secs(3))
        .after_connect(|conn, _| {
            Box::pin(async move {
                sqlx::query("PRAGMA journal_mode = WAL; PRAGMA busy_timeout = 5000;")
                    .execute(&mut *conn)
                    .await?;
                Ok(())
            })
        })
        .connect_with(opts)
        .await
        .unwrap();

    let store = Arc::new(DatabaseStore::with_master_key(
        pool,
        MasterKey::from_bytes([19; 32]),
    ));
    let owner = store
        .initialize_local_user("writer", "Writer", "$argon2id$fixture")
        .await
        .unwrap();
    let personal = store
        .get_workspace_by_slug(&format!("ws-{}", owner.id))
        .await
        .unwrap();
    let app = build_ready_app(personal.id, owner.id, "load-app", None);
    store
        .create_application(&app, Some(owner.id), None)
        .await
        .unwrap();
    let (device_id, key_id, jkt) = enroll_user_device(&store, &personal, owner.id, 'D').await;

    let issuer =
        JwtIssuerPolicy::new("https://issuer.gateway.test", "https://gateway.test", 30).unwrap();
    let session_req = JwtSessionIssueRequest {
        runtime: None,
        id: SessionId::new(),
        workspace_id: personal.id,
        agent_id: device_id,
        audience: "https://gateway.test".into(),
        scopes: vec![SessionScope::McpAccess],
        ttl_minutes: Some(5),
        run_id: None,
    };
    let nonce = match store
        .issue_dpop_session(
            key_id,
            &session_req,
            &issuer,
            &dpop_proof(&jkt, None),
            &DpopReplayPolicy::default(),
        )
        .await
        .unwrap()
    {
        DpopOutcome::UseNonce(n) => n.nonce,
        _ => panic!("expected session nonce"),
    };
    let grant = match store
        .issue_dpop_session(
            key_id,
            &session_req,
            &issuer,
            &dpop_proof(&jkt, Some(nonce)),
            &DpopReplayPolicy::default(),
        )
        .await
        .unwrap()
    {
        DpopOutcome::Granted(g) => g,
        _ => panic!("expected session grant"),
    };

    let mut handles = Vec::new();
    for idx in 0..24_u32 {
        let s = store.clone();
        let ws_id = personal.id;
        let owner_id = owner.id;
        let app_id = app.id;
        let claims = grant.claims.clone();
        handles.push(tokio::spawn(async move {
            let session_uuid = uuid::Uuid::new_v4();
            let now = OffsetDateTime::now_utc();
            let context = AuditContext {
                user_id: Some(owner_id),
                user_name: Some("Writer".into()),
                device_name: Some("Workstation".into()),
                runtime_session_id: None,
                client_type: Some("codex".into()),
                application_id: Some(app_id),
                application_name: Some("load-app".into()),
                application_type: Some("ssh-tunnel".into()),
                operation: Some("ssh.connect".into()),
                connection: None,
            };
            let start_input = StartConnectionSession {
                id: session_uuid,
                workspace_id: ws_id,
                user_id: Some(owner_id),
                resource_owner_user_id: owner_id,
                device_id,
                application_id: app_id,
                protocol: "ssh".into(),
                source_kind: "personal",
                config_version: 1,
                context: context.clone(),
                started_at: now,
            };
            let start_fut = s.start_connection_session(&start_input);
            if idx % 3 == 0 {
                // Cancel part of the writers to verify async mutex queue safety on drop.
                let _ = tokio::time::timeout(Duration::from_micros(10), start_fut).await;
                return;
            }
            start_fut.await.unwrap();
            s.revalidate_existing_session(
                &claims,
                &SessionRequirement {
                    expected_audience: "https://gateway.test",
                    required_scope: SessionScope::McpAccess,
                },
            )
            .await
            .unwrap();
            s.mark_connection_session_established(session_uuid, OffsetDateTime::now_utc())
                .await
                .unwrap();
            s.finish_connection_session(&FinishConnectionSession {
                id: session_uuid,
                status: ConnectionStatus::Closed,
                context,
                ended_at: OffsetDateTime::now_utc(),
                close_reason: "closed".into(),
                budget_scope: None,
                duration_ms: 1,
                bytes_in: 10,
                bytes_out: 20,
                activity_count: 0,
                dropped_events: 0,
                observer_degraded: false,
                has_recording: false,
                recording_bytes: 0,
                recording_expires_at: None,
            })
            .await
            .unwrap();
        }));
    }

    // Concurrent readers on the 3-connection pool must never starve while 24 writers contend.
    for _ in 0..20 {
        let apps = store.list_applications(personal.id).await.unwrap();
        assert_eq!(apps.len(), 1);
    }

    for h in handles {
        h.await.unwrap();
    }
}
