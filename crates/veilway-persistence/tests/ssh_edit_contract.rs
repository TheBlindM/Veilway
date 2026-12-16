//! Direct editor changes are guarded by a fresh connection check, not approval.
use time::OffsetDateTime;
use veilway_domain::*;
use veilway_persistence::{AdminMutationContext, DatabaseStore, MasterKey, connect_and_migrate};

#[tokio::test]
async fn editor_changes_connection_and_successful_check_resumes_enabled_application() {
    let pool = connect_and_migrate("sqlite::memory:").await.unwrap();
    let store = DatabaseStore::with_master_key(pool.clone(), MasterKey::from_bytes([44; 32]));
    let owner = store
        .create_local_user("owner", "Owner", "$argon2id$fixture", false)
        .await
        .unwrap();
    let editor = store
        .create_local_user("editor", "Editor", "$argon2id$fixture", false)
        .await
        .unwrap();
    let ws = Workspace {
        id: WorkspaceId::new(),
        slug: "team".into(),
        display_name: "Team".into(),
        created_at: OffsetDateTime::now_utc(),
    };
    store.create_workspace(&ws).await.unwrap();
    for (user, role) in [(owner.id, "owner"), (editor.id, "editor")] {
        sqlx::query("INSERT INTO workspace_members(workspace_id,user_id,role,active,version,created_at) VALUES($1,$2,$3,1,1,0)").bind(ws.id.to_string()).bind(user.to_string()).bind(role).execute(&pool).await.unwrap();
    }
    let credential = Credential {
        id: CredentialId::new(),
        workspace_id: ws.id,
        name: "team-password".into(),
        kind: CredentialKind::Password,
        enabled: true,
        description: None,
        created_by: format!("user:{}", owner.id),
        created_at: OffsetDateTime::now_utc(),
        updated_at: OffsetDateTime::now_utc(),
    };
    store
        .create_credential(
            &credential,
            &CredentialData::Password {
                username: None,
                password: "public-fixture".into(),
            },
        )
        .await
        .unwrap();
    let target = SshTarget {
        id: ConnectorId::new(),
        workspace_id: ws.id,
        name: "server".into(),
        host: "first.internal".into(),
        port: 22,
        user: "developer".into(),
        credential_ref: format!("cred_{}", credential.id),
        authentication: SshAuthentication::Password,
        host_key_sha256: format!("SHA256:{}", "a".repeat(43)),
        connection_route: ConnectionRoute::default(),
        image_repo_allowlist: vec![],
        description: None,
        created_at: OffsetDateTime::now_utc(),
    };
    store
        .create_owned_ssh_draft(&target, owner.id)
        .await
        .unwrap();
    let context = AdminMutationContext {
        issuer: "veilway:local".into(),
        subject: editor.id.to_string(),
        session_id: None,
        request_id: "ssh-edit-fixture".into(),
        method: "POST".into(),
        route_template: "/api/v1/workspaces/{slug}/ssh-targets/{name}/check".into(),
    };
    let state = store.ssh_console_state(&target).await.unwrap();
    let checked = store
        .record_ssh_check(&target, state.version, Ok(24), &context)
        .await
        .unwrap();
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
    let changed = SshTarget {
        host: "second.internal".into(),
        user: "operator".into(),
        ..target.clone()
    };
    store
        .update_user_ssh_target(
            ws.id,
            &target.name,
            &changed,
            Some(checked.version),
            editor.id,
        )
        .await
        .unwrap();
    let pending = store.ssh_console_state(&changed).await.unwrap();
    assert_eq!(pending.phase, "draft");
    assert_eq!(pending.latency_ms, None);
    assert!(pending.blocks_access());
    assert!(
        store
            .get_application(ws.id, target.id)
            .await
            .unwrap()
            .unwrap()
            .policy
            .enabled,
        "configuration checks must not discard the enabled setting"
    );
    assert!(
        store
            .record_ssh_check(&target, checked.version, Ok(30), &context)
            .await
            .is_err(),
        "a stale check must not validate the new connection"
    );
    let ready = store
        .record_ssh_check(&changed, pending.version, Ok(17), &context)
        .await
        .unwrap();
    assert_eq!(ready.phase, "ready");
    assert_eq!(
        store.ssh_console_state(&changed).await.unwrap().latency_ms,
        Some(17)
    );
    assert!(!ready.blocks_access());
    let application = store
        .get_application(ws.id, target.id)
        .await
        .unwrap()
        .unwrap();
    assert!(application.policy.enabled);
    assert!(
        application
            .connection_state
            .permits_execution(application.config_version)
    );
}
