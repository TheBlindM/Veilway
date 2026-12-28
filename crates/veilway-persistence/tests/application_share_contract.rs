use std::collections::BTreeMap;
use time::OffsetDateTime;
use veilway_domain::*;
use veilway_persistence::{DatabaseStore, MasterKey, connect_and_migrate};

fn application(workspace: WorkspaceId, owner: UserId) -> Application {
    let now = OffsetDateTime::now_utc();
    Application {
        id: ConnectorId::new(),
        workspace_id: workspace,
        name: "shared-api".into(),

        type_id: "http".into(),

        config_schema_version: 1,
        config: serde_json::json!({"host": "api.internal"}),
        credential_bindings: BTreeMap::new(),
        network_bindings: BTreeMap::from([(
            "primary".into(),
            NetworkBinding {
                transport: NetworkTransport::Tcp,
                host: "api.internal".into(),
                port: 443,
            },
        )]),
        operations: vec!["http.request".into(), "http.check".into()],
        policy: ApplicationPolicy::default(),
        config_version: 1,
        connection_state: ApplicationConnectionState::Draft,
        legacy_kind: None,
        owner_user_id: Some(owner),
        created_by: Some(owner),
        created_at: now,
        updated_at: now,
    }
}

async fn member(pool: &sqlx::AnyPool, workspace: WorkspaceId, user: UserId, role: &str) {
    sqlx::query(
        "INSERT INTO workspace_members(workspace_id,user_id,role,active,version,created_at)
         VALUES($1,$2,$3,1,1,0)",
    )
    .bind(workspace.to_string())
    .bind(user.to_string())
    .bind(role)
    .execute(pool)
    .await
    .unwrap();
}

#[tokio::test]
async fn interactive_ssh_requires_private_scope_in_both_edit_and_share_transactions() {
    let store = DatabaseStore::with_master_key(
        connect_and_migrate("sqlite::memory:").await.unwrap(),
        MasterKey::from_bytes([41; 32]),
    );
    let owner = store
        .initialize_local_user("owner", "Owner", "$argon2id$fixture")
        .await
        .unwrap();
    let personal = store
        .get_workspace_by_slug(&format!("ws-{}", owner.id))
        .await
        .unwrap();
    let team = Workspace {
        id: WorkspaceId::new(),
        slug: "team".into(),
        display_name: "Team".into(),
        created_at: OffsetDateTime::now_utc(),
    };
    store.create_user_workspace(&team, owner.id).await.unwrap();
    let mut ssh = application(personal.id, owner.id);
    ssh.type_id = "ssh-tunnel".into();
    ssh.operations = vec!["ssh.connect".into()];
    ssh.config = serde_json::json!({"user":"alice", "authentication":"password"});
    store
        .create_application(&ssh, Some(owner.id), None)
        .await
        .unwrap();
    let share = store
        .create_application_share(ssh.id, team.id, owner.id)
        .await
        .unwrap();
    ssh.config["interactive_auth"] = serde_json::json!("if_requested");
    let denied = store
        .update_application(&ssh, Some(1), None)
        .await
        .unwrap_err();
    assert_eq!(denied.code, ErrorCode::CapabilityDenied);
    store
        .delete_application_share(ssh.id, team.id, share.id, owner.id)
        .await
        .unwrap();
    let mut saved = store.update_application(&ssh, Some(1), None).await.unwrap();
    assert_eq!(saved.config_version, 2);
    let denied = store
        .create_application_share(saved.id, team.id, owner.id)
        .await
        .unwrap_err();
    assert_eq!(denied.code, ErrorCode::CapabilityDenied);
    assert!(
        store
            .list_application_shares(saved.id)
            .await
            .unwrap()
            .is_empty()
    );

    let mut other = saved.clone();
    other.id = ConnectorId::new();
    other.workspace_id = team.id;
    assert_eq!(
        store
            .create_application(&other, Some(owner.id), None)
            .await
            .unwrap_err()
            .code,
        ErrorCode::CapabilityDenied
    );
    let mut imported = saved.clone();
    imported.name = "Imported SSH".into();
    imported.id = ConnectorId::new();
    imported.legacy_kind = Some("ssh".into());
    imported
        .credential_bindings
        .insert("primary".into(), "provider:external".into());
    assert!(
        store
            .create_application(&imported, Some(owner.id), None)
            .await
            .is_err()
    );

    // A stale form must not erase the interaction policy or reclassify a menu.
    saved.config["profile"] = serde_json::json!("jumpserver");
    saved.config["jumpserver"] = serde_json::json!({"mode":"menu"});
    let mut menu = store
        .update_application(&saved, Some(2), None)
        .await
        .unwrap();
    assert!(store.update_application(&ssh, Some(3), None).await.is_err());
    menu.config = serde_json::json!({"user":"alice"});
    assert!(
        store
            .update_application(&menu, Some(3), None)
            .await
            .is_err()
    );

    // Both writers use the same transaction guard even though share creation
    // locks the destination workspace and editing locks the source workspace.
    let mut raced = ssh.clone();
    raced.id = ConnectorId::new();
    raced.name = "Parallel SSH".into();
    raced.config["interactive_auth"] = serde_json::json!("off");
    store
        .create_application(&raced, Some(owner.id), None)
        .await
        .unwrap();
    raced.config["interactive_auth"] = serde_json::json!("require_input");
    let (share, update) = tokio::join!(
        store.create_application_share(raced.id, team.id, owner.id),
        store.update_application(&raced, Some(1), None)
    );
    match (share, update) {
        (Ok(_), Err(error)) | (Err(error), Ok(_)) => {
            assert_eq!(error.code, ErrorCode::CapabilityDenied)
        }
        _ => panic!("exactly one of sharing or enabling interaction must succeed"),
    }
}

#[tokio::test]
async fn renaming_an_application_keeps_its_connection_check_but_rebinding_does_not() {
    let store = DatabaseStore::with_master_key(
        connect_and_migrate("sqlite::memory:").await.unwrap(),
        MasterKey::from_bytes([41; 32]),
    );
    let owner = store
        .initialize_local_user("owner", "Owner", "$argon2id$fixture")
        .await
        .unwrap();
    let workspace = store.user_workspaces(owner.id).await.unwrap().remove(0);
    let mut app = application(workspace.id, owner.id);
    app.connection_state = ApplicationConnectionState::Connected {
        checked_config_version: 1,
        checked_at: OffsetDateTime::now_utc(),
        latency_ms: None,
        message: None,
    };
    store
        .create_application(&app, Some(owner.id), None)
        .await
        .unwrap();
    app.name = "Renamed API".into();
    let renamed = store.update_application(&app, Some(1), None).await.unwrap();
    assert_eq!(renamed.config_version, 1);
    assert_eq!(renamed.connection_state, app.connection_state);

    let mut rebound = renamed;
    rebound.config = serde_json::json!({"host": "new.internal"});
    let saved = store
        .update_application(&rebound, Some(1), None)
        .await
        .unwrap();
    assert_eq!(saved.config_version, 2);
    assert_eq!(saved.connection_state, ApplicationConnectionState::Draft);
}

#[tokio::test]
async fn application_shares_are_owner_controlled_and_space_scoped() {
    let pool = connect_and_migrate("sqlite::memory:").await.unwrap();
    let store = DatabaseStore::with_master_key(pool.clone(), MasterKey::from_bytes([41u8; 32]));
    let owner = store
        .create_local_user("owner", "Owner", "$argon2id$fixture", false)
        .await
        .unwrap();
    let space_owner = store
        .create_local_user("space-owner", "Space Owner", "$argon2id$fixture", false)
        .await
        .unwrap();
    let outsider = store
        .create_local_user("outsider", "Outsider", "$argon2id$fixture", false)
        .await
        .unwrap();
    let source = Workspace {
        id: WorkspaceId::new(),
        slug: "source".into(),
        display_name: "Source".into(),
        created_at: OffsetDateTime::now_utc(),
    };
    let target = Workspace {
        id: WorkspaceId::new(),
        slug: "target".into(),
        display_name: "Target".into(),
        created_at: OffsetDateTime::now_utc(),
    };
    store.create_workspace(&source).await.unwrap();
    store.create_workspace(&target).await.unwrap();
    member(&pool, source.id, owner.id, "owner").await;
    member(&pool, target.id, space_owner.id, "owner").await;
    member(&pool, target.id, owner.id, "editor").await;

    let application = application(source.id, owner.id);
    store
        .create_application(&application, Some(owner.id), None)
        .await
        .unwrap();
    assert_eq!(
        store.application_owner(application.id).await.unwrap(),
        Some(owner.id)
    );

    let group = store
        .create_application_group(source.id, "Personal folder")
        .await
        .unwrap();
    store
        .set_application_group(source.id, application.id, Some(group.id))
        .await
        .unwrap();
    let share = store
        .create_application_share(application.id, target.id, owner.id)
        .await
        .unwrap();
    let stats = store.workspace_stats().await.unwrap();
    assert_eq!(stats[&source.id].application_count, 1);
    assert_eq!(stats[&target.id].application_count, 1);
    assert_eq!(
        store
            .list_application_shares(application.id)
            .await
            .unwrap()
            .len(),
        1
    );
    let target_applications = store.list_applications(target.id).await.unwrap();
    let target_summary = target_applications
        .iter()
        .find(|candidate| candidate.id == application.id)
        .expect("the shared application appears in the target space");
    assert!(target_summary.shared);
    assert_eq!(
        target_summary.group_id, None,
        "a personal folder must not hide the share in the destination space"
    );
    assert_eq!(
        target_summary.operations,
        vec!["http.request", "http.check"],
        "the target space sees the entire application"
    );
    assert!(
        store
            .get_application(target.id, application.id)
            .await
            .unwrap()
            .is_some(),
        "the shared application resolves through the target space"
    );
    assert_eq!(
        store
            .application_visible_operations(target.id, application.id)
            .await
            .unwrap(),
        vec!["http.request", "http.check"]
    );
    let duplicate = store
        .create_application_share(application.id, target.id, owner.id)
        .await;
    assert!(duplicate.is_err(), "one share per application/space");

    let not_owner = store
        .create_application_share(application.id, target.id, outsider.id)
        .await;
    assert!(not_owner.is_err(), "only the owner may share");

    // A space owner may remove the share, but cannot recreate/share for the
    // application owner.
    store
        .delete_application_share(application.id, target.id, share.id, space_owner.id)
        .await
        .unwrap();
    assert!(
        store
            .list_application_shares(application.id)
            .await
            .unwrap()
            .is_empty()
    );

    let share = store
        .create_application_share(application.id, target.id, owner.id)
        .await
        .unwrap();
    let device = AgentId::new();
    let mut shared = store.watch_native_revocation(application.id, device, Some(share.id));
    let mut personal = store.watch_native_revocation(application.id, device, None);
    let denied = store
        .delete_application_share(application.id, target.id, share.id, outsider.id)
        .await;
    assert!(denied.is_err(), "unrelated users cannot remove a share");
    assert_eq!(
        shared.try_recv(),
        Err(tokio::sync::oneshot::error::TryRecvError::Empty)
    );
    store
        .delete_application_share(application.id, target.id, share.id, owner.id)
        .await
        .unwrap();
    assert_eq!(shared.try_recv().unwrap(), "access_revoked");
    assert_eq!(
        personal.try_recv(),
        Err(tokio::sync::oneshot::error::TryRecvError::Empty)
    );
}

#[tokio::test]
async fn ordinary_space_members_can_use_write_and_ssh_operations_without_individual_grants() {
    let pool = connect_and_migrate("sqlite::memory:").await.unwrap();
    let store = DatabaseStore::with_master_key(pool.clone(), MasterKey::from_bytes([42u8; 32]));
    let owner = store
        .create_local_user("owner", "Owner", "$argon2id$fixture", false)
        .await
        .unwrap();
    let user = store
        .create_local_user("member", "Member", "$argon2id$fixture", false)
        .await
        .unwrap();
    let outsider = store
        .create_local_user("outsider", "Outsider", "$argon2id$fixture", false)
        .await
        .unwrap();
    let source = Workspace {
        id: WorkspaceId::new(),
        slug: "source".into(),
        display_name: "Source".into(),
        created_at: OffsetDateTime::now_utc(),
    };
    let target = Workspace {
        id: WorkspaceId::new(),
        slug: "team".into(),
        display_name: "Team".into(),
        created_at: OffsetDateTime::now_utc(),
    };
    store.create_workspace(&source).await.unwrap();
    store.create_workspace(&target).await.unwrap();
    member(&pool, source.id, owner.id, "owner").await;
    member(&pool, target.id, owner.id, "owner").await;
    member(&pool, target.id, user.id, "member").await;
    let mut app = application(source.id, owner.id);
    app.operations = vec!["database.write".into(), "ssh.exec".into()];
    store
        .create_application(&app, Some(owner.id), None)
        .await
        .unwrap();
    let share = store
        .create_application_share(app.id, target.id, owner.id)
        .await
        .unwrap();
    assert_eq!(
        store
            .member_application_operations(target.id, user.id, app.id)
            .await
            .unwrap(),
        vec!["database.write", "ssh.exec"]
    );
    assert!(
        store
            .member_application_operations(target.id, outsider.id, app.id)
            .await
            .is_err()
    );
    assert!(
        store
            .member_application_operations(source.id, user.id, app.id)
            .await
            .is_err()
    );
    store
        .delete_application_share(app.id, target.id, share.id, owner.id)
        .await
        .unwrap();
    assert!(
        store
            .member_application_operations(target.id, user.id, app.id)
            .await
            .is_err(),
        "removing the application from the space removes access"
    );
}

#[tokio::test]
async fn simplification_removes_old_restrictions_and_preserves_applications_and_credentials() {
    sqlx::any::install_default_drivers();
    let pool = sqlx::any::AnyPoolOptions::new()
        .max_connections(1)
        .connect("sqlite::memory:")
        .await
        .unwrap();
    let migrations = sqlx::migrate!("./migrations");
    for migration in migrations.iter().filter(|m| m.version < 39) {
        sqlx::raw_sql(&migration.sql).execute(&pool).await.unwrap();
    }
    let owner = UserId::new();
    let user = UserId::new();
    for (id, name) in [(owner, "owner"), (user, "member")] {
        sqlx::query("INSERT INTO local_users(id,username,display_name,password_hash,created_at) VALUES($1,$2,$2,'fixture',0)").bind(id.to_string()).bind(name).execute(&pool).await.unwrap();
    }
    let store = DatabaseStore::with_master_key(pool.clone(), MasterKey::from_bytes([43; 32]));
    let source = Workspace {
        id: WorkspaceId::new(),
        slug: "source".into(),
        display_name: "Source".into(),
        created_at: OffsetDateTime::now_utc(),
    };
    let target = Workspace {
        id: WorkspaceId::new(),
        slug: "team".into(),
        display_name: "Team".into(),
        created_at: OffsetDateTime::now_utc(),
    };
    store.create_workspace(&source).await.unwrap();
    store.create_workspace(&target).await.unwrap();
    member(&pool, source.id, owner, "owner").await;
    member(&pool, target.id, owner, "owner").await;
    member(&pool, target.id, user, "viewer").await;
    let credential = Credential {
        id: CredentialId::new(),
        workspace_id: source.id,
        name: "token".into(),
        kind: CredentialKind::Token,
        enabled: true,
        description: None,
        created_by: format!("user:{owner}"),
        created_at: OffsetDateTime::now_utc(),
        updated_at: OffsetDateTime::now_utc(),
    };
    store
        .create_credential(
            &credential,
            &CredentialData::Token {
                secret: "public-migration-fixture".into(),
            },
        )
        .await
        .unwrap();
    let before: String =
        sqlx::query_scalar("SELECT encrypted_payload FROM credentials WHERE id=$1")
            .bind(credential.id.to_string())
            .fetch_one(&pool)
            .await
            .unwrap();
    let mut app = application(source.id, owner);
    app.credential_bindings
        .insert("primary".into(), format!("cred_{}", credential.id));
    // Seed the database with the schema that exists before the migration.
    sqlx::query(
        "INSERT INTO applications
         (id, workspace_id, name, plugin_id, type_id, plugin_revision,
          config_schema_version, config, operations, policy, config_version,
          connection_state, created_by, created_at, updated_at, owner_user_id)
         VALUES ($1,$2,$3,'com.veilway.connection','http-tunnel','builtin:http-tunnel:1',
                 1,$4,$5,$6,1,$7,$8,$9,$9,$8)",
    )
    .bind(app.id.to_string())
    .bind(source.id.to_string())
    .bind(&app.name)
    .bind(serde_json::to_string(&app.config).unwrap())
    .bind(serde_json::to_string(&app.operations).unwrap())
    .bind(serde_json::to_string(&app.policy).unwrap())
    .bind(serde_json::to_string(&app.connection_state).unwrap())
    .bind(owner.to_string())
    .bind("2026-11-06T00:00:00Z")
    .execute(&pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO application_credential_bindings (application_id, alias, credential_ref)
         VALUES ($1,'primary',$2)",
    )
    .bind(app.id.to_string())
    .bind(&app.credential_bindings["primary"])
    .execute(&pool)
    .await
    .unwrap();
    sqlx::query("INSERT INTO application_shares(id,application_id,workspace_id,shared_by_user_id,operations,created_at,updated_at) VALUES($1,$2,$3,$4,'[]',$5,$5)").bind(ApplicationShareId::new().to_string()).bind(app.id.to_string()).bind(target.id.to_string()).bind(owner.to_string()).bind("2026-11-06T00:00:00Z").execute(&pool).await.unwrap();
    sqlx::query("INSERT INTO member_application_grants(workspace_id,user_id,application_id,operations) VALUES($1,$2,$3,'[]')").bind(target.id.to_string()).bind(user.to_string()).bind(app.id.to_string()).execute(&pool).await.unwrap();
    for migration in migrations.iter().filter(|m| m.version >= 39) {
        sqlx::raw_sql(&migration.sql).execute(&pool).await.unwrap();
    }
    assert_eq!(
        store.workspace_member(target.id, user).await.unwrap().role,
        WorkspaceRole::Member
    );
    assert_eq!(
        store
            .member_application_operations(target.id, user, app.id)
            .await
            .unwrap(),
        vec!["http.request", "http.check"]
    );
    assert_eq!(
        store
            .get_application(target.id, app.id)
            .await
            .unwrap()
            .unwrap()
            .credential_bindings,
        app.credential_bindings
    );
    let after: String = sqlx::query_scalar("SELECT encrypted_payload FROM credentials WHERE id=$1")
        .bind(credential.id.to_string())
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(
        before, after,
        "the conversion must not rewrite or duplicate secrets"
    );
    let removed: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM sqlite_master WHERE name IN ('member_application_grants','ssh_connection_proposals')").fetch_one(&pool).await.unwrap();
    assert_eq!(removed, 0);
    assert!(
        serde_json::from_str::<WorkspaceRole>("\"viewer\"").is_err(),
        "the removed role is not a runtime alias"
    );
}
