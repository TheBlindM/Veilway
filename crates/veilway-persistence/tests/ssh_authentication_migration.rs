use sqlx::any::AnyPoolOptions;
use veilway_domain::{SshAuthentication, Workspace, WorkspaceId};
use veilway_persistence::SqliteStore;

#[tokio::test]
async fn existing_ssh_targets_and_jump_json_keep_password_authentication_after_upgrade() {
    sqlx::any::install_default_drivers();
    let pool = AnyPoolOptions::new()
        .max_connections(1)
        .connect("sqlite::memory:")
        .await
        .unwrap();
    let migrations = sqlx::migrate!("./migrations");
    for migration in migrations.iter().filter(|migration| migration.version < 10) {
        sqlx::raw_sql(&migration.sql).execute(&pool).await.unwrap();
    }
    let store = SqliteStore::new(pool.clone());
    let workspace = Workspace {
        id: WorkspaceId::new(),
        slug: "legacy".into(),
        display_name: "Legacy".into(),
        created_at: time::OffsetDateTime::now_utc(),
    };
    store.create_workspace(&workspace).await.unwrap();
    let pin = format!("SHA256:{}", "A".repeat(43));
    let legacy_route = serde_json::json!({
        "proxy": null,
        "jump_hosts": [{
            "endpoint": {"host": "bastion.internal", "port": 22},
            "user": "deploy", "credential_ref": "legacy-jump",
            "host_key_sha256": pin
        }]
    });
    sqlx::query("INSERT INTO ssh_targets (id, workspace_id, name, host, port, user, credential_ref, image_repo_allowlist, created_at, host_key_sha256, connection_route) VALUES (?, ?, 'legacy-target', 'target.internal', 22, 'deploy', 'legacy-password', '[\"registry.internal/app\"]', '2026-09-30T00:00:00Z', ?, ?)")
        .bind(uuid::Uuid::new_v4().to_string())
        .bind(workspace.id.to_string())
        .bind(&pin)
        .bind(legacy_route.to_string())
        .execute(&pool).await.unwrap();
    let migration = migrations
        .iter()
        .find(|migration| migration.version == 10)
        .unwrap();
    sqlx::raw_sql(&migration.sql).execute(&pool).await.unwrap();
    for migration in migrations.iter().filter(|m| m.version > 10) {
        sqlx::raw_sql(&migration.sql).execute(&pool).await.unwrap();
    }

    let target = store
        .get_ssh_target(workspace.id, "legacy-target")
        .await
        .unwrap()
        .unwrap();
    assert_eq!(target.authentication, SshAuthentication::Password);
    assert_eq!(target.credential_ref, "legacy-password");
    assert_eq!(target.host_key_sha256, pin);
    assert_eq!(target.image_repo_allowlist, ["registry.internal/app"]);
    assert_eq!(target.connection_route.jump_hosts.len(), 1);
    let jump = &target.connection_route.jump_hosts[0];
    assert_eq!(jump.authentication, SshAuthentication::Password);
    assert_eq!(jump.credential_ref, "legacy-jump");
    assert_eq!(jump.host_key_sha256, pin);
    assert!(
        sqlx::query("UPDATE ssh_targets SET authentication = 'automatic' WHERE id = ?")
            .bind(target.id.to_string())
            .execute(&pool)
            .await
            .is_err()
    );
}

#[tokio::test]
async fn certificate_migration_preserves_existing_targets_and_workspace_constraints() {
    use veilway_domain::{ConnectionRoute, ConnectorId};
    sqlx::any::install_default_drivers();
    let pool = AnyPoolOptions::new()
        .max_connections(1)
        .connect("sqlite::memory:")
        .await
        .unwrap();
    let migrations = sqlx::migrate!("./migrations");
    for migration in migrations.iter().filter(|m| m.version < 11) {
        sqlx::raw_sql(&migration.sql).execute(&pool).await.unwrap();
    }
    let store = SqliteStore::new(pool.clone());
    let workspace = Workspace {
        id: WorkspaceId::new(),
        slug: "cert-upgrade".into(),
        display_name: "Certificate upgrade".into(),
        created_at: time::OffsetDateTime::now_utc(),
    };
    store.create_workspace(&workspace).await.unwrap();
    let route = serde_json::json!({"proxy": null, "jump_hosts": [{"endpoint": {"host": "jump.internal", "port": 22}, "user": "deploy", "credential_ref": "old-jump-key", "authentication": "private_key", "host_key_sha256": format!("SHA256:{}", "B".repeat(43))}]}).to_string();
    for (name, authentication) in [
        ("password-target", "password"),
        ("key-target", "private_key"),
    ] {
        sqlx::query("INSERT INTO ssh_targets (id, workspace_id, name, host, port, user, credential_ref, authentication, host_key_sha256, connection_route, image_repo_allowlist, created_at) VALUES (?, ?, ?, 'target.internal', 2222, 'deploy', ?, ?, ?, ?, '[\"registry.internal/app\"]', ?)")
            .bind(uuid::Uuid::new_v4().to_string())
            .bind(workspace.id.to_string())
            .bind(name)
            .bind(name)
            .bind(authentication)
            .bind(format!("SHA256:{}", "A".repeat(43)))
            .bind(&route)
            .bind(workspace.created_at.format(&time::format_description::well_known::Rfc3339).unwrap())
            .execute(&pool)
            .await
            .unwrap();
    }
    let migration = migrations.iter().find(|m| m.version == 11).unwrap();
    sqlx::raw_sql(&migration.sql).execute(&pool).await.unwrap();
    for migration in migrations.iter().filter(|m| m.version > 11) {
        sqlx::raw_sql(&migration.sql).execute(&pool).await.unwrap();
    }
    let targets = store.list_ssh_targets(workspace.id).await.unwrap();
    assert_eq!(targets.len(), 2);
    assert!(targets.iter().any(|t| t.name == "password-target" && t.authentication == SshAuthentication::Password));
    assert!(
        targets
            .iter()
            .any(|t| t.name == "key-target" && t.authentication == SshAuthentication::PrivateKey)
    );
    let original = store
        .get_ssh_target(workspace.id, "key-target")
        .await
        .unwrap()
        .unwrap();
    store
        .update_ssh_connection(
            workspace.id,
            "key-target",
            &original.host_key_sha256,
            &original.connection_route,
            Some(SshAuthentication::Certificate),
            Some("rotated-certificate"),
        )
        .await
        .unwrap();
    let mut target = store
        .get_ssh_target(workspace.id, "key-target")
        .await
        .unwrap()
        .unwrap();
    assert_eq!(target.authentication, SshAuthentication::Certificate);
    assert_eq!(target.credential_ref, "rotated-certificate");
    assert!(
        store
            .update_ssh_connection(
                WorkspaceId::new(),
                "key-target",
                &original.host_key_sha256,
                &ConnectionRoute::default(),
                Some(SshAuthentication::Password),
                None
            )
            .await
            .is_err()
    );
    target.id = ConnectorId::new();
    assert!(
        store.create_ssh_target(&target).await.is_err(),
        "workspace/name uniqueness must survive migration"
    );
    target.workspace_id = WorkspaceId::new();
    assert!(
        store.create_ssh_target(&target).await.is_err(),
        "workspace foreign key must survive migration"
    );
    assert!(
        sqlx::query("UPDATE ssh_targets SET authentication = 'automatic'")
            .execute(&pool)
            .await
            .is_err()
    );
}
