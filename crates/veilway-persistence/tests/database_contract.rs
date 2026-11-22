#[path = "support/postgres.rs"]
mod postgres;

use veilway_domain::{Workspace, WorkspaceId};
use veilway_persistence::{SqliteStore, connect_and_migrate};

#[tokio::test]
async fn control_plane_storage_rejects_non_sqlite_urls_without_exposing_them() {
    for url in [
        "postgres://retired-user:must-not-appear@127.0.0.1:1/retired",
        "postgresql://retired-user:must-not-appear@127.0.0.1:1/retired",
        "mysql://retired-user:must-not-appear@127.0.0.1:1/retired",
    ] {
        let error = connect_and_migrate(url).await.unwrap_err();
        assert_eq!(error.code, veilway_domain::ErrorCode::ValidationFailed);
        assert_eq!(
            error.message,
            "control-plane storage requires a SQLite database URL"
        );
    }
}

#[tokio::test]
// Obsolete PostgreSQL control-plane contract; see ADR-0023.
#[cfg(any())]
#[ignore = "obsolete: PostgreSQL control-plane storage was retired"]
async fn postgres_persists_workspace_across_connections_and_migration_restart() {
    let postgres = postgres::Postgres::start().await;
    let pool = connect_and_migrate(&postgres.url).await.unwrap();
    let store = SqliteStore::new(pool.clone());
    let workspace = Workspace {
        id: WorkspaceId::new(),
        slug: "production-ops".into(),
        display_name: "Production ops".into(),
        created_at: time::OffsetDateTime::now_utc(),
    };
    store.create_workspace(&workspace).await.unwrap();
    assert!(store.ping().await);
    pool.close().await;
    let reopened = connect_and_migrate(&postgres.url).await.unwrap();
    let store = SqliteStore::new(reopened.clone());
    assert_eq!(
        store
            .get_workspace_by_slug("production-ops")
            .await
            .unwrap()
            .id,
        workspace.id
    );
    assert_eq!(store.list_workspaces().await.unwrap().len(), 1);
    reopened.close().await;
}

#[tokio::test]
async fn sqlite_pool_connections_share_migrated_schema_and_enforce_foreign_keys() {
    use sqlx::Row;
    let pool = connect_and_migrate("sqlite::memory:").await.unwrap();
    let mut connections = Vec::new();
    for _ in 0..5 {
        let mut connection = pool.acquire().await.unwrap();
        let foreign_keys: i64 = sqlx::query_scalar("PRAGMA foreign_keys")
            .fetch_one(&mut *connection)
            .await
            .unwrap();
        assert_eq!(foreign_keys, 1);
        sqlx::query("SELECT id FROM workspaces")
            .fetch_all(&mut *connection)
            .await
            .unwrap();
        connections.push(connection);
    }
    sqlx::query(
        "INSERT INTO workspaces (id, slug, display_name, created_at) VALUES ($1, $2, $3, $4)",
    )
    .bind("workspace-one")
    .bind("shared")
    .bind("Shared")
    .bind("2026-10-09T00:00:00Z")
    .execute(&mut *connections[0])
    .await
    .unwrap();
    for connection in &mut connections {
        let row = sqlx::query("SELECT slug FROM workspaces")
            .fetch_one(&mut **connection)
            .await
            .unwrap();
        assert_eq!(row.get::<String, _>(0), "shared");
        assert!(sqlx::query("INSERT INTO agents (id, workspace_id, name, created_at) VALUES ('invalid', 'missing', 'invalid', '2026-10-09T00:00:00Z')").execute(&mut **connection).await.is_err());
    }
    drop(connections);
    pool.close().await;
}

#[tokio::test]
async fn sqlite_application_groups_are_unique_and_deletion_keeps_applications() {
    use veilway_domain::*;
    use veilway_persistence::{DatabaseStore, MasterKey};
    let pool = connect_and_migrate("sqlite::memory:").await.unwrap();
    // The master key is unused here; the store still requires one.
    let store = DatabaseStore::with_master_key(pool.clone(), MasterKey::from_bytes([7; 32]));
    let workspace = Workspace {
        id: WorkspaceId::new(),
        slug: "grouped".into(),
        display_name: "Grouped".into(),
        created_at: time::OffsetDateTime::now_utc(),
    };
    store.create_workspace(&workspace).await.unwrap();
    let group = store
        .create_application_group(workspace.id, "  fev  ")
        .await
        .unwrap();
    assert_eq!(group.name, "fev");
    assert_eq!(group.application_count, 0);
    // Surrounding whitespace is trimmed, so the same name collides.
    let conflict = store
        .create_application_group(workspace.id, "fev")
        .await
        .unwrap_err();
    assert_eq!(conflict.code, ErrorCode::Conflict);
    assert!(!conflict.message.contains("UNIQUE"));
    assert_eq!(
        store
            .create_application_group(workspace.id, "   ")
            .await
            .unwrap_err()
            .code,
        ErrorCode::ValidationFailed
    );
    let renamed = store
        .rename_application_group(workspace.id, group.id, " pro ")
        .await
        .unwrap();
    assert_eq!(renamed.name, "pro");
    assert_eq!(
        store
            .list_application_groups(workspace.id)
            .await
            .unwrap()
            .len(),
        1
    );

    // A minimal directory row satisfies the membership foreign key.
    let application = ConnectorId::new();
    sqlx::query(
        "INSERT INTO applications (id, workspace_id, name, type_id, config_schema_version, config, operations, policy, config_version, connection_state, created_at, updated_at) VALUES ($1,$2,'fixture-app','ssh-tunnel',1,'{}','[\"ssh.connect\"]','{\"enabled\":true,\"max_duration_seconds\":30}',1,'{\"state\":\"draft\"}','2026-01-01T00:00:00Z','2026-01-01T00:00:00Z')",
    )
    .bind(application.to_string())
    .bind(workspace.id.to_string())
    .execute(&pool)
    .await
    .unwrap();
    store
        .set_application_group(workspace.id, application, Some(group.id))
        .await
        .unwrap();
    let listed = store.list_applications(workspace.id).await.unwrap();
    let expected_group = group.id.to_string();
    assert_eq!(listed[0].group_id.as_deref(), Some(expected_group.as_str()));
    assert_eq!(
        store.list_application_groups(workspace.id).await.unwrap()[0].application_count,
        1
    );
    // A group from another workspace cannot receive the application.
    let other = Workspace {
        id: WorkspaceId::new(),
        slug: "other".into(),
        display_name: "Other".into(),
        created_at: time::OffsetDateTime::now_utc(),
    };
    store.create_workspace(&other).await.unwrap();
    let foreign = store
        .create_application_group(other.id, "pro")
        .await
        .unwrap();
    assert_eq!(
        store
            .set_application_group(workspace.id, application, Some(foreign.id))
            .await
            .unwrap_err()
            .code,
        ErrorCode::ResourceNotFound
    );
    // Deleting the group drops membership but keeps the application.
    store
        .delete_application_group(workspace.id, group.id)
        .await
        .unwrap();
    let listed = store.list_applications(workspace.id).await.unwrap();
    assert_eq!(listed.len(), 1);
    assert!(listed[0].group_id.is_none());
    // The membership row is gone, so the application itself can be deleted.
    store
        .delete_application(workspace.id, application, None)
        .await
        .unwrap();
    assert!(
        store
            .list_applications(workspace.id)
            .await
            .unwrap()
            .is_empty()
    );
    pool.close().await;
}

#[tokio::test]
async fn concurrent_in_memory_databases_keep_their_own_resources() {
    let mut tasks = tokio::task::JoinSet::new();
    for index in 0..16 {
        tasks.spawn(async move {
            let pool = connect_and_migrate("sqlite::memory:").await.unwrap();
            let store = SqliteStore::new(pool.clone());
            let workspace = Workspace {
                id: WorkspaceId::new(),
                slug: "same-slug".into(),
                display_name: format!("isolated-{index}"),
                created_at: time::OffsetDateTime::now_utc(),
            };
            store.create_workspace(&workspace).await.unwrap();
            for _ in 0..5 {
                tokio::task::yield_now().await;
                assert_eq!(
                    store.get_workspace_by_slug("same-slug").await.unwrap().id,
                    workspace.id
                );
                assert_eq!(store.list_workspaces().await.unwrap().len(), 1);
            }
            pool.close().await;
        });
    }
    while let Some(result) = tasks.join_next().await {
        result.unwrap();
    }
}

#[tokio::test]
async fn sqlite_named_memory_urls_share_schema_between_pool_connections() {
    for url in [
        "sqlite://:memory:".to_string(),
        format!(
            "sqlite://named-{}?mode=memory&cache=shared",
            uuid::Uuid::new_v4()
        ),
    ] {
        let pool = connect_and_migrate(&url).await.unwrap();
        let mut connections = Vec::new();
        for _ in 0..5 {
            let mut connection = pool.acquire().await.unwrap();
            sqlx::query("SELECT id FROM workspaces")
                .fetch_all(&mut *connection)
                .await
                .unwrap();
            connections.push(connection);
        }
        drop(connections);
        pool.close().await;
    }
}

#[test]
fn sqlite_migration_child() {
    let Some(directory) = std::env::var_os("VEILWAY_TEST_MIGRATION_DIRECTORY") else {
        return;
    };
    let directory = std::path::PathBuf::from(directory);
    assert!(
        directory
            .file_name()
            .unwrap()
            .to_string_lossy()
            .starts_with("veilway-migration-")
    );
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
    while !directory.join("start").exists() {
        assert!(std::time::Instant::now() < deadline);
        std::thread::sleep(std::time::Duration::from_millis(5));
    }
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap()
        .block_on(async {
            let pool = connect_and_migrate(&format!(
                "sqlite://{}",
                directory.join("concurrent.db").display()
            ))
            .await
            .unwrap();
            let store = SqliteStore::new(pool.clone());
            store
                .create_workspace(&Workspace {
                    id: WorkspaceId::new(),
                    slug: format!(
                        "worker-{}",
                        std::env::var("VEILWAY_TEST_MIGRATION_WORKER").unwrap()
                    ),
                    display_name: "Migrated from a separate process".into(),
                    created_at: time::OffsetDateTime::now_utc(),
                })
                .await
                .unwrap();
            pool.close().await;
        });
}

#[tokio::test]
async fn sqlite_processes_serialize_initial_and_repeated_migrations() {
    use std::process::{Command, Stdio};
    let directory = tempfile::Builder::new()
        .prefix("veilway-migration-")
        .tempdir()
        .unwrap();
    for batch in 0..2 {
        let mut children = Vec::new();
        for index in 0..12 {
            children.push(
                Command::new(std::env::current_exe().unwrap())
                    .args(["--exact", "sqlite_migration_child", "--nocapture"])
                    .env_clear()
                    .env("VEILWAY_TEST_MIGRATION_DIRECTORY", directory.path())
                    .env(
                        "VEILWAY_TEST_MIGRATION_WORKER",
                        (batch * 12 + index).to_string(),
                    )
                    .stdout(Stdio::piped())
                    .stderr(Stdio::piped())
                    .spawn()
                    .unwrap(),
            );
        }
        std::fs::write(directory.path().join("start"), "go").unwrap();
        let outcomes: Vec<_> = children
            .into_iter()
            .map(|child| child.wait_with_output().unwrap())
            .collect();
        let failures: Vec<_> = outcomes
            .iter()
            .filter(|result| !result.status.success())
            .map(|result| {
                format!(
                    "{}{}",
                    String::from_utf8_lossy(&result.stdout),
                    String::from_utf8_lossy(&result.stderr)
                )
            })
            .collect();
        assert!(
            failures.is_empty(),
            "{} migration processes failed: {failures:?}",
            failures.len()
        );
        std::fs::remove_file(directory.path().join("start")).unwrap();
    }
    let pool = connect_and_migrate(&format!(
        "sqlite://{}",
        directory.path().join("concurrent.db").display()
    ))
    .await
    .unwrap();
    assert_eq!(
        SqliteStore::new(pool.clone())
            .list_workspaces()
            .await
            .unwrap()
            .len(),
        24
    );
    pool.close().await;
}

/// PostgreSQL parity for the generic application directory: the schema is
/// created by the PostgreSQL migration chain, the legacy backfill is
/// idempotent and the generic CRUD round-trips.
#[tokio::test]
// Obsolete PostgreSQL control-plane contract; see ADR-0023.
#[cfg(any())]
#[ignore = "obsolete: PostgreSQL control-plane storage was retired"]
async fn postgres_generic_application_directory_and_legacy_backfill() {
    use std::collections::BTreeMap;
    use veilway_domain::*;
    use veilway_persistence::{DatabaseStore, MasterKey};

    let postgres = postgres::Postgres::start().await;
    let pool = connect_and_migrate(&postgres.url).await.unwrap();
    let store = DatabaseStore::with_master_key(pool.clone(), MasterKey::from_bytes([61; 32]));
    let workspace = Workspace {
        id: WorkspaceId::new(),
        slug: "generic".into(),
        display_name: "Generic".into(),
        created_at: time::OffsetDateTime::now_utc(),
    };
    store.create_workspace(&workspace).await.unwrap();
    let target = SshTarget {
        id: ConnectorId::new(),
        workspace_id: workspace.id,
        name: "pg-host".into(),
        description: None,
        host: "127.0.0.1".into(),
        port: 22,
        user: "deploy".into(),
        credential_ref: "fixture-ref".into(),
        authentication: SshAuthentication::Password,
        host_key_sha256: String::new(),
        connection_route: ConnectionRoute::default(),
        image_repo_allowlist: vec![],
        created_at: time::OffsetDateTime::now_utc(),
    };
    store.create_ssh_target(&target).await.unwrap();
    let redis = RedisTarget {
        id: ConnectorId::new(),
        workspace_id: workspace.id,
        name: "pg-cache".into(),
        connection: RedisConnection {
            endpoint: NetworkEndpoint {
                host: "redis.internal".into(),
                port: 6379,
            },
            key_prefix: "cache:".into(),
            database: 0,
            tls: false,
            tls_ca_ref: None,
            tls_client_identity_ref: None,
            route: ConnectionRoute::default(),
        },
        credential_ref: "redis-ref".into(),
        created_at: time::OffsetDateTime::now_utc(),
    };
    store.create_redis_target(&redis).await.unwrap();
    let mysql = MysqlTarget {
        id: ConnectorId::new(),
        workspace_id: workspace.id,
        name: "pg-db".into(),
        connection: MysqlConnection {
            endpoint: NetworkEndpoint {
                host: "mysql.internal".into(),
                port: 3306,
            },
            database: "ops".into(),
            queries: BTreeMap::new(),
            tls: false,
            tls_ca_ref: None,
            tls_client_identity_ref: None,
            route: ConnectionRoute::default(),
        },
        credential_ref: "mysql-ref".into(),
        created_at: time::OffsetDateTime::now_utc(),
    };
    store.create_mysql_target(&mysql).await.unwrap();
    let application = store
        .get_application(workspace.id, target.id)
        .await
        .unwrap()
        .expect("legacy target projected into the generic directory");
    assert_eq!(application.name, "pg-host");
    assert_eq!(application.legacy_kind.as_deref(), Some("ssh"));
    assert_eq!(
        store.list_applications(workspace.id).await.unwrap().len(),
        3
    );

    // Simulate a database created before the generic model, then rerun the
    // backfill twice and verify one row with stable identity.
    sqlx::query("DELETE FROM applications")
        .execute(&pool)
        .await
        .unwrap();
    sqlx::query("DELETE FROM application_migrations")
        .execute(&pool)
        .await
        .unwrap();
    for _ in 0..2 {
        veilway_persistence::applications::backfill_legacy_applications(&pool)
            .await
            .unwrap();
    }
    let applications = store.list_applications(workspace.id).await.unwrap();
    assert_eq!(applications.len(), 3);
    let ids: std::collections::BTreeSet<_> = applications.iter().map(|app| app.id).collect();
    assert_eq!(
        ids,
        [target.id, redis.id, mysql.id]
            .into_iter()
            .collect::<std::collections::BTreeSet<_>>()
    );
    assert_eq!(
        applications
            .iter()
            .find(|app| app.id == target.id)
            .unwrap()
            .operations,
        vec!["ssh.connect".to_string()]
    );

    // Application records round-trip on PostgreSQL.
    let generic = Application {
        id: ConnectorId::new(),
        workspace_id: workspace.id,
        name: "generic-kv".into(),

        type_id: "org.example.kv/service".into(),

        config_schema_version: 1,
        config: serde_json::json!({"host": "kv.internal", "port": 9000}),
        credential_bindings: BTreeMap::new(),
        network_bindings: BTreeMap::from([(
            "primary".into(),
            NetworkBinding {
                transport: NetworkTransport::Tcp,
                host: "kv.internal".into(),
                port: 9000,
            },
        )]),
        operations: vec!["kv.read".into()],
        policy: ApplicationPolicy {
            enabled: true,
            max_duration_seconds: 10,
        },
        config_version: 1,
        connection_state: ApplicationConnectionState::Draft,
        legacy_kind: None,
        owner_user_id: None,
        created_by: None,
        created_at: time::OffsetDateTime::now_utc(),
        updated_at: time::OffsetDateTime::now_utc(),
    };
    store
        .create_application(&generic, None, None)
        .await
        .unwrap();
    let loaded = store
        .get_application(workspace.id, generic.id)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(loaded.config_version, 1);
    assert_eq!(loaded.network_bindings, generic.network_bindings);
    store
        .delete_application(workspace.id, generic.id, None)
        .await
        .unwrap();
    assert!(
        store
            .get_application(workspace.id, generic.id)
            .await
            .unwrap()
            .is_none()
    );
    pool.close().await;
}
