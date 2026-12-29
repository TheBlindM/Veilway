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

#[tokio::test]
async fn sqlite_hierarchical_groups_enforce_depth_cycles_manual_override_and_subtree_revocation() {
    use sqlx::Row;
    use veilway_domain::*;
    use veilway_persistence::{DatabaseStore, MasterKey};

    let pool = connect_and_migrate("sqlite::memory:").await.unwrap();
    let store = DatabaseStore::with_master_key(pool.clone(), MasterKey::from_bytes([9; 32]));
    let workspace = Workspace {
        id: WorkspaceId::new(),
        slug: "tree-ws".into(),
        display_name: "Tree Workspace".into(),
        created_at: time::OffsetDateTime::now_utc(),
    };
    store.create_workspace(&workspace).await.unwrap();

    // 1. Reject '/' in group names.
    assert_eq!(
        store
            .create_application_group(workspace.id, "Prod/Orders")
            .await
            .unwrap_err()
            .code,
        ErrorCode::ValidationFailed
    );

    // 2. Build an 8-level chain (max depth = 8) and reject level 9.
    let mut chain = Vec::new();
    let mut parent = None;
    let mut expected_segments = Vec::new();
    for lvl in 1..=8 {
        let seg = format!("lvl{lvl}");
        expected_segments.push(seg.clone());
        let created = store
            .create_application_group_with_parent(workspace.id, &seg, parent)
            .await
            .unwrap();
        assert_eq!(created.depth, lvl);
        assert_eq!(created.path, expected_segments.join("/"));
        assert_eq!(created.parent_id, parent);
        parent = Some(created.id);
        chain.push(created);
    }
    assert_eq!(
        store
            .create_application_group_with_parent(workspace.id, "lvl9", parent)
            .await
            .unwrap_err()
            .code,
        ErrorCode::ValidationFailed
    );

    // 3. Cycle rejection on reparenting: self-parent and moving ancestor into descendant.
    assert_eq!(
        store
            .update_application_group(workspace.id, chain[0].id, None, Some(Some(chain[0].id)))
            .await
            .unwrap_err()
            .code,
        ErrorCode::ValidationFailed
    );
    assert_eq!(
        store
            .update_application_group(workspace.id, chain[0].id, None, Some(Some(chain[3].id)))
            .await
            .unwrap_err()
            .code,
        ErrorCode::ValidationFailed
    );

    // 4. Sibling name uniqueness per (workspace_id, parent_id) while allowing same name under different parents.
    let prod = store
        .create_application_group(workspace.id, "生产环境")
        .await
        .unwrap();
    let staging = store
        .create_application_group(workspace.id, "预发环境")
        .await
        .unwrap();
    let prod_orders = store
        .create_application_group_with_parent(workspace.id, "订单域", Some(prod.id))
        .await
        .unwrap();
    let staging_orders = store
        .create_application_group_with_parent(workspace.id, "订单域", Some(staging.id))
        .await
        .unwrap();
    assert_eq!(prod_orders.path, "生产环境/订单域");
    assert_eq!(staging_orders.path, "预发环境/订单域");
    assert_eq!(
        store
            .create_application_group_with_parent(workspace.id, "订单域", Some(prod.id))
            .await
            .unwrap_err()
            .code,
        ErrorCode::Conflict
    );

    let prod_core = store
        .create_application_group_with_parent(workspace.id, "核心节点", Some(prod_orders.id))
        .await
        .unwrap();
    assert_eq!(prod_core.path, "生产环境/订单域/核心节点");
    assert_eq!(prod_core.depth, 3);

    // Moving a 3-level subtree (`生产环境 -> 订单域 -> 核心节点`) under lvl6 (depth 6) would push `核心节点` to depth 9 -> rejected!
    assert_eq!(
        store
            .update_application_group(workspace.id, prod.id, None, Some(Some(chain[5].id)))
            .await
            .unwrap_err()
            .code,
        ErrorCode::ValidationFailed
    );
    // Moving under lvl5 (depth 5) reaches exact max depth 8 -> allowed, then move back to root (`Some(None)`).
    let moved_prod = store
        .update_application_group(workspace.id, prod.id, None, Some(Some(chain[4].id)))
        .await
        .unwrap();
    assert_eq!(moved_prod.depth, 6);
    let back_to_root = store
        .update_application_group(workspace.id, prod.id, None, Some(None))
        .await
        .unwrap();
    assert_eq!(back_to_root.depth, 1);
    assert_eq!(back_to_root.parent_id, None);
    assert_eq!(back_to_root.path, "生产环境");

    // 5. Insert applications, verify manual_override (0 vs 1), subtree counts, and bulk subtree enable/disable + live revocation.
    let insert_app = |name: &str, enabled: bool, unavailable: bool| {
        let pool = pool.clone();
        let ws_id = workspace.id;
        let name = name.to_owned();
        async move {
            let id = ConnectorId::new();
            let config = if unavailable {
                "{\"upstream_unavailable\":true}"
            } else {
                "{}"
            };
            let policy = format!("{{\"enabled\":{enabled},\"max_duration_seconds\":30}}");
            sqlx::query(
                "INSERT INTO applications (id, workspace_id, name, type_id, config_schema_version, config, operations, policy, config_version, connection_state, created_at, updated_at) \
                 VALUES ($1,$2,$3,'ssh-tunnel',1,$4,'[\"ssh.connect\"]',$5,1,'{\"state\":\"draft\"}','2026-01-01T00:00:00Z','2026-01-01T00:00:00Z')",
            )
            .bind(id.to_string())
            .bind(ws_id.to_string())
            .bind(name)
            .bind(config)
            .bind(policy)
            .execute(&pool)
            .await
            .unwrap();
            id
        }
    };

    let app_orders = insert_app("orders-gw", true, false).await;
    let app_core = insert_app("core-ssh", true, false).await;
    let app_unavail = insert_app("retired-ssh", false, true).await;
    let app_staging = insert_app("staging-ssh", true, false).await;

    // Automated sync sets manual_override = 0; human control-plane set_application_group sets manual_override = 1.
    store
        .set_application_group_with_override(workspace.id, app_orders, Some(prod_orders.id), false)
        .await
        .unwrap();
    let override_before: i64 = sqlx::query_scalar(
        "SELECT manual_override FROM application_group_members WHERE application_id = $1",
    )
    .bind(app_orders.to_string())
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(override_before, 0);

    store
        .set_application_group(workspace.id, app_orders, Some(prod_orders.id))
        .await
        .unwrap();
    let override_after: i64 = sqlx::query_scalar(
        "SELECT manual_override FROM application_group_members WHERE application_id = $1",
    )
    .bind(app_orders.to_string())
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(override_after, 1);

    store
        .set_application_group(workspace.id, app_core, Some(prod_core.id))
        .await
        .unwrap();
    store
        .set_application_group_with_override(workspace.id, app_unavail, Some(prod_core.id), false)
        .await
        .unwrap();
    store
        .set_application_group(workspace.id, app_staging, Some(staging_orders.id))
        .await
        .unwrap();

    let all_groups = store.list_application_groups(workspace.id).await.unwrap();
    let prod_summary = all_groups.iter().find(|g| g.id == prod.id).unwrap();
    assert_eq!(prod_summary.application_count, 0);
    assert_eq!(prod_summary.subtree_application_count, 3);

    // Watch live revocations before bulk subtree disable on `生产环境`.
    let device = AgentId::new();
    let mut watch_orders = store
        .watch_native_revocation(app_orders, device, None)
        .into_receiver();
    let mut watch_core = store
        .watch_native_revocation(app_core, device, None)
        .into_receiver();
    let mut watch_unavail = store
        .watch_native_revocation(app_unavail, device, None)
        .into_receiver();
    let mut watch_staging = store
        .watch_native_revocation(app_staging, device, None)
        .into_receiver();

    let disabled_count = store
        .set_application_group_subtree_policy(workspace.id, prod.id, false, None)
        .await
        .unwrap();
    assert_eq!(disabled_count, 2);
    assert_eq!(watch_orders.try_recv(), Ok("application_disabled"));
    assert_eq!(watch_core.try_recv(), Ok("application_disabled"));
    // Already-disabled app and bystander staging app must NOT receive spurious revocation signals.
    assert!(watch_unavail.try_recv().is_err());
    assert!(watch_staging.try_recv().is_err());

    // Bulk re-enable on `生产环境` re-enables orders & core, while keeping upstream_unavailable disabled.
    let enabled_count = store
        .set_application_group_subtree_policy(workspace.id, prod.id, true, None)
        .await
        .unwrap();
    assert_eq!(enabled_count, 2);
    assert!(
        !store
            .get_application(workspace.id, app_unavail)
            .await
            .unwrap()
            .unwrap()
            .policy
            .enabled
    );

    // 6. Deleting intermediate `订单域` reparents `核心节点` to `生产环境` ("生产环境/核心节点")
    //    and ungroups `orders-gw` without deleting any Application rows!
    store
        .delete_application_group(workspace.id, prod_orders.id)
        .await
        .unwrap();
    let apps_after = store.list_applications(workspace.id).await.unwrap();
    assert_eq!(apps_after.len(), 4);
    let orders_after = apps_after.iter().find(|a| a.id == app_orders).unwrap();
    assert_eq!(orders_after.group_id, None);
    assert_eq!(orders_after.group_path, None);
    let core_after = apps_after.iter().find(|a| a.id == app_core).unwrap();
    assert_eq!(core_after.group_path.as_deref(), Some("生产环境/核心节点"));

    let row_count: i64 = sqlx::query("SELECT COUNT(*) FROM applications WHERE workspace_id = $1")
        .bind(workspace.id.to_string())
        .fetch_one(&pool)
        .await
        .unwrap()
        .get(0);
    assert_eq!(row_count, 4);
    pool.close().await;
}
