#[path = "support/postgres.rs"]
mod postgres;

use veilway_domain::{Workspace, WorkspaceId};
use veilway_persistence::{SqliteStore, connect_and_migrate};

#[tokio::test]
#[ignore = "starts its own Docker PostgreSQL 17 container; run with --ignored"]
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
