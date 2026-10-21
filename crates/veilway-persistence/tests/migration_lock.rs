use std::fs::OpenOptions;
use std::path::{Path, PathBuf};
use std::time::Duration;

use veilway_persistence::connect_and_migrate;

fn sidecar(database: &Path) -> PathBuf {
    let mut name = database.as_os_str().to_owned();
    name.push(".veilway-migration.lock");
    name.into()
}

fn percent_encode_path(path: &Path) -> String {
    path.to_str()
        .unwrap()
        .replace('%', "%25")
        .replace(' ', "%20")
        .replace('#', "%23")
        .replace('?', "%3F")
}

#[tokio::test]
async fn file_uri_and_plain_urls_observe_the_same_external_lock() {
    let directory = tempfile::tempdir().unwrap();
    let database = directory.path().join("migration # ? %.db");
    let plain_url = format!("sqlite://{}", percent_encode_path(&database));
    let pool = connect_and_migrate(&plain_url).await.unwrap();
    pool.close().await;

    let lock = OpenOptions::new()
        .read(true)
        .write(true)
        .open(sidecar(&database))
        .unwrap();
    lock.try_lock().unwrap();
    // SQLx decodes the outer URL, then SQLite decodes the file: URI.
    let uri_path = percent_encode_path(&database).replace('%', "%25");
    let uri_url = format!("sqlite:file://localhost{uri_path}");
    assert!(
        tokio::time::timeout(Duration::from_millis(100), connect_and_migrate(&uri_url))
            .await
            .is_err(),
        "an equivalent file URI must wait for the existing migration lock"
    );
    drop(lock);
    let reopened = connect_and_migrate(&uri_url).await.unwrap();
    let actual: String =
        sqlx::query_scalar("SELECT file FROM pragma_database_list WHERE name='main'")
            .fetch_one(&reopened)
            .await
            .unwrap();
    assert_eq!(
        Path::new(&actual).canonicalize().unwrap(),
        database.canonicalize().unwrap()
    );
    reopened.close().await;
    assert!(
        sidecar(&database).is_file(),
        "a cancelled waiter must not unlink the shared inode"
    );
}

#[tokio::test]
async fn migration_failure_releases_the_sidecar_lock() {
    let directory = tempfile::tempdir().unwrap();
    let database = directory.path().join("invalid.db");
    std::fs::write(&database, "not a SQLite database").unwrap();
    assert!(
        connect_and_migrate(&format!("sqlite://{}", database.display()))
            .await
            .is_err()
    );
    let lock = OpenOptions::new()
        .read(true)
        .write(true)
        .open(sidecar(&database))
        .unwrap();
    lock.try_lock()
        .expect("a failed connection or migration must release its lock");
    drop(lock);
    std::fs::remove_file(&database).unwrap();
    let pool = connect_and_migrate(&format!("sqlite://{}", database.display()))
        .await
        .unwrap();
    pool.close().await;
}

#[tokio::test]
async fn factory_does_not_create_an_unconfigured_database_directory() {
    let directory = tempfile::tempdir().unwrap();
    let missing_parent = directory.path().join("unconfigured");
    let database = missing_parent.join("database.db");
    let error = connect_and_migrate(&format!("sqlite://{}", database.display()))
        .await
        .unwrap_err();
    assert!(!missing_parent.exists());
    assert!(!format!("{error:?}").contains(&database.display().to_string()));
}

#[cfg(unix)]
#[tokio::test]
async fn factory_refuses_symlink_and_public_sidecars_without_opening_the_database() {
    use std::os::unix::fs::{PermissionsExt, symlink};

    let directory = tempfile::tempdir().unwrap();
    let target = directory.path().join("operator-file");
    std::fs::write(&target, "leave this file untouched").unwrap();
    std::fs::set_permissions(&target, std::fs::Permissions::from_mode(0o600)).unwrap();
    let database = directory.path().join("database.db");
    let lock_path = sidecar(&database);
    symlink(&target, &lock_path).unwrap();
    assert!(
        connect_and_migrate(&format!("sqlite://{}", database.display()))
            .await
            .is_err()
    );
    assert!(!database.exists());
    assert_eq!(
        std::fs::read_to_string(&target).unwrap(),
        "leave this file untouched"
    );

    std::fs::remove_file(&lock_path).unwrap();
    std::fs::File::create(&lock_path).unwrap();
    std::fs::set_permissions(&lock_path, std::fs::Permissions::from_mode(0o644)).unwrap();
    assert!(
        connect_and_migrate(&format!("sqlite://{}", database.display()))
            .await
            .is_err()
    );
    assert!(!database.exists());

    std::fs::remove_file(&lock_path).unwrap();
    std::fs::create_dir(&lock_path).unwrap();
    assert!(
        connect_and_migrate(&format!("sqlite://{}", database.display()))
            .await
            .is_err()
    );
    assert!(!database.exists());
}

#[cfg(unix)]
#[tokio::test]
async fn symlinked_database_and_real_path_observe_the_same_external_lock() {
    use std::os::unix::fs::{MetadataExt, PermissionsExt, symlink};

    let directory = tempfile::tempdir().unwrap();
    let database = directory.path().join("database.db");
    let pool = connect_and_migrate(&format!("sqlite://{}", database.display()))
        .await
        .unwrap();
    pool.close().await;
    let alias = directory.path().join("alias.db");
    symlink(&database, &alias).unwrap();
    let lock_path = sidecar(&database);
    let metadata = std::fs::metadata(&lock_path).unwrap();
    assert_eq!(metadata.permissions().mode() & 0o777, 0o600);
    let lock = OpenOptions::new()
        .read(true)
        .write(true)
        .open(&lock_path)
        .unwrap();
    lock.try_lock().unwrap();
    assert!(
        tokio::time::timeout(
            Duration::from_millis(100),
            connect_and_migrate(&format!("sqlite://{}", alias.display()))
        )
        .await
        .is_err()
    );
    drop(lock);
    let pool = connect_and_migrate(&format!("sqlite://{}", alias.display()))
        .await
        .unwrap();
    pool.close().await;
    assert_eq!(std::fs::metadata(&lock_path).unwrap().ino(), metadata.ino());
    assert!(!sidecar(&alias).exists());
}

#[tokio::test]
async fn concurrent_factories_share_one_named_memory_database() {
    let url = format!(
        "sqlite://migration-{}?mode=memory&cache=shared",
        uuid::Uuid::new_v4()
    );
    let mut tasks = tokio::task::JoinSet::new();
    for _ in 0..12 {
        let url = url.clone();
        tasks.spawn(async move { connect_and_migrate(&url).await.unwrap() });
    }
    let mut pools = Vec::new();
    while let Some(result) = tasks.join_next().await {
        pools.push(result.unwrap());
    }
    sqlx::query("INSERT INTO workspaces (id, slug, display_name, created_at) VALUES ('shared', 'shared', 'Shared', '2026-10-09T00:00:00Z')").execute(&pools[0]).await.unwrap();
    for pool in pools {
        let count: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM workspaces")
            .fetch_one(&pool)
            .await
            .unwrap();
        assert_eq!(count, 1);
        pool.close().await;
    }
}
