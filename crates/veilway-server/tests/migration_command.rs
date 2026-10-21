//! The one-shot migration job needs database access, not an admin API token.
use std::process::Stdio;
use std::time::Duration;

#[tokio::test]
async fn migration_job_exits_and_is_repeatable_without_starting_the_server() {
    let directory = tempfile::tempdir().unwrap();
    let database = directory.path().join("migrated.db");
    let url = format!("sqlite://{}", database.display());
    for _ in 0..2 {
        let output = tokio::time::timeout(
            Duration::from_secs(5),
            tokio::process::Command::new(env!("CARGO_BIN_EXE_veilway-server"))
                .arg("--migrate")
                .env_clear()
                .env("VEILWAY_DATABASE_URL", &url)
                .env("VEILWAY_LISTEN_ADDR", "invalid-no-server-may-start")
                .env("VEILWAY_AGENT_AUDIENCE", "invalid-no-auth-may-load")
                .env("VEILWAY_AGENT_SESSION_MAX_TTL_MINUTES", "not-a-ttl")
                .env("VEILWAY_AGENT_ISSUER", "invalid-issuer")
                .env("VEILWAY_AGENT_PUBLIC_BASE_URL", "invalid-origin")
                .env("VEILWAY_AGENT_KEYRING_PATH", "/missing-keyring")
                .env("VEILWAY_AGENT_DPOP_MAX_PROOFS", "not-a-capacity")
                .stdin(Stdio::null())
                .kill_on_drop(true)
                .output(),
        )
        .await
        .expect("migration is a bounded one-shot job")
        .unwrap();
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
    }
    assert!(database.exists());
    let pool = veilway_persistence::connect_and_migrate(&url)
        .await
        .unwrap();
    let store = veilway_persistence::SqliteStore::new(pool);
    assert!(store.list_workspaces().await.unwrap().is_empty());
}
