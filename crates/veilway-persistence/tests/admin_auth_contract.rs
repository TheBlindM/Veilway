//! Management identity contracts through the public repository boundary.
#[path = "support/postgres.rs"]
mod postgres;

use time::OffsetDateTime;
use veilway_domain::hash_token;
use veilway_persistence::{
    AdminAuthEvent, AdminLogin, AdminSession, DatabaseStore, connect_and_migrate,
};

fn login() -> AdminLogin {
    let now = OffsetDateTime::now_utc().unix_timestamp();
    AdminLogin {
        state_hash: hash_token(&uuid::Uuid::new_v4().to_string()),
        browser_binding_hash: hash_token(&uuid::Uuid::new_v4().to_string()),
        redirect_path: "/settings".into(),
        created_at: now,
        expires_at: now + 300,
    }
}

#[tokio::test]
async fn sqlite_auth_audit_is_persistent_bounded_and_identity_scoped() {
    let directory = tempfile::tempdir().unwrap();
    let url = format!("sqlite://{}", directory.path().join("audit.db").display());
    audit_contract(&url).await;
}

#[tokio::test]
// Obsolete PostgreSQL control-plane contract; see ADR-0023.
#[cfg(any())]
#[ignore = "obsolete: PostgreSQL control-plane storage was retired"]
async fn postgres_auth_audit_is_persistent_bounded_and_identity_scoped() {
    let postgres = postgres::Postgres::start().await;
    audit_contract(&postgres.url).await;
}

async fn audit_contract(url: &str) {
    let pool = connect_and_migrate(url).await.unwrap();
    let store = DatabaseStore::new(pool.clone());
    let mut event = AdminAuthEvent {
        workspace_id: None,
        capability_id: None,
        id: uuid::Uuid::new_v4().to_string(),
        issuer: Some("https://identity.example".into()),
        subject: Some("alice".into()),
        session_id: Some(uuid::Uuid::new_v4().to_string()),
        action: "management_request".into(),
        outcome: "success".into(),
        method: Some("POST".into()),
        route: Some("/api/workspaces/{workspace_id}/agents".into()),
        request_id: uuid::Uuid::new_v4().to_string(),
        occurred_at: OffsetDateTime::now_utc().unix_timestamp() - 3,
    };
    store.append_admin_auth_event(&event).await.unwrap();
    let first = event.clone();
    event.id = uuid::Uuid::new_v4().to_string();
    event.occurred_at += 1;
    store.append_admin_auth_event(&event).await.unwrap();
    let second = event.clone();
    event.id = uuid::Uuid::new_v4().to_string();
    event.issuer = Some("https://other.example".into());
    store.append_admin_auth_event(&event).await.unwrap();
    pool.close().await;
    let pool = connect_and_migrate(url).await.unwrap();
    let store = DatabaseStore::new(pool.clone());
    assert_eq!(
        store
            .list_admin_auth_events(first.issuer.as_deref(), first.subject.as_deref(), 2)
            .await
            .unwrap(),
        vec![second.clone(), first.clone()]
    );
    assert_eq!(
        store
            .list_admin_auth_events(first.issuer.as_deref(), first.subject.as_deref(), 1)
            .await
            .unwrap(),
        vec![second]
    );
    assert_eq!(
        store
            .list_admin_auth_events(None, None, 200)
            .await
            .unwrap()
            .len(),
        3
    );
    for limit in [0, 201] {
        assert!(
            store
                .list_admin_auth_events(None, None, limit)
                .await
                .is_err()
        );
    }
    assert!(
        store
            .list_admin_auth_events(None, Some("alice"), 10)
            .await
            .is_err()
    );
    for route in [
        "/callback?code=secret",
        "/callback#secret",
        "raw-body\nsecret",
    ] {
        event.id = uuid::Uuid::new_v4().to_string();
        event.route = Some(route.into());
        assert!(store.append_admin_auth_event(&event).await.is_err());
    }
    assert_eq!(
        store
            .list_admin_auth_events(None, None, 200)
            .await
            .unwrap()
            .len(),
        3
    );

    // Workspace-scoped activity is paged, ordered newest-first and counted
    // independently of the rows on the requested page.
    let workspace = veilway_domain::WorkspaceId::new();
    for index in 0..3 {
        let mut scoped = first.clone();
        scoped.id = uuid::Uuid::new_v4().to_string();
        scoped.workspace_id = Some(workspace);
        scoped.capability_id = None;
        scoped.action = "management_request".into();
        scoped.occurred_at = 1_700_000_000 + index;
        store.append_admin_auth_event(&scoped).await.unwrap();
    }
    assert_eq!(
        store.count_workspace_admin_events(workspace).await.unwrap(),
        3
    );
    let first_page = store
        .list_workspace_admin_events(workspace, 2, 0)
        .await
        .unwrap();
    let second_page = store
        .list_workspace_admin_events(workspace, 2, 2)
        .await
        .unwrap();
    assert_eq!(first_page.len(), 2);
    assert_eq!(second_page.len(), 1);
    assert!(first_page[0].occurred_at > first_page[1].occurred_at);
    assert!(
        first_page
            .iter()
            .all(|entry| second_page.iter().all(|other| other.id != entry.id))
    );
    assert_eq!(
        store
            .count_workspace_admin_events(veilway_domain::WorkspaceId::new())
            .await
            .unwrap(),
        0
    );
    for (limit, offset) in [(0, 0), (201, 0), (10, 100_001)] {
        assert!(
            store
                .list_workspace_admin_events(workspace, limit, offset)
                .await
                .is_err()
        );
    }
    pool.close().await;
}

fn session(issuer: &str, subject: &str) -> AdminSession {
    let now = OffsetDateTime::now_utc().unix_timestamp();
    AdminSession {
        id: uuid::Uuid::new_v4().to_string(),
        token_hash: hash_token(&uuid::Uuid::new_v4().to_string()),
        issuer: issuer.into(),
        subject: subject.into(),
        display_name: Some("管理员".into()),
        created_at: now,
        expires_at: now + 3600,
        revoked_at: None,
    }
}

#[tokio::test]
async fn sqlite_admin_sessions_rotate_revoke_and_survive_restart() {
    let directory = tempfile::tempdir().unwrap();
    let url = format!(
        "sqlite://{}",
        directory.path().join("sessions.db").display()
    );
    session_contract(&url).await;
    let pool = connect_and_migrate(&url).await.unwrap();
    let mode: String = sqlx::query_scalar("PRAGMA journal_mode")
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(mode.to_ascii_lowercase(), "wal");
    pool.close().await;
}

#[tokio::test]
async fn purge_admin_auth_events_removes_only_expired_rows() {
    let pool = connect_and_migrate("sqlite::memory:").await.unwrap();
    let store = DatabaseStore::new(pool.clone());
    let now = OffsetDateTime::now_utc().unix_timestamp();
    let old = AdminAuthEvent {
        id: uuid::Uuid::now_v7().to_string(),
        issuer: Some("https://identity.example".into()),
        subject: Some("alice".into()),
        session_id: None,
        action: "management.authorized".into(),
        outcome: "success".into(),
        method: Some("GET".into()),
        route: Some("/api/v1/workspaces".into()),
        request_id: uuid::Uuid::now_v7().to_string(),
        occurred_at: now - 91 * 86_400,
        workspace_id: None,
        capability_id: None,
    };
    let recent = AdminAuthEvent {
        id: uuid::Uuid::now_v7().to_string(),
        occurred_at: now - 86_400,
        request_id: uuid::Uuid::now_v7().to_string(),
        ..old.clone()
    };
    store.append_admin_auth_event(&old).await.unwrap();
    store.append_admin_auth_event(&recent).await.unwrap();

    let deleted = store.purge_admin_auth_events(90, 100).await.unwrap();
    assert_eq!(deleted, 1);
    let remaining = store.list_admin_auth_events(None, None, 10).await.unwrap();
    assert_eq!(remaining.len(), 1);
    assert_eq!(remaining[0].id, recent.id);
    pool.close().await;
}

#[tokio::test]
// Obsolete PostgreSQL control-plane contract; see ADR-0023.
#[cfg(any())]
#[ignore = "obsolete: PostgreSQL control-plane storage was retired"]
async fn postgres_admin_sessions_rotate_revoke_and_survive_restart() {
    let postgres = postgres::Postgres::start().await;
    session_contract(&postgres.url).await;
}

async fn session_contract(url: &str) {
    let pool = connect_and_migrate(url).await.unwrap();
    let store = DatabaseStore::new(pool.clone());
    let original = session("https://identity.example", "alice");
    let sibling = session(&original.issuer, &original.subject);
    let foreign_issuer = session("https://other.example", &original.subject);
    let foreign_subject = session(&original.issuer, "bob");
    for record in [&original, &sibling, &foreign_issuer, &foreign_subject] {
        store.create_admin_session(record, None).await.unwrap();
        assert_eq!(
            store
                .validate_admin_session(&record.token_hash)
                .await
                .unwrap()
                .as_ref(),
            Some(record)
        );
    }
    let mut collision = session(&original.issuer, &original.subject);
    collision.id = sibling.id.clone();
    assert!(
        store
            .create_admin_session(&collision, Some(&original.token_hash))
            .await
            .is_err()
    );
    assert_eq!(
        store
            .validate_admin_session(&original.token_hash)
            .await
            .unwrap(),
        Some(original.clone())
    );
    let replacement = session(&original.issuer, &original.subject);
    store
        .create_admin_session(&replacement, Some(&original.token_hash))
        .await
        .unwrap();
    assert!(
        store
            .validate_admin_session(&original.token_hash)
            .await
            .unwrap()
            .is_none()
    );
    pool.close().await;
    let pool = connect_and_migrate(url).await.unwrap();
    let store = DatabaseStore::new(pool.clone());
    assert_eq!(
        store
            .validate_admin_session(&replacement.token_hash)
            .await
            .unwrap(),
        Some(replacement.clone())
    );
    for _ in 0..2 {
        store
            .revoke_admin_session(&replacement.token_hash)
            .await
            .unwrap();
    }
    assert!(
        store
            .validate_admin_session(&replacement.token_hash)
            .await
            .unwrap()
            .is_none()
    );
    assert_eq!(
        store
            .revoke_admin_sessions_for_subject(&original.issuer, &original.subject)
            .await
            .unwrap(),
        1
    );
    assert_eq!(
        store
            .revoke_admin_sessions_for_subject(&original.issuer, &original.subject)
            .await
            .unwrap(),
        0
    );
    assert!(
        store
            .validate_admin_session(&sibling.token_hash)
            .await
            .unwrap()
            .is_none()
    );
    for record in [&foreign_issuer, &foreign_subject] {
        assert_eq!(
            store
                .validate_admin_session(&record.token_hash)
                .await
                .unwrap()
                .as_ref(),
            Some(record)
        );
    }
    pool.close().await;
}

#[tokio::test]
async fn sqlite_login_is_bound_single_use_and_persistent() {
    let directory = tempfile::tempdir().unwrap();
    let url = format!("sqlite://{}", directory.path().join("admin.db").display());
    login_contract(&url).await;
}

#[tokio::test]
// Obsolete PostgreSQL control-plane contract; see ADR-0023.
#[cfg(any())]
#[ignore = "obsolete: PostgreSQL control-plane storage was retired"]
async fn postgres_login_is_bound_single_use_and_persistent() {
    let postgres = postgres::Postgres::start().await;
    login_contract(&postgres.url).await;
}

async fn login_contract(url: &str) {
    let pool = connect_and_migrate(url).await.unwrap();
    let store = DatabaseStore::new(pool.clone());
    let pending = login();
    store.create_admin_login(&pending).await.unwrap();
    assert!(
        store
            .consume_admin_login(&pending.state_hash, &hash_token("wrong-browser"))
            .await
            .unwrap()
            .is_none()
    );
    pool.close().await;
    let pool = connect_and_migrate(url).await.unwrap();
    let store = DatabaseStore::new(pool.clone());
    assert_eq!(
        store
            .consume_admin_login(&pending.state_hash, &pending.browser_binding_hash)
            .await
            .unwrap(),
        Some(pending.clone())
    );
    assert!(
        store
            .consume_admin_login(&pending.state_hash, &pending.browser_binding_hash)
            .await
            .unwrap()
            .is_none()
    );
    pool.close().await;
}

#[tokio::test]
async fn sqlite_expiry_replacement_and_raw_credential_inputs_fail_closed() {
    let directory = tempfile::tempdir().unwrap();
    let url = format!("sqlite://{}", directory.path().join("expiry.db").display());
    expiry_contract(&url).await;
}

#[tokio::test]
// Obsolete PostgreSQL control-plane contract; see ADR-0023.
#[cfg(any())]
#[ignore = "obsolete: PostgreSQL control-plane storage was retired"]
async fn postgres_expiry_replacement_and_raw_credential_inputs_fail_closed() {
    let postgres = postgres::Postgres::start().await;
    expiry_contract(&postgres.url).await;
}

async fn expiry_contract(url: &str) {
    let pool = connect_and_migrate(url).await.unwrap();
    let store = DatabaseStore::new(pool.clone());
    let original = login();
    store.create_admin_login(&original).await.unwrap();
    let mut replacement = login();
    replacement.browser_binding_hash = original.browser_binding_hash.clone();
    store.create_admin_login(&replacement).await.unwrap();
    assert!(
        store
            .consume_admin_login(&original.state_hash, &original.browser_binding_hash)
            .await
            .unwrap()
            .is_none()
    );
    assert_eq!(
        store
            .consume_admin_login(&replacement.state_hash, &replacement.browser_binding_hash)
            .await
            .unwrap(),
        Some(replacement)
    );

    let mut pending = login();
    pending.expires_at = pending.created_at + 1;
    let mut short = session("https://identity.example", "expiry");
    short.expires_at = short.created_at + 1;
    store.create_admin_login(&pending).await.unwrap();
    store.create_admin_session(&short, None).await.unwrap();
    tokio::time::sleep(std::time::Duration::from_millis(1200)).await;
    assert!(
        store
            .consume_admin_login(&pending.state_hash, &pending.browser_binding_hash)
            .await
            .unwrap()
            .is_none()
    );
    assert!(
        store
            .validate_admin_session(&short.token_hash)
            .await
            .unwrap()
            .is_none()
    );
    assert!(store.create_admin_login(&pending).await.is_err());
    assert!(store.create_admin_session(&short, None).await.is_err());

    let raw = "raw-credential-must-never-be-stored";
    let mut invalid = login();
    invalid.state_hash = raw.into();
    assert!(store.create_admin_login(&invalid).await.is_err());
    invalid = login();
    invalid.browser_binding_hash = raw.into();
    assert!(store.create_admin_login(&invalid).await.is_err());
    invalid = login();
    invalid.expires_at = invalid.created_at + 301;
    assert!(store.create_admin_login(&invalid).await.is_err());
    for redirect in [
        "//evil.example",
        "/settings?token=secret",
        "/%2fevil",
        "/\\evil",
        "/settings#secret",
        "/device#code=abcd-1234",
        "/device#code=ABCD-1234&next=//evil.example",
        "/device#code=%41BCD-1234",
        "/device#code=ABCD-1234/..",
    ] {
        invalid = login();
        invalid.redirect_path = redirect.into();
        assert!(store.create_admin_login(&invalid).await.is_err());
    }
    let mut invalid = session("https://identity.example", "invalid");
    invalid.token_hash = raw.into();
    assert!(store.create_admin_session(&invalid, None).await.is_err());
    invalid = session("https://identity.example", "invalid");
    invalid.expires_at = invalid.created_at + 28801;
    assert!(store.create_admin_session(&invalid, None).await.is_err());
    pool.close().await;
}

#[test]
fn admin_login_consumer_child() {
    let Ok(directory) = std::env::var("VEILWAY_ADMIN_CONTRACT_DIRECTORY") else {
        return;
    };
    let path = std::path::PathBuf::from(directory);
    assert!(
        path.file_name()
            .unwrap()
            .to_str()
            .unwrap()
            .starts_with("veilway-admin-contract-")
    );
    let url = std::env::var("VEILWAY_ADMIN_CONTRACT_DATABASE").unwrap();
    assert!(
        url.starts_with("sqlite://")
            || url.starts_with("postgres://veilway_fixture:disposable-fixture-password@127.0.0.1:")
    );
    let index: usize = std::env::var("VEILWAY_ADMIN_CONTRACT_INDEX")
        .unwrap()
        .parse()
        .unwrap();
    let state = std::env::var("VEILWAY_ADMIN_CONTRACT_STATE_HASH").unwrap();
    let binding = std::env::var("VEILWAY_ADMIN_CONTRACT_BINDING_HASH").unwrap();
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap()
        .block_on(async {
            let pool = connect_and_migrate(&url).await.unwrap();
            let store = DatabaseStore::new(pool.clone());
            std::fs::write(path.join(format!("ready-{index}")), "ready").unwrap();
            tokio::time::timeout(std::time::Duration::from_secs(60), async {
                while !path.join("go").exists() {
                    tokio::time::sleep(std::time::Duration::from_millis(10)).await;
                }
            })
            .await
            .unwrap();
            let consumed = store
                .consume_admin_login(&state, &binding)
                .await
                .unwrap()
                .is_some();
            std::fs::write(
                path.join(format!("result-{index}")),
                if consumed { "consumed" } else { "rejected" },
            )
            .unwrap();
            pool.close().await;
        });
}

#[tokio::test]
async fn sqlite_two_processes_cannot_consume_the_same_login() {
    let directory = tempfile::tempdir().unwrap();
    let url = format!(
        "sqlite://{}",
        directory.path().join("processes.db").display()
    );
    process_contract(&url).await;
}

#[tokio::test]
// Obsolete PostgreSQL control-plane contract; see ADR-0023.
#[cfg(any())]
#[ignore = "obsolete: PostgreSQL control-plane storage was retired"]
async fn postgres_two_processes_cannot_consume_the_same_login() {
    let postgres = postgres::Postgres::start().await;
    process_contract(&postgres.url).await;
}

async fn process_contract(url: &str) {
    let directory = tempfile::Builder::new()
        .prefix("veilway-admin-contract-")
        .tempdir()
        .unwrap();
    let pool = connect_and_migrate(url).await.unwrap();
    let store = DatabaseStore::new(pool.clone());
    let pending = login();
    store.create_admin_login(&pending).await.unwrap();
    let mut children = Vec::new();
    for index in 0..2 {
        children.push(
            std::process::Command::new(std::env::current_exe().unwrap())
                .args(["--exact", "admin_login_consumer_child", "--nocapture"])
                .env("VEILWAY_ADMIN_CONTRACT_DIRECTORY", directory.path())
                .env("VEILWAY_ADMIN_CONTRACT_DATABASE", url)
                .env("VEILWAY_ADMIN_CONTRACT_INDEX", index.to_string())
                .env("VEILWAY_ADMIN_CONTRACT_STATE_HASH", &pending.state_hash)
                .env(
                    "VEILWAY_ADMIN_CONTRACT_BINDING_HASH",
                    &pending.browser_binding_hash,
                )
                .stdout(std::process::Stdio::piped())
                .stderr(std::process::Stdio::piped())
                .spawn()
                .unwrap(),
        );
    }
    let ready = tokio::time::timeout(std::time::Duration::from_secs(60), async {
        while !(0..2).all(|index| directory.path().join(format!("ready-{index}")).exists()) {
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
    })
    .await;
    if ready.is_err() {
        for child in &mut children {
            let _ = child.kill();
        }
    }
    std::fs::write(directory.path().join("go"), "go").unwrap();
    for child in children {
        let output = tokio::task::spawn_blocking(move || child.wait_with_output().unwrap())
            .await
            .unwrap();
        assert!(
            output.status.success(),
            "child failed: {} {}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
    }
    assert!(ready.is_ok());
    let successful = (0..2)
        .filter(|index| {
            std::fs::read_to_string(directory.path().join(format!("result-{index}"))).unwrap()
                == "consumed"
        })
        .count();
    assert_eq!(successful, 1);
    assert!(
        store
            .consume_admin_login(&pending.state_hash, &pending.browser_binding_hash)
            .await
            .unwrap()
            .is_none()
    );
    pool.close().await;
}

#[tokio::test]
async fn sqlite_concurrent_subject_session_admission_never_exceeds_128() {
    let directory = tempfile::tempdir().unwrap();
    let url = format!("sqlite://{}", directory.path().join("quota.db").display());
    subject_quota_contract(&url).await;
}

#[tokio::test]
// Obsolete PostgreSQL control-plane contract; see ADR-0023.
#[cfg(any())]
#[ignore = "obsolete: PostgreSQL control-plane storage was retired"]
async fn postgres_concurrent_subject_session_admission_never_exceeds_128() {
    let postgres = postgres::Postgres::start().await;
    subject_quota_contract(&postgres.url).await;
}

async fn subject_quota_contract(url: &str) {
    let first_pool = connect_and_migrate(url).await.unwrap();
    let second_pool = connect_and_migrate(url).await.unwrap();
    let stores = [
        DatabaseStore::new(first_pool.clone()),
        DatabaseStore::new(second_pool.clone()),
    ];
    let original = session("https://identity.example", "limited");
    stores[0]
        .create_admin_session(&original, None)
        .await
        .unwrap();
    for _ in 1..126 {
        stores[0]
            .create_admin_session(&session(&original.issuer, &original.subject), None)
            .await
            .unwrap();
    }
    assert_eq!(
        race_session_admission(&stores, &original.issuer, &original.subject).await,
        2
    );
    assert!(
        stores[0]
            .create_admin_session(&session(&original.issuer, &original.subject), None)
            .await
            .is_err()
    );
    let replacement = session(&original.issuer, &original.subject);
    stores[0]
        .create_admin_session(&replacement, Some(&original.token_hash))
        .await
        .unwrap();
    assert!(
        stores[1]
            .validate_admin_session(&original.token_hash)
            .await
            .unwrap()
            .is_none()
    );
    assert!(
        stores[1]
            .validate_admin_session(&replacement.token_hash)
            .await
            .unwrap()
            .is_some()
    );
    // An identical subject at another issuer has an independent limit.
    stores[1]
        .create_admin_session(&session("https://other.example", &original.subject), None)
        .await
        .unwrap();
    assert_eq!(
        stores[1]
            .revoke_admin_sessions_for_subject(&original.issuer, &original.subject)
            .await
            .unwrap(),
        128
    );
    stores[0]
        .create_admin_session(&session(&original.issuer, &original.subject), None)
        .await
        .unwrap();
    first_pool.close().await;
    second_pool.close().await;
}

async fn race_session_admission(stores: &[DatabaseStore; 2], issuer: &str, subject: &str) -> usize {
    let barrier = std::sync::Arc::new(tokio::sync::Barrier::new(9));
    let mut attempts = tokio::task::JoinSet::new();
    for index in 0..8 {
        let store = stores[index % 2].clone();
        let barrier = barrier.clone();
        let candidate = session(issuer, subject);
        attempts.spawn(async move {
            barrier.wait().await;
            store.create_admin_session(&candidate, None).await
        });
    }
    barrier.wait().await;
    let mut successes = 0;
    while let Some(result) = attempts.join_next().await {
        match result.unwrap() {
            Ok(()) => successes += 1,
            Err(error) => assert_eq!(error.code, veilway_domain::ErrorCode::ValidationFailed),
        }
    }
    successes
}

#[tokio::test]
#[ignore = "bounded admission soak creates 14096 records; run with --ignored"]
async fn sqlite_global_login_and_session_limits_hold_across_independent_pools() {
    let directory = tempfile::tempdir().unwrap();
    let url = format!(
        "sqlite://{}",
        directory.path().join("global-quota.db").display()
    );
    global_quota_contract(&url).await;
}

#[tokio::test]
// Obsolete PostgreSQL control-plane contract; see ADR-0023.
#[cfg(any())]
#[ignore = "obsolete: PostgreSQL control-plane storage was retired"]
async fn postgres_global_login_and_session_limits_hold_across_independent_pools() {
    let postgres = postgres::Postgres::start().await;
    global_quota_contract(&postgres.url).await;
}

async fn global_quota_contract(url: &str) {
    let first_pool = connect_and_migrate(url).await.unwrap();
    let second_pool = connect_and_migrate(url).await.unwrap();
    let stores = [
        DatabaseStore::new(first_pool.clone()),
        DatabaseStore::new(second_pool.clone()),
    ];
    let original = login();
    stores[0].create_admin_login(&original).await.unwrap();
    for _ in 1..4094 {
        stores[0].create_admin_login(&login()).await.unwrap();
    }
    let barrier = std::sync::Arc::new(tokio::sync::Barrier::new(9));
    let mut attempts = tokio::task::JoinSet::new();
    for index in 0..8 {
        let store = stores[index % 2].clone();
        let barrier = barrier.clone();
        let candidate = login();
        attempts.spawn(async move {
            barrier.wait().await;
            store.create_admin_login(&candidate).await
        });
    }
    barrier.wait().await;
    let mut successes = 0;
    while let Some(result) = attempts.join_next().await {
        match result.unwrap() {
            Ok(()) => successes += 1,
            Err(error) => assert_eq!(error.code, veilway_domain::ErrorCode::ValidationFailed),
        }
    }
    assert_eq!(successes, 2);
    let mut replacement = login();
    replacement.browser_binding_hash = original.browser_binding_hash.clone();
    stores[0].create_admin_login(&replacement).await.unwrap();
    assert!(
        stores[1]
            .consume_admin_login(&original.state_hash, &original.browser_binding_hash)
            .await
            .unwrap()
            .is_none()
    );
    assert!(
        stores[1]
            .consume_admin_login(&replacement.state_hash, &replacement.browser_binding_hash)
            .await
            .unwrap()
            .is_some()
    );
    stores[0].create_admin_login(&login()).await.unwrap();
    assert!(stores[1].create_admin_login(&login()).await.is_err());

    let original = session("https://identity.example", "initial");
    stores[0]
        .create_admin_session(&original, None)
        .await
        .unwrap();
    for index in 1..9998 {
        stores[0]
            .create_admin_session(
                &session(&original.issuer, &format!("subject-{}", index / 100)),
                None,
            )
            .await
            .unwrap();
    }
    assert_eq!(
        race_session_admission(&stores, &original.issuer, "global-overflow").await,
        2
    );
    assert!(
        stores[0]
            .create_admin_session(&session(&original.issuer, "another-subject"), None)
            .await
            .is_err()
    );
    let replacement = session(&original.issuer, "switched-account");
    stores[1]
        .create_admin_session(&replacement, Some(&original.token_hash))
        .await
        .unwrap();
    assert!(
        stores[0]
            .validate_admin_session(&original.token_hash)
            .await
            .unwrap()
            .is_none()
    );
    assert!(
        stores[0]
            .validate_admin_session(&replacement.token_hash)
            .await
            .unwrap()
            .is_some()
    );
    stores[0]
        .revoke_admin_session(&replacement.token_hash)
        .await
        .unwrap();
    stores[1]
        .create_admin_session(&session(&original.issuer, "reclaimed-slot"), None)
        .await
        .unwrap();
    assert!(
        stores[0]
            .create_admin_session(&session(&original.issuer, "still-full"), None)
            .await
            .is_err()
    );
    first_pool.close().await;
    second_pool.close().await;
}

#[tokio::test]
async fn sqlite_waiting_for_a_connection_cannot_extend_login_or_session_expiry() {
    let directory = tempfile::tempdir().unwrap();
    let url = format!(
        "sqlite://{}",
        directory.path().join("queued-expiry.db").display()
    );
    queued_expiry_contract(&url).await;
}

#[tokio::test]
// Obsolete PostgreSQL control-plane contract; see ADR-0023.
#[cfg(any())]
#[ignore = "obsolete: PostgreSQL control-plane storage was retired"]
async fn postgres_waiting_for_a_connection_cannot_extend_login_or_session_expiry() {
    let postgres = postgres::Postgres::start().await;
    queued_expiry_contract(&postgres.url).await;
}

async fn queued_expiry_contract(url: &str) {
    let pool = connect_and_migrate(url).await.unwrap();
    let store = DatabaseStore::new(pool.clone());
    let mut pending = login();
    pending.expires_at = pending.created_at + 2;
    let mut expiring = session("https://identity.example", "waiting");
    expiring.expires_at = pending.expires_at;
    store.create_admin_login(&pending).await.unwrap();
    store.create_admin_session(&expiring, None).await.unwrap();
    // The public factory exposes the pool. Occupy its connections to model
    // unrelated gateway requests without querying internal authentication data.
    let mut held = Vec::new();
    for _ in 0..pool.options().get_max_connections() {
        held.push(pool.acquire().await.unwrap());
    }
    let barrier = std::sync::Arc::new(tokio::sync::Barrier::new(3));
    let consume_store = store.clone();
    let consume_barrier = barrier.clone();
    let consume = tokio::spawn(async move {
        consume_barrier.wait().await;
        consume_store
            .consume_admin_login(&pending.state_hash, &pending.browser_binding_hash)
            .await
    });
    let validate_store = store.clone();
    let validate_barrier = barrier.clone();
    let validate = tokio::spawn(async move {
        validate_barrier.wait().await;
        validate_store
            .validate_admin_session(&expiring.token_hash)
            .await
    });
    barrier.wait().await;
    tokio::time::sleep(std::time::Duration::from_millis(2200)).await;
    drop(held);
    assert!(
        consume.await.unwrap().unwrap().is_none(),
        "a login that expired while queued must not authenticate"
    );
    assert!(
        validate.await.unwrap().unwrap().is_none(),
        "a session that expired while queued must not authenticate"
    );
    pool.close().await;
}
