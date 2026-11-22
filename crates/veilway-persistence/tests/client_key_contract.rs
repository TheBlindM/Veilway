//! Client-key lifecycle contracts exercised through the public repository seam.
#[path = "support/postgres.rs"]
mod postgres;

use std::sync::Arc;
use std::time::Duration;
use time::OffsetDateTime;
use tokio::sync::Barrier;
use veilway_domain::{
    Agent, AgentId, AgentSession, ClientKey, ClientKeyId, ClientKeySessionPolicy, ErrorCode,
    SessionId, SessionIssueRequest, SessionIssuerPolicy, SessionRequirement, SessionScope,
    SessionStatus, Workspace, WorkspaceId, hash_token,
};
use veilway_persistence::{DatabaseStore, connect_and_migrate};

async fn identity(store: &DatabaseStore, name: &str) -> Agent {
    let now = OffsetDateTime::now_utc();
    let workspace = Workspace {
        id: WorkspaceId::new(),
        slug: name.into(),
        display_name: name.into(),
        created_at: now,
    };
    store.create_workspace(&workspace).await.unwrap();
    let agent = Agent {
        id: AgentId::new(),
        workspace_id: workspace.id,
        name: "Agent".into(),
        created_at: now,
    };
    store.create_agent(&agent).await.unwrap();
    agent
}

fn unique_hash() -> String {
    hash_token(&uuid::Uuid::new_v4().to_string())
}

async fn key(store: &DatabaseStore, agent: &Agent, label: &str) -> ClientKey {
    let key = ClientKey {
        id: ClientKeyId::new(),
        workspace_id: agent.workspace_id,
        agent_id: Some(agent.id),
        label: label.into(),
        key_hash: unique_hash(),
        created_at: OffsetDateTime::now_utc(),
        revoked_at: None,
        last_used_at: None,
        session_policy: Some(ClientKeySessionPolicy {
            audience: AUDIENCE.into(),
            scopes: vec![SessionScope::McpAccess],
            max_session_ttl_minutes: 30,
        }),
        dpop_jkt: Some("CiSBz8ElOGCeQEKjOp6W_O_ldnUEF8b7DfKPIxvOa-o".into()),
    };
    store.create_client_key(&key).await.unwrap();
    key
}

const AUDIENCE: &str = "https://veilway.example.com";

fn requirement() -> SessionRequirement<'static> {
    SessionRequirement {
        expected_audience: AUDIENCE,
        required_scope: SessionScope::McpAccess,
    }
}

fn issuer() -> SessionIssuerPolicy {
    SessionIssuerPolicy::new(AUDIENCE, 30).unwrap()
}

fn issue(session: &AgentSession) -> SessionIssueRequest {
    SessionIssueRequest {
        id: session.id,
        agent_id: session.agent_id,
        workspace_id: session.workspace_id,
        run_id: session.run_id.clone(),
        token_hash: session.token_hash.clone(),
        audience: session.audience.clone(),
        scopes: session.scopes.clone(),
        ttl_minutes: Some(15),
    }
}

fn session(agent: &Agent) -> AgentSession {
    let now = OffsetDateTime::now_utc();
    AgentSession {
        id: SessionId::new(),
        agent_id: agent.id,
        workspace_id: agent.workspace_id,
        run_id: Some("client-key-contract".into()),
        token_hash: unique_hash(),
        audience: AUDIENCE.into(),
        scopes: vec![SessionScope::McpAccess],
        status: SessionStatus::Active,
        expires_at: now + time::Duration::minutes(15),
        created_at: now,
        revoked_at: None,
    }
}

async fn exchange(store: &DatabaseStore, key: &ClientKey, agent: &Agent) -> AgentSession {
    let session = session(agent);
    store
        .create_session_from_client_key(key.id, &issue(&session), &issuer())
        .await
        .unwrap()
}

async fn assert_valid(store: &DatabaseStore, session: &AgentSession) {
    let principal = store
        .validate_session_token(&session.token_hash, &requirement())
        .await
        .unwrap()
        .expect("session must still authenticate");
    assert_eq!(principal.principal.session_id, session.id);
    assert_eq!(principal.principal.workspace_id, session.workspace_id);
    assert_eq!(principal.principal.agent_id, session.agent_id);
}

async fn assert_revoked(store: &DatabaseStore, session: &AgentSession) {
    assert_eq!(
        store
            .validate_session_token(&session.token_hash, &requirement())
            .await
            .unwrap_err()
            .code,
        ErrorCode::SessionRevoked
    );
}

async fn listed_key(store: &DatabaseStore, key: &ClientKey) -> ClientKey {
    store
        .list_client_keys(key.workspace_id)
        .await
        .unwrap()
        .into_iter()
        .find(|candidate| candidate.id == key.id)
        .expect("key history remains available")
}

#[tokio::test]
async fn sqlite_key_rotation_is_atomic_and_revokes_only_its_own_sessions() {
    let directory = tempfile::tempdir().unwrap();
    let url = format!("sqlite://{}", directory.path().join("keys.db").display());
    lifecycle_contract(&url).await;
}

#[tokio::test]
// Obsolete PostgreSQL control-plane contract; see ADR-0023.
#[cfg(any())]
#[ignore = "obsolete: PostgreSQL control-plane storage was retired"]
async fn postgres_key_rotation_is_atomic_and_revokes_only_its_own_sessions() {
    let postgres = postgres::Postgres::start().await;
    lifecycle_contract(&postgres.url).await;
}

async fn lifecycle_contract(url: &str) {
    let pool = connect_and_migrate(url).await.unwrap();
    let store = DatabaseStore::new(pool.clone());
    let agent = identity(&store, "primary").await;
    let foreign_agent = identity(&store, "foreign").await;
    let old = key(&store, &agent, "Original ' ? $1 工作流").await;
    let sibling = key(&store, &agent, "Same agent, independent key").await;
    let foreign = key(&store, &foreign_agent, "Other workspace").await;
    let old_session = exchange(&store, &old, &agent).await;
    let sibling_session = exchange(&store, &sibling, &agent).await;
    let foreign_session = exchange(&store, &foreign, &foreign_agent).await;
    let trusted_session = session(&agent);
    store.create_session(&trusted_session).await.unwrap();
    let before = listed_key(&store, &old).await;
    assert!(before.last_used_at.is_some());

    // A failed session insert must not record another successful key use.
    let mut duplicate = session(&agent);
    duplicate.id = old_session.id;
    assert!(
        store
            .create_session_from_client_key(old.id, &issue(&duplicate), &issuer())
            .await
            .is_err()
    );
    assert_eq!(
        listed_key(&store, &old).await.last_used_at,
        before.last_used_at
    );
    assert!(
        store
            .validate_session_token(&duplicate.token_hash, &requirement())
            .await
            .unwrap()
            .is_none()
    );

    // Both unique constraints can reject the new key. Neither failure may
    // revoke the old key/session or leave a partly-created replacement.
    for (replacement_id, replacement_hash) in [
        (sibling.id, unique_hash()),
        (ClientKeyId::new(), sibling.key_hash.clone()),
    ] {
        assert!(
            store
                .rotate_client_key(
                    agent.workspace_id,
                    old.id,
                    replacement_id,
                    &replacement_hash
                )
                .await
                .is_err()
        );
        assert!(
            store
                .find_client_key_by_hash(&old.key_hash)
                .await
                .unwrap()
                .is_some()
        );
        assert_valid(&store, &old_session).await;
        assert_eq!(
            store
                .list_client_keys(agent.workspace_id)
                .await
                .unwrap()
                .len(),
            2
        );
        assert_eq!(listed_key(&store, &old).await.revoked_at, None);
        assert_eq!(
            listed_key(&store, &old).await.last_used_at,
            before.last_used_at
        );
    }

    assert_eq!(
        store
            .revoke_client_key(foreign_agent.workspace_id, old.id)
            .await
            .unwrap_err()
            .code,
        ErrorCode::ResourceNotFound
    );
    assert_eq!(
        store
            .rotate_client_key(
                foreign_agent.workspace_id,
                old.id,
                ClientKeyId::new(),
                &unique_hash()
            )
            .await
            .unwrap_err()
            .code,
        ErrorCode::ResourceNotFound
    );
    assert_valid(&store, &old_session).await;

    let replacement_id = ClientKeyId::new();
    let replacement_hash = unique_hash();
    let replacement = store
        .rotate_client_key(
            agent.workspace_id,
            old.id,
            replacement_id,
            &replacement_hash,
        )
        .await
        .unwrap();
    assert_eq!(replacement.id, replacement_id);
    assert_eq!(replacement.workspace_id, old.workspace_id);
    assert_eq!(replacement.agent_id, old.agent_id);
    assert_eq!(replacement.label, old.label);
    assert_eq!(replacement.session_policy, old.session_policy);
    assert_eq!(replacement.key_hash, replacement_hash);
    assert!(replacement.revoked_at.is_none() && replacement.last_used_at.is_none());
    assert!(
        store
            .find_client_key_by_hash(&old.key_hash)
            .await
            .unwrap()
            .is_none()
    );
    assert_revoked(&store, &old_session).await;
    assert_eq!(
        store
            .create_session_from_client_key(old.id, &issue(&session(&agent)), &issuer())
            .await
            .unwrap_err()
            .code,
        ErrorCode::AuthRequired
    );

    let replacement_session = exchange(&store, &replacement, &agent).await;
    let revoked_at = listed_key(&store, &old).await.revoked_at.unwrap();
    for _ in 0..2 {
        store
            .revoke_client_key(agent.workspace_id, old.id)
            .await
            .unwrap();
        assert_eq!(listed_key(&store, &old).await.revoked_at, Some(revoked_at));
        assert_valid(&store, &replacement_session).await;
    }
    store
        .revoke_client_key(agent.workspace_id, replacement.id)
        .await
        .unwrap();
    assert_revoked(&store, &replacement_session).await;
    for session in [&sibling_session, &foreign_session, &trusted_session] {
        assert_valid(&store, session).await;
    }
    assert_eq!(
        store
            .list_client_keys(agent.workspace_id)
            .await
            .unwrap()
            .len(),
        3
    );
    assert_eq!(
        store
            .list_client_keys(foreign_agent.workspace_id)
            .await
            .unwrap()
            .len(),
        1
    );
    scope_contract(&store, &agent, &foreign_agent).await;
    pool.close().await;
}

async fn scope_contract(store: &DatabaseStore, agent: &Agent, foreign: &Agent) {
    let another = Agent {
        id: AgentId::new(),
        workspace_id: agent.workspace_id,
        name: "Another agent".into(),
        created_at: OffsetDateTime::now_utc(),
    };
    store.create_agent(&another).await.unwrap();
    let bound = key(store, agent, "Scoped key").await;
    let before = store
        .list_client_keys(agent.workspace_id)
        .await
        .unwrap()
        .len();
    for agent_id in [foreign.id, AgentId::new()] {
        let mut invalid = bound.clone();
        invalid.id = ClientKeyId::new();
        invalid.key_hash = unique_hash();
        invalid.agent_id = Some(agent_id);
        assert_eq!(
            store.create_client_key(&invalid).await.unwrap_err().code,
            ErrorCode::CapabilityDenied
        );
        assert!(
            store
                .find_client_key_by_hash(&invalid.key_hash)
                .await
                .unwrap()
                .is_none()
        );
    }
    for label in ["".into(), "  ".into(), "tab\tlabel".into(), "字".repeat(43)] {
        let mut invalid = bound.clone();
        invalid.id = ClientKeyId::new();
        invalid.key_hash = unique_hash();
        invalid.label = label;
        assert_eq!(
            store.create_client_key(&invalid).await.unwrap_err().code,
            ErrorCode::ValidationFailed
        );
    }
    assert_eq!(
        store
            .list_client_keys(agent.workspace_id)
            .await
            .unwrap()
            .len(),
        before
    );

    // The repository must enforce these scopes even when a transport's
    // preliminary checks are absent or stale.
    for (candidate, expected) in [
        (session(&another), ErrorCode::CapabilityDenied),
        (session(foreign), ErrorCode::ResourceNotFound),
    ] {
        assert_eq!(
            store
                .create_session_from_client_key(bound.id, &issue(&candidate), &issuer())
                .await
                .unwrap_err()
                .code,
            expected
        );
        assert!(
            store
                .validate_session_token(&candidate.token_hash, &requirement())
                .await
                .unwrap()
                .is_none()
        );
    }
    assert!(listed_key(store, &bound).await.last_used_at.is_none());

    let mut unbound = bound.clone();
    unbound.id = ClientKeyId::new();
    unbound.key_hash = unique_hash();
    unbound.agent_id = None;
    unbound.label = "x".repeat(128);
    store.create_client_key(&unbound).await.unwrap();
    let mut foreign_agent_in_local_workspace = session(foreign);
    foreign_agent_in_local_workspace.workspace_id = agent.workspace_id;
    assert_eq!(
        store
            .create_session_from_client_key(
                unbound.id,
                &issue(&foreign_agent_in_local_workspace),
                &issuer()
            )
            .await
            .unwrap_err()
            .code,
        ErrorCode::CapabilityDenied
    );
    assert!(
        store
            .validate_session_token(&foreign_agent_in_local_workspace.token_hash, &requirement())
            .await
            .unwrap()
            .is_none()
    );
    assert!(listed_key(store, &unbound).await.last_used_at.is_none());

    let first = exchange(store, &unbound, agent).await;
    let second = exchange(store, &unbound, &another).await;
    store
        .revoke_client_key(unbound.workspace_id, unbound.id)
        .await
        .unwrap();
    assert_revoked(store, &first).await;
    assert_revoked(store, &second).await;
    assert!(listed_key(store, &bound).await.revoked_at.is_none());
}

#[tokio::test]
async fn sqlite_exchange_races_cannot_outlive_key_revocation_or_rotation() {
    let directory = tempfile::tempdir().unwrap();
    let url = format!("sqlite://{}", directory.path().join("race.db").display());
    tokio::time::timeout(Duration::from_secs(40), exchange_race_contract(&url))
        .await
        .expect("client-key races must complete without deadlock");
}

#[tokio::test]
// Obsolete PostgreSQL control-plane contract; see ADR-0023.
#[cfg(any())]
#[ignore = "obsolete: PostgreSQL control-plane storage was retired"]
async fn postgres_exchange_races_cannot_outlive_key_revocation_or_rotation() {
    let postgres = postgres::Postgres::start().await;
    tokio::time::timeout(
        Duration::from_secs(40),
        exchange_race_contract(&postgres.url),
    )
    .await
    .expect("client-key races must complete without deadlock");
}

async fn exchange_race_contract(url: &str) {
    // Independent pools model separate gateways sharing one database.
    let first_pool = connect_and_migrate(url).await.unwrap();
    let second_pool = connect_and_migrate(url).await.unwrap();
    let first = DatabaseStore::new(first_pool.clone());
    let second = DatabaseStore::new(second_pool.clone());
    let agent = identity(&first, "exchange-races").await;
    let sibling = key(&first, &agent, "Unaffected sibling").await;
    let sibling_session = exchange(&first, &sibling, &agent).await;

    for rotate in [false, true] {
        for _ in 0..4 {
            let old = key(&first, &agent, "Racing source").await;
            let existing = exchange(&first, &old, &agent).await;
            let barrier = Arc::new(Barrier::new(10));
            let mut exchanges = tokio::task::JoinSet::new();
            for index in 0..8 {
                let store = if index % 2 == 0 { &first } else { &second }.clone();
                let barrier = barrier.clone();
                let session = session(&agent);
                exchanges.spawn(async move {
                    barrier.wait().await;
                    let result = store
                        .create_session_from_client_key(old.id, &issue(&session), &issuer())
                        .await;
                    (session, result)
                });
            }
            let mutation_store = second.clone();
            let mutation_barrier = barrier.clone();
            let mutation = tokio::spawn(async move {
                mutation_barrier.wait().await;
                if rotate {
                    Some(
                        mutation_store
                            .rotate_client_key(
                                old.workspace_id,
                                old.id,
                                ClientKeyId::new(),
                                &unique_hash(),
                            )
                            .await
                            .unwrap(),
                    )
                } else {
                    mutation_store
                        .revoke_client_key(old.workspace_id, old.id)
                        .await
                        .unwrap();
                    None
                }
            });
            barrier.wait().await;
            let replacement = mutation.await.unwrap();
            while let Some(result) = exchanges.join_next().await {
                let (candidate, result) = result.unwrap();
                match result {
                    Ok(issued) => assert_revoked(&first, &issued).await,
                    Err(error) => {
                        assert_eq!(error.code, ErrorCode::AuthRequired);
                        assert!(
                            first
                                .validate_session_token(&candidate.token_hash, &requirement())
                                .await
                                .unwrap()
                                .is_none(),
                            "rejected exchanges must not leave partial sessions"
                        );
                    }
                }
            }
            assert_revoked(&first, &existing).await;
            assert_valid(&first, &sibling_session).await;
            assert!(
                first
                    .find_client_key_by_hash(&old.key_hash)
                    .await
                    .unwrap()
                    .is_none()
            );
            if let Some(replacement) = replacement {
                let successor_session = exchange(&first, &replacement, &agent).await;
                second
                    .revoke_client_key(old.workspace_id, old.id)
                    .await
                    .unwrap();
                assert_valid(&second, &successor_session).await;
            }
        }
    }
    first_pool.close().await;
    second_pool.close().await;
}

#[tokio::test]
async fn sqlite_concurrent_rotations_have_exactly_one_successor() {
    let directory = tempfile::tempdir().unwrap();
    let url = format!(
        "sqlite://{}",
        directory.path().join("rotations.db").display()
    );
    tokio::time::timeout(Duration::from_secs(40), rotation_race_contract(&url))
        .await
        .expect("concurrent rotations must complete without deadlock");
}

#[tokio::test]
// Obsolete PostgreSQL control-plane contract; see ADR-0023.
#[cfg(any())]
#[ignore = "obsolete: PostgreSQL control-plane storage was retired"]
async fn postgres_concurrent_rotations_have_exactly_one_successor() {
    let postgres = postgres::Postgres::start().await;
    tokio::time::timeout(
        Duration::from_secs(40),
        rotation_race_contract(&postgres.url),
    )
    .await
    .expect("concurrent rotations must complete without deadlock");
}

async fn rotation_race_contract(url: &str) {
    let first_pool = connect_and_migrate(url).await.unwrap();
    let second_pool = connect_and_migrate(url).await.unwrap();
    let first = DatabaseStore::new(first_pool.clone());
    let second = DatabaseStore::new(second_pool.clone());
    let agent = identity(&first, "rotation-races").await;
    for _ in 0..6 {
        let old = key(&first, &agent, "Rotate once").await;
        let existing = exchange(&first, &old, &agent).await;
        let count_before = first
            .list_client_keys(agent.workspace_id)
            .await
            .unwrap()
            .len();
        let barrier = Arc::new(Barrier::new(3));
        let mut rotations = tokio::task::JoinSet::new();
        for store in [first.clone(), second.clone()] {
            let barrier = barrier.clone();
            rotations.spawn(async move {
                let replacement_id = ClientKeyId::new();
                let replacement_hash = unique_hash();
                barrier.wait().await;
                let result = store
                    .rotate_client_key(old.workspace_id, old.id, replacement_id, &replacement_hash)
                    .await;
                (replacement_id, replacement_hash, result)
            });
        }
        barrier.wait().await;
        let mut successes = 0;
        let mut failures = 0;
        while let Some(result) = rotations.join_next().await {
            let (replacement_id, replacement_hash, result) = result.unwrap();
            match result {
                Ok(replacement) => {
                    successes += 1;
                    assert_eq!(replacement.id, replacement_id);
                    assert_eq!(replacement.key_hash, replacement_hash);
                    let session = exchange(&second, &replacement, &agent).await;
                    assert_valid(&first, &session).await;
                }
                Err(error) => {
                    failures += 1;
                    assert_eq!(error.code, ErrorCode::ValidationFailed);
                    assert!(
                        first
                            .find_client_key_by_hash(&replacement_hash)
                            .await
                            .unwrap()
                            .is_none()
                    );
                }
            }
        }
        assert_eq!((successes, failures), (1, 1));
        assert_eq!(
            first
                .list_client_keys(agent.workspace_id)
                .await
                .unwrap()
                .len(),
            count_before + 1
        );
        assert_revoked(&first, &existing).await;
    }
    first_pool.close().await;
    second_pool.close().await;
}

#[tokio::test]
async fn sqlite_legacy_sessions_are_revoked_once_and_new_provenance_survives_restart() {
    let directory = tempfile::tempdir().unwrap();
    let url = format!("sqlite://{}", directory.path().join("legacy.db").display());
    legacy_migration_contract(&url, "migrations", 15).await;
}

#[tokio::test]
// Obsolete PostgreSQL control-plane contract; see ADR-0023.
#[cfg(any())]
#[ignore = "obsolete: PostgreSQL control-plane storage was retired"]
async fn postgres_legacy_sessions_are_revoked_once_and_new_provenance_survives_restart() {
    let postgres = postgres::Postgres::start().await;
    legacy_migration_contract(&postgres.url, "migrations-postgres", 5).await;
}

async fn legacy_migration_contract(url: &str, migration_directory: &str, new_version: i64) {
    // Run the actual old migrations, including authentic SQLx history and
    // checksums, so the production factory has a real upgrade to perform.
    let old_migrations = tempfile::tempdir().unwrap();
    let source = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join(migration_directory);
    for entry in std::fs::read_dir(source).unwrap() {
        let entry = entry.unwrap();
        let filename = entry.file_name();
        let name = filename.to_str().unwrap();
        let version: i64 = name.split('_').next().unwrap().parse().unwrap();
        if version < new_version {
            std::fs::copy(entry.path(), old_migrations.path().join(filename)).unwrap();
        }
    }
    sqlx::any::install_default_drivers();
    let legacy_url = if url.starts_with("sqlite:") {
        format!("{url}?mode=rwc")
    } else {
        url.to_owned()
    };
    let legacy_pool = sqlx::any::AnyPoolOptions::new()
        .max_connections(1)
        .connect(&legacy_url)
        .await
        .unwrap();
    sqlx::migrate::Migrator::new(old_migrations.path())
        .await
        .unwrap()
        .run(&legacy_pool)
        .await
        .unwrap();
    // Seed the published old schema directly. The upgraded repository is not
    // a writer for an old schema and is only used after migration completes.
    let now = OffsetDateTime::now_utc();
    let created = now - time::Duration::hours(1);
    let used = now - time::Duration::minutes(30);
    let revoked_time = now - time::Duration::minutes(10);
    let timestamp = |value: OffsetDateTime| {
        value
            .format(&time::format_description::well_known::Rfc3339)
            .unwrap()
    };
    let workspace_id = WorkspaceId::new();
    let foreign_workspace = WorkspaceId::new();
    for (id, slug) in [
        (workspace_id, "legacy-upgrade"),
        (foreign_workspace, "legacy-foreign"),
    ] {
        sqlx::query(
            "INSERT INTO workspaces (id, slug, display_name, created_at) VALUES ($1, $2, $3, $4)",
        )
        .bind(id.to_string())
        .bind(slug)
        .bind(slug)
        .bind(timestamp(created))
        .execute(&legacy_pool)
        .await
        .unwrap();
    }
    let agent = Agent {
        id: AgentId::new(),
        workspace_id,
        name: "legacy-agent".into(),
        created_at: created,
    };
    let foreign_id = AgentId::new();
    for (id, workspace) in [(agent.id, workspace_id), (foreign_id, foreign_workspace)] {
        sqlx::query(
            "INSERT INTO agents (id, workspace_id, name, created_at) VALUES ($1, $2, $3, $4)",
        )
        .bind(id.to_string())
        .bind(workspace.to_string())
        .bind("legacy-agent")
        .bind(timestamp(created))
        .execute(&legacy_pool)
        .await
        .unwrap();
    }
    let old_key = ClientKey {
        id: ClientKeyId::new(),
        workspace_id,
        agent_id: Some(agent.id),
        label: "Existing client key".into(),
        key_hash: unique_hash(),
        created_at: created,
        revoked_at: None,
        last_used_at: Some(used),
        session_policy: None,
        dpop_jkt: None,
    };
    let mut invalid_legacy_key = old_key.clone();
    invalid_legacy_key.id = ClientKeyId::new();
    invalid_legacy_key.key_hash = unique_hash();
    invalid_legacy_key.agent_id = Some(foreign_id);
    let mut revoked_key = old_key.clone();
    revoked_key.id = ClientKeyId::new();
    revoked_key.key_hash = unique_hash();
    revoked_key.revoked_at = Some(revoked_time);
    for candidate in [&old_key, &invalid_legacy_key, &revoked_key] {
        sqlx::query("INSERT INTO client_keys (id, workspace_id, agent_id, label, key_hash, created_at, revoked_at, last_used_at) VALUES ($1, $2, $3, $4, $5, $6, $7, $8)")
            .bind(candidate.id.to_string()).bind(candidate.workspace_id.to_string()).bind(candidate.agent_id.unwrap().to_string())
            .bind(&candidate.label).bind(&candidate.key_hash).bind(timestamp(candidate.created_at))
            .bind(candidate.revoked_at.map(timestamp)).bind(candidate.last_used_at.map(timestamp))
            .execute(&legacy_pool).await.unwrap();
    }
    let active = session(&agent);
    let mut expired = session(&agent);
    expired.status = SessionStatus::Expired;
    expired.created_at = now - time::Duration::minutes(15);
    expired.expires_at = now - time::Duration::seconds(1);
    let mut revoked = session(&agent);
    revoked.status = SessionStatus::Revoked;
    revoked.created_at = now - time::Duration::minutes(15);
    revoked.expires_at = now;
    revoked.revoked_at = Some(revoked_time);
    for candidate in [&active, &expired, &revoked] {
        sqlx::query("INSERT INTO agent_sessions (id, agent_id, workspace_id, run_id, token_hash, status, expires_at, created_at, revoked_at, client_key_id) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)")
            .bind(candidate.id.to_string()).bind(candidate.agent_id.to_string()).bind(candidate.workspace_id.to_string())
            .bind(&candidate.run_id).bind(&candidate.token_hash).bind(candidate.status.as_str())
            .bind(timestamp(candidate.expires_at)).bind(timestamp(candidate.created_at)).bind(candidate.revoked_at.map(timestamp))
            .bind(old_key.id.to_string()).execute(&legacy_pool).await.unwrap();
    }
    legacy_pool.close().await;

    let pool = connect_and_migrate(url).await.unwrap();
    let store = DatabaseStore::new(pool.clone());
    for old in [&old_key, &invalid_legacy_key, &revoked_key] {
        let history = listed_key(&store, old).await;
        assert_eq!(history.id, old.id);
        assert_eq!(history.key_hash, old.key_hash);
        assert_eq!(history.agent_id, old.agent_id);
        assert_eq!(history.created_at, old.created_at);
        assert_eq!(history.last_used_at, old.last_used_at);
        assert!(history.revoked_at.is_some());
        assert!(history.session_policy.is_none());
        assert!(
            store
                .find_client_key_by_hash(&old.key_hash)
                .await
                .unwrap()
                .is_none()
        );
        assert_eq!(
            store
                .create_session_from_client_key(old.id, &issue(&session(&agent)), &issuer())
                .await
                .unwrap_err()
                .code,
            ErrorCode::AuthRequired
        );
        assert!(
            store
                .rotate_client_key(workspace_id, old.id, ClientKeyId::new(), &unique_hash())
                .await
                .is_err()
        );
    }
    assert_eq!(
        listed_key(&store, &revoked_key).await.revoked_at,
        Some(revoked_time)
    );
    assert_revoked(&store, &active).await;
    assert_revoked(&store, &revoked).await;
    assert_eq!(
        store
            .validate_session_token(&expired.token_hash, &requirement())
            .await
            .unwrap_err()
            .code,
        ErrorCode::SessionExpired
    );
    let new_key = key(&store, &agent, "Explicit session ceiling after upgrade").await;
    let new_session = exchange(&store, &new_key, &agent).await;
    assert_valid(&store, &new_session).await;
    pool.close().await;

    let reopened_pool = connect_and_migrate(url).await.unwrap();
    let reopened = DatabaseStore::new(reopened_pool.clone());
    assert_valid(&reopened, &new_session).await;
    assert_revoked(&reopened, &active).await;
    assert_eq!(
        listed_key(&reopened, &new_key).await.session_policy,
        new_key.session_policy
    );
    assert_eq!(
        listed_key(&reopened, &revoked_key).await.revoked_at,
        Some(revoked_time)
    );
    reopened
        .revoke_client_key(new_key.workspace_id, new_key.id)
        .await
        .unwrap();
    assert_revoked(&reopened, &new_session).await;
    reopened_pool.close().await;
}
