#[path = "support/postgres.rs"]
mod postgres;

use std::collections::BTreeMap;
use time::OffsetDateTime;
use veilway_domain::*;
use veilway_persistence::{
    AdminAuthEvent, AdminMutationContext, DatabaseStore, connect_and_migrate,
};
use veilway_policy::{ExecutionContext, Intent};

fn timestamp(epoch: i64) -> OffsetDateTime {
    OffsetDateTime::from_unix_timestamp(epoch).unwrap()
}
fn intent() -> Intent {
    Intent {
        tool_name: "proxy.fixture".into(),
        input: serde_json::json!({"method":"GET", "path":"/ok"}),
    }
}
fn context() -> AdminMutationContext {
    AdminMutationContext {
        issuer: "https://identity.example".into(),
        subject: "fixture-admin".into(),
        session_id: Some(uuid::Uuid::new_v4().to_string()),
        request_id: uuid::Uuid::now_v7().to_string(),
        method: "POST".into(),
        route_template: "/api/v1/workspaces/{slug}/capabilities/{id}/revoke".into(),
    }
}
async fn clock_fixture(pool: &sqlx::AnyPool, epoch: i64) {
    sqlx::query("CREATE TABLE fixture_revocation_clock (epoch_seconds BIGINT NOT NULL)")
        .execute(pool)
        .await
        .unwrap();
    sqlx::query("INSERT INTO fixture_revocation_clock VALUES ($1)")
        .bind(epoch)
        .execute(pool)
        .await
        .unwrap();
    sqlx::query("DROP VIEW capability_quota_clock")
        .execute(pool)
        .await
        .unwrap();
    sqlx::query(
        "CREATE VIEW capability_quota_clock AS SELECT epoch_seconds FROM fixture_revocation_clock",
    )
    .execute(pool)
    .await
    .unwrap();
}
async fn set_time(pool: &sqlx::AnyPool, epoch: i64) {
    sqlx::query("UPDATE fixture_revocation_clock SET epoch_seconds = $1")
        .bind(epoch)
        .execute(pool)
        .await
        .unwrap();
}
async fn fixture(store: &DatabaseStore, epoch: i64, limit: Option<u32>) -> (Principal, Capability) {
    let workspace = Workspace {
        id: WorkspaceId::new(),
        slug: uuid::Uuid::new_v4().to_string(),
        display_name: "Revocation fixture".into(),
        created_at: timestamp(epoch),
    };
    store.create_workspace(&workspace).await.unwrap();
    let agent = Agent {
        id: AgentId::new(),
        workspace_id: workspace.id,
        name: "fixture-agent".into(),
        created_at: timestamp(epoch),
    };
    store.create_agent(&agent).await.unwrap();
    let principal = Principal {
        session_id: SessionId::new(),
        agent_id: agent.id,
        workspace_id: workspace.id,
        run_id: None,
        session_expires_at: timestamp(epoch + 600),
    };
    let cap = Capability {
        id: CapabilityId::new(),
        workspace_id: workspace.id,
        agent_id: None,
        tool_patterns: vec!["proxy.*".into()],
        resource_constraints: BTreeMap::from([("customer".into(), vec!["42".into()])]),
        rate_limit_per_minute: limit,
        approval_required: vec![],
        expires_at: timestamp(epoch + 600),
        created_at: timestamp(epoch),
        revoked_at: None,
    };
    store.create_capability(&cap).await.unwrap();
    (principal, cap)
}

macro_rules! paired_contract {
    ($sqlite:ident, $pg:ident, $contract:ident) => {
        #[tokio::test]
        async fn $sqlite() {
            let directory = tempfile::tempdir().unwrap();
            let url = format!(
                "sqlite://{}",
                directory.path().join("revocation.db").display()
            );
            $contract(&url).await;
        }
        #[tokio::test]
        // Obsolete PostgreSQL control-plane contract; see ADR-0023.
        #[cfg(any())]
        #[ignore = "obsolete: PostgreSQL control-plane storage was retired"]
        async fn $pg() {
            let pg = postgres::Postgres::start().await;
            $contract(&pg.url).await;
        }
    };
}

paired_contract!(
    sqlite_revocation_is_idempotent_preserves_the_grant_and_records_database_time,
    postgres_revocation_is_idempotent_preserves_the_grant_and_records_database_time,
    revocation_contract
);
async fn revocation_contract(url: &str) {
    let pool = connect_and_migrate(url).await.unwrap();
    // Deliberately beyond append_admin_auth_event's host-now + 30 ceiling.
    // The fixture clock stays fixed until explicitly advanced below.
    let epoch = OffsetDateTime::now_utc().unix_timestamp() + 3600;
    clock_fixture(&pool, epoch).await;
    let store = DatabaseStore::new(pool.clone());
    let (principal, mut expected) = fixture(&store, epoch, Some(2)).await;
    store
        .admit_execution(&principal, &intent(), ExecutionContext::Proxy)
        .await
        .unwrap();
    let first_actor = context();
    set_time(&pool, epoch + 7).await;
    let first = store
        .revoke_capability(principal.workspace_id, expected.id, &first_actor)
        .await
        .unwrap();
    assert!(first.newly_revoked);
    assert_eq!(first.revoked_at, timestamp(epoch + 7));
    expected.revoked_at = Some(first.revoked_at);
    let grants = store
        .list_capabilities(principal.workspace_id)
        .await
        .unwrap();
    assert_eq!(grants.len(), 1);
    assert_eq!(
        serde_json::to_value(&grants[0]).unwrap(),
        serde_json::to_value(&expected).unwrap()
    );
    let mut second_actor = first_actor.clone();
    second_actor.request_id = uuid::Uuid::now_v7().to_string();
    set_time(&pool, epoch + 12).await;
    let second = store
        .revoke_capability(principal.workspace_id, expected.id, &second_actor)
        .await
        .unwrap();
    assert!(!second.newly_revoked);
    assert_eq!(second.revoked_at, first.revoked_at);
    assert_eq!(
        store
            .admit_execution(&principal, &intent(), ExecutionContext::Proxy)
            .await
            .unwrap_err()
            .error
            .code,
        ErrorCode::CapabilityDenied
    );
    let events = store
        .list_capability_events(principal.workspace_id, expected.id, 200)
        .await
        .unwrap();
    assert_eq!(events.len(), 2);
    for (event, actor, action, time) in [
        (
            &events[0],
            &second_actor,
            "capability.revoke_noop",
            epoch + 12,
        ),
        (&events[1], &first_actor, "capability.revoked", epoch + 7),
    ] {
        assert_eq!(event.action, action);
        assert_eq!(event.outcome, "success");
        assert_eq!(event.issuer.as_deref(), Some(actor.issuer.as_str()));
        assert_eq!(event.subject.as_deref(), Some(actor.subject.as_str()));
        assert_eq!(event.session_id, actor.session_id);
        assert_eq!(event.request_id, actor.request_id);
        assert_eq!(event.method.as_deref(), Some("POST"));
        assert_eq!(event.route.as_deref(), Some(actor.route_template.as_str()));
        assert_eq!(event.workspace_id, Some(principal.workspace_id));
        assert_eq!(event.capability_id, Some(expected.id));
        assert_eq!(event.occurred_at, time);
    }
    assert_eq!(
        store
            .list_admin_auth_events(Some(&first_actor.issuer), Some(&first_actor.subject), 200)
            .await
            .unwrap(),
        events
    );
    assert!(
        store
            .list_capability_events(WorkspaceId::new(), expected.id, 200)
            .await
            .unwrap()
            .is_empty()
    );
    assert!(
        store
            .list_capability_events(principal.workspace_id, CapabilityId::new(), 200)
            .await
            .unwrap()
            .is_empty()
    );
    let reopened = DatabaseStore::new(connect_and_migrate(url).await.unwrap());
    assert_eq!(
        reopened
            .list_capabilities(principal.workspace_id)
            .await
            .unwrap()[0]
            .revoked_at,
        Some(first.revoked_at)
    );
    assert_eq!(
        reopened
            .list_capability_events(principal.workspace_id, expected.id, 200)
            .await
            .unwrap(),
        events
    );
    assert_eq!(
        reopened
            .admit_execution(&principal, &intent(), ExecutionContext::Proxy)
            .await
            .unwrap_err()
            .error
            .code,
        ErrorCode::CapabilityDenied
    );
}

paired_contract!(
    sqlite_audit_insert_and_commit_failures_roll_back_revocation_and_preserve_budget,
    postgres_audit_insert_and_commit_failures_roll_back_revocation_and_preserve_budget,
    audit_failure_contract
);
async fn audit_fault(pool: &sqlx::AnyPool, sqlite: bool, mode: &str) {
    let statement = match (sqlite, mode) {
        (true, "insert") => {
            "CREATE TRIGGER fixture_audit_fault BEFORE INSERT ON admin_auth_events BEGIN SELECT RAISE(ABORT, 'fixture failure'); END;"
        }
        (true, "commit") => {
            "CREATE TRIGGER fixture_audit_fault AFTER INSERT ON admin_auth_events BEGIN INSERT INTO fixture_commit_fault VALUES (1); END;"
        }
        (false, "insert") => {
            "CREATE TRIGGER fixture_audit_fault BEFORE INSERT ON admin_auth_events FOR EACH ROW EXECUTE FUNCTION fixture_reject_insert();"
        }
        (false, "commit") => {
            "CREATE TRIGGER fixture_audit_fault AFTER INSERT ON admin_auth_events FOR EACH ROW EXECUTE FUNCTION fixture_reject_commit();"
        }
        _ => unreachable!(),
    };
    sqlx::raw_sql(statement).execute(pool).await.unwrap();
}
async fn remove_audit_fault(pool: &sqlx::AnyPool, sqlite: bool) {
    sqlx::query(if sqlite {
        "DROP TRIGGER fixture_audit_fault"
    } else {
        "DROP TRIGGER fixture_audit_fault ON admin_auth_events"
    })
    .execute(pool)
    .await
    .unwrap();
}
async fn audit_failure_contract(url: &str) {
    let pool = connect_and_migrate(url).await.unwrap();
    let sqlite = url.starts_with("sqlite:");
    let epoch = (OffsetDateTime::now_utc().unix_timestamp() + 3600) / 60 * 60 + 10;
    clock_fixture(&pool, epoch).await;
    let store = DatabaseStore::new(pool.clone());
    sqlx::query("CREATE TABLE fixture_parent (id BIGINT PRIMARY KEY)")
        .execute(&pool)
        .await
        .unwrap();
    sqlx::query("CREATE TABLE fixture_commit_fault (parent_id BIGINT REFERENCES fixture_parent(id) DEFERRABLE INITIALLY DEFERRED)").execute(&pool).await.unwrap();
    if !sqlite {
        sqlx::raw_sql("CREATE FUNCTION fixture_reject_insert() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'fixture failure'; END $$; CREATE FUNCTION fixture_reject_commit() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN INSERT INTO fixture_commit_fault VALUES (1); RETURN NULL; END $$;")
            .execute(&pool).await.unwrap();
    }
    for mode in ["insert", "commit"] {
        set_time(&pool, epoch).await;
        let (principal, cap) = fixture(&store, epoch, Some(2)).await;
        store
            .admit_execution(&principal, &intent(), ExecutionContext::Proxy)
            .await
            .unwrap();
        audit_fault(&pool, sqlite, mode).await;
        set_time(&pool, epoch + 20).await;
        assert_eq!(
            store
                .revoke_capability(principal.workspace_id, cap.id, &context())
                .await
                .unwrap_err()
                .code,
            ErrorCode::Internal
        );
        assert_eq!(
            store
                .list_capabilities(principal.workspace_id)
                .await
                .unwrap()[0]
                .revoked_at,
            None
        );
        assert!(
            store
                .list_capability_events(principal.workspace_id, cap.id, 200)
                .await
                .unwrap()
                .is_empty()
        );
        remove_audit_fault(&pool, sqlite).await;
        // The failed observation did not commit, and revocation neither
        // consumed nor reset the one remaining execution in this minute.
        set_time(&pool, epoch + 19).await;
        store
            .admit_execution(&principal, &intent(), ExecutionContext::Proxy)
            .await
            .unwrap();
        assert_eq!(
            store
                .admit_execution(&principal, &intent(), ExecutionContext::Proxy)
                .await
                .unwrap_err()
                .error
                .code,
            ErrorCode::RateLimited
        );
        let first = store
            .revoke_capability(principal.workspace_id, cap.id, &context())
            .await
            .unwrap();
        assert!(
            first.newly_revoked,
            "exhausted grants remain administratively revocable"
        );
        audit_fault(&pool, sqlite, mode).await;
        set_time(&pool, epoch + 25).await;
        assert_eq!(
            store
                .revoke_capability(principal.workspace_id, cap.id, &context())
                .await
                .unwrap_err()
                .code,
            ErrorCode::Internal
        );
        let events = store
            .list_capability_events(principal.workspace_id, cap.id, 200)
            .await
            .unwrap();
        assert_eq!(events.len(), 1);
        assert_eq!(events[0].action, "capability.revoked");
        assert_eq!(
            store
                .list_capabilities(principal.workspace_id)
                .await
                .unwrap()[0]
                .revoked_at,
            Some(first.revoked_at)
        );
        remove_audit_fault(&pool, sqlite).await;
        set_time(&pool, epoch + 24).await;
        let repeated = store
            .revoke_capability(principal.workspace_id, cap.id, &context())
            .await
            .unwrap();
        assert!(!repeated.newly_revoked);
        assert_eq!(repeated.revoked_at, first.revoked_at);
        let events = store
            .list_capability_events(principal.workspace_id, cap.id, 200)
            .await
            .unwrap();
        assert_eq!(events.len(), 2);
        assert_eq!(events[0].action, "capability.revoke_noop");
        assert_eq!(events[0].occurred_at, epoch + 24);
    }
}

paired_contract!(
    sqlite_revocation_is_target_scoped_and_invalid_persisted_state_fails_closed,
    postgres_revocation_is_target_scoped_and_invalid_persisted_state_fails_closed,
    scope_and_state_contract
);
async fn scope_and_state_contract(url: &str) {
    let pool = connect_and_migrate(url).await.unwrap();
    let epoch = OffsetDateTime::now_utc().unix_timestamp() + 3600;
    clock_fixture(&pool, epoch).await;
    let store = DatabaseStore::new(pool.clone());
    let (principal, cap) = fixture(&store, epoch, Some(2)).await;
    let (other, _) = fixture(&store, epoch, Some(1)).await;
    for (workspace, target) in [
        (other.workspace_id, cap.id),
        (principal.workspace_id, CapabilityId::new()),
        (WorkspaceId::new(), cap.id),
    ] {
        assert_eq!(
            store
                .revoke_capability(workspace, target, &context())
                .await
                .unwrap_err()
                .code,
            ErrorCode::ResourceNotFound
        );
        assert!(
            store
                .list_capability_events(workspace, target, 200)
                .await
                .unwrap()
                .is_empty()
        );
    }
    assert_eq!(
        store
            .list_capabilities(principal.workspace_id)
            .await
            .unwrap()[0]
            .revoked_at,
        None
    );
    store
        .admit_execution(&principal, &intent(), ExecutionContext::Proxy)
        .await
        .unwrap();
    let mut preset = cap.clone();
    preset.id = CapabilityId::new();
    preset.revoked_at = Some(timestamp(epoch));
    assert_eq!(
        store.create_capability(&preset).await.unwrap_err().code,
        ErrorCode::ValidationFailed
    );
    assert_eq!(
        store
            .list_capabilities(principal.workspace_id)
            .await
            .unwrap()
            .len(),
        1
    );
    let mut independent = cap.clone();
    independent.id = CapabilityId::new();
    independent.created_at += time::Duration::seconds(1);
    independent.rate_limit_per_minute = Some(1);
    store.create_capability(&independent).await.unwrap();
    store
        .revoke_capability(principal.workspace_id, cap.id, &context())
        .await
        .unwrap();
    assert_eq!(
        store
            .admit_execution(&principal, &intent(), ExecutionContext::Proxy)
            .await
            .unwrap()
            .capability_id,
        Some(independent.id)
    );
    assert_eq!(
        store
            .admit_execution(&principal, &intent(), ExecutionContext::Proxy)
            .await
            .unwrap_err()
            .error
            .code,
        ErrorCode::RateLimited
    );
    for limit in [0, 201] {
        assert_eq!(
            store
                .list_capability_events(principal.workspace_id, cap.id, limit)
                .await
                .unwrap_err()
                .code,
            ErrorCode::ValidationFailed
        );
    }
    let (broken_principal, broken) = fixture(&store, epoch, None).await;
    sqlx::query("UPDATE capabilities SET revoked_at = 'not-a-timestamp' WHERE id = $1")
        .bind(broken.id.to_string())
        .execute(&pool)
        .await
        .unwrap();
    assert_eq!(
        store
            .list_capabilities(broken_principal.workspace_id)
            .await
            .unwrap_err()
            .code,
        ErrorCode::CapabilityDenied
    );
    assert_eq!(
        store
            .admit_execution(&broken_principal, &intent(), ExecutionContext::Proxy)
            .await
            .unwrap_err()
            .error
            .code,
        ErrorCode::CapabilityDenied
    );
    assert_eq!(
        store
            .revoke_capability(broken_principal.workspace_id, broken.id, &context())
            .await
            .unwrap_err()
            .code,
        ErrorCode::Internal
    );
    assert!(
        store
            .list_capability_events(broken_principal.workspace_id, broken.id, 200)
            .await
            .unwrap()
            .is_empty()
    );
    // Any valid revocation timestamp excludes a grant, even if an imported
    // historical value is later than the current database time.
    let future = timestamp(epoch + 86400);
    sqlx::query("UPDATE capabilities SET revoked_at = $1 WHERE id = $2")
        .bind(
            future
                .format(&time::format_description::well_known::Rfc3339)
                .unwrap(),
        )
        .bind(broken.id.to_string())
        .execute(&pool)
        .await
        .unwrap();
    assert_eq!(
        store
            .admit_execution(&broken_principal, &intent(), ExecutionContext::Proxy)
            .await
            .unwrap_err()
            .error
            .code,
        ErrorCode::CapabilityDenied
    );
    let repeated = store
        .revoke_capability(broken_principal.workspace_id, broken.id, &context())
        .await
        .unwrap();
    assert!(!repeated.newly_revoked);
    assert_eq!(repeated.revoked_at, future);
    let events = store
        .list_capability_events(broken_principal.workspace_id, broken.id, 200)
        .await
        .unwrap();
    assert_eq!(events.len(), 1);
    assert_eq!(events[0].action, "capability.revoke_noop");
    assert_eq!(events[0].occurred_at, epoch);
}

paired_contract!(
    sqlite_revocation_and_admission_share_committed_workspace_time,
    postgres_revocation_and_admission_share_committed_workspace_time,
    shared_clock_contract
);
async fn shared_clock_contract(url: &str) {
    let pool = connect_and_migrate(url).await.unwrap();
    let epoch = (OffsetDateTime::now_utc().unix_timestamp() + 3600) / 60 * 60 + 10;
    clock_fixture(&pool, epoch).await;
    let store = DatabaseStore::new(pool.clone());
    let (principal, cap) = fixture(&store, epoch, None).await;
    set_time(&pool, epoch + 20).await;
    store
        .admit_execution(&principal, &intent(), ExecutionContext::Proxy)
        .await
        .unwrap();
    set_time(&pool, epoch + 19).await;
    assert_eq!(
        store
            .revoke_capability(principal.workspace_id, cap.id, &context())
            .await
            .unwrap_err()
            .code,
        ErrorCode::UpstreamUnavailable
    );
    assert_eq!(
        store
            .list_capabilities(principal.workspace_id)
            .await
            .unwrap()[0]
            .revoked_at,
        None
    );
    assert!(
        store
            .list_capability_events(principal.workspace_id, cap.id, 200)
            .await
            .unwrap()
            .is_empty()
    );
    set_time(&pool, epoch + 21).await;
    store
        .revoke_capability(principal.workspace_id, cap.id, &context())
        .await
        .unwrap();
    let mut another = cap.clone();
    another.id = CapabilityId::new();
    store.create_capability(&another).await.unwrap();
    set_time(&pool, epoch + 20).await;
    assert_eq!(
        store
            .revoke_capability(principal.workspace_id, another.id, &context())
            .await
            .unwrap_err()
            .code,
        ErrorCode::UpstreamUnavailable
    );
    assert_eq!(
        store
            .admit_execution(&principal, &intent(), ExecutionContext::Proxy)
            .await
            .unwrap_err()
            .error
            .code,
        ErrorCode::UpstreamUnavailable
    );
    set_time(&pool, epoch + 22).await;
    assert_eq!(
        store
            .revoke_capability(principal.workspace_id, CapabilityId::new(), &context())
            .await
            .unwrap_err()
            .code,
        ErrorCode::ResourceNotFound
    );
    set_time(&pool, epoch + 21).await;
    assert_eq!(
        store
            .revoke_capability(principal.workspace_id, another.id, &context())
            .await
            .unwrap_err()
            .code,
        ErrorCode::UpstreamUnavailable
    );
    set_time(&pool, epoch + 23).await;
    let first = store
        .revoke_capability(principal.workspace_id, another.id, &context())
        .await
        .unwrap();
    assert_eq!(first.revoked_at, timestamp(epoch + 23));
    set_time(&pool, epoch + 22).await;
    assert_eq!(
        store
            .revoke_capability(principal.workspace_id, another.id, &context())
            .await
            .unwrap_err()
            .code,
        ErrorCode::UpstreamUnavailable
    );
    let events = store
        .list_capability_events(principal.workspace_id, another.id, 200)
        .await
        .unwrap();
    assert_eq!(events.len(), 1);
    assert_eq!(events[0].occurred_at, epoch + 23);
    let (independent, independent_cap) = fixture(&store, epoch, None).await;
    assert_eq!(
        store
            .revoke_capability(independent.workspace_id, independent_cap.id, &context())
            .await
            .unwrap()
            .revoked_at,
        timestamp(epoch + 22)
    );
    let (unobserved, unobserved_cap) = fixture(&store, epoch, None).await;
    sqlx::query("DROP VIEW capability_quota_clock")
        .execute(&pool)
        .await
        .unwrap();
    assert_eq!(
        store
            .revoke_capability(unobserved.workspace_id, unobserved_cap.id, &context())
            .await
            .unwrap_err()
            .code,
        ErrorCode::Internal
    );
    assert_eq!(
        store
            .list_capabilities(unobserved.workspace_id)
            .await
            .unwrap()[0]
            .revoked_at,
        None
    );
    assert!(
        store
            .list_capability_events(unobserved.workspace_id, unobserved_cap.id, 200)
            .await
            .unwrap()
            .is_empty()
    );
    sqlx::query(
        "CREATE VIEW capability_quota_clock AS SELECT epoch_seconds FROM fixture_revocation_clock",
    )
    .execute(&pool)
    .await
    .unwrap();
    set_time(&pool, epoch + 21).await;
    assert_eq!(
        store
            .revoke_capability(unobserved.workspace_id, unobserved_cap.id, &context())
            .await
            .unwrap()
            .revoked_at,
        timestamp(epoch + 21)
    );
}

paired_contract!(
    sqlite_independent_pools_revoke_once_without_resetting_existing_quota,
    postgres_independent_pools_revoke_once_without_resetting_existing_quota,
    concurrent_revocation_contract
);
async fn concurrent_revocation_contract(url: &str) {
    let pool = connect_and_migrate(url).await.unwrap();
    let epoch = (OffsetDateTime::now_utc().unix_timestamp() + 3600) / 60 * 60 + 10;
    clock_fixture(&pool, epoch).await;
    let first_store = DatabaseStore::new(pool.clone());
    let second_store = DatabaseStore::new(connect_and_migrate(url).await.unwrap());
    let (principal, cap) = fixture(&first_store, epoch, Some(2)).await;
    first_store
        .admit_execution(&principal, &intent(), ExecutionContext::Proxy)
        .await
        .unwrap();
    let first_actor = context();
    let second_actor = context();
    let (a, b) = tokio::join!(
        first_store.revoke_capability(principal.workspace_id, cap.id, &first_actor),
        second_store.revoke_capability(principal.workspace_id, cap.id, &second_actor),
    );
    let a = a.unwrap();
    let b = b.unwrap();
    assert_ne!(a.newly_revoked, b.newly_revoked);
    assert_eq!(a.revoked_at, b.revoked_at);
    assert_eq!(a.revoked_at, timestamp(epoch));
    let events = first_store
        .list_capability_events(principal.workspace_id, cap.id, 200)
        .await
        .unwrap();
    assert_eq!(events.len(), 2);
    assert_eq!(
        events
            .iter()
            .filter(|event| event.action == "capability.revoked")
            .count(),
        1
    );
    assert_eq!(
        events
            .iter()
            .filter(|event| event.action == "capability.revoke_noop")
            .count(),
        1
    );
    for actor in [&first_actor, &second_actor] {
        assert!(
            events
                .iter()
                .any(|event| event.request_id == actor.request_id)
        );
    }
    assert_eq!(
        second_store
            .admit_execution(&principal, &intent(), ExecutionContext::Proxy)
            .await
            .unwrap_err()
            .error
            .code,
        ErrorCode::CapabilityDenied
    );
    // Fault fixture only: remove the revocation flag so the preserved grant's
    // existing budget becomes observable. This is not a product restore API,
    // and never reads or modifies the private quota counters.
    sqlx::query("UPDATE capabilities SET revoked_at = NULL WHERE id = $1")
        .bind(cap.id.to_string())
        .execute(&pool)
        .await
        .unwrap();
    second_store
        .admit_execution(&principal, &intent(), ExecutionContext::Proxy)
        .await
        .unwrap();
    assert_eq!(
        second_store
            .admit_execution(&principal, &intent(), ExecutionContext::Proxy)
            .await
            .unwrap_err()
            .error
            .code,
        ErrorCode::RateLimited
    );
}

paired_contract!(
    sqlite_workspace_wait_samples_database_time_and_cancellation_leaves_no_revocation,
    postgres_workspace_wait_samples_database_time_and_cancellation_leaves_no_revocation,
    workspace_wait_contract
);
async fn workspace_wait_contract(url: &str) {
    let pool = connect_and_migrate(url).await.unwrap();
    let epoch = (OffsetDateTime::now_utc().unix_timestamp() + 3600) / 60 * 60 + 10;
    clock_fixture(&pool, epoch).await;
    let store = DatabaseStore::new(pool.clone());
    let other = DatabaseStore::new(connect_and_migrate(url).await.unwrap());
    for cancel in [false, true] {
        set_time(&pool, epoch).await;
        let (principal, cap) = fixture(&store, epoch, Some(1)).await;
        let mut guard = pool.begin().await.unwrap();
        sqlx::query("UPDATE workspaces SET display_name = display_name WHERE id = $1")
            .bind(principal.workspace_id.to_string())
            .execute(&mut *guard)
            .await
            .unwrap();
        let contender_store = other.clone();
        let contender = tokio::spawn(async move {
            contender_store
                .revoke_capability(cap.workspace_id, cap.id, &context())
                .await
        });
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
        assert!(!contender.is_finished());
        if cancel {
            contender.abort();
            assert!(contender.await.unwrap_err().is_cancelled());
            guard.commit().await.unwrap();
            assert_eq!(
                store
                    .list_capabilities(principal.workspace_id)
                    .await
                    .unwrap()[0]
                    .revoked_at,
                None
            );
            assert!(
                store
                    .list_capability_events(principal.workspace_id, cap.id, 200)
                    .await
                    .unwrap()
                    .is_empty()
            );
            store
                .admit_execution(&principal, &intent(), ExecutionContext::Proxy)
                .await
                .unwrap();
            assert_eq!(
                store
                    .admit_execution(&principal, &intent(), ExecutionContext::Proxy)
                    .await
                    .unwrap_err()
                    .error
                    .code,
                ErrorCode::RateLimited
            );
        } else {
            sqlx::query("UPDATE fixture_revocation_clock SET epoch_seconds = $1")
                .bind(epoch + 20)
                .execute(&mut *guard)
                .await
                .unwrap();
            guard.commit().await.unwrap();
            assert_eq!(
                contender.await.unwrap().unwrap().revoked_at,
                timestamp(epoch + 20)
            );
            let events = store
                .list_capability_events(principal.workspace_id, cap.id, 200)
                .await
                .unwrap();
            assert_eq!(events.len(), 1);
            assert_eq!(events[0].occurred_at, epoch + 20);
            assert_eq!(
                store
                    .admit_execution(&principal, &intent(), ExecutionContext::Proxy)
                    .await
                    .unwrap_err()
                    .error
                    .code,
                ErrorCode::CapabilityDenied
            );
        }
    }
}

// Obsolete PostgreSQL-only fixture helper (ADR-0023).
#[cfg(any())]
async fn wait_for_postgres_lock(pool: &sqlx::AnyPool, fragment: &str) {
    for _ in 0..100 {
        let count: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM pg_stat_activity WHERE datname = current_database() AND wait_event_type = 'Lock' AND query LIKE $1")
            .bind(format!("%{fragment}%")).fetch_one(pool).await.unwrap();
        if count > 0 {
            return;
        }
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    }
    panic!("contender did not reach the held PostgreSQL lock");
}

#[tokio::test]
// Obsolete PostgreSQL control-plane contract; see ADR-0023.
#[cfg(any())]
#[ignore = "obsolete: PostgreSQL control-plane storage was retired"]
async fn postgres_capability_lock_orders_revocation_and_admission_and_rechecks_time() {
    let pg = postgres::Postgres::start().await;
    let pool = connect_and_migrate(&pg.url).await.unwrap();
    let epoch = (OffsetDateTime::now_utc().unix_timestamp() + 3600) / 60 * 60 + 10;
    clock_fixture(&pool, epoch).await;
    let store = DatabaseStore::new(pool.clone());
    let other = DatabaseStore::new(connect_and_migrate(&pg.url).await.unwrap());
    for mode in ["revoke-first", "admit-first", "cancel-cap"] {
        set_time(&pool, epoch).await;
        let (principal, cap) = fixture(&store, epoch, Some(1)).await;
        let mut guard = pool.begin().await.unwrap();
        sqlx::query("UPDATE capabilities SET id = id WHERE id = $1")
            .bind(cap.id.to_string())
            .execute(&mut *guard)
            .await
            .unwrap();
        if mode == "admit-first" {
            let admission_store = other.clone();
            let subject = principal.clone();
            let admission = tokio::spawn(async move {
                admission_store
                    .admit_execution(&subject, &intent(), ExecutionContext::Proxy)
                    .await
            });
            wait_for_postgres_lock(&pool, "UPDATE capabilities").await;
            let revoke_store = other.clone();
            let revoke = tokio::spawn(async move {
                revoke_store
                    .revoke_capability(cap.workspace_id, cap.id, &context())
                    .await
            });
            wait_for_postgres_lock(&pool, "UPDATE workspaces").await;
            sqlx::query("UPDATE fixture_revocation_clock SET epoch_seconds = $1")
                .bind(epoch + 20)
                .execute(&mut *guard)
                .await
                .unwrap();
            guard.commit().await.unwrap();
            let decision = admission.await.unwrap().unwrap();
            assert_eq!(decision.capability_id, Some(cap.id));
            assert_eq!(decision.decided_at, timestamp(epoch + 20));
            assert_eq!(
                revoke.await.unwrap().unwrap().revoked_at,
                timestamp(epoch + 20)
            );
        } else {
            let revoke_store = other.clone();
            let revoke = tokio::spawn(async move {
                revoke_store
                    .revoke_capability(cap.workspace_id, cap.id, &context())
                    .await
            });
            wait_for_postgres_lock(&pool, "UPDATE capabilities").await;
            if mode == "cancel-cap" {
                revoke.abort();
                assert!(revoke.await.unwrap_err().is_cancelled());
                guard.commit().await.unwrap();
                assert_eq!(
                    store
                        .list_capabilities(principal.workspace_id)
                        .await
                        .unwrap()[0]
                        .revoked_at,
                    None
                );
                assert!(
                    store
                        .list_capability_events(principal.workspace_id, cap.id, 200)
                        .await
                        .unwrap()
                        .is_empty()
                );
                store
                    .admit_execution(&principal, &intent(), ExecutionContext::Proxy)
                    .await
                    .unwrap();
                assert_eq!(
                    store
                        .admit_execution(&principal, &intent(), ExecutionContext::Proxy)
                        .await
                        .unwrap_err()
                        .error
                        .code,
                    ErrorCode::RateLimited
                );
                continue;
            }
            let admission_store = other.clone();
            let subject = principal.clone();
            let admission = tokio::spawn(async move {
                admission_store
                    .admit_execution(&subject, &intent(), ExecutionContext::Proxy)
                    .await
            });
            wait_for_postgres_lock(&pool, "UPDATE workspaces").await;
            sqlx::query("UPDATE fixture_revocation_clock SET epoch_seconds = $1")
                .bind(epoch + 20)
                .execute(&mut *guard)
                .await
                .unwrap();
            guard.commit().await.unwrap();
            assert_eq!(
                revoke.await.unwrap().unwrap().revoked_at,
                timestamp(epoch + 20)
            );
            assert_eq!(
                admission.await.unwrap().unwrap_err().error.code,
                ErrorCode::CapabilityDenied
            );
        }
        assert_eq!(
            store
                .admit_execution(&principal, &intent(), ExecutionContext::Proxy)
                .await
                .unwrap_err()
                .error
                .code,
            ErrorCode::CapabilityDenied
        );
        let events = store
            .list_capability_events(principal.workspace_id, cap.id, 200)
            .await
            .unwrap();
        assert_eq!(events.len(), 1);
        assert_eq!(events[0].occurred_at, epoch + 20);
    }
}

#[tokio::test]
// Obsolete PostgreSQL control-plane contract; see ADR-0023.
#[cfg(any())]
#[ignore = "obsolete: PostgreSQL control-plane storage was retired"]
async fn postgres_cancellation_while_audit_insert_waits_rolls_back_staged_revocation() {
    let pg = postgres::Postgres::start().await;
    let pool = connect_and_migrate(&pg.url).await.unwrap();
    let epoch = (OffsetDateTime::now_utc().unix_timestamp() + 3600) / 60 * 60 + 10;
    clock_fixture(&pool, epoch).await;
    let store = DatabaseStore::new(pool.clone());
    let other = DatabaseStore::new(connect_and_migrate(&pg.url).await.unwrap());
    let (principal, cap) = fixture(&store, epoch, Some(2)).await;
    store
        .admit_execution(&principal, &intent(), ExecutionContext::Proxy)
        .await
        .unwrap();
    sqlx::raw_sql("CREATE TABLE fixture_audit_gate (id BIGINT PRIMARY KEY); INSERT INTO fixture_audit_gate VALUES (1); CREATE FUNCTION fixture_wait_for_audit_gate() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN PERFORM id FROM fixture_audit_gate WHERE id = 1 FOR UPDATE; RETURN NEW; END $$; CREATE TRIGGER fixture_wait BEFORE INSERT ON admin_auth_events FOR EACH ROW EXECUTE FUNCTION fixture_wait_for_audit_gate();")
        .execute(&pool).await.unwrap();
    let mut gate = pool.begin().await.unwrap();
    sqlx::query("UPDATE fixture_audit_gate SET id = id WHERE id = 1")
        .execute(&mut *gate)
        .await
        .unwrap();
    set_time(&pool, epoch + 20).await;
    let revoke = tokio::spawn(async move {
        other
            .revoke_capability(cap.workspace_id, cap.id, &context())
            .await
    });
    wait_for_postgres_lock(&pool, "INSERT INTO admin_auth_events").await;
    revoke.abort();
    assert!(revoke.await.unwrap_err().is_cancelled());
    gate.commit().await.unwrap();
    sqlx::query("DROP TRIGGER fixture_wait ON admin_auth_events")
        .execute(&pool)
        .await
        .unwrap();
    assert_eq!(
        store
            .list_capabilities(principal.workspace_id)
            .await
            .unwrap()[0]
            .revoked_at,
        None
    );
    assert!(
        store
            .list_capability_events(principal.workspace_id, cap.id, 200)
            .await
            .unwrap()
            .is_empty()
    );
    set_time(&pool, epoch + 19).await;
    store
        .admit_execution(&principal, &intent(), ExecutionContext::Proxy)
        .await
        .unwrap();
    assert_eq!(
        store
            .admit_execution(&principal, &intent(), ExecutionContext::Proxy)
            .await
            .unwrap_err()
            .error
            .code,
        ErrorCode::RateLimited
    );
}

paired_contract!(
    sqlite_real_pre_revocation_upgrade_preserves_grants_audit_and_remaining_budget,
    postgres_real_pre_revocation_upgrade_preserves_grants_audit_and_remaining_budget,
    legacy_upgrade_contract
);
async fn legacy_upgrade_contract(url: &str) {
    let sqlite = url.starts_with("sqlite:");
    let directory = tempfile::tempdir().unwrap();
    let migration_directory = if sqlite {
        "migrations"
    } else {
        "migrations-postgres"
    };
    let revocation_version = if sqlite { 18 } else { 8 };
    for entry in std::fs::read_dir(
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join(migration_directory),
    )
    .unwrap()
    {
        let entry = entry.unwrap();
        let name = entry.file_name();
        let version: i64 = name
            .to_str()
            .unwrap()
            .split('_')
            .next()
            .unwrap()
            .parse()
            .unwrap();
        if version < revocation_version {
            std::fs::copy(entry.path(), directory.path().join(name)).unwrap();
        }
    }
    sqlx::any::install_default_drivers();
    let old_url = if sqlite {
        format!("{url}?mode=rwc")
    } else {
        url.to_owned()
    };
    let old_pool = sqlx::any::AnyPoolOptions::new()
        .max_connections(1)
        .connect(&old_url)
        .await
        .unwrap();
    sqlx::migrate::Migrator::new(directory.path())
        .await
        .unwrap()
        .run(&old_pool)
        .await
        .unwrap();
    let epoch = (OffsetDateTime::now_utc().unix_timestamp() + 3600) / 60 * 60 + 10;
    clock_fixture(&old_pool, epoch).await;
    let old_store = DatabaseStore::new(old_pool.clone());
    let workspace = Workspace {
        id: WorkspaceId::new(),
        slug: "legacy-revocation".into(),
        display_name: "Legacy revocation".into(),
        created_at: timestamp(epoch),
    };
    old_store.create_workspace(&workspace).await.unwrap();
    let agent = Agent {
        id: AgentId::new(),
        workspace_id: workspace.id,
        name: "legacy-agent".into(),
        created_at: timestamp(epoch),
    };
    old_store.create_agent(&agent).await.unwrap();
    let mut expected_cap = Capability {
        id: CapabilityId::new(),
        workspace_id: workspace.id,
        agent_id: Some(agent.id),
        tool_patterns: vec!["proxy.*".into()],
        resource_constraints: BTreeMap::from([("customer".into(), vec!["42".into()])]),
        rate_limit_per_minute: Some(2),
        approval_required: vec![],
        expires_at: timestamp(epoch + 600),
        created_at: timestamp(epoch),
        revoked_at: None,
    };
    // Seed the actual old schema: current capability creation/admission already
    // require revoked_at and must not be called before applying the new migration.
    sqlx::query("INSERT INTO capabilities (id, workspace_id, agent_id, tool_patterns, resource_constraints, rate_limit_per_minute, approval_required, expires_at, created_at) VALUES ($1, $2, $3, $4, $5, 2, '[]', $6, $7)")
        .bind(expected_cap.id.to_string()).bind(workspace.id.to_string()).bind(agent.id.to_string())
        .bind(serde_json::to_string(&expected_cap.tool_patterns).unwrap())
        .bind(serde_json::to_string(&expected_cap.resource_constraints).unwrap())
        .bind(expected_cap.expires_at.format(&time::format_description::well_known::Rfc3339).unwrap())
        .bind(expected_cap.created_at.format(&time::format_description::well_known::Rfc3339).unwrap())
        .execute(&old_pool).await.unwrap();
    // Historical usage is fixture input. Remaining budget is asserted only via
    // public admission after migration, without reading a private usage counter.
    sqlx::query("INSERT INTO capability_quota_state (capability_id, window_start_epoch, used) VALUES ($1, $2, 1)")
        .bind(expected_cap.id.to_string()).bind(epoch / 60 * 60).execute(&old_pool).await.unwrap();
    sqlx::query("UPDATE workspaces SET quota_observed_epoch = $1 WHERE id = $2")
        .bind(epoch)
        .bind(workspace.id.to_string())
        .execute(&old_pool)
        .await
        .unwrap();
    let old_event = AdminAuthEvent {
        id: uuid::Uuid::now_v7().to_string(),
        issuer: Some("https://legacy.identity.example".into()),
        subject: Some("legacy-admin".into()),
        session_id: Some(uuid::Uuid::new_v4().to_string()),
        action: "management.completed".into(),
        outcome: "success".into(),
        method: Some("POST".into()),
        route: Some("/api/v1/workspaces/{slug}/capabilities".into()),
        request_id: uuid::Uuid::now_v7().to_string(),
        occurred_at: epoch - 3600,
        workspace_id: None,
        capability_id: None,
    };
    sqlx::query("INSERT INTO admin_auth_events (id, issuer, subject, session_id, action, outcome, method, route, request_id, occurred_at) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)")
        .bind(&old_event.id).bind(&old_event.issuer).bind(&old_event.subject).bind(&old_event.session_id)
        .bind(&old_event.action).bind(&old_event.outcome).bind(&old_event.method).bind(&old_event.route)
        .bind(&old_event.request_id).bind(old_event.occurred_at).execute(&old_pool).await.unwrap();
    old_pool.close().await;

    let pool = connect_and_migrate(url).await.unwrap();
    let store = DatabaseStore::new(pool.clone());
    let grants = store.list_capabilities(workspace.id).await.unwrap();
    assert_eq!(grants.len(), 1);
    assert_eq!(
        serde_json::to_value(&grants[0]).unwrap(),
        serde_json::to_value(&expected_cap).unwrap()
    );
    assert_eq!(
        store.list_admin_auth_events(None, None, 200).await.unwrap(),
        vec![old_event.clone()]
    );
    let principal = Principal {
        session_id: SessionId::new(),
        agent_id: agent.id,
        workspace_id: workspace.id,
        run_id: None,
        session_expires_at: timestamp(epoch + 600),
    };
    // The clock view was already present before migration and stays in this
    // same minute. Exactly one of the original two admissions remains.
    store
        .admit_execution(&principal, &intent(), ExecutionContext::Proxy)
        .await
        .unwrap();
    assert_eq!(
        store
            .admit_execution(&principal, &intent(), ExecutionContext::Proxy)
            .await
            .unwrap_err()
            .error
            .code,
        ErrorCode::RateLimited
    );
    let revoked = store
        .revoke_capability(workspace.id, expected_cap.id, &context())
        .await
        .unwrap();
    assert!(revoked.newly_revoked);
    assert_eq!(revoked.revoked_at, timestamp(epoch));
    expected_cap.revoked_at = Some(revoked.revoked_at);
    let events = store
        .list_capability_events(workspace.id, expected_cap.id, 200)
        .await
        .unwrap();
    assert_eq!(events.len(), 1);
    assert_eq!(events[0].action, "capability.revoked");
    pool.close().await;

    let reopened = DatabaseStore::new(connect_and_migrate(url).await.unwrap());
    assert_eq!(
        serde_json::to_value(&reopened.list_capabilities(workspace.id).await.unwrap()[0]).unwrap(),
        serde_json::to_value(&expected_cap).unwrap()
    );
    assert_eq!(
        reopened
            .list_capability_events(workspace.id, expected_cap.id, 200)
            .await
            .unwrap(),
        events
    );
    assert_eq!(
        reopened
            .list_admin_auth_events(
                old_event.issuer.as_deref(),
                old_event.subject.as_deref(),
                200
            )
            .await
            .unwrap(),
        vec![old_event]
    );
    assert_eq!(
        reopened
            .admit_execution(&principal, &intent(), ExecutionContext::Proxy)
            .await
            .unwrap_err()
            .error
            .code,
        ErrorCode::CapabilityDenied
    );
}
