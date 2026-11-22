#[path = "support/postgres.rs"]
mod postgres;

use std::collections::BTreeMap;
use time::OffsetDateTime;
use veilway_domain::*;
use veilway_persistence::{DatabaseStore, connect_and_migrate};
use veilway_policy::{ExecutionContext, Intent};

const NOW: i64 = 1_800_000_010;
fn timestamp(epoch: i64) -> OffsetDateTime {
    OffsetDateTime::from_unix_timestamp(epoch).unwrap()
}
fn intent() -> Intent {
    Intent {
        tool_name: "proxy.fixture".into(),
        input: serde_json::json!({"path":"/ok", "method":"GET"}),
    }
}
async fn fixture(store: &DatabaseStore, limit: Option<u32>) -> (Principal, Capability) {
    let workspace = Workspace {
        id: WorkspaceId::new(),
        slug: uuid::Uuid::new_v4().to_string(),
        display_name: "Quota fixture".into(),
        created_at: timestamp(NOW),
    };
    store.create_workspace(&workspace).await.unwrap();
    let agent = Agent {
        id: AgentId::new(),
        workspace_id: workspace.id,
        name: "quota-agent".into(),
        created_at: timestamp(NOW),
    };
    store.create_agent(&agent).await.unwrap();
    let principal = Principal {
        session_id: SessionId::new(),
        agent_id: agent.id,
        workspace_id: workspace.id,
        run_id: None,
        session_expires_at: timestamp(NOW + 600),
    };
    let cap = Capability {
        revoked_at: None,
        id: CapabilityId::new(),
        workspace_id: workspace.id,
        agent_id: None,
        tool_patterns: vec!["proxy.*".into()],
        resource_constraints: BTreeMap::new(),
        rate_limit_per_minute: limit,
        approval_required: vec![],
        expires_at: timestamp(NOW + 600),
        created_at: timestamp(NOW),
    };
    store.create_capability(&cap).await.unwrap();
    (principal, cap)
}
async fn clock_fixture(pool: &sqlx::AnyPool) {
    sqlx::query("CREATE TABLE fixture_quota_clock (epoch_seconds BIGINT NOT NULL)")
        .execute(pool)
        .await
        .unwrap();
    sqlx::query("INSERT INTO fixture_quota_clock VALUES ($1)")
        .bind(NOW)
        .execute(pool)
        .await
        .unwrap();
    sqlx::query("DROP VIEW capability_quota_clock")
        .execute(pool)
        .await
        .unwrap();
    sqlx::query(
        "CREATE VIEW capability_quota_clock AS SELECT epoch_seconds FROM fixture_quota_clock",
    )
    .execute(pool)
    .await
    .unwrap();
}

async fn set_time(pool: &sqlx::AnyPool, epoch: i64) {
    sqlx::query("UPDATE fixture_quota_clock SET epoch_seconds = $1")
        .bind(epoch)
        .execute(pool)
        .await
        .unwrap();
}

macro_rules! paired_contract {
    ($sqlite:ident, $pg:ident, $contract:ident) => {
        #[tokio::test]
        async fn $sqlite() {
            let directory = tempfile::tempdir().unwrap();
            let url = format!("sqlite://{}", directory.path().join("quota.db").display());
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

#[tokio::test]
async fn sqlite_two_pools_cannot_exceed_the_selected_grant_budget_or_fall_back() {
    let directory = tempfile::tempdir().unwrap();
    let url = format!("sqlite://{}", directory.path().join("quota.db").display());
    selected_grant_contract(&url).await;
}
#[tokio::test]
// Obsolete PostgreSQL control-plane contract; see ADR-0023.
#[cfg(any())]
#[ignore = "obsolete: PostgreSQL control-plane storage was retired"]
async fn postgres_two_pools_cannot_exceed_the_selected_grant_budget_or_fall_back() {
    let pg = postgres::Postgres::start().await;
    selected_grant_contract(&pg.url).await;
}
async fn selected_grant_contract(url: &str) {
    let pool = connect_and_migrate(url).await.unwrap();
    clock_fixture(&pool).await;
    let first = DatabaseStore::new(pool.clone());
    let second = DatabaseStore::new(connect_and_migrate(url).await.unwrap());
    let (principal, cap) = fixture(&first, Some(1)).await;
    let mut fallback = cap.clone();
    fallback.id = CapabilityId::new();
    fallback.created_at += time::Duration::seconds(1);
    fallback.rate_limit_per_minute = None;
    first.create_capability(&fallback).await.unwrap();
    let mut other = principal.clone();
    other.session_id = SessionId::new();
    let action = intent();
    let (a, b) = tokio::join!(
        first.admit_execution(&principal, &action, ExecutionContext::Proxy),
        second.admit_execution(&other, &action, ExecutionContext::Proxy)
    );
    let mut allowed = 0;
    let mut denied = 0;
    for result in [a, b] {
        match result {
            Ok(decision) => {
                assert!(decision.allow && !decision.approval_required);
                assert_eq!(decision.capability_id, Some(cap.id));
                assert_eq!(decision.decided_at.unix_timestamp(), NOW);
                allowed += 1;
            }
            Err(error) => {
                assert_eq!(error.error.code, ErrorCode::RateLimited);
                assert_eq!(error.capability_id, Some(cap.id));
                denied += 1;
            }
        }
    }
    assert_eq!((allowed, denied), (1, 1));
    let reopened = DatabaseStore::new(connect_and_migrate(url).await.unwrap());
    assert_eq!(
        reopened
            .admit_execution(&principal, &action, ExecutionContext::Proxy)
            .await
            .unwrap_err()
            .error
            .code,
        ErrorCode::RateLimited
    );
}

paired_contract!(
    sqlite_quota_is_shared_by_actions_agents_sessions_and_resets_on_db_minute,
    postgres_quota_is_shared_by_actions_agents_sessions_and_resets_on_db_minute,
    shared_scope_contract
);
async fn shared_scope_contract(url: &str) {
    let pool = connect_and_migrate(url).await.unwrap();
    clock_fixture(&pool).await;
    let store = DatabaseStore::new(pool.clone());
    let (principal, cap) = fixture(&store, Some(2)).await;
    store
        .admit_execution(&principal, &intent(), ExecutionContext::Proxy)
        .await
        .unwrap();
    let agent = Agent {
        id: AgentId::new(),
        workspace_id: principal.workspace_id,
        name: "second-agent".into(),
        created_at: timestamp(NOW),
    };
    store.create_agent(&agent).await.unwrap();
    let mut other = principal.clone();
    other.agent_id = agent.id;
    other.session_id = SessionId::new();
    let mut other_action = intent();
    other_action.tool_name = "proxy.other".into();
    store
        .admit_execution(&other, &other_action, ExecutionContext::Proxy)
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
    // A distinct grant in the same workspace has its own count.
    let mut distinct = cap.clone();
    distinct.id = CapabilityId::new();
    distinct.tool_patterns = vec!["deploy.fixture".into()];
    distinct.rate_limit_per_minute = Some(1);
    store.create_capability(&distinct).await.unwrap();
    let mut deploy = intent();
    deploy.tool_name = "deploy.fixture".into();
    assert_eq!(
        store
            .admit_execution(&principal, &deploy, ExecutionContext::Proxy)
            .await
            .unwrap()
            .capability_id,
        Some(distinct.id)
    );
    assert_eq!(
        store
            .admit_execution(&principal, &deploy, ExecutionContext::Proxy)
            .await
            .unwrap_err()
            .error
            .code,
        ErrorCode::RateLimited
    );
    let (separate, _) = fixture(&store, Some(1)).await;
    store
        .admit_execution(&separate, &intent(), ExecutionContext::Proxy)
        .await
        .unwrap();
    assert_eq!(
        store
            .admit_execution(&separate, &intent(), ExecutionContext::Proxy)
            .await
            .unwrap_err()
            .error
            .code,
        ErrorCode::RateLimited
    );
    set_time(&pool, NOW + 49).await;
    assert_eq!(
        store
            .admit_execution(&principal, &intent(), ExecutionContext::Proxy)
            .await
            .unwrap_err()
            .error
            .code,
        ErrorCode::RateLimited
    );
    set_time(&pool, NOW + 50).await;
    store
        .admit_execution(&principal, &intent(), ExecutionContext::Proxy)
        .await
        .unwrap();
    // A later unlimited grant does not bypass the selected grant or reset it.
    let mut unlimited = cap.clone();
    unlimited.id = CapabilityId::new();
    unlimited.created_at += time::Duration::seconds(1);
    unlimited.rate_limit_per_minute = None;
    store.create_capability(&unlimited).await.unwrap();
    store
        .admit_execution(&principal, &intent(), ExecutionContext::Proxy)
        .await
        .unwrap();
    assert_eq!(
        store
            .admit_execution(&principal, &intent(), ExecutionContext::Proxy)
            .await
            .unwrap_err()
            .capability_id,
        Some(cap.id)
    );
}

paired_contract!(
    sqlite_denials_and_unlimited_admission_commit_workspace_time,
    postgres_denials_and_unlimited_admission_commit_workspace_time,
    denial_and_clock_contract
);
async fn denial_and_clock_contract(url: &str) {
    let pool = connect_and_migrate(url).await.unwrap();
    clock_fixture(&pool).await;
    let store = DatabaseStore::new(pool.clone());
    for reason in [
        "missing",
        "expired-cap",
        "expired-session",
        "approval",
        "quota",
        "unlimited",
    ] {
        set_time(&pool, NOW).await;
        let (mut principal, cap) =
            fixture(&store, if reason == "unlimited" { None } else { Some(1) }).await;
        match reason {
            "missing" => {
                sqlx::query("UPDATE capabilities SET tool_patterns = '[]' WHERE id = $1")
                    .bind(cap.id.to_string())
                    .execute(&pool)
                    .await
                    .unwrap();
            }
            "expired-cap" => {
                // Whole-second DB time conservatively floors a subsecond deadline.
                let deadline = (timestamp(NOW + 20) + time::Duration::milliseconds(900))
                    .format(&time::format_description::well_known::Rfc3339)
                    .unwrap();
                sqlx::query("UPDATE capabilities SET expires_at = $1 WHERE id = $2")
                    .bind(deadline)
                    .bind(cap.id.to_string())
                    .execute(&pool)
                    .await
                    .unwrap();
            }
            "expired-session" => {
                principal.session_expires_at =
                    timestamp(NOW + 20) + time::Duration::milliseconds(900)
            }
            "approval" => {
                sqlx::query("UPDATE capabilities SET approval_required = $1 WHERE id = $2")
                    .bind(r#"["proxy.fixture"]"#)
                    .bind(cap.id.to_string())
                    .execute(&pool)
                    .await
                    .unwrap();
                let mut fallback = cap.clone();
                fallback.id = CapabilityId::new();
                fallback.created_at += time::Duration::seconds(1);
                fallback.rate_limit_per_minute = None;
                store.create_capability(&fallback).await.unwrap();
            }
            "quota" => {
                store
                    .admit_execution(&principal, &intent(), ExecutionContext::Proxy)
                    .await
                    .unwrap();
            }
            "unlimited" => {}
            _ => unreachable!(),
        }
        set_time(&pool, NOW + 20).await;
        let result = store
            .admit_execution(&principal, &intent(), ExecutionContext::Proxy)
            .await;
        if reason == "unlimited" {
            assert_eq!(result.unwrap().capability_id, Some(cap.id));
        } else {
            let denied = result.unwrap_err();
            let expected = match reason {
                "expired-session" => ErrorCode::SessionExpired,
                "approval" => ErrorCode::ApprovalRequired,
                "quota" => ErrorCode::RateLimited,
                _ => ErrorCode::CapabilityDenied,
            };
            assert_eq!(denied.error.code, expected, "{reason}");
            if matches!(reason, "approval" | "quota") {
                assert_eq!(denied.capability_id, Some(cap.id));
            }
        }
        // A different matching grant cannot reset a workspace time watermark.
        let mut next_grant = cap.clone();
        next_grant.id = CapabilityId::new();
        next_grant.created_at -= time::Duration::seconds(1);
        next_grant.rate_limit_per_minute = None;
        store.create_capability(&next_grant).await.unwrap();
        set_time(&pool, NOW + 19).await;
        assert_eq!(
            store
                .admit_execution(&principal, &intent(), ExecutionContext::Proxy)
                .await
                .unwrap_err()
                .error
                .code,
            ErrorCode::UpstreamUnavailable,
            "{reason}"
        );
    }
}

paired_contract!(
    sqlite_persisted_grants_decode_strictly_and_select_stable_ties,
    postgres_persisted_grants_decode_strictly_and_select_stable_ties,
    strict_grant_contract
);
async fn strict_grant_contract(url: &str) {
    let pool = connect_and_migrate(url).await.unwrap();
    clock_fixture(&pool).await;
    let store = DatabaseStore::new(pool.clone());
    let (principal, cap) = fixture(&store, Some(1)).await;
    let mut zero = cap.clone();
    zero.id = CapabilityId::new();
    zero.rate_limit_per_minute = Some(0);
    assert_eq!(
        store.create_capability(&zero).await.unwrap_err().code,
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
    let mut first = cap.clone();
    first.id = "00000000-0000-0000-0000-000000000001".parse().unwrap();
    first.approval_required = vec!["proxy.fixture".into()];
    store.create_capability(&first).await.unwrap();
    assert_eq!(
        store
            .list_capabilities(principal.workspace_id)
            .await
            .unwrap()[0]
            .id,
        first.id
    );
    let denied = store
        .admit_execution(&principal, &intent(), ExecutionContext::Proxy)
        .await
        .unwrap_err();
    assert_eq!(denied.error.code, ErrorCode::ApprovalRequired);
    assert_eq!(denied.capability_id, Some(first.id));
    // Fixture edits simulate refreshed persisted policy. The public admission
    // result proves the prior approval denial left its complete budget intact.
    sqlx::query("UPDATE capabilities SET approval_required = '[]' WHERE id = $1")
        .bind(first.id.to_string())
        .execute(&pool)
        .await
        .unwrap();
    assert_eq!(
        store
            .admit_execution(&principal, &intent(), ExecutionContext::Proxy)
            .await
            .unwrap()
            .capability_id,
        Some(first.id)
    );
    let denied = store
        .admit_execution(&principal, &intent(), ExecutionContext::Proxy)
        .await
        .unwrap_err();
    assert_eq!(denied.error.code, ErrorCode::RateLimited);
    assert_eq!(denied.capability_id, Some(first.id));
    for invalid in [0_i64, -1, 4_294_967_296] {
        let (principal, cap) = fixture(&store, None).await;
        sqlx::query("UPDATE capabilities SET rate_limit_per_minute = $1 WHERE id = $2")
            .bind(invalid)
            .bind(cap.id.to_string())
            .execute(&pool)
            .await
            .unwrap();
        assert_eq!(
            store
                .list_capabilities(principal.workspace_id)
                .await
                .unwrap_err()
                .code,
            ErrorCode::CapabilityDenied
        );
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
    for (field, invalid) in [
        ("id", "invalid-id"),
        ("tool_patterns", "{}"),
        ("resource_constraints", r#"{"customer":[1]}"#),
        ("approval_required", "null"),
        ("expires_at", "invalid-time"),
        ("created_at", "invalid-time"),
    ] {
        let (principal, cap) = fixture(&store, None).await;
        sqlx::query(&format!(
            "UPDATE capabilities SET {field} = $1 WHERE id = $2"
        ))
        .bind(invalid)
        .bind(cap.id.to_string())
        .execute(&pool)
        .await
        .unwrap();
        assert_eq!(
            store
                .list_capabilities(principal.workspace_id)
                .await
                .unwrap_err()
                .code,
            ErrorCode::CapabilityDenied,
            "{field}"
        );
        assert_eq!(
            store
                .admit_execution(&principal, &intent(), ExecutionContext::Proxy)
                .await
                .unwrap_err()
                .error
                .code,
            ErrorCode::CapabilityDenied,
            "{field}"
        );
    }
    let (principal, _) = fixture(&store, Some(u32::MAX)).await;
    assert_eq!(
        store
            .list_capabilities(principal.workspace_id)
            .await
            .unwrap()[0]
            .rate_limit_per_minute,
        Some(u32::MAX)
    );
    for _ in 0..2 {
        store
            .admit_execution(&principal, &intent(), ExecutionContext::Proxy)
            .await
            .unwrap();
    }
}

paired_contract!(
    sqlite_failed_insert_commit_or_clock_preserves_budget_and_committed_time,
    postgres_failed_insert_commit_or_clock_preserves_budget_and_committed_time,
    transaction_failure_contract
);
async fn transaction_failure_contract(url: &str) {
    let pool = connect_and_migrate(url).await.unwrap();
    clock_fixture(&pool).await;
    let store = DatabaseStore::new(pool.clone());
    let sqlite = url.starts_with("sqlite:");
    sqlx::query("CREATE TABLE fixture_parent (id BIGINT PRIMARY KEY)")
        .execute(&pool)
        .await
        .unwrap();
    sqlx::query("CREATE TABLE fixture_commit_fault (parent_id BIGINT REFERENCES fixture_parent(id) DEFERRABLE INITIALLY DEFERRED)").execute(&pool).await.unwrap();
    if !sqlite {
        sqlx::raw_sql("CREATE FUNCTION fixture_reject_insert() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'fixture failure'; END $$; CREATE FUNCTION fixture_reject_commit() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN INSERT INTO fixture_commit_fault VALUES (1); RETURN NULL; END $$;")
            .execute(&pool).await.unwrap();
    }
    for mode in ["insert", "commit", "clock"] {
        set_time(&pool, NOW).await;
        let (principal, cap) = fixture(&store, Some(2)).await;
        match (mode, sqlite) {
            ("insert", true) => {
                sqlx::raw_sql("CREATE TRIGGER fixture_failure BEFORE INSERT ON capability_quota_state BEGIN SELECT RAISE(ABORT, 'fixture failure'); END;").execute(&pool).await.unwrap();
            }
            ("insert", false) => {
                sqlx::raw_sql("CREATE TRIGGER fixture_failure BEFORE INSERT ON capability_quota_state FOR EACH ROW EXECUTE FUNCTION fixture_reject_insert();").execute(&pool).await.unwrap();
            }
            ("commit", true) => {
                sqlx::raw_sql("CREATE TRIGGER fixture_failure AFTER UPDATE ON workspaces BEGIN INSERT INTO fixture_commit_fault VALUES (1); END;").execute(&pool).await.unwrap();
            }
            ("commit", false) => {
                sqlx::raw_sql("CREATE TRIGGER fixture_failure AFTER UPDATE ON workspaces FOR EACH ROW EXECUTE FUNCTION fixture_reject_commit();").execute(&pool).await.unwrap();
            }
            ("clock", _) => {
                sqlx::query("DROP VIEW capability_quota_clock")
                    .execute(&pool)
                    .await
                    .unwrap();
            }
            _ => unreachable!(),
        }
        set_time(&pool, NOW + 20).await;
        assert_eq!(
            store
                .admit_execution(&principal, &intent(), ExecutionContext::Proxy)
                .await
                .unwrap_err()
                .error
                .code,
            ErrorCode::Internal,
            "{mode}"
        );
        if mode == "clock" {
            sqlx::query("CREATE VIEW capability_quota_clock AS SELECT epoch_seconds FROM fixture_quota_clock").execute(&pool).await.unwrap();
        } else {
            let table = if mode == "insert" {
                "capability_quota_state"
            } else {
                "workspaces"
            };
            let statement = if sqlite {
                "DROP TRIGGER fixture_failure".to_owned()
            } else {
                format!("DROP TRIGGER fixture_failure ON {table}")
            };
            sqlx::query(&statement).execute(&pool).await.unwrap();
        }
        // A failed transaction cannot claim its uncommitted observation. At a
        // lower time the public interface must still grant the complete N=2.
        set_time(&pool, NOW + 19).await;
        for _ in 0..2 {
            assert_eq!(
                store
                    .admit_execution(&principal, &intent(), ExecutionContext::Proxy)
                    .await
                    .unwrap()
                    .capability_id,
                Some(cap.id),
                "{mode}"
            );
        }
        assert_eq!(
            store
                .admit_execution(&principal, &intent(), ExecutionContext::Proxy)
                .await
                .unwrap_err()
                .error
                .code,
            ErrorCode::RateLimited,
            "{mode}"
        );
    }
}

paired_contract!(
    sqlite_workspace_wait_rechecks_minute_session_and_rolls_back_cancellation,
    postgres_workspace_wait_rechecks_minute_session_and_rolls_back_cancellation,
    workspace_wait_contract
);
async fn workspace_guard(
    pool: &sqlx::AnyPool,
    workspace: WorkspaceId,
) -> sqlx::Transaction<'_, sqlx::Any> {
    let mut guard = pool.begin().await.unwrap();
    sqlx::query("UPDATE workspaces SET display_name = display_name WHERE id = $1")
        .bind(workspace.to_string())
        .execute(&mut *guard)
        .await
        .unwrap();
    guard
}
async fn workspace_wait_contract(url: &str) {
    let pool = connect_and_migrate(url).await.unwrap();
    clock_fixture(&pool).await;
    let store = DatabaseStore::new(pool.clone());
    let other = DatabaseStore::new(connect_and_migrate(url).await.unwrap());
    for mode in ["minute", "session", "cancel", "create"] {
        set_time(&pool, NOW).await;
        let (mut principal, cap) = fixture(&store, Some(1)).await;
        if mode == "minute" {
            store
                .admit_execution(&principal, &intent(), ExecutionContext::Proxy)
                .await
                .unwrap();
        }
        if mode == "session" {
            principal.session_expires_at = timestamp(NOW + 50) + time::Duration::milliseconds(900);
        }
        let mut guard = workspace_guard(&pool, principal.workspace_id).await;
        if mode == "create" {
            let mut earlier = cap.clone();
            earlier.id = CapabilityId::new();
            earlier.created_at -= time::Duration::seconds(1);
            let new_id = earlier.id;
            let contender_store = other.clone();
            let contender =
                tokio::spawn(async move { contender_store.create_capability(&earlier).await });
            tokio::time::sleep(std::time::Duration::from_millis(100)).await;
            assert!(
                !contender.is_finished(),
                "grant creation must wait for workspace selection lock"
            );
            guard.commit().await.unwrap();
            contender.await.unwrap().unwrap();
            assert_eq!(
                store
                    .admit_execution(&principal, &intent(), ExecutionContext::Proxy)
                    .await
                    .unwrap()
                    .capability_id,
                Some(new_id)
            );
            continue;
        }
        let contender_store = other.clone();
        let contender_principal = principal.clone();
        let contender = tokio::spawn(async move {
            contender_store
                .admit_execution(&contender_principal, &intent(), ExecutionContext::Proxy)
                .await
        });
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
        assert!(!contender.is_finished());
        if mode == "cancel" {
            contender.abort();
            assert!(contender.await.unwrap_err().is_cancelled());
            guard.commit().await.unwrap();
            store
                .admit_execution(&principal, &intent(), ExecutionContext::Proxy)
                .await
                .unwrap();
        } else {
            sqlx::query("UPDATE fixture_quota_clock SET epoch_seconds = $1")
                .bind(NOW + 50)
                .execute(&mut *guard)
                .await
                .unwrap();
            guard.commit().await.unwrap();
            let result = contender.await.unwrap();
            if mode == "session" {
                assert_eq!(result.unwrap_err().error.code, ErrorCode::SessionExpired);
                // A fresh trusted session snapshot still receives its entire
                // grant budget after the waited request expired.
                principal.session_id = SessionId::new();
                principal.session_expires_at = timestamp(NOW + 600);
                store
                    .admit_execution(&principal, &intent(), ExecutionContext::Proxy)
                    .await
                    .unwrap();
            } else {
                assert_eq!(result.unwrap().decided_at.unix_timestamp(), NOW + 50);
            }
        }
        assert_eq!(
            store
                .admit_execution(&principal, &intent(), ExecutionContext::Proxy)
                .await
                .unwrap_err()
                .error
                .code,
            ErrorCode::RateLimited,
            "{mode}"
        );
    }
}

// Obsolete PostgreSQL-only fixture helper (ADR-0023).
#[cfg(any())]
async fn wait_for_postgres_lock(pool: &sqlx::AnyPool, query_fragment: &str) {
    for _ in 0..100 {
        let count: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM pg_stat_activity WHERE datname = current_database() AND wait_event_type = 'Lock' AND query LIKE $1")
            .bind(format!("%{query_fragment}%")).fetch_one(pool).await.unwrap();
        if count > 0 {
            return;
        }
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    }
    panic!("contender did not reach the held PostgreSQL row lock");
}

#[tokio::test]
// Obsolete PostgreSQL control-plane contract; see ADR-0023.
#[cfg(any())]
#[ignore = "obsolete: PostgreSQL control-plane storage was retired"]
async fn postgres_selected_capability_and_usage_waits_recheck_time_without_fallback() {
    let pg = postgres::Postgres::start().await;
    let pool = connect_and_migrate(&pg.url).await.unwrap();
    clock_fixture(&pool).await;
    let store = DatabaseStore::new(pool.clone());
    let other = DatabaseStore::new(connect_and_migrate(&pg.url).await.unwrap());
    for mode in [
        "cap-expiry",
        "state-expiry",
        "session-expiry",
        "minute",
        "cancel",
        "rollback",
    ] {
        set_time(&pool, NOW).await;
        let (mut principal, cap) = fixture(&store, Some(1)).await;
        let state_wait = matches!(mode, "state-expiry" | "minute");
        if state_wait {
            store
                .admit_execution(&principal, &intent(), ExecutionContext::Proxy)
                .await
                .unwrap();
        }
        if mode.ends_with("expiry") && mode != "session-expiry" {
            sqlx::query("UPDATE capabilities SET expires_at = $1 WHERE id = $2")
                .bind(
                    timestamp(NOW + 50)
                        .format(&time::format_description::well_known::Rfc3339)
                        .unwrap(),
                )
                .bind(cap.id.to_string())
                .execute(&pool)
                .await
                .unwrap();
        }
        if mode == "session-expiry" {
            principal.session_expires_at = timestamp(NOW + 50);
        }
        let mut fallback = cap.clone();
        fallback.id = CapabilityId::new();
        fallback.created_at += time::Duration::seconds(1);
        store.create_capability(&fallback).await.unwrap();
        let mut guard = pool.begin().await.unwrap();
        let held_table = if state_wait {
            "capability_quota_state"
        } else {
            "capabilities"
        };
        let statement = if state_wait {
            "UPDATE capability_quota_state SET used = used WHERE capability_id = $1"
        } else {
            "UPDATE capabilities SET id = id WHERE id = $1"
        };
        sqlx::query(statement)
            .bind(cap.id.to_string())
            .execute(&mut *guard)
            .await
            .unwrap();
        let contender_store = other.clone();
        let contender_principal = principal.clone();
        let contender = tokio::spawn(async move {
            contender_store
                .admit_execution(&contender_principal, &intent(), ExecutionContext::Proxy)
                .await
        });
        wait_for_postgres_lock(&pool, held_table).await;
        if mode == "cancel" {
            contender.abort();
            assert!(contender.await.unwrap_err().is_cancelled());
            guard.commit().await.unwrap();
            // Its initial NOW observation was never committed.
            set_time(&pool, NOW - 1).await;
            assert_eq!(
                store
                    .admit_execution(&principal, &intent(), ExecutionContext::Proxy)
                    .await
                    .unwrap()
                    .capability_id,
                Some(cap.id)
            );
        } else {
            let final_epoch = if mode == "rollback" {
                NOW - 1
            } else {
                NOW + 50
            };
            sqlx::query("UPDATE fixture_quota_clock SET epoch_seconds = $1")
                .bind(final_epoch)
                .execute(&mut *guard)
                .await
                .unwrap();
            guard.commit().await.unwrap();
            let result = contender.await.unwrap();
            match mode {
                "cap-expiry" | "state-expiry" => {
                    let denied = result.unwrap_err();
                    assert_eq!(denied.error.code, ErrorCode::CapabilityDenied);
                    assert_eq!(
                        denied.capability_id,
                        Some(cap.id),
                        "selected expiry must not switch to fallback"
                    );
                    assert_eq!(
                        store
                            .admit_execution(&principal, &intent(), ExecutionContext::Proxy)
                            .await
                            .unwrap()
                            .capability_id,
                        Some(fallback.id)
                    );
                }
                "session-expiry" => {
                    assert_eq!(result.unwrap_err().error.code, ErrorCode::SessionExpired);
                    principal.session_id = SessionId::new();
                    principal.session_expires_at = timestamp(NOW + 600);
                    assert_eq!(
                        store
                            .admit_execution(&principal, &intent(), ExecutionContext::Proxy)
                            .await
                            .unwrap()
                            .capability_id,
                        Some(cap.id)
                    );
                }
                "minute" => {
                    let admitted = result.unwrap();
                    assert_eq!(admitted.decided_at.unix_timestamp(), NOW + 50);
                    assert_eq!(admitted.capability_id, Some(cap.id));
                }
                "rollback" => {
                    assert_eq!(
                        result.unwrap_err().error.code,
                        ErrorCode::UpstreamUnavailable
                    );
                    // Only the failed admission saw NOW. The database clock
                    // can now be lower without inventing a committed watermark.
                    assert_eq!(
                        store
                            .admit_execution(&principal, &intent(), ExecutionContext::Proxy)
                            .await
                            .unwrap()
                            .capability_id,
                        Some(cap.id)
                    );
                }
                _ => unreachable!(),
            }
        }
        assert_eq!(
            store
                .admit_execution(&principal, &intent(), ExecutionContext::Proxy)
                .await
                .unwrap_err()
                .error
                .code,
            ErrorCode::RateLimited,
            "{mode}"
        );
    }
}

// Obsolete PostgreSQL-only fixture helper (ADR-0023).
#[cfg(any())]
fn resource_contract() -> ToolContract {
    ToolContract {
        id: ToolContractId::new(),
        name: "proxy.fixture".into(),
        pack: "fixture".into(),
        contract_version: 1,
        title: "Fixture".into(),
        description: "Quota fixture".into(),
        input_schema: serde_json::json!({"type":"object"}),
        output_schema: serde_json::json!({}),
        risk: Risk::Read,
        side_effect: SideEffect::None,
        idempotency: Idempotency::NaturallyIdempotent,
        timeout_ms: 1000,
        max_output_bytes: 1024,
        resource_binding: Some("resource".into()),
        connector_ref: "fixture".into(),
        output_profile: None,
        implementation: None,
        status: ContractStatus::Active,
        published_at: timestamp(NOW),
    }
}

#[tokio::test]
// Obsolete PostgreSQL control-plane contract; see ADR-0023.
#[cfg(any())]
#[ignore = "obsolete: PostgreSQL control-plane storage was retired"]
async fn postgres_selected_grant_reloads_all_policy_fields_after_lock_wait() {
    let pg = postgres::Postgres::start().await;
    let pool = connect_and_migrate(&pg.url).await.unwrap();
    clock_fixture(&pool).await;
    let store = DatabaseStore::new(pool.clone());
    let other = DatabaseStore::new(connect_and_migrate(&pg.url).await.unwrap());
    for mode in [
        "workspace",
        "agent",
        "pattern",
        "resource",
        "approval",
        "limit",
    ] {
        let (principal, cap) = fixture(&store, Some(if mode == "limit" { 2 } else { 1 })).await;
        let (other_principal, _) = fixture(&store, Some(1)).await;
        let contract = resource_contract();
        let mut action = intent();
        action.input = serde_json::json!({"resource":"allowed"});
        if mode == "limit" {
            store
                .admit_execution(&principal, &action, ExecutionContext::Tool(&contract))
                .await
                .unwrap();
        }
        let mut guard = pool.begin().await.unwrap();
        sqlx::query("UPDATE capabilities SET id = id WHERE id = $1")
            .bind(cap.id.to_string())
            .execute(&mut *guard)
            .await
            .unwrap();
        let contender_store = other.clone();
        let contender_principal = principal.clone();
        let contender_contract = contract.clone();
        let contender_action = action.clone();
        let contender = tokio::spawn(async move {
            contender_store
                .admit_execution(
                    &contender_principal,
                    &contender_action,
                    ExecutionContext::Tool(&contender_contract),
                )
                .await
        });
        wait_for_postgres_lock(&pool, "UPDATE capabilities").await;
        match mode {
            "workspace" => {
                sqlx::query("UPDATE capabilities SET workspace_id = $1 WHERE id = $2")
                    .bind(other_principal.workspace_id.to_string())
                    .bind(cap.id.to_string())
                    .execute(&mut *guard)
                    .await
                    .unwrap();
            }
            "agent" => {
                sqlx::query("UPDATE capabilities SET agent_id = $1 WHERE id = $2")
                    .bind(other_principal.agent_id.to_string())
                    .bind(cap.id.to_string())
                    .execute(&mut *guard)
                    .await
                    .unwrap();
            }
            "pattern" => {
                sqlx::query("UPDATE capabilities SET tool_patterns = '[]' WHERE id = $1")
                    .bind(cap.id.to_string())
                    .execute(&mut *guard)
                    .await
                    .unwrap();
            }
            "resource" => {
                sqlx::query("UPDATE capabilities SET resource_constraints = $1 WHERE id = $2")
                    .bind(r#"{"resource":["other"]}"#)
                    .bind(cap.id.to_string())
                    .execute(&mut *guard)
                    .await
                    .unwrap();
            }
            "approval" => {
                sqlx::query("UPDATE capabilities SET approval_required = $1 WHERE id = $2")
                    .bind(r#"["proxy.fixture"]"#)
                    .bind(cap.id.to_string())
                    .execute(&mut *guard)
                    .await
                    .unwrap();
            }
            "limit" => {
                sqlx::query("UPDATE capabilities SET rate_limit_per_minute = 1 WHERE id = $1")
                    .bind(cap.id.to_string())
                    .execute(&mut *guard)
                    .await
                    .unwrap();
            }
            _ => unreachable!(),
        }
        guard.commit().await.unwrap();
        let denied = contender.await.unwrap().unwrap_err();
        let expected = match mode {
            "approval" => ErrorCode::ApprovalRequired,
            "limit" => ErrorCode::RateLimited,
            _ => ErrorCode::CapabilityDenied,
        };
        assert_eq!(denied.error.code, expected, "{mode}");
        assert_eq!(denied.capability_id, Some(cap.id));
        // Restore only the fixture's policy, then observe its untouched
        // remaining budget through the public admission interface.
        sqlx::query("UPDATE capabilities SET workspace_id = $1, agent_id = $2, tool_patterns = $3, resource_constraints = $4, rate_limit_per_minute = $5, approval_required = $6 WHERE id = $7")
            .bind(cap.workspace_id.to_string()).bind(cap.agent_id.map(|id| id.to_string()))
            .bind(serde_json::to_string(&cap.tool_patterns).unwrap())
            .bind(serde_json::to_string(&cap.resource_constraints).unwrap())
            .bind(cap.rate_limit_per_minute.map(i64::from))
            .bind(serde_json::to_string(&cap.approval_required).unwrap())
            .bind(cap.id.to_string()).execute(&pool).await.unwrap();
        assert_eq!(
            store
                .admit_execution(&principal, &action, ExecutionContext::Tool(&contract))
                .await
                .unwrap()
                .capability_id,
            Some(cap.id)
        );
        assert_eq!(
            store
                .admit_execution(&principal, &action, ExecutionContext::Tool(&contract))
                .await
                .unwrap_err()
                .error
                .code,
            ErrorCode::RateLimited
        );
    }
}

struct OwnedContender(std::process::Child);
impl Drop for OwnedContender {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

#[tokio::test]
#[ignore = "subprocess helper launched only by the public repository contract"]
async fn quota_process_contender() {
    let Ok(url) = std::env::var("VEILWAY_QUOTA_FIXTURE_URL") else {
        return;
    };
    let store = DatabaseStore::new(connect_and_migrate(&url).await.unwrap());
    let mut principal: Principal =
        serde_json::from_str(&std::env::var("VEILWAY_QUOTA_FIXTURE_PRINCIPAL").unwrap()).unwrap();
    let gate = std::env::var("VEILWAY_QUOTA_FIXTURE_GATE").unwrap();
    std::fs::write(
        std::env::var("VEILWAY_QUOTA_FIXTURE_READY").unwrap(),
        "ready",
    )
    .unwrap();
    tokio::time::timeout(std::time::Duration::from_secs(15), async {
        while !std::path::Path::new(&gate).exists() {
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
    })
    .await
    .unwrap();
    let mut results = Vec::new();
    for _ in 0..4 {
        principal.session_id = SessionId::new();
        match store
            .admit_execution(&principal, &intent(), ExecutionContext::Proxy)
            .await
        {
            Ok(_) => results.push("allowed"),
            Err(error) if error.error.code == ErrorCode::RateLimited => results.push("limited"),
            other => panic!("unexpected subprocess admission result: {other:?}"),
        }
    }
    std::fs::write(
        std::env::var("VEILWAY_QUOTA_FIXTURE_RESULT").unwrap(),
        serde_json::to_vec(&results).unwrap(),
    )
    .unwrap();
}

paired_contract!(
    sqlite_independent_processes_share_exactly_n_admissions,
    postgres_independent_processes_share_exactly_n_admissions,
    independent_process_contract
);
async fn independent_process_contract(url: &str) {
    let pool = connect_and_migrate(url).await.unwrap();
    clock_fixture(&pool).await;
    let store = DatabaseStore::new(pool.clone());
    let (principal, _) = fixture(&store, Some(3)).await;
    let directory = tempfile::tempdir().unwrap();
    let gate = directory.path().join("go");
    let mut children = Vec::new();
    for index in 0..2 {
        let ready = directory.path().join(format!("ready-{index}"));
        let result = directory.path().join(format!("result-{index}"));
        let child = std::process::Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "quota_process_contender",
                "--ignored",
                "--nocapture",
            ])
            .env("VEILWAY_QUOTA_FIXTURE_URL", url)
            .env(
                "VEILWAY_QUOTA_FIXTURE_PRINCIPAL",
                serde_json::to_string(&principal).unwrap(),
            )
            .env("VEILWAY_QUOTA_FIXTURE_GATE", &gate)
            .env("VEILWAY_QUOTA_FIXTURE_READY", &ready)
            .env("VEILWAY_QUOTA_FIXTURE_RESULT", &result)
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .spawn()
            .unwrap();
        children.push((OwnedContender(child), ready, result));
    }
    tokio::time::timeout(std::time::Duration::from_secs(15), async {
        while children.iter().any(|(_, ready, _)| !ready.exists()) {
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
    })
    .await
    .unwrap();
    std::fs::write(&gate, "go").unwrap();
    let results = tokio::task::spawn_blocking(move || {
        let mut results: Vec<String> = Vec::new();
        for (mut child, _, result) in children {
            assert!(child.0.wait().unwrap().success(), "owned contender failed");
            results.extend(
                serde_json::from_slice::<Vec<String>>(&std::fs::read(result).unwrap()).unwrap(),
            );
        }
        results
    })
    .await
    .unwrap();
    assert_eq!(
        results.iter().filter(|result| *result == "allowed").count(),
        3
    );
    assert_eq!(
        results.iter().filter(|result| *result == "limited").count(),
        5
    );
    // Restart the repository after both OS processes have exited.
    let reopened = DatabaseStore::new(connect_and_migrate(url).await.unwrap());
    assert_eq!(
        reopened
            .admit_execution(&principal, &intent(), ExecutionContext::Proxy)
            .await
            .unwrap_err()
            .error
            .code,
        ErrorCode::RateLimited
    );
    set_time(&pool, NOW + 50).await;
    for _ in 0..3 {
        reopened
            .admit_execution(&principal, &intent(), ExecutionContext::Proxy)
            .await
            .unwrap();
    }
    assert_eq!(
        reopened
            .admit_execution(&principal, &intent(), ExecutionContext::Proxy)
            .await
            .unwrap_err()
            .error
            .code,
        ErrorCode::RateLimited
    );
}

paired_contract!(
    sqlite_real_pre_quota_upgrade_preserves_grants_audit_and_new_budget,
    postgres_real_pre_quota_upgrade_preserves_grants_audit_and_new_budget,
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
    let quota_version = if sqlite { 17 } else { 7 };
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
        if version < quota_version {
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
    let old_store = DatabaseStore::new(old_pool.clone());
    let workspace = Workspace {
        id: WorkspaceId::new(),
        slug: "legacy-quota".into(),
        display_name: "Legacy quota".into(),
        created_at: timestamp(NOW),
    };
    old_store.create_workspace(&workspace).await.unwrap();
    let agent = Agent {
        id: AgentId::new(),
        workspace_id: workspace.id,
        name: "legacy-agent".into(),
        created_at: timestamp(NOW),
    };
    old_store.create_agent(&agent).await.unwrap();
    let invalid_workspace = Workspace {
        id: WorkspaceId::new(),
        slug: "invalid-legacy-quota".into(),
        display_name: "Invalid legacy quota".into(),
        created_at: timestamp(NOW),
    };
    old_store
        .create_workspace(&invalid_workspace)
        .await
        .unwrap();
    let cap_id = CapabilityId::new();
    let invalid_id = CapabilityId::new();
    let created = timestamp(NOW)
        .format(&time::format_description::well_known::Rfc3339)
        .unwrap();
    let expires = timestamp(NOW + 600)
        .format(&time::format_description::well_known::Rfc3339)
        .unwrap();
    for (id, workspace_id, rate) in [
        (cap_id, workspace.id, 2_i64),
        (invalid_id, invalid_workspace.id, 0),
    ] {
        sqlx::query("INSERT INTO capabilities (id, workspace_id, agent_id, tool_patterns, resource_constraints, rate_limit_per_minute, approval_required, expires_at, created_at) VALUES ($1, $2, NULL, $3, $4, $5, '[]', $6, $7)")
            .bind(id.to_string()).bind(workspace_id.to_string()).bind(r#"["proxy.*"]"#)
            .bind(r#"{"customer":["42"]}"#).bind(rate).bind(&expires).bind(&created)
            .execute(&old_pool).await.unwrap();
    }
    let audit_id = InvocationId::new();
    let session_id = SessionId::new();
    sqlx::query("INSERT INTO audit_events (id, workspace_id, agent_id, session_id, tool_name, capability_id, normalized_input_hash, decision_allow, status, latency_ms, bytes_in, bytes_out, occurred_at) VALUES ($1, $2, $3, $4, 'proxy.fixture', $5, 'legacy-input', 1, 'success', 3, 4, 5, $6)")
        .bind(audit_id.to_string()).bind(workspace.id.to_string()).bind(agent.id.to_string())
        .bind(session_id.to_string()).bind(cap_id.to_string()).bind(&created).execute(&old_pool).await.unwrap();
    old_pool.close().await;
    let pool = connect_and_migrate(url).await.unwrap();
    clock_fixture(&pool).await;
    let store = DatabaseStore::new(pool.clone());
    let grants = store.list_capabilities(workspace.id).await.unwrap();
    assert_eq!(grants.len(), 1);
    assert_eq!(grants[0].id, cap_id);
    assert_eq!(grants[0].rate_limit_per_minute, Some(2));
    assert_eq!(grants[0].tool_patterns, ["proxy.*"]);
    assert_eq!(
        grants[0].resource_constraints.get("customer").unwrap(),
        &["42"]
    );
    assert_eq!(grants[0].expires_at, timestamp(NOW + 600));
    let audit = store.list_audit_events(workspace.id, 10).await.unwrap();
    assert_eq!(audit.len(), 1);
    assert_eq!(audit[0].id, audit_id);
    assert_eq!(audit[0].capability_id, Some(cap_id));
    assert_eq!(audit[0].normalized_input_hash, "legacy-input");
    // Migration must preserve ambiguous historical zero rather than guessing
    // the administrator intended unlimited access.
    let historical_zero: Option<i64> =
        sqlx::query_scalar("SELECT rate_limit_per_minute FROM capabilities WHERE id = $1")
            .bind(invalid_id.to_string())
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(historical_zero, Some(0));
    assert_eq!(
        store
            .list_capabilities(invalid_workspace.id)
            .await
            .unwrap_err()
            .code,
        ErrorCode::CapabilityDenied
    );
    let principal = Principal {
        session_id,
        agent_id: agent.id,
        workspace_id: workspace.id,
        run_id: None,
        session_expires_at: timestamp(NOW + 600),
    };
    for _ in 0..2 {
        store
            .admit_execution(&principal, &intent(), ExecutionContext::Proxy)
            .await
            .unwrap();
    }
    assert_eq!(
        store
            .admit_execution(&principal, &intent(), ExecutionContext::Proxy)
            .await
            .unwrap_err()
            .error
            .code,
        ErrorCode::RateLimited
    );
    pool.close().await;
    let reopened = DatabaseStore::new(connect_and_migrate(url).await.unwrap());
    assert_eq!(
        reopened
            .admit_execution(&principal, &intent(), ExecutionContext::Proxy)
            .await
            .unwrap_err()
            .error
            .code,
        ErrorCode::RateLimited
    );
    assert_eq!(
        reopened.list_audit_events(workspace.id, 10).await.unwrap()[0].id,
        audit_id
    );
}
