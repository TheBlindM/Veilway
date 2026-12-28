use serde_json::json;
use time::OffsetDateTime;
use uuid::Uuid;
use veilway_domain::*;
use veilway_persistence::{
    DatabaseStore, MasterKey, connect_and_migrate,
    connection_audit::StartConnectionSession,
    lock_gateway,
    operation_audit::{Decision, OperationFilter},
};

struct Fixture {
    pool: sqlx::AnyPool,
    store: DatabaseStore,
    app: Application,
    owner: UserId,
}

impl Fixture {
    async fn new() -> Self {
        Self::open("sqlite::memory:").await
    }

    async fn open(url: &str) -> Self {
        let pool = connect_and_migrate(url).await.unwrap();
        let store = DatabaseStore::with_master_key(pool.clone(), MasterKey::generate_ephemeral());
        let owner = store
            .initialize_local_user("owner", "Owner", "$argon2id$fixture")
            .await
            .unwrap()
            .id;
        let ws = store
            .get_workspace_by_slug(&format!("ws-{owner}"))
            .await
            .unwrap();
        let now = OffsetDateTime::now_utc();
        let app = Application {
            id: ConnectorId::new(),
            workspace_id: ws.id,
            name: "Orders".into(),
            type_id: "mysql-tunnel".into(),
            config_schema_version: 1,
            config: json!({"database":"shop","tls":true,"access_policy":{
                "kind":"mysql_query_only","database":"shop","allow_catalog":false,
                "tables":[{"name":"orders","columns":["id"]}],
                "limits":{"rows":10,"response_bytes":4096,"timeout_ms":1000}
            }}),
            credential_bindings: Default::default(),
            network_bindings: Default::default(),
            operations: vec!["mysql.connect".into()],
            policy: ApplicationPolicy {
                enabled: true,
                ..Default::default()
            },
            config_version: 1,
            connection_state: ApplicationConnectionState::Draft,
            legacy_kind: None,
            owner_user_id: Some(owner),
            created_by: Some(owner),
            created_at: now,
            updated_at: now,
        };
        store
            .create_application(&app, Some(owner), None)
            .await
            .unwrap();
        Self {
            pool,
            store,
            app,
            owner,
        }
    }

    async fn publish(&self, id: &str) -> Result<(), DomainError> {
        self.store
            .publish_checked_state(
                self.app.workspace_id,
                self.app.id,
                self.app.config_version,
                Some(&Default::default()),
                ApplicationConnectionState::Connected {
                    checked_config_version: self.app.config_version,
                    checked_at: OffsetDateTime::now_utc(),
                    latency_ms: None,
                    message: None,
                },
                Some((id, Some("fixture-signature"))),
            )
            .await
    }
}

#[tokio::test]
async fn check_is_one_time_and_old_forms_and_signatures_cannot_restore_access() {
    let f = Fixture::new().await;
    let (s, app) = (&f.store, &f.app);
    let first = s.start_policy_check(app).await.unwrap();
    let second = s.start_policy_check(app).await.unwrap();
    assert!(f.publish(&first).await.is_err());
    assert!(!s.access_policy_current(app).await);
    f.publish(&second).await.unwrap();
    assert!(f.publish(&second).await.is_err());
    assert!(s.access_policy_current(app).await);
    s.invalidate_catalog(app, "old").await.unwrap();
    assert!(s.access_policy_current(app).await);
    s.invalidate_catalog(app, "fixture-signature")
        .await
        .unwrap();
    assert!(!s.access_policy_current(app).await);
    assert_eq!(
        s.list_applications(app.workspace_id).await.unwrap()[0]
            .connection_state
            .as_deref(),
        Some("draft")
    );
    let mut edit = app.clone();
    edit.config.as_object_mut().unwrap().remove("access_policy");
    assert!(s.update_application(&edit, Some(1), None).await.is_err());
    edit.config["access_policy"] = json!({"kind":"transparent"});
    assert!(s.update_application(&edit, Some(1), None).await.is_err());
    edit.config = app.config.clone();
    edit.config["access_policy"]["limits"]["rows"] = json!(2);
    assert!(s.update_application(&edit, None, None).await.is_err());
    let edited = s.update_application(&edit, Some(1), None).await.unwrap();
    assert_eq!(edited.config_version, 2);
    assert!(s.update_application(app, Some(1), None).await.is_err());
    let restored = s.update_application(app, Some(2), None).await.unwrap();
    assert_eq!(restored.config_version, 3);
    assert!(!s.access_policy_current(&restored).await);
}

async fn start_session(f: &Fixture) -> (Uuid, OffsetDateTime) {
    let (s, app, owner) = (&f.store, &f.app, f.owner);
    let ws = app.workspace_id;
    let session = Uuid::new_v4();

    let context = AuditContext {
        user_id: Some(owner),
        user_name: Some("Owner".into()),
        device_name: None,
        runtime_session_id: Some("runtime".into()),
        client_type: Some("fixture".into()),
        application_id: Some(app.id),
        application_name: Some(app.name.clone()),
        application_type: Some(app.type_id.clone()),
        operation: Some("mysql.connect".into()),
        connection: None,
    };
    let now = OffsetDateTime::now_utc();
    s.start_connection_session(&StartConnectionSession {
        id: session,
        workspace_id: ws,
        user_id: Some(owner),
        resource_owner_user_id: owner,
        device_id: AgentId::new(),
        application_id: app.id,
        protocol: "mysql".into(),
        source_kind: "personal",
        config_version: 1,
        context,
        started_at: now,
    })
    .await
    .unwrap();
    (session, now)
}

#[tokio::test]
async fn durable_decisions_are_scoped_filtered_and_fail_closed() {
    let f = Fixture::new().await;
    let (s, app, owner) = (&f.store, &f.app, f.owner);
    f.publish(&s.start_policy_check(app).await.unwrap())
        .await
        .unwrap();
    let ws = app.workspace_id;
    let (session, now) = start_session(&f).await;
    let user = UserId::new();
    let decision = |sequence, denial| Decision {
        resource: None,
        app,
        session,
        workspace: ws,
        sequence,
        operation: "query",
        statement_kind: Some("SELECT"),
        review: None,
        fingerprint: "fixture-signature",
        denial,
    };
    assert!(s.record_operation(decision(1, None)).await.is_err());
    s.mark_connection_session_established(session, now)
        .await
        .unwrap();
    let allowed = s.record_operation(decision(1, None)).await.unwrap();
    assert!(s.record_operation(decision(1, None)).await.is_err());
    let denied = s
        .record_operation(decision(2, Some("WRITE_DENIED")))
        .await
        .unwrap();
    assert!(
        s.complete_operation(denied, "success", 1, 20, 1)
            .await
            .is_err()
    );
    assert!(
        s.operations(ws, Some(user), &Default::default())
            .await
            .is_err()
    );
    assert!(
        s.operations(WorkspaceId::new(), None, &Default::default())
            .await
            .unwrap()
            .is_empty()
    );
    let events = s
        .operations(ws, Some(owner), &Default::default())
        .await
        .unwrap();
    assert_eq!(events.len(), 2);
    assert_eq!(events[0].outcome, "not_sent");
    assert_eq!(events[1].outcome, "unknown");
    s.complete_operation(allowed, "success", 1, 42, 3)
        .await
        .unwrap();
    assert!(
        s.complete_operation(allowed, "interrupted", 0, 0, 4)
            .await
            .is_err()
    );
    s.operation_interrupted(allowed).await.unwrap();
    let filter = OperationFilter {
        id: Some(allowed),
        session_id: Some(session),
        runtime_session_id: Some("runtime".into()),
        outcome: Some("success".into()),
        reason: Some("ALLOWED".into()),
        policy_revision: Some(1),
        ..Default::default()
    };
    let selected = s.operations(ws, Some(owner), &filter).await.unwrap();
    assert_eq!(selected.len(), 1);
    assert!(selected[0].delivery_interrupted);
    assert_eq!(selected[0].bytes, Some(42));
    let column = denial::SqlResource::Column {
        table: "orders".into(),
        name: "private_note".into(),
    };
    let resource_id = s
        .record_operation(Decision {
            resource: Some(column.clone()),
            ..decision(3, Some("RESOURCE_DENIED"))
        })
        .await
        .unwrap();
    let encrypted: String =
        sqlx::query_scalar("SELECT resource_payload FROM operation_decisions WHERE id=$1")
            .bind(resource_id.to_string())
            .fetch_one(&f.pool)
            .await
            .unwrap();
    assert!(!encrypted.contains("private_note"));
    let filter = OperationFilter {
        id: Some(resource_id),
        ..Default::default()
    };
    let records = s.operations(ws, Some(owner), &filter).await.unwrap();
    let detail = records[0].denial_detail.as_ref().unwrap();
    assert_eq!(detail.source, "application");
    assert_eq!(detail.resource.as_ref(), Some(&column));
    assert!(s.operations(ws, Some(user), &filter).await.is_err());
    sqlx::query("UPDATE operation_decisions SET resource_nonce='invalid' WHERE id=$1")
        .bind(resource_id.to_string())
        .execute(&f.pool)
        .await
        .unwrap();
    let records = s.operations(ws, Some(owner), &filter).await.unwrap();
    assert!(
        records[0]
            .denial_detail
            .as_ref()
            .unwrap()
            .resource
            .is_none()
    );
    s.invalidate_catalog(app, "fixture-signature")
        .await
        .unwrap();
    assert!(s.record_operation(decision(4, None)).await.is_err());
    sqlx::query("UPDATE operation_decisions SET expires_at=0")
        .execute(&f.pool)
        .await
        .unwrap();
    assert!(
        s.operations(ws, Some(owner), &Default::default())
            .await
            .unwrap()
            .is_empty()
    );
    s.purge_operation_audits().await.unwrap();
    assert_eq!(
        sqlx::query_scalar::<_, i64>("SELECT COUNT(*) FROM operation_outcomes")
            .fetch_one(&f.pool)
            .await
            .unwrap(),
        0
    );
}

#[tokio::test]
async fn two_gateways_cannot_serve_one_database() {
    let dir = tempfile::tempdir().unwrap();
    let url = format!("sqlite://{}/control.db?mode=rwc", dir.path().display());
    let pool = connect_and_migrate(&url).await.unwrap();
    assert_eq!(
        sqlx::query_scalar::<_, i64>("PRAGMA synchronous")
            .fetch_one(&pool)
            .await
            .unwrap(),
        2
    );
    let first = lock_gateway(&pool).await.unwrap().unwrap();
    assert!(lock_gateway(&pool).await.is_err());
    drop(first);
    assert!(lock_gateway(&pool).await.unwrap().is_some());
}

#[tokio::test]
async fn failed_policy_write_does_not_disconnect_and_reenable_does_not_erase_revocation() {
    let f = Fixture::new().await;
    let (s, app) = (&f.store, &f.app);
    f.publish(&s.start_policy_check(app).await.unwrap())
        .await
        .unwrap();
    let device = AgentId::new();
    let mut first = s.watch_native_revocation(app.id, device, None);
    let mut other = s.watch_native_revocation(ConnectorId::new(), device, None);
    let disabled = ApplicationPolicy {
        enabled: false,
        ..app.policy.clone()
    };
    sqlx::raw_sql("CREATE TRIGGER fail_disable AFTER UPDATE OF policy ON applications BEGIN SELECT RAISE(ABORT,'test'); END;")
        .execute(&f.pool).await.unwrap();
    assert!(
        s.set_application_policy(app.workspace_id, app.id, &disabled, None)
            .await
            .is_err()
    );
    assert_eq!(
        first.try_recv(),
        Err(tokio::sync::oneshot::error::TryRecvError::Empty)
    );
    sqlx::query("DROP TRIGGER fail_disable")
        .execute(&f.pool)
        .await
        .unwrap();
    s.clone()
        .set_application_policy(app.workspace_id, app.id, &disabled, None)
        .await
        .unwrap();
    s.set_application_policy(app.workspace_id, app.id, &app.policy, None)
        .await
        .unwrap();
    let mut fresh = s.watch_native_revocation(app.id, device, None);
    assert_eq!(first.try_recv().unwrap(), "application_disabled");
    for rx in [&mut fresh, &mut other] {
        assert_eq!(
            rx.try_recv(),
            Err(tokio::sync::oneshot::error::TryRecvError::Empty)
        );
    }
    let mut edit = app.clone();
    edit.policy = disabled;
    s.update_application(&edit, Some(1), None).await.unwrap();
    assert_eq!(fresh.try_recv().unwrap(), "application_disabled");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn wal_writers_wait_outside_the_pool_and_cancel_cleanly() {
    use tokio::time::{Duration, timeout};
    let dir = tempfile::tempdir().unwrap();
    let f = Fixture::open(&format!("sqlite://{}/wal.db", dir.path().display())).await;
    let s = &f.store;
    f.publish(&s.start_policy_check(&f.app).await.unwrap())
        .await
        .unwrap();
    let mut sessions = vec![];
    for _ in 0..16 {
        let (session, now) = start_session(&f).await;
        s.mark_connection_session_established(session, now)
            .await
            .unwrap();
        sessions.push(session);
    }
    // Hold SQLite's only writer externally while many audit callers arrive.
    let mut lock = f.pool.begin().await.unwrap();
    sqlx::query("UPDATE agent_auth_guard SET observed_epoch=observed_epoch")
        .execute(&mut *lock)
        .await
        .unwrap();
    let mut jobs = tokio::task::JoinSet::new();
    let ready = std::sync::Arc::new(tokio::sync::Barrier::new(sessions.len() + 1));
    for session in sessions {
        let store = s.clone();
        let app = f.app.clone();
        let ready = ready.clone();
        jobs.spawn(async move {
            ready.wait().await;
            for sequence in 1..=12 {
                let id = store
                    .record_operation(Decision {
                        app: &app,
                        session,
                        sequence,
                        workspace: app.workspace_id,
                        operation: "query",
                        statement_kind: Some("SELECT"),
                        fingerprint: "fixture-signature",
                        resource: None,
                        review: None,
                        denial: None,
                    })
                    .await
                    .unwrap();
                store
                    .complete_operation(id, "success", 1, 12, 1)
                    .await
                    .unwrap();
            }
        });
    }
    ready.wait().await;
    // A queued write cancelled before admission must not outlive its caller.
    let mut cancelled = s.watch_native_revocation(f.app.id, AgentId::new(), None);
    let disabled = ApplicationPolicy {
        enabled: false,
        ..f.app.policy.clone()
    };
    assert!(
        timeout(
            Duration::from_millis(50),
            s.set_application_policy(f.app.workspace_id, f.app.id, &disabled, None)
        )
        .await
        .is_err()
    );
    let count = timeout(
        Duration::from_secs(1),
        sqlx::query_scalar::<_, i64>("SELECT count(*) FROM operation_decisions").fetch_one(&f.pool),
    )
    .await
    .unwrap()
    .unwrap();
    assert_eq!(count, 0);
    lock.rollback().await.unwrap();
    timeout(Duration::from_secs(10), async {
        while let Some(result) = jobs.join_next().await {
            result.unwrap();
        }
    })
    .await
    .unwrap();
    assert_eq!(
        cancelled.try_recv(),
        Err(tokio::sync::oneshot::error::TryRecvError::Empty)
    );
    let complete: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM operation_decisions d
         JOIN operation_outcomes o ON o.operation_id=d.id
         WHERE d.decision='allow' AND o.outcome='success'",
    )
    .fetch_one(&f.pool)
    .await
    .unwrap();
    assert_eq!(complete, 16 * 12);
}
