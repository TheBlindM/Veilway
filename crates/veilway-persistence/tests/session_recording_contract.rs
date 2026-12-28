use tempfile::tempdir;
use veilway_domain::{
    AgentId, AuditContext, BackpressureMode, ConnectionAuditContext, ConnectionSource, ConnectorId,
    RecordingKind, SessionActivityPayload, UserId, WorkspaceId, WorkspaceRole,
};
use veilway_persistence::{
    DatabaseStore, Keyring, MasterKey, connect_and_migrate,
    connection_audit::{
        ConnectionAuditFilter, ConnectionStatus, FinishConnectionSession, StartConnectionSession,
    },
    execution_logs::ExecutionLogPolicy,
    session_recording::{SessionActivityRecorder, TerminalStreamRecorder},
};

fn sample_context(
    ws: WorkspaceId,
    owner: UserId,
    app_id: ConnectorId,
    id: uuid::Uuid,
) -> AuditContext {
    AuditContext {
        user_id: Some(owner),
        user_name: Some("alice".into()),
        device_name: Some("macbook".into()),
        runtime_session_id: None,
        client_type: Some("claude-code".into()),
        application_id: Some(app_id),
        application_name: Some("prod-mysql".into()),
        application_type: Some("mysql-tunnel".into()),
        operation: Some("mysql.connect".into()),
        connection: Some(ConnectionAuditContext {
            id,
            config_version: 1,
            credential_versions: Default::default(),
            source: ConnectionSource::Personal { workspace_id: ws },
            resource_owner_user_id: owner,
            close_reason: None,
            budget_scope: None,
            established: Some(true),
            http_request: None,
            jumpserver_asset: None,
        }),
    }
}

#[tokio::test]
async fn first_class_session_activity_and_keyring_rotation_roundtrip() {
    let dir = tempdir().unwrap();
    let pool = connect_and_migrate("sqlite::memory:").await.unwrap();
    let old_key = MasterKey::generate_ephemeral();
    let store = DatabaseStore::with_keyring(pool.clone(), Keyring::from_single(old_key.clone()))
        .with_recording_dir(dir.path().join("recordings"));

    let ws = WorkspaceId::new();
    let owner = UserId::new();
    let app_id = ConnectorId::new();
    let device_id = AgentId::new();
    let session_id = uuid::Uuid::new_v4();
    let now = time::OffsetDateTime::now_utc();
    let ctx = sample_context(ws, owner, app_id, session_id);

    let guard = store.track_active_session(session_id);
    store
        .start_connection_session(&StartConnectionSession {
            id: session_id,
            workspace_id: ws,
            user_id: Some(owner),
            resource_owner_user_id: owner,
            device_id,
            application_id: app_id,
            protocol: "mysql".into(),
            source_kind: "personal",
            config_version: 1,
            context: ctx.clone(),
            started_at: now,
        })
        .await
        .unwrap();

    // While live in-process, session reports `active`.
    let active_rows = store
        .connection_audit(
            ws,
            &ConnectionAuditFilter {
                status: Some(ConnectionStatus::Active),
                ..Default::default()
            },
            None,
        )
        .await
        .unwrap();
    assert_eq!(active_rows.len(), 1);
    assert_eq!(active_rows[0].status, ConnectionStatus::Active);

    store
        .mark_connection_session_established(session_id, now)
        .await
        .unwrap();

    let policy = ExecutionLogPolicy::default();
    let recorder = SessionActivityRecorder::start(store.clone(), ws, session_id, "mysql", &policy);
    let emitter = recorder.emitter();
    emitter
        .emit_async(SessionActivityPayload::MysqlQuery {
            sql: "SELECT id, email FROM users WHERE id = 1".into(),
            truncated: false,
            database: Some("app".into()),
            status: "ok".into(),
            affected_rows: None,
            error_code: None,
            error_message: None,
            latency_ms: Some(12),
        })
        .await
        .unwrap();
    drop(emitter);
    let stats = recorder.finish().await;
    assert_eq!(stats.item_count, 1);
    assert!(stats.size_bytes > 0);
    assert!(!stats.write_failed);

    store
        .finish_connection_session(&FinishConnectionSession {
            id: session_id,
            status: ConnectionStatus::Closed,
            context: ctx,
            ended_at: now,
            close_reason: "closed".into(),
            budget_scope: None,
            duration_ms: 42,
            bytes_in: 120,
            bytes_out: 480,
            activity_count: stats.item_count,
            dropped_events: stats.dropped_events,
            observer_degraded: stats.degraded,
            has_recording: stats.recording_id.is_some(),
            recording_bytes: stats.size_bytes,
            recording_expires_at: stats.expires_at,
        })
        .await
        .unwrap();
    drop(guard);

    // Rotate master key and verify old recording still decrypts with VEILWAY_MASTER_KEY_OLD.
    let new_key = MasterKey::generate_ephemeral();
    let rotated = DatabaseStore::with_keyring(pool, Keyring::new(new_key, vec![old_key]))
        .with_recording_dir(dir.path().join("recordings"));

    let detail = rotated
        .connection_audit(ws, &ConnectionAuditFilter::default(), Some(session_id))
        .await
        .unwrap();
    assert_eq!(detail.len(), 1);
    assert_eq!(detail[0].protocol, "mysql");
    assert_eq!(detail[0].activity_count, 1);
    assert!(detail[0].has_recording);
    assert_eq!(detail[0].recordings.len(), 1);
    assert_eq!(detail[0].recordings[0].kind, RecordingKind::Activity);

    let page = rotated
        .read_session_activities(ws, session_id, None, 0, 50)
        .await
        .unwrap();
    assert_eq!(page.total, 1);
    match &page.events[0].payload {
        SessionActivityPayload::MysqlQuery {
            sql, latency_ms, ..
        } => {
            assert_eq!(sql, "SELECT id, email FROM users WHERE id = 1");
            assert_eq!(*latency_ms, Some(12));
        }
        other => panic!("unexpected payload: {other:?}"),
    }
}

#[tokio::test]
async fn terminal_recording_reassembles_utf8_and_exports_asciicast() {
    let dir = tempdir().unwrap();
    let pool = connect_and_migrate("sqlite::memory:").await.unwrap();
    let store =
        DatabaseStore::with_keyring(pool, Keyring::from_single(MasterKey::generate_ephemeral()))
            .with_recording_dir(dir.path().join("recordings"));

    let ws = WorkspaceId::new();
    let owner = UserId::new();
    let app_id = ConnectorId::new();
    let session_id = uuid::Uuid::new_v4();
    let now = time::OffsetDateTime::now_utc();
    store
        .start_connection_session(&StartConnectionSession {
            id: session_id,
            workspace_id: ws,
            user_id: Some(owner),
            resource_owner_user_id: owner,
            device_id: AgentId::new(),
            application_id: app_id,
            protocol: "ssh".into(),
            source_kind: "personal",
            config_version: 1,
            context: sample_context(ws, owner, app_id, session_id),
            started_at: now,
        })
        .await
        .unwrap();

    let policy = ExecutionLogPolicy {
        record_terminal_output: true,
        backpressure_mode: BackpressureMode::Strict,
        minimum_role: WorkspaceRole::Owner,
        ..Default::default()
    };
    let mut term = TerminalStreamRecorder::start(
        store.clone(),
        ws,
        session_id,
        "shell#1".into(),
        120,
        40,
        "xterm-256color".into(),
        &policy,
    )
    .unwrap();
    let rec_id = term.recording_id();
    let utf8_bytes = "你好 Veilway\r\n".as_bytes();
    term.record_output(false, &utf8_bytes[..2]).await.unwrap();
    term.record_output(false, &utf8_bytes[2..]).await.unwrap();
    term.record_resize(140, 44).await.unwrap();
    let stats = term.finish().await;
    assert_eq!(stats.recording_id, Some(rec_id));
    assert_eq!(stats.item_count, 3); // header + output + resize

    let payload = store
        .read_terminal_recording(ws, session_id, rec_id, None)
        .await
        .unwrap();
    assert_eq!(payload.frames.len(), 3);

    let cast = store
        .export_terminal_asciicast(ws, session_id, rec_id, None)
        .await
        .unwrap();
    let lines: Vec<&str> = cast.lines().collect();
    assert_eq!(lines.len(), 3);
    assert!(lines[0].contains("\"version\":2"));
    assert!(lines[0].contains("\"width\":120"));
    assert!(lines[1].contains("你好 Veilway"));
    assert!(lines[2].contains("\"140x44\""));
}

#[tokio::test]
async fn interrupted_sessions_reconcile_to_end_unknown_on_startup() {
    let pool = connect_and_migrate("sqlite::memory:").await.unwrap();
    let store =
        DatabaseStore::with_keyring(pool, Keyring::from_single(MasterKey::generate_ephemeral()));
    let ws = WorkspaceId::new();
    let owner = UserId::new();
    let app_id = ConnectorId::new();
    let session_id = uuid::Uuid::new_v4();
    store
        .start_connection_session(&StartConnectionSession {
            id: session_id,
            workspace_id: ws,
            user_id: Some(owner),
            resource_owner_user_id: owner,
            device_id: AgentId::new(),
            application_id: app_id,
            protocol: "postgres".into(),
            source_kind: "personal",
            config_version: 1,
            context: sample_context(ws, owner, app_id, session_id),
            started_at: time::OffsetDateTime::now_utc(),
        })
        .await
        .unwrap();

    // Without an in-process guard, reading immediately treats unclosed row as end_unknown.
    let rows = store
        .connection_audit(
            ws,
            &ConnectionAuditFilter {
                status: Some(ConnectionStatus::EndUnknown),
                ..Default::default()
            },
            None,
        )
        .await
        .unwrap();
    assert_eq!(rows.len(), 1);

    // Startup reconciliation permanently stamps `gateway_interrupted`.
    let reconciled = store.mark_interrupted_connection_sessions().await.unwrap();
    assert_eq!(reconciled, 1);
    let after = store
        .connection_audit(ws, &ConnectionAuditFilter::default(), Some(session_id))
        .await
        .unwrap();
    assert_eq!(after[0].status, ConnectionStatus::EndUnknown);
    assert_eq!(
        after[0].close_reason.as_deref(),
        Some("gateway_interrupted")
    );
}

#[tokio::test]
async fn full_content_is_separate_encrypted_scoped_and_pageable() {
    use base64::{Engine, engine::general_purpose::STANDARD};
    let dir = tempdir().unwrap();
    let pool = connect_and_migrate("sqlite::memory:").await.unwrap();
    let old = MasterKey::generate_ephemeral();
    let store = DatabaseStore::with_keyring(pool.clone(), Keyring::from_single(old.clone()))
        .with_recording_dir(dir.path().to_owned());
    let session = uuid::Uuid::new_v4();
    let ws = WorkspaceId::new();
    let owner = UserId::new();
    let app = ConnectorId::new();
    store
        .start_connection_session(&StartConnectionSession {
            id: session,
            workspace_id: ws,
            user_id: Some(owner),
            resource_owner_user_id: owner,
            device_id: AgentId::new(),
            application_id: app,
            protocol: "mysql".into(),
            source_kind: "personal",
            config_version: 1,
            context: sample_context(ws, owner, app, session),
            started_at: time::OffsetDateTime::now_utc(),
        })
        .await
        .unwrap();
    let policy = ExecutionLogPolicy {
        record_protocol_content: true,
        max_summary_bytes: 256,
        backpressure_mode: BackpressureMode::Strict,
        ..Default::default()
    };
    let recorder = SessionActivityRecorder::start(store.clone(), ws, session, "mysql", &policy);
    let marker = b"test-content-body-not-in-metadata";
    let binary: Vec<u8> = (0..=255u8).cycle().take(1_123_456).collect();
    {
        let a = recorder.emitter().with_content();
        let b = a.with_content();
        a.record_content("sql", marker).await.unwrap();
        b.record_content("mysql", b"other").await.unwrap();
        a.record_content("mysql", &binary[..101]).await.unwrap();
        a.record_content("mysql", &binary[101..]).await.unwrap();
        for emitter in [a, b] {
            emitter
                .emit_async(SessionActivityPayload::ProtocolOperation {
                    operation: "query".into(),
                    summary: "SELECT".into(),
                    truncated: false,
                })
                .await
                .unwrap();
        }
    }
    let stats = recorder.finish().await;
    assert!(!stats.write_failed);
    assert_eq!((stats.item_count, stats.dropped_events), (2, 0));
    let store = DatabaseStore::with_keyring(
        pool.clone(),
        Keyring::new(MasterKey::generate_ephemeral(), vec![old]),
    )
    .with_recording_dir(dir.path().to_owned());
    let page = store
        .read_session_activities(ws, session, None, 0, 10)
        .await
        .unwrap();
    assert_eq!(page.total, 2);
    let content = page.events[0].content.as_ref().unwrap();
    assert_ne!(content.id, page.events[1].content.as_ref().unwrap().id);
    assert_eq!(content.bytes, (binary.len() + marker.len()) as u64);
    let records = store.list_session_recordings(ws, session).await.unwrap();
    assert_eq!(records.len(), 2);
    for artifact in &records {
        let path = dir
            .path()
            .join(session.to_string())
            .join(format!("{}.vwrec", artifact.id));
        let text = std::fs::read_to_string(path).unwrap();
        assert!(!text.contains(std::str::from_utf8(marker).unwrap()));
        assert!(!text.contains(&STANDARD.encode(marker)));
    }
    assert!(
        store
            .read_session_content(WorkspaceId::new(), session, None, content.id, 0)
            .await
            .is_err()
    );
    assert!(
        store
            .read_session_content(ws, session, Some(UserId::new()), content.id, 0)
            .await
            .is_err()
    );
    assert!(
        store
            .read_session_content(ws, uuid::Uuid::new_v4(), None, content.id, 0)
            .await
            .is_err()
    );
    let mut next = Some(0);
    let mut index = 0;
    let mut pages = 0;
    let mut output = Vec::new();
    while let Some(cursor) = next {
        let page = store
            .read_session_content(ws, session, None, content.id, cursor)
            .await
            .unwrap();
        pages += 1;
        for chunk in page.chunks {
            assert_eq!(chunk.index, index);
            index += 1;
            assert_eq!(chunk.id, content.id);
            let data = STANDARD.decode(chunk.data).unwrap();
            if chunk.stream == "sql" {
                assert_eq!(data, marker);
            } else {
                assert_eq!(chunk.stream, "mysql");
                output.extend(data);
            }
        }
        next = page.next;
    }
    assert!(pages > 1);
    assert_eq!(index, content.chunks);
    assert_eq!(output, binary);
    sqlx::query("UPDATE session_recordings SET expires_at=0")
        .execute(&pool)
        .await
        .unwrap();
    assert!(
        store
            .read_session_content(ws, session, None, content.id, 0)
            .await
            .is_err()
    );
    assert_eq!(store.purge_expired_recordings(100).await.unwrap(), 2);
    assert!(!dir.path().join(session.to_string()).exists());
}

#[tokio::test]
async fn upgrade_from_0048_preserves_access_and_does_not_opt_into_content() {
    check_upgrade(48).await;
}

#[tokio::test]
async fn upgrade_from_0049_preserves_pending_onboarding_and_access() {
    check_upgrade(49).await;
}

async fn check_upgrade(version: i64) {
    use sqlx::migrate::Migrate;

    sqlx::any::install_default_drivers();
    let pool = sqlx::any::AnyPoolOptions::new()
        .max_connections(1)
        .connect("sqlite::memory:")
        .await
        .unwrap();
    let migrations = sqlx::migrate!("./migrations");
    // Use SQLx's actual ledger so duplicate versions and checksum mismatches fail.
    {
        let mut conn = pool.acquire().await.unwrap();
        conn.ensure_migrations_table().await.unwrap();
        for m in migrations.iter().filter(|m| m.version <= version) {
            conn.apply(m).await.unwrap();
        }
    }
    let ws = WorkspaceId::new();
    sqlx::query("INSERT INTO workspaces(id,slug,display_name,created_at) VALUES ($1,'upgrade','Upgrade','2026-01-01')")
        .bind(ws.to_string()).execute(&pool).await.unwrap();
    sqlx::query("INSERT INTO workspace_log_policies(workspace_id,enabled,retention_days,max_body_bytes,minimum_role,record_terminal_output)
        VALUES($1,1,14,8192,'owner',1)").bind(ws.to_string()).execute(&pool).await.unwrap();
    sqlx::query("INSERT INTO applications(id,workspace_id,name,type_id,config_schema_version,config,operations,policy,config_version,connection_state,created_at,updated_at)
        VALUES ('old',$1,'Orders','mysql-tunnel',1,'{}','[]','{}',7,'{}','2026-01-01','2026-01-01')")
        .bind(ws.to_string()).execute(&pool).await.unwrap();
    if version == 49 {
        sqlx::query(
            "INSERT INTO local_users(id,username,display_name,password_hash,created_at)
            VALUES('owner','owner','Owner','fixture',0)",
        )
        .execute(&pool)
        .await
        .unwrap();
        sqlx::query("INSERT INTO onboarding_batches
            (id,workspace_id,user_id,installation_id,device_name,client_type,items_json,created_at,expires_at)
            VALUES('batch',$1,'owner','device','laptop','cli','[]',0,1800)")
            .bind(ws.to_string()).execute(&pool).await.unwrap();
    }
    migrations.run(&pool).await.unwrap();
    migrations.run(&pool).await.unwrap();
    if version == 49 {
        let status: String =
            sqlx::query_scalar("SELECT status FROM onboarding_batches WHERE id='batch'")
                .fetch_one(&pool)
                .await
                .unwrap();
        assert_eq!(status, "pending");
    }
    let mode: String = sqlx::query_scalar("SELECT json_extract(policy_json,'$.kind') FROM application_policy_versions WHERE application_id='old' AND revision=7")
        .fetch_one(&pool).await.unwrap();
    assert_eq!(mode, "transparent");
    let store = DatabaseStore::new(pool);
    let mut policy = store.execution_log_policy(ws).await.unwrap();
    assert_eq!(policy.retention_days, 14);
    assert!(policy.record_protocol_activity && policy.record_terminal_output);
    assert!(!policy.record_protocol_content);
    assert_eq!(policy.recording_quota_mib, 1024);
    policy.record_protocol_content = true;
    policy.recording_quota_mib = 0;
    assert!(
        store
            .update_execution_log_policy(ws, None, &policy)
            .await
            .is_err()
    );
    policy.recording_quota_mib = 32;
    store
        .update_execution_log_policy(ws, None, &policy)
        .await
        .unwrap();
    let saved = store.execution_log_policy(ws).await.unwrap();
    assert!(saved.record_protocol_content);
    assert_eq!(saved.recording_quota_mib, 32);
}

#[tokio::test]
async fn recording_budget_is_shared_and_reclaimed_after_expiry() {
    let dir = tempdir().unwrap();
    let pool = connect_and_migrate("sqlite::memory:").await.unwrap();
    let store = DatabaseStore::with_keyring(
        pool.clone(),
        Keyring::from_single(MasterKey::generate_ephemeral()),
    )
    .with_recording_dir(dir.path().to_owned());
    let ws = WorkspaceId::new();
    let owner = UserId::new();
    let app = ConnectorId::new();
    let session = uuid::Uuid::new_v4();
    store
        .start_connection_session(&StartConnectionSession {
            id: session,
            workspace_id: ws,
            user_id: Some(owner),
            resource_owner_user_id: owner,
            device_id: AgentId::new(),
            application_id: app,
            protocol: "mysql".into(),
            source_kind: "personal",
            config_version: 1,
            context: sample_context(ws, owner, app, session),
            started_at: time::OffsetDateTime::now_utc(),
        })
        .await
        .unwrap();
    let mut policy = ExecutionLogPolicy::default();
    assert!(!policy.record_terminal_output);
    let summary = SessionActivityRecorder::start(store.clone(), ws, session, "mysql", &policy);
    assert!(summary.emitter().server_stream().is_none());
    summary
        .emitter()
        .with_content()
        .record_content("sql", b"private")
        .await
        .unwrap();
    assert_eq!(summary.finish().await.size_bytes, 0);
    policy.recording_quota_mib = 1;
    policy.record_protocol_content = true;
    let record = |policy: ExecutionLogPolicy| {
        let recorder = SessionActivityRecorder::start(store.clone(), ws, session, "mysql", &policy);
        async move {
            recorder
                .emitter()
                .with_content()
                .record_content("mysql", &vec![42; 448 * 1024])
                .await
                .unwrap();
            recorder.finish().await
        }
    };
    let (a, b) = tokio::join!(record(policy.clone()), record(policy.clone()));
    let size = a.size_bytes + b.size_bytes;
    assert!(size > 700_000 && size <= 1024 * 1024, "{a:?} {b:?}");
    assert!(a.degraded || b.degraded);
    assert!(!a.write_failed && !b.write_failed);
    let usage =
        || sqlx::query_scalar::<_, i64>("SELECT bytes FROM recording_usage").fetch_one(&pool);
    assert_eq!(usage().await.unwrap(), size as i64);
    policy.backpressure_mode = BackpressureMode::Strict;
    let strict = record(policy.clone()).await;
    assert!(strict.write_failed);
    // Closing both writers releases block slack. The strict writer may fit a final frame.
    let size = size + strict.size_bytes;
    assert!(size <= 1024 * 1024);
    sqlx::query("UPDATE session_recordings SET ended_at=NULL, reserved_bytes=123")
        .execute(&pool)
        .await
        .unwrap();
    store.reconcile_recording_sizes().await.unwrap();
    assert_eq!(usage().await.unwrap(), size as i64);
    sqlx::query("UPDATE session_recordings SET expires_at=0")
        .execute(&pool)
        .await
        .unwrap();
    store.purge_expired_recordings(100).await.unwrap();
    assert_eq!(usage().await.unwrap(), 0);
    assert!(!record(policy).await.write_failed);
}
