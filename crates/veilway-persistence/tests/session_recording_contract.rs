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
