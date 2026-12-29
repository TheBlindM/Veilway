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

#[tokio::test]
async fn migration_0050_preserves_defaults_rejects_protocol_content_and_backfills_usage() {
    use sqlx::{Connection, Executor};

    let dir = tempdir().unwrap();
    let db_path = dir.path().join("upgrade-0050.db");
    let db_url = format!("sqlite://{}?mode=rwc", db_path.display());

    // Apply all migrations prior to 0050, seed legacy policy + recording rows, then upgrade via connect_and_migrate.
    {
        let mut conn = sqlx::sqlite::SqliteConnection::connect(&db_url)
            .await
            .unwrap();
        let mut entries: Vec<_> =
            std::fs::read_dir(concat!(env!("CARGO_MANIFEST_DIR"), "/migrations"))
                .unwrap()
                .filter_map(Result::ok)
                .filter(|e| {
                    let name = e.file_name().to_string_lossy().into_owned();
                    name.ends_with(".sql") && name.as_str() < "0050_"
                })
                .collect();
        entries.sort_by_key(|e| e.file_name());
        conn.execute(
            "CREATE TABLE _sqlx_migrations (
                version BIGINT PRIMARY KEY,
                description TEXT NOT NULL,
                installed_on TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
                success BOOLEAN NOT NULL,
                checksum BLOB NOT NULL,
                execution_time BIGINT NOT NULL
            );",
        )
        .await
        .unwrap();
        for entry in entries {
            let file_name = entry.file_name().to_string_lossy().into_owned();
            let (ver_str, desc_raw) = file_name.trim_end_matches(".sql").split_once('_').unwrap();
            let version: i64 = ver_str.parse().unwrap();
            let description = desc_raw.replace('_', " ");
            let sql = std::fs::read_to_string(entry.path()).unwrap();
            use sha2::{Digest, Sha384};
            let checksum = Sha384::digest(sql.as_bytes()).to_vec();
            conn.execute(sql.as_str()).await.unwrap();
            sqlx::query(
                "INSERT INTO _sqlx_migrations (version, description, success, checksum, execution_time)
                 VALUES (?1, ?2, 1, ?3, 1)",
            )
            .bind(version)
            .bind(description)
            .bind(checksum)
            .execute(&mut conn)
            .await
            .unwrap();
        }

        let legacy_ws = WorkspaceId::new();
        let legacy_session = uuid::Uuid::new_v4();
        let legacy_rec = uuid::Uuid::new_v4();
        sqlx::query("INSERT INTO workspaces (id, slug, display_name, created_at) VALUES (?1, 'legacy-ws', 'Legacy', '2026-12-01T00:00:00Z')")
            .bind(legacy_ws.to_string())
            .execute(&mut conn)
            .await
            .unwrap();
        sqlx::query(
            "INSERT INTO workspace_log_policies (workspace_id, enabled, retention_days, max_body_bytes, minimum_role)
             VALUES (?1, 1, 14, 16384, 'owner')",
        )
        .bind(legacy_ws.to_string())
        .execute(&mut conn)
        .await
        .unwrap();
        sqlx::query(
            "INSERT INTO connection_sessions (
                id, workspace_id, resource_owner_user_id, device_id, application_id, protocol,
                source_kind, config_version, status, started_at, context_json
             ) VALUES (?1, ?2, ?3, ?4, ?5, 'ssh', 'personal', 1, 'closed', '2026-12-01T00:00:00Z', '{}')",
        )
        .bind(legacy_session.to_string())
        .bind(legacy_ws.to_string())
        .bind(UserId::new().to_string())
        .bind(AgentId::new().to_string())
        .bind(ConnectorId::new().to_string())
        .execute(&mut conn)
        .await
        .unwrap();
        sqlx::query(
            "INSERT INTO session_recordings (
                id, session_id, workspace_id, kind, format, storage_rel_path, key_fingerprint,
                size_bytes, item_count, duration_ms, started_at, ended_at, expires_at
             ) VALUES (?1, ?2, ?3, 'terminal', 'terminal_v1', 'legacy/rec.vwrec', 'fp', 12345, 5, 100, '2026-12-01T00:00:00Z', '2026-12-01T00:01:00Z', 4102444800)",
        )
        .bind(legacy_rec.to_string())
        .bind(legacy_session.to_string())
        .bind(legacy_ws.to_string())
        .execute(&mut conn)
        .await
        .unwrap();
    }

    let pool = connect_and_migrate(&db_url).await.unwrap();
    let store = DatabaseStore::with_keyring(
        pool.clone(),
        Keyring::from_single(MasterKey::generate_ephemeral()),
    );

    let legacy_ws_str: String =
        sqlx::query_scalar("SELECT id FROM workspaces WHERE slug = 'legacy-ws'")
            .fetch_one(&pool)
            .await
            .unwrap();
    let legacy_ws: WorkspaceId = legacy_ws_str.parse().unwrap();
    let upgraded_policy = store.execution_log_policy(legacy_ws).await.unwrap();
    assert!(upgraded_policy.enabled);
    assert!(upgraded_policy.record_protocol_activity);
    assert!(upgraded_policy.record_terminal_output);
    assert_eq!(upgraded_policy.recording_quota_mib, 1024);

    let backfilled_bytes: i64 =
        sqlx::query_scalar("SELECT bytes FROM recording_usage WHERE workspace_id = $1")
            .bind(legacy_ws.to_string())
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(backfilled_bytes, 12_345);

    // Brand-new scopes also default to both recordings ON and 1024 MiB quota,
    // and unknown fields like `record_protocol_content` are rejected.
    let fresh_policy = store
        .execution_log_policy(WorkspaceId::new())
        .await
        .unwrap();
    assert!(fresh_policy.record_protocol_activity);
    assert!(fresh_policy.record_terminal_output);
    assert_eq!(fresh_policy.recording_quota_mib, 1024);

    let with_forbidden_content = serde_json::json!({
        "enabled": true,
        "retention_days": 7,
        "max_body_bytes": 16384,
        "minimum_role": "owner",
        "record_protocol_activity": true,
        "record_terminal_output": true,
        "record_protocol_content": true,
        "recording_quota_mib": 1024
    });
    assert!(serde_json::from_value::<ExecutionLogPolicy>(with_forbidden_content).is_err());

    let mut invalid_zero = fresh_policy.clone();
    invalid_zero.recording_quota_mib = 0;
    assert!(
        store
            .update_execution_log_policy(legacy_ws, None, &invalid_zero)
            .await
            .is_err()
    );
    let mut invalid_huge = fresh_policy.clone();
    invalid_huge.recording_quota_mib = 1_048_577;
    assert!(
        store
            .update_execution_log_policy(legacy_ws, None, &invalid_huge)
            .await
            .is_err()
    );
    let mut valid_custom = fresh_policy;
    valid_custom.recording_quota_mib = 2048;
    store
        .update_execution_log_policy(legacy_ws, None, &valid_custom)
        .await
        .unwrap();
    assert_eq!(
        store
            .execution_log_policy(legacy_ws)
            .await
            .unwrap()
            .recording_quota_mib,
        2048
    );
}

#[tokio::test]
async fn scoped_recording_quota_enforces_block_reservation_backpressure_and_purge_release() {
    let dir = tempdir().unwrap();
    let rec_dir = dir.path().join("recordings");
    let pool = connect_and_migrate("sqlite::memory:").await.unwrap();
    let store = DatabaseStore::with_keyring(
        pool.clone(),
        Keyring::from_single(MasterKey::generate_ephemeral()),
    )
    .with_recording_dir(rec_dir.clone());

    let owner = store
        .initialize_local_user("quota-owner", "Quota Owner", "$argon2id$fixture")
        .await
        .unwrap();
    let ws = store
        .get_workspace_by_slug(&format!("ws-{}", owner.id))
        .await
        .unwrap()
        .id;

    let mut best_effort_policy = ExecutionLogPolicy {
        recording_quota_mib: 1,
        backpressure_mode: BackpressureMode::BestEffort,
        ..Default::default()
    };
    store
        .update_execution_log_policy(ws, Some(owner.id), &best_effort_policy)
        .await
        .unwrap();

    let app_id = ConnectorId::new();
    let session_1 = uuid::Uuid::new_v4();
    store
        .start_connection_session(&StartConnectionSession {
            id: session_1,
            workspace_id: ws,
            user_id: Some(owner.id),
            resource_owner_user_id: owner.id,
            device_id: AgentId::new(),
            application_id: app_id,
            protocol: "ssh".into(),
            source_kind: "personal",
            config_version: 1,
            context: sample_context(ws, owner.id, app_id, session_1),
            started_at: time::OffsetDateTime::now_utc(),
        })
        .await
        .unwrap();

    // Activity + terminal streams share the same 1 MiB (1,048,576 B) workspace quota.
    let act_rec =
        SessionActivityRecorder::start(store.clone(), ws, session_1, "ssh", &best_effort_policy);
    let emitter = act_rec.emitter();
    let big_cmd = "x".repeat(8 * 1024);
    for _ in 0..40 {
        emitter
            .emit_async(SessionActivityPayload::SshExec {
                channel_id: 1,
                command: big_cmd.clone(),
                truncated: false,
                pty: false,
                exit_status: Some(0),
                exit_signal: None,
                bytes_out: 8192,
                latency_ms: 1,
            })
            .await
            .unwrap();
    }
    drop(emitter);
    let act_stats = act_rec.finish().await;
    assert!(!act_stats.write_failed);
    assert!(act_stats.size_bytes > 200 * 1024);

    let mut term_rec = TerminalStreamRecorder::start(
        store.clone(),
        ws,
        session_1,
        "shell#1".into(),
        80,
        24,
        "xterm-256color".into(),
        &best_effort_policy,
    )
    .unwrap();
    let chunk = vec![b'A'; 16 * 1024];
    for _ in 0..80 {
        term_rec.record_output(false, &chunk).await.unwrap();
    }
    let term_stats = term_rec.finish().await;
    assert!(!term_stats.write_failed);
    assert!(
        term_stats.dropped_events > 0,
        "best_effort must count dropped frames past 1 MiB quota"
    );
    assert!(act_stats.size_bytes + term_stats.size_bytes <= 1_048_576);

    let outstanding_reserved: i64 = sqlx::query_scalar(
        "SELECT COALESCE(SUM(reserved_bytes), 0) FROM session_recordings WHERE workspace_id = $1",
    )
    .bind(ws.to_string())
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(
        outstanding_reserved, 0,
        "normal finish must release unused block reservation"
    );

    let tracked_usage: i64 =
        sqlx::query_scalar("SELECT bytes FROM recording_usage WHERE workspace_id = $1")
            .bind(ws.to_string())
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(
        tracked_usage as u64,
        act_stats.size_bytes + term_stats.size_bytes
    );

    // Recorded prefix before exhaustion must remain contiguous and decryptable (zero holes).
    let term_payload = store
        .read_terminal_recording(
            ws,
            session_1,
            term_stats.recording_id.unwrap(),
            Some(owner.id),
        )
        .await
        .unwrap();
    assert_eq!(term_payload.frames.len() as u64, term_stats.item_count);

    // Starting a BestEffort recorder when quota is already saturated must not leave empty 0-item rows.
    let session_full = uuid::Uuid::new_v4();
    store
        .start_connection_session(&StartConnectionSession {
            id: session_full,
            workspace_id: ws,
            user_id: Some(owner.id),
            resource_owner_user_id: owner.id,
            device_id: AgentId::new(),
            application_id: app_id,
            protocol: "mysql".into(),
            source_kind: "personal",
            config_version: 1,
            context: sample_context(ws, owner.id, app_id, session_full),
            started_at: time::OffsetDateTime::now_utc(),
        })
        .await
        .unwrap();
    let full_rec = SessionActivityRecorder::start(
        store.clone(),
        ws,
        session_full,
        "mysql",
        &best_effort_policy,
    );
    let full_emitter = full_rec.emitter();
    full_emitter
        .emit_async(SessionActivityPayload::MysqlQuery {
            sql: "SELECT ".to_owned() + &"y".repeat(12 * 1024),
            truncated: false,
            database: None,
            status: "ok".into(),
            affected_rows: None,
            error_code: None,
            error_message: None,
            latency_ms: Some(1),
        })
        .await
        .unwrap();
    drop(full_emitter);
    let full_stats = full_rec.finish().await;
    assert_eq!(full_stats.recording_id, None);
    assert_eq!(full_stats.item_count, 0);
    assert!(full_stats.dropped_events >= 1);

    // Strict mode on an exhausted quota must signal audit_write_failed immediately.
    best_effort_policy.backpressure_mode = BackpressureMode::Strict;
    store
        .update_execution_log_policy(ws, Some(owner.id), &best_effort_policy)
        .await
        .unwrap();
    let session_strict = uuid::Uuid::new_v4();
    store
        .start_connection_session(&StartConnectionSession {
            id: session_strict,
            workspace_id: ws,
            user_id: Some(owner.id),
            resource_owner_user_id: owner.id,
            device_id: AgentId::new(),
            application_id: app_id,
            protocol: "mysql".into(),
            source_kind: "personal",
            config_version: 1,
            context: sample_context(ws, owner.id, app_id, session_strict),
            started_at: time::OffsetDateTime::now_utc(),
        })
        .await
        .unwrap();
    let strict_rec = SessionActivityRecorder::start(
        store.clone(),
        ws,
        session_strict,
        "mysql",
        &best_effort_policy,
    );
    let strict_emitter = strict_rec.emitter();
    let mut saw_strict_err = false;
    for _ in 0..8 {
        if strict_emitter
            .emit_async(SessionActivityPayload::MysqlQuery {
                sql: "SELECT ".to_owned() + &"z".repeat(12 * 1024),
                truncated: false,
                database: None,
                status: "ok".into(),
                affected_rows: None,
                error_code: None,
                error_message: None,
                latency_ms: Some(1),
            })
            .await
            == Err("audit_write_failed")
        {
            saw_strict_err = true;
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
    }
    drop(strict_emitter);
    let strict_stats = strict_rec.finish().await;
    assert!(saw_strict_err || strict_stats.write_failed);
    assert!(strict_stats.write_failed);

    // Expiring and purging prior recordings releases `recording_usage` back to 0.
    sqlx::query("UPDATE session_recordings SET expires_at = 1 WHERE workspace_id = $1")
        .bind(ws.to_string())
        .execute(&pool)
        .await
        .unwrap();
    let purged = store.purge_expired_recordings(100).await.unwrap();
    assert!(purged >= 2);
    let usage_after_purge: i64 =
        sqlx::query_scalar("SELECT bytes FROM recording_usage WHERE workspace_id = $1")
            .bind(ws.to_string())
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(usage_after_purge, 0);
}

#[tokio::test]
async fn startup_reconciliation_recovers_crashed_unclosed_recordings_and_enforces_gateway_lock() {
    let dir = tempdir().unwrap();
    let db_path = dir.path().join("reconcile.db");
    let db_url = format!("sqlite://{}?mode=rwc", db_path.display());
    let rec_dir = dir.path().join("recordings");
    let pool = connect_and_migrate(&db_url).await.unwrap();

    // Gateway sidecar lock prevents two gateway processes from racing startup reconciliation.
    let lease_1 = veilway_persistence::lock_gateway(&pool).await.unwrap();
    assert!(lease_1.is_some());
    assert!(veilway_persistence::lock_gateway(&pool).await.is_err());

    let store = DatabaseStore::with_keyring(
        pool.clone(),
        Keyring::from_single(MasterKey::generate_ephemeral()),
    )
    .with_recording_dir(rec_dir.clone());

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
            protocol: "ssh".into(),
            source_kind: "personal",
            config_version: 1,
            context: sample_context(ws, owner, app_id, session_id),
            started_at: time::OffsetDateTime::now_utc(),
        })
        .await
        .unwrap();

    // Create one real recording file, then simulate a process crash before close
    // (leaving `ended_at = NULL`, `size_bytes = 0`, `item_count = 0`, `reserved_bytes = 65536`),
    // plus a second crashed row whose file never reached disk (`reserved_bytes = 65536`).
    let mut term = TerminalStreamRecorder::start(
        store.clone(),
        ws,
        session_id,
        "shell#1".into(),
        80,
        24,
        "xterm-256color".into(),
        &ExecutionLogPolicy::default(),
    )
    .unwrap();
    let rec_id = term.recording_id();
    term.record_output(false, b"before-crash\r\n")
        .await
        .unwrap();
    let finished = term.finish().await;
    let actual_disk_bytes = finished.size_bytes;
    assert!(actual_disk_bytes > 0 && actual_disk_bytes < 65_536);

    // Append a torn half-written JSON line without newline to simulate an abrupt process crash mid-write.
    let vwrec_path = rec_dir
        .join(session_id.to_string())
        .join(format!("{rec_id}.vwrec"));
    {
        use std::io::Write;
        let mut f = std::fs::OpenOptions::new()
            .append(true)
            .open(&vwrec_path)
            .unwrap();
        f.write_all(b"{\"v\":1,\"kid\":\"torn-half-line").unwrap();
    }

    sqlx::query(
        "UPDATE session_recordings
         SET ended_at = NULL, size_bytes = 0, item_count = 0, reserved_bytes = 65536
         WHERE id = $1",
    )
    .bind(rec_id.to_string())
    .execute(&pool)
    .await
    .unwrap();

    let missing_id = uuid::Uuid::new_v4();
    sqlx::query(
        "INSERT INTO session_recordings (
            id, session_id, workspace_id, kind, format, storage_rel_path, key_fingerprint,
            size_bytes, reserved_bytes, item_count, duration_ms, started_at, ended_at, expires_at
         ) VALUES ($1, $2, $3, 'activity', 'ndjson_v1', $4, 'fp', 0, 65536, 0, 0, '2026-12-28T00:00:00Z', NULL, 4102444800)",
    )
    .bind(missing_id.to_string())
    .bind(session_id.to_string())
    .bind(ws.to_string())
    .bind(format!("{session_id}/{missing_id}.vwrec"))
    .execute(&pool)
    .await
    .unwrap();

    let leaked_usage: i64 =
        sqlx::query_scalar("SELECT bytes FROM recording_usage WHERE workspace_id = $1")
            .bind(ws.to_string())
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(leaked_usage, 131_072);

    let reconciled = store.reconcile_recording_sizes().await.unwrap();
    assert_eq!(reconciled, 2);

    let reconciled_usage: i64 =
        sqlx::query_scalar("SELECT bytes FROM recording_usage WHERE workspace_id = $1")
            .bind(ws.to_string())
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(reconciled_usage as u64, actual_disk_bytes);

    let leftover_reserved: i64 = sqlx::query_scalar(
        "SELECT COALESCE(SUM(reserved_bytes), 0) FROM session_recordings WHERE workspace_id = $1",
    )
    .bind(ws.to_string())
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(leftover_reserved, 0);

    // Recovered recording remains replayable and exportable after torn-EOF truncation,
    // and the 0-item missing-file ghost row was removed cleanly.
    let recordings = store.list_session_recordings(ws, session_id).await.unwrap();
    assert_eq!(recordings.len(), 1);
    assert_eq!(recordings[0].id, rec_id);

    let replayed = store
        .read_terminal_recording(ws, session_id, rec_id, None)
        .await
        .unwrap();
    assert_eq!(replayed.recording.item_count, 2);
    assert_eq!(replayed.frames.len(), 2);

    let cast = store
        .export_terminal_asciicast(ws, session_id, rec_id, None)
        .await
        .unwrap();
    assert!(cast.contains("before-crash"));

    drop(lease_1);
    assert!(
        veilway_persistence::lock_gateway(&pool)
            .await
            .unwrap()
            .is_some()
    );
}
