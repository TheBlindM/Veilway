use super::*;
use axum::{body::Body, http::Request};
use tempfile::tempdir;
use veilway_domain::{
    AgentId, AuditContext, AuditEvent, AuditSink as _, AuditStatus, ConnectionAuditContext,
    ConnectionSource, ConnectorId, ErrorCode, InvocationId, SessionActivityPayload, UserId,
    WorkspaceId,
};
use veilway_persistence::{
    connection_audit::{ConnectionStatus, FinishConnectionSession, StartConnectionSession},
    execution_logs::ExecutionLogPolicy,
    session_recording::SessionActivityRecorder,
};

async fn call_json(
    app: &axum::Router,
    method: &str,
    path: &str,
    body: Value,
    cookie: Option<&str>,
    csrf: Option<&str>,
    bearer: Option<&str>,
) -> (u16, Value, Option<String>) {
    let mut req = Request::builder()
        .method(method)
        .uri(path)
        .header("host", "127.0.0.1:8088")
        .header("origin", "http://127.0.0.1:8088")
        .header("content-type", "application/json");
    if let Some(v) = cookie {
        req = req.header("cookie", v);
    }
    if let Some(v) = csrf {
        req = req.header("x-csrf-token", v);
    }
    if let Some(token) = bearer {
        req = req.header("authorization", format!("Bearer {token}"));
    }
    let res = app
        .clone()
        .oneshot(req.body(Body::from(body.to_string())).unwrap())
        .await
        .unwrap();
    let code = res.status().as_u16();
    let set_cookie = res
        .headers()
        .get("set-cookie")
        .map(|v| v.to_str().unwrap().split(';').next().unwrap().to_string());
    let bytes = axum::body::to_bytes(res.into_body(), 1_000_000)
        .await
        .unwrap();
    (
        code,
        serde_json::from_slice(&bytes).unwrap_or(Value::Null),
        set_cookie,
    )
}

#[tokio::test]
async fn live_feed_hydrates_high_signal_operations_with_three_state_badges_and_streams_sse() {
    let dir = tempdir().unwrap();
    let pool = veilway_persistence::connect_and_migrate("sqlite::memory:")
        .await
        .unwrap();
    let store = Arc::new(
        SqliteStore::with_master_key(
            pool.clone(),
            veilway_persistence::MasterKey::from_bytes([42; 32]),
        )
        .with_recording_dir(dir.path().join("recordings")),
    );
    let auth =
        veilway_transport::admin_auth::AdminAuth::local("http://127.0.0.1:8088", true).unwrap();
    let (app, store) = app_with_existing_store_auth(None, auth, store).await;

    let (setup_status, owner_setup, owner_cookie) = call_json(
        &app,
        "POST",
        "/api/v1/auth/setup",
        json!({"username":"alice","display_name":"Alice","password":"Public-fixture-password-42"}),
        None,
        None,
        None,
    )
    .await;
    assert_eq!(setup_status, 201);
    let owner_cookie = owner_cookie.unwrap();
    let (_, owner_sess, _) = call_json(
        &app,
        "GET",
        "/api/v1/auth/session",
        Value::Null,
        Some(&owner_cookie),
        None,
        None,
    )
    .await;
    let owner_csrf = owner_sess["csrf_token"].as_str().unwrap().to_string();

    let (status, ws_created, _) = call_json(
        &app,
        "POST",
        "/api/v1/workspaces",
        json!({"slug": "ops-live", "display_name": "Ops Live"}),
        Some(&owner_cookie),
        Some(&owner_csrf),
        None,
    )
    .await;
    assert_eq!(status, 201);
    let ws_id: WorkspaceId = ws_created["id"].as_str().unwrap().parse().unwrap();

    let owner: UserId = owner_setup["user"]["id"].as_str().unwrap().parse().unwrap();
    let device_id = AgentId::new();
    let app_id = ConnectorId::new();
    let session_id = uuid::Uuid::new_v4();
    let now = OffsetDateTime::now_utc();

    store
        .start_connection_session(&StartConnectionSession {
            id: session_id,
            workspace_id: ws_id,
            user_id: Some(owner),
            resource_owner_user_id: owner,
            device_id,
            application_id: app_id,
            protocol: "mysql".into(),
            source_kind: "personal",
            config_version: 1,
            context: AuditContext {
                user_id: Some(owner),
                user_name: Some("Alice".into()),
                device_name: Some("MacBook-Pro".into()),
                runtime_session_id: None,
                client_type: Some("claude-code".into()),
                application_id: Some(app_id),
                application_name: Some("orders-db".into()),
                application_type: Some("mysql-tunnel".into()),
                operation: Some("mysql.connect".into()),
                connection: Some(ConnectionAuditContext {
                    id: session_id,
                    config_version: 1,
                    credential_versions: Default::default(),
                    source: ConnectionSource::Personal {
                        workspace_id: ws_id,
                    },
                    resource_owner_user_id: owner,
                    close_reason: None,
                    budget_scope: None,
                    established: Some(true),
                    http_request: None,
                    jumpserver_asset: None,
                }),
            },
            started_at: now,
        })
        .await
        .unwrap();

    let policy = ExecutionLogPolicy::default();
    let recorder =
        SessionActivityRecorder::start((*store).clone(), ws_id, session_id, "mysql", &policy);
    let emitter = recorder.emitter();

    // Low-level noise frames should be suppressed from Live Feed
    emitter.emit_sync(SessionActivityPayload::PostgresParse {
        statement_name: "s1".into(),
        sql: "SELECT 1".into(),
        truncated: false,
    });
    emitter.emit_sync(SessionActivityPayload::PostgresClose {
        target_kind: "statement".into(),
        name: "s1".into(),
    });
    emitter.emit_sync(SessionActivityPayload::MysqlStmtClose { stmt_id: 7 });

    // Routine discovery AuditEvent (Success) should also be suppressed
    store
        .record(AuditEvent {
            context: None,
            id: InvocationId::new(),
            workspace_id: ws_id,
            agent_id: device_id,
            session_id: veilway_domain::SessionId::new(),
            run_id: None,
            mcp_request_id: None,
            tool_name: "applications.list".into(),
            contract_version: Some(1),
            capability_id: None,
            normalized_input_hash: String::new(),
            decision_allow: true,
            status: AuditStatus::Success,
            error_code: None,
            latency_ms: 1,
            bytes_in: 0,
            bytes_out: 32,
            connector_ref: None,
            implementation: None,
            occurred_at: now,
        })
        .await
        .unwrap();

    // High-signal events across all 3 tones: ok, error, blocked
    emitter.emit_sync(SessionActivityPayload::MysqlQuery {
        sql: "SELECT id, status FROM orders WHERE id = 42".into(),
        truncated: false,
        database: Some("shop".into()),
        status: "ok".into(),
        affected_rows: Some(1),
        error_code: None,
        error_message: None,
        latency_ms: Some(3),
    });
    emitter.emit_sync(SessionActivityPayload::MysqlQuery {
        sql: "SELECT * FROM missing_orders".into(),
        truncated: false,
        database: Some("shop".into()),
        status: "error".into(),
        affected_rows: None,
        error_code: Some(1146),
        error_message: Some("Table doesn't exist".into()),
        latency_ms: Some(2),
    });
    emitter.emit_sync(SessionActivityPayload::HttpRequest {
        method: "DELETE".into(),
        path: "/admin/users".into(),
        route_id: "configured_path".into(),
        authentication: "bearer".into(),
        status: None,
        outcome: "path_blocked".into(),
        bytes_in: 0,
        bytes_out: 0,
        latency_ms: 1,
    });
    emitter.emit_sync(SessionActivityPayload::SshSubsystem {
        channel_id: 1,
        name: "sftp".into(),
        outcome: Some("sftp_disabled".into()),
        exit_status: None,
        exit_signal: None,
        duration_ms: 0,
    });

    let denied_invocation_id = InvocationId::new();
    store
        .record(AuditEvent {
            context: Some(AuditContext {
                user_id: Some(owner),
                user_name: Some("Alice".into()),
                device_name: Some("MacBook-Pro".into()),
                runtime_session_id: None,
                client_type: Some("claude-code".into()),
                application_id: Some(app_id),
                application_name: Some("orders-db".into()),
                application_type: Some("mysql-tunnel".into()),
                operation: Some("applications.describe".into()),
                connection: None,
            }),
            id: denied_invocation_id,
            workspace_id: ws_id,
            agent_id: device_id,
            session_id: veilway_domain::SessionId::new(),
            run_id: None,
            mcp_request_id: None,
            tool_name: "applications.describe".into(),
            contract_version: Some(1),
            capability_id: None,
            normalized_input_hash: String::new(),
            decision_allow: false,
            status: AuditStatus::Denied,
            error_code: Some(ErrorCode::RateLimited),
            latency_ms: 0,
            bytes_in: 0,
            bytes_out: 0,
            connector_ref: None,
            implementation: None,
            occurred_at: now,
        })
        .await
        .unwrap();

    // Open SSE stream BEFORE finishing recorder so we also verify live streaming
    let sse_req = Request::builder()
        .method("GET")
        .uri("/api/v1/live-feed/stream?workspaces=ops-live")
        .header("host", "127.0.0.1:8088")
        .header("cookie", &owner_cookie)
        .body(Body::empty())
        .unwrap();
    let sse_res = app.clone().oneshot(sse_req).await.unwrap();
    assert_eq!(sse_res.status().as_u16(), 200);
    assert!(
        sse_res
            .headers()
            .get("content-type")
            .unwrap()
            .to_str()
            .unwrap()
            .starts_with("text/event-stream")
    );
    let mut body_stream = sse_res.into_body().into_data_stream();

    // Emit one more live Redis command and confirm SSE pushes it immediately
    emitter.emit_sync(SessionActivityPayload::RedisCommand {
        command: "GET".into(),
        key: Some("session:99".into()),
        arg_count: 1,
        preview: "GET session:99".into(),
        redacted: false,
        truncated: false,
        status: "ok".into(),
        error_message: None,
        latency_ms: Some(1),
    });

    let chunk = tokio::time::timeout(Duration::from_secs(3), async {
        let mut buf = String::new();
        while let Some(Ok(bytes)) = body_stream.next().await {
            buf.push_str(&String::from_utf8_lossy(&bytes));
            if buf.contains("GET session:99") {
                return buf;
            }
        }
        panic!("SSE stream closed before delivering live event: {buf}");
    })
    .await
    .expect("SSE live event timed out");
    assert!(chunk.contains("event: activity"));
    assert!(chunk.contains("\"tone\":\"ok\""));

    let _ = recorder.finish().await;
    store
        .finish_connection_session(&FinishConnectionSession {
            id: session_id,
            status: ConnectionStatus::Closed,
            context: AuditContext {
                user_id: Some(owner),
                user_name: Some("Alice".into()),
                device_name: Some("MacBook-Pro".into()),
                runtime_session_id: None,
                client_type: Some("claude-code".into()),
                application_id: Some(app_id),
                application_name: Some("orders-db".into()),
                application_type: Some("mysql-tunnel".into()),
                operation: Some("mysql.connect".into()),
                connection: None,
            },
            close_reason: "closed".into(),
            budget_scope: None,
            ended_at: OffsetDateTime::now_utc(),
            duration_ms: 25,
            bytes_in: 120,
            bytes_out: 480,
            activity_count: 8,
            dropped_events: 0,
            observer_degraded: false,
            has_recording: false,
            recording_bytes: 0,
            recording_expires_at: None,
        })
        .await
        .unwrap();

    // Verify cold-start hydration snapshot via fresh DatabaseStore (simulating gateway restart with empty RAM buffer)
    let restarted_store = Arc::new(
        SqliteStore::with_master_key(pool, veilway_persistence::MasterKey::from_bytes([42; 32]))
            .with_recording_dir(dir.path().join("recordings")),
    );
    let restarted_auth =
        veilway_transport::admin_auth::AdminAuth::local("http://127.0.0.1:8088", true).unwrap();
    let (restarted_app, _) =
        app_with_existing_store_auth(None, restarted_auth, restarted_store).await;

    let (status, snapshot, _) = call_json(
        &restarted_app,
        "GET",
        "/api/v1/live-feed?workspaces=ops-live&limit=50",
        Value::Null,
        Some(&owner_cookie),
        None,
        None,
    )
    .await;
    assert_eq!(status, 200);
    let items = snapshot["items"].as_array().expect("items array");
    // Noise frames + routine applications.list must be excluded; the 6 high-signal items must all be hydrated!
    assert_eq!(items.len(), 6, "unexpected hydrated items: {items:#?}");

    let find_item = |needle: &str| {
        items
            .iter()
            .find(|item| {
                item["summary"]
                    .as_str()
                    .unwrap_or_default()
                    .contains(needle)
            })
            .unwrap_or_else(|| panic!("missing item containing {needle:?} in {items:#?}"))
    };

    let ok_sql = find_item("SELECT id, status FROM orders");
    assert_eq!(ok_sql["tone"], "ok");
    assert_eq!(ok_sql["badge_label"], "ok");
    assert_eq!(ok_sql["device_label"], "MacBook-Pro");
    assert_eq!(ok_sql["application_name"], "orders-db");
    assert_eq!(ok_sql["session_id"], session_id.to_string());

    let err_sql = find_item("missing_orders");
    assert_eq!(err_sql["tone"], "error");
    assert_eq!(err_sql["badge_label"], "sql 1146");

    let blocked_http = find_item("DELETE /admin/users");
    assert_eq!(blocked_http["tone"], "blocked");
    assert_eq!(blocked_http["badge_label"], "blocked · path policy");

    let blocked_sftp = find_item("sftp");
    assert_eq!(blocked_sftp["tone"], "blocked");
    assert_eq!(blocked_sftp["badge_label"], "blocked · sftp disabled");

    let denied_mcp = find_item("applications.describe");
    assert_eq!(denied_mcp["tone"], "blocked");
    assert_eq!(denied_mcp["badge_label"], "blocked · rate limit");
    assert_eq!(
        denied_mcp["audit_event_id"],
        denied_invocation_id.to_string()
    );
}

#[tokio::test]
async fn live_feed_enforces_workspace_membership_minimum_role_and_recording_switch() {
    let dir = tempdir().unwrap();
    let pool = veilway_persistence::connect_and_migrate("sqlite::memory:")
        .await
        .unwrap();
    let store = Arc::new(
        SqliteStore::with_master_key(pool, veilway_persistence::MasterKey::from_bytes([42; 32]))
            .with_recording_dir(dir.path().join("recordings")),
    );
    let auth =
        veilway_transport::admin_auth::AdminAuth::local("http://127.0.0.1:8088", true).unwrap();
    let (app, store) = app_with_existing_store_auth(None, auth, store).await;

    // 1. Setup owner account
    let (_, _, owner_cookie) = call_json(
        &app,
        "POST",
        "/api/v1/auth/setup",
        json!({"username":"alice","display_name":"Alice","password":"Public-fixture-password-42"}),
        None,
        None,
        None,
    )
    .await;
    let owner_cookie = owner_cookie.unwrap();
    let (_, owner_sess, _) = call_json(
        &app,
        "GET",
        "/api/v1/auth/session",
        Value::Null,
        Some(&owner_cookie),
        None,
        None,
    )
    .await;
    let owner_csrf = owner_sess["csrf_token"].as_str().unwrap().to_string();
    let owner_user_id: UserId = owner_sess["user"]["id"].as_str().unwrap().parse().unwrap();
    let owner_personal_slug = format!("ws-{owner_user_id}");

    // Enable registration and register Bob
    let (st, _, _) = call_json(
        &app,
        "PUT",
        "/api/v1/settings",
        json!({"allow_registration": true}),
        Some(&owner_cookie),
        Some(&owner_csrf),
        None,
    )
    .await;
    assert_eq!(st, 200);

    let (st, _, bob_cookie) = call_json(
        &app,
        "POST",
        "/api/v1/auth/register",
        json!({"username":"bob","display_name":"Bob","password":"Public-fixture-password-43"}),
        None,
        None,
        None,
    )
    .await;
    assert_eq!(st, 201);
    let bob_cookie = bob_cookie.unwrap();
    let (_, bob_sess, _) = call_json(
        &app,
        "GET",
        "/api/v1/auth/session",
        Value::Null,
        Some(&bob_cookie),
        None,
        None,
    )
    .await;
    let bob_csrf = bob_sess["csrf_token"].as_str().unwrap().to_string();
    let bob_user_id: UserId = bob_sess["user"]["id"].as_str().unwrap().parse().unwrap();
    let bob_personal_slug = format!("ws-{bob_user_id}");

    // Create shared space (default minimum_role = owner) and invite Bob as member
    let (st, shared_ws, _) = call_json(
        &app,
        "POST",
        "/api/v1/workspaces",
        json!({"display_name": "Team Prod"}),
        Some(&owner_cookie),
        Some(&owner_csrf),
        None,
    )
    .await;
    assert_eq!(st, 201);
    let shared_slug = shared_ws["slug"].as_str().unwrap().to_string();
    let shared_id: WorkspaceId = shared_ws["id"].as_str().unwrap().parse().unwrap();

    let (_, settings, _) = call_json(
        &app,
        "GET",
        &format!("/api/v1/workspaces/{shared_slug}/join-settings"),
        Value::Null,
        Some(&owner_cookie),
        None,
        None,
    )
    .await;
    call_json(
        &app,
        "PUT",
        &format!("/api/v1/workspaces/{shared_slug}/join-settings"),
        json!({
            "require_approval": false,
            "discoverable": false,
            "member_limit": 0,
            "link_ttl_seconds": 604800,
            "invite_role": "member",
            "version": settings["version"],
        }),
        Some(&owner_cookie),
        Some(&owner_csrf),
        None,
    )
    .await;
    let (_, rotated, _) = call_json(
        &app,
        "POST",
        &format!("/api/v1/workspaces/{shared_slug}/invite-code"),
        Value::Null,
        Some(&owner_cookie),
        Some(&owner_csrf),
        None,
    )
    .await;
    let invite_code = rotated["invite_code"].as_str().unwrap();
    let (st, _, _) = call_json(
        &app,
        "POST",
        &format!("/api/v1/workspaces/{shared_slug}/join"),
        json!({"code": invite_code}),
        Some(&bob_cookie),
        Some(&bob_csrf),
        None,
    )
    .await;
    assert_eq!(st, 200);

    // Emit one protocol SQL query + one rejected connection in Shared Space, and one SQL query in Bob's Personal Scope
    let now = OffsetDateTime::now_utc();
    let shared_sess = uuid::Uuid::new_v4();
    store
        .start_connection_session(&StartConnectionSession {
            id: shared_sess,
            workspace_id: shared_id,
            user_id: Some(owner_user_id),
            resource_owner_user_id: owner_user_id,
            device_id: AgentId::new(),
            application_id: ConnectorId::new(),
            protocol: "postgres".into(),
            source_kind: "shared",
            config_version: 1,
            context: AuditContext {
                user_id: Some(owner_user_id),
                user_name: Some("Alice".into()),
                device_name: Some("Alice-Mac".into()),
                runtime_session_id: None,
                client_type: Some("codex".into()),
                application_id: None,
                application_name: Some("shared-pg".into()),
                application_type: Some("postgres-tunnel".into()),
                operation: Some("postgres.connect".into()),
                connection: None,
            },
            started_at: now,
        })
        .await
        .unwrap();
    let shared_policy = store.execution_log_policy(shared_id).await.unwrap();
    let shared_rec = SessionActivityRecorder::start(
        (*store).clone(),
        shared_id,
        shared_sess,
        "postgres",
        &shared_policy,
    );
    shared_rec
        .emitter()
        .emit_sync(SessionActivityPayload::PostgresQuery {
            sql: "SELECT salary FROM payroll_secret".into(),
            truncated: false,
            status: "ok".into(),
            command_tag: Some("SELECT 1".into()),
            error_code: None,
            error_message: None,
            latency_ms: Some(4),
        });
    let _ = shared_rec.finish().await;

    // Also record a rejected connection in shared space (visible to members as connection metadata)
    let rejected_sess = uuid::Uuid::new_v4();
    store
        .start_connection_session(&StartConnectionSession {
            id: rejected_sess,
            workspace_id: shared_id,
            user_id: Some(bob_user_id),
            resource_owner_user_id: owner_user_id,
            device_id: AgentId::new(),
            application_id: ConnectorId::new(),
            protocol: "ssh".into(),
            source_kind: "shared",
            config_version: 1,
            context: AuditContext {
                user_id: Some(bob_user_id),
                user_name: Some("Bob".into()),
                device_name: Some("Bob-Laptop".into()),
                runtime_session_id: None,
                client_type: Some("claude-code".into()),
                application_id: None,
                application_name: Some("prod-ssh".into()),
                application_type: Some("ssh-tunnel".into()),
                operation: Some("ssh.connect".into()),
                connection: None,
            },
            started_at: now,
        })
        .await
        .unwrap();
    store
        .finish_connection_session(&FinishConnectionSession {
            id: rejected_sess,
            status: ConnectionStatus::Failed,
            context: AuditContext {
                user_id: Some(bob_user_id),
                user_name: Some("Bob".into()),
                device_name: Some("Bob-Laptop".into()),
                runtime_session_id: None,
                client_type: Some("claude-code".into()),
                application_id: None,
                application_name: Some("prod-ssh".into()),
                application_type: Some("ssh-tunnel".into()),
                operation: Some("ssh.connect".into()),
                connection: None,
            },
            close_reason: "access_revoked".into(),
            budget_scope: None,
            ended_at: now,
            duration_ms: 1,
            bytes_in: 0,
            bytes_out: 0,
            activity_count: 0,
            dropped_events: 0,
            observer_degraded: false,
            has_recording: false,
            recording_bytes: 0,
            recording_expires_at: None,
        })
        .await
        .unwrap();

    // Emit a SQL query in Bob's personal scope
    let bob_ws = store
        .get_workspace_by_slug(&bob_personal_slug)
        .await
        .unwrap();
    let bob_sess_id = uuid::Uuid::new_v4();
    store
        .start_connection_session(&StartConnectionSession {
            id: bob_sess_id,
            workspace_id: bob_ws.id,
            user_id: Some(bob_user_id),
            resource_owner_user_id: bob_user_id,
            device_id: AgentId::new(),
            application_id: ConnectorId::new(),
            protocol: "mysql".into(),
            source_kind: "personal",
            config_version: 1,
            context: AuditContext {
                user_id: Some(bob_user_id),
                user_name: Some("Bob".into()),
                device_name: Some("Bob-Laptop".into()),
                runtime_session_id: None,
                client_type: Some("claude-code".into()),
                application_id: None,
                application_name: Some("bob-dev-db".into()),
                application_type: Some("mysql-tunnel".into()),
                operation: Some("mysql.connect".into()),
                connection: None,
            },
            started_at: now,
        })
        .await
        .unwrap();
    let bob_policy = store.execution_log_policy(bob_ws.id).await.unwrap();
    let bob_rec = SessionActivityRecorder::start(
        (*store).clone(),
        bob_ws.id,
        bob_sess_id,
        "mysql",
        &bob_policy,
    );
    bob_rec
        .emitter()
        .emit_sync(SessionActivityPayload::MysqlQuery {
            sql: "SELECT 1 AS bob_personal_query".into(),
            truncated: false,
            database: None,
            status: "ok".into(),
            affected_rows: None,
            error_code: None,
            error_message: None,
            latency_ms: Some(1),
        });
    let _ = bob_rec.finish().await;

    // Bob requests All Scopes (bob_personal + shared_slug): sees personal SQL + shared rejection, NEVER shared SQL!
    let (st, bob_feed, _) = call_json(
        &app,
        "GET",
        &format!("/api/v1/live-feed?workspaces={bob_personal_slug},{shared_slug}&limit=50"),
        Value::Null,
        Some(&bob_cookie),
        None,
        None,
    )
    .await;
    assert_eq!(st, 200);
    let bob_items = bob_feed["items"].as_array().unwrap();
    assert!(
        bob_items.iter().any(|i| i["summary"]
            .as_str()
            .unwrap_or_default()
            .contains("bob_personal_query")),
        "Bob should see his own personal protocol activity"
    );
    assert!(
        bob_items
            .iter()
            .any(|i| i["application_name"] == "prod-ssh" && i["tone"] == "blocked"),
        "Bob should see connection rejection metadata in shared space: {bob_items:#?}"
    );
    assert!(
        !bob_items.iter().any(|i| i["summary"]
            .as_str()
            .unwrap_or_default()
            .contains("payroll_secret")),
        "Bob MUST NOT see owner-restricted protocol SQL in shared space: {bob_items:#?}"
    );

    // Owner requesting shared_slug DOES see payroll_secret
    let (st, owner_feed, _) = call_json(
        &app,
        "GET",
        &format!("/api/v1/live-feed?workspaces={shared_slug}&limit=50"),
        Value::Null,
        Some(&owner_cookie),
        None,
        None,
    )
    .await;
    assert_eq!(st, 200);
    assert!(owner_feed["items"].as_array().unwrap().iter().any(|i| {
        i["summary"]
            .as_str()
            .unwrap_or_default()
            .contains("payroll_secret")
    }));

    // Bob requesting Alice's private personal scope gets 403
    let (st, _, _) = call_json(
        &app,
        "GET",
        &format!("/api/v1/live-feed?workspaces={owner_personal_slug}"),
        Value::Null,
        Some(&bob_cookie),
        None,
        None,
    )
    .await;
    assert_eq!(st, 403);
}
