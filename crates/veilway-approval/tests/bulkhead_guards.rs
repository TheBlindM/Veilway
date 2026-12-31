//! Crate-level bulkhead, sidecar SQLite encryption/lock isolation, five-protocol L7 guards,
//! versioned permission templates, and AI risk reviewer circuit-breaker tests (`ADR-0034`).

use std::{
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicUsize, Ordering},
    },
    time::Duration,
};

use axum::{
    Json, Router,
    body::Bytes,
    extract::State,
    http::{HeaderMap, Method, StatusCode, Uri, header},
    routing::post,
};
use serde_json::{Value, json};
use sqlx::{Connection, Executor, sqlite::SqliteConnection};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    sync::Mutex,
};
use uuid::Uuid;
use veilway_approval::{
    AiReviewer, AiReviewerConfig, AiVerdict, ApprovalDecisionChoice, ApprovalPrincipal,
    ApprovalRuntime, ConnectionScopeKind, ControlledShellPolicy, DeniedObject,
    ExperimentalApprovalConfig, GuardPolicy, GuardedOperationRequest, HttpGuardEvaluation,
    HttpGuardPolicy, HttpRouteRule, OperationAuditFilter, PermissionRules, QueryLimits,
    RedisGuardPolicy, SqlGuardPolicy, SqlTableRule, SshGuardPolicy, TemplateBinding,
    UpdateExperimentalApprovalSettings, filter_http_response_body, is_supported_mysql_version,
    is_supported_postgres_version_num, redact_operation_skeleton, resolve_automatic_decision,
};
use veilway_connect::ConnectionStream;
use veilway_domain::{
    Application, ApplicationConnectionState, ApplicationPolicy, ConnectorId, WorkspaceId,
};
use veilway_persistence::{Keyring, MasterKey};

fn make_keyring() -> Keyring {
    Keyring::from_single(MasterKey::from_bytes([7; 32]))
}

fn dummy_application(type_id: &str, exp: ExperimentalApprovalConfig) -> Application {
    let now = time::OffsetDateTime::now_utc();
    Application {
        id: ConnectorId::new(),
        workspace_id: WorkspaceId::new(),
        name: format!("test-{type_id}"),
        type_id: type_id.into(),
        config_schema_version: 1,
        config: json!({
            "host": "127.0.0.1",
            "port": 3306,
            "experimental_approval": exp,
        }),
        credential_bindings: Default::default(),
        network_bindings: Default::default(),
        operations: vec![],
        policy: ApplicationPolicy::default(),
        config_version: 1,
        connection_state: ApplicationConnectionState::Draft,
        legacy_kind: None,
        owner_user_id: None,
        created_by: None,
        created_at: now,
        updated_at: now,
    }
}

async fn tcp_connection_pair() -> (TcpStream, Box<dyn ConnectionStream>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let client_fut = TcpStream::connect(addr);
    let accept_fut = listener.accept();
    let (client_res, accept_res) = tokio::join!(client_fut, accept_fut);
    let upstream_conn: Box<dyn ConnectionStream> = Box::new(client_res.unwrap());
    let (server_side, _) = accept_res.unwrap();
    (server_side, upstream_conn)
}

#[tokio::test]
async fn sidecar_sqlite_encrypts_api_key_and_denied_objects_and_bounds_write_lock_saturation() {
    let dir = tempfile::tempdir().unwrap();
    let db_path = dir.path().join("experimental_approval.db");
    let db_url = format!("sqlite://{}?mode=rwc", db_path.display());

    let runtime = ApprovalRuntime::open(&db_url, Some(make_keyring()), None)
        .await
        .unwrap();
    assert!(!runtime.is_enabled(), "Beta switch must default to false");

    let secret_key = "sk-live-super-secret-reviewer-key-999";
    let view = runtime
        .update_settings(&UpdateExperimentalApprovalSettings {
            enabled: Some(true),
            ai_enabled: Some(true),
            endpoint_url: Some("http://127.0.0.1:19999/v1/chat/completions".into()),
            model: Some("gpt-4o-mini".into()),
            api_key: Some(secret_key.into()),
            clear_api_key: false,
            include_redacted_summary: Some(false),
        })
        .await
        .unwrap();
    assert!(runtime.is_enabled());
    assert!(view.has_api_key);
    let serialized_view = serde_json::to_string(&view).unwrap();
    assert!(
        !serialized_view.contains(secret_key),
        "settings view must never echo plaintext api_key"
    );

    // Inspect raw SQLite bytes to prove AEAD encryption at rest.
    let mut raw_conn = SqliteConnection::connect(&db_url).await.unwrap();
    let raw_key_blob: Vec<u8> =
        sqlx::query_scalar("SELECT ai_api_key_ciphertext FROM approval_settings WHERE id = 1")
            .fetch_one(&mut raw_conn)
            .await
            .unwrap();
    assert!(!raw_key_blob.is_empty());
    assert!(
        !String::from_utf8_lossy(&raw_key_blob).contains(secret_key),
        "AI API key must be encrypted in sidecar SQLite"
    );

    // Record a denied operation containing a sensitive column name.
    let sql_policy = SqlGuardPolicy {
        database: "shop".into(),
        tables: vec![SqlTableRule {
            name: "customers".into(),
            columns: vec!["id".into()],
        }],
        allow_catalog: false,
        limits: QueryLimits::default(),
    };
    let app = dummy_application(
        "mysql-tunnel",
        ExperimentalApprovalConfig {
            enabled: true,
            policy: Some(GuardPolicy::MysqlQueryOnly(sql_policy)),
            rules: PermissionRules::default(),
            template_binding: None,
            owner: None,
        },
    );
    let owner = ApprovalPrincipal::new("veilway:local", Uuid::new_v4().to_string());
    let (ctx, _) = runtime
        .prepare_guarded_session(
            &app,
            Uuid::new_v4(),
            app.workspace_id,
            Some(owner.clone()),
            owner.clone(),
            "dev-1".into(),
            ConnectionScopeKind::Personal,
            Arc::new(|| Box::pin(async { None })),
        )
        .await
        .unwrap();

    let eval = ctx
        .evaluate_and_record(GuardedOperationRequest {
            protocol: "mysql",
            operation: "com_query",
            groups: &["query"],
            statement_kind: Some("SELECT"),
            summary_label: "SELECT customers".into(),
            raw_operation: Some("SELECT tax_ssn_secret FROM customers"),
            static_denial: Some("RESOURCE_DENIED"),
            denied_object: Some(DeniedObject::Column {
                table: "customers".into(),
                name: "tax_ssn_secret".into(),
            }),
            reusable_ssh_command: false,
        })
        .await
        .unwrap();
    assert_eq!(eval.denial, Some("RESOURCE_DENIED"));

    let raw_denied_blob: Vec<u8> = sqlx::query_scalar(
        "SELECT denied_object_ciphertext FROM operation_decisions WHERE id = ?1",
    )
    .bind(eval.operation_id.to_string())
    .fetch_one(&mut raw_conn)
    .await
    .unwrap();
    assert!(
        !String::from_utf8_lossy(&raw_denied_blob).contains("tax_ssn_secret"),
        "denied SQL object identifier must be encrypted at rest"
    );

    // Without decryption permission, denied_object is withheld; with permission, it decrypts.
    let redacted_list = runtime
        .list_operations(app.workspace_id, &OperationAuditFilter::default(), false)
        .await
        .unwrap();
    assert_eq!(redacted_list.len(), 1);
    assert!(redacted_list[0].denied_object.is_none());

    let decrypted_list = runtime
        .list_operations(app.workspace_id, &OperationAuditFilter::default(), true)
        .await
        .unwrap();
    assert_eq!(
        decrypted_list[0].denied_object,
        Some(DeniedObject::Column {
            table: "customers".into(),
            name: "tax_ssn_secret".into(),
        })
    );

    // Turn off AI before testing sidecar DB write-lock saturation so it hits SQLite directly without waiting 60s on human queue.
    runtime
        .update_settings(&UpdateExperimentalApprovalSettings {
            ai_enabled: Some(false),
            ..Default::default()
        })
        .await
        .unwrap();

    // Hold an exclusive BEGIN IMMEDIATE transaction externally to simulate sidecar DB saturation.
    raw_conn.execute("BEGIN IMMEDIATE").await.unwrap();
    let started = tokio::time::Instant::now();
    let busy_res = ctx
        .evaluate_and_record(GuardedOperationRequest {
            protocol: "mysql",
            operation: "com_query",
            groups: &["select"],
            statement_kind: Some("SELECT"),
            summary_label: "SELECT customers".into(),
            raw_operation: None,
            static_denial: None,
            denied_object: None,
            reusable_ssh_command: false,
        })
        .await;
    assert!(
        busy_res.is_err(),
        "saturated sidecar write lock must fail closed"
    );
    assert!(
        started.elapsed() < Duration::from_secs(5),
        "write lock timeout must be bounded"
    );
    raw_conn.execute("ROLLBACK").await.unwrap();
}

#[tokio::test]
async fn panic_isolation_catches_unwind_with_experimental_guard_error() {
    let reason = ApprovalRuntime::run_isolated(async {
        panic!("simulated experimental SQL parser panic");
    })
    .await;
    assert_eq!(reason, "experimental_guard_error");
}

// --- Minimal MySQL wire helpers for testing relaxed MySQL 8.0+ flavors ---

async fn mysql_read_pkt(stream: &mut TcpStream) -> Option<(u8, Vec<u8>)> {
    let mut hdr = [0u8; 4];
    if stream.read_exact(&mut hdr).await.is_err() {
        return None;
    }
    let len = u32::from_le_bytes([hdr[0], hdr[1], hdr[2], 0]) as usize;
    let mut body = vec![0u8; len];
    stream.read_exact(&mut body).await.ok()?;
    Some((hdr[3], body))
}

async fn mysql_write_pkt(stream: &mut (impl AsyncWriteExt + Unpin), seq: u8, body: &[u8]) {
    let mut hdr = (body.len() as u32).to_le_bytes();
    hdr[3] = seq;
    stream.write_all(&hdr).await.unwrap();
    stream.write_all(body).await.unwrap();
    stream.flush().await.unwrap();
}

fn mysql_lenenc(out: &mut Vec<u8>, s: &[u8]) {
    out.push(s.len() as u8);
    out.extend_from_slice(s);
}

fn mysql_col_pkt(name: &str) -> Vec<u8> {
    let mut p = Vec::new();
    mysql_lenenc(&mut p, b"def");
    p.extend_from_slice(&[0, 0, 0]);
    mysql_lenenc(&mut p, name.as_bytes());
    p.push(0);
    p.push(0x0c);
    p.extend_from_slice(&45u16.to_le_bytes());
    p.extend_from_slice(&64u32.to_le_bytes());
    p.push(253);
    p.extend_from_slice(&0u16.to_le_bytes());
    p.extend_from_slice(&[0, 0, 0]);
    p
}

async fn mysql_send_resultset(stream: &mut TcpStream, cols: &[&str], rows: &[Vec<&str>]) {
    let mut seq = 1u8;
    mysql_write_pkt(stream, seq, &[cols.len() as u8]).await;
    seq += 1;
    for c in cols {
        mysql_write_pkt(stream, seq, &mysql_col_pkt(c)).await;
        seq += 1;
    }
    let eof = [0xfe, 0, 0, 2, 0];
    mysql_write_pkt(stream, seq, &eof).await;
    seq += 1;
    for r in rows {
        let mut pkt = Vec::new();
        for cell in r {
            mysql_lenenc(&mut pkt, cell.as_bytes());
        }
        mysql_write_pkt(stream, seq, &pkt).await;
        seq += 1;
    }
    mysql_write_pkt(stream, seq, &eof).await;
}

#[tokio::test]
async fn mysql_8_0_relaxed_flavors_and_wire_guard_blocks_denied_column_before_upstream() {
    assert!(is_supported_mysql_version(
        "8.0.36-0ubuntu0.22.04.1",
        "(Ubuntu)"
    ));
    assert!(is_supported_mysql_version(
        "8.0.35-rds",
        "Source distribution"
    ));
    assert!(is_supported_mysql_version(
        "8.0.32-24",
        "Percona Server (GPL)"
    ));
    assert!(is_supported_mysql_version(
        "8.4.3",
        "MySQL Community Server - GPL"
    ));
    assert!(!is_supported_mysql_version("5.7.44", "MySQL"));
    assert!(!is_supported_mysql_version(
        "10.11.6-MariaDB",
        "mariadb.org"
    ));
    assert!(!is_supported_mysql_version(
        "5.5.5-10.6.12-MariaDB",
        "MariaDB Server"
    ));
    assert!(is_supported_postgres_version_num(130_000));
    assert!(!is_supported_postgres_version_num(120_018));

    let runtime = ApprovalRuntime::open("sqlite::memory:", Some(make_keyring()), None)
        .await
        .unwrap();
    runtime
        .update_settings(&UpdateExperimentalApprovalSettings {
            enabled: Some(true),
            ..Default::default()
        })
        .await
        .unwrap();

    let policy = SqlGuardPolicy {
        database: "shop".into(),
        tables: vec![SqlTableRule {
            name: "orders".into(),
            columns: vec!["id".into(), "total".into()],
        }],
        allow_catalog: true,
        limits: QueryLimits::default(),
    };
    let app = dummy_application(
        "mysql-tunnel",
        ExperimentalApprovalConfig {
            enabled: true,
            policy: Some(GuardPolicy::MysqlQueryOnly(policy.clone())),
            rules: PermissionRules::default(),
            template_binding: None,
            owner: None,
        },
    );
    let owner = ApprovalPrincipal::new("veilway:local", Uuid::new_v4().to_string());
    let (ctx, _) = runtime
        .prepare_guarded_session(
            &app,
            Uuid::new_v4(),
            app.workspace_id,
            Some(owner.clone()),
            owner,
            "dev-mysql".into(),
            ConnectionScopeKind::Personal,
            Arc::new(|| Box::pin(async { None })),
        )
        .await
        .unwrap();

    let (mut mock_server, upstream_stream) = tcp_connection_pair().await;
    let seen_queries = Arc::new(Mutex::new(Vec::<String>::new()));
    let seen_clone = seen_queries.clone();

    tokio::spawn(async move {
        while let Some((_seq, pkt)) = mysql_read_pkt(&mut mock_server).await {
            if pkt.first() == Some(&0x01) {
                break;
            }
            assert_eq!(pkt[0], 0x03, "expected COM_QUERY");
            let sql = String::from_utf8_lossy(&pkt[1..]).into_owned();
            seen_clone.lock().await.push(sql.clone());
            if sql.starts_with("USE ") || sql.starts_with("SET ") {
                mysql_write_pkt(&mut mock_server, 1, &[0x00, 0, 0, 2, 0, 0, 0]).await;
            } else if sql.contains("@@version") {
                mysql_send_resultset(
                    &mut mock_server,
                    &["v", "c", "db", "ro", "c1", "c2", "c3"],
                    &[vec![
                        "8.0.36-0ubuntu0.22.04.1",
                        "(Ubuntu)",
                        "shop",
                        "1",
                        "utf8mb4",
                        "utf8mb4",
                        "utf8mb4",
                    ]],
                )
                .await;
            } else if sql.contains("information_schema.columns") {
                mysql_send_resultset(
                    &mut mock_server,
                    &["t", "c", "dt", "ct"],
                    &[
                        vec!["orders", "id", "int", "int"],
                        vec!["orders", "total", "int", "int"],
                        vec!["orders", "card_secret", "varchar", "varchar(64)"],
                    ],
                )
                .await;
            } else if sql.contains("`orders`") {
                mysql_send_resultset(&mut mock_server, &["id", "total"], &[vec!["7", "199"]]).await;
            }
        }
    });

    let (mut client_end, guard_client_end) = tokio::io::duplex(64 * 1024);
    let guard_task = tokio::spawn(ApprovalRuntime::serve_mysql(
        guard_client_end,
        upstream_stream,
        policy,
        ctx,
    ));

    // 1. Allowed query on allowed columns -> succeeds.
    let mut allowed_q = vec![0x03];
    allowed_q.extend_from_slice(b"SELECT id, total FROM orders WHERE id = 7");
    mysql_write_pkt(&mut client_end, 0, &allowed_q).await;
    // Drain 6 packets of result set (col_count, 2 cols, eof, 1 row, eof).
    for _ in 0..6 {
        let mut hdr = [0u8; 4];
        client_end.read_exact(&mut hdr).await.unwrap();
        let len = u32::from_le_bytes([hdr[0], hdr[1], hdr[2], 0]) as usize;
        let mut body = vec![0u8; len];
        client_end.read_exact(&mut body).await.unwrap();
        assert_ne!(body[0], 0xff, "allowed query must not return MySQL ERR");
    }

    // 2. Denied column query -> returns VW_RESOURCE_DENIED before reaching upstream!
    let mut denied_col_q = vec![0x03];
    denied_col_q.extend_from_slice(b"SELECT id, card_secret FROM orders");
    mysql_write_pkt(&mut client_end, 0, &denied_col_q).await;
    let mut hdr = [0u8; 4];
    client_end.read_exact(&mut hdr).await.unwrap();
    let len = u32::from_le_bytes([hdr[0], hdr[1], hdr[2], 0]) as usize;
    let mut err_body = vec![0u8; len];
    client_end.read_exact(&mut err_body).await.unwrap();
    assert_eq!(err_body[0], 0xff);
    let err_str = String::from_utf8_lossy(&err_body);
    assert!(
        err_str.contains("VW_RESOURCE_DENIED"),
        "expected VW_RESOURCE_DENIED, got {err_str}"
    );

    // 3. Denied write statement -> returns VW_WRITE_DENIED before reaching upstream!
    let mut denied_write_q = vec![0x03];
    denied_write_q.extend_from_slice(b"DELETE FROM orders WHERE id = 7");
    mysql_write_pkt(&mut client_end, 0, &denied_write_q).await;
    client_end.read_exact(&mut hdr).await.unwrap();
    let len = u32::from_le_bytes([hdr[0], hdr[1], hdr[2], 0]) as usize;
    let mut err_body2 = vec![0u8; len];
    client_end.read_exact(&mut err_body2).await.unwrap();
    assert!(String::from_utf8_lossy(&err_body2).contains("VW_WRITE_DENIED"));

    // Close cleanly via COM_QUIT.
    mysql_write_pkt(&mut client_end, 0, &[0x01]).await;
    let close_reason = guard_task.await.unwrap();
    assert_eq!(close_reason, "closed");

    // Verify ZERO bytes of denied queries ever reached upstream!
    let upstream_sqls = seen_queries.lock().await;
    assert!(
        !upstream_sqls.iter().any(|q| q.contains("card_secret")),
        "denied column query must NEVER reach upstream: {upstream_sqls:?}"
    );
    assert!(
        !upstream_sqls.iter().any(|q| q.contains("DELETE")),
        "denied write query must NEVER reach upstream: {upstream_sqls:?}"
    );
}

#[tokio::test]
async fn postgres_13_and_redis_and_http_and_ssh_guards_enforce_allowlists_before_upstream() {
    let runtime = ApprovalRuntime::open("sqlite::memory:", Some(make_keyring()), None)
        .await
        .unwrap();
    runtime
        .update_settings(&UpdateExperimentalApprovalSettings {
            enabled: Some(true),
            ..Default::default()
        })
        .await
        .unwrap();
    let owner = ApprovalPrincipal::new("veilway:local", Uuid::new_v4().to_string());

    // --- 1. PostgreSQL 13 non-TLS wire guard ---
    let pg_policy = SqlGuardPolicy {
        database: "analytics".into(),
        tables: vec![SqlTableRule {
            name: "users".into(),
            columns: vec!["id".into(), "email".into()],
        }],
        allow_catalog: false,
        limits: QueryLimits::default(),
    };
    let pg_app = dummy_application(
        "postgres-tunnel",
        ExperimentalApprovalConfig {
            enabled: true,
            policy: Some(GuardPolicy::PostgresQueryOnly(pg_policy.clone())),
            rules: PermissionRules::default(),
            template_binding: None,
            owner: None,
        },
    );
    let (pg_ctx, _) = runtime
        .prepare_guarded_session(
            &pg_app,
            Uuid::new_v4(),
            pg_app.workspace_id,
            Some(owner.clone()),
            owner.clone(),
            "dev-pg".into(),
            ConnectionScopeKind::Personal,
            Arc::new(|| Box::pin(async { None })),
        )
        .await
        .unwrap();

    let (mut pg_server, pg_upstream) = tcp_connection_pair().await;
    let pg_seen = Arc::new(Mutex::new(Vec::<String>::new()));
    let pg_seen_clone = pg_seen.clone();
    tokio::spawn(async move {
        let send_pg_rows = |rows: Vec<Vec<&str>>| {
            let mut out = Vec::new();
            for r in rows {
                let mut d = Vec::new();
                d.extend_from_slice(&(r.len() as u16).to_be_bytes());
                for cell in r {
                    d.extend_from_slice(&(cell.len() as u32).to_be_bytes());
                    d.extend_from_slice(cell.as_bytes());
                }
                out.push(b'D');
                out.extend_from_slice(&(4 + d.len() as u32).to_be_bytes());
                out.extend_from_slice(&d);
            }
            out.extend_from_slice(b"C\0\0\0\x0dSELECT 1\0Z\0\0\0\x05I");
            out
        };
        while let Ok(tag) = pg_server.read_u8().await {
            let len = pg_server.read_u32().await.unwrap() as usize;
            let mut body = vec![0u8; len - 4];
            pg_server.read_exact(&mut body).await.unwrap();
            if tag == b'X' {
                break;
            }
            if tag == b'Q' {
                let sql = String::from_utf8_lossy(&body)
                    .trim_end_matches('\0')
                    .to_owned();
                pg_seen_clone.lock().await.push(sql.clone());
                if sql.starts_with("SET ") {
                    pg_server
                        .write_all(b"C\0\0\0\x08SET\0Z\0\0\0\x05I")
                        .await
                        .unwrap();
                } else if sql.contains("server_version_num") {
                    let resp = send_pg_rows(vec![vec!["analytics", "on", "130014"]]);
                    pg_server.write_all(&resp).await.unwrap();
                } else if sql.contains("pg_catalog.pg_class") {
                    let resp = send_pg_rows(vec![
                        vec!["users", "id", "23"],
                        vec!["users", "email", "25"],
                        vec!["users", "password_hash", "25"],
                    ]);
                    pg_server.write_all(&resp).await.unwrap();
                } else {
                    let resp = send_pg_rows(vec![vec!["1", "alice@example.com"]]);
                    pg_server.write_all(&resp).await.unwrap();
                }
                pg_server.flush().await.unwrap();
            }
        }
    });

    let (mut pg_client, pg_guard_client) = tokio::io::duplex(64 * 1024);
    let pg_task = tokio::spawn(ApprovalRuntime::serve_postgres(
        pg_guard_client,
        pg_upstream,
        pg_policy,
        pg_ctx,
    ));

    // Denied PG column query: zero bytes reach upstream.
    let bad_pg = b"SELECT password_hash FROM users\0";
    pg_client.write_u8(b'Q').await.unwrap();
    pg_client
        .write_u32((4 + bad_pg.len()) as u32)
        .await
        .unwrap();
    pg_client.write_all(bad_pg).await.unwrap();
    pg_client.flush().await.unwrap();

    let err_tag = pg_client.read_u8().await.unwrap();
    assert_eq!(err_tag, b'E');
    let err_len = pg_client.read_u32().await.unwrap() as usize;
    let mut err_payload = vec![0u8; err_len - 4];
    pg_client.read_exact(&mut err_payload).await.unwrap();
    assert!(String::from_utf8_lossy(&err_payload).contains("VW_RESOURCE_DENIED"));
    // Read ReadyForQuery ('Z')
    let mut z_frame = [0u8; 6];
    pg_client.read_exact(&mut z_frame).await.unwrap();
    assert_eq!(z_frame[0], b'Z');

    pg_client.write_all(b"X\0\0\0\x04").await.unwrap();
    assert_eq!(pg_task.await.unwrap(), "closed");
    assert!(
        !pg_seen
            .lock()
            .await
            .iter()
            .any(|q| q.contains("password_hash")),
        "denied Postgres query must never reach upstream"
    );

    // --- 2. Redis non-TLS wire guard ---
    let redis_policy = RedisGuardPolicy {
        database: 0,
        commands: vec!["GET".into()],
        key_prefixes: vec!["app:".into()],
        limits: QueryLimits::default(),
    };
    let redis_app = dummy_application(
        "redis-tunnel",
        ExperimentalApprovalConfig {
            enabled: true,
            policy: Some(GuardPolicy::RedisQueryOnly(redis_policy.clone())),
            rules: PermissionRules::default(),
            template_binding: None,
            owner: None,
        },
    );
    let (redis_ctx, _) = runtime
        .prepare_guarded_session(
            &redis_app,
            Uuid::new_v4(),
            redis_app.workspace_id,
            Some(owner.clone()),
            owner.clone(),
            "dev-redis".into(),
            ConnectionScopeKind::Personal,
            Arc::new(|| Box::pin(async { None })),
        )
        .await
        .unwrap();
    let (mut redis_server, redis_upstream) = tcp_connection_pair().await;
    let redis_seen = Arc::new(Mutex::new(Vec::<String>::new()));
    let redis_seen_clone = redis_seen.clone();
    tokio::spawn(async move {
        let mut buf = [0u8; 512];
        while let Ok(n) = redis_server.read(&mut buf).await {
            if n == 0 {
                break;
            }
            let text = String::from_utf8_lossy(&buf[..n]).into_owned();
            redis_seen_clone.lock().await.push(text.clone());
            if text.contains("SELECT") {
                redis_server.write_all(b"+OK\r\n").await.unwrap();
            } else {
                redis_server.write_all(b"$2\r\nok\r\n").await.unwrap();
            }
        }
    });
    let (mut redis_client, redis_guard_client) = tokio::io::duplex(32 * 1024);
    let redis_task = tokio::spawn(ApprovalRuntime::serve_redis(
        redis_guard_client,
        redis_upstream,
        false,
        redis_policy,
        redis_ctx,
    ));
    redis_client
        .write_all(b"*2\r\n$3\r\nGET\r\n$5\r\napp:1\r\n")
        .await
        .unwrap();
    let mut rbuf = [0u8; 64];
    let n = redis_client.read(&mut rbuf).await.unwrap();
    assert_eq!(&rbuf[..n], b"$2\r\nok\r\n");

    redis_client
        .write_all(b"*2\r\n$3\r\nGET\r\n$8\r\nsecret:1\r\n")
        .await
        .unwrap();
    let n = redis_client.read(&mut rbuf).await.unwrap();
    assert!(String::from_utf8_lossy(&rbuf[..n]).starts_with("-ERR VW_RESOURCE_DENIED"));
    drop(redis_client);
    let _ = redis_task.await;
    assert!(
        !redis_seen
            .lock()
            .await
            .iter()
            .any(|cmd| cmd.contains("secret:1")),
        "denied Redis key must never reach upstream"
    );

    // --- 3. HTTP route template & flat JSON field filter ---
    let http_policy = HttpGuardPolicy {
        routes: vec![HttpRouteRule {
            method: "POST".into(),
            path: "/v1/orders/{id}/ack".into(),
            query_fields: vec!["dry_run".into()],
            request_fields: vec!["note".into()],
            response_fields: vec!["id".into(), "status".into()],
        }],
    };
    let http_app = dummy_application(
        "http-tunnel",
        ExperimentalApprovalConfig {
            enabled: true,
            policy: Some(GuardPolicy::HttpRoutes(http_policy.clone())),
            rules: PermissionRules::default(),
            template_binding: None,
            owner: None,
        },
    );
    let (http_ctx, _) = runtime
        .prepare_guarded_session(
            &http_app,
            Uuid::new_v4(),
            http_app.workspace_id,
            Some(owner.clone()),
            owner,
            "dev-http".into(),
            ConnectionScopeKind::Personal,
            Arc::new(|| Box::pin(async { None })),
        )
        .await
        .unwrap();

    let mut json_headers = HeaderMap::new();
    json_headers.insert(header::CONTENT_TYPE, "application/json".parse().unwrap());
    let eval_ok = veilway_approval::guards::http::evaluate_request(
        &http_ctx,
        &http_policy,
        &Method::POST,
        &Uri::from_static("/v1/orders/ord_42/ack?dry_run=1"),
        &json_headers,
        br#"{"note":"confirmed"}"#,
    )
    .await;
    match eval_ok {
        HttpGuardEvaluation::Allowed {
            response_fields, ..
        } => {
            let filtered = filter_http_response_body(
                &response_fields,
                Some("application/json"),
                Bytes::from_static(
                    br#"{"id":"ord_42","status":"ok","internal_secret":"do-not-leak"}"#,
                ),
            )
            .unwrap();
            let parsed: Value = serde_json::from_slice(&filtered).unwrap();
            assert_eq!(parsed, json!({"id": "ord_42", "status": "ok"}));
        }
        _ => panic!("expected HTTP request to be allowed"),
    }

    let eval_bad_field = veilway_approval::guards::http::evaluate_request(
        &http_ctx,
        &http_policy,
        &Method::POST,
        &Uri::from_static("/v1/orders/ord_42/ack"),
        &json_headers,
        br#"{"note":"confirmed","is_admin":true}"#,
    )
    .await;
    assert!(matches!(
        eval_bad_field,
        HttpGuardEvaluation::Denied {
            reason: "RESOURCE_DENIED",
            ..
        }
    ));

    // --- 4. Controlled SSH shell grammar ---
    let ssh_ctrl = ControlledShellPolicy {
        template: "operations".into(),
        services: vec!["nginx.service".into()],
        deny: vec![],
        approve: vec!["restart".into()],
        ai: false,
        allow_patterns: vec![],
    };
    let ssh_guard = SshGuardPolicy {
        mode: "controlled".into(),
        commands: vec![],
        controlled: Some(ssh_ctrl.clone()),
    };
    ssh_guard.validate().unwrap();
    let status_act = ssh_ctrl.parse(b"systemctl status nginx.service").unwrap();
    assert_eq!(status_act.group, "status");
    assert!(status_act.command.contains("--no-pager"));
    let restart_act = ssh_ctrl.parse(b"systemctl restart nginx.service").unwrap();
    assert_eq!(restart_act.group, "restart");
    assert!(restart_act.approval);
    assert!(
        ssh_ctrl
            .parse(b"systemctl status nginx.service; id")
            .is_none()
    );
    assert!(ssh_ctrl.parse(b"rm -rf /").is_none());
}

#[tokio::test]
async fn versioned_templates_unbind_preservation_and_ai_privacy_circuit_breaker() {
    let runtime = ApprovalRuntime::open("sqlite::memory:", Some(make_keyring()), None)
        .await
        .unwrap();
    runtime
        .update_settings(&UpdateExperimentalApprovalSettings {
            enabled: Some(true),
            ..Default::default()
        })
        .await
        .unwrap();

    let alice = ApprovalPrincipal::new("veilway:local", Uuid::new_v4().to_string());
    let bob_oidc = ApprovalPrincipal::new("https://idp.example", "bob-sub");

    let v1 = runtime
        .publish_template(
            &alice,
            None,
            "Strict SQL",
            "sql",
            &PermissionRules {
                deny: vec!["catalog".into()],
                approve: vec![],
                ai: false,
            },
        )
        .await
        .unwrap();
    assert_eq!(v1.version, 1);

    // Bob in OIDC scope must NOT see Alice's custom template.
    let bob_templates = runtime.list_templates(&bob_oidc).await.unwrap();
    assert!(!bob_templates.iter().any(|t| t.id == v1.id));

    // Publish v2 adding human approval on "select".
    let v2 = runtime
        .publish_template(
            &alice,
            Some(&v1.id),
            "Strict SQL",
            "sql",
            &PermissionRules {
                deny: vec!["catalog".into()],
                approve: vec!["select".into()],
                ai: true,
            },
        )
        .await
        .unwrap();
    assert_eq!(v2.version, 2);

    let sql_policy = GuardPolicy::MysqlQueryOnly(SqlGuardPolicy {
        database: "appdb".into(),
        tables: vec![SqlTableRule {
            name: "items".into(),
            columns: vec!["id".into()],
        }],
        allow_catalog: true,
        limits: QueryLimits::default(),
    });

    // Pinned v1 keeps v1 rules; follow_latest picks up v2 rules; unbind preserves merged v2 rules!
    let pinned_cfg = ExperimentalApprovalConfig {
        enabled: true,
        policy: Some(sql_policy.clone()),
        rules: PermissionRules::default(),
        template_binding: Some(TemplateBinding {
            template_id: v1.id.clone(),
            version: 1,
            follow_latest: false,
        }),
        owner: Some(alice.clone()),
    };
    let unbound_pinned = runtime
        .unbind_template_preserving_rules(&alice, pinned_cfg)
        .await
        .unwrap();
    assert!(unbound_pinned.template_binding.is_none());
    assert_eq!(unbound_pinned.rules.deny, vec!["catalog".to_string()]);
    assert!(unbound_pinned.rules.approve.is_empty());

    let follow_cfg = ExperimentalApprovalConfig {
        enabled: true,
        policy: Some(sql_policy),
        rules: PermissionRules::default(),
        template_binding: Some(TemplateBinding {
            template_id: v1.id.clone(),
            version: 1,
            follow_latest: true,
        }),
        owner: Some(alice.clone()),
    };
    let unbound_latest = runtime
        .unbind_template_preserving_rules(&alice, follow_cfg)
        .await
        .unwrap();
    assert!(unbound_latest.template_binding.is_none());
    assert_eq!(unbound_latest.rules.deny, vec!["catalog".to_string()]);
    assert_eq!(unbound_latest.rules.approve, vec!["select".to_string()]);
    assert!(unbound_latest.rules.ai);

    // --- AI Risk Reviewer Privacy & Circuit Breaker ---
    #[derive(Clone)]
    struct MockAiState {
        hits: Arc<AtomicUsize>,
        fail_500: Arc<AtomicBool>,
        payloads: Arc<Mutex<Vec<String>>>,
    }

    let ai_state = MockAiState {
        hits: Arc::new(AtomicUsize::new(0)),
        fail_500: Arc::new(AtomicBool::new(false)),
        payloads: Arc::new(Mutex::new(Vec::new())),
    };
    let ai_router = Router::new()
        .route(
            "/v1/chat/completions",
            post(|State(st): State<MockAiState>, body: Bytes| async move {
                st.hits.fetch_add(1, Ordering::SeqCst);
                st.payloads
                    .lock()
                    .await
                    .push(String::from_utf8_lossy(&body).into_owned());
                if st.fail_500.load(Ordering::SeqCst) {
                    return (
                        StatusCode::INTERNAL_SERVER_ERROR,
                        Json(json!({"error": "boom"})),
                    );
                }
                (
                    StatusCode::OK,
                    Json(json!({
                        "choices": [{"message": {"content": "{\"risk\":\"low\"}"}}]
                    })),
                )
            }),
        )
        .with_state(ai_state.clone());
    let ai_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let ai_addr = ai_listener.local_addr().unwrap();
    tokio::spawn(async move {
        let _ = axum::serve(ai_listener, ai_router).await;
    });

    let reviewer = AiReviewer::new();
    let sensitive_sql = "SELECT id FROM customers WHERE email = 'ceo@corp.secret' AND pin = 884422";

    // 1. Default include_redacted_summary == false: ZERO SQL / table / literal text sent!
    let verdict_low = reviewer
        .classify(
            &AiReviewerConfig {
                ai_enabled: true,
                endpoint_url: format!("http://{ai_addr}/v1/chat/completions"),
                model: "gpt-4o-mini".into(),
                include_redacted_summary: false,
            },
            None,
            "mysql",
            "query",
            false,
            3,
            1,
            Some(sensitive_sql),
        )
        .await;
    assert_eq!(verdict_low, AiVerdict::Low);
    let first_payload = ai_state.payloads.lock().await[0].clone();
    assert!(!first_payload.contains("SELECT"));
    assert!(!first_payload.contains("customers"));
    assert!(!first_payload.contains("ceo@corp.secret"));
    assert!(!first_payload.contains("884422"));

    // 2. Opt-in include_redacted_summary == true: literals stripped to `?` skeleton!
    let skeleton = redact_operation_skeleton("mysql", sensitive_sql);
    assert!(!skeleton.contains("ceo@corp.secret"));
    assert!(!skeleton.contains("884422"));
    assert!(skeleton.contains("WHERE email = ? AND pin = ?"));

    let _ = reviewer
        .classify(
            &AiReviewerConfig {
                ai_enabled: true,
                endpoint_url: format!("http://{ai_addr}/v1/chat/completions"),
                model: "gpt-4o-mini".into(),
                include_redacted_summary: true,
            },
            None,
            "mysql",
            "query",
            false,
            4,
            1,
            Some(sensitive_sql),
        )
        .await;
    let second_payload = ai_state.payloads.lock().await[1].clone();
    assert!(!second_payload.contains("ceo@corp.secret"));
    assert!(!second_payload.contains("884422"));
    assert!(second_payload.contains("redacted_skeleton"));

    // 3. Consecutive-failure circuit breaker: 3 HTTP 500s -> open circuit with zero network calls!
    ai_state.fail_500.store(true, Ordering::SeqCst);
    let hits_before = ai_state.hits.load(Ordering::SeqCst);
    for _ in 0..3 {
        let v = reviewer
            .classify(
                &AiReviewerConfig {
                    ai_enabled: true,
                    endpoint_url: format!("http://{ai_addr}/v1/chat/completions"),
                    model: "gpt-4o-mini".into(),
                    include_redacted_summary: false,
                },
                None,
                "mysql",
                "query",
                false,
                0,
                0,
                None,
            )
            .await;
        assert_eq!(v, AiVerdict::Unavailable);
    }
    assert_eq!(ai_state.hits.load(Ordering::SeqCst), hits_before + 3);

    // 4th and 5th calls hit open circuit immediately without touching network and fall back to human approval!
    for _ in 0..2 {
        let v = reviewer
            .classify(
                &AiReviewerConfig {
                    ai_enabled: true,
                    endpoint_url: format!("http://{ai_addr}/v1/chat/completions"),
                    model: "gpt-4o-mini".into(),
                    include_redacted_summary: false,
                },
                None,
                "mysql",
                "query",
                false,
                0,
                0,
                None,
            )
            .await;
        assert_eq!(v, AiVerdict::CircuitOpen);
        assert_eq!(resolve_automatic_decision(false, &v), None);
    }
    assert_eq!(
        ai_state.hits.load(Ordering::SeqCst),
        hits_before + 3,
        "open circuit breaker must make ZERO network requests"
    );

    // Also verify ApprovalDecisionChoice serde roundtrip, HTTP path literal redaction, and ai_enabled=false gate.
    let choice: ApprovalDecisionChoice = serde_json::from_str("\"allow_10m\"").unwrap();
    assert_eq!(choice, ApprovalDecisionChoice::Allow10m);
    let http_skel = redact_operation_skeleton(
        "http",
        "GET /v1/orders/550e8400-e29b-41d4-a716-446655440000/items/ord_9988?api_key=secret",
    );
    assert_eq!(http_skel, "GET /v1/orders/:id/items/:id?api_key=?");
    let verdict_off = reviewer
        .classify(
            &AiReviewerConfig {
                ai_enabled: false,
                endpoint_url: format!("http://{ai_addr}/v1/chat/completions"),
                model: "gpt-4o-mini".into(),
                include_redacted_summary: true,
            },
            None,
            "mysql",
            "query",
            false,
            0,
            0,
            Some(sensitive_sql),
        )
        .await;
    assert_eq!(verdict_off, AiVerdict::Off);
}

#[tokio::test]
async fn folder_ancestors_tighten_rules_and_session_audit_preserves_resolved_versions() {
    use veilway_domain::ApplicationGroupId;
    use veilway_persistence::group_guards::GroupGuardEntry;

    let runtime = ApprovalRuntime::lazy_in_memory(Some(make_keyring()), None);
    runtime
        .update_settings(&UpdateExperimentalApprovalSettings {
            enabled: Some(true),
            ..Default::default()
        })
        .await
        .unwrap();
    let owner = ApprovalPrincipal::new("https://idp.test", "alice");
    let published = runtime
        .publish_template(
            &owner,
            None,
            "Audit reads",
            "http",
            &PermissionRules {
                deny: vec!["read".into()],
                ai: true,
                ..Default::default()
            },
        )
        .await
        .unwrap();
    assert_eq!(runtime.template_epoch(), 1);
    let group = |name: &str, template: &str, follow: bool| GroupGuardEntry {
        group_id: ApplicationGroupId::new(),
        name: name.into(),
        revision: 2,
        config: Some(json!({
            "owner": owner,
            "templates": {
                "http": {"template_id": template, "version": 1, "follow_latest": follow},
                "sql": {"template_id": "sql-review", "version": 1}
            }
        })),
    };
    let mut groups = vec![
        group("Production", &published.id, true),
        group("API", "http-read", false),
    ];
    let guard = ExperimentalApprovalConfig {
        enabled: true,
        policy: Some(GuardPolicy::HttpRoutes(HttpGuardPolicy {
            routes: vec![HttpRouteRule {
                method: "GET".into(),
                path: "/status".into(),
                query_fields: vec![],
                request_fields: vec![],
                response_fields: vec!["status".into()],
            }],
        })),
        rules: PermissionRules {
            approve: vec!["read".into()],
            ..Default::default()
        },
        template_binding: Some(TemplateBinding {
            template_id: "http-review".into(),
            version: 1,
            follow_latest: false,
        }),
        owner: Some(owner.clone()),
    };
    let app = dummy_application("http-tunnel", guard.clone());
    let (session, _) = runtime
        .prepare_guarded_session_with_groups(
            &app,
            Uuid::new_v4(),
            app.workspace_id,
            None,
            owner.clone(),
            "device".into(),
            ConnectionScopeKind::Personal,
            Arc::new(|| Box::pin(async { None })),
            &groups,
        )
        .await
        .unwrap();
    assert!(session.effective_rules.denies("read"));
    assert!(session.effective_rules.denies("delete"));
    assert!(session.effective_rules.approve.is_empty());
    assert!(session.effective_rules.ai);
    assert_eq!(session.template_sources.len(), 3);
    assert_eq!(
        session.template_sources[0].group_id,
        Some(groups[0].group_id)
    );
    assert_eq!(session.template_sources[1].group_revision, Some(2));
    assert_eq!(session.template_sources[2].group_id, None);
    let decision = session
        .evaluate_and_record(GuardedOperationRequest {
            protocol: "http",
            operation: "GET",
            groups: &["read"],
            statement_kind: None,
            summary_label: "GET /status".into(),
            raw_operation: None,
            static_denial: None,
            denied_object: None,
            reusable_ssh_command: false,
        })
        .await
        .unwrap();
    assert_eq!(decision.denial, Some("TEMPLATE_DENIED"));
    runtime
        .publish_template(
            &owner,
            Some(&published.id),
            "Audit reads",
            "http",
            &PermissionRules::default(),
        )
        .await
        .unwrap();
    assert_eq!(runtime.template_epoch(), 2);
    let store = runtime.store().await.unwrap();
    let current = store
        .application_effective_rules(&owner, &guard, &groups)
        .await
        .unwrap();
    assert_eq!(current.sources[0].version, 2);
    assert!(current.rules.reviews("read"));
    assert!(current.rules.denies("delete"));
    let root_view = store
        .group_guard_view(&owner, &groups[..1], None)
        .await
        .unwrap();
    assert_eq!(
        root_view.bindings["http"].version, 2,
        "follow_latest folder view must expose resolved active version v2 so unchecking follow_latest pins v2 instead of stale v1"
    );
    let decisions = runtime
        .list_operations(app.workspace_id, &OperationAuditFilter::default(), true)
        .await
        .unwrap();
    let snapshot = decisions[0].effective.as_ref().unwrap();
    assert_eq!(snapshot.sources[0].version, 1);
    assert_eq!(snapshot.rules, *session.effective_rules);

    // Shared-space session (`shared_ws != app.workspace_id`) must ALSO retain `effective`
    // in operation audit without leaking the owner's private folder name to non-owners.
    let shared_ws = WorkspaceId::new();
    let member = ApprovalPrincipal::new("https://idp.test", "bob-member");
    let (shared_session, _) = runtime
        .prepare_guarded_session_with_groups(
            &app,
            Uuid::new_v4(),
            shared_ws,
            None,
            member,
            "member-dev".into(),
            ConnectionScopeKind::Shared {
                shared_workspace_id: shared_ws,
            },
            Arc::new(|| Box::pin(async { None })),
            &groups,
        )
        .await
        .unwrap();
    shared_session
        .evaluate_and_record(GuardedOperationRequest {
            protocol: "http",
            operation: "DELETE",
            groups: &["delete"],
            statement_kind: None,
            summary_label: "DELETE /status".into(),
            raw_operation: None,
            static_denial: None,
            denied_object: None,
            reusable_ssh_command: false,
        })
        .await
        .unwrap();
    let shared_for_member = store
        .list_operations_for_viewer(shared_ws, &OperationAuditFilter::default(), false, None)
        .await
        .unwrap();
    let member_eff = shared_for_member[0]
        .effective
        .as_ref()
        .expect("shared-space operation audit must preserve effective rule snapshot");
    assert_eq!(member_eff.sources[0].version, 2);
    assert_eq!(
        member_eff.sources[0].group_name, None,
        "non-owner shared-space audit must redact owner private folder names"
    );
    let shared_for_owner = store
        .list_operations_for_viewer(
            shared_ws,
            &OperationAuditFilter::default(),
            true,
            Some(app.workspace_id),
        )
        .await
        .unwrap();
    assert_eq!(
        shared_for_owner[0].effective.as_ref().unwrap().sources[0]
            .group_name
            .as_deref(),
        Some("Production")
    );

    groups[0].config.as_mut().unwrap()["templates"]["http"]["follow_latest"] = json!(false);
    let pinned = store
        .application_effective_rules(&owner, &guard, &groups)
        .await
        .unwrap();
    assert_eq!(pinned.sources[0].version, 1);
    groups[0].config.as_mut().unwrap()["owner"]["subject"] = json!("other");
    assert!(
        store
            .application_effective_rules(&owner, &guard, &groups)
            .await
            .is_err()
    );
    assert!(
        runtime
            .prepare_guarded_session_with_groups(
                &app,
                Uuid::new_v4(),
                app.workspace_id,
                None,
                owner.clone(),
                "device".into(),
                ConnectionScopeKind::Personal,
                Arc::new(|| Box::pin(async { None })),
                &groups,
            )
            .await
            .is_err()
    );
}
