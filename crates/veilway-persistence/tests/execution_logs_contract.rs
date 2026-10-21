use serde_json::json;
use veilway_domain::*;
use veilway_persistence::{DatabaseStore, MasterKey, connect_and_migrate};
#[path = "support/postgres.rs"]
mod postgres;

fn event(workspace: WorkspaceId) -> AuditEvent {
    AuditEvent {
        id: InvocationId::new(),
        workspace_id: workspace,
        agent_id: AgentId::new(),
        session_id: SessionId::new(),
        context: None,
        run_id: None,
        mcp_request_id: None,
        tool_name: "applications.invoke".into(),
        contract_version: Some(1),
        capability_id: None,
        normalized_input_hash: "fixture-hash".into(),
        decision_allow: true,
        status: AuditStatus::Success,
        error_code: None,
        latency_ms: 3,
        bytes_in: 12,
        bytes_out: 30,
        connector_ref: None,
        implementation: None,
        occurred_at: time::OffsetDateTime::now_utc(),
    }
}

#[tokio::test]
async fn owner_can_read_redacted_execution_content_but_list_only_returns_metadata() {
    content_roundtrip("sqlite::memory:").await;
}

#[tokio::test]
#[ignore = "requires Docker; uses a disposable owned PostgreSQL fixture"]
async fn postgres_execution_content_roundtrip() {
    let pg = postgres::Postgres::start().await;
    content_roundtrip(&pg.url).await;
}

async fn content_roundtrip(url: &str) {
    let pool = connect_and_migrate(url).await.unwrap();
    let store = DatabaseStore::with_master_key(pool, MasterKey::from_bytes([42; 32]));
    let ws = Workspace {
        id: WorkspaceId::new(),
        slug: "logs".into(),
        display_name: "Logs".into(),
        created_at: time::OffsetDateTime::now_utc(),
    };
    store.create_workspace(&ws).await.unwrap();
    let owner = store
        .initialize_local_user("owner@example.test", "Owner", "$argon2id$fixture")
        .await
        .unwrap();
    let ev = event(ws.id);
    store.record_execution_log(&ev, &json!({"operation":"ssh.exec", "input":{"command":"echo hello; export PASSWORD='hidden pass'", "token":"opaque-secret"}}), Some(&json!({"stdout":"hello", "stderr":"", "exit_code":0}))).await.unwrap();
    let detail = store
        .execution_log(ws.id, ev.id, Some(owner.id))
        .await
        .unwrap()
        .unwrap();
    assert!(detail.input.text.contains("echo hello"));
    assert!(!detail.input.text.contains("hidden pass"));
    assert!(!detail.input.text.contains("opaque-secret"));
    assert!(detail.output.unwrap().text.contains("hello"));
    let list = serde_json::to_string(&store.list_audit_events(ws.id, 10).await.unwrap()).unwrap();
    assert!(!list.contains("echo hello"));
    assert_eq!(
        store
            .execution_log_policy(ws.id)
            .await
            .unwrap()
            .retention_days,
        7
    );
}

#[tokio::test]
async fn encrypted_content_survives_restart_and_requires_the_original_key() {
    let dir = tempfile::tempdir().unwrap();
    let file = dir.path().join("logs.db");
    let url = format!("sqlite://{}", file.display());
    let pool = connect_and_migrate(&url).await.unwrap();
    let store = DatabaseStore::with_master_key(pool.clone(), MasterKey::from_bytes([42; 32]));
    let ws = Workspace {
        id: WorkspaceId::new(),
        slug: "restart".into(),
        display_name: "Restart".into(),
        created_at: time::OffsetDateTime::now_utc(),
    };
    store.create_workspace(&ws).await.unwrap();
    let ev = event(ws.id);
    store
        .record_execution_log(
            &ev,
            &json!({"operation":"ssh.exec","input":{"command":"unique-command-at-rest-fixture"}}),
            None,
        )
        .await
        .unwrap();
    assert!(!store.has_credentials().await.unwrap());
    assert!(store.has_encrypted_material().await.unwrap());
    pool.close().await;
    let disk = std::fs::read(&file).unwrap();
    let marker = b"unique-command-at-rest-fixture";
    assert!(!disk.windows(marker.len()).any(|part| part == marker));
    let pool = connect_and_migrate(&url).await.unwrap();
    let wrong = DatabaseStore::with_master_key(pool.clone(), MasterKey::from_bytes([7; 32]));
    assert!(wrong.verify_execution_log_key().await.is_err());
    let correct = DatabaseStore::with_master_key(pool, MasterKey::from_bytes([42; 32]));
    correct.verify_execution_log_key().await.unwrap();
    assert!(
        correct
            .execution_log(ws.id, ev.id, None)
            .await
            .unwrap()
            .unwrap()
            .input
            .text
            .contains("unique-command-at-rest-fixture")
    );
}

#[tokio::test]
async fn content_permissions_follow_current_membership_and_workspace_policy() {
    let pool = connect_and_migrate("sqlite::memory:").await.unwrap();
    let store = DatabaseStore::with_master_key(pool, MasterKey::from_bytes([42; 32]));
    let ws = Workspace {
        id: WorkspaceId::new(),
        slug: "team".into(),
        display_name: "Team".into(),
        created_at: time::OffsetDateTime::now_utc(),
    };
    store.create_workspace(&ws).await.unwrap();
    let owner = store
        .initialize_local_user("owner@example.test", "Owner", "$argon2id$fixture")
        .await
        .unwrap();
    let hash = hash_token("execution-log-reader");
    store
        .create_workspace_invitation(
            ws.id,
            owner.id,
            "viewer@example.test",
            WorkspaceRole::Viewer,
            &hash,
            3600,
        )
        .await
        .unwrap();
    let viewer = store
        .register_invited_user(&hash, "viewer@example.test", "Viewer", "$argon2id$fixture")
        .await
        .unwrap();
    let ev = event(ws.id);
    store
        .record_execution_log(
            &ev,
            &json!({"operation":"ssh.exec","input":{"command":"whoami"}}),
            None,
        )
        .await
        .unwrap();
    assert!(
        store
            .execution_log(ws.id, ev.id, Some(viewer.id))
            .await
            .is_err()
    );
    let mut policy = store.execution_log_policy(ws.id).await.unwrap();
    policy.minimum_role = WorkspaceRole::Viewer;
    assert!(
        store
            .update_execution_log_policy(ws.id, Some(viewer.id), &policy)
            .await
            .is_err()
    );
    store
        .update_execution_log_policy(ws.id, Some(owner.id), &policy)
        .await
        .unwrap();
    assert!(
        store
            .execution_log(ws.id, ev.id, Some(viewer.id))
            .await
            .unwrap()
            .is_some()
    );
    assert!(
        store
            .execution_log(WorkspaceId::new(), ev.id, Some(owner.id))
            .await
            .is_err()
    );
    let member = store.workspace_member(ws.id, viewer.id).await.unwrap();
    store
        .update_workspace_member(
            ws.id,
            owner.id,
            viewer.id,
            member.version,
            WorkspaceRole::Viewer,
            false,
        )
        .await
        .unwrap();
    assert!(
        store
            .execution_log(ws.id, ev.id, Some(viewer.id))
            .await
            .is_err()
    );
}

#[tokio::test]
async fn logging_is_bounded_optional_and_retention_removes_only_content() {
    let pool = connect_and_migrate("sqlite::memory:").await.unwrap();
    let store = DatabaseStore::with_master_key(pool, MasterKey::from_bytes([42; 32]));
    let ws = Workspace {
        id: WorkspaceId::new(),
        slug: "limits".into(),
        display_name: "Limits".into(),
        created_at: time::OffsetDateTime::now_utc(),
    };
    store.create_workspace(&ws).await.unwrap();
    let mut policy = store.execution_log_policy(ws.id).await.unwrap();
    policy.max_body_bytes = 1024;
    store
        .update_execution_log_policy(ws.id, None, &policy)
        .await
        .unwrap();
    let ev = event(ws.id);
    store
        .record_execution_log(
            &ev,
            &json!({"operation":"ssh.exec","input":{"command":"日志".repeat(1000)}}),
            Some(&json!({"stdout":"😀".repeat(1000)})),
        )
        .await
        .unwrap();
    let content = store
        .execution_log(ws.id, ev.id, None)
        .await
        .unwrap()
        .unwrap();
    assert!(content.input.truncated && content.input.text.len() <= 1024);
    let output = content.output.unwrap();
    assert!(output.truncated && output.text.len() <= 1024);
    let mut old = event(ws.id);
    old.occurred_at -= time::Duration::days(2);
    store.record_execution_log(&old,&json!({"operation":"mysql.exec","input":{"sql":"SELECT * FROM accounts WHERE email='alice@example.test'"}}),None).await.unwrap();
    assert!(
        store
            .execution_log(ws.id, old.id, None)
            .await
            .unwrap()
            .is_some()
    );
    policy.retention_days = 1;
    store
        .update_execution_log_policy(ws.id, None, &policy)
        .await
        .unwrap();
    assert!(
        store
            .execution_log(ws.id, old.id, None)
            .await
            .unwrap()
            .is_none()
    );
    policy.enabled = false;
    store
        .update_execution_log_policy(ws.id, None, &policy)
        .await
        .unwrap();
    let disabled = event(ws.id);
    store
        .record_execution_log(
            &disabled,
            &json!({"operation":"ssh.exec","input":{"command":"disabled body"}}),
            None,
        )
        .await
        .unwrap();
    assert!(
        store
            .execution_log(ws.id, disabled.id, None)
            .await
            .unwrap()
            .is_none()
    );
    assert_eq!(store.list_audit_events(ws.id, 10).await.unwrap().len(), 3);
    policy.retention_days = 0;
    assert!(
        store
            .update_execution_log_policy(ws.id, None, &policy)
            .await
            .is_err()
    );
}

#[tokio::test]
async fn nested_secrets_and_pem_blocks_are_redacted_before_truncation() {
    let pool = connect_and_migrate("sqlite::memory:").await.unwrap();
    let store = DatabaseStore::with_master_key(pool, MasterKey::from_bytes([42; 32]));
    let ws = Workspace {
        id: WorkspaceId::new(),
        slug: "redaction".into(),
        display_name: "Redaction".into(),
        created_at: time::OffsetDateTime::now_utc(),
    };
    store.create_workspace(&ws).await.unwrap();
    let ev = event(ws.id);
    store.record_execution_log(&ev,&json!({"operation":"mysql.exec","sql":"SELECT * FROM users WHERE email='alice@example.test'"}),Some(&json!({"stdout":"-----BEGIN OPENSSH PRIVATE KEY-----\nhidden-material\n-----END OPENSSH PRIVATE KEY-----", "value":"{\"password\":\"opaque-redis-value\"}"}))).await.unwrap();
    let c = store
        .execution_log(ws.id, ev.id, None)
        .await
        .unwrap()
        .unwrap();
    assert!(!c.input.text.contains("alice@example.test"));
    let output = c.output.unwrap().text;
    assert!(!output.contains("hidden-material"));
    assert!(!output.contains("opaque-redis-value"));
}
