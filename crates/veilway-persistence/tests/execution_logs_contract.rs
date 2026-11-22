use aes_gcm::{
    Aes256Gcm, Nonce,
    aead::{Aead, KeyInit, Payload},
};
use base64::{Engine, engine::general_purpose::STANDARD};
use rand::RngCore;
use sha2::{Digest, Sha256};
use sqlx::AnyPool;
use veilway_domain::*;
use veilway_persistence::{
    DatabaseStore, MasterKey, connect_and_migrate,
    execution_logs::{ExecutionLog, LogBody},
};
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

async fn seed_historical_content(
    store: &DatabaseStore,
    pool: &AnyPool,
    event: &AuditEvent,
    input: &str,
    output: Option<&str>,
) {
    store.record_audit(event).await.unwrap();
    let created = event.occurred_at.unix_timestamp();
    let expires = created + time::Duration::days(7).whole_seconds();
    let body = |text: &str| LogBody {
        text: text.into(),
        truncated: false,
    };
    let content = ExecutionLog {
        input: body(input),
        output: output.map(body),
        redacted: true,
        expires_at: expires,
    };
    let raw = serde_json::to_vec(&content).unwrap();
    let key = Sha256::digest([b"veilway:execution-log:v1:".as_slice(), &[42; 32]].concat());
    let mut nonce = [0_u8; 12];
    rand::thread_rng().fill_bytes(&mut nonce);
    let aad = format!("{}:{}", event.workspace_id, event.id);
    let encrypted = Aes256Gcm::new_from_slice(&key)
        .unwrap()
        .encrypt(
            Nonce::from_slice(&nonce),
            Payload {
                msg: &raw,
                aad: aad.as_bytes(),
            },
        )
        .unwrap();
    sqlx::query("INSERT INTO execution_logs(invocation_id,workspace_id,ciphertext,nonce,created_at,expires_at) VALUES($1,$2,$3,$4,$5,$6)")
        .bind(event.id.to_string()).bind(event.workspace_id.to_string())
        .bind(STANDARD.encode(encrypted)).bind(STANDARD.encode(nonce))
        .bind(created).bind(expires).execute(pool).await.unwrap();
}

#[tokio::test]
async fn owner_can_read_historical_content_but_list_only_returns_metadata() {
    content_roundtrip("sqlite::memory:").await;
}

#[tokio::test]
// Obsolete PostgreSQL control-plane contract; see ADR-0023.
#[cfg(any())]
#[ignore = "obsolete: PostgreSQL control-plane storage was retired"]
async fn postgres_execution_content_roundtrip() {
    let pg = postgres::Postgres::start().await;
    content_roundtrip(&pg.url).await;
}

async fn content_roundtrip(url: &str) {
    let pool = connect_and_migrate(url).await.unwrap();
    let store = DatabaseStore::with_master_key(pool.clone(), MasterKey::from_bytes([42; 32]));
    let ws = Workspace {
        id: WorkspaceId::new(),
        slug: "logs".into(),
        display_name: "Logs".into(),
        created_at: time::OffsetDateTime::now_utc(),
    };
    store.create_workspace(&ws).await.unwrap();
    let owner = store
        .initialize_local_user("owner", "Owner", "$argon2id$fixture")
        .await
        .unwrap();
    let ev = event(ws.id);
    seed_historical_content(&store, &pool, &ev, "echo hello [REDACTED]", Some("hello")).await;
    let detail = store
        .execution_log(ws.id, ev.id, Some(owner.id))
        .await
        .unwrap()
        .unwrap();
    assert!(detail.input.text.contains("echo hello"));
    assert!(detail.redacted);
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
    seed_historical_content(&store, &pool, &ev, "unique-command-at-rest-fixture", None).await;
    assert!(!store.has_credentials().await.unwrap());
    assert!(store.has_encrypted_material().await.unwrap());
    pool.close().await;
    let disk = std::fs::read(&file).unwrap();
    let marker = b"unique-command-at-rest-fixture";
    assert!(!disk.windows(marker.len()).any(|part| part == marker));
    let pool = connect_and_migrate(&url).await.unwrap();
    let wrong = DatabaseStore::with_master_key(pool.clone(), MasterKey::from_bytes([7; 32]));
    assert!(wrong.verify_execution_log_key().await.is_err());
    let correct = DatabaseStore::with_master_key(pool.clone(), MasterKey::from_bytes([42; 32]));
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
    let store = DatabaseStore::with_master_key(pool.clone(), MasterKey::from_bytes([42; 32]));
    let ws = Workspace {
        id: WorkspaceId::new(),
        slug: "team".into(),
        display_name: "Team".into(),
        created_at: time::OffsetDateTime::now_utc(),
    };
    store.create_workspace(&ws).await.unwrap();
    let owner = store
        .initialize_local_user("owner", "Owner", "$argon2id$fixture")
        .await
        .unwrap();
    let current = store
        .workspace_join_settings(ws.id, owner.id)
        .await
        .unwrap();
    store
        .update_workspace_join_settings(
            ws.id,
            owner.id,
            JoinSettingsUpdate {
                require_approval: false,
                discoverable: false,
                member_limit: 0,
                link_ttl_seconds: 3600,
                invite_role: WorkspaceRole::Member,
                version: current.version,
            },
        )
        .await
        .unwrap();
    store
        .rotate_workspace_invite_code(ws.id, owner.id, "0123456789abcdef")
        .await
        .unwrap();
    let (viewer, _) = store
        .register_with_join_code("0123456789abcdef", "member", "Viewer", "$argon2id$fixture")
        .await
        .unwrap();
    let ev = event(ws.id);
    seed_historical_content(&store, &pool, &ev, "whoami", None).await;
    assert!(
        store
            .execution_log(ws.id, ev.id, Some(viewer.id))
            .await
            .is_err()
    );
    let mut policy = store.execution_log_policy(ws.id).await.unwrap();
    policy.minimum_role = WorkspaceRole::Member;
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
            WorkspaceRole::Member,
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
async fn shortening_retention_removes_only_historical_content() {
    let pool = connect_and_migrate("sqlite::memory:").await.unwrap();
    let store = DatabaseStore::with_master_key(pool.clone(), MasterKey::from_bytes([42; 32]));
    let ws = Workspace {
        id: WorkspaceId::new(),
        slug: "retention".into(),
        display_name: "Retention".into(),
        created_at: time::OffsetDateTime::now_utc(),
    };
    store.create_workspace(&ws).await.unwrap();
    let mut old = event(ws.id);
    old.occurred_at -= time::Duration::days(2);
    seed_historical_content(&store, &pool, &old, "historical body", None).await;
    assert!(
        store
            .execution_log(ws.id, old.id, None)
            .await
            .unwrap()
            .is_some()
    );

    let mut policy = store.execution_log_policy(ws.id).await.unwrap();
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
    assert_eq!(store.list_audit_events(ws.id, 10).await.unwrap().len(), 1);
    policy.retention_days = 0;
    assert!(
        store
            .update_execution_log_policy(ws.id, None, &policy)
            .await
            .is_err()
    );
}
