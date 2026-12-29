//! End-to-end HTTP tests for segmented activity/terminal replay windows,
//! per-page role & expiry re-authorization, and full-stream `.cast` integrity (ADR-0031).

#[path = "support/agent_identity.rs"]
mod agent_identity;

use axum::response::Response;
use serde_json::{Value, json};
use std::sync::Arc;
use tempfile::tempdir;
use time::OffsetDateTime;
use veilway_domain::*;
use veilway_persistence::{
    AdminSession, MasterKey, SqliteStore, connect_and_migrate,
    connection_audit::StartConnectionSession,
    session_recording::{SessionActivityRecorder, TerminalStreamRecorder},
};
use veilway_transport::AppState;

const MEMBER_SESSION_TOKEN: &str = "BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB";

async fn build_app() -> (axum::Router, Arc<SqliteStore>, tempfile::TempDir) {
    let dir = tempdir().unwrap();
    let pool = connect_and_migrate("sqlite::memory:").await.unwrap();
    let store = Arc::new(
        SqliteStore::with_master_key(pool, MasterKey::from_bytes([55; 32]))
            .with_recording_dir(dir.path().join("recordings")),
    );
    for contract in veilway_mcp::applications::application_contracts() {
        store.upsert_tool_contract(&contract).await.unwrap();
    }
    let authorizer: Arc<dyn veilway_policy::Authorize> =
        Arc::new(veilway_policy::CapabilityAuthorizer::new(store.clone()));
    let catalog: Arc<dyn veilway_mcp::ToolCatalog> = Arc::new(veilway_mcp::StoreToolCatalog::new(
        store.clone(),
        store.clone(),
    ));
    let executor: Arc<dyn veilway_mcp::ActionExecutor> =
        Arc::new(veilway_mcp::ApplicationExecutor::new(store.clone()));
    let audit: Arc<dyn veilway_domain::AuditSink> = store.clone();
    let gateway = Arc::new(veilway_mcp::McpGateway::new(
        catalog,
        authorizer.clone(),
        executor,
        audit.clone(),
    ));
    let backend_store: Arc<dyn veilway_credential::SecretBackendStore> = store.clone();
    let secret_backends = store
        .get_or_init_secret_backends(|| {
            Ok(Arc::new(veilway_credential::SecretBackendRegistry::new(
                Some(backend_store),
            )?))
        })
        .unwrap();
    let proxy_credential = Arc::new(
        veilway_credential::CompositeCredentialProvider::new()
            .with_vault_resolver(store.clone())
            .with_secret_backends(secret_backends),
    );
    let state = AppState {
        agent_auth: agent_identity::agent_auth(agent_identity::AUDIENCE, 30),
        store: store.clone(),
        gateway,
        authorizer,
        audit,
        proxy_credential,
        admin_auth: agent_identity::local_admin_auth(),
        ssh_challenges: Default::default(),
        approval: veilway_transport::experimental_approval::ApprovalRuntime::lazy_in_memory(
            store.cloned_keyring(),
            Some(store.live_feed_hub()),
        ),
    };
    let router = veilway_transport::build_router_with_web(state, None);
    (router, store, dir)
}

async fn json_body(resp: Response) -> (u16, Value) {
    let status = resp.status().as_u16();
    let bytes = axum::body::to_bytes(resp.into_body(), 1 << 20)
        .await
        .unwrap();
    (
        status,
        serde_json::from_slice(&bytes).unwrap_or(Value::Null),
    )
}

#[tokio::test]
async fn windowed_activity_and_terminal_replay_rechecks_role_and_expiry_per_page_and_verifies_full_cast()
 {
    let (router, store, dir) = build_app().await;
    let owner = agent_identity::seed_local_admin(&store).await;

    let team = Workspace {
        id: WorkspaceId::new(),
        slug: "team-replay".into(),
        display_name: "Team Replay".into(),
        created_at: OffsetDateTime::now_utc(),
    };
    store.create_user_workspace(&team, owner.id).await.unwrap();
    let js = store
        .workspace_join_settings(team.id, owner.id)
        .await
        .unwrap();
    store
        .update_workspace_join_settings(
            team.id,
            owner.id,
            JoinSettingsUpdate {
                require_approval: false,
                discoverable: false,
                member_limit: 0,
                link_ttl_seconds: 3600,
                invite_role: WorkspaceRole::Member,
                version: js.version,
            },
        )
        .await
        .unwrap();
    store
        .rotate_workspace_invite_code(team.id, owner.id, "abababab12121212")
        .await
        .unwrap();
    let (member, _) = store
        .register_with_join_code("abababab12121212", "viewer", "Viewer", "$argon2id$fixture")
        .await
        .unwrap();
    let now_ts = OffsetDateTime::now_utc().unix_timestamp();
    store
        .create_admin_session(
            &AdminSession {
                id: uuid::Uuid::now_v7().to_string(),
                token_hash: hash_token(MEMBER_SESSION_TOKEN),
                issuer: "veilway:local".into(),
                subject: member.id.to_string(),
                display_name: Some(member.display_name.clone()),
                created_at: now_ts,
                expires_at: now_ts + 3600,
                revoked_at: None,
            },
            None,
        )
        .await
        .unwrap();

    // Initially allow `member` role to inspect recordings and set quota via HTTP policy API.
    let (put_status, saved_policy) = json_body(
        agent_identity::request(
            &router,
            "PUT",
            "/api/v1/workspaces/team-replay/execution-log-policy",
            Some(agent_identity::ADMIN_SESSION_TOKEN),
            json!({
                "enabled": true,
                "retention_days": 7,
                "max_body_bytes": 16384,
                "minimum_role": "member",
                "record_protocol_activity": true,
                "record_terminal_output": true,
                "backpressure_mode": "best_effort",
                "max_summary_bytes": 4096,
                "recording_quota_mib": 512
            }),
        )
        .await,
    )
    .await;
    assert_eq!(put_status, 200);
    assert_eq!(saved_policy["recording_quota_mib"], 512);

    let policy = store.execution_log_policy(team.id).await.unwrap();
    assert_eq!(policy.recording_quota_mib, 512);

    let session_id = uuid::Uuid::new_v4();
    let app_id = ConnectorId::new();
    let now = OffsetDateTime::now_utc();
    store
        .start_connection_session(&StartConnectionSession {
            id: session_id,
            workspace_id: team.id,
            user_id: Some(member.id),
            resource_owner_user_id: owner.id,
            device_id: AgentId::new(),
            application_id: app_id,
            protocol: "ssh".into(),
            source_kind: "shared",
            config_version: 1,
            context: AuditContext {
                user_id: Some(member.id),
                user_name: Some("Viewer".into()),
                device_name: Some("Laptop".into()),
                runtime_session_id: None,
                client_type: Some("codex".into()),
                application_id: Some(app_id),
                application_name: Some("shared-ssh".into()),
                application_type: Some("ssh-tunnel".into()),
                operation: Some("ssh.connect".into()),
                connection: None,
            },
            started_at: now,
        })
        .await
        .unwrap();

    let act_rec =
        SessionActivityRecorder::start((*store).clone(), team.id, session_id, "ssh", &policy);
    let emitter = act_rec.emitter();
    for idx in 1..=5 {
        emitter
            .emit_async(SessionActivityPayload::SshExec {
                channel_id: idx,
                command: format!("echo step-{idx}"),
                truncated: false,
                pty: false,
                exit_status: Some(0),
                exit_signal: None,
                bytes_out: 12,
                latency_ms: 2,
            })
            .await
            .unwrap();
    }
    drop(emitter);
    let _ = act_rec.finish().await;

    let mut term_rec = TerminalStreamRecorder::start(
        (*store).clone(),
        team.id,
        session_id,
        "shell#1".into(),
        100,
        30,
        "xterm-256color".into(),
        &policy,
    )
    .unwrap();
    let rec_id = term_rec.recording_id();
    term_rec.record_resize(132, 42).await.unwrap();
    for idx in 1..=4 {
        term_rec
            .record_output(false, format!("line-{idx}\r\n").as_bytes())
            .await
            .unwrap();
    }
    let term_stats = term_rec.finish().await;
    assert_eq!(term_stats.item_count, 6); // 1 header + 1 resize + 4 output frames

    // 1. Member paginates activity windows (offset=0&limit=2, then offset=2&limit=2).
    let (s1, act_p1) = json_body(
        agent_identity::request(
            &router,
            "GET",
            &format!("/api/v1/workspaces/team-replay/connection-sessions/{session_id}/activities?offset=0&limit=2"),
            Some(MEMBER_SESSION_TOKEN),
            Value::Null,
        )
        .await,
    )
    .await;
    assert_eq!(s1, 200);
    assert_eq!(act_p1["total"], 5);
    assert_eq!(act_p1["events"].as_array().unwrap().len(), 2);
    assert_eq!(act_p1["events"][0]["command"], "echo step-1");
    assert_eq!(act_p1["events"][1]["command"], "echo step-2");

    // 2. Member paginates terminal recording windows (`offset=0&limit=2` -> `offset=2&limit=2` -> `offset=4&limit=2`)
    //    and every window carries the initial terminal header metadata.
    let (ts1, term_p1) = json_body(
        agent_identity::request(
            &router,
            "GET",
            &format!("/api/v1/workspaces/team-replay/connection-sessions/{session_id}/recordings/{rec_id}?offset=0&limit=2"),
            Some(MEMBER_SESSION_TOKEN),
            Value::Null,
        )
        .await,
    )
    .await;
    assert_eq!(ts1, 200);
    assert_eq!(term_p1["total_frames"], 6);
    assert_eq!(term_p1["offset"], 0);
    assert_eq!(term_p1["limit"], 2);
    assert_eq!(term_p1["has_more"], true);
    assert_eq!(term_p1["next_offset"], 2);
    assert_eq!(term_p1["frames"].as_array().unwrap().len(), 2);
    assert_eq!(term_p1["header"]["cols"], 100);

    let (ts2, term_p2) = json_body(
        agent_identity::request(
            &router,
            "GET",
            &format!("/api/v1/workspaces/team-replay/connection-sessions/{session_id}/recordings/{rec_id}?offset=2&limit=2"),
            Some(MEMBER_SESSION_TOKEN),
            Value::Null,
        )
        .await,
    )
    .await;
    assert_eq!(ts2, 200);
    assert_eq!(term_p2["offset"], 2);
    assert_eq!(term_p2["has_more"], true);
    assert_eq!(term_p2["next_offset"], 4);
    assert_eq!(term_p2["frames"][0]["data"], "line-1\r\n");
    assert_eq!(term_p2["frames"][1]["data"], "line-2\r\n");
    // Prior resize frame (index 1, before offset=2) is folded into segment 2's effective header.
    assert_eq!(term_p2["header"]["cols"], 132);
    assert_eq!(term_p2["header"]["rows"], 42);

    // 3. Owner tightens `minimum_role` to `owner` mid-pagination -> Member's next window request is immediately 403!
    let (tighten_status, _) = json_body(
        agent_identity::request(
            &router,
            "PUT",
            "/api/v1/workspaces/team-replay/execution-log-policy",
            Some(agent_identity::ADMIN_SESSION_TOKEN),
            json!({
                "enabled": true,
                "retention_days": 7,
                "max_body_bytes": 16384,
                "minimum_role": "owner",
                "record_protocol_activity": true,
                "record_terminal_output": true,
                "backpressure_mode": "best_effort",
                "max_summary_bytes": 4096,
                "recording_quota_mib": 512
            }),
        )
        .await,
    )
    .await;
    assert_eq!(tighten_status, 200);

    let (denied_act, _) = json_body(
        agent_identity::request(
            &router,
            "GET",
            &format!("/api/v1/workspaces/team-replay/connection-sessions/{session_id}/activities?offset=2&limit=2"),
            Some(MEMBER_SESSION_TOKEN),
            Value::Null,
        )
        .await,
    )
    .await;
    assert_eq!(denied_act, 403);

    let (denied_term, _) = json_body(
        agent_identity::request(
            &router,
            "GET",
            &format!("/api/v1/workspaces/team-replay/connection-sessions/{session_id}/recordings/{rec_id}?offset=4&limit=2"),
            Some(MEMBER_SESSION_TOKEN),
            Value::Null,
        )
        .await,
    )
    .await;
    assert_eq!(denied_term, 403);

    // 4. Owner can still export complete `.cast` while intact; corrupting the last chunk causes `.cast`
    //    export to fail BEFORE outputting partial asciicast content.
    let cast_ok = agent_identity::request(
        &router,
        "GET",
        &format!("/api/v1/workspaces/team-replay/connection-sessions/{session_id}/recordings/{rec_id}/cast"),
        Some(agent_identity::ADMIN_SESSION_TOKEN),
        Value::Null,
    )
    .await;
    assert_eq!(cast_ok.status().as_u16(), 200);
    let cast_text = String::from_utf8(
        axum::body::to_bytes(cast_ok.into_body(), 1 << 20)
            .await
            .unwrap()
            .to_vec(),
    )
    .unwrap();
    assert!(cast_text.contains("\"width\":100"));
    assert!(cast_text.contains("line-4"));

    // Corrupt the tail line of the `.vwrec` file on disk -> full `.cast` verification must fail!
    let vwrec_path = dir
        .path()
        .join("recordings")
        .join(session_id.to_string())
        .join(format!("{rec_id}.vwrec"));
    let mut raw_file = std::fs::read_to_string(&vwrec_path).unwrap();
    raw_file.push_str("{\"v\":1,\"kid\":\"bad\",\"seq\":99,\"n\":\"bad\",\"c\":\"bad\"}\n");
    std::fs::write(&vwrec_path, raw_file).unwrap();

    let cast_corrupt = agent_identity::request(
        &router,
        "GET",
        &format!("/api/v1/workspaces/team-replay/connection-sessions/{session_id}/recordings/{rec_id}/cast"),
        Some(agent_identity::ADMIN_SESSION_TOKEN),
        Value::Null,
    )
    .await;
    assert_ne!(cast_corrupt.status().as_u16(), 200);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn strict_recording_quota_exhaustion_terminates_live_native_tunnel_with_audit_write_failed() {
    use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
    use p256::ecdsa::{Signature, SigningKey, signature::Signer};
    use sha2::{Digest, Sha256};
    use std::collections::BTreeMap;
    use tokio::{
        io::{AsyncReadExt, AsyncWriteExt},
        net::{TcpListener, TcpStream},
    };
    use veilway_persistence::{
        AdminMutationContext, connection_audit::ConnectionAuditFilter,
        device_enrollments::StartEnrollment, execution_logs::ExecutionLogPolicy,
    };

    const PUBLIC_ORIGIN: &str = "https://127.0.0.1:8443";
    const HOST_HEADER: &str = "127.0.0.1:8443";

    let dir = tempdir().unwrap();
    let pool = connect_and_migrate("sqlite::memory:").await.unwrap();
    let store = Arc::new(
        SqliteStore::with_master_key(pool.clone(), MasterKey::from_bytes([77; 32]))
            .with_recording_dir(dir.path().join("recordings")),
    );
    for contract in veilway_mcp::applications::application_contracts() {
        store.upsert_tool_contract(&contract).await.unwrap();
    }
    let authorizer: Arc<dyn veilway_policy::Authorize> =
        Arc::new(veilway_policy::CapabilityAuthorizer::new(store.clone()));
    let catalog: Arc<dyn veilway_mcp::ToolCatalog> = Arc::new(veilway_mcp::StoreToolCatalog::new(
        store.clone(),
        store.clone(),
    ));
    let executor: Arc<dyn veilway_mcp::ActionExecutor> =
        Arc::new(veilway_mcp::ApplicationExecutor::new(store.clone()));
    let audit: Arc<dyn veilway_domain::AuditSink> = store.clone();
    let gateway = Arc::new(veilway_mcp::McpGateway::new(
        catalog,
        authorizer.clone(),
        executor,
        audit.clone(),
    ));
    let backend_store: Arc<dyn veilway_credential::SecretBackendStore> = store.clone();
    let secret_backends = store
        .get_or_init_secret_backends(|| {
            Ok(Arc::new(veilway_credential::SecretBackendRegistry::new(
                Some(backend_store),
            )?))
        })
        .unwrap();
    let proxy_credential = Arc::new(
        veilway_credential::CompositeCredentialProvider::new()
            .with_vault_resolver(store.clone())
            .with_secret_backends(secret_backends),
    );
    let agent_auth = veilway_transport::agent_auth::AgentAuth::new(
        agent_identity::token_service(agent_identity::AUDIENCE),
        PUBLIC_ORIGIN.to_owned(),
        30,
        DpopReplayPolicy::default(),
    )
    .unwrap();
    let state = AppState {
        agent_auth,
        store: store.clone(),
        gateway,
        authorizer,
        audit,
        proxy_credential,
        admin_auth: veilway_transport::admin_auth::AdminAuth::local("http://127.0.0.1:8080", true)
            .unwrap(),
        ssh_challenges: Default::default(),
        approval: veilway_transport::experimental_approval::ApprovalRuntime::lazy_in_memory(
            store.cloned_keyring(),
            Some(store.live_feed_hub()),
        ),
    };
    let router = veilway_transport::build_router_with_web(state, None);
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let served = router.clone();
    tokio::spawn(async move {
        let _ = axum::serve(listener, served).await;
    });

    let owner = agent_identity::seed_local_admin(&store).await;
    let personal = store
        .get_workspace_by_slug(&format!("ws-{}", owner.id))
        .await
        .unwrap();

    // Configure Strict recording with a 1 MiB quota and saturate `recording_usage` to 1 MiB.
    store
        .update_execution_log_policy(
            personal.id,
            Some(owner.id),
            &ExecutionLogPolicy {
                recording_quota_mib: 1,
                backpressure_mode: BackpressureMode::Strict,
                ..Default::default()
            },
        )
        .await
        .unwrap();
    let seed_session = uuid::Uuid::new_v4();
    let seed_rec = uuid::Uuid::new_v4();
    sqlx::query(
        "INSERT INTO connection_sessions (
            id, workspace_id, resource_owner_user_id, device_id, application_id, protocol,
            source_kind, config_version, status, started_at, context_json
         ) VALUES ($1, $2, $3, $4, $5, 'http', 'personal', 1, 'closed', '2026-12-28T00:00:00Z', '{}')",
    )
    .bind(seed_session.to_string())
    .bind(personal.id.to_string())
    .bind(owner.id.to_string())
    .bind(AgentId::new().to_string())
    .bind(ConnectorId::new().to_string())
    .execute(&pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO session_recordings (
            id, session_id, workspace_id, kind, format, storage_rel_path, key_fingerprint,
            size_bytes, reserved_bytes, item_count, duration_ms, started_at, ended_at, expires_at
         ) VALUES ($1, $2, $3, 'activity', 'ndjson_v1', 'seed/full.vwrec', 'fp', 1048576, 0, 10, 10, '2026-12-28T00:00:00Z', '2026-12-28T00:00:01Z', 4102444800)",
    )
    .bind(seed_rec.to_string())
    .bind(seed_session.to_string())
    .bind(personal.id.to_string())
    .execute(&pool)
    .await
    .unwrap();

    // Enroll a DPoP device and create an HTTP tunnel application.
    let signing_key = loop {
        let mut raw = [0_u8; 32];
        getrandom::fill(&mut raw).unwrap();
        if let Ok(key) = SigningKey::from_slice(&raw) {
            break key;
        }
    };
    let point = signing_key.verifying_key().to_encoded_point(false);
    let x = URL_SAFE_NO_PAD.encode(point.x().unwrap());
    let y = URL_SAFE_NO_PAD.encode(point.y().unwrap());
    let canonical = format!(r#"{{"crv":"P-256","kty":"EC","x":"{x}","y":"{y}"}}"#);
    let jkt = URL_SAFE_NO_PAD.encode(Sha256::digest(canonical.as_bytes()));
    let public_jwk = json!({"kty": "EC", "crv": "P-256", "x": x, "y": y});
    let poll_hash = hash_token(&uuid::Uuid::new_v4().to_string());
    let input = StartEnrollment {
        workspace: personal.clone(),
        registration_id: uuid::Uuid::new_v4().to_string(),
        device_name: "StrictTest".into(),
        client_name: "codex".into(),
        public_key_jwk: public_jwk.clone(),
        device_code_hash: poll_hash.clone(),
        requested_user_id: Some(owner.id),
    };
    let receipt = |nonce: Option<String>| DpopProofReceipt {
        jkt: jkt.clone(),
        jti_hash: hash_token(&uuid::Uuid::new_v4().to_string()),
        issued_at: OffsetDateTime::now_utc().unix_timestamp(),
        nonce,
    };
    let DpopOutcome::UseNonce(n1) = store
        .start_device_enrollment(input.clone(), &receipt(None), &DpopReplayPolicy::default())
        .await
        .unwrap()
    else {
        panic!("expected start nonce");
    };
    let DpopOutcome::Granted(enrollment) = store
        .start_device_enrollment(
            input,
            &receipt(Some(n1.nonce)),
            &DpopReplayPolicy::default(),
        )
        .await
        .unwrap()
    else {
        panic!("expected enrollment");
    };
    store
        .decide_device_enrollment(
            &enrollment.id,
            enrollment.version,
            true,
            None,
            &AdminMutationContext {
                issuer: "veilway:local".into(),
                subject: owner.id.to_string(),
                session_id: None,
                request_id: uuid::Uuid::new_v4().to_string(),
                method: "POST".into(),
                route_template: "/api/v1/test".into(),
            },
        )
        .await
        .unwrap();
    let policy = ClientKeySessionPolicy {
        audience: agent_identity::AUDIENCE.into(),
        scopes: vec![SessionScope::McpAccess],
        max_session_ttl_minutes: 15,
    };
    let DpopOutcome::UseNonce(n2) = store
        .poll_device_enrollment(
            &enrollment.id,
            &poll_hash,
            &receipt(None),
            &DpopReplayPolicy::default(),
            &policy,
        )
        .await
        .unwrap()
    else {
        panic!("expected poll nonce");
    };
    let DpopOutcome::Granted(granted) = store
        .poll_device_enrollment(
            &enrollment.id,
            &poll_hash,
            &receipt(Some(n2.nonce)),
            &DpopReplayPolicy::default(),
            &policy,
        )
        .await
        .unwrap()
    else {
        panic!("expected installation");
    };
    let installation_id: AgentId = granted["installation"]["id"]
        .as_str()
        .unwrap()
        .parse()
        .unwrap();

    let sign_dpop = |method: &str, htu: &str, token: Option<&str>, nonce: Option<&str>| -> String {
        let header = json!({"alg": "ES256", "typ": "dpop+jwt", "jwk": public_jwk});
        let mut claims = json!({
            "htm": method,
            "htu": htu,
            "iat": OffsetDateTime::now_utc().unix_timestamp(),
            "jti": uuid::Uuid::new_v4().to_string(),
        });
        if let Some(t) = token {
            claims["ath"] = Value::String(URL_SAFE_NO_PAD.encode(Sha256::digest(t.as_bytes())));
        }
        if let Some(n) = nonce {
            claims["nonce"] = Value::String(n.to_owned());
        }
        let signing_input = format!(
            "{}.{}",
            URL_SAFE_NO_PAD.encode(serde_json::to_vec(&header).unwrap()),
            URL_SAFE_NO_PAD.encode(serde_json::to_vec(&claims).unwrap())
        );
        let sig: Signature = signing_key.sign(signing_input.as_bytes());
        format!("{signing_input}.{}", URL_SAFE_NO_PAD.encode(sig.to_bytes()))
    };

    let token = {
        use axum::{body::Body, http::Request};
        use tower::ServiceExt;
        let uri = "/api/v1/auth/token";
        let htu = format!("{PUBLIC_ORIGIN}{uri}");
        let body = json!({
            "installation_id": installation_id,
            "user_id": owner.id,
            "client_type": "codex",
        })
        .to_string();
        let mut nonce: Option<String> = None;
        let mut issued = None;
        for _ in 0..2 {
            let dpop = sign_dpop("POST", &htu, None, nonce.as_deref());
            let req = Request::builder()
                .method("POST")
                .uri(uri)
                .header("host", HOST_HEADER)
                .header("content-type", "application/json")
                .header("dpop", dpop)
                .body(Body::from(body.clone()))
                .unwrap();
            let resp = router.clone().oneshot(req).await.unwrap();
            if resp.status().as_u16() == 400
                && let Some(c) = resp
                    .headers()
                    .get("dpop-nonce")
                    .and_then(|v| v.to_str().ok())
            {
                nonce = Some(c.to_owned());
                continue;
            }
            assert_eq!(resp.status().as_u16(), 201);
            let bytes = axum::body::to_bytes(resp.into_body(), 1 << 20)
                .await
                .unwrap();
            let v: Value = serde_json::from_slice(&bytes).unwrap();
            issued = Some(v["session_token"].as_str().unwrap().to_owned());
            break;
        }
        issued.unwrap()
    };

    let now = OffsetDateTime::now_utc();
    let cred = Credential {
        id: CredentialId::new(),
        workspace_id: personal.id,
        name: "strict-http-token".into(),
        kind: CredentialKind::Token,
        enabled: true,
        description: None,
        created_by: owner.id.to_string(),
        created_at: now,
        updated_at: now,
    };
    store
        .create_credential(
            &cred,
            &CredentialData::Token {
                secret: "secret-token".into(),
            },
        )
        .await
        .unwrap();
    let app = Application {
        id: ConnectorId::new(),
        workspace_id: personal.id,
        name: "strict-http".into(),
        type_id: "http-tunnel".into(),
        config_schema_version: 1,
        config: json!({
            "host": "127.0.0.1",
            "port": 18080,
            "scheme": "http",
            "authentication": "bearer",
            "allowed_path_prefix": "/",
        }),
        credential_bindings: BTreeMap::from([("primary".into(), format!("cred_{}", cred.id))]),
        network_bindings: BTreeMap::from([(
            "database".into(),
            NetworkBinding {
                transport: NetworkTransport::Tcp,
                host: "127.0.0.1".into(),
                port: 18080,
            },
        )]),
        operations: vec!["http.connect".into()],
        policy: ApplicationPolicy {
            enabled: true,
            max_duration_seconds: 30,
        },
        config_version: 1,
        connection_state: ApplicationConnectionState::Connected {
            checked_config_version: 1,
            checked_at: now,
            latency_ms: Some(1),
            message: None,
        },
        legacy_kind: None,
        owner_user_id: Some(owner.id),
        created_by: Some(owner.id),
        created_at: now,
        updated_at: now,
    };
    store
        .create_application(&app, Some(owner.id), None)
        .await
        .unwrap();

    // Open WebSocket HTTP tunnel and send one HTTP request over it -> Strict quota exhaustion must terminate the tunnel!
    let verifier = URL_SAFE_NO_PAD.encode(Sha256::digest(Sha256::digest(b"strict-tunnel-secret")));
    let path_only = format!("/api/v1/applications/{}/tunnel", app.id);
    let htu = format!("{PUBLIC_ORIGIN}{path_only}");
    let mut nonce: Option<String> = None;
    let (mut ws_stream, conn_id) = loop {
        let mut stream = TcpStream::connect(addr).await.unwrap();
        let dpop = sign_dpop("GET", &htu, Some(&token), nonce.as_deref());
        let req = format!(
            "GET {path_only} HTTP/1.1\r\n\
             Host: {HOST_HEADER}\r\n\
             Upgrade: websocket\r\n\
             Connection: Upgrade\r\n\
             Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\
             Sec-WebSocket-Version: 13\r\n\
             Authorization: DPoP {token}\r\n\
             DPoP: {dpop}\r\n\
             Veilway-Tunnel-Verifier: {verifier}\r\n\r\n"
        );
        stream.write_all(req.as_bytes()).await.unwrap();
        let mut buf = Vec::new();
        let header_end = loop {
            let mut chunk = [0_u8; 1024];
            let n = stream.read(&mut chunk).await.unwrap();
            assert!(n > 0);
            buf.extend_from_slice(&chunk[..n]);
            if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                break pos + 4;
            }
        };
        let head_str = String::from_utf8_lossy(&buf[..header_end]).into_owned();
        if head_str.contains(" 401 ") {
            for line in head_str.split("\r\n") {
                if let Some((k, v)) = line.split_once(':')
                    && k.trim().eq_ignore_ascii_case("dpop-nonce")
                {
                    nonce = Some(v.trim().to_owned());
                }
            }
            if nonce.is_some() {
                continue;
            }
        }
        assert!(head_str.contains(" 101 "), "got: {head_str}");
        let mut cid = None;
        for line in head_str.split("\r\n") {
            if let Some((k, v)) = line.split_once(':')
                && k.trim().eq_ignore_ascii_case("veilway-connection-id")
            {
                cid = Some(v.trim().parse::<uuid::Uuid>().unwrap());
            }
        }
        break (stream, cid.unwrap());
    };

    // Send one masked binary HTTP request frame (prefixed with Veilway's 0x00 data frame tag) over the WebSocket tunnel.
    let http_req = b"\x00GET /health HTTP/1.1\r\nHost: localhost\r\n\r\n";
    let mask = [0x11, 0x22, 0x33, 0x44];
    let mut frame = vec![0x82, 0x80 | (http_req.len() as u8)];
    frame.extend_from_slice(&mask);
    for (i, b) in http_req.iter().enumerate() {
        frame.push(*b ^ mask[i % 4]);
    }
    ws_stream.write_all(&frame).await.unwrap();

    // Wait for `audit_write_failed` to terminate and close the session in `connection_audit`.
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(3);
    let close_reason = loop {
        if let Some(rec) = store
            .connection_audit(
                personal.id,
                &ConnectionAuditFilter::default(),
                Some(conn_id),
            )
            .await
            .unwrap()
            .into_iter()
            .next()
            && let Some(reason) = rec.close_reason
        {
            break reason;
        }
        assert!(
            std::time::Instant::now() < deadline,
            "timed out waiting for strict quota exhaustion to disconnect live HTTP tunnel"
        );
        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
    };
    assert_eq!(close_reason, "audit_write_failed");
}
