#[path = "support/postgres.rs"]
mod postgres;

use time::OffsetDateTime;
use veilway_domain::*;
use veilway_persistence::{DatabaseStore, connect_and_migrate};

const AUDIENCE: &str = "https://veilway.example.com";

fn requirement(scope: SessionScope) -> SessionRequirement<'static> {
    SessionRequirement {
        expected_audience: AUDIENCE,
        required_scope: scope,
    }
}

async fn fixture(store: &DatabaseStore) -> (Agent, ClientKey) {
    let now = OffsetDateTime::now_utc();
    let workspace = Workspace {
        id: WorkspaceId::new(),
        slug: uuid::Uuid::new_v4().to_string(),
        display_name: "Session scope contract".into(),
        created_at: now,
    };
    store.create_workspace(&workspace).await.unwrap();
    let agent = Agent {
        id: AgentId::new(),
        workspace_id: workspace.id,
        name: "scope-agent".into(),
        created_at: now,
    };
    store.create_agent(&agent).await.unwrap();
    let key = ClientKey {
        id: ClientKeyId::new(),
        workspace_id: workspace.id,
        agent_id: Some(agent.id),
        label: "MCP only".into(),
        key_hash: hash_token(&uuid::Uuid::new_v4().to_string()),
        created_at: now,
        revoked_at: None,
        last_used_at: None,
        session_policy: Some(ClientKeySessionPolicy {
            audience: AUDIENCE.into(),
            scopes: vec![SessionScope::McpAccess],
            max_session_ttl_minutes: 20,
        }),
        dpop_jkt: Some("CiSBz8ElOGCeQEKjOp6W_O_ldnUEF8b7DfKPIxvOa-o".into()),
    };
    store.create_client_key(&key).await.unwrap();
    (agent, key)
}

fn request(agent: &Agent) -> SessionIssueRequest {
    SessionIssueRequest {
        id: SessionId::new(),
        agent_id: agent.id,
        workspace_id: agent.workspace_id,
        run_id: Some("scope-contract".into()),
        token_hash: hash_token(&uuid::Uuid::new_v4().to_string()),
        audience: AUDIENCE.into(),
        scopes: vec![SessionScope::McpAccess],
        ttl_minutes: Some(15),
    }
}

#[tokio::test]
async fn sqlite_mcp_only_key_cannot_issue_a_proxy_session() {
    let pool = connect_and_migrate("sqlite::memory:").await.unwrap();
    scope_ceiling_contract(&DatabaseStore::new(pool)).await;
}

#[tokio::test]
// Obsolete PostgreSQL control-plane contract; see ADR-0023.
#[cfg(any())]
#[ignore = "obsolete: PostgreSQL control-plane storage was retired"]
async fn postgres_mcp_only_key_cannot_issue_a_proxy_session() {
    let postgres = postgres::Postgres::start().await;
    let pool = connect_and_migrate(&postgres.url).await.unwrap();
    scope_ceiling_contract(&DatabaseStore::new(pool)).await;
}

#[tokio::test]
async fn sqlite_trusted_session_creation_rejects_invalid_lifetime() {
    let pool = connect_and_migrate("sqlite::memory:").await.unwrap();
    trusted_lifetime_contract(&DatabaseStore::new(pool)).await;
}

async fn trusted_lifetime_contract(store: &DatabaseStore) {
    let (agent, key) = fixture(store).await;
    let issuer = SessionIssuerPolicy::new(AUDIENCE, 30).unwrap();
    let baseline = store
        .create_session_from_client_key(key.id, &request(&agent), &issuer)
        .await
        .unwrap();
    let now = OffsetDateTime::now_utc();
    let mut future = baseline.clone();
    future.created_at = now + time::Duration::minutes(1);
    future.expires_at = now + time::Duration::minutes(16);
    let mut reversed = baseline.clone();
    reversed.expires_at = reversed.created_at;
    let mut too_long = baseline.clone();
    too_long.expires_at = too_long.created_at + time::Duration::minutes(61);
    let mut active_expired = baseline.clone();
    active_expired.created_at = now - time::Duration::minutes(15);
    active_expired.expires_at = now - time::Duration::seconds(1);
    let mut expired_future = baseline.clone();
    expired_future.status = SessionStatus::Expired;
    let mut active_revoked = baseline.clone();
    active_revoked.revoked_at = Some(now);
    for (label, mut candidate) in [
        ("future creation", future),
        ("reversed lifetime", reversed),
        ("61 minute lifetime", too_long),
        ("already expired active session", active_expired),
        ("future expiry marked expired", expired_future),
        ("active with revocation", active_revoked),
    ] {
        candidate.id = SessionId::new();
        candidate.token_hash = hash_token(&uuid::Uuid::new_v4().to_string());
        assert!(
            store.create_session(&candidate).await.is_err(),
            "trusted creation accepted {label}"
        );
        assert!(
            store
                .validate_session_token(
                    &candidate.token_hash,
                    &requirement(SessionScope::McpAccess)
                )
                .await
                .unwrap()
                .is_none()
        );
    }
}

async fn scope_ceiling_contract(store: &DatabaseStore) {
    let (agent, key) = fixture(store).await;
    let policy = SessionIssuerPolicy::new(AUDIENCE, 30).unwrap();
    let issued = store
        .create_session_from_client_key(key.id, &request(&agent), &policy)
        .await
        .unwrap();
    let validated = store
        .validate_session_token(&issued.token_hash, &requirement(SessionScope::McpAccess))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(validated.principal.session_id, issued.id);
    assert_eq!(validated.audience, AUDIENCE);
    assert_eq!(validated.scopes, [SessionScope::McpAccess]);
    assert_eq!(
        issued.expires_at - issued.created_at,
        time::Duration::minutes(15)
    );
    let mut escalated = request(&agent);
    escalated.scopes.push(SessionScope::ProxyAccess);
    assert!(
        store
            .create_session_from_client_key(key.id, &escalated, &policy)
            .await
            .is_err()
    );
    assert!(
        store
            .validate_session_token(
                &escalated.token_hash,
                &requirement(SessionScope::ProxyAccess)
            )
            .await
            .unwrap()
            .is_none()
    );
}

#[tokio::test]
async fn sqlite_exchange_enforces_exact_audience_scope_sets_and_ttl_ceilings() {
    let pool = connect_and_migrate("sqlite::memory:").await.unwrap();
    issuance_bounds_contract(&DatabaseStore::new(pool)).await;
}

#[tokio::test]
// Obsolete PostgreSQL control-plane contract; see ADR-0023.
#[cfg(any())]
#[ignore = "obsolete: PostgreSQL control-plane storage was retired"]
async fn postgres_exchange_enforces_exact_audience_scope_sets_and_ttl_ceilings() {
    let postgres = postgres::Postgres::start().await;
    let pool = connect_and_migrate(&postgres.url).await.unwrap();
    issuance_bounds_contract(&DatabaseStore::new(pool)).await;
}

async fn issuance_bounds_contract(store: &DatabaseStore) {
    let (agent, key) = fixture(store).await;
    let issuer = SessionIssuerPolicy::new(AUDIENCE, 30).unwrap();
    let mut cases = Vec::new();
    for audience in [
        "https://other.example.com",
        "https://VEILWAY.example.com",
        "https://veilway.example.com/",
    ] {
        let mut candidate = request(&agent);
        candidate.audience = audience.into();
        cases.push((candidate, ErrorCode::CapabilityDenied));
    }
    for scopes in [
        vec![],
        vec![SessionScope::McpAccess, SessionScope::McpAccess],
        vec![SessionScope::ProxyAccess],
        vec![SessionScope::McpAccess, SessionScope::ProxyAccess],
    ] {
        let mut candidate = request(&agent);
        let code =
            if scopes.is_empty() || scopes == [SessionScope::McpAccess, SessionScope::McpAccess] {
                ErrorCode::ValidationFailed
            } else {
                ErrorCode::CapabilityDenied
            };
        candidate.scopes = scopes;
        cases.push((candidate, code));
    }
    for ttl in [i64::MIN, -1, 0, 21, 31, 61, i64::MAX] {
        let mut candidate = request(&agent);
        candidate.ttl_minutes = Some(ttl);
        cases.push((candidate, ErrorCode::ValidationFailed));
    }
    for (candidate, code) in cases {
        assert_eq!(
            store
                .create_session_from_client_key(key.id, &candidate, &issuer)
                .await
                .unwrap_err()
                .code,
            code
        );
        assert!(
            store
                .validate_session_token(
                    &candidate.token_hash,
                    &requirement(SessionScope::McpAccess)
                )
                .await
                .unwrap()
                .is_none()
        );
    }
    assert!(
        store.list_client_keys(agent.workspace_id).await.unwrap()[0]
            .last_used_at
            .is_none()
    );

    let mut implicit = request(&agent);
    implicit.ttl_minutes = None;
    let before = OffsetDateTime::now_utc();
    let issued = store
        .create_session_from_client_key(key.id, &implicit, &issuer)
        .await
        .unwrap();
    let after = OffsetDateTime::now_utc();
    assert!(issued.created_at >= before && issued.created_at <= after);
    assert_eq!(
        issued.expires_at - issued.created_at,
        time::Duration::minutes(20)
    );
    assert_eq!(issued.status, SessionStatus::Active);
    assert_eq!(issued.revoked_at, None);
    assert_eq!(
        store.list_client_keys(agent.workspace_id).await.unwrap()[0].last_used_at,
        Some(issued.created_at)
    );
    assert_eq!(
        store
            .validate_session_token(&issued.token_hash, &requirement(SessionScope::ProxyAccess))
            .await
            .unwrap_err()
            .code,
        ErrorCode::CapabilityDenied
    );
    assert_eq!(
        store
            .validate_session_token(
                &issued.token_hash,
                &SessionRequirement {
                    expected_audience: "https://other.example.com",
                    required_scope: SessionScope::McpAccess
                }
            )
            .await
            .unwrap_err()
            .code,
        ErrorCode::AuthRequired
    );

    // Lowering the server ceiling constrains new issuance without extending or
    // recomputing the expiry of a session already issued under a higher ceiling.
    let lower = SessionIssuerPolicy::new(AUDIENCE, 10).unwrap();
    let mut explicit = request(&agent);
    explicit.ttl_minutes = Some(11);
    assert_eq!(
        store
            .create_session_from_client_key(key.id, &explicit, &lower)
            .await
            .unwrap_err()
            .code,
        ErrorCode::ValidationFailed
    );
    let mut lower_request = request(&agent);
    lower_request.ttl_minutes = None;
    let shorter = store
        .create_session_from_client_key(key.id, &lower_request, &lower)
        .await
        .unwrap();
    assert_eq!(
        shorter.expires_at - shorter.created_at,
        time::Duration::minutes(10)
    );
    assert_eq!(
        store
            .validate_session_token(&issued.token_hash, &requirement(SessionScope::McpAccess))
            .await
            .unwrap()
            .unwrap()
            .principal
            .session_expires_at,
        issued.expires_at
    );

    let mut broad_key = key.clone();
    broad_key.id = ClientKeyId::new();
    broad_key.key_hash = hash_token(&uuid::Uuid::new_v4().to_string());
    broad_key.session_policy = Some(ClientKeySessionPolicy {
        audience: AUDIENCE.into(),
        scopes: vec![SessionScope::ProxyAccess, SessionScope::McpAccess],
        max_session_ttl_minutes: 60,
    });
    store.create_client_key(&broad_key).await.unwrap();
    let upper = SessionIssuerPolicy::new(AUDIENCE, 60).unwrap();
    let mut default_request = request(&agent);
    default_request.ttl_minutes = None;
    default_request.scopes = vec![SessionScope::ProxyAccess];
    let default_session = store
        .create_session_from_client_key(broad_key.id, &default_request, &upper)
        .await
        .unwrap();
    assert_eq!(
        default_session.expires_at - default_session.created_at,
        time::Duration::minutes(30)
    );
    assert!(
        store
            .validate_session_token(
                &default_session.token_hash,
                &requirement(SessionScope::ProxyAccess)
            )
            .await
            .unwrap()
            .is_some()
    );
    let mut maximum_request = request(&agent);
    maximum_request.ttl_minutes = Some(60);
    maximum_request.scopes = vec![SessionScope::McpAccess, SessionScope::ProxyAccess];
    let maximum = store
        .create_session_from_client_key(broad_key.id, &maximum_request, &upper)
        .await
        .unwrap();
    assert_eq!(
        maximum.expires_at - maximum.created_at,
        time::Duration::minutes(60)
    );
    for scope in [SessionScope::McpAccess, SessionScope::ProxyAccess] {
        assert!(
            store
                .validate_session_token(&maximum.token_hash, &requirement(scope))
                .await
                .unwrap()
                .is_some()
        );
    }
    let replacement = store
        .rotate_client_key(
            broad_key.workspace_id,
            broad_key.id,
            ClientKeyId::new(),
            &hash_token(&uuid::Uuid::new_v4().to_string()),
        )
        .await
        .unwrap();
    assert_eq!(replacement.session_policy, broad_key.session_policy);
    assert_eq!(
        store
            .validate_session_token(&maximum.token_hash, &requirement(SessionScope::ProxyAccess))
            .await
            .unwrap_err()
            .code,
        ErrorCode::SessionRevoked
    );
}

#[tokio::test]
async fn sqlite_new_keys_require_a_valid_explicit_ceiling() {
    let pool = connect_and_migrate("sqlite::memory:").await.unwrap();
    key_bounds_contract(&DatabaseStore::new(pool)).await;
}

#[tokio::test]
// Obsolete PostgreSQL control-plane contract; see ADR-0023.
#[cfg(any())]
#[ignore = "obsolete: PostgreSQL control-plane storage was retired"]
async fn postgres_new_keys_require_a_valid_explicit_ceiling() {
    let postgres = postgres::Postgres::start().await;
    let pool = connect_and_migrate(&postgres.url).await.unwrap();
    key_bounds_contract(&DatabaseStore::new(pool)).await;
}

async fn key_bounds_contract(store: &DatabaseStore) {
    let (agent, baseline) = fixture(store).await;
    let mut policies = vec![None];
    for audience in [
        "".into(),
        "has space".into(),
        "https://例子.test".into(),
        "a".repeat(2049),
    ] {
        policies.push(Some(ClientKeySessionPolicy {
            audience,
            scopes: vec![SessionScope::McpAccess],
            max_session_ttl_minutes: 30,
        }));
    }
    for scopes in [
        vec![],
        vec![SessionScope::ProxyAccess, SessionScope::ProxyAccess],
    ] {
        policies.push(Some(ClientKeySessionPolicy {
            audience: AUDIENCE.into(),
            scopes,
            max_session_ttl_minutes: 30,
        }));
    }
    for ttl in [0, 61, u32::MAX] {
        policies.push(Some(ClientKeySessionPolicy {
            audience: AUDIENCE.into(),
            scopes: vec![SessionScope::McpAccess],
            max_session_ttl_minutes: ttl,
        }));
    }
    for policy in policies {
        let mut candidate = baseline.clone();
        candidate.id = ClientKeyId::new();
        candidate.key_hash = hash_token(&uuid::Uuid::new_v4().to_string());
        candidate.session_policy = policy;
        assert_eq!(
            store.create_client_key(&candidate).await.unwrap_err().code,
            ErrorCode::ValidationFailed
        );
        assert!(
            store
                .find_client_key_by_hash(&candidate.key_hash)
                .await
                .unwrap()
                .is_none()
        );
    }
    assert_eq!(
        store
            .list_client_keys(agent.workspace_id)
            .await
            .unwrap()
            .len(),
        1
    );
    assert!(serde_json::from_str::<SessionScope>("\"mcp:*\"").is_err());
    assert!(serde_json::from_str::<SessionScope>("\"MCP:ACCESS\"").is_err());
    assert_eq!(
        serde_json::to_string(&SessionScope::McpAccess).unwrap(),
        "\"mcp:access\""
    );
    assert_eq!(
        serde_json::to_string(&SessionScope::ProxyAccess).unwrap(),
        "\"proxy:access\""
    );
    for audience in ["", "a b", "\n", "非ASCII"] {
        assert!(SessionIssuerPolicy::new(audience, 30).is_err());
    }
    for ttl in [0, 61, u32::MAX] {
        assert!(SessionIssuerPolicy::new(AUDIENCE, ttl).is_err());
    }
}

#[tokio::test]
// Obsolete PostgreSQL control-plane contract; see ADR-0023.
#[cfg(any())]
#[ignore = "obsolete: PostgreSQL control-plane storage was retired"]
async fn postgres_trusted_session_creation_rejects_invalid_lifetime() {
    let postgres = postgres::Postgres::start().await;
    let pool = connect_and_migrate(&postgres.url).await.unwrap();
    trusted_lifetime_contract(&DatabaseStore::new(pool)).await;
}

#[tokio::test]
async fn sqlite_validation_fails_closed_for_invalid_persisted_authorization() {
    let pool = connect_and_migrate("sqlite::memory:").await.unwrap();
    corrupted_session_contract(pool).await;
}

#[tokio::test]
// Obsolete PostgreSQL control-plane contract; see ADR-0023.
#[cfg(any())]
#[ignore = "obsolete: PostgreSQL control-plane storage was retired"]
async fn postgres_validation_fails_closed_for_invalid_persisted_authorization() {
    let postgres = postgres::Postgres::start().await;
    let pool = connect_and_migrate(&postgres.url).await.unwrap();
    corrupted_session_contract(pool).await;
}

async fn corrupted_session_contract(pool: sqlx::Pool<sqlx::Any>) {
    let store = DatabaseStore::new(pool.clone());
    let (agent, key) = fixture(&store).await;
    let issuer = SessionIssuerPolicy::new(AUDIENCE, 30).unwrap();
    let baseline = store
        .create_session_from_client_key(key.id, &request(&agent), &issuer)
        .await
        .unwrap();
    let timestamp = |value: OffsetDateTime| {
        value
            .format(&time::format_description::well_known::Rfc3339)
            .unwrap()
    };
    let now = OffsetDateTime::now_utc();
    // External database corruption fixtures may use SQL to seed an impossible
    // persisted state; assertions only consume the public authorization seam.
    let valid = (
        Some(AUDIENCE.to_owned()),
        Some("[\"mcp:access\"]".to_owned()),
        "active",
        timestamp(baseline.created_at),
        timestamp(baseline.expires_at),
        None::<String>,
    );
    let mut cases = Vec::new();
    for scopes in [
        None,
        Some("[\"unknown:access\"]"),
        Some("[]"),
        Some("[\"mcp:access\",\"mcp:access\"]"),
        Some("not json"),
    ] {
        let mut row = valid.clone();
        row.1 = scopes.map(str::to_owned);
        cases.push(("invalid scopes", row));
    }
    for audience in [None, Some(""), Some("https://other.example.com")] {
        let mut row = valid.clone();
        row.0 = audience.map(str::to_owned);
        cases.push(("invalid audience", row));
    }
    for status in ["expired", "unknown"] {
        let mut row = valid.clone();
        row.2 = status;
        cases.push(("non-active status", row));
    }
    let mut row = valid.clone();
    row.5 = Some(timestamp(now));
    cases.push(("active but revoked", row));
    let mut row = valid.clone();
    row.3 = timestamp(now + time::Duration::minutes(1));
    cases.push(("future creation", row));
    let mut row = valid.clone();
    row.3 = "not a time".into();
    cases.push(("invalid creation time", row));
    let mut row = valid.clone();
    row.4 = "not a time".into();
    cases.push(("invalid expiry", row));
    let mut row = valid.clone();
    row.4 = timestamp(baseline.created_at + time::Duration::minutes(61));
    cases.push(("61 minute lifetime", row));
    for (label, (audience, scopes, status, created, expires, revoked)) in cases {
        sqlx::query("UPDATE agent_sessions SET audience = $1, scopes = $2, status = $3, created_at = $4, expires_at = $5, revoked_at = $6 WHERE id = $7")
            .bind(audience).bind(scopes).bind(status).bind(created).bind(expires).bind(revoked).bind(baseline.id.to_string()).execute(&pool).await.unwrap();
        assert!(
            store
                .validate_session_token(&baseline.token_hash, &requirement(SessionScope::McpAccess))
                .await
                .is_err(),
            "invalid persisted session authenticated: {label}"
        );
    }
}

#[tokio::test]
async fn sqlite_missing_or_corrupt_key_ceiling_cannot_issue_or_rotate() {
    let pool = connect_and_migrate("sqlite::memory:").await.unwrap();
    corrupt_key_contract(pool).await;
}

#[tokio::test]
// Obsolete PostgreSQL control-plane contract; see ADR-0023.
#[cfg(any())]
#[ignore = "obsolete: PostgreSQL control-plane storage was retired"]
async fn postgres_missing_or_corrupt_key_ceiling_cannot_issue_or_rotate() {
    let postgres = postgres::Postgres::start().await;
    let pool = connect_and_migrate(&postgres.url).await.unwrap();
    corrupt_key_contract(pool).await;
}

async fn corrupt_key_contract(pool: sqlx::Pool<sqlx::Any>) {
    let store = DatabaseStore::new(pool.clone());
    let (agent, key) = fixture(&store).await;
    let issuer = SessionIssuerPolicy::new(AUDIENCE, 30).unwrap();
    for persisted in [
        None,
        Some("not json"),
        Some(
            r#"{"audience":"https://veilway.example.com","scopes":["unknown"],"max_session_ttl_minutes":30}"#,
        ),
        Some(
            r#"{"audience":"https://veilway.example.com","scopes":[],"max_session_ttl_minutes":30}"#,
        ),
        Some(
            r#"{"audience":"https://veilway.example.com","scopes":["mcp:access"],"max_session_ttl_minutes":61}"#,
        ),
    ] {
        sqlx::query("UPDATE client_keys SET session_policy = $1 WHERE id = $2")
            .bind(persisted)
            .bind(key.id.to_string())
            .execute(&pool)
            .await
            .unwrap();
        assert!(!matches!(
            store.find_client_key_by_hash(&key.key_hash).await,
            Ok(Some(_))
        ));
        let candidate = request(&agent);
        assert!(
            store
                .create_session_from_client_key(key.id, &candidate, &issuer)
                .await
                .is_err()
        );
        assert!(
            store
                .validate_session_token(
                    &candidate.token_hash,
                    &requirement(SessionScope::McpAccess)
                )
                .await
                .unwrap()
                .is_none()
        );
        let replacement_hash = hash_token(&uuid::Uuid::new_v4().to_string());
        assert!(
            store
                .rotate_client_key(
                    key.workspace_id,
                    key.id,
                    ClientKeyId::new(),
                    &replacement_hash
                )
                .await
                .is_err()
        );
        assert!(
            store
                .find_client_key_by_hash(&replacement_hash)
                .await
                .unwrap()
                .is_none()
        );
    }
    sqlx::query("UPDATE client_keys SET session_policy = $1, created_at = $2 WHERE id = $3")
        .bind(serde_json::to_string(key.session_policy.as_ref().unwrap()).unwrap())
        .bind("invalid time")
        .bind(key.id.to_string())
        .execute(&pool)
        .await
        .unwrap();
    assert!(
        store.find_client_key_by_hash(&key.key_hash).await.is_err(),
        "unparseable key metadata must fail closed"
    );
    let candidate = request(&agent);
    assert!(
        store
            .create_session_from_client_key(key.id, &candidate, &issuer)
            .await
            .is_err()
    );
    assert!(
        store
            .validate_session_token(&candidate.token_hash, &requirement(SessionScope::McpAccess))
            .await
            .unwrap()
            .is_none()
    );
}
