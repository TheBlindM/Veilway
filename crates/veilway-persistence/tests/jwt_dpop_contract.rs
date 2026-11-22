#[path = "support/postgres.rs"]
mod postgres;

use time::OffsetDateTime;
use veilway_domain::*;
use veilway_persistence::{DatabaseStore, connect_and_migrate};

const AUDIENCE: &str = "https://veilway.example.com";
const ISSUER: &str = "https://issuer.veilway.example.com";
const JKT: &str = include_str!("../../../fixtures/agent-identity/jkt.txt");

fn proof(nonce: Option<String>) -> DpopProofReceipt {
    DpopProofReceipt {
        jkt: JKT.trim().into(),
        jti_hash: hash_token(&uuid::Uuid::new_v4().to_string()),
        issued_at: OffsetDateTime::now_utc().unix_timestamp(),
        nonce,
    }
}

async fn fixture(store: &DatabaseStore) -> (ClientKey, JwtSessionIssueRequest) {
    let now = OffsetDateTime::now_utc();
    let workspace = Workspace {
        id: WorkspaceId::new(),
        slug: uuid::Uuid::new_v4().to_string(),
        display_name: "DPoP repository contract".into(),
        created_at: now,
    };
    store.create_workspace(&workspace).await.unwrap();
    let agent = Agent {
        id: AgentId::new(),
        workspace_id: workspace.id,
        name: "bound-agent".into(),
        created_at: now,
    };
    store.create_agent(&agent).await.unwrap();
    let key = ClientKey {
        id: ClientKeyId::new(),
        workspace_id: workspace.id,
        agent_id: Some(agent.id),
        label: "Bound sender".into(),
        key_hash: hash_token(&uuid::Uuid::new_v4().to_string()),
        created_at: now,
        revoked_at: None,
        last_used_at: None,
        session_policy: Some(ClientKeySessionPolicy {
            audience: AUDIENCE.into(),
            scopes: vec![SessionScope::McpAccess],
            max_session_ttl_minutes: 30,
        }),
        dpop_jkt: Some(JKT.trim().into()),
    };
    store.create_client_key(&key).await.unwrap();
    let request = JwtSessionIssueRequest {
        runtime: None,
        id: SessionId::new(),
        agent_id: agent.id,
        workspace_id: workspace.id,
        run_id: Some("bound-run".into()),
        audience: AUDIENCE.into(),
        scopes: vec![SessionScope::McpAccess],
        ttl_minutes: Some(15),
    };
    (key, request)
}

#[tokio::test]
async fn sqlite_bound_session_requires_nonce_and_consumes_each_proof_once() {
    let pool = connect_and_migrate("sqlite::memory:").await.unwrap();
    bound_session_contract(&DatabaseStore::new(pool)).await;
}

#[tokio::test]
// Obsolete PostgreSQL control-plane contract; see ADR-0023.
#[cfg(any())]
#[ignore = "obsolete: PostgreSQL control-plane storage was retired"]
async fn postgres_bound_session_requires_nonce_and_consumes_each_proof_once() {
    let postgres = postgres::Postgres::start().await;
    let pool = connect_and_migrate(&postgres.url).await.unwrap();
    bound_session_contract(&DatabaseStore::new(pool)).await;
}

async fn bound_session_contract(store: &DatabaseStore) {
    let (key, request) = fixture(store).await;
    let issuer = JwtIssuerPolicy::new(ISSUER, AUDIENCE, 30).unwrap();
    let replay = DpopReplayPolicy::default();
    let nonce = match store
        .issue_dpop_session(key.id, &request, &issuer, &proof(None), &replay)
        .await
        .unwrap()
    {
        DpopOutcome::UseNonce(challenge) => challenge.nonce,
        DpopOutcome::Granted(_) => panic!("bootstrap without a nonce must not issue a grant"),
    };
    let exchange_proof = proof(Some(nonce));
    let grant = match store
        .issue_dpop_session(key.id, &request, &issuer, &exchange_proof, &replay)
        .await
        .unwrap()
    {
        DpopOutcome::Granted(grant) => grant,
        DpopOutcome::UseNonce(_) => panic!("valid bootstrap nonce was not accepted"),
    };
    assert_eq!(grant.claims.jti, request.id);
    assert_eq!(grant.claims.client_id, key.id);
    assert_eq!(grant.claims.cnf.jkt, JKT.trim());
    assert_eq!(grant.claims.iss, ISSUER);
    assert_eq!(grant.claims.aud, AUDIENCE);
    assert_eq!(grant.claims.nbf, grant.claims.iat);
    assert_eq!(grant.claims.exp - grant.claims.iat, 900);
    assert_eq!(grant.status, SessionStatus::Active);
    assert!(
        store
            .issue_dpop_session(key.id, &request, &issuer, &exchange_proof, &replay)
            .await
            .is_err()
    );

    let requirement = SessionRequirement {
        expected_audience: AUDIENCE,
        required_scope: SessionScope::McpAccess,
    };
    let nonce = match store
        .authorize_dpop_session(&grant.claims, &proof(None), &requirement, &replay)
        .await
        .unwrap()
    {
        DpopOutcome::UseNonce(challenge) => challenge.nonce,
        DpopOutcome::Granted(_) => {
            panic!("resource nonce must be checked independently of bootstrap")
        }
    };
    let access_proof = proof(Some(nonce));
    let validated = match store
        .authorize_dpop_session(&grant.claims, &access_proof, &requirement, &replay)
        .await
        .unwrap()
    {
        DpopOutcome::Granted(validated) => validated,
        DpopOutcome::UseNonce(_) => panic!("valid resource nonce was not accepted"),
    };
    assert_eq!(validated.principal.session_id, grant.claims.jti);
    assert!(
        store
            .authorize_dpop_session(&grant.claims, &access_proof, &requirement, &replay)
            .await
            .is_err()
    );
    store
        .revalidate_existing_session(&grant.claims, &requirement)
        .await
        .unwrap();
    store
        .revalidate_existing_session(&grant.claims, &requirement)
        .await
        .unwrap();
    store
        .revoke_client_key(key.workspace_id, key.id)
        .await
        .unwrap();
    assert!(
        store
            .revalidate_existing_session(&grant.claims, &requirement)
            .await
            .is_err()
    );
}

// Every clock test replaces only this disposable database's explicit clock view.
// Neither the host clock nor production policy is changed.
const EPOCH: i64 = 1_800_000_000;
async fn clock_fixture(pool: &sqlx::AnyPool) {
    sqlx::query("CREATE TABLE fixture_clock (epoch_seconds BIGINT NOT NULL)")
        .execute(pool)
        .await
        .unwrap();
    sqlx::query("INSERT INTO fixture_clock VALUES ($1)")
        .bind(EPOCH)
        .execute(pool)
        .await
        .unwrap();
    sqlx::query("DROP VIEW agent_auth_clock")
        .execute(pool)
        .await
        .unwrap();
    sqlx::query("CREATE VIEW agent_auth_clock AS SELECT epoch_seconds FROM fixture_clock")
        .execute(pool)
        .await
        .unwrap();
}
async fn set_time(pool: &sqlx::AnyPool, epoch: i64) {
    sqlx::query("UPDATE fixture_clock SET epoch_seconds = $1")
        .bind(epoch)
        .execute(pool)
        .await
        .unwrap();
}
fn at(epoch: i64, nonce: Option<String>) -> DpopProofReceipt {
    DpopProofReceipt {
        issued_at: epoch,
        ..proof(nonce)
    }
}
fn requirement() -> SessionRequirement<'static> {
    SessionRequirement {
        expected_audience: AUDIENCE,
        required_scope: SessionScope::McpAccess,
    }
}
fn issuer() -> JwtIssuerPolicy {
    JwtIssuerPolicy::new(ISSUER, AUDIENCE, 30).unwrap()
}
fn challenge<T: std::fmt::Debug>(outcome: DpopOutcome<T>) -> String {
    match outcome {
        DpopOutcome::UseNonce(nonce) => nonce.nonce,
        other => panic!("expected nonce challenge: {other:?}"),
    }
}
fn granted<T: std::fmt::Debug>(outcome: DpopOutcome<T>) -> T {
    match outcome {
        DpopOutcome::Granted(value) => value,
        other => panic!("expected grant: {other:?}"),
    }
}
async fn issue_at(
    store: &DatabaseStore,
    key: &ClientKey,
    request: &JwtSessionIssueRequest,
    now: i64,
) -> (JwtSessionGrant, DpopProofReceipt) {
    let policy = DpopReplayPolicy::default();
    let nonce = challenge(
        store
            .issue_dpop_session(key.id, request, &issuer(), &at(now, None), &policy)
            .await
            .unwrap(),
    );
    let receipt = at(now, Some(nonce));
    let grant = granted(
        store
            .issue_dpop_session(key.id, request, &issuer(), &receipt, &policy)
            .await
            .unwrap(),
    );
    (grant, receipt)
}
async fn access_nonce(store: &DatabaseStore, grant: &JwtSessionGrant, now: i64) -> String {
    challenge(
        store
            .authorize_dpop_session(
                &grant.claims,
                &at(now, None),
                &requirement(),
                &DpopReplayPolicy::default(),
            )
            .await
            .unwrap(),
    )
}
async fn count(pool: &sqlx::AnyPool, table: &str) -> i64 {
    // Table comes exclusively from static names in this contract suite.
    sqlx::query_scalar(&format!("SELECT COUNT(*) FROM {table}"))
        .fetch_one(pool)
        .await
        .unwrap()
}
macro_rules! paired_contract {
    ($sqlite:ident, $postgres:ident, $contract:ident) => {
        #[tokio::test]
        async fn $sqlite() {
            let pool = connect_and_migrate("sqlite::memory:").await.unwrap();
            $contract(pool).await;
        }
        #[tokio::test]
        // Obsolete PostgreSQL control-plane contract; see ADR-0023.
        #[cfg(any())]
        #[ignore = "obsolete: PostgreSQL control-plane storage was retired"]
        async fn $postgres() {
            let pg = postgres::Postgres::start().await;
            let pool = connect_and_migrate(&pg.url).await.unwrap();
            $contract(pool).await;
        }
    };
}

paired_contract!(
    sqlite_complete_claims_and_bound_key,
    postgres_complete_claims_and_bound_key,
    complete_claims_contract
);
async fn complete_claims_contract(pool: sqlx::AnyPool) {
    clock_fixture(&pool).await;
    let store = DatabaseStore::new(pool.clone());
    let (key, mut request) = fixture(&store).await;
    let (grant, _) = issue_at(&store, &key, &request, EPOCH).await;
    let nonce = access_nonce(&store, &grant, EPOCH).await;
    let receipt = at(EPOCH, Some(nonce));
    let mut variants = Vec::new();
    macro_rules! changed {
        ($field:ident, $value:expr) => {{
            let mut c = grant.claims.clone();
            c.$field = $value;
            variants.push(c);
        }};
    }
    changed!(iss, "https://wrong.example.com".into());
    changed!(aud, "https://wrong.example.com".into());
    changed!(sub, AgentId::new());
    changed!(client_id, ClientKeyId::new());
    changed!(jti, SessionId::new());
    changed!(workspace_id, WorkspaceId::new());
    changed!(run_id, None);
    changed!(iat, EPOCH - 1);
    changed!(nbf, EPOCH - 1);
    changed!(exp, grant.claims.exp + 1);
    changed!(scope, "mcp:access proxy:access".into());
    changed!(
        cnf,
        AgentJwtConfirmation {
            jkt: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA".into()
        }
    );
    for claims in variants {
        assert!(
            store
                .authorize_dpop_session(
                    &claims,
                    &receipt,
                    &requirement(),
                    &DpopReplayPolicy::default()
                )
                .await
                .is_err()
        );
    }
    assert_eq!(
        count(&pool, "agent_dpop_proofs").await,
        1,
        "claims failure cannot burn the proof"
    );
    let validated = granted(
        store
            .authorize_dpop_session(
                &grant.claims,
                &receipt,
                &requirement(),
                &DpopReplayPolicy::default(),
            )
            .await
            .unwrap(),
    );
    assert_eq!(validated.observed_at.unix_timestamp(), EPOCH);
    for run_id in [
        Some(String::new()),
        Some("x".repeat(1025)),
        Some("bad\nrun".into()),
    ] {
        request.run_id = run_id;
        assert_eq!(
            store
                .issue_dpop_session(
                    key.id,
                    &request,
                    &issuer(),
                    &at(EPOCH, None),
                    &DpopReplayPolicy::default()
                )
                .await
                .unwrap_err()
                .code,
            ErrorCode::ValidationFailed
        );
    }
    request.run_id = None;
    request.ttl_minutes = Some(31);
    assert!(
        store
            .issue_dpop_session(
                key.id,
                &request,
                &issuer(),
                &at(EPOCH, None),
                &DpopReplayPolicy::default()
            )
            .await
            .is_err()
    );
    request.ttl_minutes = Some(1);
    request.scopes = vec![SessionScope::ProxyAccess];
    assert_eq!(
        store
            .issue_dpop_session(
                key.id,
                &request,
                &issuer(),
                &at(EPOCH, None),
                &DpopReplayPolicy::default()
            )
            .await
            .unwrap_err()
            .code,
        ErrorCode::CapabilityDenied
    );
    let mut wrong_binding = at(EPOCH, None);
    wrong_binding.jkt = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA".into();
    request.scopes = vec![SessionScope::McpAccess];
    assert!(
        store
            .issue_dpop_session(
                key.id,
                &request,
                &issuer(),
                &wrong_binding,
                &DpopReplayPolicy::default()
            )
            .await
            .is_err()
    );
    assert_eq!(count(&pool, "agent_sessions").await, 1);
    assert_eq!(count(&pool, "agent_dpop_proofs").await, 2);
}

paired_contract!(
    sqlite_global_replay_and_nonce_context,
    postgres_global_replay_and_nonce_context,
    global_replay_contract
);
async fn global_replay_contract(pool: sqlx::AnyPool) {
    clock_fixture(&pool).await;
    let store = DatabaseStore::new(pool.clone());
    let (key, mut request) = fixture(&store).await;
    let (grant, exchange) = issue_at(&store, &key, &request, EPOCH).await;
    // A bootstrap nonce never authorizes a resource, and the challenge burns nothing.
    let wrong_context = at(EPOCH, exchange.nonce.clone());
    let nonce = challenge(
        store
            .authorize_dpop_session(
                &grant.claims,
                &wrong_context,
                &requirement(),
                &DpopReplayPolicy::default(),
            )
            .await
            .unwrap(),
    );
    let receipt = at(EPOCH, Some(nonce.clone()));
    granted(
        store
            .authorize_dpop_session(
                &grant.claims,
                &receipt,
                &requirement(),
                &DpopReplayPolicy::default(),
            )
            .await
            .unwrap(),
    );
    // Nonce is reusable with fresh proof identifiers.
    granted(
        store
            .authorize_dpop_session(
                &grant.claims,
                &at(EPOCH, Some(nonce.clone())),
                &requirement(),
                &DpopReplayPolicy::default(),
            )
            .await
            .unwrap(),
    );
    let mut bootstrap_replay = exchange.clone();
    bootstrap_replay.nonce = Some(nonce);
    assert!(
        store
            .authorize_dpop_session(
                &grant.claims,
                &bootstrap_replay,
                &requirement(),
                &DpopReplayPolicy::default()
            )
            .await
            .is_err()
    );
    request.id = SessionId::new();
    let (second, _) = issue_at(&store, &key, &request, EPOCH).await;
    assert!(
        store
            .authorize_dpop_session(
                &second.claims,
                &receipt,
                &requirement(),
                &DpopReplayPolicy::default()
            )
            .await
            .is_err()
    );
    let replacement = store
        .rotate_client_key(
            key.workspace_id,
            key.id,
            ClientKeyId::new(),
            &hash_token("rotated-fixture"),
        )
        .await
        .unwrap();
    assert_eq!(replacement.dpop_jkt, key.dpop_jkt);
    request.id = SessionId::new();
    let (rotated, _) = issue_at(&store, &replacement, &request, EPOCH).await;
    assert!(
        store
            .authorize_dpop_session(
                &rotated.claims,
                &receipt,
                &requirement(),
                &DpopReplayPolicy::default()
            )
            .await
            .is_err()
    );
    assert!(
        store
            .revalidate_existing_session(&grant.claims, &requirement())
            .await
            .is_err()
    );
    // Same literal proof identifier belongs to a distinct replay namespace for another JKT.
    let mut other_key = replacement.clone();
    other_key.id = ClientKeyId::new();
    other_key.key_hash = hash_token("other-fixture");
    other_key.dpop_jkt = Some("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA".into());
    store.create_client_key(&other_key).await.unwrap();
    request.id = SessionId::new();
    let mut other_proof = at(EPOCH, None);
    other_proof.jkt = other_key.dpop_jkt.clone().unwrap();
    let other_nonce = challenge(
        store
            .issue_dpop_session(
                other_key.id,
                &request,
                &issuer(),
                &other_proof,
                &DpopReplayPolicy::default(),
            )
            .await
            .unwrap(),
    );
    other_proof.jti_hash = receipt.jti_hash.clone();
    other_proof.nonce = Some(other_nonce);
    granted(
        store
            .issue_dpop_session(
                other_key.id,
                &request,
                &issuer(),
                &other_proof,
                &DpopReplayPolicy::default(),
            )
            .await
            .unwrap(),
    );
    assert_eq!(
        count(&pool, "agent_dpop_proofs").await,
        6,
        "rotation/revocation never refunds proof state"
    );
}

paired_contract!(
    sqlite_clock_rollback_and_bounded_gc,
    postgres_clock_rollback_and_bounded_gc,
    clock_contract
);
async fn clock_contract(pool: sqlx::AnyPool) {
    clock_fixture(&pool).await;
    let store = DatabaseStore::new(pool.clone());
    let (key, request) = fixture(&store).await;
    let (grant, old_receipt) = issue_at(&store, &key, &request, EPOCH).await;
    let nonce = access_nonce(&store, &grant, EPOCH).await;
    // Age boundary is inclusive; future skew at five seconds is inclusive.
    for timestamp in [EPOCH - 120, EPOCH + 5] {
        granted(
            store
                .authorize_dpop_session(
                    &grant.claims,
                    &at(timestamp, Some(nonce.clone())),
                    &requirement(),
                    &DpopReplayPolicy::default(),
                )
                .await
                .unwrap(),
        );
    }
    for timestamp in [EPOCH - 121, EPOCH + 6] {
        assert!(
            store
                .authorize_dpop_session(
                    &grant.claims,
                    &at(timestamp, Some(nonce.clone())),
                    &requirement(),
                    &DpopReplayPolicy::default()
                )
                .await
                .is_err()
        );
    }
    set_time(&pool, EPOCH + 120).await;
    challenge(
        store
            .authorize_dpop_session(
                &grant.claims,
                &at(EPOCH + 120, Some(nonce)),
                &requirement(),
                &DpopReplayPolicy::default(),
            )
            .await
            .unwrap(),
    );
    set_time(&pool, EPOCH + 119).await;
    for error in [
        store
            .issue_dpop_session(
                key.id,
                &request,
                &issuer(),
                &at(EPOCH + 119, None),
                &DpopReplayPolicy::default(),
            )
            .await
            .unwrap_err(),
        store
            .authorize_dpop_session(
                &grant.claims,
                &at(EPOCH + 119, None),
                &requirement(),
                &DpopReplayPolicy::default(),
            )
            .await
            .unwrap_err(),
        store
            .revalidate_existing_session(&grant.claims, &requirement())
            .await
            .unwrap_err(),
        store.purge_dpop_state(1).await.unwrap_err(),
    ] {
        assert_eq!(error.code, ErrorCode::UpstreamUnavailable);
    }
    assert_eq!(count(&pool, "agent_dpop_proofs").await, 3);
    set_time(&pool, EPOCH + 130).await;
    let purged = store.purge_dpop_state(1).await.unwrap();
    assert_eq!(purged.proofs, 1);
    assert_eq!(purged.nonces, 1);
    assert_eq!(count(&pool, "agent_dpop_proofs").await, 2);
    store.purge_dpop_state(100).await.unwrap();
    assert_eq!(count(&pool, "agent_dpop_proofs").await, 0);
    assert!(
        store
            .issue_dpop_session(
                key.id,
                &request,
                &issuer(),
                &old_receipt,
                &DpopReplayPolicy::default()
            )
            .await
            .is_err(),
        "original proof stays too old after cleanup"
    );
    // A forward-time denial must itself persist the watermark.
    set_time(&pool, grant.claims.exp + 100).await;
    assert_eq!(
        store
            .revalidate_existing_session(&grant.claims, &requirement())
            .await
            .unwrap_err()
            .code,
        ErrorCode::SessionExpired
    );
    set_time(&pool, grant.claims.exp - 1).await;
    assert_eq!(
        store
            .revalidate_existing_session(&grant.claims, &requirement())
            .await
            .unwrap_err()
            .code,
        ErrorCode::UpstreamUnavailable
    );
}

paired_contract!(
    sqlite_capacity_denials_do_not_evict_or_burn,
    postgres_capacity_denials_do_not_evict_or_burn,
    capacity_contract
);
async fn capacity_contract(pool: sqlx::AnyPool) {
    clock_fixture(&pool).await;
    let store = DatabaseStore::new(pool.clone());
    let (key, mut request) = fixture(&store).await;
    let tiny = DpopReplayPolicy::new(DpopCapacityLimits {
        global_proofs: 2,
        workspace_proofs: 2,
        jkt_proofs: 2,
        global_nonces: 2,
        workspace_nonces: 2,
        jkt_nonces: 2,
    })
    .unwrap();
    let nonce = challenge(
        store
            .issue_dpop_session(key.id, &request, &issuer(), &at(EPOCH, None), &tiny)
            .await
            .unwrap(),
    );
    let receipt = at(EPOCH, Some(nonce.clone()));
    let grant = granted(
        store
            .issue_dpop_session(key.id, &request, &issuer(), &receipt, &tiny)
            .await
            .unwrap(),
    );
    request.id = SessionId::new();
    granted(
        store
            .issue_dpop_session(
                key.id,
                &request,
                &issuer(),
                &at(EPOCH, Some(nonce.clone())),
                &tiny,
            )
            .await
            .unwrap(),
    );
    request.id = SessionId::new();
    let retry = at(EPOCH, Some(nonce));
    assert_eq!(
        store
            .issue_dpop_session(key.id, &request, &issuer(), &retry, &tiny)
            .await
            .unwrap_err()
            .code,
        ErrorCode::RateLimited
    );
    assert_eq!(count(&pool, "agent_dpop_proofs").await, 2);
    assert_eq!(count(&pool, "agent_sessions").await, 2);
    assert!(
        store
            .issue_dpop_session(key.id, &request, &issuer(), &receipt, &tiny)
            .await
            .is_err()
    );
    let resource_nonce = challenge(
        store
            .authorize_dpop_session(&grant.claims, &at(EPOCH, None), &requirement(), &tiny)
            .await
            .unwrap(),
    );
    assert_eq!(
        store
            .authorize_dpop_session(&grant.claims, &at(EPOCH, None), &requirement(), &tiny)
            .await
            .unwrap_err()
            .code,
        ErrorCode::RateLimited
    );
    assert_eq!(count(&pool, "agent_dpop_nonces").await, 2);
    assert_eq!(
        store
            .authorize_dpop_session(
                &grant.claims,
                &at(EPOCH, Some(resource_nonce)),
                &requirement(),
                &tiny
            )
            .await
            .unwrap_err()
            .code,
        ErrorCode::RateLimited
    );
    // Automatic independent GC makes progress although the preceding admission denied.
    set_time(&pool, EPOCH + 131).await;
    let nonce = challenge(
        store
            .issue_dpop_session(key.id, &request, &issuer(), &at(EPOCH + 131, None), &tiny)
            .await
            .unwrap(),
    );
    let receipt = DpopProofReceipt {
        issued_at: EPOCH + 131,
        nonce: Some(nonce),
        ..retry
    };
    granted(
        store
            .issue_dpop_session(key.id, &request, &issuer(), &receipt, &tiny)
            .await
            .unwrap(),
    );
    assert_eq!(count(&pool, "agent_dpop_proofs").await, 1);
}

paired_contract!(
    sqlite_failed_transaction_rolls_back_proof_and_last_used,
    postgres_failed_transaction_rolls_back_proof_and_last_used,
    rollback_contract
);
async fn rollback_contract(pool: sqlx::AnyPool) {
    clock_fixture(&pool).await;
    let store = DatabaseStore::new(pool.clone());
    let (key, mut request) = fixture(&store).await;
    let (_grant, original) = issue_at(&store, &key, &request, EPOCH).await;
    set_time(&pool, EPOCH + 1).await;
    let receipt = at(EPOCH + 1, original.nonce);
    // Duplicate session ID fails after proof insertion; all writes must roll back.
    assert_eq!(
        store
            .issue_dpop_session(
                key.id,
                &request,
                &issuer(),
                &receipt,
                &DpopReplayPolicy::default()
            )
            .await
            .unwrap_err()
            .code,
        ErrorCode::Internal
    );
    assert_eq!(count(&pool, "agent_dpop_proofs").await, 1);
    let used = store
        .list_client_keys(key.workspace_id)
        .await
        .unwrap()
        .into_iter()
        .find(|k| k.id == key.id)
        .unwrap()
        .last_used_at
        .unwrap()
        .unix_timestamp();
    assert_eq!(used, EPOCH);
    let watermark: i64 =
        sqlx::query_scalar("SELECT observed_epoch FROM agent_auth_guard WHERE id = 1")
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(
        watermark, EPOCH,
        "uncommitted observations cannot establish rollback protection"
    );
    request.id = SessionId::new();
    granted(
        store
            .issue_dpop_session(
                key.id,
                &request,
                &issuer(),
                &receipt,
                &DpopReplayPolicy::default(),
            )
            .await
            .unwrap(),
    );
    assert_eq!(count(&pool, "agent_dpop_proofs").await, 2);
}

#[tokio::test]
async fn sqlite_independent_process_replay_and_waited_deadlines() {
    let directory = tempfile::tempdir().unwrap();
    let url = format!("sqlite://{}", directory.path().join("dpop.db").display());
    process_and_wait_contract(&url).await;
}
#[tokio::test]
// Obsolete PostgreSQL control-plane contract; see ADR-0023.
#[cfg(any())]
#[ignore = "obsolete: PostgreSQL control-plane storage was retired"]
async fn postgres_independent_process_replay_and_waited_deadlines() {
    let pg = postgres::Postgres::start().await;
    process_and_wait_contract(&pg.url).await;
}

#[tokio::test]
#[ignore = "subprocess helper launched only by the public repository contract"]
async fn dpop_process_contender() {
    let Ok(url) = std::env::var("VEILWAY_DPOP_FIXTURE_URL") else {
        return;
    };
    let pool = connect_and_migrate(&url).await.unwrap();
    let store = DatabaseStore::new(pool);
    let claims: AgentJwtClaims =
        serde_json::from_str(&std::env::var("VEILWAY_DPOP_FIXTURE_CLAIMS").unwrap()).unwrap();
    let receipt = DpopProofReceipt {
        jkt: claims.cnf.jkt.clone(),
        jti_hash: std::env::var("VEILWAY_DPOP_FIXTURE_JTI_HASH").unwrap(),
        issued_at: EPOCH,
        nonce: Some(std::env::var("VEILWAY_DPOP_FIXTURE_NONCE").unwrap()),
    };
    let marker = match store
        .authorize_dpop_session(
            &claims,
            &receipt,
            &requirement(),
            &DpopReplayPolicy::default(),
        )
        .await
    {
        Ok(DpopOutcome::Granted(_)) => "granted",
        Err(error) if error.code == ErrorCode::AuthRequired => "replayed",
        other => panic!("unexpected process result: {other:?}"),
    };
    std::fs::write(
        std::env::var("VEILWAY_DPOP_FIXTURE_RESULT").unwrap(),
        marker,
    )
    .unwrap();
}

async fn process_and_wait_contract(url: &str) {
    let pool = connect_and_migrate(url).await.unwrap();
    clock_fixture(&pool).await;
    let store = DatabaseStore::new(pool.clone());
    let (key, request) = fixture(&store).await;
    let (grant, _) = issue_at(&store, &key, &request, EPOCH).await;
    let nonce = access_nonce(&store, &grant, EPOCH).await;
    let receipt = at(EPOCH, Some(nonce.clone()));
    let outputs = tempfile::tempdir().unwrap();
    let mut children = Vec::new();
    for index in 0..2 {
        let result = outputs.path().join(format!("result-{index}"));
        let child = std::process::Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "dpop_process_contender",
                "--ignored",
                "--nocapture",
            ])
            .env("VEILWAY_DPOP_FIXTURE_URL", url)
            .env(
                "VEILWAY_DPOP_FIXTURE_CLAIMS",
                serde_json::to_string(&grant.claims).unwrap(),
            )
            .env("VEILWAY_DPOP_FIXTURE_JTI_HASH", &receipt.jti_hash)
            .env("VEILWAY_DPOP_FIXTURE_NONCE", &nonce)
            .env("VEILWAY_DPOP_FIXTURE_RESULT", &result)
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .spawn()
            .unwrap();
        children.push((child, result));
    }
    let markers = tokio::task::spawn_blocking(move || {
        let mut markers = Vec::new();
        for (mut child, result) in children {
            assert!(
                child.wait().unwrap().success(),
                "independent contender failed"
            );
            markers.push(std::fs::read_to_string(result).unwrap());
        }
        markers.sort();
        markers
    })
    .await
    .unwrap();
    assert_eq!(markers, ["granted", "replayed"]);
    assert_eq!(count(&pool, "agent_dpop_proofs").await, 2);
    // Start a second process-independent pool before taking the global guard.
    let other = DatabaseStore::new(connect_and_migrate(url).await.unwrap());
    // Reading time before a lock wait would incorrectly accept this old proof.
    let mut guard = pool.begin().await.unwrap();
    sqlx::query("UPDATE agent_auth_guard SET observed_epoch = observed_epoch WHERE id = 1")
        .execute(&mut *guard)
        .await
        .unwrap();
    let contender_store = other.clone();
    let contender_claims = grant.claims.clone();
    let contender_proof = at(EPOCH, Some(nonce.clone()));
    let contender = tokio::spawn(async move {
        contender_store
            .authorize_dpop_session(
                &contender_claims,
                &contender_proof,
                &requirement(),
                &DpopReplayPolicy::default(),
            )
            .await
    });
    tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    assert!(!contender.is_finished());
    sqlx::query("UPDATE fixture_clock SET epoch_seconds = $1")
        .bind(EPOCH + 121)
        .execute(&mut *guard)
        .await
        .unwrap();
    guard.commit().await.unwrap();
    assert_eq!(
        contender.await.unwrap().unwrap_err().code,
        ErrorCode::AuthRequired
    );
    assert_eq!(count(&pool, "agent_dpop_proofs").await, 2);
    // Cancellation while waiting consumes neither proof nor last_used.
    let mut guard = pool.begin().await.unwrap();
    sqlx::query("UPDATE agent_auth_guard SET observed_epoch = observed_epoch WHERE id = 1")
        .execute(&mut *guard)
        .await
        .unwrap();
    let contender_store = other.clone();
    let contender_claims = grant.claims.clone();
    let contender = tokio::spawn(async move {
        contender_store
            .authorize_dpop_session(
                &contender_claims,
                &at(EPOCH + 121, None),
                &requirement(),
                &DpopReplayPolicy::default(),
            )
            .await
    });
    tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    contender.abort();
    guard.commit().await.unwrap();
    assert!(contender.await.unwrap_err().is_cancelled());
    assert_eq!(count(&pool, "agent_dpop_proofs").await, 2);
    // A session that expires while waiting is rejected at the locked DB time.
    let nonce = access_nonce(&store, &grant, EPOCH + 121).await;
    let mut guard = pool.begin().await.unwrap();
    sqlx::query("UPDATE agent_auth_guard SET observed_epoch = observed_epoch WHERE id = 1")
        .execute(&mut *guard)
        .await
        .unwrap();
    let contender_claims = grant.claims.clone();
    let contender = tokio::spawn(async move {
        other
            .authorize_dpop_session(
                &contender_claims,
                &at(EPOCH + 121, Some(nonce)),
                &requirement(),
                &DpopReplayPolicy::default(),
            )
            .await
    });
    tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    assert!(!contender.is_finished());
    sqlx::query("UPDATE fixture_clock SET epoch_seconds = $1")
        .bind(grant.claims.exp)
        .execute(&mut *guard)
        .await
        .unwrap();
    guard.commit().await.unwrap();
    assert_eq!(
        contender.await.unwrap().unwrap_err().code,
        ErrorCode::SessionExpired
    );
    assert_eq!(count(&pool, "agent_dpop_proofs").await, 2);
}

#[tokio::test]
async fn sqlite_real_pre_dpop_schema_upgrade_preserves_history() {
    let directory = tempfile::tempdir().unwrap();
    let url = format!(
        "sqlite://{}?mode=rwc",
        directory.path().join("upgrade.db").display()
    );
    upgrade_contract(&url, "migrations", 16).await;
}
#[tokio::test]
// Obsolete PostgreSQL control-plane contract; see ADR-0023.
#[cfg(any())]
#[ignore = "obsolete: PostgreSQL control-plane storage was retired"]
async fn postgres_real_pre_dpop_schema_upgrade_preserves_history() {
    let pg = postgres::Postgres::start().await;
    upgrade_contract(&pg.url, "migrations-postgres", 6).await;
}
async fn upgrade_contract(url: &str, migration_directory: &str, version: i64) {
    let old = tempfile::tempdir().unwrap();
    let source = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join(migration_directory);
    for entry in std::fs::read_dir(source).unwrap() {
        let entry = entry.unwrap();
        let name = entry.file_name();
        let number: i64 = name
            .to_str()
            .unwrap()
            .split('_')
            .next()
            .unwrap()
            .parse()
            .unwrap();
        if number < version {
            std::fs::copy(entry.path(), old.path().join(name)).unwrap();
        }
    }
    sqlx::any::install_default_drivers();
    let pool = sqlx::any::AnyPoolOptions::new()
        .max_connections(1)
        .connect(url)
        .await
        .unwrap();
    sqlx::migrate::Migrator::new(old.path())
        .await
        .unwrap()
        .run(&pool)
        .await
        .unwrap();
    let workspace = WorkspaceId::new();
    let agent = AgentId::new();
    let key = ClientKeyId::new();
    let created = "2025-01-01T00:00:00Z";
    let revoked = "2025-01-01T00:10:00Z";
    sqlx::query("INSERT INTO workspaces (id, slug, display_name, created_at) VALUES ($1, 'legacy-dpop', 'Legacy', $2)").bind(workspace.to_string()).bind(created).execute(&pool).await.unwrap();
    sqlx::query(
        "INSERT INTO agents (id, workspace_id, name, created_at) VALUES ($1, $2, 'Legacy', $3)",
    )
    .bind(agent.to_string())
    .bind(workspace.to_string())
    .bind(created)
    .execute(&pool)
    .await
    .unwrap();
    let policy = serde_json::to_string(&ClientKeySessionPolicy {
        audience: AUDIENCE.into(),
        scopes: vec![SessionScope::McpAccess],
        max_session_ttl_minutes: 30,
    })
    .unwrap();
    sqlx::query("INSERT INTO client_keys (id, workspace_id, agent_id, label, key_hash, created_at, last_used_at, session_policy) VALUES ($1, $2, $3, 'Legacy', $4, $5, $5, $6)")
        .bind(key.to_string()).bind(workspace.to_string()).bind(agent.to_string()).bind(hash_token("legacy key")).bind(created).bind(policy).execute(&pool).await.unwrap();
    let mut sessions = Vec::new();
    for status in ["active", "expired", "revoked"] {
        let id = SessionId::new();
        sessions.push((id, status));
        sqlx::query("INSERT INTO agent_sessions (id, agent_id, workspace_id, run_id, token_hash, status, expires_at, created_at, revoked_at, client_key_id, audience, scopes) VALUES ($1, $2, $3, 'legacy-run', $4, $5, '2025-01-01T00:30:00Z', $6, $7, $8, $9, $10)")
            .bind(id.to_string()).bind(agent.to_string()).bind(workspace.to_string()).bind(hash_token(&id.to_string())).bind(status).bind(created)
            .bind(if status == "revoked" { Some(revoked) } else { None }).bind(key.to_string()).bind(AUDIENCE).bind("[\"mcp:access\"]")
            .execute(&pool).await.unwrap();
    }
    pool.close().await;
    let pool = connect_and_migrate(url).await.unwrap();
    let store = DatabaseStore::new(pool.clone());
    let old_key = store.list_client_keys(workspace).await.unwrap().remove(0);
    assert!(old_key.dpop_jkt.is_none() && old_key.revoked_at.is_some());
    assert_eq!(
        old_key.last_used_at.unwrap().unix_timestamp(),
        OffsetDateTime::parse(created, &time::format_description::well_known::Rfc3339)
            .unwrap()
            .unix_timestamp()
    );
    use sqlx::Row;
    for (id, original) in &sessions {
        let row = sqlx::query("SELECT status, revoked_at, client_key_id, token_hash, credential_kind FROM agent_sessions WHERE id = $1").bind(id.to_string()).fetch_one(&pool).await.unwrap();
        assert_eq!(
            row.get::<String, _>(0),
            if *original == "active" {
                "revoked"
            } else {
                original
            }
        );
        let timestamp = row.get::<Option<String>, _>(1);
        if *original == "revoked" {
            assert_eq!(timestamp.as_deref(), Some(revoked));
        }
        if *original == "expired" {
            assert!(timestamp.is_none());
        }
        assert_eq!(row.get::<String, _>(2), key.to_string());
        assert_eq!(row.get::<String, _>(3), hash_token(&id.to_string()));
        assert_eq!(row.get::<String, _>(4), "opaque");
    }
    clock_fixture(&pool).await;
    let (bound_key, request) = fixture(&store).await;
    let (grant, _) = issue_at(&store, &bound_key, &request, EPOCH).await;
    let token_hash: Option<String> =
        sqlx::query_scalar("SELECT token_hash FROM agent_sessions WHERE id = $1")
            .bind(grant.claims.jti.to_string())
            .fetch_one(&pool)
            .await
            .unwrap();
    assert!(
        token_hash.is_none(),
        "JWT credential has no opaque token hash"
    );
    drop(store);
    pool.close().await;
    let reopened = connect_and_migrate(url).await.unwrap();
    let store = DatabaseStore::new(reopened.clone());
    store
        .revalidate_existing_session(&grant.claims, &requirement())
        .await
        .unwrap();
    assert_eq!(count(&reopened, "agent_sessions").await, 4);
    let index_sql = if url.starts_with("sqlite:") {
        "SELECT name FROM sqlite_master WHERE type = 'index' AND tbl_name = 'agent_sessions'"
    } else {
        "SELECT CAST(indexname AS TEXT) FROM pg_indexes WHERE tablename = 'agent_sessions'"
    };
    let indexes: Vec<String> = sqlx::query_scalar(index_sql)
        .fetch_all(&reopened)
        .await
        .unwrap();
    for name in [
        "idx_sessions_workspace",
        "idx_sessions_expiry",
        "idx_sessions_client_key",
    ] {
        assert!(
            indexes.iter().any(|index| index == name),
            "missing restored index {name}"
        );
    }
}

paired_contract!(
    sqlite_commit_failure_cannot_delete_or_grant,
    postgres_commit_failure_cannot_delete_or_grant,
    commit_failure_contract
);
async fn commit_failure_contract(pool: sqlx::AnyPool) {
    clock_fixture(&pool).await;
    let store = DatabaseStore::new(pool.clone());
    let (key, request) = fixture(&store).await;
    let (grant, _) = issue_at(&store, &key, &request, EPOCH).await;
    let sqlite = sqlx::query("SELECT sqlite_version()")
        .fetch_one(&pool)
        .await
        .is_ok();
    sqlx::query("CREATE TABLE fixture_parent (id BIGINT PRIMARY KEY)")
        .execute(&pool)
        .await
        .unwrap();
    sqlx::query("CREATE TABLE fixture_commit_fault (parent_id BIGINT REFERENCES fixture_parent(id) DEFERRABLE INITIALLY DEFERRED)").execute(&pool).await.unwrap();
    if sqlite {
        sqlx::raw_sql("CREATE TRIGGER fixture_observation_failure AFTER UPDATE ON agent_auth_guard BEGIN INSERT INTO fixture_commit_fault VALUES (1); END;").execute(&pool).await.unwrap();
    } else {
        sqlx::raw_sql("CREATE FUNCTION fixture_fail_commit() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN INSERT INTO fixture_commit_fault VALUES (1); RETURN NULL; END $$; CREATE TRIGGER fixture_observation_failure AFTER UPDATE ON agent_auth_guard FOR EACH ROW EXECUTE FUNCTION fixture_fail_commit();").execute(&pool).await.unwrap();
    }
    set_time(&pool, EPOCH + 131).await;
    assert_eq!(
        store.purge_dpop_state(100).await.unwrap_err().code,
        ErrorCode::Internal
    );
    assert_eq!(count(&pool, "agent_dpop_proofs").await, 1);
    assert_eq!(count(&pool, "agent_dpop_nonces").await, 1);
    assert!(
        store
            .revalidate_existing_session(&grant.claims, &requirement())
            .await
            .is_err()
    );
    let watermark: i64 = sqlx::query_scalar("SELECT observed_epoch FROM agent_auth_guard")
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(
        watermark, EPOCH,
        "failed observation commit cannot advance the watermark"
    );
    let drop_trigger = if sqlite {
        "DROP TRIGGER fixture_observation_failure"
    } else {
        "DROP TRIGGER fixture_observation_failure ON agent_auth_guard"
    };
    sqlx::query(drop_trigger).execute(&pool).await.unwrap();
    if sqlite {
        sqlx::raw_sql("CREATE TRIGGER fixture_gc_failure AFTER DELETE ON agent_dpop_proofs BEGIN INSERT INTO fixture_commit_fault VALUES (1); END;").execute(&pool).await.unwrap();
    } else {
        sqlx::raw_sql("CREATE TRIGGER fixture_gc_failure AFTER DELETE ON agent_dpop_proofs FOR EACH ROW EXECUTE FUNCTION fixture_fail_commit();").execute(&pool).await.unwrap();
    }
    assert_eq!(
        store.purge_dpop_state(100).await.unwrap_err().code,
        ErrorCode::Internal
    );
    assert_eq!(
        count(&pool, "agent_dpop_proofs").await,
        1,
        "failed deletion commit rolls back all deletion"
    );
    let watermark: i64 = sqlx::query_scalar("SELECT observed_epoch FROM agent_auth_guard")
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(
        watermark,
        EPOCH + 131,
        "GC's first observation committed independently"
    );
    set_time(&pool, EPOCH + 130).await;
    assert_eq!(
        store.purge_dpop_state(100).await.unwrap_err().code,
        ErrorCode::UpstreamUnavailable
    );
    assert_eq!(count(&pool, "agent_dpop_proofs").await, 1);
}

paired_contract!(
    sqlite_workspace_and_jkt_quotas_are_independent,
    postgres_workspace_and_jkt_quotas_are_independent,
    partition_quota_contract
);
async fn partition_quota_contract(pool: sqlx::AnyPool) {
    clock_fixture(&pool).await;
    let store = DatabaseStore::new(pool.clone());
    let (key_a, request_a) = fixture(&store).await;
    let (key_b, mut request_b) = fixture(&store).await;
    let mut same_workspace_other_sender = key_a.clone();
    same_workspace_other_sender.id = ClientKeyId::new();
    same_workspace_other_sender.key_hash = hash_token("same workspace other sender");
    same_workspace_other_sender.dpop_jkt =
        Some("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA".into());
    store
        .create_client_key(&same_workspace_other_sender)
        .await
        .unwrap();
    let mut request_c = request_a.clone();
    request_c.id = SessionId::new();
    issue_at(&store, &key_a, &request_a, EPOCH).await;
    // JKT limit applies even when that sender enters a second workspace.
    let sender_limit = DpopReplayPolicy::new(DpopCapacityLimits {
        global_proofs: 100,
        workspace_proofs: 100,
        jkt_proofs: 1,
        global_nonces: 100,
        workspace_nonces: 100,
        jkt_nonces: 100,
    })
    .unwrap();
    let nonce = challenge(
        store
            .issue_dpop_session(
                key_b.id,
                &request_b,
                &issuer(),
                &at(EPOCH, None),
                &sender_limit,
            )
            .await
            .unwrap(),
    );
    let rejected = at(EPOCH, Some(nonce));
    assert_eq!(
        store
            .issue_dpop_session(key_b.id, &request_b, &issuer(), &rejected, &sender_limit)
            .await
            .unwrap_err()
            .code,
        ErrorCode::RateLimited
    );
    // Workspace limit applies to distinct senders, independently of global capacity.
    let workspace_limit = DpopReplayPolicy::new(DpopCapacityLimits {
        global_proofs: 100,
        workspace_proofs: 1,
        jkt_proofs: 1,
        global_nonces: 100,
        workspace_nonces: 100,
        jkt_nonces: 100,
    })
    .unwrap();
    let mut other_proof = at(EPOCH, None);
    other_proof.jkt = same_workspace_other_sender.dpop_jkt.clone().unwrap();
    other_proof.nonce = Some(challenge(
        store
            .issue_dpop_session(
                same_workspace_other_sender.id,
                &request_c,
                &issuer(),
                &other_proof,
                &workspace_limit,
            )
            .await
            .unwrap(),
    ));
    assert_eq!(
        store
            .issue_dpop_session(
                same_workspace_other_sender.id,
                &request_c,
                &issuer(),
                &other_proof,
                &workspace_limit
            )
            .await
            .unwrap_err()
            .code,
        ErrorCode::RateLimited
    );
    // Larger trusted policy can retry those exact unconsumed proofs.
    granted(
        store
            .issue_dpop_session(
                key_b.id,
                &request_b,
                &issuer(),
                &rejected,
                &DpopReplayPolicy::default(),
            )
            .await
            .unwrap(),
    );
    granted(
        store
            .issue_dpop_session(
                same_workspace_other_sender.id,
                &request_c,
                &issuer(),
                &other_proof,
                &DpopReplayPolicy::default(),
            )
            .await
            .unwrap(),
    );
    assert_eq!(count(&pool, "agent_dpop_proofs").await, 3);
    // A JKT nonce quota spans workspaces; workspace quota spans sender keys.
    let sender_nonce_limit = DpopReplayPolicy::new(DpopCapacityLimits {
        global_proofs: 100,
        workspace_proofs: 100,
        jkt_proofs: 100,
        global_nonces: 100,
        workspace_nonces: 100,
        jkt_nonces: 1,
    })
    .unwrap();
    request_b.id = SessionId::new();
    assert_eq!(
        store
            .issue_dpop_session(
                key_b.id,
                &request_b,
                &issuer(),
                &at(EPOCH, None),
                &sender_nonce_limit
            )
            .await
            .unwrap_err()
            .code,
        ErrorCode::RateLimited
    );
    let workspace_nonce_limit = DpopReplayPolicy::new(DpopCapacityLimits {
        global_proofs: 100,
        workspace_proofs: 100,
        jkt_proofs: 100,
        global_nonces: 100,
        workspace_nonces: 1,
        jkt_nonces: 1,
    })
    .unwrap();
    other_proof.jti_hash = hash_token("fresh nonce quota proof");
    other_proof.nonce = None;
    request_c.id = SessionId::new();
    assert_eq!(
        store
            .issue_dpop_session(
                same_workspace_other_sender.id,
                &request_c,
                &issuer(),
                &other_proof,
                &workspace_nonce_limit
            )
            .await
            .unwrap_err()
            .code,
        ErrorCode::RateLimited
    );
    assert_eq!(count(&pool, "agent_dpop_nonces").await, 3);
}

paired_contract!(
    sqlite_revoke_first_denies_fresh_proof,
    postgres_revoke_first_denies_fresh_proof,
    revoke_race_contract
);
async fn revoke_race_contract(pool: sqlx::AnyPool) {
    clock_fixture(&pool).await;
    let store = DatabaseStore::new(pool.clone());
    let (key, request) = fixture(&store).await;
    let (grant, _) = issue_at(&store, &key, &request, EPOCH).await;
    let nonce = access_nonce(&store, &grant, EPOCH).await;
    let accepted = at(EPOCH, Some(nonce.clone()));
    granted(
        store
            .authorize_dpop_session(
                &grant.claims,
                &accepted,
                &requirement(),
                &DpopReplayPolicy::default(),
            )
            .await
            .unwrap(),
    );
    // PostgreSQL permits the independent key revoke while guard is held;
    // SQLite's one writer serializes earlier, so exercise committed revoke first.
    let sqlite = sqlx::query("SELECT sqlite_version()")
        .fetch_one(&pool)
        .await
        .is_ok();
    if sqlite {
        store
            .revoke_client_key(key.workspace_id, key.id)
            .await
            .unwrap();
        assert!(
            store
                .authorize_dpop_session(
                    &grant.claims,
                    &at(EPOCH, Some(nonce)),
                    &requirement(),
                    &DpopReplayPolicy::default()
                )
                .await
                .is_err()
        );
    } else {
        let mut guard = pool.begin().await.unwrap();
        sqlx::query("UPDATE agent_auth_guard SET observed_epoch = observed_epoch WHERE id = 1")
            .execute(&mut *guard)
            .await
            .unwrap();
        let consumer = store.clone();
        let claims = grant.claims.clone();
        let attempt = tokio::spawn(async move {
            consumer
                .authorize_dpop_session(
                    &claims,
                    &at(EPOCH, Some(nonce)),
                    &requirement(),
                    &DpopReplayPolicy::default(),
                )
                .await
        });
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
        assert!(!attempt.is_finished());
        tokio::time::timeout(
            std::time::Duration::from_secs(3),
            store.revoke_client_key(key.workspace_id, key.id),
        )
        .await
        .unwrap()
        .unwrap();
        guard.commit().await.unwrap();
        assert!(attempt.await.unwrap().is_err());
    }
    assert_eq!(
        count(&pool, "agent_dpop_proofs").await,
        2,
        "revocation does not refund prior admission or consume denied proof"
    );
    assert!(
        store
            .revalidate_existing_session(&grant.claims, &requirement())
            .await
            .is_err()
    );
}

#[tokio::test]
async fn sqlite_concurrent_capacity_admission_is_bounded() {
    let directory = tempfile::tempdir().unwrap();
    let url = format!(
        "sqlite://{}",
        directory.path().join("capacity.db").display()
    );
    concurrent_capacity_contract(&url).await;
}
#[tokio::test]
// Obsolete PostgreSQL control-plane contract; see ADR-0023.
#[cfg(any())]
#[ignore = "obsolete: PostgreSQL control-plane storage was retired"]
async fn postgres_concurrent_capacity_admission_is_bounded() {
    let pg = postgres::Postgres::start().await;
    concurrent_capacity_contract(&pg.url).await;
}
async fn concurrent_capacity_contract(url: &str) {
    let pool = connect_and_migrate(url).await.unwrap();
    clock_fixture(&pool).await;
    let first = DatabaseStore::new(pool.clone());
    let second = DatabaseStore::new(connect_and_migrate(url).await.unwrap());
    let (key, request) = fixture(&first).await;
    let (grant, _) = issue_at(&first, &key, &request, EPOCH).await;
    let nonce = access_nonce(&first, &grant, EPOCH).await;
    let limits = DpopReplayPolicy::new(DpopCapacityLimits {
        global_proofs: 2,
        workspace_proofs: 2,
        jkt_proofs: 2,
        global_nonces: 3,
        workspace_nonces: 3,
        jkt_nonces: 3,
    })
    .unwrap();
    let mut attempts = Vec::new();
    for index in 0..4 {
        let store = if index % 2 == 0 {
            first.clone()
        } else {
            second.clone()
        };
        let claims = grant.claims.clone();
        let receipt = at(EPOCH, Some(nonce.clone()));
        let policy = limits.clone();
        attempts.push(tokio::spawn(async move {
            store
                .authorize_dpop_session(&claims, &receipt, &requirement(), &policy)
                .await
        }));
    }
    let mut successes = 0;
    let mut denials = 0;
    for attempt in attempts {
        match attempt.await.unwrap() {
            Ok(DpopOutcome::Granted(_)) => successes += 1,
            Err(error) if error.code == ErrorCode::RateLimited => denials += 1,
            other => panic!("unexpected bounded capacity result: {other:?}"),
        }
    }
    assert_eq!((successes, denials), (1, 3));
    assert_eq!(count(&pool, "agent_dpop_proofs").await, 2);
    let mut attempts = Vec::new();
    for index in 0..4 {
        let store = if index % 2 == 0 {
            first.clone()
        } else {
            second.clone()
        };
        let claims = grant.claims.clone();
        let policy = limits.clone();
        attempts.push(tokio::spawn(async move {
            store
                .authorize_dpop_session(&claims, &at(EPOCH, None), &requirement(), &policy)
                .await
        }));
    }
    let mut challenges = 0;
    let mut denials = 0;
    for attempt in attempts {
        match attempt.await.unwrap() {
            Ok(DpopOutcome::UseNonce(_)) => challenges += 1,
            Err(error) if error.code == ErrorCode::RateLimited => denials += 1,
            other => panic!("unexpected bounded challenge result: {other:?}"),
        }
    }
    assert_eq!((challenges, denials), (1, 3));
    assert_eq!(count(&pool, "agent_dpop_nonces").await, 3);
    assert_eq!(count(&pool, "agent_dpop_proofs").await, 2);
}
