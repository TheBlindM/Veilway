use super::*;
use std::sync::atomic::{AtomicUsize, Ordering};

#[path = "../../../veilway-persistence/tests/support/postgres.rs"]
mod postgres;

async fn quota_fixture(
    pool: sqlx::AnyPool,
    slug: &str,
    limit: u32,
) -> (axum::Router, String, Value) {
    let fixture = instrumented_quota_fixture(
        pool,
        slug,
        json!({
            "tool_patterns":["customer.summary.read"],
            "ttl_minutes":60,"rate_limit_per_minute":limit,
        }),
    )
    .await;
    (fixture.app, fixture.token, fixture.capability)
}

struct QuotaFixture {
    app: axum::Router,
    token: String,
    capability: Value,
    store: Arc<SqliteStore>,
    executor_calls: Arc<AtomicUsize>,
    epoch: i64,
}

struct CountingExecutor {
    inner: Arc<dyn veilway_mcp::ActionExecutor>,
    calls: Arc<AtomicUsize>,
}

#[async_trait::async_trait]
impl veilway_mcp::ActionExecutor for CountingExecutor {
    async fn execute(
        &self,
        contract: &ToolContract,
        input: &Value,
        principal: &veilway_domain::Principal,
    ) -> Result<Value, veilway_domain::DomainError> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        self.inner.execute(contract, input, principal).await
    }
}

async fn instrumented_quota_fixture(pool: sqlx::AnyPool, slug: &str, grant: Value) -> QuotaFixture {
    // Freeze only the quota clock so a minute boundary cannot reset the
    // business budget. JWT and DPoP retain their real admission clock.
    let epoch = OffsetDateTime::now_utc().unix_timestamp() / 60 * 60 + 30;
    sqlx::query("DROP VIEW IF EXISTS capability_quota_clock")
        .execute(&pool)
        .await
        .unwrap();
    sqlx::query(&format!(
        "CREATE VIEW capability_quota_clock AS SELECT CAST({epoch} AS BIGINT) AS epoch_seconds"
    ))
    .execute(&pool)
    .await
    .unwrap();
    let (_, store, plugins) = app_with_existing_store_auth(
        None,
        None,
        None,
        veilway_transport::admin_auth::AdminAuth::bootstrap(ADMIN_TOKEN),
        Arc::new(SqliteStore::new(pool)),
    )
    .await;
    // Retain the shared HTTP fixture's persisted contracts and plugin setup.
    // Only wrap its normal executor boundary to observe whether execution
    // begins; policy, database admission, transport and DPoP remain real.
    let executor_calls = Arc::new(AtomicUsize::new(0));
    let authorizer: Arc<dyn veilway_policy::Authorize> =
        Arc::new(veilway_policy::CapabilityAuthorizer::new(store.clone()));
    let catalog = Arc::new(veilway_mcp::PluginAwareCatalog::new(
        Arc::new(veilway_mcp::StoreToolCatalog::new(
            store.clone(),
            store.clone(),
        )),
        plugins.clone(),
        store.clone(),
    ));
    let executor = Arc::new(CountingExecutor {
        inner: Arc::new(veilway_mcp::PluginAwareExecutor::new(
            Arc::new(veilway_mcp::FixedActionExecutor::new(Arc::new(
                veilway_credential::MockCredentialProvider::new(),
            ))),
            plugins.clone(),
        )),
        calls: executor_calls.clone(),
    });
    let app = agent_identity::test_router(AppState {
        agent_auth: agent_identity::agent_auth(agent_identity::AUDIENCE, 30),
        gateway: Arc::new(veilway_mcp::McpGateway::new(
            catalog,
            authorizer.clone(),
            executor,
            store.clone(),
        )),
        store: store.clone(),
        authorizer,
        audit: store.clone(),
        proxy: Arc::new(veilway_proxy::ProxyService::new()),
        proxy_credential: Arc::new(veilway_credential::MockCredentialProvider::new()),
        plugins,
        plugin_packages: None,
        plugin_catalog: None,
        admin_auth: veilway_transport::admin_auth::AdminAuth::bootstrap(ADMIN_TOKEN),
    });
    let admin = Some(ADMIN_TOKEN);
    assert_eq!(
        post(
            &app,
            "/api/v1/workspaces",
            admin,
            json!({"slug":slug,"display_name":"MCP quota"}),
        )
        .await
        .0,
        201
    );
    assert_eq!(
        post(
            &app,
            &format!("/api/v1/workspaces/{slug}/agents"),
            admin,
            json!({"name":"Quota Agent"}),
        )
        .await
        .0,
        201
    );
    // This is the workspace's only grant: no preexisting unlimited grant
    // can accidentally satisfy the execution requests.
    let (status, capability) = post(
        &app,
        &format!("/api/v1/workspaces/{slug}/capabilities"),
        admin,
        grant,
    )
    .await;
    assert_eq!(status, 201, "{capability}");
    let token = agent_identity::issue_session(
        &app,
        ADMIN_TOKEN,
        slug,
        "Quota Agent",
        None,
        &[veilway_domain::SessionScope::McpAccess],
        30,
    )
    .await;
    QuotaFixture {
        app,
        token,
        capability,
        store,
        executor_calls,
        epoch,
    }
}

#[tokio::test]
async fn direct_and_discovery_share_quota_while_readonly_discovery_is_free() {
    let pool = veilway_persistence::connect_and_migrate("sqlite::memory:")
        .await
        .unwrap();
    let slug = "mcp-quota";
    let (app, token, capability) = quota_fixture(pool, slug, 2).await;
    let admin = Some(ADMIN_TOKEN);

    for request in [
        json!({"jsonrpc":"2.0","id":"list","method":"tools/list"}),
        json!({"jsonrpc":"2.0","id":"search","method":"tools/call",
            "params":{"name":"search_actions","arguments":{"query":"customer"}}}),
        json!({"jsonrpc":"2.0","id":"guide","method":"tools/call",
            "params":{"name":"get_action_guide","arguments":{"action":"customer.summary.read"}}}),
    ] {
        let (status, response) = post(&app, "/mcp", Some(&token), request).await;
        assert_eq!(status, 200, "{response}");
        assert!(response.get("error").is_none(), "{response}");
        assert_ne!(response["result"]["isError"], true, "{response}");
        assert!(response.to_string().contains("customer.summary.read"));
    }

    // Each request goes through the real JWT/DPoP helper with a fresh proof.
    // The two entry surfaces must each spend exactly one unit of this grant.
    for request in [
        json!({"jsonrpc":"2.0","id":"direct","method":"tools/call",
            "params":{"name":"customer.summary.read","arguments":{"customer_id":"cust_001"}}}),
        json!({"jsonrpc":"2.0","id":"discovery","method":"tools/call",
            "params":{"name":"execute_action","arguments":{"action":"customer.summary.read",
                "arguments":{"customer_id":"cust_001"}}}}),
    ] {
        let (status, response) = post(&app, "/mcp", Some(&token), request).await;
        assert_eq!(status, 200, "{response}");
        assert_eq!(response["result"]["isError"], false, "{response}");
        assert_eq!(
            response["result"]["structuredContent"]["customer_id"],
            "cust_001"
        );
    }
    let (status, exhausted) = post(
        &app,
        "/mcp",
        Some(&token),
        json!({"jsonrpc":"2.0","id":"exhausted","method":"execute_action",
            "params":{"action":"customer.summary.read","arguments":{"customer_id":"cust_001"}}}),
    )
    .await;
    assert_eq!(status, 200, "{exhausted}");
    assert_eq!(exhausted["result"]["isError"], true, "{exhausted}");
    assert!(
        exhausted["result"]["content"][0]["text"]
            .as_str()
            .unwrap()
            .starts_with("RATE_LIMITED:")
    );

    let (status, audit) = get(
        &app,
        &format!("/api/v1/workspaces/{slug}/audit-events"),
        admin,
    )
    .await;
    assert_eq!(status, 200);
    let events = audit["events"].as_array().unwrap();
    assert_eq!(
        events.len(),
        3,
        "discovery does not execute a business action"
    );
    assert_eq!(
        events
            .iter()
            .filter(|event| event["status"] == "success")
            .count(),
        2
    );
    let denied = events
        .iter()
        .find(|event| event["mcp_request_id"] == "exhausted")
        .unwrap();
    assert_eq!(denied["status"], "denied");
    assert_eq!(denied["decision_allow"], false);
    assert_eq!(denied["error_code"], "RATE_LIMITED");
    assert_eq!(denied["capability_id"], capability["id"]);
}

#[tokio::test]
#[ignore = "uses an owned pinned PostgreSQL Docker fixture; --pull=never"]
async fn postgres_cancellation_while_waiting_for_quota_preserves_the_budget() {
    let database = postgres::Postgres::start().await;
    let pool = veilway_persistence::connect_and_migrate(&database.url)
        .await
        .unwrap();
    let slug = "mcp-cancel-quota";
    let (app, token, _) = quota_fixture(pool.clone(), slug, 1).await;

    // Hold only the quota workspace lock. PostgreSQL's non-key update lock
    // still permits independent JWT/DPoP admission and its workspace FK checks.
    let mut blocker = pool.begin().await.unwrap();
    let blocker_pid: i32 = sqlx::query_scalar("SELECT pg_backend_pid()")
        .fetch_one(&mut *blocker)
        .await
        .unwrap();
    sqlx::query(
        "UPDATE workspaces SET quota_observed_epoch = quota_observed_epoch WHERE slug = $1",
    )
    .bind(slug)
    .execute(&mut *blocker)
    .await
    .unwrap();

    let pending_app = app.clone();
    let pending_token = token.clone();
    let pending = tokio::spawn(async move {
        post(
            &pending_app,
            "/mcp",
            Some(&pending_token),
            json!({"jsonrpc":"2.0","id":"cancel-at-admission","method":"tools/call",
                "params":{"name":"customer.summary.read","arguments":{"customer_id":"cust_001"}}}),
        )
        .await
    });

    // This is an observed database-lock barrier, not a sleep-based guess:
    // the public HTTP call has passed identity/static checks and is now
    // blocked specifically on the quota transaction's workspace update.
    tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            let waiting: i64 = sqlx::query_scalar(
                "SELECT COUNT(*) FROM pg_stat_activity
                 WHERE datname = current_database() AND wait_event_type = 'Lock'
                 AND $1 = ANY(pg_blocking_pids(pid))
                 AND query LIKE 'UPDATE workspaces SET quota_observed_epoch = quota_observed_epoch%'",
            )
            .bind(blocker_pid)
            .fetch_one(&pool)
            .await
            .unwrap();
            if waiting == 1 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("the MCP request must reach the held quota lock");

    let (status, cancellation) = post(
        &app,
        "/mcp",
        Some(&token),
        json!({"jsonrpc":"2.0","method":"notifications/cancelled",
            "params":{"requestId":"cancel-at-admission"}}),
    )
    .await;
    assert_eq!(status, 202, "{cancellation}");
    assert_eq!(cancellation, json!({"raw":""}));
    blocker.rollback().await.unwrap();

    let (status, cancelled) = tokio::time::timeout(Duration::from_secs(5), pending)
        .await
        .expect("cancelled MCP invocation must finish")
        .unwrap();
    assert_eq!(status, 202, "{cancelled}");
    assert_eq!(
        cancelled,
        json!({"raw":""}),
        "no JSON-RPC cancellation response"
    );

    // A fresh authenticated request can still spend the only unit. The
    // canceled call never reached commit and must not take that unit away.
    let (status, next) = post(
        &app,
        "/mcp",
        Some(&token),
        json!({"jsonrpc":"2.0","id":"after-cancel","method":"tools/call",
            "params":{"name":"customer.summary.read","arguments":{"customer_id":"cust_001"}}}),
    )
    .await;
    assert_eq!(status, 200, "{next}");
    assert_eq!(next["result"]["isError"], false, "{next}");
    assert_eq!(
        next["result"]["structuredContent"]["customer_id"],
        "cust_001"
    );

    let (_, audit) = get(
        &app,
        &format!("/api/v1/workspaces/{slug}/audit-events"),
        Some(ADMIN_TOKEN),
    )
    .await;
    let cancelled = audit["events"]
        .as_array()
        .unwrap()
        .iter()
        .find(|event| event["mcp_request_id"] == "cancel-at-admission")
        .unwrap();
    assert_eq!(cancelled["error_code"], "INVOCATION_CANCELLED");
    assert_eq!(cancelled["status"], "error");
    assert_eq!(cancelled["decision_allow"], false);
}

async fn tool_call(fixture: &QuotaFixture, id: &str, name: &str, input: Value) -> Value {
    let (status, response) = post(
        &fixture.app,
        "/mcp",
        Some(&fixture.token),
        json!({"jsonrpc":"2.0","id":id,"method":"tools/call",
            "params":{"name":name,"arguments":input}}),
    )
    .await;
    assert_eq!(status, 200, "{response}");
    response
}

fn assert_tool_error(response: &Value, code: &str) {
    assert_eq!(response["result"]["isError"], true, "{response}");
    assert!(
        response["result"]["content"][0]["text"]
            .as_str()
            .is_some_and(|text| text.starts_with(&format!("{code}:"))),
        "{response}"
    );
}

async fn public_audit_event(fixture: &QuotaFixture, slug: &str, id: &str) -> Value {
    let (status, audit) = get(
        &fixture.app,
        &format!("/api/v1/workspaces/{slug}/audit-events"),
        Some(ADMIN_TOKEN),
    )
    .await;
    assert_eq!(status, 200, "{audit}");
    audit["events"]
        .as_array()
        .unwrap()
        .iter()
        .find(|event| event["mcp_request_id"] == id)
        .unwrap_or_else(|| panic!("missing audit event {id}: {audit}"))
        .clone()
}

#[tokio::test]
async fn static_contract_and_schema_rejections_do_not_spend_quota() {
    let pool = veilway_persistence::connect_and_migrate("sqlite::memory:")
        .await
        .unwrap();
    let slug = "mcp-static-quota";
    let fixture = instrumented_quota_fixture(
        pool,
        slug,
        json!({"tool_patterns":["customer.*"],"ttl_minutes":60,"rate_limit_per_minute":1}),
    )
    .await;
    let mut retired = fixture
        .store
        .get_tool_contract("customer.summary.read")
        .await
        .unwrap()
        .unwrap();
    retired.id = ToolContractId::new();
    retired.name = "customer.retired.read".into();
    retired.status = ContractStatus::Retired;
    fixture.store.upsert_tool_contract(&retired).await.unwrap();

    for (id, action, input, code) in [
        (
            "unknown",
            "customer.unknown.read",
            json!({"customer_id":"cust_001"}),
            "RESOURCE_NOT_FOUND",
        ),
        (
            "retired",
            "customer.retired.read",
            json!({"customer_id":"cust_001"}),
            "CAPABILITY_DENIED",
        ),
        (
            "schema",
            "customer.summary.read",
            json!({"customer_id":"cust_001","caller_supplied_connector":"forbidden"}),
            "VALIDATION_FAILED",
        ),
    ] {
        let rejected = tool_call(&fixture, id, action, input).await;
        assert_tool_error(&rejected, code);
        assert_eq!(fixture.executor_calls.load(Ordering::SeqCst), 0);
        let audit = public_audit_event(&fixture, slug, id).await;
        assert_eq!(audit["status"], "denied");
        assert_eq!(audit["decision_allow"], false);
        assert!(audit["capability_id"].is_null());
    }

    let allowed = tool_call(
        &fixture,
        "valid",
        "customer.summary.read",
        json!({"customer_id":"cust_001"}),
    )
    .await;
    assert_eq!(allowed["result"]["isError"], false, "{allowed}");
    let exhausted = tool_call(
        &fixture,
        "exhausted",
        "customer.summary.read",
        json!({"customer_id":"cust_001"}),
    )
    .await;
    assert_tool_error(&exhausted, "RATE_LIMITED");
    assert_eq!(fixture.executor_calls.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn approval_rejection_leaves_the_same_grants_quota_for_an_allowed_action() {
    let pool = veilway_persistence::connect_and_migrate("sqlite::memory:")
        .await
        .unwrap();
    let slug = "mcp-approval-quota";
    let fixture = instrumented_quota_fixture(
        pool,
        slug,
        json!({"tool_patterns":["customer.*"],"ttl_minutes":60,"rate_limit_per_minute":1,
            "approval_required":["customer.approved.read"]}),
    )
    .await;
    // Publish a fixture-owned contract through the public repository seam.
    // The policy gate must reject it before asking an executor to handle it.
    let mut approval_contract = fixture
        .store
        .get_tool_contract("customer.summary.read")
        .await
        .unwrap()
        .unwrap();
    approval_contract.id = ToolContractId::new();
    approval_contract.name = "customer.approved.read".into();
    fixture
        .store
        .upsert_tool_contract(&approval_contract)
        .await
        .unwrap();
    let rejected = tool_call(
        &fixture,
        "approval",
        "customer.approved.read",
        json!({"customer_id":"cust_001"}),
    )
    .await;
    assert_tool_error(&rejected, "APPROVAL_REQUIRED");
    assert_eq!(fixture.executor_calls.load(Ordering::SeqCst), 0);
    let audit = public_audit_event(&fixture, slug, "approval").await;
    assert_eq!(audit["status"], "denied");
    assert_eq!(audit["decision_allow"], false);
    assert_eq!(audit["capability_id"], fixture.capability["id"]);

    // No grant is added or modified after rejection. A different action
    // authorized by this same capability can still consume its only unit.
    let allowed = tool_call(
        &fixture,
        "approved-not-needed",
        "customer.summary.read",
        json!({"customer_id":"cust_001"}),
    )
    .await;
    assert_eq!(allowed["result"]["isError"], false, "{allowed}");
    let exhausted = tool_call(
        &fixture,
        "exhausted",
        "customer.summary.read",
        json!({"customer_id":"cust_001"}),
    )
    .await;
    assert_tool_error(&exhausted, "RATE_LIMITED");
    assert_eq!(fixture.executor_calls.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn executor_failure_does_not_refund_the_admitted_quota() {
    let pool = veilway_persistence::connect_and_migrate("sqlite::memory:")
        .await
        .unwrap();
    let slug = "mcp-failed-execution-quota";
    let fixture = instrumented_quota_fixture(
        pool,
        slug,
        json!({"tool_patterns":["customer.summary.read"],"ttl_minutes":60,"rate_limit_per_minute":1}),
    )
    .await;
    // The schema-valid request reaches the real fixed executor and its mock
    // provider. That provider has no customer with this ID and returns an error.
    let failed = tool_call(
        &fixture,
        "missing-customer",
        "customer.summary.read",
        json!({"customer_id":"cust_missing"}),
    )
    .await;
    assert_tool_error(&failed, "RESOURCE_NOT_FOUND");
    assert_eq!(fixture.executor_calls.load(Ordering::SeqCst), 1);
    let audit = public_audit_event(&fixture, slug, "missing-customer").await;
    assert_eq!(audit["status"], "error");
    assert_eq!(audit["decision_allow"], true);
    assert_eq!(audit["capability_id"], fixture.capability["id"]);

    let retried = tool_call(
        &fixture,
        "fresh-proof-retry",
        "customer.summary.read",
        json!({"customer_id":"cust_001"}),
    )
    .await;
    assert_tool_error(&retried, "RATE_LIMITED");
    assert_eq!(fixture.executor_calls.load(Ordering::SeqCst), 1);
    let audit = public_audit_event(&fixture, slug, "fresh-proof-retry").await;
    assert_eq!(audit["status"], "denied");
    assert_eq!(audit["decision_allow"], false);
    assert_eq!(audit["capability_id"], fixture.capability["id"]);
}

#[tokio::test]
async fn quota_database_failures_block_execution_and_preserve_the_budget() {
    for fault in ["clock", "quota-write"] {
        let pool = veilway_persistence::connect_and_migrate("sqlite::memory:")
            .await
            .unwrap();
        let slug = "mcp-database-quota";
        let fixture = instrumented_quota_fixture(
            pool.clone(),
            slug,
            json!({"tool_patterns":["customer.summary.read"],"ttl_minutes":60,"rate_limit_per_minute":1}),
        )
        .await;
        let fault_sql = if fault == "clock" {
            "DROP VIEW capability_quota_clock"
        } else {
            "CREATE TRIGGER fixture_quota_write_fault BEFORE UPDATE ON capability_quota_state
             BEGIN SELECT RAISE(ABORT, 'fixture quota storage unavailable'); END"
        };
        // SQL is only an external database fault seam. All authorization,
        // execution and remaining-budget assertions below use public HTTP.
        sqlx::query(fault_sql).execute(&pool).await.unwrap();
        let failed = tool_call(
            &fixture,
            "database-fault",
            "customer.summary.read",
            json!({"customer_id":"cust_001"}),
        )
        .await;
        assert_tool_error(&failed, "INTERNAL");
        assert_eq!(fixture.executor_calls.load(Ordering::SeqCst), 0, "{fault}");
        let audit = public_audit_event(&fixture, slug, "database-fault").await;
        assert_eq!(audit["status"], "error");
        assert_eq!(audit["decision_allow"], false);
        if fault == "quota-write" {
            assert_eq!(audit["capability_id"], fixture.capability["id"]);
        }

        let recovery_sql = if fault == "clock" {
            format!(
                "CREATE VIEW capability_quota_clock AS SELECT CAST({} AS BIGINT) AS epoch_seconds",
                fixture.epoch
            )
        } else {
            "DROP TRIGGER fixture_quota_write_fault".to_owned()
        };
        sqlx::query(&recovery_sql).execute(&pool).await.unwrap();
        let recovered = tool_call(
            &fixture,
            "after-recovery",
            "customer.summary.read",
            json!({"customer_id":"cust_001"}),
        )
        .await;
        assert_eq!(
            recovered["result"]["isError"], false,
            "{fault}: {recovered}"
        );
        let exhausted = tool_call(
            &fixture,
            "exhausted",
            "customer.summary.read",
            json!({"customer_id":"cust_001"}),
        )
        .await;
        assert_tool_error(&exhausted, "RATE_LIMITED");
        assert_eq!(fixture.executor_calls.load(Ordering::SeqCst), 1, "{fault}");
    }
}
