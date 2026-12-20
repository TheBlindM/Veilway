//! Public management revocation boundaries. SQL is used only to install or
//! remove fixture-owned audit failures; observations use HTTP/public repositories.
use super::oidc_identity::{
    ORIGIN, admin_cookie, json_body, login_attempt, oidc_app, provider, request,
};
use super::*;

const REVOKE_ROUTE: &str = "/api/v1/workspaces/{slug}/capabilities/{id}/revoke";

fn capability_path(slug: &str, capability: &Value) -> String {
    format!(
        "/api/v1/workspaces/{slug}/capabilities/{}",
        capability["id"].as_str().unwrap()
    )
}

async fn create_grant(app: &axum::Router, slug: &str) -> Value {
    let (status, workspace) = post(
        app,
        "/api/v1/workspaces",
        Some(ADMIN_SESSION),
        json!({"slug":slug,"display_name":"Revocation boundary fixture"}),
    )
    .await;
    assert_eq!(status, 201, "{workspace}");
    let (status, capability) = post(
        app,
        &format!("/api/v1/workspaces/{slug}/capabilities"),
        Some(ADMIN_SESSION),
        json!({"tool_patterns":["customer.summary.read"],"ttl_minutes":60}),
    )
    .await;
    assert_eq!(status, 201, "{capability}");
    assert_eq!(capability.get("revoked_at"), Some(&Value::Null));
    capability
}

async fn listed_grant(app: &axum::Router, slug: &str, id: &Value) -> Value {
    let (status, listed) = get(
        app,
        &format!("/api/v1/workspaces/{slug}/capabilities"),
        Some(ADMIN_SESSION),
    )
    .await;
    assert_eq!(status, 200, "{listed}");
    listed
        .as_array()
        .unwrap()
        .iter()
        .find(|grant| &grant["id"] == id)
        .unwrap()
        .clone()
}

async fn target_events(app: &axum::Router, path: &str) -> Value {
    let (status, events) = get(app, &format!("{path}/events"), Some(ADMIN_SESSION)).await;
    assert_eq!(status, 200, "{events}");
    events
}

#[tokio::test]
async fn revocation_admin_boundary_is_scoped_and_validates_targets_and_event_limits() {
    let (app, _) = client_key_app().await;
    let slug = "revoke-admin-boundary";
    let capability = create_grant(&app, slug).await;
    let path = capability_path(slug, &capability);
    assert_eq!(
        listed_grant(&app, slug, &capability["id"]).await,
        capability
    );

    let (status, agent) = post(
        &app,
        &format!("/api/v1/workspaces/{slug}/agents"),
        Some(ADMIN_SESSION),
        json!({"name":"Boundary Agent"}),
    )
    .await;
    assert_eq!(status, 201, "{agent}");
    let scopes = [veilway_domain::SessionScope::McpAccess];
    let (status, key) = post(
        &app,
        &format!("/api/v1/workspaces/{slug}/client-keys"),
        Some(ADMIN_SESSION),
        json!({"label":"Boundary Agent","scopes":scopes,"max_session_ttl_minutes":30}),
    )
    .await;
    assert_eq!(status, 201, "{key}");
    let key = key["client_key"].as_str().unwrap();
    // Prove the key is valid by using the real bootstrap JWT/DPoP exchange.
    let (status, session) = post(
        &app,
        "/test/session-issuer",
        Some(key),
        json!({"workspace_slug":slug,"agent_name":"Boundary Agent",
            "audience":agent_identity::AUDIENCE,"scopes":scopes,"ttl_minutes":30}),
    )
    .await;
    assert_eq!(status, 201, "{session}");
    let token = session["session_token"].as_str().unwrap();
    let (status, tools) = post(
        &app,
        "/mcp",
        Some(token),
        json!({"jsonrpc":"2.0","id":"agent-is-valid","method":"tools/list","params":{}}),
    )
    .await;
    assert_eq!(status, 200, "{tools}");
    assert!(tools["result"]["tools"].as_array().is_some());

    for credential in [None, Some(key), Some(token)] {
        let (status, body) = post(&app, &format!("{path}/revoke"), credential, json!({})).await;
        assert_eq!(status, 401, "{body}");
        let (status, body) = get(&app, &format!("{path}/events"), credential).await;
        assert_eq!(status, 401, "{body}");
    }
    assert_eq!(
        listed_grant(&app, slug, &capability["id"]).await,
        capability
    );
    assert_eq!(target_events(&app, &path).await, json!([]));

    let foreign = create_grant(&app, "revoke-foreign-workspace").await;
    let unknown = veilway_domain::CapabilityId::new().to_string();
    for target_id in [foreign["id"].as_str().unwrap(), unknown.as_str()] {
        let target = format!("/api/v1/workspaces/{slug}/capabilities/{target_id}");
        let (status, body) = post(
            &app,
            &format!("{target}/revoke"),
            Some(ADMIN_SESSION),
            json!({}),
        )
        .await;
        assert_eq!(status, 404, "{body}");
        assert_eq!(target_events(&app, &target).await, json!([]));
    }
    assert_eq!(
        listed_grant(&app, "revoke-foreign-workspace", &foreign["id"]).await,
        foreign
    );
    // Seed real foreign-target evidence so a missing workspace predicate would
    // leak an event, rather than passing merely because both lists were empty.
    let foreign_path = capability_path("revoke-foreign-workspace", &foreign);
    let (status, body) = post(
        &app,
        &format!("{foreign_path}/revoke"),
        Some(ADMIN_SESSION),
        json!({}),
    )
    .await;
    assert_eq!(status, 204, "{body}");
    assert_eq!(
        target_events(&app, &foreign_path)
            .await
            .as_array()
            .unwrap()
            .len(),
        1
    );
    assert_eq!(
        target_events(&app, &capability_path(slug, &foreign)).await,
        json!([])
    );
    assert_eq!(
        listed_grant(&app, slug, &capability["id"]).await,
        capability
    );
    for (method, suffix) in [("POST", "revoke"), ("GET", "events")] {
        let invalid = format!("/api/v1/workspaces/{slug}/capabilities/not-an-id/{suffix}");
        let response =
            agent_identity::request(&app, method, &invalid, Some(ADMIN_SESSION), json!({})).await;
        assert_eq!(response.status(), 400);
        assert_eq!(
            json_body(response).await["error"]["code"],
            "VALIDATION_FAILED"
        );
    }
    for limit in [0, 201] {
        let (status, body) = get(
            &app,
            &format!("{path}/events?limit={limit}"),
            Some(ADMIN_SESSION),
        )
        .await;
        assert_eq!(status, 400, "{body}");
        assert_eq!(body["error"]["code"], "VALIDATION_FAILED");
    }
    for _ in 0..2 {
        let (status, body) = post(
            &app,
            &format!("{path}/revoke"),
            Some(ADMIN_SESSION),
            json!({}),
        )
        .await;
        assert_eq!(status, 204, "{body}");
    }
    for (limit, count) in [(1, 1), (200, 2)] {
        let (status, events) = get(
            &app,
            &format!("{path}/events?limit={limit}"),
            Some(ADMIN_SESSION),
        )
        .await;
        assert_eq!(status, 200, "{events}");
        assert_eq!(events.as_array().unwrap().len(), count);
    }
}

#[tokio::test]
async fn oidc_revocation_requires_csrf_and_records_the_authenticated_actor_and_request() {
    let fixture = provider::Fixture::start().await;
    let (app, store) = oidc_app(&fixture).await;
    let subject = "admin-subject-001";
    let (callback, binding) = login_attempt(&app, &fixture, subject).await;
    let response = request(&app, "GET", &callback, &[("cookie", &binding)], Value::Null).await;
    assert_eq!(response.status(), 302);
    let cookie = admin_cookie(&response);
    let session = json_body(
        request(
            &app,
            "GET",
            "/api/v1/auth/session",
            &[("cookie", &cookie)],
            Value::Null,
        )
        .await,
    )
    .await;
    assert_eq!(session["authenticated"], true);
    let csrf = session["csrf_token"].as_str().unwrap();
    // The public session repository establishes the exact session behind the
    // browser cookie; no persisted token/hash is copied into event assertions.
    let expected_session = store
        .validate_admin_session(&veilway_domain::hash_token(
            cookie.split_once('=').unwrap().1,
        ))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(expected_session.issuer, fixture.issuer);
    assert_eq!(expected_session.subject, subject);
    let headers = [
        ("cookie", cookie.as_str()),
        ("origin", ORIGIN),
        ("x-csrf-token", csrf),
    ];
    let response = request(
        &app,
        "POST",
        "/api/v1/workspaces",
        &headers,
        json!({"slug":"oidc-capability-revoke","display_name":"OIDC revocation"}),
    )
    .await;
    assert_eq!(response.status(), 201);
    let workspace = json_body(response).await;
    let list_path = "/api/v1/workspaces/oidc-capability-revoke/capabilities";
    let response = request(
        &app,
        "POST",
        list_path,
        &headers,
        json!({"tool_patterns":["customer.summary.read"],"ttl_minutes":60}),
    )
    .await;
    assert_eq!(response.status(), 201);
    let capability = json_body(response).await;
    assert_eq!(capability.get("revoked_at"), Some(&Value::Null));
    let path = capability_path("oidc-capability-revoke", &capability);
    for extra in [
        vec![],
        vec![("origin", ORIGIN)],
        vec![("origin", ORIGIN), ("x-csrf-token", "wrong-csrf-token")],
        vec![
            ("origin", "https://other-origin.invalid"),
            ("x-csrf-token", csrf),
        ],
    ] {
        let mut bad_headers = vec![("cookie", cookie.as_str())];
        bad_headers.extend(extra);
        let response = request(
            &app,
            "POST",
            &format!("{path}/revoke"),
            &bad_headers,
            json!({}),
        )
        .await;
        assert_eq!(response.status(), 403);
        let response = request(&app, "GET", list_path, &[("cookie", &cookie)], Value::Null).await;
        assert_eq!(response.status(), 200);
        assert_eq!(json_body(response).await, json!([capability]));
        let response = request(
            &app,
            "GET",
            &format!("{path}/events"),
            &[("cookie", &cookie)],
            Value::Null,
        )
        .await;
        assert_eq!(response.status(), 200);
        assert_eq!(json_body(response).await, json!([]));
    }
    let untrusted_request_id = "caller-controlled-revocation-request-id";
    let mut revoke_headers = headers.to_vec();
    revoke_headers.push(("x-request-id", untrusted_request_id));
    let response = request(
        &app,
        "POST",
        &format!("{path}/revoke?private_query=revocation-secret"),
        &revoke_headers,
        json!({"private_body":"revocation-body-secret"}),
    )
    .await;
    assert_eq!(response.status(), 204);
    let response = request(
        &app,
        "GET",
        &format!("{path}/events"),
        &[("cookie", &cookie)],
        Value::Null,
    )
    .await;
    assert_eq!(response.status(), 200);
    let events = json_body(response).await;
    let events = events.as_array().unwrap();
    assert_eq!(events.len(), 1);
    let event = &events[0];
    assert_eq!(event["action"], "capability.revoked");
    assert_eq!(event["outcome"], "success");
    assert_eq!(event["issuer"], fixture.issuer);
    assert_eq!(event["subject"], subject);
    assert_eq!(event["session_id"], expected_session.id);
    assert_eq!(event["workspace_id"], workspace["id"]);
    assert_eq!(event["capability_id"], capability["id"]);
    assert_eq!(event["method"], "POST");
    assert_eq!(event["route"], REVOKE_ROUTE);
    let request_id = event["request_id"].as_str().unwrap();
    assert_ne!(request_id, untrusted_request_id);
    assert!(uuid::Uuid::parse_str(request_id).is_ok());

    let events = store
        .list_admin_auth_events(Some(&fixture.issuer), Some(subject), 200)
        .await
        .unwrap();
    let correlated: Vec<_> = events
        .iter()
        .filter(|event| event.request_id == request_id)
        .collect();
    assert_eq!(correlated.len(), 3);
    for action in [
        "management.authorized",
        "capability.revoked",
        "management.completed",
    ] {
        let matching: Vec<_> = correlated
            .iter()
            .filter(|event| event.action == action)
            .collect();
        assert_eq!(matching.len(), 1, "missing or duplicate {action}");
        let event = matching[0];
        assert_eq!(event.outcome, "success");
        assert_eq!(event.issuer.as_deref(), Some(fixture.issuer.as_str()));
        assert_eq!(event.subject.as_deref(), Some(subject));
        assert_eq!(
            event.session_id.as_deref(),
            Some(expected_session.id.as_str())
        );
        assert_eq!(event.method.as_deref(), Some("POST"));
        assert_eq!(event.route.as_deref(), Some(REVOKE_ROUTE));
        if action.starts_with("management.") {
            assert!(event.workspace_id.is_none());
            assert!(event.capability_id.is_none());
        }
    }
    assert_eq!(
        events
            .iter()
            .filter(|event| event.action == "management.denied"
                && event.route.as_deref() == Some(REVOKE_ROUTE))
            .count(),
        4
    );
    let serialized = serde_json::to_string(&events).unwrap();
    for private in [
        untrusted_request_id,
        "private_query",
        "revocation-secret",
        "revocation-body-secret",
        cookie.split_once('=').unwrap().1,
        csrf,
    ] {
        assert!(
            !serialized.contains(private),
            "audit leaked request material"
        );
    }
}

async fn audit_fault_fixture() -> (
    tempfile::TempDir,
    sqlx::AnyPool,
    axum::Router,
    Arc<SqliteStore>,
) {
    let directory = tempfile::tempdir().unwrap();
    let url = format!(
        "sqlite://{}",
        directory.path().join("revoke-audit.db").display()
    );
    let pool = veilway_persistence::connect_and_migrate(&url)
        .await
        .unwrap();
    let store = Arc::new(SqliteStore::new(pool.clone()));
    agent_identity::seed_local_admin(&store).await;
    let (app, store) =
        app_with_existing_store_auth(None, agent_identity::local_admin_auth(), store).await;
    (directory, pool, app, store)
}

async fn inject_audit_failure(pool: &sqlx::AnyPool, action: &str) {
    assert!(matches!(
        action,
        "capability.revoked" | "management.completed"
    ));
    // External failure setup on this fixture database only. No internal state
    // query is used to establish revocation or audit behavior.
    sqlx::raw_sql(&format!(
        "CREATE TRIGGER fixture_revoke_audit_failure BEFORE INSERT ON admin_auth_events
         WHEN NEW.action = '{action}'
         BEGIN SELECT RAISE(ABORT, 'fixture-only-audit-failure'); END;"
    ))
    .execute(pool)
    .await
    .unwrap();
}

#[tokio::test]
async fn failed_target_audit_rolls_back_revocation_and_allows_a_clean_retry() {
    let (_directory, pool, app, _) = audit_fault_fixture().await;
    let slug = "revoke-target-audit-fault";
    let capability = create_grant(&app, slug).await;
    let path = capability_path(slug, &capability);
    inject_audit_failure(&pool, "capability.revoked").await;
    let (status, body) = post(
        &app,
        &format!("{path}/revoke"),
        Some(ADMIN_SESSION),
        json!({}),
    )
    .await;
    assert_eq!(status, 500, "{body}");
    assert_eq!(
        listed_grant(&app, slug, &capability["id"]).await,
        capability
    );
    assert_eq!(target_events(&app, &path).await, json!([]));

    sqlx::query("DROP TRIGGER fixture_revoke_audit_failure")
        .execute(&pool)
        .await
        .unwrap();
    let (status, body) = post(
        &app,
        &format!("{path}/revoke"),
        Some(ADMIN_SESSION),
        json!({}),
    )
    .await;
    assert_eq!(status, 204, "{body}");
    let mut expected = capability.clone();
    let actual = listed_grant(&app, slug, &capability["id"]).await;
    assert!(actual["revoked_at"].as_str().is_some());
    expected["revoked_at"] = actual["revoked_at"].clone();
    assert_eq!(actual, expected);
    let events = target_events(&app, &path).await;
    assert_eq!(events.as_array().unwrap().len(), 1);
    assert_eq!(events[0]["action"], "capability.revoked");
}

#[tokio::test]
async fn failed_completion_audit_preserves_committed_revocation_and_the_204_response() {
    let (_directory, pool, app, store) = audit_fault_fixture().await;
    let slug = "revoke-completion-audit-fault";
    let capability = create_grant(&app, slug).await;
    let path = capability_path(slug, &capability);
    inject_audit_failure(&pool, "management.completed").await;
    let (status, body) = post(
        &app,
        &format!("{path}/revoke"),
        Some(ADMIN_SESSION),
        json!({}),
    )
    .await;
    assert_eq!(status, 204, "{body}");
    let actual = listed_grant(&app, slug, &capability["id"]).await;
    assert!(actual["revoked_at"].as_str().is_some());
    let mut expected = capability.clone();
    expected["revoked_at"] = actual["revoked_at"].clone();
    assert_eq!(actual, expected);
    let targets = target_events(&app, &path).await;
    assert_eq!(targets.as_array().unwrap().len(), 1);
    assert_eq!(targets[0]["action"], "capability.revoked");
    let request_id = targets[0]["request_id"].as_str().unwrap();
    let events = store.list_admin_auth_events(None, None, 100).await.unwrap();
    let correlated: Vec<_> = events
        .iter()
        .filter(|event| event.request_id == request_id)
        .collect();
    assert_eq!(correlated.len(), 2);
    assert!(
        correlated
            .iter()
            .any(|event| event.action == "management.authorized")
    );
    assert!(
        correlated
            .iter()
            .any(|event| event.action == "capability.revoked")
    );
    assert!(
        !correlated
            .iter()
            .any(|event| event.action == "management.completed")
    );
}
