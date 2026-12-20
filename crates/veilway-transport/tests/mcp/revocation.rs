use super::*;

async fn workspace_session(slug: &str) -> (axum::Router, String) {
    let (app, _) = client_key_app().await;
    let admin = Some(ADMIN_SESSION);
    let (status, workspace) = post(
        &app,
        "/api/v1/workspaces",
        admin,
        json!({"slug":slug,"display_name":"MCP revocation"}),
    )
    .await;
    assert_eq!(status, 201, "{workspace}");
    let (status, agent) = post(
        &app,
        &format!("/api/v1/workspaces/{slug}/agents"),
        admin,
        json!({"name":"Revocation Agent"}),
    )
    .await;
    assert_eq!(status, 201, "{agent}");
    let token = agent_identity::issue_session(
        &app,
        ADMIN_SESSION,
        slug,
        "Revocation Agent",
        None,
        &[veilway_domain::SessionScope::McpAccess],
        30,
    )
    .await;
    (app, token)
}

async fn grant(app: &axum::Router, slug: &str, patterns: &[&str]) -> Value {
    let (status, capability) = post(
        app,
        &format!("/api/v1/workspaces/{slug}/capabilities"),
        Some(ADMIN_SESSION),
        json!({"tool_patterns":patterns,"ttl_minutes":60,"rate_limit_per_minute":null}),
    )
    .await;
    assert_eq!(status, 201, "{capability}");
    capability
}

async fn revoke(app: &axum::Router, slug: &str, capability: &Value) {
    let (status, response) = post(
        app,
        &format!(
            "/api/v1/workspaces/{slug}/capabilities/{}/revoke",
            capability["id"].as_str().unwrap()
        ),
        Some(ADMIN_SESSION),
        json!({}),
    )
    .await;
    assert_eq!(status, 204, "{response}");
}

async fn rpc(app: &axum::Router, token: &str, id: &str, method: &str, params: Value) -> Value {
    // The shared HTTP helper performs real JWT/DPoP admission and signs a
    // fresh proof for each request. The original session is kept after revoke.
    let (status, response) = post(
        app,
        "/mcp",
        Some(token),
        json!({"jsonrpc":"2.0","id":id,"method":method,"params":params}),
    )
    .await;
    assert_eq!(status, 200, "{response}");
    response
}

#[tokio::test]
async fn revoking_one_grant_preserves_an_independent_overlapping_grant() {
    let slug = "mcp-revoked-overlap";
    let (app, token) = workspace_session(slug).await;
    let first = grant(&app, slug, &["customer.summary.read"]).await;
    let remaining = grant(&app, slug, &["customer.summary.read"]).await;
    revoke(&app, slug, &first).await;

    let visible = rpc(&app, &token, "still-visible", "tools/list", json!({})).await;
    assert_eq!(
        visible["result"]["tools"][0]["name"],
        "customer.summary.read"
    );
    for (id, method, params) in [
        (
            "remaining-direct",
            "tools/call",
            json!({"name":"customer.summary.read","arguments":{"customer_id":"cust_001"}}),
        ),
        (
            "remaining-discovery",
            "execute_action",
            json!({"action":"customer.summary.read","arguments":{"customer_id":"cust_001"}}),
        ),
    ] {
        let result = rpc(&app, &token, id, method, params).await;
        assert_eq!(result["result"]["isError"], false, "{result}");
    }
    let (status, audit) = get(
        &app,
        &format!("/api/v1/workspaces/{slug}/audit-events"),
        Some(ADMIN_SESSION),
    )
    .await;
    assert_eq!(status, 200);
    let events = audit["events"].as_array().unwrap();
    assert_eq!(events.len(), 2);
    for event in events {
        assert_eq!(event["status"], "success");
        assert_eq!(event["capability_id"], remaining["id"]);
    }
}
