use super::*;

async fn workspace_session(
    slug: &str,
) -> (axum::Router, Arc<veilway_plugin::PluginRegistry>, String) {
    let (app, _, plugins) = app().await;
    let admin = Some(ADMIN_TOKEN);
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
        ADMIN_TOKEN,
        slug,
        "Revocation Agent",
        None,
        &[veilway_domain::SessionScope::McpAccess],
        30,
    )
    .await;
    (app, plugins, token)
}

async fn grant(app: &axum::Router, slug: &str, patterns: &[&str]) -> Value {
    let (status, capability) = post(
        app,
        &format!("/api/v1/workspaces/{slug}/capabilities"),
        Some(ADMIN_TOKEN),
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
        Some(ADMIN_TOKEN),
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

fn assert_capability_denied(response: &Value) {
    assert_eq!(response["result"]["isError"], true, "{response}");
    assert!(
        response["result"]["content"][0]["text"]
            .as_str()
            .is_some_and(|text| text.starts_with("CAPABILITY_DENIED:")),
        "{response}"
    );
}

async fn install_plugin_surfaces(
    app: &axum::Router,
    registry: &veilway_plugin::PluginRegistry,
    slug: &str,
) {
    let actions: Vec<_> = ["direct.read", "discovered.read"]
        .into_iter()
        .map(|name| {
            json!({
                "id":name,"contract_version":1,"title":name,"description":"Revocation fixture action",
                "input_schema":{"type":"object","additionalProperties":false},
                "output_schema":{"type":"object","properties":{}},
                "risk":"read","side_effect":"none","idempotency":"naturally_idempotent",
                "timeout_ms":1000,"max_output_bytes":4096,"connector":"fixture-api"
            })
        })
        .collect();
    let manifest = json!({
        "id":"com.example.revocation","version":"1.0.0","plugin_api":"1.0",
        "namespace":"revocation","display_name":"Revocation fixture","publisher":"example",
        "permissions":{"network_hosts":["api.example.test"],"credential_types":["oauth2"],"max_concurrency":2},
        "packs":[
            {"id":"direct","surface":"direct","tools":["direct.read"]},
            {"id":"discovery","surface":"discovery","tools":["discovered.read"]}
        ],
        "actions":actions
    });
    let typed: veilway_plugin::PluginManifest = serde_json::from_value(manifest.clone()).unwrap();
    let (status, registered) = post(app, "/api/v1/plugins", Some(ADMIN_TOKEN), manifest).await;
    assert_eq!(status, 201, "{registered}");
    // Use the existing public package-verification fixture. Runtime, enable,
    // binding and business authorization remain separate operations.
    registry
        .install_verified(verified_package(typed))
        .await
        .unwrap();
    let (status, enabled) = post(
        app,
        "/api/v1/plugins/com.example.revocation/enable",
        Some(ADMIN_TOKEN),
        json!({}),
    )
    .await;
    assert_eq!(status, 204, "{enabled}");
    let (status, bound) = post(
        app,
        &format!("/api/v1/workspaces/{slug}/plugin-bindings/com.example.revocation"),
        Some(ADMIN_TOKEN),
        json!({"packs":["direct","discovery"],"credential_refs":{"fixture-account":"credential-ref-only"}}),
    )
    .await;
    assert_eq!(status, 204, "{bound}");
}

#[tokio::test]
async fn revoked_unique_grant_hides_core_and_plugin_surfaces_and_denies_cached_calls() {
    let slug = "mcp-revoked-only-grant";
    let (app, plugins, token) = workspace_session(slug).await;
    install_plugin_surfaces(&app, &plugins, slug).await;
    // Exactly one grant covers Core, plugin Direct and plugin Discovery.
    let capability = grant(&app, slug, &["customer.summary.read", "revocation.*"]).await;
    let cached_actions = [
        "customer.summary.read",
        "revocation.direct.read",
        "revocation.discovered.read",
    ];
    let before = rpc(&app, &token, "list-before", "tools/list", json!({})).await;
    let names: Vec<_> = before["result"]["tools"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|tool| tool["name"].as_str())
        .collect();
    assert!(names.contains(&"customer.summary.read"));
    assert!(names.contains(&"revocation.direct.read"));
    assert!(names.contains(&"execute_action"));
    assert!(!names.contains(&"revocation.discovered.read"));
    let search = rpc(&app, &token, "search-before", "search_actions", json!({})).await;
    for action in cached_actions {
        assert!(
            search["result"]["actions"]
                .as_array()
                .unwrap()
                .iter()
                .any(|item| item["name"] == action)
        );
        let guide = rpc(
            &app,
            &token,
            &format!("guide-before-{action}"),
            "get_action_guide",
            json!({"action":action}),
        )
        .await;
        assert_eq!(guide["result"]["name"], action, "{guide}");
    }
    let successful = rpc(
        &app,
        &token,
        "call-before",
        "tools/call",
        json!({"name":"customer.summary.read","arguments":{"customer_id":"cust_001"}}),
    )
    .await;
    assert_eq!(successful["result"]["isError"], false, "{successful}");

    revoke(&app, slug, &capability).await;

    let after = rpc(&app, &token, "list-after", "tools/list", json!({})).await;
    assert_eq!(after["result"]["tools"], json!([]), "{after}");
    let search = rpc(&app, &token, "search-after", "search_actions", json!({})).await;
    assert_eq!(search["result"]["actions"], json!([]), "{search}");
    for action in cached_actions {
        let guide = rpc(
            &app,
            &token,
            &format!("guide-after-{action}"),
            "get_action_guide",
            json!({"action":action}),
        )
        .await;
        assert_eq!(
            guide["error"]["code"],
            veilway_mcp::jsonrpc::RESOURCE_NOT_FOUND,
            "{guide}"
        );
        let arguments = if action == "customer.summary.read" {
            json!({"customer_id":"cust_001"})
        } else {
            json!({})
        };
        let direct = rpc(
            &app,
            &token,
            &format!("cached-direct-{action}"),
            "tools/call",
            json!({"name":action,"arguments":arguments}),
        )
        .await;
        assert_capability_denied(&direct);
        let discovery = rpc(
            &app,
            &token,
            &format!("cached-discovery-{action}"),
            "tools/call",
            json!({"name":"execute_action","arguments":{"action":action,"arguments":arguments}}),
        )
        .await;
        assert_capability_denied(&discovery);
    }
    // Revocation must not be mistaken for disabling or unbinding the plugin.
    let (status, health) = get(
        &app,
        "/api/v1/plugins/com.example.revocation/health",
        Some(ADMIN_TOKEN),
    )
    .await;
    assert_eq!(status, 200);
    assert_eq!(health["status"], "healthy");
}

#[tokio::test]
async fn revoking_one_grant_preserves_an_independent_overlapping_grant() {
    let slug = "mcp-revoked-overlap";
    let (app, _, token) = workspace_session(slug).await;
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
        Some(ADMIN_TOKEN),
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
