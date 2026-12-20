use super::*;
use axum::response::Response;

async fn session(app: &axum::Router, slug: &str) -> String {
    let admin = Some(ADMIN_SESSION);
    assert_eq!(
        post(
            app,
            "/api/v1/workspaces",
            admin,
            json!({"slug":slug,"display_name":slug})
        )
        .await
        .0,
        201
    );
    assert_eq!(
        post(
            app,
            &format!("/api/v1/workspaces/{slug}/agents"),
            admin,
            json!({"name":"Agent"})
        )
        .await
        .0,
        201
    );
    assert_eq!(
        post(
            app,
            &format!("/api/v1/workspaces/{slug}/capabilities"),
            admin,
            json!({"tool_patterns":["customer.summary.read"],"ttl_minutes":60})
        )
        .await
        .0,
        201
    );
    let (status, key) = post(
        app,
        &format!("/api/v1/workspaces/{slug}/client-keys"),
        admin,
        json!({"scopes":["mcp:access"],"max_session_ttl_minutes":30,"label":"MCP test"}),
    )
    .await;
    assert_eq!(status, 201);
    let (status, result) = post(
        app,
        "/test/session-issuer",
        key["client_key"].as_str(),
        json!({"audience":"https://gateway.test","scopes":["mcp:access"],"workspace_slug":slug,"agent_name":"Agent"}),
    )
    .await;
    assert_eq!(status, 201);
    result["session_token"].as_str().unwrap().to_owned()
}

async fn mcp(
    app: &axum::Router,
    token: &str,
    method: &str,
    body: Value,
    headers: &[(&str, &str)],
) -> Response {
    agent_identity::request_with_headers(app, method, "/mcp", Some(token), body, headers).await
}

async fn json_body(response: Response) -> Value {
    serde_json::from_slice(
        &axum::body::to_bytes(response.into_body(), 1 << 20)
            .await
            .unwrap(),
    )
    .unwrap()
}

#[tokio::test]
async fn http_protocol_header_is_validated_and_legacy_clients_get_text_results() {
    let (app, _) = client_key_app().await;
    let token = session(&app, "mcp-versions").await;
    let list = json!({"jsonrpc":"2.0","id":1,"method":"tools/list"});
    for method in ["POST", "GET"] {
        for version in ["not-a-version", "2099-01-01", "2024-11-05"] {
            let response = mcp(
                &app,
                &token,
                method,
                list.clone(),
                &[("mcp-protocol-version", version)],
            )
            .await;
            assert_eq!(
                response.status(),
                400,
                "unsupported {method} header: {version}"
            );
        }
    }
    for headers in [vec![], vec![("mcp-protocol-version", "2025-03-26")]] {
        let response = mcp(&app, &token, "POST", list.clone(), &headers).await;
        assert_eq!(response.status(), 200);
        let result = json_body(response).await;
        let tool = &result["result"]["tools"][0];
        assert_eq!(tool["name"], "customer.summary.read");
        assert!(tool.get("outputSchema").is_none());
        assert!(tool.get("title").is_none());
        assert_eq!(tool["annotations"]["title"], "Read customer summary");
        let response = mcp(&app, &token, "POST", json!({"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"customer.summary.read","arguments":{"customer_id":"cust_001"}}}), &headers).await;
        let result = json_body(response).await;
        assert!(result["result"].get("structuredContent").is_none());
        let content: Value =
            serde_json::from_str(result["result"]["content"][0]["text"].as_str().unwrap()).unwrap();
        assert_eq!(content["customer_id"], "cust_001");
        assert!(!content.to_string().contains("internal_note"));
    }
    let response = mcp(
        &app,
        &token,
        "POST",
        list,
        &[("mcp-protocol-version", "2025-06-18")],
    )
    .await;
    assert!(json_body(response).await["result"]["tools"][0]["outputSchema"].is_object());
}

fn initialize(version: &str) -> Value {
    json!({"jsonrpc":"2.0","id":1,"method":"initialize","params":{
        "protocolVersion":version,"capabilities":{},
        "clientInfo":{"name":"Protocol test client","version":"1.0"}
    }})
}

#[tokio::test]
async fn negotiated_sessions_bind_versions_and_authorization_and_require_initialized() {
    let (app, _) = client_key_app().await;
    let token = session(&app, "mcp-binding").await;
    let other_token = session(&app, "mcp-other").await;
    let mut ids = Vec::new();
    for version in ["2025-06-18", "2025-03-26"] {
        let response = mcp(&app, &token, "POST", initialize(version), &[]).await;
        assert_eq!(response.status(), 200);
        let id = response
            .headers()
            .get("mcp-session-id")
            .expect("initialize assigns an independent MCP session")
            .to_str()
            .unwrap()
            .to_owned();
        assert_eq!(
            json_body(response).await["result"]["protocolVersion"],
            version
        );
        let headers = [("mcp-session-id", id.as_str())];
        let list = json!({"jsonrpc":"2.0","id":2,"method":"tools/list"});
        assert_eq!(
            mcp(&app, &token, "POST", list.clone(), &headers)
                .await
                .status(),
            400
        );
        assert_eq!(
            mcp(&app, &token, "GET", Value::Null, &headers)
                .await
                .status(),
            400
        );
        assert_eq!(
            mcp(
                &app,
                &token,
                "POST",
                json!({"jsonrpc":"2.0","id":3,"method":"ping"}),
                &headers
            )
            .await
            .status(),
            200
        );
        assert_eq!(
            mcp(
                &app,
                &token,
                "POST",
                json!({"jsonrpc":"2.0","method":"notifications/initialized"}),
                &headers
            )
            .await
            .status(),
            202
        );
        let response = mcp(&app, &token, "POST", list.clone(), &headers).await;
        assert_eq!(response.status(), 200);
        let tool = json_body(response).await["result"]["tools"][0].clone();
        assert_eq!(tool.get("outputSchema").is_some(), version == "2025-06-18");
        assert_eq!(
            mcp(&app, &token, "GET", Value::Null, &headers)
                .await
                .status(),
            200
        );
        for method in ["POST", "GET"] {
            let conflicting = if version == "2025-06-18" {
                "2025-03-26"
            } else {
                "2025-06-18"
            };
            assert_eq!(
                mcp(
                    &app,
                    &token,
                    method,
                    list.clone(),
                    &[
                        ("mcp-session-id", &id),
                        ("mcp-protocol-version", conflicting)
                    ]
                )
                .await
                .status(),
                400
            );
            assert_eq!(
                mcp(&app, &other_token, method, list.clone(), &headers)
                    .await
                    .status(),
                404
            );
            assert_eq!(
                mcp(
                    &app,
                    &token,
                    method,
                    list.clone(),
                    &[("mcp-session-id", "unknown-session")]
                )
                .await
                .status(),
                404
            );
        }
        assert_eq!(
            mcp(&app, &token, "POST", initialize(version), &headers)
                .await
                .status(),
            400
        );
        ids.push(id);
    }
    assert_ne!(ids[0], ids[1]);
    // Initializing a second client with the same bearer never changes the
    // already-negotiated representation of the first client.
    let response = mcp(
        &app,
        &token,
        "POST",
        json!({"jsonrpc":"2.0","id":4,"method":"tools/list"}),
        &[("mcp-session-id", &ids[0])],
    )
    .await;
    assert!(json_body(response).await["result"]["tools"][0]["outputSchema"].is_object());
}

#[tokio::test]
async fn malformed_initialize_and_duplicate_headers_never_create_a_protocol_session() {
    let (app, _) = client_key_app().await;
    let token = session(&app, "mcp-invalid").await;
    for id in [
        json!(true),
        json!({"id":1}),
        json!([]),
        json!(1.5),
        Value::Null,
    ] {
        let mut request = initialize("2025-06-18");
        request["id"] = id;
        let response = mcp(&app, &token, "POST", request, &[]).await;
        assert_eq!(response.status(), 400);
        assert!(response.headers().get("mcp-session-id").is_none());
        assert_eq!(json_body(response).await["error"]["code"], -32600);
    }
    let response = mcp(
        &app,
        &token,
        "POST",
        json!({"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}),
        &[],
    )
    .await;
    assert_eq!(response.status(), 200);
    assert!(response.headers().get("mcp-session-id").is_none());
    assert_eq!(json_body(response).await["error"]["code"], -32602);
    for headers in [
        vec![
            ("mcp-protocol-version", "2025-06-18"),
            ("mcp-protocol-version", "2025-06-18"),
        ],
        vec![("mcp-session-id", "one"), ("mcp-session-id", "two")],
    ] {
        for method in ["POST", "GET"] {
            let response = mcp(&app, &token, method, initialize("2025-06-18"), &headers).await;
            assert_eq!(response.status(), 400);
            assert!(response.headers().get("mcp-session-id").is_none());
        }
    }
    // No optional client feature is needed. Unknown capability extensions
    // must not be reflected as capabilities offered by this server.
    let mut request = initialize("2099-01-01");
    request["params"]["capabilities"] = json!({"roots":{"listChanged":true},"sampling":{},"elicitation":{},"experimental":{"example":{}},"custom":true});
    let response = mcp(&app, &token, "POST", request, &[]).await;
    assert_eq!(response.status(), 200);
    let session_id = response.headers()["mcp-session-id"]
        .to_str()
        .unwrap()
        .to_owned();
    let result = json_body(response).await;
    assert_eq!(result["result"]["protocolVersion"], "2025-06-18");
    assert_eq!(
        result["result"]["capabilities"],
        json!({"tools":{"listChanged":true}})
    );
    // Invalid attempts do not consume the bounded initialization slots.
    for _ in 1..32 {
        assert_eq!(
            mcp(&app, &token, "POST", initialize("2025-06-18"), &[])
                .await
                .status(),
            200
        );
    }
    let full = mcp(&app, &token, "POST", initialize("2025-06-18"), &[]).await;
    assert_eq!(full.status(), 429);
    assert!(full.headers().get("mcp-session-id").is_none());
    assert_eq!(
        mcp(
            &app,
            &token,
            "POST",
            json!({"jsonrpc":"2.0","method":"notifications/initialized"}),
            &[("mcp-session-id", &session_id)]
        )
        .await
        .status(),
        202
    );
    assert_eq!(
        mcp(
            &app,
            &token,
            "POST",
            json!({"jsonrpc":"2.0","id":5,"method":"tools/list"}),
            &[("mcp-session-id", &session_id)]
        )
        .await
        .status(),
        200
    );
}
