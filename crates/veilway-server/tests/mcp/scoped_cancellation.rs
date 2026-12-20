use super::*;

async fn send(
    app: &axum::Router,
    token: &str,
    session_id: Option<&str>,
    body: Value,
) -> axum::response::Response {
    let mut headers = vec![("mcp-protocol-version", "2025-06-18")];
    if let Some(id) = session_id {
        headers.push(("mcp-session-id", id));
    }
    agent_identity::request_with_headers(app, "POST", "/mcp", Some(token), body, &headers).await
}

async fn start_session(app: &axum::Router, token: &str) -> String {
    let response = send(app, token, None, json!({"jsonrpc":"2.0","id":0,"method":"initialize","params":{
        "protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"scope test","version":"1"}
    }})).await;
    assert_eq!(response.status(), 200);
    let id = response.headers()["mcp-session-id"]
        .to_str()
        .unwrap()
        .to_owned();
    assert_eq!(
        send(
            app,
            token,
            Some(&id),
            json!({"jsonrpc":"2.0","method":"notifications/initialized"})
        )
        .await
        .status(),
        202
    );
    id
}

async fn wait_for_command(
    network: &routed_ssh::Network,
    request: &mut tokio::task::JoinHandle<u16>,
) {
    tokio::time::timeout(std::time::Duration::from_secs(5), async {
        while network.observed.lock().unwrap().stdin != b"acr-pass-xyz" {
            assert!(
                !request.is_finished(),
                "request was rejected before reaching its independent SSH target"
            );
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn independent_mcp_sessions_can_use_the_same_request_id_and_cancel_only_their_own_call() {
    let first = routed_ssh::Network::start().await;
    let second = routed_ssh::Network::start().await;
    first.observed.lock().unwrap().hold_command = true;
    second.observed.lock().unwrap().hold_command = true;
    unsafe {
        std::env::set_var("VEILWAY_SECRET__ROUTE_PROXY_E2E", "user:pass");
    }
    let provider = Arc::new(veilway_credential::CompositeCredentialProvider::new());
    let executor = Arc::new(veilway_ssh::RusshExecutor::new().with_credential_provider(provider));
    let fx = fixture_with_runner(Some(Arc::new(ssh_adapter::RusshRunnerAdapter::new(
        executor,
    ))))
    .await;
    for (name, network) in [("scope-first", &first), ("scope-second", &second)] {
        let (status, response) = admin_request(&fx.app, "POST", "/api/v1/workspaces/ops/ssh-targets", json!({
            "name":name,"host":network.target.host,"port":network.target.port,"user":"deploy",
            "credential_ref":"ssh-prod-gpu-1","host_key_sha256":network.target_pin,"connection_route":network.route,
            "image_repo_allowlist":["registry.cn-hangzhou.aliyuncs.com/alg"]
        })).await;
        assert_eq!(status, 201, "{response}");
    }
    let first_id = start_session(&fx.app, &fx.session_token).await;
    let second_id = start_session(&fx.app, &fx.session_token).await;
    let idle_id = start_session(&fx.app, &fx.session_token).await;
    let make_request = |id: String, target: &str, discovery: bool| {
        let app = fx.app.clone();
        let token = fx.session_token.clone();
        let args =
            json!({"target":target,"image":"registry.cn-hangzhou.aliyuncs.com/alg/infer:v1"});
        let params = if discovery {
            json!({"name":"execute_action","arguments":{"action":"deploy.image.pull","arguments":args}})
        } else {
            json!({"name":"deploy.image.pull","arguments":args})
        };
        tokio::spawn(async move {
            send(
                &app,
                &token,
                Some(&id),
                json!({"jsonrpc":"2.0","id":7,"method":"tools/call","params":params}),
            )
            .await
            .status()
            .as_u16()
        })
    };
    let mut a = make_request(first_id.clone(), "scope-first", false);
    wait_for_command(&first, &mut a).await;
    let mut b = make_request(second_id.clone(), "scope-second", true);
    wait_for_command(&second, &mut b).await;
    let cancel =
        json!({"jsonrpc":"2.0","method":"notifications/cancelled","params":{"requestId":7}});
    // A third initialized MCP client, and the compatibility stateless path,
    // cannot cancel either protocol session even with the same Agent Session JWT.
    for id in [Some(idle_id.as_str()), None] {
        assert_eq!(
            send(&fx.app, &fx.session_token, id, cancel.clone())
                .await
                .status(),
            202
        );
    }
    let session_id = agent_identity::token_service(agent_identity::AUDIENCE)
        .verify(&fx.session_token)
        .unwrap()
        .claims()
        .jti;
    let other_token = agent_identity::issue_session(
        &fx.app,
        ADMIN_SESSION,
        "ops",
        "Kimi",
        None,
        &[SessionScope::McpAccess],
        5,
    )
    .await;
    assert_eq!(
        send(&fx.app, &other_token, Some(&first_id), cancel.clone())
            .await
            .status(),
        404
    );
    assert!(
        tokio::time::timeout(std::time::Duration::from_millis(100), &mut a)
            .await
            .is_err()
    );
    assert!(
        tokio::time::timeout(std::time::Duration::from_millis(100), &mut b)
            .await
            .is_err()
    );
    assert_eq!(
        send(&fx.app, &fx.session_token, Some(&first_id), cancel.clone())
            .await
            .status(),
        202
    );
    assert_eq!(
        tokio::time::timeout(std::time::Duration::from_secs(3), &mut a)
            .await
            .unwrap()
            .unwrap(),
        202
    );
    assert!(
        tokio::time::timeout(std::time::Duration::from_millis(100), &mut b)
            .await
            .is_err()
    );
    assert_eq!(
        send(&fx.app, &fx.session_token, Some(&second_id), cancel)
            .await
            .status(),
        202
    );
    assert_eq!(
        tokio::time::timeout(std::time::Duration::from_secs(3), &mut b)
            .await
            .unwrap()
            .unwrap(),
        202
    );
    let (_, audit) = admin_request(
        &fx.app,
        "GET",
        "/api/v1/workspaces/ops/audit-events",
        Value::Null,
    )
    .await;
    let events = audit["events"].as_array().unwrap();
    assert_eq!(events.len(), 2);
    for event in events {
        assert_eq!(event["mcp_request_id"], "7");
        assert_eq!(event["session_id"], session_id.to_string());
        assert_eq!(event["error_code"], "INVOCATION_CANCELLED");
    }
}
