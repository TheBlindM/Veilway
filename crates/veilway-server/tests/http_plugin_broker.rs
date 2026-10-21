#[path = "../src/plugin_broker.rs"]
mod plugin_broker;
#[path = "../src/redis_protocol.rs"]
mod redis_protocol;

use async_trait::async_trait;
use std::{collections::BTreeMap, sync::Arc};
use tokio::sync::Mutex;
use veilway_credential::{CredentialProvider, CredentialRef, OutboundRequest, OutboundResponse};
use veilway_domain::*;
use veilway_plugin::{PluginBrokerExecution, PluginCredentialBroker};

#[derive(Default)]
struct Upstream {
    requests: Mutex<Vec<OutboundRequest>>,
}

#[async_trait]
impl CredentialProvider for Upstream {
    async fn execute_with_credential(
        &self,
        reference: &CredentialRef,
        request: OutboundRequest,
    ) -> Result<OutboundResponse, DomainError> {
        assert_eq!(reference.0, "github-read");
        self.requests.lock().await.push(request);
        Ok(OutboundResponse {
            status: 200,
            body: serde_json::json!({"full_name": "acme/widget"}),
        })
    }
}

fn request(target: &str) -> PluginBrokerExecution {
    PluginBrokerExecution {
        plugin_id: "com.veilway.github".into(),
        action: "github.repository.read".into(),
        principal: Principal {
            session_id: SessionId::new(),
            agent_id: AgentId::new(),
            workspace_id: WorkspaceId::new(),
            run_id: None,
            session_expires_at: time::OffsetDateTime::now_utc() + time::Duration::minutes(1),
        },
        request_id: "repository-read".into(),
        credential_ref: "github-read".into(),
        operation: "http".into(),
        target: target.into(),
        params: BTreeMap::new(),
        allowed_network_hosts: vec!["api.github.com".into()],
        connection: None,
    }
}

#[tokio::test]
async fn github_relative_path_reaches_only_the_signed_https_host() {
    let upstream = Arc::new(Upstream::default());
    let broker = plugin_broker::CredentialPluginBroker::new(upstream.clone());
    for target in ["/repos/acme/widget", "repos/acme/widget", "/"] {
        let response = broker.execute(request(target)).await.unwrap();
        assert_eq!(response.request_id, "repository-read");
        assert_eq!(response.body["full_name"], "acme/widget");
    }
    let requests = upstream.requests.lock().await;
    assert_eq!(requests.len(), 3);
    assert_eq!(
        requests[0].target,
        "https://api.github.com/repos/acme/widget"
    );
    assert_eq!(requests[1].target, requests[0].target);
    assert_eq!(requests[2].target, "https://api.github.com/");
    assert_eq!(requests[0].params["method"], "GET");
}

#[tokio::test]
async fn ambiguous_paths_cannot_reach_credentials_or_upstream() {
    let upstream = Arc::new(Upstream::default());
    let broker = plugin_broker::CredentialPluginBroker::new(upstream.clone());
    for target in [
        "",
        "https://evil.example/repos/acme/widget",
        "//evil.example/repos/acme/widget",
        "/repos//acme/widget",
        "/repos/../secrets",
        "/repos/./widget",
        "/repos/%2e%2e/secrets",
        "/repos/%252e%252e/secrets",
        "/repos/acme%2f..%2fsecrets",
        "/repos/acme\\widget",
        "/repos/acme/widget#fragment",
        "/repos/acme/widget?redirect=https://evil.example",
        "/repos/acme/widget\r\nHost: evil.example",
        "/repos/acme/white space",
    ] {
        assert_eq!(
            broker.execute(request(target)).await.unwrap_err().code,
            ErrorCode::CapabilityDenied,
            "{target}"
        );
    }
    assert!(upstream.requests.lock().await.is_empty());
}
