#![cfg(feature = "http")]

use std::{collections::BTreeMap, sync::Arc, time::Duration};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    sync::{mpsc, oneshot},
    task::JoinHandle,
};
use veilway_credential::{
    CredentialProvider, CredentialRef, InfisicalCredentialProvider, OutboundRequest,
};
use veilway_domain::ErrorCode;

struct Exchange {
    method: String,
    target: String,
    headers: BTreeMap<String, String>,
    body: Vec<u8>,
    response: oneshot::Sender<WireResponse>,
}

struct WireResponse {
    bytes: String,
    keep_open: Option<oneshot::Receiver<()>>,
}

impl Exchange {
    fn respond(self, status: &str, body: &str) {
        self.raw(format!("HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len()));
    }
    fn raw(self, response: String) {
        let _ = self.response.send(WireResponse {
            bytes: response,
            keep_open: None,
        });
    }
    fn stalled_body(self) -> oneshot::Sender<()> {
        let (sender, receiver) = oneshot::channel();
        let _ = self.response.send(WireResponse {
            bytes: "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 100\r\nConnection: close\r\n\r\n{".into(),
            keep_open: Some(receiver),
        });
        sender
    }
}

struct Backend {
    endpoint: String,
    requests: mpsc::UnboundedReceiver<Exchange>,
    server: JoinHandle<()>,
}

impl Drop for Backend {
    fn drop(&mut self) {
        self.server.abort();
    }
}

impl Backend {
    async fn new() -> Self {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let endpoint = format!("http://{}", listener.local_addr().unwrap());
        let (tx, requests) = mpsc::unbounded_channel();
        let server = tokio::spawn(async move {
            while let Ok((mut socket, _)) = listener.accept().await {
                let tx = tx.clone();
                tokio::spawn(async move {
                    let mut bytes = Vec::new();
                    let header_end = loop {
                        let mut chunk = [0; 4096];
                        let n = socket.read(&mut chunk).await.unwrap();
                        if n == 0 {
                            return;
                        }
                        bytes.extend_from_slice(&chunk[..n]);
                        assert!(bytes.len() < 128 * 1024);
                        if let Some(index) = bytes.windows(4).position(|b| b == b"\r\n\r\n") {
                            break index + 4;
                        }
                    };
                    let head = String::from_utf8(bytes[..header_end].to_vec()).unwrap();
                    let mut lines = head.lines();
                    let mut first = lines.next().unwrap().split_whitespace();
                    let method = first.next().unwrap().to_owned();
                    let target = first.next().unwrap().to_owned();
                    let headers: BTreeMap<_, _> = lines
                        .filter_map(|line| line.split_once(':'))
                        .map(|(k, v)| (k.to_ascii_lowercase(), v.trim().to_owned()))
                        .collect();
                    let length = headers
                        .get("content-length")
                        .map(|s| s.parse::<usize>().unwrap())
                        .unwrap_or(0);
                    while bytes.len() < header_end + length {
                        let mut chunk = [0; 4096];
                        let n = socket.read(&mut chunk).await.unwrap();
                        if n == 0 {
                            return;
                        }
                        bytes.extend_from_slice(&chunk[..n]);
                    }
                    let (response, rx) = oneshot::channel();
                    if tx
                        .send(Exchange {
                            method,
                            target,
                            headers,
                            body: bytes[header_end..].to_vec(),
                            response,
                        })
                        .is_err()
                    {
                        return;
                    }
                    if let Ok(response) = rx.await {
                        let _ = socket.write_all(response.bytes.as_bytes()).await;
                        if let Some(keep_open) = response.keep_open {
                            let _ = keep_open.await;
                        }
                    }
                });
            }
        });
        Self {
            endpoint,
            requests,
            server,
        }
    }
    async fn next(&mut self) -> Exchange {
        tokio::time::timeout(Duration::from_secs(3), self.requests.recv())
            .await
            .expect("expected backend request")
            .unwrap()
    }
    fn provider(&self) -> Arc<InfisicalCredentialProvider> {
        Arc::new(
            InfisicalCredentialProvider::new_with_options(
                &self.endpoint,
                "machine-id",
                "machine-secret",
                "project-123",
                "prod",
                "/veilway",
                true,
            )
            .unwrap(),
        )
    }
}

fn resolve(
    provider: Arc<InfisicalCredentialProvider>,
) -> JoinHandle<Result<veilway_credential::OutboundResponse, veilway_domain::DomainError>> {
    tokio::spawn(async move {
        provider
            .execute_with_credential(
                &CredentialRef::new("github"),
                OutboundRequest {
                    workspace_id: None,
                    operation: "resolve_secret".into(),
                    target: String::new(),
                    params: BTreeMap::new(),
                },
            )
            .await
    })
}

fn login(token: &str, expires_in: u64) -> String {
    serde_json::json!({"accessToken": token, "expiresIn": expires_in, "accessTokenMaxTTL": 0, "tokenType": "Bearer"}).to_string()
}

fn secret(value: &str) -> String {
    serde_json::json!({"secret": {"workspace": "project-123", "environment": "prod", "secretPath": "/veilway", "secretKey": "github", "type": "shared", "secretValue": value, "secretValueHidden": false}}).to_string()
}

#[tokio::test]
async fn authenticates_in_fixed_scope_and_observes_rotation_and_deletion() {
    let mut backend = Backend::new().await;
    let provider = backend.provider();
    let first = resolve(provider.clone());
    let auth = backend.next().await;
    assert_eq!(auth.method, "POST");
    assert_eq!(auth.target, "/api/v1/auth/universal-auth/login");
    assert_eq!(
        serde_json::from_slice::<serde_json::Value>(&auth.body).unwrap(),
        serde_json::json!({"clientId": "machine-id", "clientSecret": "machine-secret"})
    );
    auth.respond("200 OK", &login("opaque-auth-token", 3600));
    let lookup = backend.next().await;
    assert_eq!(lookup.method, "GET");
    let url = reqwest::Url::parse(&format!("{}{}", backend.endpoint, lookup.target)).unwrap();
    assert_eq!(url.path(), "/api/v4/secrets/github");
    assert_eq!(
        url.query_pairs().into_owned().collect::<BTreeMap<_, _>>(),
        BTreeMap::from([
            ("projectId".into(), "project-123".into()),
            ("environment".into(), "prod".into()),
            ("secretPath".into(), "/veilway".into()),
            ("type".into(), "shared".into()),
            ("viewSecretValue".into(), "true".into()),
            ("expandSecretReferences".into(), "false".into()),
            ("includeImports".into(), "false".into()),
        ])
    );
    assert_eq!(
        lookup.headers.get("authorization").unwrap(),
        "Bearer opaque-auth-token"
    );
    lookup.respond("200 OK", &secret("first-secret"));
    assert_eq!(first.await.unwrap().unwrap().body["secret"], "first-secret");

    let second = resolve(provider.clone());
    let lookup = backend.next().await;
    assert_eq!(
        lookup.method, "GET",
        "reuse auth lease, always reread secret"
    );
    lookup.respond("200 OK", &secret("rotated-secret"));
    assert_eq!(
        second.await.unwrap().unwrap().body["secret"],
        "rotated-secret"
    );
    let third = resolve(provider);
    backend
        .next()
        .await
        .respond("404 Not Found", "backend detail must never be exposed");
    let error = third.await.unwrap().unwrap_err();
    assert_eq!(error.code, ErrorCode::UpstreamUnavailable);
    assert!(!error.to_string().contains("backend detail"));
}

#[tokio::test]
async fn invalid_configuration_references_and_operations_fail_before_network() {
    let mut backend = Backend::new().await;
    for endpoint in [
        "http://example.com",
        "https://user:password@example.com",
        "https://@example.com",
        "https://example.com/folder",
        "https://example.com/../",
        "https://example.com?x=y",
        "https://example.com#fragment",
        "https://example.com//",
    ] {
        assert!(
            InfisicalCredentialProvider::new(
                endpoint,
                "machine-id",
                "machine-secret",
                "project-123",
                "prod",
                "/veilway"
            )
            .is_err(),
            "accepted invalid endpoint {endpoint}"
        );
    }
    for path in [
        "relative",
        "/./folder",
        "/../folder",
        "/double//segment",
        "/trailing/",
        "/query?x=1",
        "/percent%2f",
    ] {
        assert!(
            InfisicalCredentialProvider::new_with_options(
                &backend.endpoint,
                "machine-id",
                "machine-secret",
                "project-123",
                "prod",
                path,
                true
            )
            .is_err(),
            "accepted invalid path {path}"
        );
    }
    let provider = backend.provider();
    for reference in [
        "",
        ".",
        "..",
        "../github",
        "folder/github",
        "github?x=1",
        "github#x",
        "github%2f",
        "秘密",
        "github\n",
    ] {
        let error = provider
            .execute_with_credential(
                &CredentialRef::new(reference),
                OutboundRequest {
                    workspace_id: None,
                    operation: "resolve_secret".into(),
                    target: String::new(),
                    params: BTreeMap::new(),
                },
            )
            .await
            .unwrap_err();
        assert_eq!(error.code, ErrorCode::ValidationFailed);
    }
    let error = provider
        .execute_with_credential(
            &CredentialRef::new("github"),
            OutboundRequest {
                workspace_id: None,
                operation: "arbitrary-operation".into(),
                target: String::new(),
                params: BTreeMap::new(),
            },
        )
        .await
        .unwrap_err();
    assert_eq!(error.code, ErrorCode::UpstreamUnavailable);
    assert!(
        backend.requests.try_recv().is_err(),
        "invalid input contacted backend"
    );
    assert_eq!(
        format!("{provider:?}"),
        "InfisicalCredentialProvider([redacted])"
    );
}

#[tokio::test]
async fn unauthorized_lookup_invalidates_lease_without_replaying_the_operation() {
    let mut backend = Backend::new().await;
    let provider = backend.provider();
    let first = resolve(provider.clone());
    backend
        .next()
        .await
        .respond("200 OK", &login("revoked-token", 3600));
    backend
        .next()
        .await
        .respond("401 Unauthorized", "revoked-token must not leak");
    let error = first.await.unwrap().unwrap_err();
    assert_eq!(error.code, ErrorCode::UpstreamUnavailable);
    assert!(!format!("{error:?}").contains("revoked-token"));
    assert!(
        backend.requests.try_recv().is_err(),
        "failed operation must not replay"
    );
    let next = resolve(provider.clone());
    let auth = backend.next().await;
    assert_eq!(auth.method, "POST", "a revoked lease must require login");
    auth.respond("200 OK", &login("new-token", 3600));
    let lookup = backend.next().await;
    assert_eq!(
        lookup.headers.get("authorization").unwrap(),
        "Bearer new-token"
    );
    lookup.respond("200 OK", &secret("recovered-secret"));
    assert_eq!(
        next.await.unwrap().unwrap().body["secret"],
        "recovered-secret"
    );
}

#[tokio::test]
async fn secret_responses_must_match_the_fixed_scope_and_bounded_schema() {
    let mut backend = Backend::new().await;
    let provider = backend.provider();
    let valid: serde_json::Value = serde_json::from_str(&secret("fixture-secret")).unwrap();
    let mut cases = Vec::new();
    for (field, replacement) in [
        ("workspace", serde_json::json!("different-project")),
        ("environment", serde_json::json!("dev")),
        ("secretPath", serde_json::json!("/different-folder")),
        ("secretKey", serde_json::json!("different-name")),
        ("type", serde_json::json!("personal")),
        ("secretValueHidden", serde_json::json!(true)),
        ("secretValue", serde_json::json!("")),
        ("secretValue", serde_json::json!(42)),
        ("secretValue", serde_json::json!("S".repeat(64 * 1024 + 1))),
    ] {
        let mut value = valid.clone();
        value["secret"][field] = replacement;
        cases.push(value.to_string());
    }
    for field in [
        "workspace",
        "environment",
        "secretPath",
        "secretKey",
        "type",
        "secretValueHidden",
        "secretValue",
    ] {
        let mut value = valid.clone();
        value["secret"].as_object_mut().unwrap().remove(field);
        cases.push(value.to_string());
    }
    cases.extend([
        "not-json fixture-secret".into(),
        "{\"secret\":null}".into(),
        "x".repeat(256 * 1024 + 1),
    ]);
    for (index, body) in cases.iter().enumerate() {
        let operation = resolve(provider.clone());
        if index == 0 {
            backend
                .next()
                .await
                .respond("200 OK", &login("fixture-token", 3600));
        }
        backend.next().await.respond("200 OK", body);
        let error = operation
            .await
            .unwrap()
            .expect_err("invalid backend schema must fail closed");
        assert_eq!(error.code, ErrorCode::UpstreamUnavailable);
        assert!(!format!("{error:?}").contains("fixture-secret"));
        assert!(!format!("{error:?}").contains("fixture-token"));
    }
}

#[tokio::test]
async fn invalid_authentication_responses_never_issue_a_secret_lookup() {
    let valid: serde_json::Value = serde_json::from_str(&login("opaque-token", 3600)).unwrap();
    let mut cases = Vec::new();
    for (field, replacement) in [
        ("tokenType", serde_json::json!("Basic")),
        ("accessToken", serde_json::json!("")),
        ("accessToken", serde_json::json!("invalid\r\nheader")),
        ("accessToken", serde_json::json!("x".repeat(16 * 1024 + 1))),
        ("expiresIn", serde_json::json!(0)),
        ("expiresIn", serde_json::json!(-1)),
        ("expiresIn", serde_json::json!("3600")),
        ("expiresIn", serde_json::json!(1.5)),
        ("accessTokenMaxTTL", serde_json::json!(null)),
    ] {
        let mut value = valid.clone();
        value[field] = replacement;
        cases.push(value.to_string());
    }
    for field in ["accessToken", "expiresIn", "accessTokenMaxTTL", "tokenType"] {
        let mut value = valid.clone();
        value.as_object_mut().unwrap().remove(field);
        cases.push(value.to_string());
    }
    cases.extend(["not-json client-secret".into(), "x".repeat(256 * 1024 + 1)]);
    for body in cases {
        let mut backend = Backend::new().await;
        let mut operation = resolve(backend.provider());
        backend.next().await.respond("200 OK", &body);
        tokio::select! {
            result = &mut operation => {
                let error = result.unwrap().unwrap_err();
                assert_eq!(error.code, ErrorCode::UpstreamUnavailable);
                assert!(!format!("{error:?}").contains("client-secret"));
                assert!(!format!("{error:?}").contains("opaque-token"));
            }
            _ = backend.next() => panic!("invalid auth response triggered a secret lookup"),
        }
    }
}

#[tokio::test]
async fn authentication_and_lookup_share_a_deadline_and_cancellation_releases_login() {
    for lookup_stage in [false, true] {
        let mut backend = Backend::new().await;
        let provider = backend.provider();
        let operation = resolve(provider.clone());
        let auth = backend.next().await;
        // Six seconds spent on authentication must reduce the lookup budget.
        tokio::time::pause();
        tokio::time::advance(Duration::from_secs(6)).await;
        tokio::time::resume();
        let stalled = if lookup_stage {
            auth.respond("200 OK", &login("token", 3600));
            backend.next().await
        } else {
            auth
        };
        tokio::time::pause();
        tokio::time::advance(Duration::from_secs(5)).await;
        tokio::time::resume();
        let error = tokio::time::timeout(Duration::from_secs(1), operation)
            .await
            .expect("credential deadline did not cancel the stalled operation")
            .unwrap()
            .unwrap_err();
        assert_eq!(error.code, ErrorCode::UpstreamUnavailable);
        drop(stalled);

        let retry = resolve(provider.clone());
        let request = backend.next().await;
        if lookup_stage {
            assert_eq!(request.method, "GET");
            request.respond("200 OK", &secret("after-timeout"));
        } else {
            assert_eq!(
                request.method, "POST",
                "cancelled login must release singleflight lock"
            );
            request.respond("200 OK", &login("token", 3600));
            backend
                .next()
                .await
                .respond("200 OK", &secret("after-timeout"));
        }
        assert_eq!(
            retry.await.unwrap().unwrap().body["secret"],
            "after-timeout"
        );
    }
}

#[tokio::test]
async fn token_leases_expire_by_backend_ttl_and_the_five_minute_local_limit() {
    for (expires_in, elapsed) in [(1, 2), (3600, 301)] {
        let mut backend = Backend::new().await;
        let provider = backend.provider();
        let operation = resolve(provider.clone());
        backend
            .next()
            .await
            .respond("200 OK", &login("old-token", expires_in));
        backend
            .next()
            .await
            .respond("200 OK", &secret("old-secret"));
        operation.await.unwrap().unwrap();
        tokio::time::pause();
        tokio::time::advance(Duration::from_secs(elapsed)).await;
        tokio::time::resume();
        let operation = resolve(provider);
        let auth = backend.next().await;
        assert_eq!(auth.method, "POST", "expired token was reused");
        auth.respond("200 OK", &login("new-token", 3600));
        let lookup = backend.next().await;
        assert_eq!(lookup.headers["authorization"], "Bearer new-token");
        lookup.respond("200 OK", &secret("new-secret"));
        assert_eq!(
            operation.await.unwrap().unwrap().body["secret"],
            "new-secret"
        );
    }
}

#[tokio::test]
async fn concurrent_operations_share_one_login_but_fetch_separate_secrets() {
    let mut backend = Backend::new().await;
    let provider = backend.provider();
    let operations: Vec<_> = (0..8).map(|_| resolve(provider.clone())).collect();
    let auth = backend.next().await;
    assert_eq!(auth.method, "POST");
    auth.respond("200 OK", &login("shared-token", 3600));
    for _ in 0..8 {
        let lookup = backend.next().await;
        assert_eq!(
            lookup.method, "GET",
            "concurrent operations duplicated the login"
        );
        assert_eq!(lookup.headers["authorization"], "Bearer shared-token");
        lookup.respond("200 OK", &secret("current-secret"));
    }
    for operation in operations {
        assert_eq!(
            operation.await.unwrap().unwrap().body["secret"],
            "current-secret"
        );
    }
}

#[tokio::test]
async fn cancelling_a_login_allows_a_waiting_operation_to_authenticate() {
    let mut backend = Backend::new().await;
    let provider = backend.provider();
    let cancelled = resolve(provider.clone());
    let stalled = backend.next().await;
    let waiting = resolve(provider);
    tokio::task::yield_now().await;
    cancelled.abort();
    assert!(cancelled.await.unwrap_err().is_cancelled());
    drop(stalled);
    let auth = backend.next().await;
    assert_eq!(auth.method, "POST");
    auth.respond("200 OK", &login("replacement-token", 3600));
    backend
        .next()
        .await
        .respond("200 OK", &secret("after-cancel"));
    assert_eq!(
        waiting.await.unwrap().unwrap().body["secret"],
        "after-cancel"
    );
}

#[tokio::test]
async fn delayed_unauthorized_response_does_not_discard_a_newer_token() {
    let mut backend = Backend::new().await;
    let provider = backend.provider();
    let first = resolve(provider.clone());
    backend
        .next()
        .await
        .respond("200 OK", &login("old-token", 3600));
    let first_lookup = backend.next().await;
    let delayed = resolve(provider.clone());
    let delayed_lookup = backend.next().await;
    first_lookup.respond("401 Unauthorized", "revoked");
    assert!(first.await.unwrap().is_err());
    let refreshed = resolve(provider.clone());
    let auth = backend.next().await;
    assert_eq!(auth.method, "POST");
    auth.respond("200 OK", &login("new-token", 3600));
    backend
        .next()
        .await
        .respond("200 OK", &secret("new-secret"));
    refreshed.await.unwrap().unwrap();
    delayed_lookup.respond("401 Unauthorized", "old revocation");
    assert!(delayed.await.unwrap().is_err());
    let final_operation = resolve(provider);
    let lookup = backend.next().await;
    assert_eq!(lookup.method, "GET", "old revocation discarded newer login");
    assert_eq!(lookup.headers["authorization"], "Bearer new-token");
    lookup.respond("200 OK", &secret("new-secret"));
    final_operation.await.unwrap().unwrap();
}

#[tokio::test]
async fn backend_redirects_and_chunked_oversize_bodies_are_rejected() {
    let mut sink = Backend::new().await;
    for lookup_stage in [false, true] {
        for redirect in [false, true] {
            let mut backend = Backend::new().await;
            let operation = resolve(backend.provider());
            let auth = backend.next().await;
            let request = if lookup_stage {
                auth.respond("200 OK", &login("private-token", 3600));
                backend.next().await
            } else {
                auth
            };
            if redirect {
                request.raw(format!("HTTP/1.1 302 Found\r\nLocation: {}/steal\r\nContent-Length: 0\r\nConnection: close\r\n\r\n", sink.endpoint));
            } else {
                let body = "x".repeat(256 * 1024 + 1);
                request.raw(format!("HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n{:x}\r\n{body}\r\n0\r\n\r\n", body.len()));
            }
            let error = operation.await.unwrap().unwrap_err();
            assert_eq!(error.code, ErrorCode::UpstreamUnavailable);
            assert!(!format!("{error:?}").contains("private-token"));
        }
    }
    assert!(
        sink.requests.try_recv().is_err(),
        "redirect forwarded backend credentials"
    );
}

#[tokio::test]
async fn http_operations_inject_the_secret_without_exposing_it_in_the_envelope() {
    let mut backend = Backend::new().await;
    let mut upstream = Backend::new().await;
    let provider = backend.provider();
    let target = format!("{}/business", upstream.endpoint);
    let operation = tokio::spawn(async move {
        provider
            .execute_with_credential(
                &CredentialRef::new("github"),
                OutboundRequest {
                    workspace_id: None,
                    operation: "http".into(),
                    target,
                    params: BTreeMap::new(),
                },
            )
            .await
    });
    backend
        .next()
        .await
        .respond("200 OK", &login("machine-token", 3600));
    backend
        .next()
        .await
        .respond("200 OK", &secret("private-upstream-key"));
    let request = upstream.next().await;
    assert_eq!(request.target, "/business");
    assert_eq!(
        request.headers["authorization"],
        "Bearer private-upstream-key"
    );
    request.respond("200 OK", "{\"ok\":true}");
    let response = operation.await.unwrap().unwrap();
    assert_eq!(response.status, 200);
    assert!(!format!("{response:?}").contains("private-upstream-key"));
    assert!(!format!("{response:?}").contains("machine-token"));
}

#[tokio::test]
async fn response_bodies_and_waiting_logins_are_inside_the_total_deadline() {
    for lookup_stage in [false, true] {
        let mut backend = Backend::new().await;
        let provider = backend.provider();
        let operation = resolve(provider.clone());
        let auth = backend.next().await;
        let request = if lookup_stage {
            auth.respond("200 OK", &login("token", 3600));
            backend.next().await
        } else {
            auth
        };
        let _body_guard = request.stalled_body();
        let waiting = if lookup_stage {
            None
        } else {
            Some(resolve(provider))
        };
        tokio::task::yield_now().await;
        tokio::time::pause();
        tokio::time::advance(Duration::from_secs(11)).await;
        tokio::time::resume();
        let error = tokio::time::timeout(Duration::from_secs(1), operation)
            .await
            .unwrap()
            .unwrap()
            .unwrap_err();
        assert_eq!(error.code, ErrorCode::UpstreamUnavailable);
        if let Some(waiting) = waiting {
            let error = tokio::time::timeout(Duration::from_secs(1), waiting)
                .await
                .unwrap()
                .unwrap()
                .unwrap_err();
            assert_eq!(error.code, ErrorCode::UpstreamUnavailable);
        }
    }
}
