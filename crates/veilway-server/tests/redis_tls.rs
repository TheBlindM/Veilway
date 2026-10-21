#[path = "../src/plugin_broker.rs"]
mod plugin_broker;
#[path = "../src/redis_protocol.rs"]
mod redis_protocol;
#[path = "support/redis_tls.rs"]
mod tls_fixture;

use async_trait::async_trait;
use std::{
    collections::BTreeMap,
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
    time::Duration,
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpListener,
};
use veilway_credential::{CredentialProvider, CredentialRef, OutboundRequest, OutboundResponse};
use veilway_domain::*;
use veilway_plugin::{PluginBrokerExecution, PluginCredentialBroker};

struct Secrets(BTreeMap<String, String>);
#[async_trait]
impl CredentialProvider for Secrets {
    async fn execute_with_credential(
        &self,
        reference: &CredentialRef,
        request: OutboundRequest,
    ) -> Result<OutboundResponse, DomainError> {
        assert_eq!(request.operation, "resolve_secret");
        Ok(OutboundResponse {
            status: 200,
            body: serde_json::json!({"secret": self.0.get(&reference.0).ok_or_else(|| DomainError::not_found("credential"))?}),
        })
    }
}

fn request(port: u16, ca: Option<&str>, identity: Option<&str>) -> PluginBrokerExecution {
    PluginBrokerExecution {
        plugin_id: "com.veilway.redis".into(), action: "project.cache.get".into(),
        principal: Principal { session_id: SessionId::new(), agent_id: AgentId::new(), workspace_id: WorkspaceId::new(), run_id: None, session_expires_at: time::OffsetDateTime::now_utc() + time::Duration::minutes(1) },
        request_id: "get".into(), credential_ref: "redis".into(), operation: "redis.get".into(), target: "build".into(), params: BTreeMap::new(), allowed_network_hosts: vec![],
        connection: Some(serde_json::from_value(serde_json::json!({
            "protocol": "redis", "endpoint": {"host": "127.0.0.1", "port": port}, "key_prefix": "ops:",
            "tls": true, "tls_ca_ref": ca, "tls_client_identity_ref": identity,
        })).unwrap()),
    }
}

async fn exercise(mode: &str) {
    tokio::time::timeout(Duration::from_secs(5), async {
        let identity = tls_fixture::Identity::new(
            vec![
                if mode == "wrong_host" {
                    "wrong.example"
                } else {
                    "127.0.0.1"
                }
                .into(),
            ],
            mode != "server_only",
        );
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let read_count = Arc::new(AtomicUsize::new(0));
        let reads = read_count.clone();
        let task = tokio::spawn(async move {
            let (stream, _) = listener.accept().await.unwrap();
            let Ok(mut stream) = identity.server.accept(stream).await else {
                return;
            };
            let expected = b"*3\r\n$4\r\nAUTH\r\n$4\r\nuser\r\n$10\r\nredis-pass\r\n";
            let mut auth = vec![0; expected.len()];
            if stream.read_exact(&mut auth).await.is_err() {
                return;
            }
            assert_eq!(auth, expected);
            reads.fetch_add(1, Ordering::SeqCst);
            stream.write_all(b"+OK\r\n").await.unwrap();
            let mut get = vec![0; b"*2\r\n$3\r\nGET\r\n$9\r\nops:build\r\n".len()];
            stream.read_exact(&mut get).await.unwrap();
            assert_eq!(get, b"*2\r\n$3\r\nGET\r\n$9\r\nops:build\r\n");
            stream.write_all(b"$5\r\nready\r\n").await.unwrap();
        });
        let ca = if mode == "wrong_ca" {
            tls_fixture::Identity::new(vec!["localhost".into()], false).ca_pem
        } else {
            identity.ca_pem
        };
        let provider = Arc::new(Secrets(BTreeMap::from([
            ("redis".into(), "user:redis-pass".into()),
            ("ca".into(), ca),
            ("client".into(), identity.client_identity),
        ])));
        let result = plugin_broker::CredentialPluginBroker::new(provider)
            .execute(request(
                port,
                if mode == "public_roots" {
                    None
                } else {
                    Some("ca")
                },
                if matches!(mode, "missing_client" | "server_only") {
                    None
                } else {
                    Some("client")
                },
            ))
            .await;
        task.await.unwrap();
        if matches!(mode, "mutual_tls" | "server_only") {
            assert_eq!(
                result.unwrap().body,
                serde_json::json!({"found":true,"value":"ready"})
            );
            assert_eq!(read_count.load(Ordering::SeqCst), 1);
        } else {
            let error = result.unwrap_err();
            assert!(!error.message.contains("redis-pass"));
            assert_eq!(
                read_count.load(Ordering::SeqCst),
                0,
                "AUTH crossed an unverified TLS connection"
            );
        }
    })
    .await
    .expect("TLS test timed out");
}

#[tokio::test]
async fn private_ca_and_mutual_tls_verify_both_peers_before_redis_auth() {
    exercise("mutual_tls").await;
    exercise("server_only").await;
}
#[tokio::test]
async fn wrong_ca_name_missing_identity_and_untrusted_cert_fail_closed() {
    for mode in ["wrong_ca", "wrong_host", "missing_client", "public_roots"] {
        exercise(mode).await;
    }
}

#[tokio::test]
async fn invalid_or_oversized_tls_material_is_rejected_before_network_access() {
    let identity = tls_fixture::Identity::new(vec!["127.0.0.1".into()], true);
    let foreign = tls_fixture::Identity::new(vec!["127.0.0.1".into()], true);
    let parsed: serde_json::Value = serde_json::from_str(&identity.client_identity).unwrap();
    let foreign: serde_json::Value = serde_json::from_str(&foreign.client_identity).unwrap();
    let mut mismatched = parsed.clone();
    mismatched["private_key_pem"] = foreign["private_key_pem"].clone();
    let mut multiple = parsed.clone();
    multiple["private_key_pem"] =
        serde_json::json!(parsed["private_key_pem"].as_str().unwrap().repeat(2));
    let mut oversized_key = parsed.clone();
    oversized_key["private_key_pem"] = serde_json::json!("x".repeat(16_385));
    let mut extra = parsed.clone();
    extra["insecure_skip_verify"] = serde_json::json!(true);
    let cases = [
        ("not-a-CA".into(), identity.client_identity.clone()),
        ("x".repeat(65_537), identity.client_identity.clone()),
        (identity.ca_pem.repeat(17), identity.client_identity.clone()),
        (
            identity.ca_pem.clone(),
            "{malformed-sensitive-material".into(),
        ),
        (identity.ca_pem.clone(), mismatched.to_string()),
        (identity.ca_pem.clone(), multiple.to_string()),
        (identity.ca_pem.clone(), oversized_key.to_string()),
        (identity.ca_pem.clone(), extra.to_string()),
    ];
    for (ca, client) in cases {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let provider = Arc::new(Secrets(BTreeMap::from([
            ("redis".into(), "user:redis-pass".into()),
            ("ca".into(), ca),
            ("client".into(), client),
        ])));
        let error = plugin_broker::CredentialPluginBroker::new(provider)
            .execute(request(port, Some("ca"), Some("client")))
            .await
            .unwrap_err();
        assert!(!error.message.contains("sensitive-material"));
        assert!(!error.message.contains("PRIVATE KEY"));
        assert!(!error.message.contains("redis-pass"));
        assert!(
            tokio::time::timeout(Duration::from_millis(10), listener.accept())
                .await
                .is_err()
        );
    }
}
