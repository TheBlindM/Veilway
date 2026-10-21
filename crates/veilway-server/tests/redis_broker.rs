#[path = "../src/plugin_broker.rs"]
mod plugin_broker;
#[path = "../src/redis_protocol.rs"]
mod redis_protocol;

use async_trait::async_trait;
use std::{collections::BTreeMap, sync::Arc};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpListener,
};
use veilway_credential::{CredentialProvider, CredentialRef, OutboundRequest, OutboundResponse};
use veilway_domain::*;
use veilway_plugin::{
    PluginBrokerExecution, PluginConnection, PluginCredentialBroker, RedisConnection,
};

struct Secrets;
#[async_trait]
impl CredentialProvider for Secrets {
    async fn execute_with_credential(
        &self,
        reference: &CredentialRef,
        request: OutboundRequest,
    ) -> Result<OutboundResponse, DomainError> {
        assert_eq!(reference.0, "redis-test");
        assert_eq!(request.operation, "resolve_secret");
        Ok(OutboundResponse {
            status: 200,
            body: serde_json::json!({"secret": "user:redis-pass"}),
        })
    }
}

fn request(port: u16) -> PluginBrokerExecution {
    PluginBrokerExecution {
        plugin_id: "com.veilway.redis".into(),
        action: "project.cache.get".into(),
        principal: Principal {
            session_id: SessionId::new(),
            agent_id: AgentId::new(),
            workspace_id: WorkspaceId::new(),
            run_id: None,
            session_expires_at: time::OffsetDateTime::now_utc() + time::Duration::minutes(1),
        },
        request_id: "cache-get".into(),
        credential_ref: "redis-test".into(),
        operation: "redis.get".into(),
        target: "build".into(),
        params: BTreeMap::new(),
        allowed_network_hosts: vec![],
        connection: Some(PluginConnection::Redis(RedisConnection {
            endpoint: NetworkEndpoint {
                host: "127.0.0.1".into(),
                port,
            },
            key_prefix: "ops:".into(),
            database: 1,
            tls: false,
            tls_ca_ref: None,
            tls_client_identity_ref: None,
            route: ConnectionRoute::default(),
        })),
    }
}

async fn server(reply: &'static [u8]) -> (u16, tokio::task::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let task = tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.unwrap();
        for expected in [
            &b"*3\r\n$4\r\nAUTH\r\n$4\r\nuser\r\n$10\r\nredis-pass\r\n"[..],
            &b"*2\r\n$6\r\nSELECT\r\n$1\r\n1\r\n"[..],
            &b"*2\r\n$3\r\nGET\r\n$9\r\nops:build\r\n"[..],
        ] {
            let mut bytes = vec![0; expected.len()];
            stream.read_exact(&mut bytes).await.unwrap();
            assert_eq!(bytes, expected);
            stream
                .write_all(if expected.starts_with(b"*2\r\n$3") {
                    reply
                } else {
                    b"+OK\r\n"
                })
                .await
                .unwrap();
        }
    });
    (port, task)
}

#[tokio::test]
async fn fixed_get_authenticates_selects_bound_database_and_prefixes_key() {
    let (port, task) = server(b"$5\r\nready\r\n").await;
    let result = plugin_broker::CredentialPluginBroker::new(Arc::new(Secrets))
        .execute(request(port))
        .await
        .unwrap();
    assert_eq!(
        result.body,
        serde_json::json!({"found": true, "value": "ready"})
    );
    task.await.unwrap();
}

#[tokio::test]
async fn missing_key_remains_distinct_from_an_empty_string() {
    for (reply, expected) in [
        (
            &b"$-1\r\n"[..],
            serde_json::json!({"found": false, "value": null}),
        ),
        (
            &b"$0\r\n\r\n"[..],
            serde_json::json!({"found": true, "value": ""}),
        ),
    ] {
        let (port, task) = server(reply).await;
        let result = plugin_broker::CredentialPluginBroker::new(Arc::new(Secrets))
            .execute(request(port))
            .await
            .unwrap();
        assert_eq!(result.body, expected);
        task.await.unwrap();
    }
}

#[tokio::test]
async fn malformed_oversized_or_secret_results_never_cross_the_broker() {
    for reply in [
        &b"$16385\r\n"[..],
        &b"-ERR redis-pass must never leak\r\n"[..],
        &b"$10\r\nredis-pass\r\n"[..],
        &b"$2\r\n\xff\xff\r\n"[..],
        &b"$5\r\nreadyxx"[..],
    ] {
        let (port, task) = server(reply).await;
        let error = plugin_broker::CredentialPluginBroker::new(Arc::new(Secrets))
            .execute(request(port))
            .await
            .unwrap_err();
        assert!(!error.message.contains("redis-pass"));
        task.await.unwrap();
    }
}

#[tokio::test]
async fn plugin_cannot_choose_another_namespace_command_or_database() {
    let broker = plugin_broker::CredentialPluginBroker::new(Arc::new(Secrets));
    for key in ["other:build", "../build", "*", "build\r\nFLUSHALL", ""] {
        let mut req = request(1);
        req.target = key.into();
        assert_eq!(
            broker.execute(req).await.unwrap_err().code,
            ErrorCode::CapabilityDenied
        );
    }
    let mut req = request(1);
    req.operation = "redis.command".into();
    assert_eq!(
        broker.execute(req).await.unwrap_err().code,
        ErrorCode::CapabilityDenied
    );
    let mut req = request(1);
    req.params.insert("database".into(), "2".into());
    assert_eq!(
        broker.execute(req).await.unwrap_err().code,
        ErrorCode::CapabilityDenied
    );
    let mut req = request(1);
    req.connection = None;
    assert_eq!(
        broker.execute(req).await.unwrap_err().code,
        ErrorCode::CapabilityDenied
    );
}

#[tokio::test]
async fn tls_failure_never_falls_back_to_plaintext_authentication() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let task = tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.unwrap();
        let mut bytes = [0; 4096];
        let read = stream.read(&mut bytes).await.unwrap();
        assert_eq!(bytes[0], 0x16, "TLS handshake must precede AUTH");
        assert!(!String::from_utf8_lossy(&bytes[..read]).contains("redis-pass"));
    });
    let mut req = request(port);
    let Some(PluginConnection::Redis(connection)) = &mut req.connection else {
        unreachable!()
    };
    connection.tls = true;
    assert!(
        plugin_broker::CredentialPluginBroker::new(Arc::new(Secrets))
            .execute(req)
            .await
            .is_err()
    );
    task.await.unwrap();
}

#[tokio::test]
async fn direct_command_authenticates_selects_database_and_forwards_args() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let task = tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.unwrap();
        for expected in [
            &b"*3\r\n$4\r\nAUTH\r\n$4\r\nuser\r\n$10\r\nredis-pass\r\n"[..],
            &b"*2\r\n$6\r\nSELECT\r\n$1\r\n1\r\n"[..],
            &b"*3\r\n$3\r\nSET\r\n$4\r\nflag\r\n$2\r\non\r\n"[..],
        ] {
            let mut bytes = vec![0; expected.len()];
            stream.read_exact(&mut bytes).await.unwrap();
            assert_eq!(bytes, expected);
            stream.write_all(b"+OK\r\n").await.unwrap();
        }
    });
    let connection = RedisConnection {
        endpoint: NetworkEndpoint {
            host: "127.0.0.1".into(),
            port,
        },
        key_prefix: "ops:".into(),
        database: 1,
        tls: false,
        tls_ca_ref: None,
        tls_client_identity_ref: None,
        route: ConnectionRoute::default(),
    };
    let principal = Principal {
        session_id: SessionId::new(),
        agent_id: AgentId::new(),
        workspace_id: WorkspaceId::new(),
        run_id: None,
        session_expires_at: time::OffsetDateTime::now_utc() + time::Duration::minutes(1),
    };
    let value = redis_protocol::execute_command(
        &principal,
        "redis-test",
        &connection,
        &["SET".to_string(), "flag".to_string(), "on".to_string()],
        Arc::new(Secrets),
    )
    .await
    .unwrap();
    assert_eq!(value["command"], "SET");
    assert_eq!(value["result"], "OK");
    task.await.unwrap();
}

#[tokio::test]
async fn direct_command_rejects_invalid_arguments_before_connecting() {
    let connection = RedisConnection {
        endpoint: NetworkEndpoint {
            host: "127.0.0.1".into(),
            port: 1,
        },
        key_prefix: "ops:".into(),
        database: 0,
        tls: false,
        tls_ca_ref: None,
        tls_client_identity_ref: None,
        route: ConnectionRoute::default(),
    };
    let principal = Principal {
        session_id: SessionId::new(),
        agent_id: AgentId::new(),
        workspace_id: WorkspaceId::new(),
        run_id: None,
        session_expires_at: time::OffsetDateTime::now_utc() + time::Duration::minutes(1),
    };
    let error = redis_protocol::execute_command(
        &principal,
        "redis-test",
        &connection,
        &(0..9).map(|_| "A".to_string()).collect::<Vec<_>>(),
        Arc::new(Secrets),
    )
    .await
    .unwrap_err();
    assert_eq!(error.code, veilway_domain::ErrorCode::ValidationFailed);
}
