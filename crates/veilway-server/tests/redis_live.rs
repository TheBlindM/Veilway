#![cfg(unix)]
//! Opt-in acceptance test against a real Redis.
//!
//! - `VEILWAY_TEST_REDIS_IMAGE=redis@sha256:<digest>` starts a disposable
//!   container with a random loopback port and removes it afterwards.
//! - `VEILWAY_LIVE_REDIS=1` uses an already running instance described by
//!   `VEILWAY_LIVE_REDIS_HOST/PORT/PASSWORD`.
//!
//! Without either variable the test is skipped.
#[allow(dead_code)]
#[path = "../src/redis_protocol.rs"]
mod redis_protocol;

use async_trait::async_trait;
use serde_json::json;
use std::{
    process::{Command, Output, Stdio},
    sync::Arc,
    time::{Duration, Instant},
};
use veilway_credential::{CredentialProvider, CredentialRef, OutboundRequest, OutboundResponse};
use veilway_domain::*;

const REDIS_PASSWORD: &str = "veilway-pass";

struct Secrets {
    password: String,
}

#[async_trait]
impl CredentialProvider for Secrets {
    async fn execute_with_credential(
        &self,
        reference: &CredentialRef,
        request: OutboundRequest,
    ) -> Result<OutboundResponse, DomainError> {
        assert_eq!(request.operation, "resolve_secret");
        if reference.0 != "live-redis" {
            return Err(DomainError::not_found("unknown credential"));
        }
        Ok(OutboundResponse {
            status: 200,
            body: json!({ "secret": format!("default:{}", self.password) }),
        })
    }
}

struct LiveRedis {
    name: String,
    port: u16,
}

impl Drop for LiveRedis {
    fn drop(&mut self) {
        let _ = Command::new("docker")
            .args(["rm", "-f", &self.name])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status();
    }
}

fn docker(args: &[String]) -> Output {
    Command::new("docker")
        .args(args)
        .stdin(Stdio::null())
        .output()
        .expect("real Redis mode requires a running Docker daemon")
}

async fn start(image: &str) -> LiveRedis {
    let (repository, digest) = image
        .split_once("@sha256:")
        .expect("VEILWAY_TEST_REDIS_IMAGE must be digest-pinned");
    assert!(matches!(repository, "redis" | "docker.io/library/redis"));
    assert!(digest.len() == 64 && digest.bytes().all(|byte| byte.is_ascii_hexdigit()));
    let name = format!("veilway-live-redis-{}", std::process::id());
    let output = docker(&[
        "run".into(),
        "-d".into(),
        "--rm".into(),
        "--pull=never".into(),
        "--name".into(),
        name.clone(),
        "-p".into(),
        "127.0.0.1::6379".into(),
        image.into(),
        "redis-server".into(),
        "--requirepass".into(),
        REDIS_PASSWORD.into(),
    ]);
    assert!(
        output.status.success(),
        "docker run failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let mut fixture = LiveRedis { name, port: 0 };
    fixture.port = wait_for_port(&fixture.name).await;
    wait_until_ready(&fixture.name).await;
    fixture
}

async fn wait_for_port(name: &str) -> u16 {
    let deadline = Instant::now() + Duration::from_secs(30);
    loop {
        let output = docker(&["port".into(), name.into(), "6379/tcp".into()]);
        if output.status.success() {
            let text = String::from_utf8_lossy(&output.stdout);
            if let Some(port) = text
                .trim()
                .rsplit(':')
                .next()
                .and_then(|port| port.parse::<u16>().ok())
            {
                return port;
            }
        }
        assert!(
            Instant::now() < deadline,
            "Redis container did not expose a port"
        );
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
}

async fn wait_until_ready(name: &str) {
    let deadline = Instant::now() + Duration::from_secs(30);
    loop {
        let output = docker(&[
            "exec".into(),
            name.into(),
            "redis-cli".into(),
            "-a".into(),
            REDIS_PASSWORD.into(),
            "ping".into(),
        ]);
        if output.status.success() && output.stdout.starts_with(b"PONG") {
            return;
        }
        assert!(
            Instant::now() < deadline,
            "Redis container did not become ready: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
}

fn env(key: &str, default: &str) -> String {
    std::env::var(key).unwrap_or_else(|_| default.into())
}

async fn fixture() -> Option<(u16, Arc<Secrets>, Option<LiveRedis>)> {
    if let Ok(image) = std::env::var("VEILWAY_TEST_REDIS_IMAGE") {
        let live = start(&image).await;
        let secrets = Arc::new(Secrets {
            password: REDIS_PASSWORD.into(),
        });
        return Some((live.port, secrets, Some(live)));
    }
    if std::env::var_os("VEILWAY_LIVE_REDIS").is_some() {
        let port = env("VEILWAY_LIVE_REDIS_PORT", "16379").parse().unwrap();
        let secrets = Arc::new(Secrets {
            password: env("VEILWAY_LIVE_REDIS_PASSWORD", REDIS_PASSWORD),
        });
        return Some((port, secrets, None));
    }
    None
}

fn connection(port: u16) -> RedisConnection {
    RedisConnection {
        endpoint: NetworkEndpoint {
            host: env("VEILWAY_LIVE_REDIS_HOST", "127.0.0.1"),
            port,
        },
        key_prefix: "ops:".into(),
        database: 0,
        tls: false,
        tls_ca_ref: None,
        tls_client_identity_ref: None,
        route: ConnectionRoute::default(),
    }
}

fn principal() -> Principal {
    Principal {
        session_id: SessionId::new(),
        agent_id: AgentId::new(),
        workspace_id: WorkspaceId::new(),
        run_id: None,
        session_expires_at: time::OffsetDateTime::now_utc() + time::Duration::minutes(5),
    }
}

fn args(values: &[&str]) -> Vec<String> {
    values.iter().map(|value| (*value).to_string()).collect()
}

#[tokio::test]
async fn live_redis_command_round_trip() {
    let Some((port, provider, _live)) = fixture().await else {
        eprintln!(
            "set VEILWAY_TEST_REDIS_IMAGE=redis@sha256:<digest> or VEILWAY_LIVE_REDIS=1; skipping"
        );
        return;
    };
    let connection = connection(port);
    let principal = principal();

    let set = redis_protocol::execute_command(
        &principal,
        "live-redis",
        &connection,
        &args(&["SET", "veilway:live", "alpha"]),
        provider.clone(),
    )
    .await
    .unwrap();
    assert_eq!(set["command"], "SET");
    assert_eq!(set["result"], "OK");

    let get = redis_protocol::execute_command(
        &principal,
        "live-redis",
        &connection,
        &args(&["GET", "veilway:live"]),
        provider.clone(),
    )
    .await
    .unwrap();
    assert_eq!(get["result"], "alpha");

    let hset = redis_protocol::execute_command(
        &principal,
        "live-redis",
        &connection,
        &args(&["HSET", "veilway:hash", "field", "value"]),
        provider.clone(),
    )
    .await
    .unwrap();
    assert_eq!(hset["result"], 1);

    let hgetall = redis_protocol::execute_command(
        &principal,
        "live-redis",
        &connection,
        &args(&["HGETALL", "veilway:hash"]),
        provider.clone(),
    )
    .await
    .unwrap();
    assert_eq!(hgetall["result"], json!(["field", "value"]));

    let deleted = redis_protocol::execute_command(
        &principal,
        "live-redis",
        &connection,
        &args(&["DEL", "veilway:live", "veilway:hash"]),
        provider.clone(),
    )
    .await
    .unwrap();
    assert_eq!(deleted["result"], 2);

    let error = redis_protocol::execute_command(
        &principal,
        "live-redis",
        &connection,
        &args(&["NOSUCHCOMMAND"]),
        provider,
    )
    .await
    .unwrap_err();
    assert_eq!(error.code, ErrorCode::UpstreamUnavailable);
    assert!(!error.message.contains(REDIS_PASSWORD));
}
