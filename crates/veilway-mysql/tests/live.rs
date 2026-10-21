#![cfg(unix)]
//! Opt-in acceptance test against a real MySQL.
//!
//! - `VEILWAY_TEST_MYSQL_IMAGE=mysql@sha256:<digest>` starts a disposable
//!   container with a random loopback port and removes it afterwards.
//! - `VEILWAY_LIVE_MYSQL=1` uses an already running instance described by
//!   `VEILWAY_LIVE_MYSQL_HOST/PORT/DATABASE/USER/PASSWORD`.
//!
//! Without either variable the test is skipped.
use async_trait::async_trait;
use serde_json::json;
use std::{
    process::{Command, Output, Stdio},
    sync::Arc,
    time::{Duration, Instant},
};
use veilway_credential::{CredentialProvider, CredentialRef, OutboundRequest, OutboundResponse};
use veilway_domain::*;

const MYSQL_USER: &str = "veilway";
const MYSQL_PASSWORD: &str = "veilway-pass";
const MYSQL_ROOT_PASSWORD: &str = "veilway-root";

struct Secrets {
    user: String,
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
        if reference.0 != "live-mysql" {
            return Err(DomainError::not_found("unknown credential"));
        }
        Ok(OutboundResponse {
            status: 200,
            body: json!({ "secret": format!("{}:{}", self.user, self.password) }),
        })
    }
}

struct LiveMysql {
    name: String,
    port: u16,
}

impl Drop for LiveMysql {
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
        .expect("real MySQL mode requires a running Docker daemon")
}

async fn start(image: &str) -> LiveMysql {
    let (repository, digest) = image
        .split_once("@sha256:")
        .expect("VEILWAY_TEST_MYSQL_IMAGE must be digest-pinned");
    assert!(matches!(repository, "mysql" | "docker.io/library/mysql"));
    assert!(digest.len() == 64 && digest.bytes().all(|byte| byte.is_ascii_hexdigit()));
    let name = format!("veilway-live-mysql-{}", std::process::id());
    let output = docker(&[
        "run".into(),
        "-d".into(),
        "--rm".into(),
        "--pull=never".into(),
        "--name".into(),
        name.clone(),
        "-e".into(),
        format!("MYSQL_ROOT_PASSWORD={MYSQL_ROOT_PASSWORD}"),
        "-e".into(),
        "MYSQL_DATABASE=ops".into(),
        "-e".into(),
        format!("MYSQL_USER={MYSQL_USER}"),
        "-e".into(),
        format!("MYSQL_PASSWORD={MYSQL_PASSWORD}"),
        "-p".into(),
        "127.0.0.1::3306".into(),
        image.into(),
    ]);
    assert!(
        output.status.success(),
        "docker run failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let mut fixture = LiveMysql { name, port: 0 };
    fixture.port = wait_for_port(&fixture.name).await;
    wait_until_ready(&fixture.name).await;
    fixture
}

async fn wait_for_port(name: &str) -> u16 {
    let deadline = Instant::now() + Duration::from_secs(30);
    loop {
        let output = docker(&["port".into(), name.into(), "3306/tcp".into()]);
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
            "MySQL container did not expose a port"
        );
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
}

async fn wait_until_ready(name: &str) {
    let deadline = Instant::now() + Duration::from_secs(90);
    loop {
        let output = docker(&[
            "exec".into(),
            name.into(),
            "mysqladmin".into(),
            "ping".into(),
            "-h".into(),
            "127.0.0.1".into(),
            "-uroot".into(),
            format!("-p{MYSQL_ROOT_PASSWORD}"),
            "--silent".into(),
        ]);
        if output.status.success() {
            return;
        }
        assert!(
            Instant::now() < deadline,
            "MySQL container did not become ready: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        tokio::time::sleep(Duration::from_millis(500)).await;
    }
}

fn env(key: &str, default: &str) -> String {
    std::env::var(key).unwrap_or_else(|_| default.into())
}

async fn fixture() -> Option<(u16, Arc<Secrets>, Option<LiveMysql>)> {
    if let Ok(image) = std::env::var("VEILWAY_TEST_MYSQL_IMAGE") {
        let live = start(&image).await;
        let secrets = Arc::new(Secrets {
            user: MYSQL_USER.into(),
            password: MYSQL_PASSWORD.into(),
        });
        return Some((live.port, secrets, Some(live)));
    }
    if std::env::var_os("VEILWAY_LIVE_MYSQL").is_some() {
        let port = env("VEILWAY_LIVE_MYSQL_PORT", "13306").parse().unwrap();
        let secrets = Arc::new(Secrets {
            user: env("VEILWAY_LIVE_MYSQL_USER", MYSQL_USER),
            password: env("VEILWAY_LIVE_MYSQL_PASSWORD", MYSQL_PASSWORD),
        });
        return Some((port, secrets, None));
    }
    None
}

fn target(port: u16) -> MysqlTarget {
    MysqlTarget {
        id: ConnectorId::new(),
        workspace_id: WorkspaceId::new(),
        name: "live-mysql".into(),
        connection: MysqlConnection {
            endpoint: NetworkEndpoint {
                host: env("VEILWAY_LIVE_MYSQL_HOST", "127.0.0.1"),
                port,
            },
            database: env("VEILWAY_LIVE_MYSQL_DATABASE", "ops"),
            queries: std::collections::BTreeMap::new(),
            tls: false,
            tls_ca_ref: None,
            tls_client_identity_ref: None,
            route: ConnectionRoute::default(),
        },
        credential_ref: "live-mysql".into(),
        created_at: time::OffsetDateTime::now_utc(),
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

#[tokio::test]
async fn live_mysql_direct_sql_round_trip() {
    let Some((port, provider, _live)) = fixture().await else {
        eprintln!(
            "set VEILWAY_TEST_MYSQL_IMAGE=mysql@sha256:<digest> or VEILWAY_LIVE_MYSQL=1; skipping"
        );
        return;
    };
    let target = target(port);
    target.validate().unwrap();
    let principal = principal();

    veilway_mysql::execute_sql(
        &principal,
        &target,
        "DROP TABLE IF EXISTS veilway_live",
        provider.clone(),
    )
    .await
    .unwrap();
    veilway_mysql::execute_sql(
        &principal,
        &target,
        "CREATE TABLE veilway_live (id INT PRIMARY KEY, name VARCHAR(64))",
        provider.clone(),
    )
    .await
    .unwrap();
    let inserted = veilway_mysql::execute_sql(
        &principal,
        &target,
        "INSERT INTO veilway_live (id, name) VALUES (1, 'alpha'), (2, 'beta')",
        provider.clone(),
    )
    .await
    .unwrap();
    assert_eq!(inserted["affected_rows"], 2, "insert reports both rows");

    let selected = veilway_mysql::execute_sql(
        &principal,
        &target,
        "SELECT id, name FROM veilway_live ORDER BY id",
        provider.clone(),
    )
    .await
    .unwrap();
    assert_eq!(selected["row_count"], 2);
    assert_eq!(selected["rows"][0]["name"], "alpha");
    assert_eq!(selected["rows"][1]["id"], 2);

    let updated = veilway_mysql::execute_sql(
        &principal,
        &target,
        "UPDATE veilway_live SET name = 'gamma' WHERE id = 2",
        provider.clone(),
    )
    .await
    .unwrap();
    assert_eq!(updated["affected_rows"], 1);

    let error = veilway_mysql::execute_sql(
        &principal,
        &target,
        "SELECT * FROM veilway_live_missing",
        provider.clone(),
    )
    .await
    .unwrap_err();
    assert_eq!(error.code, ErrorCode::UpstreamUnavailable);
    assert!(!error.message.contains(MYSQL_PASSWORD));

    veilway_mysql::execute_sql(&principal, &target, "DROP TABLE veilway_live", provider)
        .await
        .unwrap();
}
