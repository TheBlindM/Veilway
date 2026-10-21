//! Opt-in disposable daemon. Never connects to or modifies an existing database.
use super::database::TlsSecrets;
use std::{
    os::unix::fs::PermissionsExt,
    process::{Output, Stdio},
    time::{Duration, Instant},
};
use tokio::{io::AsyncWriteExt, process::Command};
use veilway_domain::NetworkEndpoint;

pub struct LiveMysql {
    name: String,
    _certificates: tempfile::TempDir,
    pub endpoint: NetworkEndpoint,
}

async fn docker(args: &[&str], input: Option<&str>) -> Output {
    let mut child = Command::new("docker")
        .args(args)
        .stdin(if input.is_some() {
            Stdio::piped()
        } else {
            Stdio::null()
        })
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true)
        .spawn()
        .expect("real MySQL mode requires a running Docker daemon");
    tokio::time::timeout(Duration::from_secs(30), async {
        if let Some(sql) = input {
            let mut stdin = child.stdin.take().unwrap();
            stdin.write_all(sql.as_bytes()).await.unwrap();
            stdin.shutdown().await.unwrap();
        }
        child.wait_with_output().await.unwrap()
    })
    .await
    .expect("test Docker command timed out")
}

impl LiveMysql {
    pub async fn start(image: &str, tls: &TlsSecrets) -> Self {
        let (repository, digest) = image
            .split_once("@sha256:")
            .expect("VEILWAY_TEST_MYSQL_IMAGE must be digest-pinned");
        assert!(matches!(repository, "mysql" | "docker.io/library/mysql"));
        assert!(digest.len() == 64 && digest.bytes().all(|byte| byte.is_ascii_hexdigit()));
        let directory = tempfile::Builder::new()
            .prefix("veilway-mysql-test-")
            .tempdir()
            .unwrap();
        // These are generated, disposable fixture keys, never operator credentials.
        std::fs::set_permissions(directory.path(), std::fs::Permissions::from_mode(0o755)).unwrap();
        for (file, value) in [
            ("ca.pem", &tls.ca),
            ("server.pem", &tls.server_certificate),
            ("server-key.pem", &tls.server_key),
        ] {
            let path = directory.path().join(file);
            std::fs::write(&path, value).unwrap();
            std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o444)).unwrap();
        }
        let name = directory
            .path()
            .file_name()
            .unwrap()
            .to_str()
            .unwrap()
            .to_owned();
        let mount = format!(
            "type=bind,source={},target=/certs,readonly",
            directory.path().display()
        );
        // Construct the cleanup guard before asking Docker to create anything.
        let mut fixture = Self {
            name,
            _certificates: directory,
            endpoint: NetworkEndpoint {
                host: "127.0.0.1".into(),
                port: 1,
            },
        };
        let created = docker(
            &[
                "create",
                "--pull=never",
                "--name",
                &fixture.name,
                "--label",
                "dev.veilway.test=mysql-agent",
                "--user",
                "mysql",
                "--cap-drop",
                "ALL",
                "--security-opt",
                "no-new-privileges",
                "--memory",
                "1g",
                "--pids-limit",
                "256",
                "--publish",
                "127.0.0.1::3306",
                "--mount",
                &mount,
                "--env",
                "MYSQL_ROOT_PASSWORD=ephemeral-root-password",
                image,
                "--ssl-ca=/certs/ca.pem",
                "--ssl-cert=/certs/server.pem",
                "--ssl-key=/certs/server-key.pem",
                "--require-secure-transport=ON",
            ],
            None,
        )
        .await;
        assert!(
            created.status.success(),
            "MySQL test container create: {}",
            String::from_utf8_lossy(&created.stderr)
        );
        let started = docker(&["start", &fixture.name], None).await;
        assert!(
            started.status.success(),
            "MySQL test container start failed"
        );
        let deadline = Instant::now() + Duration::from_secs(90);
        loop {
            // The entrypoint briefly starts a socket-only bootstrap daemon.
            // Only the final TCP+TLS listener is evidence of readiness.
            let ready = docker(
                &[
                    "exec",
                    "--interactive",
                    "--env",
                    "MYSQL_PWD=ephemeral-root-password",
                    &fixture.name,
                    "mysql",
                    "--protocol=tcp",
                    "--host=127.0.0.1",
                    "--ssl-mode=REQUIRED",
                    "--user=root",
                    "--batch",
                    "--skip-column-names",
                ],
                Some("SELECT VERSION();"),
            )
            .await;
            if ready.status.success() {
                eprintln!(
                    "real MySQL {} image {image}",
                    String::from_utf8_lossy(&ready.stdout).trim()
                );
                break;
            }
            if Instant::now() >= deadline {
                let logs = docker(&["logs", "--tail", "60", &fixture.name], None).await;
                panic!(
                    "MySQL test daemon did not become ready: {} {}",
                    String::from_utf8_lossy(&logs.stdout),
                    String::from_utf8_lossy(&logs.stderr)
                );
            }
            tokio::time::sleep(Duration::from_millis(300)).await;
        }
        fixture.root_sql(r#"
CREATE DATABASE ops;
CREATE DATABASE other;
CREATE TABLE ops.orders (order_id VARCHAR(128) PRIMARY KEY, customer_id VARCHAR(128) NOT NULL, status VARCHAR(64) NOT NULL, created_at DATETIME NOT NULL);
INSERT INTO ops.orders VALUES ('ord_100', 'cust_1', 'shipped', '2026-09-01 10:20:30'), ('ord_secret', 'cust_2', 'pending', '2026-09-02 10:20:30');
CREATE TABLE other.orders LIKE ops.orders;
INSERT INTO other.orders VALUES ('ord_other', 'cust_1', 'shipped', '2026-09-01 10:20:30');
CREATE SQL SECURITY DEFINER VIEW ops.recent_orders AS SELECT order_id, customer_id, status, created_at FROM ops.orders;
CREATE SQL SECURITY DEFINER VIEW other.recent_orders AS SELECT order_id, customer_id, status, created_at FROM other.orders;
CREATE USER 'orders_reader'@'%' IDENTIFIED BY 'mysql-password' REQUIRE X509;
GRANT SELECT ON ops.recent_orders TO 'orders_reader'@'%';
GRANT SELECT ON other.recent_orders TO 'orders_reader'@'%';
"#).await;
        let properties = fixture
            .root_sql("SELECT plugin, ssl_type FROM mysql.user WHERE user='orders_reader';")
            .await;
        assert_eq!(properties.trim(), "caching_sha2_password\tX509");
        let port = docker(&["port", &fixture.name, "3306/tcp"], None).await;
        assert!(port.status.success());
        fixture.endpoint.port = String::from_utf8(port.stdout)
            .unwrap()
            .trim()
            .strip_prefix("127.0.0.1:")
            .expect("test database must be loopback-only")
            .parse()
            .unwrap();
        eprintln!(
            "MySQL test container {} at {}:{}",
            fixture.name, fixture.endpoint.host, fixture.endpoint.port
        );
        fixture
    }

    async fn root_sql_output(&self, sql: &str) -> Output {
        docker(
            &[
                "exec",
                "--interactive",
                "--env",
                "MYSQL_PWD=ephemeral-root-password",
                &self.name,
                "mysql",
                "--protocol=socket",
                "--user=root",
                "--batch",
                "--skip-column-names",
            ],
            Some(sql),
        )
        .await
    }
    pub async fn root_sql(&self, sql: &str) -> String {
        let result = self.root_sql_output(sql).await;
        assert!(
            result.status.success(),
            "test database setup failed: {}",
            String::from_utf8_lossy(&result.stderr)
        );
        String::from_utf8(result.stdout).unwrap()
    }
}

impl Drop for LiveMysql {
    fn drop(&mut self) {
        // Scope is only this randomly named fixture and its anonymous data volume.
        // Do not prune Docker, stop the daemon, or touch another database.
        let Ok(mut child) = std::process::Command::new("docker")
            .args(["rm", "--force", "--volumes", &self.name])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
        else {
            return;
        };
        let deadline = Instant::now() + Duration::from_secs(10);
        loop {
            match child.try_wait() {
                Ok(Some(_)) => return,
                Ok(None) if Instant::now() < deadline => {
                    std::thread::sleep(Duration::from_millis(20))
                }
                _ => {
                    let _ = child.kill();
                    let _ = child.wait();
                    eprintln!("test container cleanup needs inspection: {}", self.name);
                    return;
                }
            }
        }
    }
}
