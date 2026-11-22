//! Obsolete PostgreSQL control-plane test support, retained as history (ADR-0023).
#![allow(dead_code)]
//! Disposable database owned by this test; never accepts an external DB URL.
use std::process::Command;

pub struct Postgres {
    name: String,
    pub url: String,
}

impl Postgres {
    pub async fn start() -> Self {
        let name = format!("veilway-persistence-pg-{}", uuid::Uuid::new_v4());
        let output = Command::new("docker")
            .args([
                "run",
                "--detach",
                "--rm",
                "--pull=never",
                "--name",
                &name,
                "--label",
                "com.veilway.test=postgres-persistence",
                "--publish",
                "127.0.0.1::5432",
                "--env",
                "POSTGRES_USER=veilway_fixture",
                "--env",
                "POSTGRES_PASSWORD=disposable-fixture-password",
                "--env",
                "POSTGRES_DB=veilway_fixture",
                "postgres@sha256:b0f9560a2de083e2cc7382e75f808c7381a32852a7ec49117deedb300e552b24",
            ])
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "failed to start fixture: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        let mut fixture = Self {
            name,
            url: String::new(),
        };
        let output = Command::new("docker")
            .args(["port", &fixture.name, "5432/tcp"])
            .output()
            .unwrap();
        assert!(output.status.success());
        let address = String::from_utf8(output.stdout).unwrap();
        assert!(address.trim().starts_with("127.0.0.1:"));
        fixture.url = format!(
            "postgres://veilway_fixture:disposable-fixture-password@{}/veilway_fixture",
            address.trim()
        );
        for _ in 0..100 {
            let output = Command::new("docker")
                .args([
                    "exec",
                    &fixture.name,
                    "pg_isready",
                    "-h",
                    "127.0.0.1",
                    "-U",
                    "veilway_fixture",
                    "-d",
                    "veilway_fixture",
                ])
                .output()
                .unwrap();
            if output.status.success() {
                return fixture;
            }
            tokio::time::sleep(std::time::Duration::from_millis(100)).await;
        }
        panic!("PostgreSQL fixture did not become ready");
    }
}

impl Drop for Postgres {
    fn drop(&mut self) {
        let _ = Command::new("docker")
            .args(["rm", "--force", &self.name])
            .output();
    }
}
