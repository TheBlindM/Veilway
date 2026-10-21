//! OIDC startup validates locally and never silently downgrades to bootstrap.
#[path = "support/agent_startup.rs"]
mod agent_startup;
use std::process::Stdio;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

const SECRET: &str = "fixture-oidc-secret-must-never-appear-in-diagnostics";

async fn rejected(extra: &[(&str, &str)], remove: &[&str]) -> String {
    let directory = tempfile::tempdir().unwrap();
    let database = directory.path().join("invalid.db");
    let mut command = tokio::process::Command::new(env!("CARGO_BIN_EXE_veilway-server"));
    command
        .env_clear()
        .envs(agent_startup::env())
        .env("VEILWAY_AGENT_AUDIENCE", "https://gateway.test")
        .envs([
            ("VEILWAY_ADMIN_AUTH_MODE", "oidc"),
            ("VEILWAY_OIDC_ISSUER", "https://issuer.invalid"),
            ("VEILWAY_OIDC_CLIENT_ID", "fixture-client"),
            ("VEILWAY_OIDC_CLIENT_SECRET", SECRET),
            ("VEILWAY_PUBLIC_ORIGIN", "https://console.invalid"),
            ("VEILWAY_OIDC_ADMIN_SUBJECTS_JSON", "[\"admin-sub\"]"),
            ("VEILWAY_LISTEN_ADDR", "invalid-listen-address"),
        ])
        .env(
            "VEILWAY_DATABASE_URL",
            format!("sqlite://{}", database.display()),
        );
    for key in remove {
        command.env_remove(key);
    }
    command.envs(extra.iter().copied());
    let output = tokio::time::timeout(
        Duration::from_secs(10),
        command.stdin(Stdio::null()).kill_on_drop(true).output(),
    )
    .await
    .expect("invalid config must fail promptly")
    .unwrap();
    assert!(!output.status.success());
    assert!(
        !database.exists(),
        "invalid auth must fail before creating a database"
    );
    let output = format!(
        "{}{}",
        String::from_utf8_lossy(&output.stderr),
        String::from_utf8_lossy(&output.stdout)
    );
    assert!(!output.contains(SECRET));
    assert!(
        output.contains("OIDC")
            || output.contains("VEILWAY_ADMIN_AUTH_MODE")
            || output.contains("VEILWAY_DEV_MODE"),
        "{output}"
    );
    output
}

#[tokio::test]
async fn malformed_oidc_configuration_is_rejected_before_persistence_without_secret_disclosure() {
    for field in [
        "VEILWAY_OIDC_ISSUER",
        "VEILWAY_OIDC_CLIENT_ID",
        "VEILWAY_PUBLIC_ORIGIN",
        "VEILWAY_OIDC_ADMIN_SUBJECTS_JSON",
    ] {
        rejected(&[], &[field]).await;
        rejected(&[(field, "")], &[]).await;
    }
    for (field, value) in [
        ("VEILWAY_ADMIN_AUTH_MODE", "unknown"),
        ("VEILWAY_ADMIN_AUTH_MODE", ""),
        ("VEILWAY_OIDC_ISSUER", "http://issuer.invalid"),
        (
            "VEILWAY_OIDC_ISSUER",
            "https://user:fixture-password@issuer.invalid",
        ),
        ("VEILWAY_PUBLIC_ORIGIN", "https://console.invalid/path"),
        (
            "VEILWAY_PUBLIC_ORIGIN",
            "https://console.invalid?secret=fixture-value",
        ),
        ("VEILWAY_PUBLIC_ORIGIN", "https://console.invalid/#fragment"),
        ("VEILWAY_OIDC_ADMIN_SUBJECTS_JSON", "["),
        ("VEILWAY_OIDC_ADMIN_SUBJECTS_JSON", "[]"),
        ("VEILWAY_OIDC_ADMIN_SUBJECTS_JSON", "[\"\"]"),
        ("VEILWAY_OIDC_ADMIN_SUBJECTS_JSON", "[\"admin\\nsub\"]"),
        ("VEILWAY_OIDC_ADMIN_SUBJECTS_JSON", "[\"admin\",7]"),
        ("VEILWAY_OIDC_SESSION_TTL_SECONDS", "299"),
        ("VEILWAY_OIDC_SESSION_TTL_SECONDS", "28801"),
        ("VEILWAY_OIDC_SESSION_TTL_SECONDS", "-1"),
        ("VEILWAY_OIDC_SESSION_TTL_SECONDS", ""),
        ("VEILWAY_OIDC_CLIENT_SECRET", ""),
        ("VEILWAY_OIDC_ALLOW_INSECURE_LOOPBACK", "enabled"),
    ] {
        let output = rejected(&[(field, value)], &[]).await;
        assert!(!output.contains("fixture-password"));
        assert!(!output.contains("fixture-value"));
    }
}

#[tokio::test]
async fn auth_modes_cannot_mix_and_insecure_oidc_requires_literal_loopback_development() {
    for token in ["", "fixture-bootstrap-credential-longer-than-32-bytes"] {
        let output = rejected(&[("VEILWAY_ADMIN_TOKEN", token)], &[]).await;
        if !token.is_empty() {
            assert!(!output.contains(token));
        }
    }
    rejected(
        &[
            ("VEILWAY_ADMIN_AUTH_MODE", "bootstrap"),
            (
                "VEILWAY_ADMIN_TOKEN",
                "fixture-bootstrap-credential-longer-than-32-bytes",
            ),
        ],
        &[],
    )
    .await;
    rejected(&[], &["VEILWAY_ADMIN_AUTH_MODE"]).await;
    rejected(&[("VEILWAY_OIDC_ALLOW_INSECURE_LOOPBACK", "true")], &[]).await;
    for listen in [
        "0.0.0.0:8080",
        "[::]:8080",
        "localhost:8080",
        "192.168.1.1:8080",
    ] {
        rejected(
            &[
                ("VEILWAY_DEV_MODE", "true"),
                ("VEILWAY_LISTEN_ADDR", listen),
                ("VEILWAY_OIDC_ALLOW_INSECURE_LOOPBACK", "true"),
            ],
            &[],
        )
        .await;
    }
}

async fn http(address: std::net::SocketAddr, path: &str, header: &str) -> String {
    let mut socket = tokio::net::TcpStream::connect(address).await.unwrap();
    socket
        .write_all(
            format!("GET {path} HTTP/1.1\r\nHost: {address}\r\nConnection: close\r\n{header}\r\n")
                .as_bytes(),
        )
        .await
        .unwrap();
    let mut bytes = Vec::new();
    socket.read_to_end(&mut bytes).await.unwrap();
    String::from_utf8(bytes).unwrap()
}

#[tokio::test]
async fn oidc_starts_without_admin_token_or_an_online_identity_provider() {
    let directory = tempfile::tempdir().unwrap();
    let database = directory.path().join("oidc.db");
    let reservation = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let address = reservation.local_addr().unwrap();
    let provider = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let provider_origin = format!("http://{}", provider.local_addr().unwrap());
    drop(reservation);
    let mut child = tokio::process::Command::new(env!("CARGO_BIN_EXE_veilway-server"))
        .env_clear()
        .envs(agent_startup::env())
        .env("VEILWAY_AGENT_AUDIENCE", "https://gateway.test")
        .envs([
            ("VEILWAY_ADMIN_AUTH_MODE", "oidc"),
            ("VEILWAY_OIDC_CLIENT_ID", "fixture-client"),
            ("VEILWAY_OIDC_ADMIN_SUBJECTS_JSON", "[\"admin-sub\"]"),
            ("VEILWAY_DEV_MODE", "true"),
            ("VEILWAY_OIDC_ALLOW_INSECURE_LOOPBACK", "true"),
            ("RUST_LOG", "off"),
        ])
        .env("VEILWAY_OIDC_ISSUER", provider_origin)
        .env("VEILWAY_PUBLIC_ORIGIN", format!("http://{address}"))
        .env("VEILWAY_LISTEN_ADDR", address.to_string())
        .env(
            "VEILWAY_DATABASE_URL",
            format!("sqlite://{}", database.display()),
        )
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .kill_on_drop(true)
        .spawn()
        .unwrap();
    tokio::time::timeout(Duration::from_secs(10), async {
        loop {
            assert!(
                child.try_wait().unwrap().is_none(),
                "OIDC server must start without a bootstrap token"
            );
            if tokio::net::TcpStream::connect(address).await.is_ok() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .expect("local startup must not wait on provider discovery");
    let config = http(address, "/api/v1/auth/config", "").await;
    assert!(config.starts_with("HTTP/1.1 200"));
    assert!(config.contains("\"mode\":\"oidc\""));
    let unauthorized = http(
        address,
        "/api/v1/workspaces",
        "Authorization: Bearer dev-admin-token-do-not-use-in-prod\r\n",
    )
    .await;
    assert!(unauthorized.starts_with("HTTP/1.1 401"));
    assert!(
        tokio::time::timeout(Duration::from_millis(100), provider.accept())
            .await
            .is_err(),
        "startup must not contact the issuer"
    );
    child.kill().await.unwrap();
    child.wait().await.unwrap();
}

#[tokio::test]
async fn migration_command_does_not_load_or_validate_admin_authentication() {
    let directory = tempfile::tempdir().unwrap();
    let database = directory.path().join("migration.db");
    let output = tokio::time::timeout(
        Duration::from_secs(10),
        tokio::process::Command::new(env!("CARGO_BIN_EXE_veilway-server"))
            .arg("--migrate")
            .env_clear()
            .envs(agent_startup::env())
            .env("VEILWAY_AGENT_AUDIENCE", "https://gateway.test")
            .env(
                "VEILWAY_DATABASE_URL",
                format!("sqlite://{}", database.display()),
            )
            .env("VEILWAY_ADMIN_AUTH_MODE", "invalid-mode")
            .env("VEILWAY_OIDC_CLIENT_SECRET", SECRET)
            .env("VEILWAY_LISTEN_ADDR", "invalid-no-listener")
            .stdin(Stdio::null())
            .kill_on_drop(true)
            .output(),
    )
    .await
    .unwrap()
    .unwrap();
    assert!(output.status.success());
    assert!(database.exists());
    assert!(!String::from_utf8_lossy(&output.stdout).contains(SECRET));
    assert!(!String::from_utf8_lossy(&output.stderr).contains(SECRET));
}
