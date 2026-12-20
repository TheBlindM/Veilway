//! Control-plane startup rejects retired bootstrap tokens and defaults to local accounts.
#[path = "support/agent_startup.rs"]
mod agent_startup;
use std::process::Stdio;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

const STRONG_TOKEN: &str = "fixture-admin-credential-32-bytes-or-more";
const DEV_TOKEN: &str = "dev-admin-token-do-not-use-in-prod";

async fn startup(config: &[(&str, &str)]) -> (String, String) {
    let directory = tempfile::tempdir().unwrap();
    let database = directory.path().join("control.db");
    let output = tokio::time::timeout(
        Duration::from_secs(5),
        tokio::process::Command::new(env!("CARGO_BIN_EXE_veilway-server"))
            .env_clear()
            .envs(agent_startup::env())
            .env("VEILWAY_AGENT_AUDIENCE", "https://gateway.test")
            .env(
                "VEILWAY_DATABASE_URL",
                format!("sqlite://{}", database.display()),
            )
            .env("VEILWAY_LISTEN_ADDR", "invalid-listen-address")
            .envs(config.iter().copied())
            .stdin(Stdio::null())
            .kill_on_drop(true)
            .output(),
    )
    .await
    .expect("invalid startup must be bounded")
    .unwrap();
    assert!(!output.status.success());
    let error = String::from_utf8(output.stderr).unwrap();
    if error.contains("VEILWAY_ADMIN_AUTH_MODE")
        || error.contains("VEILWAY_ADMIN_TOKEN")
        || error.contains("VEILWAY_DEV_MODE")
        || error.contains("Local accounts require")
    {
        assert!(
            !database.exists(),
            "auth validation must precede persistence"
        );
    }
    (error, String::from_utf8(output.stdout).unwrap())
}

#[tokio::test]
async fn bootstrap_mode_and_static_admin_token_are_rejected_before_persistence() {
    for config in [
        vec![("VEILWAY_ADMIN_AUTH_MODE", "bootstrap")],
        vec![
            ("VEILWAY_ADMIN_AUTH_MODE", "bootstrap"),
            ("VEILWAY_ADMIN_TOKEN", STRONG_TOKEN),
        ],
    ] {
        let (error, logs) = startup(&config).await;
        assert!(error.contains("VEILWAY_ADMIN_AUTH_MODE"), "{error}");
        assert!(
            error.contains("local") && error.contains("oidc"),
            "error must state that only local and oidc are supported: {error}"
        );
        assert!(!error.contains(STRONG_TOKEN));
        assert!(!logs.contains(STRONG_TOKEN));
    }

    for token in [
        "",
        "short",
        DEV_TOKEN,
        STRONG_TOKEN,
        "fixture-admin-credential-32-bytes-or-more\n",
    ] {
        for mode in [None, Some("local")] {
            let mut env = vec![("VEILWAY_ADMIN_TOKEN", token)];
            if let Some(mode) = mode {
                env.push(("VEILWAY_ADMIN_AUTH_MODE", mode));
            }
            let (error, logs) = startup(&env).await;
            assert!(error.contains("VEILWAY_ADMIN_TOKEN"), "{error}");
            if !token.trim().is_empty() {
                assert!(!error.contains(token.trim()));
                assert!(!logs.contains(token.trim()));
            }
        }
    }
}

#[tokio::test]
async fn unconfigured_admin_auth_defaults_to_local_without_admin_token() {
    let (error, _) = startup(&[]).await;
    assert_eq!(error.trim(), "Error: invalid socket address");

    let (error, _) = startup(&[("VEILWAY_PUBLIC_ORIGIN", "http://127.0.0.1:8080")]).await;
    assert!(error.contains("Local accounts require"), "{error}");

    let directory = tempfile::tempdir().unwrap();
    let database = directory.path().join("local-default.db");
    let reservation = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let address = reservation.local_addr().unwrap();
    drop(reservation);
    let mut child = tokio::process::Command::new(env!("CARGO_BIN_EXE_veilway-server"))
        .env_clear()
        .envs(agent_startup::env())
        .env("VEILWAY_AGENT_AUDIENCE", "https://gateway.test")
        .env("VEILWAY_LISTEN_ADDR", address.to_string())
        .env(
            "VEILWAY_DATABASE_URL",
            format!("sqlite://{}", database.display()),
        )
        .env("RUST_LOG", "off")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .kill_on_drop(true)
        .spawn()
        .unwrap();
    let response = tokio::time::timeout(Duration::from_secs(10), async {
        let mut stream = loop {
            assert!(
                child.try_wait().unwrap().is_none(),
                "server must start in default local mode without VEILWAY_ADMIN_TOKEN"
            );
            if let Ok(stream) = tokio::net::TcpStream::connect(address).await {
                break stream;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        };
        stream
            .write_all(
                format!(
                    "GET /api/v1/auth/config HTTP/1.1\r\nHost: {address}\r\nConnection: close\r\n\r\n"
                )
                .as_bytes(),
            )
            .await
            .unwrap();
        let mut raw = String::new();
        stream.read_to_string(&mut raw).await.unwrap();
        raw
    })
    .await
    .expect("default local auth config endpoint must respond");
    child.kill().await.unwrap();
    child.wait().await.unwrap();
    assert!(response.starts_with("HTTP/1.1 200"), "{response}");
    assert!(response.contains("\"mode\":\"local\""), "{response}");
}

#[tokio::test]
async fn development_auth_requires_explicit_opt_in_and_loopback_listening() {
    for setting in ["tru", "", "2", "enabled"] {
        let (error, _) = startup(&[("VEILWAY_DEV_MODE", setting)]).await;
        assert!(error.contains("VEILWAY_DEV_MODE"), "{error}");
    }
    for address in ["0.0.0.0:8080", "[::]:8080", "192.168.1.2:8080"] {
        let (error, _) = startup(&[
            ("VEILWAY_DEV_MODE", "true"),
            ("VEILWAY_LISTEN_ADDR", address),
        ])
        .await;
        assert!(error.contains("loopback"), "{error}");
    }
    for address in ["127.0.0.1:0", "[::1]:0"] {
        let (error, logs) = startup(&[
            ("VEILWAY_DEV_MODE", "true"),
            ("VEILWAY_LISTEN_ADDR", address),
            // A later, deterministic error proves auth accepted dev mode.
            ("VEILWAY_VAULT_TOKEN", "incomplete-fixture"),
        ])
        .await;
        assert!(error.to_ascii_lowercase().contains("vault"), "{error}");
        assert!(!error.contains("incomplete-fixture"));
        assert!(!logs.contains(DEV_TOKEN));
    }
}
