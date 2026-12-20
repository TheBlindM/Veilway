//! Fixed Agent audience and issuance limits are validated before persistence.
#[path = "support/agent_startup.rs"]
mod agent_startup;
use std::{process::Stdio, time::Duration};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

const AUDIENCE: &str = "https://gateway.test";

async fn startup(extra: &[(&str, &str)]) -> (String, bool) {
    let directory = tempfile::tempdir().unwrap();
    let database = directory.path().join("agent-policy.db");
    let output = tokio::time::timeout(
        Duration::from_secs(5),
        tokio::process::Command::new(env!("CARGO_BIN_EXE_veilway-server"))
            .env_clear()
            .envs(agent_startup::env())
            .env(
                "VEILWAY_DATABASE_URL",
                format!("sqlite://{}", database.display()),
            )
            .env("VEILWAY_LISTEN_ADDR", "invalid-listen-address")
            .envs(extra.iter().copied())
            .stdin(Stdio::null())
            .kill_on_drop(true)
            .output(),
    )
    .await
    .expect("invalid startup must be bounded")
    .unwrap();
    assert!(!output.status.success());
    (String::from_utf8(output.stderr).unwrap(), database.exists())
}

#[tokio::test]
async fn production_requires_a_fixed_agent_audience_before_opening_the_database() {
    let (error, database_exists) = startup(&[]).await;
    assert!(error.contains("VEILWAY_AGENT_AUDIENCE"), "{error}");
    assert!(!database_exists);
    let (error, _) = startup(&[("VEILWAY_AGENT_AUDIENCE", AUDIENCE)]).await;
    assert_eq!(error.trim(), "Error: invalid socket address");
}

#[tokio::test]
async fn malformed_or_insecure_audiences_fail_without_reflecting_their_values() {
    let oversized = format!("https://gateway.test/{}", "x".repeat(2048));
    for audience in [
        "",
        "gateway.test",
        "https:///gateway.test",
        "http://gateway.test",
        "http://127.0.0.1:8080",
        "https://user:audience-secret-canary@gateway.test",
        "https://@gateway.test",
        "https://gateway.test?audience-secret-canary",
        "https://gateway.test#fragment",
        " https://gateway.test",
        "https://gateway.test\n",
        "https:\\gateway.test",
        oversized.as_str(),
    ] {
        let (error, database_exists) = startup(&[("VEILWAY_AGENT_AUDIENCE", audience)]).await;
        assert!(
            error.contains("VEILWAY_AGENT_AUDIENCE"),
            "{audience:?}: {error}"
        );
        assert!(!error.contains("audience-secret-canary"));
        assert!(!database_exists);
    }
}

#[tokio::test]
async fn http_audience_requires_explicit_development_mode_and_literal_loopback_on_both_sides() {
    for audience in [
        "http://localhost:8080",
        "http://gateway.test",
        "http://192.168.1.2:8080",
        "http://0.0.0.0:8080",
        "http://127.1:8080",
        "http://2130706433:8080",
    ] {
        let (error, database_exists) = startup(&[
            ("VEILWAY_AGENT_AUDIENCE", audience),
            ("VEILWAY_DEV_MODE", "true"),
            ("VEILWAY_LISTEN_ADDR", "127.0.0.1:0"),
        ])
        .await;
        assert!(
            error.contains("VEILWAY_AGENT_AUDIENCE"),
            "{audience}: {error}"
        );
        assert!(!database_exists);
    }
    for address in ["0.0.0.0:0", "[::]:0", "localhost:8080"] {
        let (error, database_exists) = startup(&[
            ("VEILWAY_AGENT_AUDIENCE", "http://127.0.0.1:8080"),
            ("VEILWAY_DEV_MODE", "true"),
            ("VEILWAY_LISTEN_ADDR", address),
        ])
        .await;
        assert!(error.contains("loopback"), "{error}");
        assert!(!database_exists);
    }
    for (audience, address) in [
        ("http://127.0.0.1:8080", "127.0.0.1:0"),
        ("http://[::1]:8080/mcp", "[::1]:0"),
    ] {
        let (error, _) = startup(&[
            ("VEILWAY_AGENT_AUDIENCE", audience),
            ("VEILWAY_DEV_MODE", "true"),
            ("VEILWAY_LISTEN_ADDR", address),
            ("VEILWAY_INFISICAL_CLIENT_ID", "incomplete-fixture"),
        ])
        .await;
        assert!(error.to_ascii_lowercase().contains("infisical"), "{error}");
    }
}

#[tokio::test]
async fn agent_session_ttl_configuration_is_a_strict_bounded_integer() {
    for ttl in [
        "",
        "0",
        "61",
        "-1",
        "+1",
        " 30",
        "30 ",
        "1.5",
        "thirty",
        "4294967296",
    ] {
        let (error, database_exists) = startup(&[
            ("VEILWAY_AGENT_AUDIENCE", AUDIENCE),
            ("VEILWAY_AGENT_SESSION_MAX_TTL_MINUTES", ttl),
        ])
        .await;
        assert!(
            error.contains("VEILWAY_AGENT_SESSION_MAX_TTL_MINUTES"),
            "{ttl:?}: {error}"
        );
        assert!(!database_exists);
    }
    for ttl in ["1", "30", "60"] {
        let (error, _) = startup(&[
            ("VEILWAY_AGENT_AUDIENCE", AUDIENCE),
            ("VEILWAY_AGENT_SESSION_MAX_TTL_MINUTES", ttl),
        ])
        .await;
        assert_eq!(error.trim(), "Error: invalid socket address");
    }
}

#[tokio::test]
async fn configured_audience_is_preserved_exactly_and_ttl_defaults_to_thirty_minutes() {
    const CONFIGURED: &str = "https://Gateway.TEST:443/agent/";
    for (ttl, expected_ttl) in [(None, 30), (Some("1"), 1), (Some("60"), 60)] {
        let directory = tempfile::tempdir().unwrap();
        let reservation = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let address = reservation.local_addr().unwrap();
        drop(reservation);
        let mut command = tokio::process::Command::new(env!("CARGO_BIN_EXE_veilway-server"));
        command
            .env_clear()
            .envs(agent_startup::env())
            .env("VEILWAY_PUBLIC_ORIGIN", "https://another-audience.test")
            .env("VEILWAY_AGENT_AUDIENCE", CONFIGURED)
            .env("VEILWAY_LISTEN_ADDR", address.to_string())
            .env(
                "VEILWAY_DATABASE_URL",
                format!("sqlite://{}", directory.path().join("policy.db").display()),
            )
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .kill_on_drop(true);
        if let Some(ttl) = ttl {
            command.env("VEILWAY_AGENT_SESSION_MAX_TTL_MINUTES", ttl);
        }
        let mut child = command.spawn().unwrap();
        let response = tokio::time::timeout(Duration::from_secs(10), async {
            let mut setup_conn = loop {
                assert!(child.try_wait().unwrap().is_none(), "server exited before listening");
                if let Ok(connection) = tokio::net::TcpStream::connect(address).await {
                    break connection;
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            };
            let setup_body = br#"{"username":"owner","display_name":"Owner","password":"Public-fixture-password-42"}"#;
            setup_conn
                .write_all(
                    format!(
                        "POST /api/v1/auth/setup HTTP/1.1\r\nHost: another-audience.test\r\nOrigin: https://another-audience.test\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                        setup_body.len()
                    )
                    .as_bytes(),
                )
                .await
                .unwrap();
            setup_conn.write_all(setup_body).await.unwrap();
            let mut setup_response = String::new();
            setup_conn.read_to_string(&mut setup_response).await.unwrap();
            assert!(setup_response.starts_with("HTTP/1.1 201"), "{setup_response}");
            let cookie = setup_response
                .lines()
                .find_map(|line| {
                    let (name, value) = line.split_once(':')?;
                    name.eq_ignore_ascii_case("set-cookie")
                        .then(|| value.trim().split(';').next().unwrap().to_string())
                })
                .expect("setup must set local admin session cookie");

            let mut connection = tokio::net::TcpStream::connect(address).await.unwrap();
            // Host and Forwarded are untrusted transport metadata, not the
            // fixed resource identifier configured above.
            connection
                .write_all(
                    format!(
                        "GET /api/v1/session-policy HTTP/1.1\r\nHost: another-audience.test\r\nForwarded: host=forwarded-audience.test;proto=http\r\nCookie: {cookie}\r\nConnection: close\r\n\r\n"
                    )
                    .as_bytes(),
                )
                .await
                .unwrap();
            let mut response = String::new();
            connection.read_to_string(&mut response).await.unwrap();
            response
        }).await;
        child.kill().await.unwrap();
        child.wait().await.unwrap();
        let response = response.expect("the policy endpoint must be reachable promptly");
        assert!(response.starts_with("HTTP/1.1 200"), "{response}");
        let (_, body) = response.split_once("\r\n\r\n").unwrap();
        let policy: serde_json::Value = serde_json::from_str(body).unwrap();
        assert_eq!(policy["audience"], CONFIGURED);
        assert_eq!(policy["max_session_ttl_minutes"], expected_ttl);
        assert_eq!(
            policy["scopes"],
            serde_json::json!(["mcp:access", "proxy:access"])
        );
    }
}
