//! Fixed Agent audience and issuance limits are validated before persistence.
#[path = "../../veilway-transport/tests/support/agent_identity.rs"]
mod agent_identity;
#[path = "support/agent_startup.rs"]
mod agent_startup;
use serde_json::{Value, json};
use std::{net::SocketAddr, process::Stdio, time::Duration};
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
            ("VEILWAY_VAULT_TOKEN", "incomplete-fixture"),
        ])
        .await;
        assert!(error.to_ascii_lowercase().contains("vault"), "{error}");
        assert!(!error.contains("incomplete-fixture"));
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

async fn raw_http(
    address: SocketAddr,
    method: &str,
    path: &str,
    headers: &[(&str, &str)],
    body: &[u8],
) -> (u16, Vec<(String, String)>, String) {
    let mut conn = tokio::net::TcpStream::connect(address).await.unwrap();
    let mut req = format!(
        "{method} {path} HTTP/1.1\r\nHost: another-audience.test\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n",
        body.len()
    );
    for (k, v) in headers {
        req.push_str(&format!("{k}: {v}\r\n"));
    }
    req.push_str("\r\n");
    conn.write_all(req.as_bytes()).await.unwrap();
    if !body.is_empty() {
        conn.write_all(body).await.unwrap();
    }
    let mut resp = String::new();
    conn.read_to_string(&mut resp).await.unwrap();
    let (head, resp_body) = resp.split_once("\r\n\r\n").expect("HTTP response split");
    let mut lines = head.lines();
    let status_line = lines.next().unwrap();
    let status: u16 = status_line
        .split_whitespace()
        .nth(1)
        .unwrap()
        .parse()
        .unwrap();
    let parsed_headers = lines
        .filter_map(|line| {
            let (k, v) = line.split_once(':')?;
            Some((k.trim().to_ascii_lowercase(), v.trim().to_owned()))
        })
        .collect();
    (status, parsed_headers, resp_body.to_owned())
}

async fn dpop_post(
    address: SocketAddr,
    path: &str,
    body: &Value,
    credential: Option<&str>,
    extra_headers: &[(&str, &str)],
) -> (u16, Value) {
    let payload = body.to_string();
    let mut nonce: Option<String> = None;
    for _ in 0..2 {
        let proof = agent_identity::proof(
            "POST",
            &format!("https://another-audience.test{path}"),
            credential,
            nonce.as_deref(),
        );
        let auth_header = credential.map(|c| format!("DPoP {c}"));
        let mut headers: Vec<(&str, &str)> = vec![("DPoP", proof.as_str())];
        if let Some(auth) = &auth_header {
            headers.push(("Authorization", auth.as_str()));
        }
        headers.extend_from_slice(extra_headers);
        let (status, resp_headers, resp_body) =
            raw_http(address, "POST", path, &headers, payload.as_bytes()).await;
        nonce = resp_headers
            .iter()
            .find_map(|(k, v)| (k == "dpop-nonce").then(|| v.clone()));
        if nonce.is_none() {
            return (
                status,
                serde_json::from_str(&resp_body).unwrap_or(Value::Null),
            );
        }
    }
    panic!("DPoP request exceeded nonce challenge limit");
}

#[tokio::test]
async fn configured_audience_is_preserved_exactly_and_ttl_defaults_to_thirty_minutes() {
    const CONFIGURED: &str = "https://Gateway.TEST:443/agent/";
    for (ttl, expected_ttl) in [(None, 30u32), (Some("1"), 1u32), (Some("60"), 60u32)] {
        let directory = tempfile::tempdir().unwrap();
        let reservation = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let address = reservation.local_addr().unwrap();
        drop(reservation);
        let mut command = tokio::process::Command::new(env!("CARGO_BIN_EXE_veilway-server"));
        command
            .env_clear()
            .envs(agent_startup::env())
            .env("VEILWAY_PUBLIC_ORIGIN", "https://another-audience.test")
            .env(
                "VEILWAY_AGENT_PUBLIC_BASE_URL",
                "https://another-audience.test",
            )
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
        let token_grant = tokio::time::timeout(Duration::from_secs(10), async {
            loop {
                assert!(
                    child.try_wait().unwrap().is_none(),
                    "server exited before listening"
                );
                if tokio::net::TcpStream::connect(address).await.is_ok() {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
            let setup_body = br#"{"username":"owner","display_name":"Owner","password":"Public-fixture-password-42"}"#;
            let (status, setup_headers, setup_json) = raw_http(
                address,
                "POST",
                "/api/v1/auth/setup",
                &[("Origin", "https://another-audience.test")],
                setup_body,
            )
            .await;
            assert_eq!(status, 201, "{setup_json}");
            let setup_val: Value = serde_json::from_str(&setup_json).unwrap();
            let user_id = setup_val["user"]["id"].as_str().unwrap().to_owned();
            let cookie = setup_headers
                .iter()
                .find_map(|(name, value)| {
                    (name == "set-cookie")
                        .then(|| value.split(';').next().unwrap().to_string())
                })
                .expect("setup must set local admin session cookie");
            let (_, _, sess_json) = raw_http(
                address,
                "GET",
                "/api/v1/auth/session",
                &[("Cookie", &cookie)],
                b"",
            )
            .await;
            let sess_val: Value = serde_json::from_str(&sess_json).unwrap();
            let csrf = sess_val["csrf_token"].as_str().unwrap().to_owned();

            // Retired /api/v1/session-policy route is unmounted.
            let (retired_status, _, _) = raw_http(
                address,
                "GET",
                "/api/v1/session-policy",
                &[("Cookie", &cookie)],
                b"",
            )
            .await;
            assert_eq!(retired_status, 404);

            // Enroll a device installation and verify token issuance preserves CONFIGURED audience and bounded TTL.
            let (status, enroll_req) = dpop_post(
                address,
                "/api/v1/device-enrollments",
                &json!({
                    "user_id": user_id,
                    "device_name": "Startup Policy Device",
                    "client_name": "codex",
                    "registration_id": uuid::Uuid::new_v4().to_string(),
                    "public_key_jwk": agent_identity::public_jwk()
                }),
                None,
                &[],
            )
            .await;
            assert_eq!(status, 201, "{enroll_req}");

            let admin_headers = [
                ("Cookie", cookie.as_str()),
                ("Origin", "https://another-audience.test"),
                ("X-CSRF-Token", csrf.as_str()),
            ];
            let (status, _, lookup_body) = raw_http(
                address,
                "POST",
                "/api/v1/device-enrollments/lookup",
                &admin_headers,
                json!({"user_code": enroll_req["user_code"]})
                    .to_string()
                    .as_bytes(),
            )
            .await;
            assert_eq!(status, 200, "{lookup_body}");
            let preview: Value = serde_json::from_str(&lookup_body).unwrap();

            let (status, _, approve_body) = raw_http(
                address,
                "POST",
                &format!(
                    "/api/v1/device-enrollments/{}/approve",
                    enroll_req["enrollment_id"].as_str().unwrap()
                ),
                &admin_headers,
                json!({"expected_version": preview["version"]})
                    .to_string()
                    .as_bytes(),
            )
            .await;
            assert_eq!(status, 200, "{approve_body}");

            let (status, enrolled) = dpop_post(
                address,
                "/api/v1/device-enrollments/token",
                &json!({"enrollment_id": enroll_req["enrollment_id"]}),
                enroll_req["device_code"].as_str(),
                &[],
            )
            .await;
            assert_eq!(status, 200, "{enrolled}");

            // Host and Forwarded are untrusted transport metadata, not the fixed resource identifier configured above.
            let (status, issued) = dpop_post(
                address,
                "/api/v1/auth/token",
                &json!({
                    "installation_id": enrolled["installation"]["id"],
                    "user_id": user_id,
                    "client_type": "codex"
                }),
                None,
                &[("Forwarded", "host=forwarded-audience.test;proto=http")],
            )
            .await;
            assert_eq!(status, 201, "{issued}");
            issued
        })
        .await
        .expect("device token issuance must succeed promptly");
        child.kill().await.unwrap();
        child.wait().await.unwrap();
        assert_eq!(token_grant["audience"], CONFIGURED);
        assert_eq!(
            token_grant["expires_in"],
            i64::from(5.min(expected_ttl)) * 60
        );
        assert_eq!(token_grant["scopes"], json!(["mcp:access"]));
    }
}
