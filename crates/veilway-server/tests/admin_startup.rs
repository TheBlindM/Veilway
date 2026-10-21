//! Production must never silently boot with a public development credential.
#[path = "support/agent_startup.rs"]
mod agent_startup;
use std::process::Stdio;
use std::time::Duration;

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
    if error.contains("VEILWAY_ADMIN_TOKEN") || error.contains("VEILWAY_DEV_MODE") {
        assert!(
            !database.exists(),
            "auth validation must precede persistence"
        );
    }
    (error, String::from_utf8(output.stdout).unwrap())
}

#[tokio::test]
async fn production_requires_an_explicit_strong_admin_credential() {
    let (error, _) = startup(&[]).await;
    assert!(error.contains("VEILWAY_ADMIN_TOKEN"), "{error}");
    for token in ["", "short", "                                ", DEV_TOKEN] {
        let (error, logs) = startup(&[("VEILWAY_ADMIN_TOKEN", token)]).await;
        assert!(error.contains("VEILWAY_ADMIN_TOKEN"), "{error}");
        if !token.trim().is_empty() {
            assert!(!error.contains(token));
            assert!(!logs.contains(token));
        }
    }
    let (error, logs) = startup(&[("VEILWAY_ADMIN_TOKEN", STRONG_TOKEN)]).await;
    assert_eq!(error.trim(), "Error: invalid socket address");
    assert!(!logs.contains(STRONG_TOKEN));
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
            ("VEILWAY_INFISICAL_CLIENT_ID", "incomplete-fixture"),
        ])
        .await;
        assert!(error.to_ascii_lowercase().contains("infisical"), "{error}");
        assert!(!logs.contains(DEV_TOKEN));
    }
}

#[tokio::test]
async fn admin_tokens_cannot_contain_whitespace_or_header_control_bytes() {
    for token in [
        format!("{STRONG_TOKEN} "),
        format!("{STRONG_TOKEN}\n"),
        format!("{STRONG_TOKEN}\t"),
        format!("{STRONG_TOKEN}非ASCII"),
        "x".repeat(4097),
    ] {
        let (error, logs) = startup(&[("VEILWAY_ADMIN_TOKEN", &token)]).await;
        assert!(error.contains("VEILWAY_ADMIN_TOKEN"), "{error}");
        assert!(!error.contains(&token));
        assert!(!logs.contains(&token));
    }
}
