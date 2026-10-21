//! Provider selection is tested through the real server configuration entry point.
#[path = "support/agent_startup.rs"]
mod agent_startup;
use std::{process::Stdio, time::Duration};

async fn startup_error(config: &[(&str, &str)]) -> String {
    startup_error_with_master_key(config, true).await
}

async fn startup_error_with_master_key(
    config: &[(&str, &str)],
    include_master_key: bool,
) -> String {
    let output = tokio::time::timeout(
        Duration::from_secs(5),
        tokio::process::Command::new(env!("CARGO_BIN_EXE_veilway-server"))
            .env_clear()
            .envs(
                agent_startup::env()
                    .into_iter()
                    .filter(|(name, _)| include_master_key || *name != "VEILWAY_MASTER_KEY"),
            )
            .env("VEILWAY_AGENT_AUDIENCE", "https://gateway.test")
            .env(
                "VEILWAY_ADMIN_TOKEN",
                "fixture-admin-credential-32-bytes-or-more",
            )
            .env("VEILWAY_DATABASE_URL", "sqlite::memory:")
            .env("VEILWAY_LISTEN_ADDR", "invalid-listen-address")
            .envs(config.iter().copied())
            .stdin(Stdio::null())
            .kill_on_drop(true)
            .output(),
    )
    .await
    .expect("server startup must be bounded")
    .unwrap();
    assert!(!output.status.success());
    String::from_utf8(output.stderr).unwrap()
}

#[tokio::test]
async fn partial_infisical_configuration_cannot_fall_back_to_environment_secrets() {
    for field in [
        "ADDR",
        "CLIENT_ID",
        "CLIENT_SECRET",
        "PROJECT_ID",
        "ENVIRONMENT",
        "SECRET_PATH",
        "ALLOW_INSECURE_HTTP",
    ] {
        let name = format!("VEILWAY_INFISICAL_{field}");
        let error = startup_error(&[(&name, "bootstrap-secret-canary")]).await;
        assert!(
            error.to_ascii_lowercase().contains("infisical"),
            "unexpected startup error: {error}"
        );
        assert!(!error.contains("bootstrap-secret-canary"));
    }
}

fn infisical_configuration() -> Vec<(&'static str, &'static str)> {
    vec![
        ("VEILWAY_INFISICAL_ADDR", "https://infisical.invalid"),
        ("VEILWAY_INFISICAL_CLIENT_ID", "fixture-machine"),
        ("VEILWAY_INFISICAL_CLIENT_SECRET", "bootstrap-secret-canary"),
        ("VEILWAY_INFISICAL_PROJECT_ID", "fixture-project"),
        ("VEILWAY_INFISICAL_ENVIRONMENT", "production"),
    ]
}

#[tokio::test]
async fn vault_and_infisical_configuration_is_mutually_exclusive() {
    let mut config = infisical_configuration();
    config.extend([
        ("VEILWAY_VAULT_ADDR", "https://vault.invalid"),
        ("VEILWAY_VAULT_TOKEN", "vault-token-canary"),
    ]);
    let error = startup_error(&config).await;
    assert!(
        error.contains("mutually exclusive"),
        "unexpected startup error: {error}"
    );
    assert!(!error.contains("bootstrap-secret-canary"));
    assert!(!error.contains("vault-token-canary"));
}

#[tokio::test]
async fn complete_infisical_configuration_is_valid_without_eager_network_calls() {
    let error = startup_error(&infisical_configuration()).await;
    assert_eq!(error.trim(), "Error: invalid socket address");
}

#[tokio::test]
async fn invalid_infisical_http_opt_in_is_rejected() {
    let mut config = infisical_configuration();
    config.push(("VEILWAY_INFISICAL_ALLOW_INSECURE_HTTP", "tru"));
    let error = startup_error(&config).await;
    assert!(error.contains("VEILWAY_INFISICAL_ALLOW_INSECURE_HTTP"));
}

#[tokio::test]
async fn invalid_workspace_master_key_fails_startup_without_exposing_configuration() {
    for value in [
        "master-key-secret-canary",
        "",
        "a界界界界界界界界界界界界界界界界界界界界界",
    ] {
        let error = startup_error(&[("VEILWAY_MASTER_KEY", value)]).await;
        assert!(
            error.contains("master key"),
            "unexpected startup error: {error}"
        );
        if !value.is_empty() {
            assert!(!error.contains(value));
        }
    }
}

#[tokio::test]
async fn production_requires_an_explicit_workspace_master_key() {
    let error = startup_error_with_master_key(&[], false).await;
    assert!(error.contains("VEILWAY_MASTER_KEY is required outside development mode"));
}
