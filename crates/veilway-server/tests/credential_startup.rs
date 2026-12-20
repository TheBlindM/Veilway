//! Master-key and Vault / OpenBao secret backend configuration is tested
//! through the real server configuration entry point.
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
async fn partial_vault_configuration_fails_closed_without_exposing_secrets() {
    for partial in [
        vec![("VEILWAY_VAULT_ADDR", "https://vault.invalid")],
        vec![("VEILWAY_VAULT_TOKEN", "vault-secret-canary")],
        vec![("VEILWAY_VAULT_ROLE_ID", "fixture-role")],
        vec![("VEILWAY_VAULT_SECRET_ID", "vault-secret-canary")],
        vec![("VEILWAY_VAULT_AUTH_MOUNT", "approle")],
        vec![("VEILWAY_VAULT_NAMESPACE", "team-a")],
        vec![
            ("VEILWAY_VAULT_ADDR", "https://vault.invalid"),
            ("VEILWAY_VAULT_ROLE_ID", "fixture-role"),
        ],
        vec![
            ("VEILWAY_VAULT_ADDR", "https://vault.invalid"),
            ("VEILWAY_VAULT_SECRET_ID", "vault-secret-canary"),
        ],
        vec![
            ("VEILWAY_VAULT_ADDR", "https://vault.invalid"),
            ("VEILWAY_VAULT_TOKEN", "vault-secret-canary"),
            ("VEILWAY_VAULT_ROLE_ID", "fixture-role"),
            ("VEILWAY_VAULT_SECRET_ID", "vault-secret-canary"),
        ],
    ] {
        let error = startup_error(&partial).await;
        assert!(
            error.to_ascii_lowercase().contains("vault"),
            "unexpected startup error for {partial:?}: {error}"
        );
        assert!(!error.contains("vault-secret-canary"));
    }
}

#[tokio::test]
async fn complete_vault_token_and_approle_configurations_are_valid_without_eager_network_calls() {
    let token_config = [
        ("VEILWAY_VAULT_ADDR", "https://vault.invalid"),
        ("VEILWAY_VAULT_TOKEN", "vault-token-canary"),
        ("VEILWAY_VAULT_NAMESPACE", "ops"),
    ];
    assert_eq!(
        startup_error(&token_config).await.trim(),
        "Error: invalid socket address"
    );

    let approle_config = [
        ("VEILWAY_VAULT_ADDR", "https://vault.invalid"),
        ("VEILWAY_VAULT_ROLE_ID", "fixture-role"),
        ("VEILWAY_VAULT_SECRET_ID", "vault-secret-canary"),
        ("VEILWAY_VAULT_AUTH_MOUNT", "approle"),
    ];
    assert_eq!(
        startup_error(&approle_config).await.trim(),
        "Error: invalid socket address"
    );
}

#[tokio::test]
async fn insecure_vault_http_endpoint_requires_explicit_valid_opt_in() {
    let insecure_without_opt_in = [
        ("VEILWAY_VAULT_ADDR", "http://vault.invalid"),
        ("VEILWAY_VAULT_TOKEN", "vault-token-canary"),
    ];
    let error = startup_error(&insecure_without_opt_in).await;
    assert!(error.contains("HTTPS"), "unexpected startup error: {error}");
    assert!(!error.contains("vault-token-canary"));

    let invalid_opt_in = [
        ("VEILWAY_VAULT_ADDR", "http://vault.invalid"),
        ("VEILWAY_VAULT_TOKEN", "vault-token-canary"),
        ("VEILWAY_VAULT_ALLOW_INSECURE_HTTP", "tru"),
    ];
    let error = startup_error(&invalid_opt_in).await;
    assert!(error.contains("VEILWAY_VAULT_ALLOW_INSECURE_HTTP"));
    assert!(!error.contains("vault-token-canary"));

    let valid_opt_in = [
        ("VEILWAY_VAULT_ADDR", "http://vault.invalid"),
        ("VEILWAY_VAULT_TOKEN", "vault-token-canary"),
        ("VEILWAY_VAULT_ALLOW_INSECURE_HTTP", "true"),
    ];
    assert_eq!(
        startup_error(&valid_opt_in).await.trim(),
        "Error: invalid socket address"
    );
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

#[tokio::test]
async fn retired_secret_provider_variables_fail_startup_without_exposing_values() {
    for (name, secret) in [
        ("VEILWAY_SECRET__LEGACY_DB", "legacy-env-secret-canary"),
        ("VEILWAY_SECRET_CACHE_TTL_SECONDS", "60"),
        ("VEILWAY_INFISICAL_CLIENT_SECRET", "infisical-secret-canary"),
        ("VEILWAY_VAULT_MOUNT", "secret"),
        ("VEILWAY_VAULT_PATH_PREFIX", "veilway/prod"),
    ] {
        let error = startup_error(&[(name, secret)]).await;
        assert!(
            error.contains(name) && error.contains("no longer supported"),
            "unexpected startup error for {name}: {error}"
        );
        if secret.contains("canary") {
            assert!(!error.contains(secret));
        }
    }
}
