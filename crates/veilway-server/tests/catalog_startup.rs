use std::{process::Stdio, time::Duration};
#[path = "support/agent_startup.rs"]
mod agent_startup;

async fn startup_error(config: &[(&str, &str)]) -> String {
    let output = tokio::time::timeout(
        Duration::from_secs(5),
        tokio::process::Command::new(env!("CARGO_BIN_EXE_veilway-server"))
            .env_clear()
            .envs(agent_startup::env())
            .env("VEILWAY_AGENT_AUDIENCE", "https://gateway.test")
            .env(
                "VEILWAY_ADMIN_TOKEN",
                "catalog-test-admin-01234567890123456789",
            )
            .env("VEILWAY_DATABASE_URL", "sqlite::memory:")
            .env("VEILWAY_LISTEN_ADDR", "invalid-listen-address")
            .envs(config.iter().copied())
            .stdin(Stdio::null())
            .kill_on_drop(true)
            .output(),
    )
    .await
    .unwrap()
    .unwrap();
    assert!(!output.status.success());
    String::from_utf8(output.stderr).unwrap()
}

#[tokio::test]
async fn partial_oci_catalog_configuration_fails_before_startup() {
    for field in ["URL", "REPOSITORY", "REFERENCE", "BEARER_TOKEN"] {
        let name = format!("VEILWAY_PLUGIN_CATALOG_OCI_{field}");
        let error = startup_error(&[(&name, "private-config-canary")]).await;
        assert!(error.contains("OCI catalog"), "{error}");
        assert!(!error.contains("private-config-canary"));
    }
}

#[tokio::test]
async fn oci_catalog_requires_separate_catalog_trust_and_exclusive_source_selection() {
    let mut config = vec![
        ("VEILWAY_PLUGIN_CATALOG_OCI_URL", "https://registry.invalid"),
        ("VEILWAY_PLUGIN_CATALOG_OCI_REPOSITORY", "veilway/catalog"),
        ("VEILWAY_PLUGIN_CATALOG_OCI_REFERENCE", "stable"),
        ("VEILWAY_PLUGIN_TRUST_KEYS_JSON", "{}"),
    ];
    let error = startup_error(&config).await;
    assert!(
        error.contains("VEILWAY_PLUGIN_CATALOG_TRUST_KEYS_JSON"),
        "{error}"
    );
    config.push(("VEILWAY_PLUGIN_CATALOG_TRUST_KEYS_JSON", "{}"));
    let error = startup_error(&config).await;
    assert!(error.contains("requires a trusted signer"), "{error}");
    for source in ["VEILWAY_PLUGIN_CATALOG_PATH", "VEILWAY_PLUGIN_CATALOG_URL"] {
        let mut conflicting = config.clone();
        conflicting.push((source, "private-config-canary"));
        let error = startup_error(&conflicting).await;
        assert!(error.contains("mutually exclusive"), "{error}");
        assert!(!error.contains("private-config-canary"));
    }
}
