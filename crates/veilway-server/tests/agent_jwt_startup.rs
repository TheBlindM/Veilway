//! Agent signer configuration is mandatory before opening persistence.
#[path = "support/agent_startup.rs"]
mod agent_startup;
use std::{path::Path, process::Stdio, time::Duration};

async fn startup(extra: &[(&str, &str)], remove: &[&str]) -> (String, bool) {
    let directory = tempfile::tempdir().unwrap();
    let database = directory.path().join("gateway.db");
    let mut command = tokio::process::Command::new(env!("CARGO_BIN_EXE_veilway-server"));
    command
        .env_clear()
        .envs(agent_startup::env())
        .env(
            "VEILWAY_ADMIN_TOKEN",
            "fixture-admin-credential-32-bytes-or-more",
        )
        .env("VEILWAY_AGENT_AUDIENCE", "https://gateway.test")
        .env(
            "VEILWAY_DATABASE_URL",
            format!("sqlite://{}", database.display()),
        )
        .env("VEILWAY_LISTEN_ADDR", "invalid-listen-address")
        .envs(extra.iter().copied())
        .stdin(Stdio::null())
        .kill_on_drop(true);
    for name in remove {
        command.env_remove(name);
    }
    let output = tokio::time::timeout(Duration::from_secs(5), command.output())
        .await
        .expect("invalid Agent configuration must fail promptly")
        .unwrap();
    assert!(!output.status.success());
    let error = String::from_utf8(output.stderr).unwrap();
    let text = format!("{error}{}", String::from_utf8(output.stdout).unwrap());
    assert!(!text.contains("configuration-secret-canary"));
    assert!(!text.contains("BEGIN PRIVATE KEY"));
    (error, database.exists())
}

#[tokio::test]
async fn agent_jwt_configuration_is_required_before_opening_the_database() {
    for name in [
        "VEILWAY_AGENT_ISSUER",
        "VEILWAY_AGENT_PUBLIC_BASE_URL",
        "VEILWAY_AGENT_KEYRING_PATH",
    ] {
        let (error, exists) = startup(&[], &[name]).await;
        assert!(error.contains(name), "{error}");
        assert!(!exists);
    }
    let (error, _) = startup(&[], &[]).await;
    assert_eq!(error.trim(), "Error: invalid socket address");
}

#[tokio::test]
async fn agent_issuer_and_external_origin_reject_ambiguous_or_insecure_urls() {
    for name in ["VEILWAY_AGENT_ISSUER", "VEILWAY_AGENT_PUBLIC_BASE_URL"] {
        for value in [
            "",
            "gateway.test",
            "https:///gateway.test",
            "https://user:configuration-secret-canary@gateway.test",
            "https://@gateway.test",
            "https://gateway.test?configuration-secret-canary",
            "https://gateway.test#fragment",
            "https:\\gateway.test",
            "https://gateway.test\n",
            "http://gateway.test",
            "http://127.0.0.1:8080",
        ] {
            let (error, exists) = startup(&[(name, value)], &[]).await;
            assert!(error.contains(name), "{name}: {error}");
            assert!(!exists);
        }
    }
    for value in [
        "https://gateway.test/path",
        "https://gateway.test/path/..",
        "https://gateway.test/%2e",
        "https://gateway.test//",
    ] {
        let (error, exists) = startup(&[("VEILWAY_AGENT_PUBLIC_BASE_URL", value)], &[]).await;
        assert!(error.contains("VEILWAY_AGENT_PUBLIC_BASE_URL"), "{error}");
        assert!(!exists);
    }
}

#[tokio::test]
async fn agent_http_urls_require_explicit_development_and_literal_loopback_listener() {
    for name in ["VEILWAY_AGENT_ISSUER", "VEILWAY_AGENT_PUBLIC_BASE_URL"] {
        for value in [
            "http://localhost:8080",
            "http://gateway.test",
            "http://127.1:8080",
            "http://2130706433:8080",
            "http://0.0.0.0:8080",
        ] {
            let (error, exists) = startup(
                &[
                    (name, value),
                    ("VEILWAY_DEV_MODE", "true"),
                    ("VEILWAY_LISTEN_ADDR", "127.0.0.1:0"),
                ],
                &[],
            )
            .await;
            assert!(error.contains(name), "{error}");
            assert!(!exists);
        }
        for value in ["http://127.0.0.1:8080", "http://[::1]:8080"] {
            let (error, _) = startup(
                &[
                    (name, value),
                    ("VEILWAY_DEV_MODE", "true"),
                    ("VEILWAY_LISTEN_ADDR", "127.0.0.1:0"),
                    ("VEILWAY_INFISICAL_CLIENT_ID", "incomplete-fixture"),
                ],
                &[],
            )
            .await;
            assert!(error.to_ascii_lowercase().contains("infisical"), "{error}");
        }
    }
}

fn ring(private: &Path, public: &Path) -> serde_json::Value {
    serde_json::json!({"active_kid":"fixture-agent-key", "signing_private_key_file": private,
        "verification_keys": [{"kid":"fixture-agent-key", "public_key_pem_file":public}]})
}

#[tokio::test]
async fn signer_keyring_rejects_malformed_ambiguous_or_mismatched_keys_before_persistence() {
    let directory = tempfile::tempdir().unwrap();
    let fixtures = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../fixtures/agent-identity");
    let private = directory.path().join("private.pem");
    std::fs::copy(fixtures.join("rsa-private.pem"), &private).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&private, std::fs::Permissions::from_mode(0o600)).unwrap();
    }
    let path = directory.path().join("configuration-secret-canary.json");
    let mut absent = ring(&private, &fixtures.join("rsa-public.pem"));
    absent["active_kid"] = "not-registered".into();
    let mut unknown = ring(&private, &fixtures.join("rsa-public.pem"));
    unknown["unexpected"] = true.into();
    let mut duplicate_kid = ring(&private, &fixtures.join("rsa-public.pem"));
    duplicate_kid["verification_keys"].as_array_mut().unwrap().push(serde_json::json!({"kid":"fixture-agent-key", "public_key_pem_file":fixtures.join("rsa-next-public.pem")}));
    for raw in [
        "not-json".to_owned(),
        "x".repeat(65_537),
        "{\"active_kid\":\"a\",\"active_kid\":\"b\"}".to_owned(),
        absent.to_string(),
        unknown.to_string(),
        duplicate_kid.to_string(),
        ring(&private, &fixtures.join("rsa-next-public.pem")).to_string(),
        ring(
            Path::new("relative-private.pem"),
            &fixtures.join("rsa-public.pem"),
        )
        .to_string(),
        ring(
            &directory.path().join("missing.pem"),
            &fixtures.join("rsa-public.pem"),
        )
        .to_string(),
        ring(directory.path(), &fixtures.join("rsa-public.pem")).to_string(),
    ] {
        std::fs::write(&path, raw).unwrap();
        let (error, exists) = startup(
            &[("VEILWAY_AGENT_KEYRING_PATH", path.to_str().unwrap())],
            &[],
        )
        .await;
        assert!(error.contains("VEILWAY_AGENT_KEYRING_PATH"), "{error}");
        assert!(!exists);
    }
    std::fs::write(
        &path,
        ring(&private, &fixtures.join("rsa-public.pem")).to_string(),
    )
    .unwrap();
    let (error, _) = startup(
        &[("VEILWAY_AGENT_KEYRING_PATH", path.to_str().unwrap())],
        &[],
    )
    .await;
    assert_eq!(error.trim(), "Error: invalid socket address");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&private, std::fs::Permissions::from_mode(0o644)).unwrap();
        let (error, exists) = startup(
            &[("VEILWAY_AGENT_KEYRING_PATH", path.to_str().unwrap())],
            &[],
        )
        .await;
        assert!(error.contains("VEILWAY_AGENT_KEYRING_PATH"), "{error}");
        assert!(!exists);
    }
}

#[tokio::test]
async fn agent_dpop_capacities_are_positive_ordered_integers() {
    for name in [
        "VEILWAY_AGENT_DPOP_MAX_PROOFS",
        "VEILWAY_AGENT_DPOP_MAX_WORKSPACE_PROOFS",
        "VEILWAY_AGENT_DPOP_MAX_JKT_PROOFS",
        "VEILWAY_AGENT_DPOP_MAX_NONCES",
        "VEILWAY_AGENT_DPOP_MAX_WORKSPACE_NONCES",
        "VEILWAY_AGENT_DPOP_MAX_JKT_NONCES",
    ] {
        for value in ["", "0", "-1", "+1", " 30", "1.5", "4294967296"] {
            let (error, exists) = startup(&[(name, value)], &[]).await;
            assert!(error.contains("DPoP") || error.contains(name), "{error}");
            assert!(!exists);
        }
    }
    for (name, value) in [
        ("VEILWAY_AGENT_DPOP_MAX_PROOFS", "1"),
        ("VEILWAY_AGENT_DPOP_MAX_JKT_NONCES", "2001"),
    ] {
        let (error, exists) = startup(&[(name, value)], &[]).await;
        assert!(error.contains("jkt <= workspace <= global"), "{error}");
        assert!(!exists);
    }
}
