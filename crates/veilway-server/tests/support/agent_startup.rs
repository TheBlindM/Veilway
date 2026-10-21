//! Public, non-production keys for exercising the process startup boundary.
use std::{path::PathBuf, sync::OnceLock};

pub fn env() -> Vec<(&'static str, String)> {
    static DIRECTORY: OnceLock<tempfile::TempDir> = OnceLock::new();
    let directory = DIRECTORY.get_or_init(|| {
        let directory = tempfile::tempdir().unwrap();
        let fixtures = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../fixtures/agent-identity");
        let private = directory.path().join("private.pem");
        std::fs::copy(fixtures.join("rsa-private.pem"), &private).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&private, std::fs::Permissions::from_mode(0o600)).unwrap();
        }
        std::fs::write(directory.path().join("keyring.json"), serde_json::to_vec(&serde_json::json!({
            "active_kid": "fixture-agent-key",
            "signing_private_key_file": private,
            "verification_keys": [{"kid": "fixture-agent-key", "public_key_pem_file": fixtures.join("rsa-public.pem")}]
        })).unwrap()).unwrap();
        directory
    });
    vec![
        ("VEILWAY_ADMIN_AUTH_MODE", "bootstrap".into()),
        ("VEILWAY_MASTER_KEY", "2a".repeat(32)),
        ("VEILWAY_AGENT_ISSUER", "https://issuer.gateway.test".into()),
        (
            "VEILWAY_AGENT_PUBLIC_BASE_URL",
            "https://gateway.test".into(),
        ),
        (
            "VEILWAY_AGENT_KEYRING_PATH",
            directory.path().join("keyring.json").display().to_string(),
        ),
    ]
}
