//! Exercise operator configuration through the real server entry point.
#[path = "support/agent_startup.rs"]
mod agent_startup;
use std::process::Stdio;
use std::time::Duration;

async fn rejected_configuration(mode: &str, rootless: &str) -> String {
    let output = tokio::time::timeout(
        Duration::from_secs(5),
        tokio::process::Command::new(env!("CARGO_BIN_EXE_veilway-server"))
            .env_clear()
            .envs(agent_startup::env())
            .env("VEILWAY_AGENT_AUDIENCE", "https://gateway.test")
            .env(
                "VEILWAY_ADMIN_TOKEN",
                "fixture-admin-credential-32-bytes-or-more",
            )
            .env("VEILWAY_DATABASE_URL", "sqlite::memory:")
            .env("VEILWAY_LISTEN_ADDR", "invalid-listen-address")
            .env("VEILWAY_PLUGIN_SANDBOX_MODE", mode)
            .env("VEILWAY_PLUGIN_SANDBOX_REQUIRE_ROOTLESS", rootless)
            .stdin(Stdio::null())
            .kill_on_drop(true)
            .output(),
    )
    .await
    .expect("server must reject invalid configuration promptly")
    .unwrap();
    assert!(!output.status.success());
    String::from_utf8(output.stderr).unwrap()
}

#[tokio::test]
async fn rootless_requirement_cannot_be_ignored_in_local_mode() {
    for value in ["true", "1", "YES", " TRUE "] {
        let error = rejected_configuration("local", value).await;
        assert!(
            error.contains("VEILWAY_PLUGIN_SANDBOX_REQUIRE_ROOTLESS requires container mode"),
            "unexpected startup error: {error}"
        );
    }
}

#[tokio::test]
async fn invalid_rootless_setting_does_not_silently_disable_the_requirement() {
    for value in ["tru", "", "2", "-1"] {
        let error = rejected_configuration("container", value).await;
        assert!(
            error.contains("VEILWAY_PLUGIN_SANDBOX_REQUIRE_ROOTLESS"),
            "unexpected startup error: {error}"
        );
    }
}

#[cfg(unix)]
#[tokio::test]
async fn server_checks_the_daemon_before_container_recovery() {
    use std::os::unix::fs::PermissionsExt;
    let directory = tempfile::tempdir().unwrap();
    let launcher = directory.path().join("runtime");
    std::fs::write(
        &launcher,
        "#!/bin/sh\ncase \"$1\" in\ninfo) printf '%s\\n' '{\"SecurityOptions\":[\"name=seccomp,profile=builtin\"]}';;\n*) exit 42;;\nesac\n",
    )
    .unwrap();
    std::fs::set_permissions(&launcher, std::fs::Permissions::from_mode(0o700)).unwrap();
    let output = tokio::time::timeout(
        Duration::from_secs(8),
        tokio::process::Command::new(env!("CARGO_BIN_EXE_veilway-server"))
            .env_clear()
            .envs(agent_startup::env())
            .env("VEILWAY_AGENT_AUDIENCE", "https://gateway.test")
            .env(
                "VEILWAY_ADMIN_TOKEN",
                "fixture-admin-credential-32-bytes-or-more",
            )
            .env("VEILWAY_DATABASE_URL", "sqlite::memory:")
            .env("VEILWAY_PLUGIN_SANDBOX_MODE", "container")
            .env("VEILWAY_PLUGIN_SANDBOX_REQUIRE_ROOTLESS", "true")
            .env("VEILWAY_PLUGIN_SANDBOX_RUNTIME", launcher)
            .env(
                "VEILWAY_PLUGIN_SANDBOX_IMAGE",
                format!("example.com/base@sha256:{}", "a".repeat(64)),
            )
            .env(
                "VEILWAY_PLUGIN_SANDBOX_STATE_DIR",
                directory.path().join("owner"),
            )
            .stdin(Stdio::null())
            .kill_on_drop(true)
            .output(),
    )
    .await
    .expect("server rootless check must be bounded")
    .unwrap();
    assert!(!output.status.success());
    let error = String::from_utf8(output.stderr).unwrap();
    assert!(
        error.contains("rootless"),
        "unexpected startup error: {error}"
    );
    assert!(
        !directory.path().join("owner").exists(),
        "preflight must precede recovery state creation"
    );
}
