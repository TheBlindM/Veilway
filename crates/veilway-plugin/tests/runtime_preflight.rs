#![cfg(unix)]

use std::{os::unix::fs::PermissionsExt, path::PathBuf};
use veilway_domain::{
    AgentId, ErrorCode, Idempotency, Principal, Risk, SessionId, SideEffect, WorkspaceId,
};
use veilway_plugin::{
    ContainerSandboxPolicy, PLUGIN_API_VERSION, PluginAction, PluginHost, PluginInvocationContext,
    PluginManifest, PluginPackageProvenance, PluginPermissions, PluginSandboxPolicy,
    ProcessPluginHost, ProcessPluginSpec, sha256_digest,
};

struct RuntimeFixture {
    directory: tempfile::TempDir,
}

impl RuntimeFixture {
    fn new(script: &str) -> Self {
        let directory = tempfile::tempdir().unwrap();
        let runtime = directory.path().join("runtime");
        std::fs::write(&runtime, format!("#!/bin/sh\n{script}\n")).unwrap();
        std::fs::set_permissions(&runtime, std::fs::Permissions::from_mode(0o700)).unwrap();
        Self { directory }
    }

    fn runtime(&self) -> PathBuf {
        self.directory.path().join("runtime")
    }

    fn policy(&self) -> ContainerSandboxPolicy {
        let mut policy = ContainerSandboxPolicy::new(
            self.runtime(),
            "example.test/base@sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
        );
        policy.require_rootless = true;
        policy
    }
}

#[tokio::test]
async fn rootful_daemon_is_rejected_when_rootless_is_required() {
    let fixture = RuntimeFixture::new(
        "printf '%s' '{\"SecurityOptions\":[\"name=seccomp,profile=builtin\"]}'",
    );
    let error = fixture.policy().verify_runtime().await.unwrap_err();
    assert_eq!(error.code, ErrorCode::CapabilityDenied);
    assert!(error.message.contains("rootless"));
}

#[tokio::test]
async fn docker_rootless_daemon_passes_using_a_sanitized_info_command() {
    let fixture = RuntimeFixture::new(
        r#"[ "$#" = 3 ] && [ "$1" = info ] && [ "$2" = --format ] && [ "$3" = '{{json .}}' ] || exit 10
[ "$PATH" = /usr/local/bin:/usr/bin:/bin ] || exit 11
[ -z "${HOME+x}${DOCKER_HOST+x}${DOCKER_CONTEXT+x}${CONTAINER_HOST+x}" ] || exit 12
printf '%s' '{"SecurityOptions":["name=seccomp,profile=builtin","name=rootless","name=cgroupns"]}'"#,
    );
    fixture.policy().verify_runtime().await.unwrap();
}

#[tokio::test]
async fn podman_rootless_daemon_passes() {
    let fixture = RuntimeFixture::new(r#"printf '%s' '{"host":{"security":{"rootless":true}}}'"#);
    fixture.policy().verify_runtime().await.unwrap();
}

#[tokio::test]
async fn rootless_is_opt_in_and_disabled_checks_do_not_execute_the_cli() {
    let fixture = RuntimeFixture::new("touch \"$0.executed\"; exit 99");
    let policy = ContainerSandboxPolicy::new(fixture.runtime(), "unused-for-preflight");
    assert!(!policy.require_rootless);
    policy.verify_runtime().await.unwrap();
    assert!(!fixture.runtime().with_extension("executed").exists());
}

#[tokio::test]
async fn unknown_malformed_rootful_or_conflicting_reports_are_rejected() {
    for report in [
        "",
        "not JSON secret-canary",
        "null",
        "[]",
        "{}",
        r#"{"SecurityOptions":null}"#,
        r#"{"SecurityOptions":"name=rootless"}"#,
        r#"{"SecurityOptions":[true,"name=rootless"]}"#,
        r#"{"SecurityOptions":["name=rootless-extra","rootless","name=rootless,enabled=false"]}"#,
        r#"{"host":{"security":{"rootless":false}}}"#,
        r#"{"host":{"security":{"rootless":"true"}}}"#,
        r#"{"host":{"security":{"rootless":1}}}"#,
        r#"{"host":{"security":{}}}"#,
        r#"{"SecurityOptions":["name=rootless"],"host":{"security":{"rootless":false}}}"#,
        r#"{"SecurityOptions":[],"host":{"security":{"rootless":true}}}"#,
        r#"{"SecurityOptions":["name=rootless"],"host":null}"#,
        r#"{"SecurityOptions":false,"host":{"security":{"rootless":true}}}"#,
    ] {
        let fixture = RuntimeFixture::new(&format!("printf '%s' '{report}'"));
        let error = fixture.policy().verify_runtime().await.unwrap_err();
        assert_eq!(error.code, ErrorCode::CapabilityDenied, "report: {report}");
        assert!(!format!("{error:?}").contains("secret-canary"));
    }
}

#[tokio::test]
async fn cli_failure_and_spawn_failure_do_not_disclose_operator_secrets() {
    let fixture = RuntimeFixture::new(
        r#"printf '%s' '{"SecurityOptions":["name=rootless"],"secret":"stdout-secret-canary"}'
printf '%s' 'stderr-secret-canary' >&2
exit 1"#,
    );
    let mut policy = fixture.policy();
    let error = policy.verify_runtime().await.unwrap_err();
    assert_eq!(error.code, ErrorCode::CapabilityDenied);
    assert!(!format!("{error:?}").contains("secret-canary"));
    policy.runtime = fixture.directory.path().join("missing-secret-canary");
    let error = policy.verify_runtime().await.unwrap_err();
    assert_eq!(error.code, ErrorCode::CapabilityDenied);
    assert!(!format!("{error:?}").contains("secret-canary"));
}

#[tokio::test]
async fn large_valid_info_is_drained_concurrently_but_oversized_info_is_rejected() {
    for (size, accepted) in [(128 * 1024, true), (300 * 1024, false)] {
        let fixture = RuntimeFixture::new("exec cat \"$0.report\"");
        std::fs::write(
            fixture.runtime().with_extension("report"),
            serde_json::to_vec(&serde_json::json!({
                "SecurityOptions": ["name=rootless"],
                "large_daemon_field": "x".repeat(size),
            }))
            .unwrap(),
        )
        .unwrap();
        let result = fixture.policy().verify_runtime().await;
        assert_eq!(result.is_ok(), accepted, "size: {size}, result: {result:?}");
        if let Err(error) = result {
            assert!(error.message.contains("size limit"));
        }
    }
}

async fn running_pid(fixture: &RuntimeFixture) -> libc::pid_t {
    tokio::time::timeout(std::time::Duration::from_secs(3), async {
        loop {
            if let Ok(value) = std::fs::read_to_string(fixture.runtime().with_extension("pid"))
                && let Ok(pid) = value.trim().parse()
            {
                return pid;
            }
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("fixture must start")
}

async fn assert_process_stopped(pid: libc::pid_t) {
    let stopped = tokio::time::timeout(std::time::Duration::from_secs(3), async {
        loop {
            // This is the external CLI fixture's PID, obtained from its own output.
            if unsafe { libc::kill(pid, 0) } != 0 {
                return;
            }
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
    })
    .await;
    if stopped.is_err() {
        // Keep an assertion failure from leaving the fixture running.
        unsafe {
            libc::kill(pid, libc::SIGKILL);
        }
    }
    assert!(stopped.is_ok(), "preflight left its CLI process alive");
}

#[tokio::test]
async fn stalled_cli_times_out_and_is_terminated() {
    let fixture = RuntimeFixture::new("printf '%s' \"$$\" > \"$0.pid\"; exec /bin/sleep 30");
    let policy = fixture.policy();
    let check = tokio::spawn(async move { policy.verify_runtime().await });
    let pid = running_pid(&fixture).await;
    let error = tokio::time::timeout(std::time::Duration::from_secs(5), check)
        .await
        .unwrap()
        .unwrap()
        .unwrap_err();
    assert!(error.message.contains("timed out"));
    assert_process_stopped(pid).await;
}

#[tokio::test]
async fn cancelling_preflight_terminates_its_cli() {
    let fixture = RuntimeFixture::new("printf '%s' \"$$\" > \"$0.pid\"; exec /bin/sleep 30");
    let policy = fixture.policy();
    let check = tokio::spawn(async move { policy.verify_runtime().await });
    let pid = running_pid(&fixture).await;
    check.abort();
    assert!(check.await.unwrap_err().is_cancelled());
    assert_process_stopped(pid).await;
}

fn manifest() -> PluginManifest {
    PluginManifest {
        id: "com.example.preflight".into(),
        version: "1.0.0".into(),
        plugin_api: PLUGIN_API_VERSION.into(),
        namespace: "preflight".into(),
        display_name: "Preflight test".into(),
        publisher: "example".into(),
        permissions: PluginPermissions::default(),
        packs: vec![],
        actions: vec![PluginAction {
            id: "status.read".into(),
            contract_version: 1,
            title: "Read status".into(),
            description: "Exercise runtime restart".into(),
            input_schema: serde_json::json!({"type": "object", "additionalProperties": false}),
            output_schema: serde_json::json!({"type": "object"}),
            risk: Risk::Read,
            side_effect: SideEffect::None,
            idempotency: Idempotency::NaturallyIdempotent,
            timeout_ms: 10_000,
            max_output_bytes: 4096,
            resource_binding: None,
            connector: "test".into(),
            output_profile: None,
        }],
    }
}

fn provenance() -> PluginPackageProvenance {
    let runtime = std::fs::read(env!("CARGO_BIN_EXE_plugin_test_runtime")).unwrap();
    let digest = format!("sha256:{}", "1".repeat(64));
    PluginPackageProvenance {
        artifact_ref: format!("oci://example.test/preflight@{digest}"),
        artifact_digest: digest.clone(),
        manifest_digest: sha256_digest(&serde_json::to_vec(&manifest()).unwrap()),
        runtime_digest: sha256_digest(&runtime),
        sbom_digest: digest,
        signer_key_id: "test".into(),
        verified_at: time::OffsetDateTime::now_utc(),
    }
}

async fn host(fixture: &RuntimeFixture) -> ProcessPluginHost {
    let spec = ProcessPluginSpec::new(env!("CARGO_BIN_EXE_plugin_test_runtime"))
        .with_sandbox(PluginSandboxPolicy {
            container: Some(fixture.policy()),
            ..PluginSandboxPolicy::default()
        })
        .unwrap();
    let host = ProcessPluginHost::new();
    host.register(&manifest().id, spec).await.unwrap();
    host
}

#[tokio::test]
async fn host_refuses_to_run_a_container_on_a_rootful_daemon() {
    let fixture = RuntimeFixture::new(
        r#"printf '%s\n' "$1" >> "$0.calls"
case "$1" in
    info) printf '%s' '{"SecurityOptions":[]}' ;;
    *) exit 20 ;;
esac"#,
    );
    let error = host(&fixture)
        .await
        .start(&manifest(), &provenance())
        .await
        .unwrap_err();
    assert_eq!(error.code, ErrorCode::CapabilityDenied);
    assert!(error.message.contains("rootless"));
    assert_eq!(
        std::fs::read_to_string(fixture.runtime().with_extension("calls")).unwrap(),
        "info\n"
    );
}

#[tokio::test]
async fn crashed_plugin_rechecks_rootless_before_restarting_a_container() {
    let fixture = RuntimeFixture::new(&format!(
        r#"printf '%s\n' "$1" >> "$0.calls"
case "$1" in
    info)
        if [ -e "$0.rootful" ]; then
            printf '%s' '{{"SecurityOptions":[]}}'
        else
            printf '%s' '{{"SecurityOptions":["name=rootless"]}}'
        fi ;;
    run) exec '{}' --always-crash-invoke ;;
    rm) exit 0 ;;
    *) exit 20 ;;
esac"#,
        env!("CARGO_BIN_EXE_plugin_test_runtime").replace('\'', "'\"'\"'"),
    ));
    let host = host(&fixture).await;
    let handle = host.start(&manifest(), &provenance()).await.unwrap();
    let context = PluginInvocationContext {
        principal: Principal {
            session_id: SessionId::new(),
            agent_id: AgentId::new(),
            workspace_id: WorkspaceId::new(),
            run_id: None,
            session_expires_at: time::OffsetDateTime::now_utc() + time::Duration::minutes(1),
        },
        action: "preflight.status.read".into(),
        connections: Default::default(),
        credential_refs: Default::default(),
    };
    std::fs::write(fixture.runtime().with_extension("rootful"), b"").unwrap();
    let crash = host
        .invoke(
            &handle,
            "status.read",
            serde_json::json!({}),
            context.clone(),
        )
        .await
        .unwrap_err();
    assert_eq!(crash.code, ErrorCode::UpstreamUnavailable);
    let restart = host
        .invoke(&handle, "status.read", serde_json::json!({}), context)
        .await
        .unwrap_err();
    assert_eq!(restart.code, ErrorCode::CapabilityDenied);
    assert!(restart.message.contains("rootless"));
    let calls = std::fs::read_to_string(fixture.runtime().with_extension("calls")).unwrap();
    assert_eq!(
        calls
            .lines()
            .filter(|call| matches!(*call, "info" | "run"))
            .collect::<Vec<_>>(),
        ["info", "run", "info"]
    );
    host.stop(&handle).await.unwrap();
}
