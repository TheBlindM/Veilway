#![cfg(unix)]
//! Opt-in daemon-backed tests; default test runs do not require or start Docker.
use serde_json::json;
use std::{
    collections::BTreeMap, os::unix::fs::PermissionsExt, process::Stdio, sync::Arc, time::Duration,
};
use time::OffsetDateTime;
use veilway_domain::{AgentId, Idempotency, Principal, Risk, SessionId, SideEffect, WorkspaceId};
use veilway_plugin::*;

struct Fixture {
    directory: tempfile::TempDir,
    runtime: String,
    endpoint: Option<String>,
    label: String,
    image: String,
}
fn quoted(value: &str) -> String {
    format!("'{}'", value.replace('\'', "'\"'\"'"))
}
impl Fixture {
    fn new() -> Self {
        let image = std::env::var("VEILWAY_TEST_CONTAINER_IMAGE").expect("set a digest-pinned VEILWAY_TEST_CONTAINER_IMAGE before explicitly running Docker tests");
        let runtime =
            std::env::var("VEILWAY_TEST_CONTAINER_RUNTIME").unwrap_or_else(|_| "docker".into());
        let endpoint = std::env::var("VEILWAY_TEST_CONTAINER_ENDPOINT").ok();
        let directory = tempfile::Builder::new()
            .prefix("veilway-container-test-")
            .tempdir()
            .unwrap();
        let label = format!("dev.veilway.test-run={}", uuid::Uuid::new_v4());
        let cli = format!(
            "{} {}",
            quoted(&runtime),
            endpoint
                .as_ref()
                .map(|value| format!("--host {}", quoted(value)))
                .unwrap_or_default()
        );
        let launcher = format!(
            "#!/bin/sh\nexec 2>{}\nif [ \"$1\" != run ] && [ -e {} ]; then exit 23; fi\nif [ \"$1\" = run ]; then\n shift\n exec {cli} run --pull=never --label {} \"$@\"\nelse\n exec {cli} \"$@\"\nfi\n",
            quoted(directory.path().join("launcher-error").to_str().unwrap()),
            quoted(directory.path().join("engine-offline").to_str().unwrap()),
            quoted(&label)
        );
        for (name, bytes) in [
            ("launcher", launcher.as_bytes()),
            (
                "probe",
                include_bytes!("fixtures/container_probe.sh").as_slice(),
            ),
        ] {
            let path = directory.path().join(name);
            std::fs::write(&path, bytes).unwrap();
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).unwrap();
        }
        Self {
            directory,
            runtime,
            endpoint,
            label,
            image,
        }
    }
    fn command(&self) -> std::process::Command {
        let mut command = std::process::Command::new(&self.runtime);
        if let Some(endpoint) = &self.endpoint {
            command.args(["--host", endpoint]);
        }
        command
    }
    fn containers(&self) -> Vec<String> {
        let output = self
            .command()
            .args([
                "ps",
                "--all",
                "--quiet",
                "--filter",
                &format!("label={}", self.label),
            ])
            .output()
            .unwrap();
        assert!(output.status.success(), "Docker inspection failed");
        String::from_utf8(output.stdout)
            .unwrap()
            .split_whitespace()
            .map(str::to_owned)
            .collect()
    }
    async fn assert_removed(&self) {
        for _ in 0..30 {
            if self.containers().is_empty() {
                return;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        panic!(
            "host left an owned container after shutdown/cancellation: {:?}",
            self.containers()
        );
    }
    async fn start(
        &self,
        slow: bool,
    ) -> (
        Arc<ProcessPluginHost>,
        PluginHandle,
        PluginInvocationContext,
    ) {
        self.start_mode(if slow { "slow" } else { "normal" }).await
    }
    async fn start_mode(
        &self,
        mode: &str,
    ) -> (
        Arc<ProcessPluginHost>,
        PluginHandle,
        PluginInvocationContext,
    ) {
        start_fixture(self.directory.path(), &self.image, mode).await
    }
}

async fn start_fixture(
    directory: &std::path::Path,
    image: &str,
    mode: &str,
) -> (
    Arc<ProcessPluginHost>,
    PluginHandle,
    PluginInvocationContext,
) {
    start_fixture_on(directory, image, mode, None).await
}

async fn start_fixture_on(
    directory: &std::path::Path,
    image: &str,
    mode: &str,
    existing_host: Option<Arc<ProcessPluginHost>>,
) -> (
    Arc<ProcessPluginHost>,
    PluginHandle,
    PluginInvocationContext,
) {
    let program = directory.join("probe");
    let mut container = ContainerSandboxPolicy::new(directory.join("launcher"), image);
    container.require_rootless = match std::env::var("VEILWAY_TEST_CONTAINER_REQUIRE_ROOTLESS") {
        Ok(value) if value == "true" => true,
        Ok(value) if value == "false" => false,
        Err(std::env::VarError::NotPresent) => false,
        _ => panic!("VEILWAY_TEST_CONTAINER_REQUIRE_ROOTLESS must be true or false"),
    };
    container.verify_runtime().await.unwrap();
    let limits = PluginSandboxPolicy {
        max_memory_bytes: Some(512 * 1024 * 1024),
        container: Some(container),
        ..PluginSandboxPolicy::default()
    };
    let mut spec = ProcessPluginSpec::new(&program)
        .with_sandbox(limits)
        .unwrap();
    spec.args.push(mode.into());
    let host = match existing_host {
        Some(host) => host,
        None => Arc::new(
            ProcessPluginHost::new()
                .with_container_recovery(directory.join("ownership"), directory.join("launcher"))
                .await
                .unwrap(),
        ),
    };
    host.register("com.example.container", spec).await.unwrap();
    let manifest = PluginManifest {
        id: "com.example.container".into(),
        version: "1.0.0".into(),
        plugin_api: PLUGIN_API_VERSION.into(),
        namespace: "container".into(),
        display_name: "Container probe".into(),
        publisher: "example".into(),
        permissions: PluginPermissions::default(),
        packs: vec![PluginPack {
            id: "reader".into(),
            surface: PluginSurface::Direct,
            tools: vec!["status.read".into()],
        }],
        actions: vec![PluginAction {
            id: "status.read".into(),
            contract_version: 1,
            title: "Container status".into(),
            description: "Test sandbox kernel facts".into(),
            input_schema: json!({"type": "object", "additionalProperties": false}),
            output_schema: json!({"type":"object"}),
            risk: Risk::Read,
            side_effect: SideEffect::None,
            idempotency: Idempotency::NaturallyIdempotent,
            timeout_ms: if mode == "crash" { 120_000 } else { 2000 },
            max_output_bytes: 4096,
            resource_binding: None,
            connector: "test".into(),
            output_profile: None,
        }],
    };
    let digest = format!("sha256:{}", "1".repeat(64));
    let provenance = PluginPackageProvenance {
        artifact_ref: format!("oci://example.test/probe@{digest}"),
        artifact_digest: digest.clone(),
        manifest_digest: sha256_digest(&serde_json::to_vec(&manifest).unwrap()),
        runtime_digest: sha256_digest(&std::fs::read(program).unwrap()),
        sbom_digest: digest,
        signer_key_id: "test".into(),
        verified_at: OffsetDateTime::now_utc(),
    };
    let handle = host
        .start(&manifest, &provenance)
        .await
        .unwrap_or_else(|error| {
            panic!(
                "{error:?}; OCI launcher: {}",
                std::fs::read_to_string(directory.join("launcher-error")).unwrap_or_default()
            )
        });
    let context = PluginInvocationContext {
        principal: Principal {
            session_id: SessionId::new(),
            agent_id: AgentId::new(),
            workspace_id: WorkspaceId::new(),
            run_id: None,
            session_expires_at: OffsetDateTime::now_utc() + time::Duration::minutes(1),
        },
        action: "container.status.read".into(),
        connections: Default::default(),
        credential_refs: BTreeMap::new(),
    };
    (host, handle, context)
}
impl Drop for Fixture {
    fn drop(&mut self) {
        // Even a failing test removes only resources labelled with this UUID.
        for id in self.containers() {
            let _ = self
                .command()
                .args(["rm", "--force", &id])
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .status();
        }
    }
}

#[tokio::test]
#[ignore = "requires explicit Docker endpoint and pinned test image"]
async fn container_enforces_kernel_boundaries_and_stops() {
    let fixture = Fixture::new();
    let (host, handle, context) = fixture.start(false).await;
    let output = host
        .invoke(&handle, "status.read", json!({}), context)
        .await
        .unwrap();
    assert_eq!(
        output.body,
        json!({"uid":65532, "caps":"0000000000000000", "no_new_privs":1, "seccomp":2, "memory":536870912, "pids":32, "root_readonly":true, "program_readonly":true, "network_none":true, "tmp_writable":true, "tmp_noexec":true})
    );
    assert_eq!(fixture.containers().len(), 1);
    host.stop(&handle).await.unwrap();
    fixture.assert_removed().await;
}

#[tokio::test]
#[ignore = "requires explicit Docker endpoint and pinned test image"]
async fn container_is_removed_when_invocation_future_is_cancelled() {
    let fixture = Fixture::new();
    let (host, handle, context) = fixture.start(true).await;
    assert_eq!(fixture.containers().len(), 1);
    let result = tokio::time::timeout(
        Duration::from_millis(250),
        host.invoke(&handle, "status.read", json!({}), context),
    )
    .await;
    assert!(
        result.is_err(),
        "slow test runtime should still be awaiting its response"
    );
    fixture.assert_removed().await;
    host.stop(&handle).await.unwrap();
}

#[tokio::test]
#[ignore = "requires explicit Docker endpoint and pinned test image"]
async fn container_is_removed_after_action_deadline() {
    let fixture = Fixture::new();
    let (host, handle, context) = fixture.start(true).await;
    assert!(
        host.invoke(&handle, "status.read", json!({}), context)
            .await
            .is_err()
    );
    fixture.assert_removed().await;
    host.stop(&handle).await.unwrap();
}

#[tokio::test]
#[ignore = "requires explicit Docker endpoint and pinned test image"]
async fn container_is_removed_when_owning_host_is_dropped() {
    let fixture = Fixture::new();
    let (host, _, _) = fixture.start(false).await;
    assert_eq!(fixture.containers().len(), 1);
    drop(host);
    fixture.assert_removed().await;
}

#[tokio::test]
#[ignore = "requires explicit Docker endpoint and pinned test image"]
async fn container_is_removed_when_initialization_is_cancelled() {
    let fixture = Fixture::new();
    let mut starting = Box::pin(fixture.start_mode("startup-slow"));
    tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            tokio::select! {
                _ = &mut starting => panic!("initialization must still be pending"),
                _ = tokio::time::sleep(Duration::from_millis(30)) => {
                    if !fixture.containers().is_empty() { break; }
                }
            }
        }
    })
    .await
    .expect("test container should appear while initialization is pending");
    drop(starting);
    fixture.assert_removed().await;
}

// Re-entered in a separate process so SIGKILL skips every Core destructor.
#[tokio::test]
#[ignore = "subprocess helper for container crash recovery; not a standalone test"]
async fn container_recovery_child() {
    let Ok(directory) = std::env::var("VEILWAY_RECOVERY_CHILD_DIRECTORY") else {
        return;
    };
    let image = std::env::var("VEILWAY_TEST_CONTAINER_IMAGE").unwrap();
    let (host, handle, context) =
        start_fixture(std::path::Path::new(&directory), &image, "crash").await;
    host.invoke(&handle, "status.read", json!({}), context)
        .await
        .unwrap();
    panic!("parent must kill this Core while the invocation is pending");
}

#[tokio::test]
#[ignore = "requires explicit Docker endpoint and pinned test image"]
async fn restart_recovers_killed_core_without_removing_another_owners_container() {
    let foreign = Fixture::new();
    let (foreign_host, foreign_handle, foreign_context) = foreign.start(false).await;
    let fixture = Fixture::new();
    let mut child = tokio::process::Command::new(std::env::current_exe().unwrap())
        .args([
            "--ignored",
            "--exact",
            "container_recovery_child",
            "--nocapture",
        ])
        .env("VEILWAY_RECOVERY_CHILD_DIRECTORY", fixture.directory.path())
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::inherit())
        .kill_on_drop(true)
        .spawn()
        .unwrap();
    let id = tokio::time::timeout(Duration::from_secs(15), async {
        loop {
            assert!(
                child.try_wait().unwrap().is_none(),
                "Core exited before the crash test"
            );
            if let Some(id) = fixture.containers().first() {
                let invoked = fixture
                    .command()
                    .args(["exec", id, "test", "-f", "/tmp/veilway-invocation-started"])
                    .stdout(Stdio::null())
                    .stderr(Stdio::null())
                    .status()
                    .unwrap();
                if invoked.success() {
                    break id.clone();
                }
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    })
    .await
    .expect("plugin must be executing before Core receives SIGKILL");
    child.kill().await.unwrap();
    let status = child.wait().await.unwrap();
    use std::os::unix::process::ExitStatusExt;
    assert_eq!(status.signal(), Some(libc::SIGKILL));
    assert_eq!(
        fixture.containers(),
        vec![id],
        "prove an orphan exists before recovery"
    );
    let _recovered = ProcessPluginHost::new()
        .with_container_recovery(
            fixture.directory.path().join("ownership"),
            fixture.directory.path().join("launcher"),
        )
        .await
        .unwrap();
    fixture.assert_removed().await;
    assert_eq!(
        foreign.containers().len(),
        1,
        "another live Core's container must survive"
    );
    foreign_host
        .invoke(&foreign_handle, "status.read", json!({}), foreign_context)
        .await
        .unwrap();
    foreign_host.stop(&foreign_handle).await.unwrap();
    foreign.assert_removed().await;
}

#[tokio::test]
#[ignore = "requires explicit Docker endpoint and pinned test image"]
async fn reconciliation_retries_after_daemon_outage_and_preserves_active_runtime() {
    let fixture = Fixture::new();
    let (host, live, context) = fixture.start(false).await;
    let live_ids = fixture.containers();
    let (_, stalled, stalled_context) = start_fixture_on(
        fixture.directory.path(),
        &fixture.image,
        "crash",
        Some(host.clone()),
    )
    .await;
    let stalled_id = fixture
        .containers()
        .into_iter()
        .find(|id| !live_ids.contains(id))
        .unwrap();
    let mut call = Box::pin(host.invoke(&stalled, "status.read", json!({}), stalled_context));
    tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            tokio::select! {
                _ = &mut call => panic!("invocation must still be pending"),
                _ = tokio::time::sleep(Duration::from_millis(50)) => {
                    if fixture.command().args(["exec", &stalled_id, "test", "-f", "/tmp/veilway-invocation-started"])
                        .stdout(Stdio::null()).stderr(Stdio::null()).status().unwrap().success() { break; }
                }
            }
        }
    }).await.unwrap();
    // Fail only this test's Core-side control CLI. The real daemon stays up;
    // no user service or daemon configuration is changed.
    let fault = fixture.directory.path().join("engine-offline");
    std::fs::write(&fault, b"unavailable").unwrap();
    drop(call);
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert_eq!(
        fixture.containers().len(),
        2,
        "prove cancellation cleanup was unavailable"
    );
    std::fs::remove_file(fault).unwrap();
    tokio::time::timeout(Duration::from_secs(12), async {
        while fixture.containers() != live_ids {
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
    })
    .await
    .expect("background reconciliation must reclaim the retired runtime");
    // Same owner and generation: a label-only prune would break this call.
    host.invoke(&live, "status.read", json!({}), context)
        .await
        .unwrap();
    host.stop(&stalled).await.unwrap();
    host.stop(&live).await.unwrap();
    fixture.assert_removed().await;
}

#[tokio::test]
#[ignore = "requires explicit Docker endpoint and pinned test image"]
async fn periodic_reconciliation_collects_a_late_create_but_keeps_active_runtime() {
    let fixture = Fixture::new();
    let (host, handle, context) = fixture.start(false).await;
    let live_ids = fixture.containers();
    let output = fixture
        .command()
        .args([
            "inspect",
            "--format",
            "{{json .Config.Labels}}",
            &live_ids[0],
        ])
        .output()
        .unwrap();
    assert!(output.status.success());
    let labels: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    // Simulate an accepted daemon create finishing after the first cleanup
    // saw no container. Use a real stopped container and the old request's
    // ownership metadata, not a fake ps/inspect response.
    let mut create = fixture.command();
    create.args([
        "create",
        "--name",
        &format!("veilway-plugin-{}", uuid::Uuid::new_v4()),
        "--label",
        &fixture.label,
        "--network=none",
        "--read-only",
        "--user=65532:65532",
        "--cap-drop=ALL",
        "--entrypoint=/bin/true",
    ]);
    for key in [
        "dev.veilway.owner",
        "dev.veilway.generation",
        "dev.veilway.managed",
    ] {
        create.args([
            "--label",
            &format!("{key}={}", labels[key].as_str().unwrap()),
        ]);
    }
    let created = create.arg(&fixture.image).output().unwrap();
    assert!(
        created.status.success(),
        "{}",
        String::from_utf8_lossy(&created.stderr)
    );
    assert_eq!(
        fixture.containers().len(),
        2,
        "late create must exist before collection"
    );
    tokio::time::timeout(Duration::from_secs(12), async {
        while fixture.containers() != live_ids {
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
    })
    .await
    .expect("late daemon creates need periodic, not only startup reconciliation");
    host.invoke(&handle, "status.read", json!({}), context)
        .await
        .unwrap();
    host.stop(&handle).await.unwrap();
    fixture.assert_removed().await;
}
