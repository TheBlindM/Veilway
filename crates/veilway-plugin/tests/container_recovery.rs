#![cfg(unix)]
//! Public host ownership contract with an external container CLI fixture.
use serde_json::json;
use std::{os::unix::fs::PermissionsExt, path::PathBuf};
use veilway_plugin::ProcessPluginHost;

const CONTAINER_ID: &str = "1234567890abcdef1234567890abcdef1234567890abcdef1234567890abcdef";
const CONTAINER_NAME: &str = "veilway-plugin-4b4949a2-6581-4f6e-ae23-d4eb667a6734";

struct RecoveryFixture {
    directory: tempfile::TempDir,
    runtime: PathBuf,
}

impl RecoveryFixture {
    fn new(inspect: serde_json::Value) -> Self {
        let directory = tempfile::tempdir().unwrap();
        let runtime = directory.path().join("container-cli");
        std::fs::write(
            directory.path().join("inspect.json"),
            serde_json::to_vec(&inspect).unwrap(),
        )
        .unwrap();
        let script = format!(
            r#"#!/bin/sh
set -eu
cd -- {}
case "$1" in
  ps)
    for arg in "$@"; do
      case "$arg" in
        label=dev.veilway.owner=*) printf '%s' "${{arg#label=dev.veilway.owner=}}" > owner ;;
      esac
    done
    printf '%s\n' '{CONTAINER_ID}'
    ;;
  inspect)
    owner=$(cat owner)
    sed "s/__OWNER__/$owner/g" inspect.json
    ;;
  rm)
    printf '%s\n' "$@" >> removed
    ;;
  *) exit 23 ;;
esac
"#,
            shell_quote(directory.path().to_str().unwrap()),
        );
        std::fs::write(&runtime, script).unwrap();
        std::fs::set_permissions(&runtime, std::fs::Permissions::from_mode(0o700)).unwrap();
        Self { directory, runtime }
    }

    async fn recover(&self) -> ProcessPluginHost {
        ProcessPluginHost::new()
            .with_container_recovery(self.directory.path().join("ownership"), &self.runtime)
            .await
            .unwrap()
    }

    fn removals(&self) -> Vec<String> {
        std::fs::read_to_string(self.directory.path().join("removed"))
            .unwrap_or_default()
            .lines()
            .map(str::to_owned)
            .collect()
    }
}

fn shell_quote(value: &str) -> String {
    format!("'{}'", value.replace('\'', "'\"'\"'"))
}

fn owned_container(name: &str) -> serde_json::Value {
    json!({
        "Id": CONTAINER_ID,
        "Name": name,
        "Config": { "Labels": {
            "dev.veilway.managed": "v1",
            "dev.veilway.owner": "__OWNER__",
            "dev.veilway.generation": "29283d02-f162-44d0-a448-103941a48a3b"
        }}
    })
}

#[tokio::test]
async fn recovery_reclaims_podman_owned_container_by_full_id() {
    let fixture = RecoveryFixture::new(owned_container(CONTAINER_NAME));
    let _host = fixture.recover().await;
    assert_eq!(
        fixture.removals(),
        ["rm", "--force", "--volumes", CONTAINER_ID]
    );
}

#[tokio::test]
async fn recovery_reclaims_docker_owned_container_by_full_id() {
    let fixture = RecoveryFixture::new(owned_container(&format!("/{CONTAINER_NAME}")));
    let _host = fixture.recover().await;
    assert_eq!(
        fixture.removals(),
        ["rm", "--force", "--volumes", CONTAINER_ID]
    );
}

#[tokio::test]
async fn recovery_preserves_containers_without_matching_owner_identity() {
    for prefix in ["", "/"] {
        let valid = owned_container(&format!("{prefix}{CONTAINER_NAME}"));
        let mut cases = Vec::new();
        let mut wrong_owner = valid.clone();
        wrong_owner["Config"]["Labels"]["dev.veilway.owner"] =
            json!("f26c8cda-bda3-4fe9-8b54-cf16fa0b6121");
        cases.push(("another owner", wrong_owner));
        let mut wrong_name = valid.clone();
        wrong_name["Name"] = json!(format!("{prefix}unrelated-container"));
        cases.push(("unrelated name", wrong_name));
        let mut extra_slash = valid.clone();
        extra_slash["Name"] = json!(format!("//{CONTAINER_NAME}"));
        cases.push(("multiple leading slashes", extra_slash));
        let mut noncanonical_name = valid.clone();
        noncanonical_name["Name"] = json!(format!(
            "{prefix}veilway-plugin-4b4949a265814f6eae23d4eb667a6734"
        ));
        cases.push(("noncanonical UUID name", noncanonical_name));
        let mut mismatched_id = valid.clone();
        mismatched_id["Id"] =
            json!("abcdef1234567890abcdef1234567890abcdef1234567890abcdef1234567890");
        cases.push(("inspect ID differs from listed ID", mismatched_id));
        let mut short_id = valid.clone();
        short_id["Id"] = json!("1234567890ab");
        cases.push(("truncated ID", short_id));
        let mut nil_generation = valid.clone();
        nil_generation["Config"]["Labels"]["dev.veilway.generation"] =
            json!("00000000-0000-0000-0000-000000000000");
        cases.push(("nil generation", nil_generation));
        let mut invalid_generation = valid.clone();
        invalid_generation["Config"]["Labels"]["dev.veilway.generation"] = json!("not-a-uuid");
        cases.push(("invalid generation", invalid_generation));
        let mut unmanaged = valid;
        unmanaged["Config"]["Labels"]["dev.veilway.managed"] = json!("v2");
        cases.push(("different management contract", unmanaged));

        for (reason, inspect) in cases {
            let fixture = RecoveryFixture::new(inspect);
            let _host = fixture.recover().await;
            assert!(
                fixture.removals().is_empty(),
                "deleted {reason} ({prefix:?})"
            );
        }
    }
}

#[tokio::test]
async fn periodic_recovery_preserves_active_podman_container_while_reclaiming_stale_one() {
    use std::time::Duration;
    use veilway_plugin::{
        ContainerSandboxPolicy, PluginHost, PluginManifest, PluginPackageProvenance,
        PluginSandboxPolicy, ProcessPluginSpec, sha256_digest,
    };

    const STALE_ID: &str = "abcdef1234567890abcdef1234567890abcdef1234567890abcdef1234567890";
    let mut stale = owned_container(CONTAINER_NAME);
    stale["Id"] = json!(STALE_ID);
    let fixture = RecoveryFixture::new(stale);
    let program = env!("CARGO_BIN_EXE_plugin_test_runtime");
    std::fs::write(
        &fixture.runtime,
        format!(
            r#"#!/bin/sh
set -eu
cd -- {}
case "$1" in
  ps)
    if [ -f live.json ]; then
      printf '%s\n' '{CONTAINER_ID}'
      if [ ! -f stale-removed ]; then printf '%s\n' '{STALE_ID}'; fi
    fi
    ;;
  run)
    for arg in "$@"; do
      case "$arg" in
        --name=*) name=${{arg#--name=}} ;;
        --label=dev.veilway.owner=*) owner=${{arg#--label=dev.veilway.owner=}} ;;
        --label=dev.veilway.generation=*) generation=${{arg#--label=dev.veilway.generation=}} ;;
      esac
    done
    printf '%s' "$owner" > owner
    printf '{{"Id":"{CONTAINER_ID}","Name":"%s","Config":{{"Labels":{{"dev.veilway.managed":"v1","dev.veilway.owner":"%s","dev.veilway.generation":"%s"}}}}}}' "$name" "$owner" "$generation" > live.json
    exec {}
    ;;
  inspect)
    if [ "$4" = '{STALE_ID}' ]; then
      owner=$(cat owner)
      sed "s/__OWNER__/$owner/g" inspect.json
    else
      cat live.json
    fi
    ;;
  rm)
    printf '%s\n' "$@" >> removed
    if [ "$4" = '{STALE_ID}' ]; then touch stale-removed; fi
    ;;
  *) exit 23 ;;
esac
"#,
            shell_quote(fixture.directory.path().to_str().unwrap()),
            shell_quote(program),
        ),
    )
    .unwrap();
    let host = fixture.recover().await;
    let spec = ProcessPluginSpec::new(program)
        .with_sandbox(PluginSandboxPolicy {
            container: Some(ContainerSandboxPolicy::new(
                &fixture.runtime,
                "example.test/plugin@sha256:1111111111111111111111111111111111111111111111111111111111111111",
            )),
            ..PluginSandboxPolicy::default()
        })
        .unwrap();
    let manifest: PluginManifest = serde_json::from_value(json!({
        "id": "com.example.recovery",
        "version": "1.0.0",
        "plugin_api": "1.0",
        "namespace": "recovery",
        "display_name": "Recovery fixture",
        "publisher": "example",
        "packs": [],
        "actions": []
    }))
    .unwrap();
    let digest = "sha256:1111111111111111111111111111111111111111111111111111111111111111";
    let provenance = PluginPackageProvenance {
        artifact_ref: format!("oci://example.test/plugin@{digest}"),
        artifact_digest: digest.into(),
        manifest_digest: sha256_digest(&serde_json::to_vec(&manifest).unwrap()),
        runtime_digest: sha256_digest(&std::fs::read(program).unwrap()),
        sbom_digest: digest.into(),
        signer_key_id: "test".into(),
        verified_at: time::OffsetDateTime::now_utc(),
    };
    host.register(&manifest.id, spec).await.unwrap();
    let handle = host.start(&manifest, &provenance).await.unwrap();
    tokio::time::timeout(Duration::from_secs(10), async {
        while fixture.removals().is_empty() {
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
    })
    .await
    .expect("periodic recovery must process the active container before the stale one");
    // ps lists the active ID first; reaching stale removal proves the active
    // candidate was checked and skipped in this reconciliation cycle.
    assert_eq!(fixture.removals(), ["rm", "--force", "--volumes", STALE_ID]);
    host.health(&handle).await.unwrap();
    host.stop(&handle).await.unwrap();
    tokio::time::timeout(Duration::from_secs(5), async {
        while fixture.removals().len() < 8 {
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
    })
    .await
    .expect("the stopped container must be reclaimed by full ID");
    assert_eq!(
        fixture.removals(),
        [
            "rm",
            "--force",
            "--volumes",
            STALE_ID,
            "rm",
            "--force",
            "--volumes",
            CONTAINER_ID
        ]
    );
}

#[tokio::test]
async fn recovery_directory_has_one_live_owner() {
    let directory = tempfile::tempdir().unwrap();
    let state = directory.path().join("ownership");
    let first = ProcessPluginHost::new()
        .with_container_recovery(&state, "/usr/bin/true")
        .await
        .unwrap();
    let error = ProcessPluginHost::new()
        .with_container_recovery(&state, "/usr/bin/true")
        .await
        .err()
        .expect("a second Core must not reconcile a live owner's containers");
    assert!(error.message.contains("already in use"), "{error:?}");
    drop(first);
    let _reopened = ProcessPluginHost::new()
        .with_container_recovery(&state, "/usr/bin/true")
        .await
        .unwrap();
}

#[tokio::test]
async fn corrupt_owner_state_is_not_silently_replaced() {
    let directory = tempfile::tempdir().unwrap();
    let state = directory.path().join("ownership");
    let host = ProcessPluginHost::new()
        .with_container_recovery(&state, "/usr/bin/true")
        .await
        .unwrap();
    drop(host);
    let identity = state.join("owner.json");
    std::fs::write(&identity, b"partial-state").unwrap();
    let error = ProcessPluginHost::new()
        .with_container_recovery(&state, "/usr/bin/true")
        .await
        .err()
        .unwrap();
    assert!(error.message.contains("corrupt"));
    assert_eq!(std::fs::read(identity).unwrap(), b"partial-state");
}

#[tokio::test]
async fn owner_state_cannot_follow_symlinks_or_use_shared_permissions() {
    use std::os::unix::fs::{PermissionsExt, symlink};
    let directory = tempfile::tempdir().unwrap();
    std::fs::set_permissions(directory.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
    let victim = directory.path().join("unrelated");
    std::fs::write(&victim, b"do not overwrite").unwrap();
    symlink(&victim, directory.path().join("owner.json")).unwrap();
    assert!(
        ProcessPluginHost::new()
            .with_container_recovery(directory.path(), "/usr/bin/true")
            .await
            .is_err()
    );
    assert_eq!(std::fs::read(victim).unwrap(), b"do not overwrite");
    let shared = tempfile::tempdir().unwrap();
    std::fs::set_permissions(shared.path(), std::fs::Permissions::from_mode(0o777)).unwrap();
    assert!(
        ProcessPluginHost::new()
            .with_container_recovery(shared.path(), "/usr/bin/true")
            .await
            .is_err()
    );
}

#[tokio::test]
async fn unavailable_daemon_fails_startup_and_releases_owner_lease() {
    let directory = tempfile::tempdir().unwrap();
    let state = directory.path().join("ownership");
    let error = ProcessPluginHost::new()
        .with_container_recovery(&state, "/usr/bin/false")
        .await
        .err()
        .unwrap();
    assert!(error.message.contains("daemon state"));
    let _recovered = ProcessPluginHost::new()
        .with_container_recovery(&state, "/usr/bin/true")
        .await
        .unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn idle_recovery_owner_drop_allows_immediate_reopen_under_process_activity() {
    use std::{
        process::Stdio,
        sync::{
            Arc,
            atomic::{AtomicBool, Ordering},
        },
    };
    let directory = tempfile::tempdir().unwrap();
    let state = directory.path().join("ownership");
    let running = Arc::new(AtomicBool::new(true));
    let mut activity = Vec::new();
    for _ in 0..4 {
        let running = running.clone();
        activity.push(tokio::spawn(async move {
            while running.load(Ordering::Relaxed) {
                let mut child = tokio::process::Command::new("/usr/bin/true")
                    .stdin(Stdio::null())
                    .stdout(Stdio::null())
                    .stderr(Stdio::null())
                    .kill_on_drop(true)
                    .spawn()
                    .unwrap();
                let _ = child.wait().await;
            }
        }));
    }
    let outcome = async {
        for round in 0..128 {
            let first = ProcessPluginHost::new()
                .with_container_recovery(&state, "/usr/bin/true")
                .await
                .map_err(|error| (round, error))?;
            assert!(
                ProcessPluginHost::new()
                    .with_container_recovery(&state, "/usr/bin/true")
                    .await
                    .is_err()
            );
            drop(first);
            let reopened = ProcessPluginHost::new()
                .with_container_recovery(&state, "/usr/bin/true")
                .await
                .map_err(|error| (round, error))?;
            drop(reopened);
        }
        Ok::<_, (usize, veilway_domain::DomainError)>(())
    }
    .await;
    running.store(false, Ordering::Relaxed);
    for worker in activity {
        worker.await.unwrap();
    }
    assert!(
        outcome.is_ok(),
        "idle owner drop/reopen failed: {outcome:?}"
    );
}

#[tokio::test]
async fn idle_owner_drop_releases_its_lease_while_an_unrelated_child_is_before_exec() {
    use std::{
        io::{Read, Write},
        os::{
            fd::AsRawFd,
            unix::{net::UnixStream, process::CommandExt},
        },
        process::Command,
        time::Duration,
    };

    struct PendingSpawn {
        release: UnixStream,
        worker: Option<std::thread::JoinHandle<std::io::Result<std::process::ExitStatus>>>,
    }
    impl Drop for PendingSpawn {
        fn drop(&mut self) {
            let _ = self.release.write_all(&[1]);
            if let Some(worker) = self.worker.take() {
                let _ = worker.join();
            }
        }
    }

    let directory = tempfile::tempdir().unwrap();
    let state = directory.path().join("ownership");
    let host = ProcessPluginHost::new()
        .with_container_recovery(&state, "/usr/bin/true")
        .await
        .unwrap();
    let (mut ready, ready_child) = UnixStream::pair().unwrap();
    ready
        .set_read_timeout(Some(Duration::from_secs(3)))
        .unwrap();
    let (release, release_child) = UnixStream::pair().unwrap();
    let worker = std::thread::spawn(move || {
        let ready_fd = ready_child.as_raw_fd();
        let release_fd = release_child.as_raw_fd();
        let mut command = Command::new("/usr/bin/true");
        // This external-process fixture controls the fork→exec interval.
        // Only async-signal-safe syscalls run in the post-fork child.
        unsafe {
            command.pre_exec(move || {
                let signal = [1_u8];
                if libc::write(ready_fd, signal.as_ptr().cast(), 1) != 1 {
                    return Err(std::io::Error::last_os_error());
                }
                let mut signal = [0_u8];
                loop {
                    if libc::read(release_fd, signal.as_mut_ptr().cast(), 1) == 1 {
                        return Ok(());
                    }
                    let error = std::io::Error::last_os_error();
                    if error.kind() != std::io::ErrorKind::Interrupted {
                        return Err(error);
                    }
                }
            });
        }
        let result = command.status();
        drop((ready_child, release_child));
        result
    });
    let pending = PendingSpawn {
        release,
        worker: Some(worker),
    };
    ready.read_exact(&mut [0_u8]).unwrap();
    drop(host);
    let reopened = ProcessPluginHost::new()
        .with_container_recovery(&state, "/usr/bin/true")
        .await;
    drop(pending);
    assert!(
        reopened.is_ok(),
        "idle lease remained held by unrelated pre-exec child: {:?}",
        reopened.err()
    );
}

#[tokio::test]
async fn dropping_a_host_retains_ownership_until_in_flight_reconciliation_finishes() {
    use std::time::Duration;
    let directory = tempfile::tempdir().unwrap();
    let runtime = directory.path().join("container-cli");
    std::fs::write(
        &runtime,
        format!(
            r#"#!/bin/sh
set -eu
cd -- {}
[ "$1" = ps ] || exit 23
if [ ! -e initialized ]; then touch initialized; exit 0; fi
if [ ! -e release ]; then
  touch reconcile-entered
  while [ ! -e release ]; do sleep 0.01; done
fi
"#,
            shell_quote(directory.path().to_str().unwrap())
        ),
    )
    .unwrap();
    std::fs::set_permissions(&runtime, std::fs::Permissions::from_mode(0o700)).unwrap();
    let state = directory.path().join("ownership");
    let host = ProcessPluginHost::new()
        .with_container_recovery(&state, &runtime)
        .await
        .unwrap();
    // Start the background task's first idle timer, then advance that timer
    // without spending five wall-clock seconds. Resume time before process IO.
    tokio::task::yield_now().await;
    tokio::time::pause();
    tokio::time::advance(Duration::from_secs(5)).await;
    tokio::time::resume();
    tokio::time::timeout(Duration::from_secs(3), async {
        while !directory.path().join("reconcile-entered").exists() {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .expect("the external CLI must reach the controlled reconciliation gate");
    drop(host);
    let rejected = ProcessPluginHost::new()
        .with_container_recovery(&state, &runtime)
        .await
        .err()
        .expect("an active reconciliation must exclude another Core even after Host drop");
    assert!(rejected.message.contains("already in use"));
    std::fs::write(directory.path().join("release"), b"release").unwrap();
    // Background work has an intentionally asynchronous lifetime. Observe its
    // eventual public completion only after opening its external process gate;
    // the idle/drop/pre-exec regression above has no retry or sleep.
    let _replacement = tokio::time::timeout(Duration::from_secs(3), async {
        loop {
            match ProcessPluginHost::new()
                .with_container_recovery(&state, &runtime)
                .await
            {
                Ok(host) => break host,
                Err(error) if error.message.contains("already in use") => {
                    tokio::task::yield_now().await
                }
                Err(error) => {
                    panic!("unexpected ownership failure after reconciliation: {error:?}")
                }
            }
        }
    })
    .await
    .expect("the owner lease must be released after active reconciliation drains");
}
