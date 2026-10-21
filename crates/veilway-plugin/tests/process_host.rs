use async_trait::async_trait;
use serde_json::json;
use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::Arc;
use time::OffsetDateTime;
use tokio::sync::Mutex;
use veilway_domain::{AgentId, Idempotency, Principal, Risk, SessionId, SideEffect, WorkspaceId};
use veilway_plugin::{
    ContainerSandboxPolicy, PLUGIN_API_VERSION, PluginAction, PluginBrokerExecution,
    PluginBrokerResponse, PluginCredentialBroker, PluginHealthStatus, PluginHost,
    PluginInvocationContext, PluginManifest, PluginPack, PluginPackageProvenance,
    PluginPermissions, PluginSandboxPolicy, PluginSurface, ProcessPluginHost, ProcessPluginSpec,
    sha256_digest,
};

fn manifest() -> PluginManifest {
    PluginManifest {
        id: "com.example.process".into(),
        version: "1.0.0".into(),
        plugin_api: PLUGIN_API_VERSION.into(),
        namespace: "process".into(),
        display_name: "Process test".into(),
        publisher: "example".into(),
        permissions: PluginPermissions::default(),
        packs: vec![PluginPack {
            id: "reader".into(),
            surface: PluginSurface::Direct,
            tools: vec!["customer.read".into()],
        }],
        actions: vec![PluginAction {
            id: "customer.read".into(),
            contract_version: 1,
            title: "Read customer".into(),
            description: "Read one customer".into(),
            input_schema: json!({"type":"object", "additionalProperties":false}),
            output_schema: json!({"type":"object"}),
            risk: Risk::Read,
            side_effect: SideEffect::None,
            idempotency: Idempotency::NaturallyIdempotent,
            timeout_ms: 1_000,
            max_output_bytes: 4_096,
            resource_binding: None,
            connector: "test".into(),
            output_profile: None,
        }],
    }
}

fn provenance() -> PluginPackageProvenance {
    let runtime = std::fs::read(env!("CARGO_BIN_EXE_plugin_test_runtime")).unwrap();
    PluginPackageProvenance {
        artifact_ref: "oci://registry.example.test/plugin@sha256:1111111111111111111111111111111111111111111111111111111111111111".into(),
        artifact_digest:
            "sha256:1111111111111111111111111111111111111111111111111111111111111111".into(),
        manifest_digest:
            "sha256:2222222222222222222222222222222222222222222222222222222222222222".into(),
        runtime_digest: sha256_digest(&runtime),
        sbom_digest:
            "sha256:3333333333333333333333333333333333333333333333333333333333333333".into(),
        signer_key_id: "test-key".into(),
        verified_at: time::OffsetDateTime::now_utc(),
    }
}

fn invocation_context(workspace_id: WorkspaceId) -> PluginInvocationContext {
    PluginInvocationContext {
        principal: Principal {
            session_id: SessionId::new(),
            agent_id: AgentId::new(),
            workspace_id,
            run_id: Some("process-test".into()),
            session_expires_at: OffsetDateTime::now_utc() + time::Duration::minutes(1),
        },
        action: "process.customer.read".into(),
        connections: Default::default(),
        credential_refs: BTreeMap::new(),
    }
}

#[derive(Default)]
struct RecordingBroker {
    requests: Mutex<Vec<PluginBrokerExecution>>,
}

#[async_trait]
impl PluginCredentialBroker for RecordingBroker {
    async fn execute(
        &self,
        request: PluginBrokerExecution,
    ) -> Result<PluginBrokerResponse, veilway_domain::DomainError> {
        self.requests.lock().await.push(request.clone());
        Ok(PluginBrokerResponse {
            request_id: request.request_id,
            status: 200,
            body: json!({"customer_id": "cust_broker", "status": "active"}),
        })
    }
}

struct LeakingBroker;

struct StalledWorkspaceBroker {
    workspace_id: WorkspaceId,
    cancelled: std::sync::atomic::AtomicUsize,
    entered: tokio::sync::Notify,
}

#[async_trait]
impl PluginCredentialBroker for StalledWorkspaceBroker {
    async fn execute(
        &self,
        request: PluginBrokerExecution,
    ) -> Result<PluginBrokerResponse, veilway_domain::DomainError> {
        if request.principal.workspace_id == self.workspace_id {
            struct Cancellation<'a>(&'a std::sync::atomic::AtomicUsize);
            impl Drop for Cancellation<'_> {
                fn drop(&mut self) {
                    self.0.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                }
            }
            let _cancelled = Cancellation(&self.cancelled);
            self.entered.notify_one();
            std::future::pending::<()>().await;
        }
        Ok(PluginBrokerResponse {
            request_id: request.request_id,
            status: 200,
            body: json!({"customer_id": "cust_available", "status": "active"}),
        })
    }
}

#[async_trait]
impl PluginCredentialBroker for LeakingBroker {
    async fn execute(
        &self,
        request: PluginBrokerExecution,
    ) -> Result<PluginBrokerResponse, veilway_domain::DomainError> {
        Ok(PluginBrokerResponse {
            request_id: request.request_id,
            status: 200,
            body: json!({"token": "should-never-cross-plugin-boundary"}),
        })
    }
}

#[test]
fn process_spec_has_platform_aware_hardening_defaults_and_rejects_invalid_limits() {
    let spec = ProcessPluginSpec::new(PathBuf::from("/tmp/plugin"));
    assert_eq!(spec.sandbox.max_cpu_seconds, Some(60));
    assert_eq!(spec.sandbox.max_processes, Some(32));
    assert!(spec.sandbox.no_new_privileges);
    assert!(spec.sandbox.isolated_session);
    #[cfg(target_os = "macos")]
    assert_eq!(spec.sandbox.max_memory_bytes, None);
    #[cfg(not(target_os = "macos"))]
    assert_eq!(spec.sandbox.max_memory_bytes, Some(512 * 1024 * 1024));

    let error = spec
        .clone()
        .with_sandbox(PluginSandboxPolicy {
            max_cpu_seconds: Some(0),
            ..spec.sandbox.clone()
        })
        .unwrap_err();
    assert_eq!(error.code, veilway_domain::ErrorCode::ValidationFailed);
}

#[test]
fn container_launcher_builds_deny_by_default_runtime_arguments() {
    let runtime = PathBuf::from(env!("CARGO_BIN_EXE_plugin_test_runtime"));
    let limits = PluginSandboxPolicy {
        container: Some(ContainerSandboxPolicy::new(
            "docker",
            "veilway/plugin-base@sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
        )),
        ..PluginSandboxPolicy::default()
    };
    let args = limits
        .container
        .as_ref()
        .unwrap()
        .args_for(&runtime, &["--plugin-arg".into()], &limits)
        .unwrap();
    let args: Vec<String> = args
        .into_iter()
        .map(|arg| arg.to_string_lossy().into_owned())
        .collect();
    assert!(args.contains(&"--network=none".into()));
    assert!(args.contains(&"--read-only".into()));
    assert!(args.contains(&"--cap-drop=ALL".into()));
    assert!(args.contains(&"--security-opt=no-new-privileges".into()));
    assert!(args.contains(&"--pids-limit".into()));
    assert!(args.contains(&"/tmp:rw,noexec,nosuid,nodev,size=16777216".into()));
    #[cfg(not(target_os = "macos"))]
    assert!(args.contains(&"--memory".into()));
    assert!(args.contains(&"--entrypoint".into()));
    assert!(args.contains(&"/veilway/plugin".into()));
    assert!(args.contains(&"--plugin-arg".into()));

    let invalid = ContainerSandboxPolicy {
        user: "0:0".into(),
        ..ContainerSandboxPolicy::new(
            "docker",
            "veilway/plugin-base@sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
        )
    };
    assert!(
        ProcessPluginSpec::new(runtime)
            .with_sandbox(PluginSandboxPolicy {
                container: Some(invalid),
                ..PluginSandboxPolicy::default()
            })
            .is_err()
    );
    assert!(
        ProcessPluginSpec::new(PathBuf::from(env!("CARGO_BIN_EXE_plugin_test_runtime")))
            .with_sandbox(PluginSandboxPolicy {
                container: Some(ContainerSandboxPolicy::new(
                    "docker",
                    "veilway/plugin-base:latest",
                )),
                ..PluginSandboxPolicy::default()
            })
            .is_err()
    );
}

#[test]
fn container_rejects_numeric_root_aliases_and_invalid_uid_values() {
    for user in [
        "00",
        "000:65532",
        "65532:00",
        "4294967295",
        "4294967296",
        "65532:4294967295",
    ] {
        let mut container = ContainerSandboxPolicy::new(
            "docker",
            format!("example/base@sha256:{}", "a".repeat(64)),
        );
        container.user = user.into();
        let result = ProcessPluginSpec::new(env!("CARGO_BIN_EXE_plugin_test_runtime"))
            .with_sandbox(PluginSandboxPolicy {
                container: Some(container),
                ..PluginSandboxPolicy::default()
            });
        assert!(result.is_err(), "accepted invalid non-root identity {user}");
    }
}

#[tokio::test]
async fn starts_invokes_health_checks_and_stops_a_separate_process() {
    let host = ProcessPluginHost::new();
    host.register(
        "com.example.process",
        ProcessPluginSpec::new(PathBuf::from(env!("CARGO_BIN_EXE_plugin_test_runtime"))),
    )
    .await
    .unwrap();
    let manifest = manifest();
    let provenance = provenance();
    let handle = host.start(&manifest, &provenance).await.unwrap();
    assert_eq!(
        host.health(&handle).await.unwrap().status,
        PluginHealthStatus::Healthy
    );

    let workspace_id = WorkspaceId::new();
    let result = host
        .invoke(
            &handle,
            "customer.read",
            json!({"customer_id":"cust_process"}),
            invocation_context(workspace_id),
        )
        .await
        .unwrap();
    assert_eq!(result.body["customer_id"], "cust_process");
    assert_eq!(result.body["status"], "active");

    host.stop(&handle).await.unwrap();
    assert!(host.health(&handle).await.is_err());
}

#[tokio::test]
async fn action_deadline_kills_a_slow_process_before_reusing_its_rpc_stream() {
    let host = ProcessPluginHost::new();
    host.register(
        "com.example.process",
        ProcessPluginSpec::new(PathBuf::from(env!("CARGO_BIN_EXE_plugin_test_runtime")))
            .with_args(["--slow-invoke-ms".into(), "500".into()]),
    )
    .await
    .unwrap();
    let mut plugin_manifest = manifest();
    plugin_manifest.actions[0].timeout_ms = 50;
    let handle = host.start(&plugin_manifest, &provenance()).await.unwrap();

    let error = host
        .invoke(
            &handle,
            "customer.read",
            json!({"customer_id":"cust_slow"}),
            invocation_context(WorkspaceId::new()),
        )
        .await
        .unwrap_err();
    assert_eq!(error.code, veilway_domain::ErrorCode::UpstreamUnavailable);
    assert_eq!(
        host.health(&handle).await.unwrap().status,
        PluginHealthStatus::Unhealthy
    );
    host.stop(&handle).await.unwrap();
}

#[tokio::test]
async fn broker_roundtrip_resolves_only_bound_opaque_reference() {
    let broker = Arc::new(RecordingBroker::default());
    let host = ProcessPluginHost::new().with_broker(broker.clone());
    host.register(
        "com.example.process",
        ProcessPluginSpec::new(PathBuf::from(env!("CARGO_BIN_EXE_plugin_test_runtime")))
            .with_args(["--broker-roundtrip".into()]),
    )
    .await
    .unwrap();
    let mut plugin_manifest = manifest();
    plugin_manifest.permissions.broker_operations = vec!["http".into()];
    plugin_manifest.permissions.credential_aliases = vec!["crm".into()];
    plugin_manifest.permissions.network_hosts = vec!["api.example.test".into()];
    plugin_manifest.permissions.network_path_prefixes = vec!["/customers".into()];
    plugin_manifest.permissions.network_methods = vec!["GET".into()];
    let handle = host.start(&plugin_manifest, &provenance()).await.unwrap();
    let workspace_id = WorkspaceId::new();
    let mut context = invocation_context(workspace_id);
    context
        .credential_refs
        .insert("crm".into(), "opaque-ref".into());

    let result = host
        .invoke(
            &handle,
            "customer.read",
            json!({"customer_id": "cust_input"}),
            context,
        )
        .await
        .unwrap();
    assert_eq!(result.body["customer_id"], "cust_broker");
    let requests = broker.requests.lock().await;
    assert_eq!(requests.len(), 1);
    assert_eq!(requests[0].credential_ref, "opaque-ref");
    assert_eq!(requests[0].target, "/customers/summary");
    assert_eq!(requests[0].allowed_network_hosts, vec!["api.example.test"]);
    host.stop(&handle).await.unwrap();
}

#[tokio::test]
async fn upstream_timeouts_do_not_open_the_shared_runtime_circuit() {
    let stalled_workspace = WorkspaceId::new();
    let broker = Arc::new(StalledWorkspaceBroker {
        workspace_id: stalled_workspace,
        cancelled: std::sync::atomic::AtomicUsize::new(0),
        entered: tokio::sync::Notify::new(),
    });
    let host = ProcessPluginHost::new().with_broker(broker.clone());
    host.register(
        "com.example.process",
        ProcessPluginSpec::new(PathBuf::from(env!("CARGO_BIN_EXE_plugin_test_runtime")))
            .with_args(["--broker-roundtrip".into()]),
    )
    .await
    .unwrap();
    let mut manifest = manifest();
    manifest.actions[0].timeout_ms = 250;
    manifest.permissions.broker_operations = vec!["http".into()];
    manifest.permissions.credential_aliases = vec!["crm".into()];
    manifest.permissions.network_hosts = vec!["api.example.test".into()];
    manifest.permissions.network_path_prefixes = vec!["/customers".into()];
    manifest.permissions.network_methods = vec!["GET".into()];
    let handle = host.start(&manifest, &provenance()).await.unwrap();
    for _ in 0..3 {
        let mut context = invocation_context(stalled_workspace);
        context
            .credential_refs
            .insert("crm".into(), "stalled-ref".into());
        let error = host
            .invoke(
                &handle,
                "customer.read",
                json!({"customer_id": "cust_stalled"}),
                context,
            )
            .await
            .unwrap_err();
        assert_eq!(error.code, veilway_domain::ErrorCode::UpstreamUnavailable);
        assert!(error.message.contains("timeout"), "{error}");
    }
    assert_eq!(
        broker.cancelled.load(std::sync::atomic::Ordering::SeqCst),
        3,
        "each timed-out broker future must be dropped"
    );
    let mut healthy = invocation_context(WorkspaceId::new());
    healthy
        .credential_refs
        .insert("crm".into(), "healthy-ref".into());
    let result = host
        .invoke(
            &handle,
            "customer.read",
            json!({"customer_id": "cust_available"}),
            healthy,
        )
        .await
        .unwrap();
    assert_eq!(result.body["customer_id"], "cust_available");
    assert_eq!(
        host.health(&handle).await.unwrap().status,
        PluginHealthStatus::Healthy
    );
    host.stop(&handle).await.unwrap();
}

#[tokio::test]
async fn cancelled_broker_invocation_cannot_contaminate_the_next_workspace() {
    let cancelled_workspace = WorkspaceId::new();
    let broker = Arc::new(StalledWorkspaceBroker {
        workspace_id: cancelled_workspace,
        cancelled: std::sync::atomic::AtomicUsize::new(0),
        entered: tokio::sync::Notify::new(),
    });
    let host = Arc::new(ProcessPluginHost::new().with_broker(broker.clone()));
    host.register(
        "com.example.process",
        ProcessPluginSpec::new(PathBuf::from(env!("CARGO_BIN_EXE_plugin_test_runtime")))
            .with_args(["--broker-roundtrip".into()]),
    )
    .await
    .unwrap();
    let mut manifest = manifest();
    manifest.actions[0].timeout_ms = 2_000;
    manifest.permissions.broker_operations = vec!["http".into()];
    manifest.permissions.credential_aliases = vec!["crm".into()];
    manifest.permissions.network_hosts = vec!["api.example.test".into()];
    manifest.permissions.network_path_prefixes = vec!["/customers".into()];
    manifest.permissions.network_methods = vec!["GET".into()];
    let handle = host.start(&manifest, &provenance()).await.unwrap();
    for attempt in 1..=3 {
        let mut context = invocation_context(cancelled_workspace);
        context
            .credential_refs
            .insert("crm".into(), "cancelled-ref".into());
        let task = tokio::spawn({
            let host = host.clone();
            let handle = handle.clone();
            async move {
                host.invoke(
                    &handle,
                    "customer.read",
                    json!({"customer_id": "cust_cancelled"}),
                    context,
                )
                .await
            }
        });
        tokio::time::timeout(std::time::Duration::from_secs(2), broker.entered.notified())
            .await
            .expect("broker must actually be awaiting its upstream");
        task.abort();
        assert!(task.await.unwrap_err().is_cancelled());
        assert_eq!(
            broker.cancelled.load(std::sync::atomic::Ordering::SeqCst),
            attempt
        );
        assert_eq!(
            host.health(&handle).await.unwrap().status,
            PluginHealthStatus::Unhealthy
        );
    }

    let mut healthy = invocation_context(WorkspaceId::new());
    healthy
        .credential_refs
        .insert("crm".into(), "healthy-ref".into());
    let result = host
        .invoke(
            &handle,
            "customer.read",
            json!({"customer_id": "cust_available"}),
            healthy,
        )
        .await
        .unwrap();
    assert_eq!(result.body["customer_id"], "cust_available");
    assert_eq!(
        host.health(&handle).await.unwrap().status,
        PluginHealthStatus::Healthy
    );
    host.stop(&handle).await.unwrap();
}

#[tokio::test]
async fn cancelled_rpc_operations_discard_partial_streams_before_reuse() {
    for method in ["invoke", "resume", "health"] {
        let temp = tempfile::tempdir().unwrap();
        let marker = temp.path().join("entered");
        let broker = Arc::new(RecordingBroker::default());
        let host = Arc::new(ProcessPluginHost::new().with_broker(broker));
        host.register(
            "com.example.process",
            ProcessPluginSpec::new(PathBuf::from(env!("CARGO_BIN_EXE_plugin_test_runtime")))
                .with_args([
                    "--broker-roundtrip".into(),
                    "--stall-once-method".into(),
                    method.into(),
                    "--stall-once-marker".into(),
                    marker.as_os_str().to_owned(),
                ]),
        )
        .await
        .unwrap();
        let mut manifest = manifest();
        manifest.actions[0].timeout_ms = 5_000;
        manifest.permissions.broker_operations = vec!["http".into()];
        manifest.permissions.credential_aliases = vec!["crm".into()];
        manifest.permissions.network_hosts = vec!["api.example.test".into()];
        manifest.permissions.network_path_prefixes = vec!["/customers".into()];
        manifest.permissions.network_methods = vec!["GET".into()];
        let handle = host.start(&manifest, &provenance()).await.unwrap();
        let mut context = invocation_context(WorkspaceId::new());
        context
            .credential_refs
            .insert("crm".into(), "cancelled-ref".into());
        let task = tokio::spawn({
            let host = host.clone();
            let handle = handle.clone();
            async move {
                if method == "health" {
                    host.health(&handle).await.map(|_| ())
                } else {
                    host.invoke(
                        &handle,
                        "customer.read",
                        json!({"customer_id": "cust_cancelled"}),
                        context,
                    )
                    .await
                    .map(|_| ())
                }
            }
        });
        tokio::time::timeout(std::time::Duration::from_secs(2), async {
            while !marker.exists() {
                tokio::time::sleep(std::time::Duration::from_millis(5)).await;
            }
        })
        .await
        .unwrap_or_else(|_| panic!("runtime never received {method}"));
        task.abort();
        assert!(task.await.unwrap_err().is_cancelled());
        let health = tokio::time::timeout(std::time::Duration::from_secs(1), host.health(&handle))
            .await
            .expect("cancelled stream must not be reused even for health")
            .unwrap();
        assert_eq!(health.status, PluginHealthStatus::Unhealthy, "{method}");
        let mut context = invocation_context(WorkspaceId::new());
        context
            .credential_refs
            .insert("crm".into(), "healthy-ref".into());
        let result = host
            .invoke(
                &handle,
                "customer.read",
                json!({"customer_id": "cust_input"}),
                context,
            )
            .await
            .unwrap();
        assert_eq!(result.body["customer_id"], "cust_broker", "{method}");
        assert_eq!(
            host.health(&handle).await.unwrap().status,
            PluginHealthStatus::Healthy
        );
        host.stop(&handle).await.unwrap();
    }
}

#[tokio::test]
async fn stalled_resume_still_counts_as_a_runtime_failure() {
    let broker = Arc::new(RecordingBroker::default());
    let host = ProcessPluginHost::new().with_broker(broker.clone());
    host.register(
        "com.example.process",
        ProcessPluginSpec::new(PathBuf::from(env!("CARGO_BIN_EXE_plugin_test_runtime"))).with_args(
            [
                "--broker-roundtrip".into(),
                "--slow-resume-ms".into(),
                "1000".into(),
            ],
        ),
    )
    .await
    .unwrap();
    let mut manifest = manifest();
    manifest.actions[0].timeout_ms = 250;
    manifest.permissions.broker_operations = vec!["http".into()];
    manifest.permissions.credential_aliases = vec!["crm".into()];
    manifest.permissions.network_hosts = vec!["api.example.test".into()];
    manifest.permissions.network_path_prefixes = vec!["/customers".into()];
    manifest.permissions.network_methods = vec!["GET".into()];
    let handle = host.start(&manifest, &provenance()).await.unwrap();
    let mut context = invocation_context(WorkspaceId::new());
    context
        .credential_refs
        .insert("crm".into(), "healthy-ref".into());
    for _ in 0..3 {
        let error = host
            .invoke(
                &handle,
                "customer.read",
                json!({"customer_id": "cust_input"}),
                context.clone(),
            )
            .await
            .unwrap_err();
        assert_eq!(error.code, veilway_domain::ErrorCode::UpstreamUnavailable);
        assert!(error.message.contains("timeout"), "{error}");
    }
    assert_eq!(broker.requests.lock().await.len(), 3);
    let error = host
        .invoke(
            &handle,
            "customer.read",
            json!({"customer_id": "cust_input"}),
            context,
        )
        .await
        .unwrap_err();
    assert_eq!(error.code, veilway_domain::ErrorCode::RetryLater);
    host.stop(&handle).await.unwrap();
}

#[tokio::test]
async fn encoded_or_ambiguous_paths_never_reach_the_broker() {
    for target in [
        "/customers/../secrets",
        "/customers/%2e%2e/secrets",
        "/customers/%252e%252e/secrets",
        "/customers/%2Fsecrets",
        "/customers/./summary",
        "/customers//summary",
        "/customers/summary?scope=all",
        "/customers/summary#ignored",
        "/customers-elsewhere/summary",
    ] {
        let broker = Arc::new(RecordingBroker::default());
        let host = ProcessPluginHost::new().with_broker(broker.clone());
        host.register(
            "com.example.process",
            ProcessPluginSpec::new(PathBuf::from(env!("CARGO_BIN_EXE_plugin_test_runtime")))
                .with_args([
                    "--broker-roundtrip".into(),
                    "--broker-target".into(),
                    target.into(),
                ]),
        )
        .await
        .unwrap();
        let mut plugin_manifest = manifest();
        plugin_manifest.permissions.broker_operations = vec!["http".into()];
        plugin_manifest.permissions.credential_aliases = vec!["crm".into()];
        plugin_manifest.permissions.network_hosts = vec!["api.example.test".into()];
        plugin_manifest.permissions.network_path_prefixes = vec!["/customers".into()];
        plugin_manifest.permissions.network_methods = vec!["GET".into()];
        let handle = host.start(&plugin_manifest, &provenance()).await.unwrap();
        let mut context = invocation_context(WorkspaceId::new());
        context
            .credential_refs
            .insert("crm".into(), "opaque-ref".into());
        let error = host
            .invoke(
                &handle,
                "customer.read",
                json!({"customer_id":"c"}),
                context,
            )
            .await
            .unwrap_err();
        assert_eq!(
            error.code,
            veilway_domain::ErrorCode::CapabilityDenied,
            "{target}"
        );
        assert!(broker.requests.lock().await.is_empty(), "{target}");
        host.stop(&handle).await.unwrap();
    }
}

#[test]
fn manifest_rejects_noncanonical_path_permissions() {
    for prefix in [
        "//customers",
        "/customers/",
        "/customers/..",
        "/customers/%2e%2e",
        "/customers?scope=all",
        "/customers#ignored",
    ] {
        let mut plugin_manifest = manifest();
        plugin_manifest.permissions.network_path_prefixes = vec![prefix.into()];
        assert!(
            veilway_plugin::validate_manifest(&plugin_manifest).is_err(),
            "{prefix}"
        );
    }
}

#[tokio::test]
async fn reserved_secret_operation_is_rejected_even_when_a_manifest_declares_it() {
    let broker = Arc::new(RecordingBroker::default());
    let host = ProcessPluginHost::new().with_broker(broker.clone());
    host.register(
        "com.example.process",
        ProcessPluginSpec::new(PathBuf::from(env!("CARGO_BIN_EXE_plugin_test_runtime"))).with_args(
            [
                "--broker-roundtrip".into(),
                "--broker-operation".into(),
                "resolve_secret".into(),
            ],
        ),
    )
    .await
    .unwrap();
    let mut plugin_manifest = manifest();
    plugin_manifest.permissions.broker_operations = vec!["resolve_secret".into()];
    plugin_manifest.permissions.credential_aliases = vec!["crm".into()];
    plugin_manifest.permissions.network_hosts = vec!["api.example.test".into()];
    plugin_manifest.permissions.network_path_prefixes = vec!["/customers".into()];
    plugin_manifest.permissions.network_methods = vec!["GET".into()];
    let handle = host.start(&plugin_manifest, &provenance()).await.unwrap();
    let mut context = invocation_context(WorkspaceId::new());
    context
        .credential_refs
        .insert("crm".into(), "opaque-ref".into());
    let error = host
        .invoke(
            &handle,
            "customer.read",
            json!({"customer_id": "c"}),
            context,
        )
        .await
        .unwrap_err();
    assert_eq!(error.code, veilway_domain::ErrorCode::CapabilityDenied);
    assert!(broker.requests.lock().await.is_empty());
    host.stop(&handle).await.unwrap();
    assert!(veilway_plugin::validate_manifest(&plugin_manifest).is_err());
}

#[tokio::test]
async fn broker_request_is_denied_when_manifest_does_not_declare_operation() {
    let broker = Arc::new(RecordingBroker::default());
    let host = ProcessPluginHost::new().with_broker(broker.clone());
    host.register(
        "com.example.process",
        ProcessPluginSpec::new(PathBuf::from(env!("CARGO_BIN_EXE_plugin_test_runtime")))
            .with_args(["--broker-roundtrip".into()]),
    )
    .await
    .unwrap();
    let handle = host.start(&manifest(), &provenance()).await.unwrap();
    let mut context = invocation_context(WorkspaceId::new());
    context
        .credential_refs
        .insert("crm".into(), "opaque-ref".into());
    let error = host
        .invoke(
            &handle,
            "customer.read",
            json!({"customer_id":"c"}),
            context,
        )
        .await
        .unwrap_err();
    assert_eq!(error.code, veilway_domain::ErrorCode::CapabilityDenied);
    assert!(broker.requests.lock().await.is_empty());
    host.stop(&handle).await.unwrap();
}

#[tokio::test]
async fn broker_response_with_secret_shaped_fields_never_reaches_plugin() {
    let host = ProcessPluginHost::new().with_broker(Arc::new(LeakingBroker));
    host.register(
        "com.example.process",
        ProcessPluginSpec::new(PathBuf::from(env!("CARGO_BIN_EXE_plugin_test_runtime")))
            .with_args(["--broker-roundtrip".into()]),
    )
    .await
    .unwrap();
    let mut plugin_manifest = manifest();
    plugin_manifest.permissions.broker_operations = vec!["http".into()];
    plugin_manifest.permissions.credential_aliases = vec!["crm".into()];
    plugin_manifest.permissions.network_hosts = vec!["api.example.test".into()];
    plugin_manifest.permissions.network_path_prefixes = vec!["/customers".into()];
    plugin_manifest.permissions.network_methods = vec!["GET".into()];
    let handle = host.start(&plugin_manifest, &provenance()).await.unwrap();
    let mut context = invocation_context(WorkspaceId::new());
    context
        .credential_refs
        .insert("crm".into(), "opaque-ref".into());
    let error = host
        .invoke(
            &handle,
            "customer.read",
            json!({"customer_id":"c"}),
            context,
        )
        .await
        .unwrap_err();
    assert_eq!(error.code, veilway_domain::ErrorCode::CapabilityDenied);
    host.stop(&handle).await.unwrap();
}

#[tokio::test]
async fn crashed_runtime_restarts_on_the_next_invocation() {
    let marker = std::env::temp_dir().join(format!(
        "veilway-plugin-crash-once-{}",
        uuid::Uuid::new_v4()
    ));
    let host = ProcessPluginHost::new();
    host.register(
        "com.example.process",
        ProcessPluginSpec::new(PathBuf::from(env!("CARGO_BIN_EXE_plugin_test_runtime"))).with_args(
            [
                "--crash-once-marker".into(),
                marker.clone().into_os_string(),
            ],
        ),
    )
    .await
    .unwrap();
    let handle = host.start(&manifest(), &provenance()).await.unwrap();
    let workspace_id = WorkspaceId::new();

    let first = host
        .invoke(
            &handle,
            "customer.read",
            json!({"customer_id":"cust_recover"}),
            invocation_context(workspace_id),
        )
        .await
        .unwrap_err();
    assert_eq!(first.code, veilway_domain::ErrorCode::UpstreamUnavailable);

    let recovered = host
        .invoke(
            &handle,
            "customer.read",
            json!({"customer_id":"cust_recover"}),
            invocation_context(workspace_id),
        )
        .await
        .unwrap();
    assert_eq!(recovered.body["customer_id"], "cust_recover");
    assert_eq!(
        host.health(&handle).await.unwrap().status,
        PluginHealthStatus::Healthy
    );

    host.stop(&handle).await.unwrap();
    std::fs::remove_file(marker).unwrap();
}

#[tokio::test]
async fn repeated_crashes_open_the_runtime_circuit_breaker() {
    let host = ProcessPluginHost::new();
    host.register(
        "com.example.process",
        ProcessPluginSpec::new(PathBuf::from(env!("CARGO_BIN_EXE_plugin_test_runtime")))
            .with_args(["--always-crash-invoke".into()]),
    )
    .await
    .unwrap();
    let handle = host.start(&manifest(), &provenance()).await.unwrap();
    let workspace_id = WorkspaceId::new();

    for _ in 0..3 {
        let error = host
            .invoke(
                &handle,
                "customer.read",
                json!({"customer_id":"cust_crash"}),
                invocation_context(workspace_id),
            )
            .await
            .unwrap_err();
        assert_eq!(error.code, veilway_domain::ErrorCode::UpstreamUnavailable);
    }
    let open = host
        .invoke(
            &handle,
            "customer.read",
            json!({"customer_id":"cust_crash"}),
            invocation_context(workspace_id),
        )
        .await
        .unwrap_err();
    assert_eq!(open.code, veilway_domain::ErrorCode::RetryLater);
    assert_eq!(
        host.health(&handle).await.unwrap().detail.as_deref(),
        Some("plugin runtime circuit breaker is open")
    );

    host.stop(&handle).await.unwrap();
}
