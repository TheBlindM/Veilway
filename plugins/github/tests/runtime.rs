use async_trait::async_trait;
use serde_json::json;
use std::collections::BTreeMap;
use std::sync::Arc;
use time::OffsetDateTime;
use tokio::sync::Mutex;
use veilway_domain::{AgentId, Principal, SessionId, WorkspaceId};
use veilway_plugin::{
    PLUGIN_API_VERSION, PluginBrokerExecution, PluginBrokerResponse, PluginCredentialBroker,
    PluginHost, PluginInvocationContext, PluginManifest, PluginPackageProvenance,
    ProcessPluginHost, ProcessPluginSpec, sha256_digest,
};

#[derive(Default)]
struct Broker {
    requests: Mutex<Vec<PluginBrokerExecution>>,
}

#[async_trait]
impl PluginCredentialBroker for Broker {
    async fn execute(
        &self,
        request: PluginBrokerExecution,
    ) -> Result<PluginBrokerResponse, veilway_domain::DomainError> {
        self.requests.lock().await.push(request.clone());
        Ok(PluginBrokerResponse {
            request_id: request.request_id,
            status: 200,
            body: json!({
                "id": 42,
                "full_name": "acme/widget",
                "private": true,
                "default_branch": "main"
            }),
        })
    }
}

fn context() -> PluginInvocationContext {
    PluginInvocationContext {
        principal: Principal {
            session_id: SessionId::new(),
            agent_id: AgentId::new(),
            workspace_id: WorkspaceId::new(),
            run_id: Some("github-plugin-test".into()),
            session_expires_at: OffsetDateTime::now_utc() + time::Duration::minutes(1),
        },
        action: "github.repository.read".into(),
        connections: Default::default(),
        credential_refs: BTreeMap::from([(String::from("github"), String::from("opaque-ref"))]),
    }
}

fn provenance(manifest: &PluginManifest, runtime: &[u8]) -> PluginPackageProvenance {
    let manifest_bytes = serde_json::to_vec(manifest).unwrap();
    PluginPackageProvenance {
        artifact_ref: format!(
            "oci://registry.example.test/veilway/github@{}",
            "sha256:1111111111111111111111111111111111111111111111111111111111111111"
        ),
        artifact_digest: "sha256:1111111111111111111111111111111111111111111111111111111111111111"
            .into(),
        manifest_digest: sha256_digest(&manifest_bytes),
        runtime_digest: sha256_digest(runtime),
        sbom_digest: "sha256:2222222222222222222222222222222222222222222222222222222222222222"
            .into(),
        signer_key_id: "test-key".into(),
        verified_at: OffsetDateTime::now_utc(),
    }
}

#[tokio::test]
async fn github_plugin_runs_out_of_process_and_uses_broker() {
    let manifest: PluginManifest = serde_json::from_str(
        &std::fs::read_to_string(concat!(env!("CARGO_MANIFEST_DIR"), "/manifest.json")).unwrap(),
    )
    .unwrap();
    assert_eq!(manifest.plugin_api, PLUGIN_API_VERSION);
    let runtime_path = std::env::var_os("CARGO_BIN_EXE_veilway_plugin_github")
        .map(std::path::PathBuf::from)
        .unwrap_or_else(|| {
            std::env::current_exe()
                .unwrap()
                .parent()
                .unwrap()
                .parent()
                .unwrap()
                .join("veilway-plugin-github")
        });
    let runtime = std::fs::read(&runtime_path).unwrap();
    let broker = Arc::new(Broker::default());
    let host = ProcessPluginHost::new().with_broker(broker.clone());
    host.register(&manifest.id, ProcessPluginSpec::new(runtime_path))
        .await
        .unwrap();
    let handle = host
        .start(&manifest, &provenance(&manifest, &runtime))
        .await
        .unwrap();
    let result = host
        .invoke(
            &handle,
            "repository.read",
            json!({"owner":"acme", "repo":"widget"}),
            context(),
        )
        .await
        .unwrap();
    assert_eq!(result.body["id"], 42);
    assert_eq!(result.body["full_name"], "acme/widget");
    assert_eq!(result.body["private"], true);
    assert!(result.body.get("token").is_none());
    let requests = broker.requests.lock().await;
    assert_eq!(requests[0].target, "/repos/acme/widget");
    assert_eq!(requests[0].credential_ref, "opaque-ref");
    host.stop(&handle).await.unwrap();
}
