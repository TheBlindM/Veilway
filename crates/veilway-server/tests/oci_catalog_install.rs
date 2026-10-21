//! The management API selects an OCI catalog entry and independently admits
//! its digest-pinned, publisher-signed package. No plugin execution is needed.
#[path = "../../veilway-transport/tests/support/agent_identity.rs"]
mod agent_identity;
#[path = "support/agent_startup.rs"]
mod agent_startup;

use base64::Engine;
use ed25519_dalek::{Signer, SigningKey};
use serde_json::{Value, json};
use std::{collections::BTreeMap, sync::Arc};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tower::ServiceExt;
use veilway_plugin::{
    OciRegistryConfig, OciRegistryPackageSource, PluginArtifactDescriptor, PluginManifest,
    PluginPackageEnvelope, PluginSignature, PluginTrustStore, SignedOciPluginCatalogSource,
    catalog_signing_payload, package_signing_payload, sha256_digest,
};

const ADMIN: &str = "catalog-test-admin-01234567890123456789";
const PLUGIN: &str = "com.veilway.redis";
const CATALOG_TYPE: &str = "application/vnd.veilway.plugin.catalog.v1+json";
const SIGNATURE_TYPE: &str = "application/vnd.veilway.plugin.catalog.signature.v1+json";
const ATTESTATION_TYPE: &str = "application/vnd.veilway.plugin.attestation.v1+json";

struct Registry {
    endpoint: String,
    digest: String,
    catalog_trust: PluginTrustStore,
    package_trust: PluginTrustStore,
    task: tokio::task::JoinHandle<()>,
}

impl Drop for Registry {
    fn drop(&mut self) {
        self.task.abort();
    }
}

fn signature(key: &SigningKey, key_id: &str, payload: &[u8]) -> PluginSignature {
    PluginSignature {
        key_id: key_id.into(),
        algorithm: "ed25519".into(),
        value: base64::engine::general_purpose::STANDARD.encode(key.sign(payload).to_bytes()),
    }
}

fn trust(key: &SigningKey, key_id: &str) -> PluginTrustStore {
    let mut trust = PluginTrustStore::new();
    trust
        .add_ed25519_key(key_id, key.verifying_key().as_bytes())
        .unwrap();
    trust
}

impl Registry {
    async fn new(mismatched_catalog: bool) -> Self {
        let manifest: PluginManifest =
            serde_json::from_str(include_str!("../../../plugins/redis/manifest.json")).unwrap();
        let runtime = b"test runtime is never executed".to_vec();
        let sbom = br#"{"bomFormat":"CycloneDX","specVersion":"1.5"}"#.to_vec();
        let main = serde_json::to_vec(&json!({"schemaVersion":2,"layers":[
            {"mediaType":"application/vnd.veilway.plugin.file.v1", "digest":sha256_digest(&runtime), "size":runtime.len(), "annotations":{"org.opencontainers.image.title":"plugin"}},
            {"mediaType":"application/vnd.veilway.plugin.file.v1", "digest":sha256_digest(&sbom), "size":sbom.len(), "annotations":{"org.opencontainers.image.title":"sbom.json"}}
        ]})).unwrap();
        let digest = sha256_digest(&main);
        let artifact = PluginArtifactDescriptor {
            reference: format!("oci://registry.test/veilway/{PLUGIN}@{digest}"),
            artifact_digest: digest.clone(),
            manifest_digest: sha256_digest(&serde_json::to_vec(&manifest).unwrap()),
            runtime_digest: sha256_digest(&runtime),
            sbom_digest: sha256_digest(&sbom),
        };
        let publisher_key = SigningKey::from_bytes(&[72; 32]);
        let package = serde_json::to_vec(&PluginPackageEnvelope {
            signature: signature(
                &publisher_key,
                "publisher",
                &package_signing_payload(&manifest, &artifact).unwrap(),
            ),
            manifest: manifest.clone(),
            artifact,
        })
        .unwrap();
        let attestation = serde_json::to_vec(&json!({"schemaVersion":2, "artifactType":ATTESTATION_TYPE, "layers":[{
            "mediaType":"application/vnd.veilway.plugin.file.v1", "digest":sha256_digest(&package), "size":package.len(),
            "annotations":{"org.opencontainers.image.title":"package.json"}
        }]})).unwrap();
        let referrers = serde_json::to_vec(&json!({"schemaVersion":2, "manifests":[{
            "mediaType":"application/vnd.oci.image.manifest.v1+json", "artifactType":ATTESTATION_TYPE,
            "digest":sha256_digest(&attestation), "size":attestation.len()
        }]})).unwrap();
        let mut catalog_manifest = manifest;
        if mismatched_catalog {
            catalog_manifest.actions[0].description = "Different reviewed behavior".into();
        }
        let index = serde_json::to_vec(&json!({
            "expires_at":(time::OffsetDateTime::now_utc() + time::Duration::days(1)).format(&time::format_description::well_known::Rfc3339).unwrap(),
            "plugins":[{"id":catalog_manifest.id,"version":catalog_manifest.version,"namespace":catalog_manifest.namespace,
            "display_name":catalog_manifest.display_name,"publisher":catalog_manifest.publisher,"description":"Cache reader","categories":["cache"],
            "artifact_digest":digest,"manifest":catalog_manifest}]
        })).unwrap();
        let catalog_key = SigningKey::from_bytes(&[71; 32]);
        let catalog_signature = serde_json::to_vec(&signature(
            &catalog_key,
            "catalog",
            &catalog_signing_payload(&index),
        ))
        .unwrap();
        let catalog_oci = serde_json::to_vec(&json!({
            "schemaVersion":2,"mediaType":"application/vnd.oci.image.manifest.v1+json", "artifactType":CATALOG_TYPE,
            "config":{"mediaType":"application/vnd.oci.empty.v1+json","digest":sha256_digest(b"{}"),"size":2,"data":"e30="},
            "layers":[{"mediaType":CATALOG_TYPE,"digest":sha256_digest(&index),"size":index.len()},
            {"mediaType":SIGNATURE_TYPE,"digest":sha256_digest(&catalog_signature),"size":catalog_signature.len()}]
        })).unwrap();
        let mut routes = BTreeMap::from([
            (format!("/v2/veilway/{PLUGIN}/manifests/{digest}"), main),
            (
                format!("/v2/veilway/{PLUGIN}/referrers/{digest}"),
                referrers,
            ),
            (
                format!(
                    "/v2/veilway/{PLUGIN}/manifests/{}",
                    sha256_digest(&attestation)
                ),
                attestation,
            ),
            ("/v2/veilway/catalog/manifests/stable".into(), catalog_oci),
        ]);
        for (repository, blob) in [
            (format!("veilway/{PLUGIN}"), runtime),
            (format!("veilway/{PLUGIN}"), sbom),
            (format!("veilway/{PLUGIN}"), package),
            ("veilway/catalog".into(), index),
            ("veilway/catalog".into(), catalog_signature),
        ] {
            routes.insert(
                format!("/v2/{repository}/blobs/{}", sha256_digest(&blob)),
                blob,
            );
        }
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let endpoint = format!("http://{}", listener.local_addr().unwrap());
        let routes = Arc::new(routes);
        let task = tokio::spawn(async move {
            let mut connections = tokio::task::JoinSet::new();
            loop {
                let (mut socket, _) = listener.accept().await.unwrap();
                let routes = routes.clone();
                connections.spawn(async move {
                    let mut request = Vec::new();
                    while !request.ends_with(b"\r\n\r\n") {
                        request.push(socket.read_u8().await.unwrap());
                        assert!(request.len() < 8192);
                    }
                    let request = String::from_utf8(request).unwrap();
                    let path = request.split_whitespace().nth(1).unwrap();
                    let (status, body) = routes.get(path).map(|body| ("200 OK",body.as_slice())).unwrap_or(("404 Not Found",b""));
                    let _ = socket.write_all(format!("HTTP/1.1 {status}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",body.len()).as_bytes()).await;
                    let _ = socket.write_all(body).await;
                });
            }
        });
        Self {
            endpoint,
            digest,
            catalog_trust: trust(&catalog_key, "catalog"),
            package_trust: trust(&publisher_key, "publisher"),
            task,
        }
    }

    async fn app(&self, package_dir: &std::path::Path) -> axum::Router {
        let store = Arc::new(veilway_persistence::SqliteStore::new(
            veilway_persistence::connect_and_migrate("sqlite::memory:")
                .await
                .unwrap(),
        ));
        let authorizer = Arc::new(veilway_policy::CapabilityAuthorizer::new(store.clone()));
        let gateway = Arc::new(veilway_mcp::McpGateway::new(
            Arc::new(veilway_mcp::StoreToolCatalog::new(
                store.clone(),
                store.clone(),
            )),
            authorizer.clone(),
            Arc::new(veilway_mcp::FixedActionExecutor::new(Arc::new(
                veilway_credential::MockCredentialProvider::new(),
            ))),
            store.clone(),
        ));
        let plugins = Arc::new(veilway_plugin::PluginRegistry::persistent(
            Arc::new(veilway_plugin::MockPluginHost::new()),
            store.clone(),
        ));
        plugins.restore().await.unwrap();
        veilway_transport::build_router(veilway_transport::AppState {
            agent_auth: agent_identity::agent_auth("https://gateway.test", 30),
            store: store.clone(),
            gateway,
            authorizer,
            audit: store,
            proxy: Arc::new(veilway_proxy::ProxyService::new()),
            proxy_credential: Arc::new(veilway_credential::MockCredentialProvider::new()),
            plugins,
            plugin_catalog: Some(Arc::new(
                SignedOciPluginCatalogSource::new(
                    OciRegistryConfig::new(&self.endpoint, "veilway/catalog")
                        .allow_insecure_http(true),
                    "stable",
                    self.catalog_trust.clone(),
                )
                .await
                .unwrap(),
            )),
            plugin_packages: Some(Arc::new(
                OciRegistryPackageSource::new(
                    package_dir,
                    self.package_trust.clone(),
                    OciRegistryConfig::new(&self.endpoint, "veilway").allow_insecure_http(true),
                )
                .unwrap(),
            )),
            admin_auth: veilway_transport::admin_auth::AdminAuth::bootstrap(ADMIN),
        })
    }
}

async fn request(app: &axum::Router, method: &str, path: &str, body: Value) -> (u16, Value) {
    let response = app
        .clone()
        .oneshot(
            axum::http::Request::builder()
                .method(method)
                .uri(path)
                .header("authorization", format!("Bearer {ADMIN}"))
                .header("content-type", "application/json")
                .body(axum::body::Body::from(body.to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    let status = response.status().as_u16();
    let body = axum::body::to_bytes(response.into_body(), 1024 * 1024)
        .await
        .unwrap();
    (status, serde_json::from_slice(&body).unwrap())
}

#[tokio::test]
async fn oci_catalog_selection_installs_a_verified_package_without_enabling_it() {
    let registry = Registry::new(false).await;
    let directory = tempfile::tempdir().unwrap();
    let app = registry.app(directory.path()).await;
    let (status, catalog) =
        request(&app, "GET", "/api/v1/plugin-catalog?q=cache", Value::Null).await;
    assert_eq!(status, 200);
    assert_eq!(catalog[0]["id"], PLUGIN);
    assert!(catalog[0]["installed"].is_null());
    let path = format!("/api/v1/plugin-catalog/{PLUGIN}/install");
    let (status, _) = request(
        &app,
        "POST",
        &path,
        json!({"artifact_digest":format!("sha256:{}","0".repeat(64))}),
    )
    .await;
    assert_eq!(status, 400);
    let (_, catalog) = request(&app, "GET", "/api/v1/plugin-catalog", Value::Null).await;
    assert!(catalog[0]["installed"].is_null());
    let (status, installed) = request(
        &app,
        "POST",
        &path,
        json!({"artifact_digest":registry.digest}),
    )
    .await;
    assert_eq!(status, 201, "{installed}");
    assert_eq!(installed["lifecycle"], "installed");
    assert_eq!(installed["security"]["status"], "verified");
    let (_, catalog) = request(&app, "GET", "/api/v1/plugin-catalog", Value::Null).await;
    assert_eq!(catalog[0]["installed"]["lifecycle"], "installed");
    assert_eq!(catalog[0]["installed"]["security"]["status"], "verified");
}

#[tokio::test]
async fn independently_signed_catalog_and_package_must_describe_the_same_plugin() {
    let registry = Registry::new(true).await;
    let directory = tempfile::tempdir().unwrap();
    let app = registry.app(directory.path()).await;
    let (status, error) = request(
        &app,
        "POST",
        &format!("/api/v1/plugin-catalog/{PLUGIN}/install"),
        json!({"artifact_digest":registry.digest}),
    )
    .await;
    assert_eq!(status, 403, "{error}");
    assert_eq!(error["error"]["code"], "CAPABILITY_DENIED");
    let (_, catalog) = request(&app, "GET", "/api/v1/plugin-catalog", Value::Null).await;
    assert_eq!(catalog[0]["installed"]["security"]["status"], "quarantined");
    assert_ne!(catalog[0]["installed"]["lifecycle"], "enabled");
}

#[tokio::test]
async fn complete_oci_catalog_configuration_loads_the_signed_source_at_server_startup() {
    let registry = Registry::new(false).await;
    let keys = json!({"catalog":base64::engine::general_purpose::STANDARD.encode(SigningKey::from_bytes(&[71;32]).verifying_key().as_bytes())});
    for (reference, expected) in [
        ("stable", "Error: invalid socket address"),
        (
            "missing",
            "Error: RESOURCE_NOT_FOUND: OCI catalog manifest was not found",
        ),
    ] {
        let output = tokio::time::timeout(
            std::time::Duration::from_secs(5),
            tokio::process::Command::new(env!("CARGO_BIN_EXE_veilway-server"))
                .env_clear()
                .envs(agent_startup::env())
                .env("VEILWAY_AGENT_AUDIENCE", "https://gateway.test")
                .env("VEILWAY_ADMIN_TOKEN", ADMIN)
                .env("VEILWAY_DATABASE_URL", "sqlite::memory:")
                .env("VEILWAY_LISTEN_ADDR", "invalid-listen-address")
                .env("VEILWAY_PLUGIN_CATALOG_OCI_URL", &registry.endpoint)
                .env("VEILWAY_PLUGIN_CATALOG_OCI_REPOSITORY", "veilway/catalog")
                .env("VEILWAY_PLUGIN_CATALOG_OCI_REFERENCE", reference)
                .env("VEILWAY_PLUGIN_CATALOG_ALLOW_INSECURE_HTTP", "true")
                .env("VEILWAY_PLUGIN_CATALOG_TRUST_KEYS_JSON", keys.to_string())
                .stdin(std::process::Stdio::null())
                .kill_on_drop(true)
                .output(),
        )
        .await
        .expect("server startup must be bounded")
        .unwrap();
        assert!(!output.status.success());
        assert_eq!(String::from_utf8(output.stderr).unwrap().trim(), expected);
    }
}
