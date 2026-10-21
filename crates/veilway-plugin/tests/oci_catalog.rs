use base64::Engine;
use ed25519_dalek::{Signer, SigningKey};
use serde_json::{Value, json};
use std::{
    collections::BTreeMap,
    sync::{
        Arc, RwLock,
        atomic::{AtomicBool, Ordering},
    },
    time::Duration,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use veilway_plugin::{
    OciRegistryConfig, PluginCatalogSource, PluginSignature, PluginTrustStore,
    SignedOciPluginCatalogSource, catalog_signing_payload, sha256_digest,
};

const REPOSITORY: &str = "veilway/catalog";
const INDEX_TYPE: &str = "application/vnd.veilway.plugin.catalog.v1+json";
const SIGNATURE_TYPE: &str = "application/vnd.veilway.plugin.catalog.signature.v1+json";

fn catalog() -> Value {
    let mut manifest: Value =
        serde_json::from_str(include_str!("../../../plugins/redis/manifest.json")).unwrap();
    manifest["version"] = json!("1.0.0");
    json!({"expires_at": (time::OffsetDateTime::now_utc() + time::Duration::days(1)).format(&time::format_description::well_known::Rfc3339).unwrap(), "plugins": [{
        "id": manifest["id"], "version": manifest["version"], "namespace": manifest["namespace"],
        "display_name": manifest["display_name"], "publisher": manifest["publisher"],
        "description": "Signed OCI cache reader", "categories": ["cache"],
        "artifact_digest": format!("sha256:{}", "a".repeat(64)), "manifest": manifest
    }]})
}

struct Artifact {
    manifest: Vec<u8>,
    blobs: BTreeMap<String, Vec<u8>>,
    trust: PluginTrustStore,
}
impl Artifact {
    fn new(index: Value) -> Self {
        let index = serde_json::to_vec(&index).unwrap();
        let key = SigningKey::from_bytes(&[71; 32]);
        let mut trust = PluginTrustStore::new();
        trust
            .add_ed25519_key("catalog", key.verifying_key().as_bytes())
            .unwrap();
        let signature = serde_json::to_vec(&PluginSignature {
            key_id: "catalog".into(),
            algorithm: "ed25519".into(),
            value: base64::engine::general_purpose::STANDARD
                .encode(key.sign(&catalog_signing_payload(&index)).to_bytes()),
        })
        .unwrap();
        let manifest = serde_json::to_vec(&json!({
            "schemaVersion": 2, "mediaType": "application/vnd.oci.image.manifest.v1+json",
            "artifactType": INDEX_TYPE,
            "config": {"mediaType":"application/vnd.oci.empty.v1+json", "digest": sha256_digest(b"{}"), "size":2, "data":"e30="},
            "layers": [
                {"mediaType":INDEX_TYPE, "digest":sha256_digest(&index), "size":index.len()},
                {"mediaType":SIGNATURE_TYPE, "digest":sha256_digest(&signature), "size":signature.len()}
            ]
        })).unwrap();
        Self {
            manifest,
            blobs: BTreeMap::from([
                (sha256_digest(&index), index),
                (sha256_digest(&signature), signature),
            ]),
            trust,
        }
    }
}

struct Registry {
    endpoint: String,
    task: tokio::task::JoinHandle<()>,
    routes: Arc<RwLock<BTreeMap<String, Vec<u8>>>>,
    stall: Arc<AtomicBool>,
    request_started: Arc<tokio::sync::Notify>,
}
impl Drop for Registry {
    fn drop(&mut self) {
        self.task.abort();
    }
}
impl Registry {
    async fn new(artifact: &Artifact) -> Self {
        let mut routes = BTreeMap::from([
            (
                format!("/v2/{REPOSITORY}/manifests/stable"),
                artifact.manifest.clone(),
            ),
            (
                format!(
                    "/v2/{REPOSITORY}/manifests/{}",
                    sha256_digest(&artifact.manifest)
                ),
                artifact.manifest.clone(),
            ),
        ]);
        for (digest, bytes) in &artifact.blobs {
            routes.insert(format!("/v2/{REPOSITORY}/blobs/{digest}"), bytes.clone());
        }
        let routes = Arc::new(RwLock::new(routes));
        let shared = routes.clone();
        let stall = Arc::new(AtomicBool::new(false));
        let stall_request = stall.clone();
        let request_started = Arc::new(tokio::sync::Notify::new());
        let started = request_started.clone();
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let endpoint = format!("http://{}", listener.local_addr().unwrap());
        let task = tokio::spawn(async move {
            let mut connections = tokio::task::JoinSet::new();
            loop {
                let (mut socket, _) = listener.accept().await.unwrap();
                let routes = routes.clone();
                let stall = stall_request.clone();
                let started = started.clone();
                connections.spawn(async move {
                    let mut request = Vec::new();
                    while !request.ends_with(b"\r\n\r\n") {
                        request.push(socket.read_u8().await.unwrap());
                        assert!(request.len() <= 8192);
                    }
                    let request = String::from_utf8(request).unwrap();
                    let path = request.split_whitespace().nth(1).unwrap();
                    if stall.load(Ordering::SeqCst) {
                        started.notify_one();
                        std::future::pending::<()>().await;
                    }
                    let body = routes.read().unwrap().get(path).cloned();
                    let (status, body) = body
                        .as_ref()
                        .map(|b| ("200 OK", b.as_slice()))
                        .unwrap_or(("404 Not Found", b""));
                    let header = format!(
                        "HTTP/1.1 {status}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                        body.len()
                    );
                    let _ = socket.write_all(header.as_bytes()).await;
                    let _ = socket.write_all(body).await;
                });
            }
        });
        Self {
            endpoint,
            task,
            routes: shared,
            stall,
            request_started,
        }
    }
    fn config(&self) -> OciRegistryConfig {
        OciRegistryConfig::new(&self.endpoint, REPOSITORY).allow_insecure_http(true)
    }
    fn replace(&self, artifact: &Artifact) {
        let mut routes = self.routes.write().unwrap();
        routes.clear();
        routes.insert(
            format!("/v2/{REPOSITORY}/manifests/stable"),
            artifact.manifest.clone(),
        );
        for (digest, bytes) in &artifact.blobs {
            routes.insert(format!("/v2/{REPOSITORY}/blobs/{digest}"), bytes.clone());
        }
    }
}

#[tokio::test]
async fn signed_oci_catalog_reads_distribution_manifest_and_verified_blobs() {
    let artifact = Artifact::new(catalog());
    let registry = Registry::new(&artifact).await;
    let source = SignedOciPluginCatalogSource::new(registry.config(), "stable", artifact.trust)
        .await
        .unwrap();
    let entries = source.list(Some("cache")).await.unwrap();
    assert_eq!(entries.len(), 1);
    assert_eq!(entries[0].id, "com.veilway.redis");
    assert_eq!(entries[0].version, "1.0.0");
    assert!(source.get("com.example.missing").await.unwrap().is_none());
}

#[tokio::test]
async fn digest_pinned_catalog_rejects_a_different_registry_manifest() {
    let artifact = Artifact::new(catalog());
    let registry = Registry::new(&artifact).await;
    let digest = sha256_digest(&artifact.manifest);
    let source =
        SignedOciPluginCatalogSource::new(registry.config(), &digest, artifact.trust.clone())
            .await
            .unwrap();
    assert_eq!(source.list(None).await.unwrap().len(), 1);
    registry.routes.write().unwrap().insert(
        format!("/v2/{REPOSITORY}/manifests/{digest}"),
        b"{}".to_vec(),
    );
    assert!(
        SignedOciPluginCatalogSource::new(registry.config(), &digest, artifact.trust)
            .await
            .is_err()
    );
}

#[tokio::test]
async fn catalog_blob_and_signature_are_verified_independently() {
    for mode in ["blob", "signature", "trust", "expiry"] {
        let mut document = catalog();
        if mode == "expiry" {
            document["expires_at"] = json!("2000-01-01T00:00:00Z");
        }
        let mut artifact = Artifact::new(document);
        if mode == "blob" {
            artifact.blobs.values_mut().next().unwrap().push(b' ');
        }
        if mode == "signature" {
            let mut manifest: Value = serde_json::from_slice(&artifact.manifest).unwrap();
            let signature_digest = manifest["layers"][1]["digest"].as_str().unwrap().to_owned();
            let mut signature: Value =
                serde_json::from_slice(&artifact.blobs[&signature_digest]).unwrap();
            signature["value"] = json!(base64::engine::general_purpose::STANDARD.encode([0; 64]));
            let bytes = serde_json::to_vec(&signature).unwrap();
            manifest["layers"][1]["digest"] = json!(sha256_digest(&bytes));
            manifest["layers"][1]["size"] = json!(bytes.len());
            artifact.blobs.insert(sha256_digest(&bytes), bytes);
            artifact.manifest = serde_json::to_vec(&manifest).unwrap();
        }
        let registry = Registry::new(&artifact).await;
        let trust = if mode == "trust" {
            PluginTrustStore::new()
        } else {
            artifact.trust
        };
        assert!(
            SignedOciPluginCatalogSource::new(registry.config(), "stable", trust)
                .await
                .is_err(),
            "accepted {mode}"
        );
    }
}

#[tokio::test]
async fn artifact_contract_rejects_ambiguous_or_unbounded_descriptors() {
    for mode in [
        "type",
        "duplicate",
        "extra",
        "path_digest",
        "size",
        "config",
        "embedded",
    ] {
        let mut artifact = Artifact::new(catalog());
        let mut manifest: Value = serde_json::from_slice(&artifact.manifest).unwrap();
        match mode {
            "type" => manifest["artifactType"] = json!("application/vnd.example.unrelated"),
            "duplicate" => manifest["layers"][1] = manifest["layers"][0].clone(),
            "extra" => {
                manifest["layers"].as_array_mut().unwrap().push(json!({}));
            }
            "path_digest" => manifest["layers"][0]["digest"] = json!("../../private"),
            "size" => manifest["layers"][0]["size"] = json!(2 * 1024 * 1024 + 1),
            "config" => manifest["config"]["digest"] = json!(format!("sha256:{}", "0".repeat(64))),
            "embedded" => manifest["layers"][0]["data"] = json!("e30="),
            _ => unreachable!(),
        }
        artifact.manifest = serde_json::to_vec(&manifest).unwrap();
        let registry = Registry::new(&artifact).await;
        assert!(
            SignedOciPluginCatalogSource::new(registry.config(), "stable", artifact.trust)
                .await
                .is_err(),
            "accepted {mode}"
        );
    }
}

#[tokio::test]
async fn refresh_failure_never_returns_stale_metadata_and_can_recover() {
    let artifact = Artifact::new(catalog());
    let registry = Registry::new(&artifact).await;
    let source =
        SignedOciPluginCatalogSource::new(registry.config(), "stable", artifact.trust.clone())
            .await
            .unwrap();
    registry.routes.write().unwrap().clear();
    assert_eq!(
        source.list(None).await.unwrap().len(),
        1,
        "unexpired cache remains usable"
    );
    tokio::time::pause();
    tokio::time::advance(Duration::from_secs(301)).await;
    tokio::time::resume();
    assert!(
        source.list(None).await.is_err(),
        "refresh failure must not extend the old lease"
    );
    let mut next = catalog();
    next["plugins"][0]["artifact_digest"] = json!(format!("sha256:{}", "b".repeat(64)));
    registry.replace(&Artifact::new(next));
    assert_eq!(
        source
            .get("com.veilway.redis")
            .await
            .unwrap()
            .unwrap()
            .artifact_digest,
        format!("sha256:{}", "b".repeat(64))
    );
}

#[tokio::test]
async fn cancelled_catalog_refresh_releases_the_refresh_lock() {
    let artifact = Artifact::new(catalog());
    let registry = Registry::new(&artifact).await;
    let source = Arc::new(
        SignedOciPluginCatalogSource::new(registry.config(), "stable", artifact.trust)
            .await
            .unwrap(),
    );
    tokio::time::pause();
    tokio::time::advance(Duration::from_secs(301)).await;
    tokio::time::resume();
    registry.stall.store(true, Ordering::SeqCst);
    let pending_source = source.clone();
    let request = tokio::spawn(async move { pending_source.list(None).await });
    tokio::time::timeout(Duration::from_secs(2), registry.request_started.notified())
        .await
        .unwrap();
    request.abort();
    assert!(request.await.unwrap_err().is_cancelled());
    registry.stall.store(false, Ordering::SeqCst);
    let mut next = catalog();
    next["plugins"][0]["artifact_digest"] = json!(format!("sha256:{}", "c".repeat(64)));
    registry.replace(&Artifact::new(next));
    let entry = tokio::time::timeout(Duration::from_secs(2), source.get("com.veilway.redis"))
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    assert_eq!(entry.artifact_digest, format!("sha256:{}", "c".repeat(64)));
}

#[tokio::test]
async fn overflowing_chunked_manifest_is_rejected_before_the_server_closes() {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let endpoint = format!("http://{}", listener.local_addr().unwrap());
    let task = tokio::spawn(async move {
        let (mut socket, _) = listener.accept().await.unwrap();
        let mut request = Vec::new();
        while !request.ends_with(b"\r\n\r\n") {
            request.push(socket.read_u8().await.unwrap());
        }
        socket
            .write_all(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n10001\r\n")
            .await
            .unwrap();
        socket.write_all(&vec![b'x'; 65537]).await.unwrap();
        socket.write_all(b"\r\n").await.unwrap();
        std::future::pending::<()>().await;
    });
    let result = tokio::time::timeout(
        Duration::from_secs(2),
        SignedOciPluginCatalogSource::new(
            OciRegistryConfig::new(endpoint, REPOSITORY).allow_insecure_http(true),
            "stable",
            PluginTrustStore::new(),
        ),
    )
    .await;
    task.abort();
    let error = result
        .expect("streaming limit must fail without waiting for EOF")
        .err()
        .unwrap();
    assert!(error.message.contains("size limit"));
}

#[tokio::test]
async fn catalog_references_and_registry_credentials_cannot_change_the_origin() {
    for reference in [
        "",
        "../stable",
        "stable?x=1",
        "stable#fragment",
        "sha256:123",
        "-bad",
    ] {
        assert!(
            SignedOciPluginCatalogSource::new(
                OciRegistryConfig::new("https://registry.invalid", REPOSITORY),
                reference,
                PluginTrustStore::new()
            )
            .await
            .is_err()
        );
    }
    for endpoint in [
        "https://user:private-canary@registry.invalid",
        "https://registry.invalid/path",
        "https://registry.invalid/a/..",
        "https://registry.invalid?private-canary",
        "http://registry.invalid",
    ] {
        let error = SignedOciPluginCatalogSource::new(
            OciRegistryConfig::new(endpoint, REPOSITORY),
            "stable",
            PluginTrustStore::new(),
        )
        .await
        .err()
        .unwrap();
        assert!(!error.message.contains("private-canary"));
    }
    let config = OciRegistryConfig::new("http://registry.invalid", REPOSITORY)
        .allow_insecure_http(true)
        .with_bearer_token("private-canary");
    assert!(
        SignedOciPluginCatalogSource::new(config, "stable", PluginTrustStore::new())
            .await
            .is_err()
    );
}

#[tokio::test]
#[ignore = "requires an explicitly provided disposable loopback OCI registry"]
async fn live_registry_publishes_and_reads_a_signed_catalog_artifact() {
    let endpoint = std::env::var("VEILWAY_TEST_OCI_REGISTRY_ENDPOINT")
        .expect("set disposable loopback registry endpoint");
    let parsed = reqwest::Url::parse(&endpoint).unwrap();
    assert_eq!(parsed.scheme(), "http");
    assert_eq!(parsed.host_str(), Some("127.0.0.1"));
    let repository = format!("veilway-catalog-test/{}", uuid::Uuid::new_v4());
    let artifact = Artifact::new(catalog());
    let http = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .timeout(Duration::from_secs(10))
        .build()
        .unwrap();
    let mut blobs = artifact.blobs.clone();
    blobs.insert(sha256_digest(b"{}"), b"{}".to_vec());
    for (digest, bytes) in blobs {
        let start = http
            .post(format!("{endpoint}/v2/{repository}/blobs/uploads/"))
            .header("content-length", 0)
            .send()
            .await
            .unwrap();
        assert_eq!(start.status(), 202);
        let mut location = parsed
            .join(start.headers()["location"].to_str().unwrap())
            .unwrap();
        assert_eq!(location.origin(), parsed.origin());
        location.query_pairs_mut().append_pair("digest", &digest);
        let uploaded = http
            .put(location)
            .header("content-type", "application/octet-stream")
            .body(bytes)
            .send()
            .await
            .unwrap();
        assert_eq!(uploaded.status(), 201);
    }
    let published = http
        .put(format!("{endpoint}/v2/{repository}/manifests/stable"))
        .header("content-type", "application/vnd.oci.image.manifest.v1+json")
        .body(artifact.manifest.clone())
        .send()
        .await
        .unwrap();
    assert_eq!(
        published.status(),
        201,
        "{}",
        published.text().await.unwrap()
    );
    let config = OciRegistryConfig::new(&endpoint, &repository).allow_insecure_http(true);
    let source =
        SignedOciPluginCatalogSource::new(config.clone(), "stable", artifact.trust.clone())
            .await
            .unwrap();
    assert_eq!(
        source.list(Some("cache")).await.unwrap()[0].id,
        "com.veilway.redis"
    );
    let pinned = SignedOciPluginCatalogSource::new(
        config,
        &sha256_digest(&artifact.manifest),
        artifact.trust,
    )
    .await
    .unwrap();
    assert_eq!(
        pinned
            .get("com.veilway.redis")
            .await
            .unwrap()
            .unwrap()
            .version,
        "1.0.0"
    );
}
