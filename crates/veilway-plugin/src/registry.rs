//! OCI Distribution client for digest-pinned Veilway plugin packages.
//!
//! The registry client is deliberately a package stager. It downloads an
//! immutable manifest/layer set into the same digest-addressed directory
//! consumed by DirectoryPluginPackageSource. Signature, manifest, runtime and
//! SBOM verification remains the single admission boundary in package.rs.

use crate::package::{
    DirectoryPluginPackageSource, PluginAdmissionPolicy, PluginPackageSource, PluginTrustStore,
    VerifiedPluginPackage, is_sha256_digest, sha256_digest,
};
use async_trait::async_trait;
use flate2::read::GzDecoder;
use reqwest::{Client, StatusCode, header};
use serde::Deserialize;
use std::collections::BTreeMap;
use std::io::{Cursor, Read};
use std::path::{Path, PathBuf};
use std::time::Duration;
use tar::Archive;
use tokio::fs;
use veilway_domain::DomainError;

const MAX_MANIFEST_BYTES: usize = 2 * 1024 * 1024;
const MAX_RUNTIME_BYTES: usize = 128 * 1024 * 1024;
const MAX_SBOM_BYTES: usize = 16 * 1024 * 1024;
const MAX_LAYER_BYTES: usize = MAX_RUNTIME_BYTES + MAX_MANIFEST_BYTES + MAX_SBOM_BYTES;
const ALLOWED_FILES: [&str; 3] = ["package.json", "plugin", "sbom.json"];
const ATTESTATION_ARTIFACT_TYPE: &str = "application/vnd.veilway.plugin.attestation.v1+json";

/// Configuration supplied by the trusted server operator, never by an Agent
/// or an admin request. A repository is derived as
/// <repository_prefix>/<plugin_id> so the API only accepts a plugin id and
/// immutable digest, never an arbitrary URL or path.
#[derive(Debug, Clone)]
pub struct OciRegistryConfig {
    pub endpoint: String,
    pub repository_prefix: String,
    pub bearer_token: Option<String>,
    pub allow_insecure_http: bool,
    pub request_timeout: Duration,
}

impl OciRegistryConfig {
    pub fn new(endpoint: impl Into<String>, repository_prefix: impl Into<String>) -> Self {
        Self {
            endpoint: endpoint.into(),
            repository_prefix: repository_prefix.into(),
            bearer_token: None,
            allow_insecure_http: false,
            request_timeout: Duration::from_secs(30),
        }
    }

    pub fn with_bearer_token(mut self, token: impl Into<String>) -> Self {
        self.bearer_token = Some(token.into());
        self
    }

    pub fn allow_insecure_http(mut self, allowed: bool) -> Self {
        self.allow_insecure_http = allowed;
        self
    }

    pub(crate) fn validate(&self) -> Result<(), DomainError> {
        let endpoint = self.endpoint.trim_end_matches('/');
        if !(endpoint.starts_with("https://")
            || (self.allow_insecure_http && endpoint.starts_with("http://")))
        {
            return Err(DomainError::validation(
                "plugin registry endpoint must use HTTPS",
            ));
        }
        if endpoint.len() <= "https://".len() {
            return Err(DomainError::validation("plugin registry endpoint is empty"));
        }
        let parsed = reqwest::Url::parse(endpoint)
            .map_err(|_| DomainError::validation("plugin registry endpoint is invalid"))?;
        if parsed.username() != ""
            || parsed.password().is_some()
            || parsed.query().is_some()
            || parsed.fragment().is_some()
        {
            return Err(DomainError::validation(
                "plugin registry endpoint must not contain credentials or query parameters",
            ));
        }
        if parsed.scheme() == "http" && self.bearer_token.is_some() {
            return Err(DomainError::validation(
                "plugin registry bearer token requires HTTPS",
            ));
        }
        if self.repository_prefix.trim_matches('/').is_empty() {
            Ok(())
        } else {
            validate_repository_component(&self.repository_prefix, true)
        }
    }
}

/// OCI package source backed by a registry and an immutable staging root.
pub struct OciRegistryPackageSource {
    root: PathBuf,
    trust: PluginTrustStore,
    config: OciRegistryConfig,
    http: Client,
    policy: PluginAdmissionPolicy,
}

impl OciRegistryPackageSource {
    pub fn new(
        root: impl AsRef<Path>,
        trust: PluginTrustStore,
        config: OciRegistryConfig,
    ) -> Result<Self, DomainError> {
        config.validate()?;
        let root = std::fs::canonicalize(root.as_ref())
            .map_err(|_| DomainError::validation("plugin package directory does not exist"))?;
        if !root.is_dir() {
            return Err(DomainError::validation(
                "plugin package directory must be a directory",
            ));
        }
        let http = Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .connect_timeout(config.request_timeout.min(Duration::from_secs(10)))
            .timeout(config.request_timeout)
            .build()
            .map_err(|_| DomainError::internal())?;
        Ok(Self {
            root,
            trust,
            config,
            http,
            policy: PluginAdmissionPolicy::default(),
        })
    }

    pub fn with_policy(mut self, policy: PluginAdmissionPolicy) -> Self {
        self.policy = policy;
        self
    }

    fn repository(&self, plugin_id: &str) -> Result<String, DomainError> {
        validate_plugin_id(plugin_id)?;
        let prefix = self.config.repository_prefix.trim_matches('/');
        if prefix.is_empty() {
            Ok(plugin_id.to_string())
        } else {
            Ok(format!("{prefix}/{plugin_id}"))
        }
    }

    fn endpoint(&self) -> &str {
        self.config.endpoint.trim_end_matches('/')
    }

    fn request(&self, url: String) -> reqwest::RequestBuilder {
        let mut request = self.http.get(url);
        if let Some(token) = &self.config.bearer_token {
            request = request.bearer_auth(token);
        }
        request
    }

    async fn fetch_manifest(
        &self,
        repository: &str,
        artifact_digest: &str,
    ) -> Result<Vec<u8>, DomainError> {
        let url = format!(
            "{}/v2/{}/manifests/{artifact_digest}",
            self.endpoint(),
            repository
        );
        let response = self
            .request(url)
            .header(
                header::ACCEPT,
                "application/vnd.oci.image.manifest.v1+json, application/vnd.docker.distribution.manifest.v2+json",
            )
            .send()
            .await
            .map_err(|_| {
                DomainError::new(
                    veilway_domain::ErrorCode::UpstreamUnavailable,
                    "plugin registry request failed",
                )
            })?;
        read_response(response, MAX_MANIFEST_BYTES, "plugin registry manifest").await
    }

    async fn fetch_attestation_package(
        &self,
        repository: &str,
        artifact_digest: &str,
    ) -> Result<Vec<u8>, DomainError> {
        let url = format!(
            "{}/v2/{}/referrers/{artifact_digest}",
            self.endpoint(),
            repository
        );
        let response = self
            .request(url)
            .header(header::ACCEPT, "application/vnd.oci.image.index.v1+json")
            .send()
            .await
            .map_err(|_| {
                DomainError::new(
                    veilway_domain::ErrorCode::UpstreamUnavailable,
                    "plugin registry attestation request failed",
                )
            })?;
        let index_bytes = read_response(
            response,
            MAX_MANIFEST_BYTES,
            "plugin registry attestation index",
        )
        .await?;
        let index: OciReferrerIndex = serde_json::from_slice(&index_bytes)
            .map_err(|_| DomainError::validation("plugin registry attestation index is invalid"))?;
        if index
            .subject
            .as_ref()
            .is_some_and(|subject| subject.digest != artifact_digest)
        {
            return Err(DomainError::capability_denied(
                "plugin package attestation subject does not match the requested artifact",
            ));
        }
        let descriptor = index
            .manifests
            .into_iter()
            .find(|descriptor| {
                descriptor.artifact_type.as_deref() == Some(ATTESTATION_ARTIFACT_TYPE)
            })
            .ok_or_else(|| {
                DomainError::capability_denied("plugin package attestation is missing")
            })?;
        let attestation_bytes = self.fetch_manifest(repository, &descriptor.digest).await?;
        if sha256_digest(&attestation_bytes) != descriptor.digest {
            return Err(DomainError::capability_denied(
                "plugin package attestation digest verification failed",
            ));
        }
        let attestation: OciManifest = serde_json::from_slice(&attestation_bytes)
            .map_err(|_| DomainError::validation("plugin package attestation is invalid"))?;
        if attestation.artifact_type.as_deref() != Some(ATTESTATION_ARTIFACT_TYPE) {
            return Err(DomainError::validation(
                "plugin package attestation type is invalid",
            ));
        }
        let package_descriptor = attestation
            .layers
            .iter()
            .find(|layer| {
                layer
                    .annotations
                    .as_ref()
                    .and_then(|annotations| annotations.get("org.opencontainers.image.title"))
                    .is_some_and(|name| name == "package.json")
            })
            .or_else(|| attestation.layers.first())
            .ok_or_else(|| DomainError::validation("plugin package attestation has no payload"))?;
        self.fetch_blob(repository, package_descriptor).await
    }

    async fn fetch_blob(
        &self,
        repository: &str,
        descriptor: &OciDescriptor,
    ) -> Result<Vec<u8>, DomainError> {
        if !is_sha256_digest(&descriptor.digest) {
            return Err(DomainError::validation(
                "plugin registry returned an invalid blob digest",
            ));
        }
        let declared_size = usize::try_from(descriptor.size)
            .map_err(|_| DomainError::validation("plugin registry blob is too large"))?;
        if declared_size > MAX_LAYER_BYTES {
            return Err(DomainError::validation(
                "plugin registry blob exceeds the size limit",
            ));
        }
        let url = format!(
            "{}/v2/{}/blobs/{}",
            self.endpoint(),
            repository,
            descriptor.digest
        );
        let response = self.request(url).send().await.map_err(|_| {
            DomainError::new(
                veilway_domain::ErrorCode::UpstreamUnavailable,
                "plugin registry blob request failed",
            )
        })?;
        let bytes = read_response(response, MAX_LAYER_BYTES, "plugin registry blob").await?;
        if bytes.len() != declared_size || sha256_digest(&bytes) != descriptor.digest {
            return Err(DomainError::capability_denied(
                "plugin registry blob digest verification failed",
            ));
        }
        Ok(bytes)
    }

    async fn stage(
        &self,
        plugin_id: &str,
        artifact_digest: &str,
        package_bytes: &[u8],
        layers: &[OciDescriptor],
        repository: &str,
    ) -> Result<(), DomainError> {
        let mut files = self.collect_files(repository, layers).await?;
        insert_file(&mut files, "package.json".into(), package_bytes.to_vec())?;
        let plugin_root = self.root.join(plugin_id);
        fs::create_dir_all(&plugin_root).await.map_err(|_| {
            DomainError::new(
                veilway_domain::ErrorCode::UpstreamUnavailable,
                "plugin package staging failed",
            )
        })?;
        let final_dir = plugin_root.join(&artifact_digest[7..]);
        if final_dir.exists() {
            return Err(DomainError::capability_denied(
                "immutable plugin package staging directory already exists",
            ));
        }
        let temp_dir = plugin_root.join(format!(
            ".{}.staging-{}",
            &artifact_digest[7..],
            uuid::Uuid::new_v4()
        ));
        fs::create_dir(&temp_dir).await.map_err(|_| {
            DomainError::new(
                veilway_domain::ErrorCode::UpstreamUnavailable,
                "plugin package staging failed",
            )
        })?;
        let write_result = async {
            for name in ALLOWED_FILES {
                let bytes = files.get(name).ok_or_else(|| {
                    DomainError::validation("plugin package is missing a required file")
                })?;
                let path = temp_dir.join(name);
                fs::write(&path, bytes).await.map_err(|_| {
                    DomainError::new(
                        veilway_domain::ErrorCode::UpstreamUnavailable,
                        "plugin package staging failed",
                    )
                })?;
                if name == "plugin" {
                    set_runtime_permissions(&path).await?;
                }
            }
            fs::rename(&temp_dir, &final_dir).await.map_err(|_| {
                DomainError::new(
                    veilway_domain::ErrorCode::UpstreamUnavailable,
                    "plugin package staging failed",
                )
            })?;
            Ok::<(), DomainError>(())
        }
        .await;
        if write_result.is_err() {
            let _ = fs::remove_dir_all(&temp_dir).await;
        }
        write_result
    }

    async fn collect_files(
        &self,
        repository: &str,
        layers: &[OciDescriptor],
    ) -> Result<BTreeMap<String, Vec<u8>>, DomainError> {
        let mut files = BTreeMap::new();
        for descriptor in layers {
            let bytes = self.fetch_blob(repository, descriptor).await?;
            let media_type = descriptor.media_type.as_deref().unwrap_or_default();
            if media_type.contains("tar") {
                extract_tar_files(&bytes, media_type, &mut files)?;
            } else if let Some(name) = descriptor
                .annotations
                .as_ref()
                .and_then(|annotations| annotations.get("org.opencontainers.image.title"))
            {
                let name = normalize_package_file(name)?;
                insert_file(&mut files, name, bytes)?;
            }
        }
        if files.contains_key("package.json") {
            return Err(DomainError::validation(
                "plugin package metadata must be supplied by a detached attestation",
            ));
        }
        for name in ALLOWED_FILES
            .iter()
            .copied()
            .filter(|name| *name != "package.json")
        {
            if !files.contains_key(name) {
                return Err(DomainError::validation(format!(
                    "plugin registry package is missing {name}"
                )));
            }
        }
        Ok(files)
    }
}

#[async_trait]
impl PluginPackageSource for OciRegistryPackageSource {
    async fn load_verified(
        &self,
        plugin_id: &str,
        artifact_digest: &str,
    ) -> Result<VerifiedPluginPackage, DomainError> {
        validate_plugin_id(plugin_id)?;
        if !is_sha256_digest(artifact_digest) {
            return Err(DomainError::validation("invalid plugin artifact digest"));
        }
        let directory_source = DirectoryPluginPackageSource::new(&self.root, self.trust.clone())?
            .with_policy(self.policy.clone());
        let staged = self.root.join(plugin_id).join(&artifact_digest[7..]);
        if staged.exists() {
            return directory_source
                .load_verified(plugin_id, artifact_digest)
                .await;
        }

        let repository = self.repository(plugin_id)?;
        let manifest_bytes = self.fetch_manifest(&repository, artifact_digest).await?;
        if sha256_digest(&manifest_bytes) != artifact_digest {
            return Err(DomainError::capability_denied(
                "plugin registry manifest digest verification failed",
            ));
        }
        let manifest: OciManifest = serde_json::from_slice(&manifest_bytes)
            .map_err(|_| DomainError::validation("plugin registry manifest is invalid"))?;
        if manifest.schema_version != 2 {
            return Err(DomainError::validation(
                "plugin registry manifest schema version is unsupported",
            ));
        }
        let package_bytes = self
            .fetch_attestation_package(&repository, artifact_digest)
            .await?;
        self.stage(
            plugin_id,
            artifact_digest,
            &package_bytes,
            &manifest.layers,
            &repository,
        )
        .await?;
        directory_source
            .load_verified(plugin_id, artifact_digest)
            .await
    }
}

#[derive(Debug, Deserialize)]
struct OciManifest {
    #[serde(rename = "schemaVersion")]
    schema_version: u32,
    #[serde(default)]
    layers: Vec<OciDescriptor>,
    #[serde(rename = "artifactType", default)]
    artifact_type: Option<String>,
}

#[derive(Debug, Deserialize)]
struct OciDescriptor {
    #[serde(rename = "mediaType")]
    media_type: Option<String>,
    digest: String,
    size: u64,
    #[serde(default)]
    annotations: Option<BTreeMap<String, String>>,
    #[serde(rename = "artifactType", default)]
    artifact_type: Option<String>,
}

#[derive(Debug, Deserialize)]
struct OciReferrerIndex {
    #[serde(default)]
    subject: Option<OciDescriptor>,
    #[serde(default)]
    manifests: Vec<OciDescriptor>,
}

pub(crate) async fn read_response(
    mut response: reqwest::Response,
    max_bytes: usize,
    label: &str,
) -> Result<Vec<u8>, DomainError> {
    if response.status() != StatusCode::OK {
        tracing::warn!(status = %response.status(), "plugin registry returned an error");
        return Err(if response.status() == StatusCode::NOT_FOUND {
            DomainError::not_found(format!("{label} was not found"))
        } else {
            DomainError::new(
                veilway_domain::ErrorCode::UpstreamUnavailable,
                format!("{label} request failed"),
            )
        });
    }
    if response
        .content_length()
        .is_some_and(|length| length > max_bytes as u64)
    {
        return Err(DomainError::validation(format!(
            "{label} exceeds the size limit"
        )));
    }
    let mut bytes = Vec::new();
    while let Some(chunk) = response.chunk().await.map_err(|_| {
        DomainError::new(
            veilway_domain::ErrorCode::UpstreamUnavailable,
            format!("failed to read {label}"),
        )
    })? {
        if chunk.len() > max_bytes - bytes.len() {
            return Err(DomainError::validation(format!(
                "{label} exceeds the size limit"
            )));
        }
        bytes.extend_from_slice(&chunk);
    }
    Ok(bytes)
}

fn validate_plugin_id(plugin_id: &str) -> Result<(), DomainError> {
    if plugin_id.is_empty()
        || plugin_id.len() > 128
        || plugin_id.bytes().any(|byte| {
            !(byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'.' || byte == b'-')
        })
    {
        return Err(DomainError::validation("invalid plugin package id"));
    }
    Ok(())
}

pub(crate) fn validate_repository_component(
    value: &str,
    allow_slash: bool,
) -> Result<(), DomainError> {
    if value.is_empty()
        || value.starts_with('/')
        || value.ends_with('/')
        || value.split('/').any(|component| {
            component.is_empty()
                || component == "."
                || component == ".."
                || component.bytes().any(|byte| {
                    !(byte.is_ascii_lowercase()
                        || byte.is_ascii_digit()
                        || matches!(byte, b'.' | b'-' | b'_'))
                })
        })
        || (!allow_slash && value.contains('/'))
    {
        return Err(DomainError::validation(
            "plugin registry repository is invalid",
        ));
    }
    Ok(())
}

fn normalize_package_file(value: &str) -> Result<String, DomainError> {
    let value = value.strip_prefix("./").unwrap_or(value);
    if !ALLOWED_FILES.contains(&value) {
        return Err(DomainError::validation(
            "plugin package layer contains an unsupported file",
        ));
    }
    Ok(value.to_string())
}

fn insert_file(
    files: &mut BTreeMap<String, Vec<u8>>,
    name: String,
    bytes: Vec<u8>,
) -> Result<(), DomainError> {
    if files.insert(name, bytes).is_some() {
        return Err(DomainError::validation(
            "plugin package contains duplicate files",
        ));
    }
    Ok(())
}

fn extract_tar_files(
    bytes: &[u8],
    media_type: &str,
    files: &mut BTreeMap<String, Vec<u8>>,
) -> Result<(), DomainError> {
    let reader: Box<dyn Read> = if media_type.contains("gzip") {
        Box::new(GzDecoder::new(Cursor::new(bytes)))
    } else {
        Box::new(Cursor::new(bytes))
    };
    let mut archive = Archive::new(reader);
    let entries = archive
        .entries()
        .map_err(|_| DomainError::validation("plugin package layer is not a valid tar archive"))?;
    for entry in entries {
        let mut entry = entry.map_err(|_| {
            DomainError::validation("plugin package layer contains an invalid tar entry")
        })?;
        let entry_type = entry.header().entry_type();
        if entry_type.is_symlink() || entry_type.is_hard_link() || entry_type.is_dir() {
            continue;
        }
        if !entry_type.is_file() {
            return Err(DomainError::validation(
                "plugin package layer contains an unsupported tar entry",
            ));
        }
        let path = entry
            .path()
            .map_err(|_| DomainError::validation("plugin package tar path is invalid"))?;
        let path = path
            .to_str()
            .ok_or_else(|| DomainError::validation("plugin package tar path is not valid UTF-8"))?;
        let name = normalize_package_file(path)?;
        let mut content = Vec::new();
        entry
            .by_ref()
            .take((MAX_LAYER_BYTES + 1) as u64)
            .read_to_end(&mut content)
            .map_err(|_| DomainError::validation("plugin package tar entry cannot be read"))?;
        if content.len() > MAX_LAYER_BYTES {
            return Err(DomainError::validation(
                "plugin package tar entry exceeds the size limit",
            ));
        }
        insert_file(files, name, content)?;
    }
    Ok(())
}

async fn set_runtime_permissions(path: &Path) -> Result<(), DomainError> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mut permissions = fs::metadata(path)
            .await
            .map_err(|_| {
                DomainError::new(
                    veilway_domain::ErrorCode::UpstreamUnavailable,
                    "plugin package staging failed",
                )
            })?
            .permissions();
        permissions.set_mode(0o755);
        fs::set_permissions(path, permissions).await.map_err(|_| {
            DomainError::new(
                veilway_domain::ErrorCode::UpstreamUnavailable,
                "plugin package staging failed",
            )
        })?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        PLUGIN_API_VERSION, PluginAction, PluginArtifactDescriptor, PluginManifest, PluginPack,
        PluginPackageEnvelope, PluginPermissions, PluginSignature, PluginSurface,
        package_signing_payload,
    };
    use base64::Engine;
    use ed25519_dalek::{Signer, SigningKey};
    use flate2::Compression;
    use flate2::write::GzEncoder;
    use serde_json::json;
    use std::collections::BTreeSet;
    use std::sync::Arc;
    use tar::Builder;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;
    use veilway_domain::{Idempotency, Risk, SideEffect};

    #[test]
    fn tar_layers_extract_only_required_regular_files() {
        let mut compressed = Vec::new();
        {
            let encoder = GzEncoder::new(&mut compressed, Compression::default());
            let mut builder = Builder::new(encoder);
            for (name, body) in [
                ("package.json", b"{}".as_slice()),
                ("plugin", b"runtime".as_slice()),
                ("sbom.json", b"{}".as_slice()),
            ] {
                let mut header = tar::Header::new_gnu();
                header.set_size(body.len() as u64);
                header.set_mode(0o644);
                header.set_cksum();
                builder.append_data(&mut header, name, body).unwrap();
            }
            builder.into_inner().unwrap().finish().unwrap();
        }
        let mut files = BTreeMap::new();
        extract_tar_files(
            &compressed,
            "application/vnd.oci.image.layer.v1.tar+gzip",
            &mut files,
        )
        .unwrap();
        let expected: BTreeSet<_> = ["package.json", "plugin", "sbom.json"]
            .into_iter()
            .collect();
        assert_eq!(
            files.keys().map(String::as_str).collect::<BTreeSet<_>>(),
            expected
        );
    }

    #[test]
    fn tar_layers_reject_unexpected_paths() {
        assert!(normalize_package_file("../plugin").is_err());
        let mut bytes = Vec::new();
        {
            let mut builder = Builder::new(&mut bytes);
            let body = b"bad";
            let mut header = tar::Header::new_gnu();
            header.set_size(body.len() as u64);
            header.set_mode(0o644);
            header.set_cksum();
            builder
                .append_data(&mut header, "nested/plugin", body.as_slice())
                .unwrap();
            builder.finish().unwrap();
        }
        let error =
            extract_tar_files(&bytes, "application/x-tar", &mut BTreeMap::new()).unwrap_err();
        assert_eq!(error.code, veilway_domain::ErrorCode::ValidationFailed);
    }

    #[test]
    fn registry_config_requires_https_unless_explicitly_enabled() {
        let error = OciRegistryConfig::new("http://registry.test", "veilway")
            .validate()
            .unwrap_err();
        assert_eq!(error.code, veilway_domain::ErrorCode::ValidationFailed);
        OciRegistryConfig::new("http://registry.test", "veilway")
            .allow_insecure_http(true)
            .validate()
            .unwrap();
        let error = OciRegistryConfig::new("http://registry.test", "veilway")
            .with_bearer_token("secret")
            .allow_insecure_http(true)
            .validate()
            .unwrap_err();
        assert_eq!(error.code, veilway_domain::ErrorCode::ValidationFailed);
    }

    #[tokio::test]
    async fn registry_source_fetches_detached_attestation_and_stages_package() {
        let plugin_id = "com.example.registry";
        let runtime = b"fake-plugin-runtime".to_vec();
        let sbom = br#"{"bomFormat":"CycloneDX","specVersion":"1.5"}"#.to_vec();
        let main_layers = vec![
            json!({
                "mediaType": "application/vnd.veilway.plugin.file.v1",
                "digest": sha256_digest(&runtime),
                "size": runtime.len(),
                "annotations": {"org.opencontainers.image.title": "plugin"}
            }),
            json!({
                "mediaType": "application/vnd.veilway.plugin.file.v1",
                "digest": sha256_digest(&sbom),
                "size": sbom.len(),
                "annotations": {"org.opencontainers.image.title": "sbom.json"}
            }),
        ];
        let main_manifest_bytes = serde_json::to_vec(&json!({
            "schemaVersion": 2,
            "layers": main_layers,
        }))
        .unwrap();
        let artifact_digest = sha256_digest(&main_manifest_bytes);
        let manifest = PluginManifest {
            id: plugin_id.into(),
            version: "1.0.0".into(),
            plugin_api: PLUGIN_API_VERSION.into(),
            namespace: "registry".into(),
            display_name: "Registry test".into(),
            publisher: "test".into(),
            permissions: PluginPermissions::default(),
            packs: vec![PluginPack {
                id: "reader".into(),
                surface: PluginSurface::Direct,
                tools: vec!["record.read".into()],
            }],
            actions: vec![PluginAction {
                id: "record.read".into(),
                contract_version: 1,
                title: "Read record".into(),
                description: "Read a bounded record".into(),
                input_schema: json!({"type":"object","additionalProperties":false}),
                output_schema: json!({"type":"object"}),
                risk: Risk::Read,
                side_effect: SideEffect::None,
                idempotency: Idempotency::NaturallyIdempotent,
                timeout_ms: 1_000,
                max_output_bytes: 4_096,
                resource_binding: None,
                connector: "registry".into(),
                output_profile: None,
            }],
        };
        let artifact = PluginArtifactDescriptor {
            reference: format!("oci://registry.test/veilway/{plugin_id}@{artifact_digest}"),
            artifact_digest: artifact_digest.clone(),
            manifest_digest: sha256_digest(&serde_json::to_vec(&manifest).unwrap()),
            runtime_digest: sha256_digest(&runtime),
            sbom_digest: sha256_digest(&sbom),
        };
        let signing_key = SigningKey::from_bytes(&[9; 32]);
        let signature = signing_key.sign(&package_signing_payload(&manifest, &artifact).unwrap());
        let package_bytes = serde_json::to_vec(&PluginPackageEnvelope {
            manifest,
            artifact,
            signature: PluginSignature {
                key_id: "test-key".into(),
                algorithm: "ed25519".into(),
                value: base64::engine::general_purpose::STANDARD.encode(signature.to_bytes()),
            },
        })
        .unwrap();
        let attestation_manifest_bytes = serde_json::to_vec(&json!({
            "schemaVersion": 2,
            "artifactType": ATTESTATION_ARTIFACT_TYPE,
            "layers": [{
                "mediaType": "application/vnd.veilway.plugin.file.v1",
                "digest": sha256_digest(&package_bytes),
                "size": package_bytes.len(),
                "annotations": {"org.opencontainers.image.title": "package.json"}
            }]
        }))
        .unwrap();
        let attestation_digest = sha256_digest(&attestation_manifest_bytes);
        let referrer_index_bytes = serde_json::to_vec(&json!({
            "schemaVersion": 2,
            "subject": {
                "mediaType": "application/vnd.oci.image.manifest.v1+json",
                "digest": artifact_digest,
                "size": main_manifest_bytes.len()
            },
            "manifests": [{
                "mediaType": "application/vnd.oci.image.manifest.v1+json",
                "artifactType": ATTESTATION_ARTIFACT_TYPE,
                "digest": attestation_digest,
                "size": attestation_manifest_bytes.len()
            }]
        }))
        .unwrap();

        let blobs = Arc::new(BTreeMap::from([
            (sha256_digest(&runtime), runtime),
            (sha256_digest(&sbom), sbom),
            (sha256_digest(&package_bytes), package_bytes),
        ]));
        let routes = Arc::new(BTreeMap::from([
            (
                format!("/v2/veilway/{plugin_id}/manifests/{artifact_digest}"),
                main_manifest_bytes,
            ),
            (
                format!("/v2/veilway/{plugin_id}/referrers/{artifact_digest}"),
                referrer_index_bytes,
            ),
            (
                format!("/v2/veilway/{plugin_id}/manifests/{attestation_digest}"),
                attestation_manifest_bytes,
            ),
        ]));
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            for _ in 0..6 {
                let (mut socket, _) = listener.accept().await.unwrap();
                let mut request = Vec::new();
                loop {
                    let mut byte = [0; 1];
                    if socket.read_exact(&mut byte).await.is_err() {
                        break;
                    }
                    request.push(byte[0]);
                    if request.ends_with(b"\r\n\r\n") {
                        break;
                    }
                }
                let path = String::from_utf8_lossy(&request)
                    .lines()
                    .next()
                    .and_then(|line| line.split_whitespace().nth(1))
                    .unwrap_or_default()
                    .to_string();
                let (status, body) = if let Some(body) = routes.get(&path) {
                    ("200 OK", body.clone())
                } else if let Some(digest) = path.rsplit("/blobs/").next() {
                    match blobs.get(digest) {
                        Some(body) => ("200 OK", body.clone()),
                        None => ("404 Not Found", Vec::new()),
                    }
                } else {
                    ("404 Not Found", Vec::new())
                };
                let response = format!(
                    "HTTP/1.1 {status}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    body.len()
                );
                socket.write_all(response.as_bytes()).await.unwrap();
                socket.write_all(&body).await.unwrap();
            }
        });

        let root = std::env::temp_dir().join(format!("veilway-oci-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&root).unwrap();
        let mut trust = PluginTrustStore::new();
        trust
            .add_ed25519_key("test-key", signing_key.verifying_key().as_bytes())
            .unwrap();
        let source = OciRegistryPackageSource::new(
            &root,
            trust,
            OciRegistryConfig::new(format!("http://{address}"), "veilway")
                .allow_insecure_http(true),
        )
        .unwrap();
        let package = source
            .load_verified(plugin_id, &artifact_digest)
            .await
            .unwrap();
        assert_eq!(package.manifest().id, plugin_id);
        assert!(
            root.join(plugin_id)
                .join(&artifact_digest[7..])
                .join("plugin")
                .exists()
        );
        server.abort();
        let _ = std::fs::remove_dir_all(root);
    }
}
