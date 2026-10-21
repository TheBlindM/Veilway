//! Plugin catalog metadata and the read-only source used by the control plane.
//!
//! A catalog is deliberately separate from the installed-plugin registry. It
//! is a discoverability surface, not an authorization surface: selecting an
//! entry only gives Core a manifest and an immutable artifact identity. The
//! normal manifest validation, package signature/digest/SBOM admission,
//! enablement, workspace binding and capability checks still apply.

use crate::{
    PluginManifest, PluginPack, PluginPermissions, PluginSignature, PluginTrustStore,
    validate_manifest,
};
use async_trait::async_trait;
use reqwest::{Client, Url};
use serde::{Deserialize, Serialize};
use std::path::Path;
use std::time::Duration;
use time::OffsetDateTime;
use tokio::sync::Mutex;
use tokio::time::Instant;
use veilway_domain::{DomainError, ErrorCode};

const CATALOG_SIGNING_DOMAIN: &[u8] = b"dev.veilway.plugin-catalog.v1\0";
const MAX_CATALOG_INDEX_BYTES: usize = 2 * 1024 * 1024;
const MAX_CATALOG_SIGNATURE_BYTES: usize = 4096;

/// Public, secret-free metadata published by a plugin catalog.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PluginCatalogEntry {
    /// Stable plugin id. It is also the lookup key used by the admin API.
    pub id: String,
    pub version: String,
    pub namespace: String,
    pub display_name: String,
    pub publisher: String,
    #[serde(default)]
    pub description: String,
    #[serde(default)]
    pub categories: Vec<String>,
    /// Immutable artifact identity. The catalog never accepts a mutable tag
    /// as an installation target.
    pub artifact_digest: String,
    /// The manifest is metadata only until package admission verifies the
    /// signed artifact. It contains no credential bytes.
    pub manifest: PluginManifest,
}

impl PluginCatalogEntry {
    pub fn validate(&self) -> Result<(), DomainError> {
        if self.id != self.manifest.id
            || self.version != self.manifest.version
            || self.namespace != self.manifest.namespace
            || self.display_name != self.manifest.display_name
            || self.publisher != self.manifest.publisher
        {
            return Err(DomainError::validation(
                "plugin catalog metadata does not match its manifest",
            ));
        }
        if !self.artifact_digest.starts_with("sha256:")
            || self.artifact_digest.len() != "sha256:".len() + 64
            || !self.artifact_digest["sha256:".len()..]
                .bytes()
                .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
        {
            return Err(DomainError::validation(
                "plugin catalog artifact digest must be a sha256 digest",
            ));
        }
        validate_manifest(&self.manifest)
    }

    pub fn packs(&self) -> &[PluginPack] {
        &self.manifest.packs
    }

    pub fn permissions(&self) -> &PluginPermissions {
        &self.manifest.permissions
    }
}

/// A source can be backed by a local signed index, a database, or a remote
/// registry. It must be read-only from the admin API's point of view.
#[async_trait]
pub trait PluginCatalogSource: Send + Sync {
    async fn list(&self, query: Option<&str>) -> Result<Vec<PluginCatalogEntry>, DomainError>;

    async fn get(&self, plugin_id: &str) -> Result<Option<PluginCatalogEntry>, DomainError> {
        Ok(self
            .list(None)
            .await?
            .into_iter()
            .find(|entry| entry.id == plugin_id))
    }
}

/// Static JSON catalog source. The file is operator-configured and loaded at
/// startup; it is never writable through an Agent or the admin API.
#[derive(Debug, Clone)]
pub struct JsonPluginCatalogSource {
    entries: Vec<PluginCatalogEntry>,
}

#[derive(Debug, Deserialize)]
#[serde(untagged)]
enum CatalogDocument {
    Entries(Vec<PluginCatalogEntry>),
    Envelope { plugins: Vec<PluginCatalogEntry> },
}

impl JsonPluginCatalogSource {
    pub fn from_json(bytes: &[u8]) -> Result<Self, DomainError> {
        let document: CatalogDocument = serde_json::from_slice(bytes)
            .map_err(|_| DomainError::validation("plugin catalog JSON is invalid"))?;
        let mut entries = match document {
            CatalogDocument::Entries(entries) => entries,
            CatalogDocument::Envelope { plugins } => plugins,
        };
        for entry in &entries {
            entry.validate()?;
        }
        entries.sort_by(|left, right| left.id.cmp(&right.id));
        let mut ids = std::collections::BTreeSet::new();
        let mut namespaces = std::collections::BTreeSet::new();
        for entry in &entries {
            if !ids.insert(entry.id.as_str()) {
                return Err(DomainError::validation(
                    "plugin catalog contains duplicate plugin ids",
                ));
            }
            if !namespaces.insert(entry.namespace.as_str()) {
                return Err(DomainError::validation(
                    "plugin catalog contains duplicate namespaces",
                ));
            }
        }
        Ok(Self { entries })
    }

    pub fn from_path(path: impl AsRef<Path>) -> Result<Self, DomainError> {
        let bytes = std::fs::read(path)
            .map_err(|_| DomainError::not_found("plugin catalog file could not be read"))?;
        Self::from_json(&bytes)
    }
}

#[async_trait]
impl PluginCatalogSource for JsonPluginCatalogSource {
    async fn list(&self, query: Option<&str>) -> Result<Vec<PluginCatalogEntry>, DomainError> {
        let query = query
            .map(str::trim)
            .filter(|value| !value.is_empty())
            .map(str::to_ascii_lowercase);
        Ok(self
            .entries
            .iter()
            .filter(|entry| {
                let Some(query) = &query else {
                    return true;
                };
                let haystack = [
                    entry.id.as_str(),
                    entry.namespace.as_str(),
                    entry.display_name.as_str(),
                    entry.publisher.as_str(),
                    entry.description.as_str(),
                ]
                .join(" ")
                .to_ascii_lowercase();
                haystack.contains(query)
                    || entry
                        .categories
                        .iter()
                        .any(|category| category.to_ascii_lowercase().contains(query))
            })
            .cloned()
            .collect())
    }
}

/// Sign the exact JSON index bytes with a domain prefix. The detached
/// `<index-url>.sig` document contains a `PluginSignature` (key_id, algorithm
/// and base64 signature); JSON reformatting after signing invalidates it.
pub fn catalog_signing_payload(index_bytes: &[u8]) -> Vec<u8> {
    let mut payload = Vec::with_capacity(CATALOG_SIGNING_DOMAIN.len() + index_bytes.len());
    payload.extend_from_slice(CATALOG_SIGNING_DOMAIN);
    payload.extend_from_slice(index_bytes);
    payload
}

#[derive(Deserialize)]
struct SignedCatalogExpiry {
    #[serde(with = "time::serde::rfc3339")]
    expires_at: OffsetDateTime,
}

fn verify_signed_catalog(
    index_bytes: &[u8],
    signature_bytes: &[u8],
    trust: &PluginTrustStore,
) -> Result<(JsonPluginCatalogSource, OffsetDateTime), DomainError> {
    if index_bytes.len() > MAX_CATALOG_INDEX_BYTES
        || signature_bytes.len() > MAX_CATALOG_SIGNATURE_BYTES
    {
        return Err(DomainError::validation(
            "plugin catalog document is too large",
        ));
    }
    let signature: PluginSignature = serde_json::from_slice(signature_bytes)
        .map_err(|_| DomainError::validation("plugin catalog signature is invalid"))?;
    trust.verify_signature(&signature, &catalog_signing_payload(index_bytes))?;
    let expiry: SignedCatalogExpiry = serde_json::from_slice(index_bytes)
        .map_err(|_| DomainError::validation("signed catalog expiry is missing or invalid"))?;
    let now = OffsetDateTime::now_utc();
    if expiry.expires_at <= now || expiry.expires_at > now + time::Duration::days(30) {
        return Err(DomainError::validation(
            "signed plugin catalog has expired or excessive validity",
        ));
    }
    Ok((
        JsonPluginCatalogSource::from_json(index_bytes)?,
        expiry.expires_at,
    ))
}

struct CachedSignedCatalog {
    source: JsonPluginCatalogSource,
    expires_at: OffsetDateTime,
    refresh_at: Instant,
}

/// Operator-configured HTTPS catalog index, verified at startup and refreshed
/// every five minutes. A failed refresh fails closed; previously fetched
/// metadata is never silently used after the refresh deadline. Package
/// installation still performs independent artifact admission.
pub struct SignedHttpPluginCatalogSource {
    url: Url,
    signature_url: Url,
    http: Client,
    trust: PluginTrustStore,
    cache: Mutex<CachedSignedCatalog>,
}

impl SignedHttpPluginCatalogSource {
    pub async fn new(
        endpoint: &str,
        trust: PluginTrustStore,
        allow_insecure_http: bool,
    ) -> Result<Self, DomainError> {
        let url = Url::parse(endpoint)
            .map_err(|_| DomainError::validation("plugin catalog URL is invalid"))?;
        if !(url.scheme() == "https" || (allow_insecure_http && url.scheme() == "http"))
            || url.host_str().is_none()
            || url.username() != ""
            || url.password().is_some()
            || url.query().is_some()
            || url.fragment().is_some()
            || url.path().ends_with('/')
        {
            return Err(DomainError::validation(
                "plugin catalog URL must be an HTTPS index without credentials or query",
            ));
        }
        let signature_url = Url::parse(&format!("{}.sig", url.as_str()))
            .map_err(|_| DomainError::validation("plugin catalog signature URL is invalid"))?;
        let http = Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .connect_timeout(Duration::from_secs(5))
            .timeout(Duration::from_secs(15))
            .build()
            .map_err(|_| DomainError::internal())?;
        let (source, expires_at) = Self::fetch(&http, &url, &signature_url, &trust).await?;
        Ok(Self {
            url,
            signature_url,
            http,
            trust,
            cache: Mutex::new(CachedSignedCatalog {
                source,
                expires_at,
                refresh_at: Instant::now() + Duration::from_secs(300),
            }),
        })
    }

    async fn fetch(
        http: &Client,
        url: &Url,
        signature_url: &Url,
        trust: &PluginTrustStore,
    ) -> Result<(JsonPluginCatalogSource, OffsetDateTime), DomainError> {
        let index = Self::fetch_bounded(http, url, MAX_CATALOG_INDEX_BYTES).await?;
        let signature =
            Self::fetch_bounded(http, signature_url, MAX_CATALOG_SIGNATURE_BYTES).await?;
        verify_signed_catalog(&index, &signature, trust)
    }

    async fn fetch_bounded(http: &Client, url: &Url, limit: usize) -> Result<Vec<u8>, DomainError> {
        let mut response = http.get(url.clone()).send().await.map_err(|_| {
            DomainError::new(
                ErrorCode::UpstreamUnavailable,
                "plugin catalog fetch failed",
            )
        })?;
        if !response.status().is_success() {
            return Err(DomainError::new(
                ErrorCode::UpstreamUnavailable,
                "plugin catalog fetch returned an unsuccessful status",
            ));
        }
        if response
            .content_length()
            .is_some_and(|length| length > limit as u64)
        {
            return Err(DomainError::validation(
                "plugin catalog response is too large",
            ));
        }
        let mut bytes = Vec::new();
        while let Some(chunk) = response.chunk().await.map_err(|_| {
            DomainError::new(ErrorCode::UpstreamUnavailable, "plugin catalog read failed")
        })? {
            if chunk.len() > limit - bytes.len() {
                return Err(DomainError::validation(
                    "plugin catalog response is too large",
                ));
            }
            bytes.extend_from_slice(&chunk);
        }
        Ok(bytes)
    }
}

#[async_trait]
impl PluginCatalogSource for SignedHttpPluginCatalogSource {
    async fn list(&self, query: Option<&str>) -> Result<Vec<PluginCatalogEntry>, DomainError> {
        let mut cache = self.cache.lock().await;
        if Instant::now() >= cache.refresh_at || OffsetDateTime::now_utc() >= cache.expires_at {
            let (source, expires_at) =
                Self::fetch(&self.http, &self.url, &self.signature_url, &self.trust).await?;
            *cache = CachedSignedCatalog {
                source,
                expires_at,
                refresh_at: Instant::now() + Duration::from_secs(300),
            };
        }
        cache.source.list(query).await
    }
}

const OCI_MANIFEST_TYPE: &str = "application/vnd.oci.image.manifest.v1+json";
const OCI_CATALOG_TYPE: &str = "application/vnd.veilway.plugin.catalog.v1+json";
const OCI_CATALOG_SIGNATURE_TYPE: &str = "application/vnd.veilway.plugin.catalog.signature.v1+json";
const OCI_CATALOG_TIMEOUT: Duration = Duration::from_secs(30);
const MAX_OCI_CATALOG_MANIFEST_BYTES: usize = 64 * 1024;

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct CatalogOciDescriptor {
    media_type: String,
    digest: String,
    size: u64,
    data: Option<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct CatalogOciManifest {
    schema_version: u32,
    media_type: String,
    artifact_type: String,
    config: CatalogOciDescriptor,
    layers: Vec<CatalogOciDescriptor>,
}

/// Signed catalog stored as an OCI artifact in a configured Distribution
/// repository. `config.repository_prefix` is the complete catalog repository,
/// unlike the per-plugin prefix used by the package source. The reference is
/// an operator-selected tag or sha256 digest; catalog entries remain digest
/// pinned and their packages require independent publisher admission.
pub struct SignedOciPluginCatalogSource {
    config: crate::OciRegistryConfig,
    reference: String,
    http: Client,
    trust: PluginTrustStore,
    cache: Mutex<Option<CachedSignedCatalog>>,
}

impl SignedOciPluginCatalogSource {
    pub async fn new(
        mut config: crate::OciRegistryConfig,
        reference: &str,
        trust: PluginTrustStore,
    ) -> Result<Self, DomainError> {
        config.validate()?;
        crate::registry::validate_repository_component(&config.repository_prefix, true)?;
        if config.repository_prefix.len() > 255
            || config.request_timeout.is_zero()
            || config.request_timeout > OCI_CATALOG_TIMEOUT
        {
            return Err(DomainError::validation(
                "OCI catalog configuration is invalid",
            ));
        }
        // Only a registry origin is accepted. Keep credentials and URL parser
        // normalizations out of the repository/reference boundary.
        let url = Url::parse(&config.endpoint)
            .map_err(|_| DomainError::validation("OCI catalog registry is invalid"))?;
        let suffix = config.endpoint.split_once("://").map(|(_, rest)| {
            rest.find(['/', '?', '#'])
                .map(|index| &rest[index..])
                .unwrap_or("")
        });
        if url.host_str().is_none()
            || !matches!(suffix, Some("" | "/"))
            || config.endpoint.contains('@')
            || config
                .endpoint
                .chars()
                .any(|c| c.is_whitespace() || c.is_control() || c == '\\')
            || config.bearer_token.as_ref().is_some_and(|token| {
                token.is_empty()
                    || token.len() > 16 * 1024
                    || !token.bytes().all(|byte| (33..=126).contains(&byte))
            })
        {
            return Err(DomainError::validation(
                "OCI catalog registry configuration is invalid",
            ));
        }
        config.endpoint = url.origin().ascii_serialization();
        let valid_tag = !reference.is_empty()
            && reference.len() <= 128
            && reference.bytes().enumerate().all(|(index, byte)| {
                byte.is_ascii_alphanumeric()
                    || byte == b'_'
                    || (index > 0 && matches!(byte, b'.' | b'-'))
            });
        if !crate::package::is_sha256_digest(reference) && !valid_tag {
            return Err(DomainError::validation(
                "OCI catalog reference must be a tag or sha256 digest",
            ));
        }
        let http = Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .connect_timeout(config.request_timeout.min(Duration::from_secs(5)))
            .timeout(config.request_timeout)
            .build()
            .map_err(|_| DomainError::internal())?;
        let source = Self {
            config,
            reference: reference.into(),
            http,
            trust,
            cache: Mutex::new(None),
        };
        source.list(None).await?;
        Ok(source)
    }

    fn request(&self, path: &str) -> reqwest::RequestBuilder {
        let request = self.http.get(format!(
            "{}/v2/{}/{}",
            self.config.endpoint, self.config.repository_prefix, path
        ));
        match &self.config.bearer_token {
            Some(token) => request.bearer_auth(token),
            None => request,
        }
    }

    async fn fetch(&self) -> Result<CachedSignedCatalog, DomainError> {
        let response = self
            .request(&format!("manifests/{}", self.reference))
            .header(reqwest::header::ACCEPT, OCI_MANIFEST_TYPE)
            .send()
            .await
            .map_err(|_| oci_catalog_unavailable())?;
        let reported_digest = response
            .headers()
            .get("docker-content-digest")
            .map(|value| {
                value
                    .to_str()
                    .map(str::to_owned)
                    .map_err(|_| oci_catalog_unavailable())
            })
            .transpose()?;
        let bytes = crate::registry::read_response(
            response,
            MAX_OCI_CATALOG_MANIFEST_BYTES,
            "OCI catalog manifest",
        )
        .await?;
        let digest = crate::sha256_digest(&bytes);
        if (crate::package::is_sha256_digest(&self.reference) && digest != self.reference)
            || reported_digest.is_some_and(|reported| reported != digest)
        {
            return Err(DomainError::capability_denied(
                "OCI catalog manifest digest does not match",
            ));
        }
        let manifest: CatalogOciManifest = serde_json::from_slice(&bytes)
            .map_err(|_| DomainError::validation("OCI catalog manifest is invalid"))?;
        if manifest.schema_version != 2
            || manifest.media_type != OCI_MANIFEST_TYPE
            || manifest.artifact_type != OCI_CATALOG_TYPE
            || manifest.layers.len() != 2
            || manifest.config.media_type != "application/vnd.oci.empty.v1+json"
            || manifest.config.size != 2
            || manifest.config.digest != crate::sha256_digest(b"{}")
            || manifest
                .config
                .data
                .as_deref()
                .is_some_and(|data| data != "e30=")
        {
            return Err(DomainError::validation(
                "OCI catalog artifact contract is invalid",
            ));
        }
        let index = manifest
            .layers
            .iter()
            .find(|layer| layer.media_type == OCI_CATALOG_TYPE)
            .ok_or_else(|| DomainError::validation("OCI catalog index layer is missing"))?;
        let signature = manifest
            .layers
            .iter()
            .find(|layer| layer.media_type == OCI_CATALOG_SIGNATURE_TYPE)
            .ok_or_else(|| DomainError::validation("OCI catalog signature layer is missing"))?;
        // Validate both descriptors before issuing any blob request. Layer
        // URLs/data, archives and filesystem paths are never interpreted.
        for (layer, limit) in [
            (index, MAX_CATALOG_INDEX_BYTES),
            (signature, MAX_CATALOG_SIGNATURE_BYTES),
        ] {
            if !crate::package::is_sha256_digest(&layer.digest)
                || layer.size == 0
                || layer.size > limit as u64
                || layer.data.is_some()
            {
                return Err(DomainError::validation(
                    "OCI catalog layer descriptor is invalid",
                ));
            }
        }
        let index_bytes = self.fetch_blob(index, MAX_CATALOG_INDEX_BYTES).await?;
        let signature_bytes = self
            .fetch_blob(signature, MAX_CATALOG_SIGNATURE_BYTES)
            .await?;
        let (source, expires_at) =
            verify_signed_catalog(&index_bytes, &signature_bytes, &self.trust)?;
        Ok(CachedSignedCatalog {
            source,
            expires_at,
            refresh_at: Instant::now() + Duration::from_secs(300),
        })
    }

    async fn fetch_blob(
        &self,
        descriptor: &CatalogOciDescriptor,
        limit: usize,
    ) -> Result<Vec<u8>, DomainError> {
        let response = self
            .request(&format!("blobs/{}", descriptor.digest))
            .send()
            .await
            .map_err(|_| oci_catalog_unavailable())?;
        let bytes = crate::registry::read_response(response, limit, "OCI catalog blob").await?;
        if bytes.len() as u64 != descriptor.size
            || crate::sha256_digest(&bytes) != descriptor.digest
        {
            return Err(DomainError::capability_denied(
                "OCI catalog blob digest or size does not match",
            ));
        }
        Ok(bytes)
    }
}

#[async_trait]
impl PluginCatalogSource for SignedOciPluginCatalogSource {
    async fn list(&self, query: Option<&str>) -> Result<Vec<PluginCatalogEntry>, DomainError> {
        // Includes waiting for another refresh. A cancelled fetch never
        // publishes partially verified metadata or extends the old lease.
        tokio::time::timeout(OCI_CATALOG_TIMEOUT, async {
            let mut cache = self.cache.lock().await;
            let fresh = cache.as_ref().is_some_and(|cached| {
                Instant::now() < cached.refresh_at && OffsetDateTime::now_utc() < cached.expires_at
            });
            if !fresh {
                *cache = Some(self.fetch().await?);
            }
            cache
                .as_ref()
                .ok_or_else(DomainError::internal)?
                .source
                .list(query)
                .await
        })
        .await
        .map_err(|_| oci_catalog_unavailable())?
    }
}

fn oci_catalog_unavailable() -> DomainError {
    DomainError::new(
        ErrorCode::UpstreamUnavailable,
        "OCI catalog registry unavailable",
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use base64::Engine;
    use ed25519_dalek::{Signer, SigningKey};
    use serde_json::json;
    use std::io::{Read, Write};

    fn entry(id: &str, namespace: &str) -> PluginCatalogEntry {
        let manifest = PluginManifest {
            id: id.into(),
            version: "1.0.0".into(),
            plugin_api: "1.0".into(),
            namespace: namespace.into(),
            display_name: "Example".into(),
            publisher: "veilway".into(),
            permissions: PluginPermissions::default(),
            packs: vec![PluginPack {
                id: "reader".into(),
                surface: crate::PluginSurface::Direct,
                tools: vec!["item.read".into()],
            }],
            actions: vec![crate::PluginAction {
                id: "item.read".into(),
                contract_version: 1,
                title: "Read item".into(),
                description: "Read an item".into(),
                input_schema: json!({"type":"object", "additionalProperties": false}),
                output_schema: json!({"type":"object"}),
                risk: veilway_domain::Risk::Read,
                side_effect: veilway_domain::SideEffect::None,
                idempotency: veilway_domain::Idempotency::NaturallyIdempotent,
                timeout_ms: 1000,
                max_output_bytes: 1024,
                resource_binding: None,
                connector: "example".into(),
                output_profile: None,
            }],
        };
        PluginCatalogEntry {
            id: id.into(),
            version: manifest.version.clone(),
            namespace: namespace.into(),
            display_name: manifest.display_name.clone(),
            publisher: manifest.publisher.clone(),
            description: "Example catalog entry".into(),
            categories: vec!["demo".into()],
            artifact_digest: format!("sha256:{}", "a".repeat(64)),
            manifest,
        }
    }

    #[tokio::test]
    async fn catalog_validates_and_searches_metadata() {
        let source = JsonPluginCatalogSource::from_json(
            serde_json::to_vec(&vec![entry("com.example.crm", "crm")])
                .unwrap()
                .as_slice(),
        )
        .unwrap();
        assert_eq!(source.list(Some("CRM")).await.unwrap().len(), 1);
        assert!(source.list(Some("missing")).await.unwrap().is_empty());
    }

    #[test]
    fn catalog_rejects_manifest_identity_mismatch() {
        let mut value = serde_json::to_value(entry("com.example.crm", "crm")).unwrap();
        value["namespace"] = serde_json::Value::String("other".into());
        assert!(JsonPluginCatalogSource::from_json(&serde_json::to_vec(&value).unwrap()).is_err());
    }

    fn signed_catalog(expires_at: OffsetDateTime) -> (Vec<u8>, Vec<u8>, PluginTrustStore) {
        let index = serde_json::to_vec(&json!({
            "expires_at": expires_at
                .format(&time::format_description::well_known::Rfc3339)
                .unwrap(),
            "plugins": [entry("com.example.crm", "crm")],
        }))
        .unwrap();
        let key = SigningKey::from_bytes(&[7; 32]);
        let mut trust = PluginTrustStore::new();
        trust
            .add_ed25519_key("catalog-test", key.verifying_key().as_bytes())
            .unwrap();
        let signature = PluginSignature {
            key_id: "catalog-test".into(),
            algorithm: "ed25519".into(),
            value: base64::engine::general_purpose::STANDARD
                .encode(key.sign(&catalog_signing_payload(&index)).to_bytes()),
        };
        (index, serde_json::to_vec(&signature).unwrap(), trust)
    }

    #[test]
    fn signed_catalog_rejects_tampering_and_expired_metadata() {
        let (index, signature, trust) =
            signed_catalog(OffsetDateTime::now_utc() + time::Duration::days(1));
        assert!(verify_signed_catalog(&index, &signature, &trust).is_ok());
        let mut tampered = index.clone();
        tampered.push(b' ');
        assert!(verify_signed_catalog(&tampered, &signature, &trust).is_err());
        let (expired, expired_signature, trust) =
            signed_catalog(OffsetDateTime::now_utc() - time::Duration::hours(1));
        assert!(verify_signed_catalog(&expired, &expired_signature, &trust).is_err());
    }

    #[tokio::test]
    async fn signed_http_catalog_fetches_verified_metadata() {
        let (index, signature, trust) =
            signed_catalog(OffsetDateTime::now_utc() + time::Duration::days(1));
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let server = std::thread::spawn(move || {
            for _ in 0..2 {
                let (mut socket, _) = listener.accept().unwrap();
                let mut request = [0; 2048];
                let len = socket.read(&mut request).unwrap();
                let path = String::from_utf8_lossy(&request[..len]);
                let body = if path.starts_with("GET /index.json.sig ") {
                    &signature
                } else {
                    &index
                };
                write!(
                    socket,
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    body.len()
                )
                .unwrap();
                socket.write_all(body).unwrap();
            }
        });
        let source = SignedHttpPluginCatalogSource::new(
            &format!("http://{address}/index.json"),
            trust,
            true,
        )
        .await
        .unwrap();
        assert_eq!(source.list(Some("CRM")).await.unwrap().len(), 1);
        server.join().unwrap();
    }
}
