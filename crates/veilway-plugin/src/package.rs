//! Cryptographic admission for application-plugin packages.
//!
//! Fetching an OCI artifact and deciding which publishers are trusted are
//! control-plane concerns. This module owns the deterministic verification
//! boundary after bytes have been fetched into quarantine: immutable digests,
//! SBOM shape and an Ed25519 signature over all package identities.

use crate::{PluginManifest, validate_manifest};
use async_trait::async_trait;
use base64::Engine;
use ed25519_dalek::{Signature, Verifier, VerifyingKey};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use time::OffsetDateTime;
use veilway_domain::DomainError;

const ATTESTATION_KIND: &str = "dev.veilway.plugin-package.v1";

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PluginArtifactDescriptor {
    /// Immutable OCI reference. Tags alone are deliberately rejected.
    pub reference: String,
    /// Digest of the OCI manifest supplied by the resolver.
    pub artifact_digest: String,
    /// Digest of the serialized, validated Veilway manifest.
    pub manifest_digest: String,
    /// Digest of the executable bytes staged for PluginHost.
    pub runtime_digest: String,
    /// Digest of the CycloneDX or SPDX document shipped with the package.
    pub sbom_digest: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PluginSignature {
    pub key_id: String,
    pub algorithm: String,
    /// Standard base64 without embedded whitespace.
    pub value: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PluginPackageEnvelope {
    pub manifest: PluginManifest,
    pub artifact: PluginArtifactDescriptor,
    pub signature: PluginSignature,
}

/// Policy evaluated after cryptographic verification and before a package is
/// promoted to `Verified`.  The defaults are intentionally permissive so
/// existing callers remain compatible; production deployments should supply
/// denylisted components and a severity threshold from their admission
/// configuration.
#[derive(Debug, Clone, Default)]
pub struct PluginAdmissionPolicy {
    /// Exact, case-insensitive component identifiers to reject. A component
    /// name, purl, bom-ref, SPDXID or download location can match.
    pub denied_components: BTreeSet<String>,
    /// Vulnerability identifiers (CVE, GHSA, vendor id, ...) to reject.
    pub denied_vulnerability_ids: BTreeSet<String>,
    /// Reject vulnerabilities at or above this severity.
    pub deny_severity_at_or_above: Option<SbomSeverity>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum SbomSeverity {
    Low,
    Medium,
    High,
    Critical,
}

impl SbomSeverity {
    pub fn parse(value: &str) -> Option<Self> {
        match value.trim().to_ascii_lowercase().as_str() {
            "low" | "negligible" | "unknown" => Some(Self::Low),
            "medium" | "moderate" => Some(Self::Medium),
            "high" | "important" => Some(Self::High),
            "critical" | "blocker" => Some(Self::Critical),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum PluginSecurityStatus {
    Unverified,
    Verified,
    Quarantined,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PluginPackageProvenance {
    pub artifact_ref: String,
    pub artifact_digest: String,
    pub manifest_digest: String,
    pub runtime_digest: String,
    pub sbom_digest: String,
    pub signer_key_id: String,
    pub verified_at: OffsetDateTime,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PluginSecurity {
    pub status: PluginSecurityStatus,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub provenance: Option<PluginPackageProvenance>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub quarantine_reason: Option<String>,
}

impl PluginSecurity {
    pub fn unverified() -> Self {
        Self {
            status: PluginSecurityStatus::Unverified,
            provenance: None,
            quarantine_reason: None,
        }
    }

    pub fn quarantined(reason: impl Into<String>) -> Self {
        Self {
            status: PluginSecurityStatus::Quarantined,
            provenance: None,
            quarantine_reason: Some(reason.into()),
        }
    }

    /// Preserve immutable provenance while revoking the verified status after
    /// a runtime failure. Keeping the evidence lets operators explain which
    /// artifact was quarantined; it is not sufficient to start the plugin or
    /// expose its actions again. A fresh package admission must restore the
    /// `Verified` status.
    pub fn quarantined_from(&self, reason: impl Into<String>) -> Self {
        Self {
            status: PluginSecurityStatus::Quarantined,
            provenance: self.provenance.clone(),
            quarantine_reason: Some(reason.into()),
        }
    }

    fn verified(provenance: PluginPackageProvenance) -> Self {
        Self {
            status: PluginSecurityStatus::Verified,
            provenance: Some(provenance),
            quarantine_reason: None,
        }
    }

    pub fn is_verified(&self) -> bool {
        self.verified_provenance().is_ok()
    }

    pub fn verified_provenance(&self) -> Result<&PluginPackageProvenance, DomainError> {
        if self.status != PluginSecurityStatus::Verified {
            return Err(DomainError::capability_denied(
                "plugin package is not verified",
            ));
        }
        let provenance = self.provenance.as_ref().ok_or_else(|| {
            DomainError::validation("verified plugin package is missing provenance")
        })?;
        for digest in [
            &provenance.artifact_digest,
            &provenance.manifest_digest,
            &provenance.runtime_digest,
            &provenance.sbom_digest,
        ] {
            if !is_sha256_digest(digest) {
                return Err(DomainError::validation(
                    "verified plugin provenance contains an invalid digest",
                ));
            }
        }
        if provenance.signer_key_id.trim().is_empty()
            || !provenance
                .artifact_ref
                .ends_with(&format!("@{}", provenance.artifact_digest))
        {
            return Err(DomainError::validation(
                "verified plugin provenance is inconsistent",
            ));
        }
        Ok(provenance)
    }

    pub fn is_same_verified_artifact(&self, other: &Self) -> bool {
        let (Ok(left), Ok(right)) = (self.verified_provenance(), other.verified_provenance())
        else {
            return false;
        };
        left.artifact_ref == right.artifact_ref
            && left.artifact_digest == right.artifact_digest
            && left.manifest_digest == right.manifest_digest
            && left.runtime_digest == right.runtime_digest
            && left.sbom_digest == right.sbom_digest
            && left.signer_key_id == right.signer_key_id
    }
}

impl Default for PluginSecurity {
    fn default() -> Self {
        Self::unverified()
    }
}

/// A capability token produced only after all package evidence has passed.
/// Its fields are private so callers cannot manufacture a verified install by
/// deserializing untrusted JSON.
#[derive(Debug, Clone)]
pub struct VerifiedPluginPackage {
    manifest: PluginManifest,
    security: PluginSecurity,
}

impl VerifiedPluginPackage {
    pub fn manifest(&self) -> &PluginManifest {
        &self.manifest
    }

    pub fn security(&self) -> &PluginSecurity {
        &self.security
    }

    pub fn into_parts(self) -> (PluginManifest, PluginSecurity) {
        (self.manifest, self.security)
    }
}

#[derive(Debug, Default, Clone)]
pub struct PluginTrustStore {
    keys: BTreeMap<String, VerifyingKey>,
}

impl PluginTrustStore {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn add_ed25519_key(
        &mut self,
        key_id: impl Into<String>,
        public_key: &[u8],
    ) -> Result<(), DomainError> {
        let key_id = key_id.into();
        if key_id.trim().is_empty() {
            return Err(DomainError::validation("plugin signing key id is empty"));
        }
        let bytes: [u8; 32] = public_key
            .try_into()
            .map_err(|_| DomainError::validation("invalid Ed25519 public key length"))?;
        let key = VerifyingKey::from_bytes(&bytes)
            .map_err(|_| DomainError::validation("invalid Ed25519 public key"))?;
        if self.keys.insert(key_id, key).is_some() {
            return Err(DomainError::validation(
                "plugin signing key id is already registered",
            ));
        }
        Ok(())
    }

    pub fn add_base64_ed25519_key(
        &mut self,
        key_id: impl Into<String>,
        public_key: &str,
    ) -> Result<(), DomainError> {
        let bytes = base64::engine::general_purpose::STANDARD
            .decode(public_key)
            .map_err(|_| DomainError::validation("plugin public key is not valid base64"))?;
        self.add_ed25519_key(key_id, &bytes)
    }

    fn key(&self, key_id: &str) -> Result<&VerifyingKey, DomainError> {
        self.keys
            .get(key_id)
            .ok_or_else(|| DomainError::capability_denied("plugin publisher is not trusted"))
    }

    pub(crate) fn verify_signature(
        &self,
        signature: &PluginSignature,
        payload: &[u8],
    ) -> Result<(), DomainError> {
        if signature.algorithm != "ed25519" {
            return Err(DomainError::validation(
                "unsupported plugin signature algorithm",
            ));
        }
        let bytes = base64::engine::general_purpose::STANDARD
            .decode(&signature.value)
            .map_err(|_| DomainError::validation("plugin signature is not valid base64"))?;
        let signature_value = Signature::from_slice(&bytes)
            .map_err(|_| DomainError::validation("invalid Ed25519 signature length"))?;
        self.key(&signature.key_id)?
            .verify(payload, &signature_value)
            .map_err(|_| DomainError::capability_denied("plugin signature verification failed"))
    }
}

#[async_trait]
pub trait PluginPackageSource: Send + Sync {
    async fn load_verified(
        &self,
        plugin_id: &str,
        artifact_digest: &str,
    ) -> Result<VerifiedPluginPackage, DomainError>;
}

/// Package source for a trusted OCI materialization directory. An external
/// puller writes immutable content to `<root>/<plugin-id>/<digest-hex>/`:
/// `package.json`, `plugin`, and `sbom.json`. API callers choose identities,
/// never filesystem paths.
pub struct DirectoryPluginPackageSource {
    root: PathBuf,
    trust: PluginTrustStore,
    policy: PluginAdmissionPolicy,
}

impl DirectoryPluginPackageSource {
    pub fn new(root: impl AsRef<Path>, trust: PluginTrustStore) -> Result<Self, DomainError> {
        let root = std::fs::canonicalize(root.as_ref())
            .map_err(|_| DomainError::validation("plugin package directory does not exist"))?;
        if !root.is_dir() {
            return Err(DomainError::validation(
                "plugin package directory must be a directory",
            ));
        }
        Ok(Self {
            root,
            trust,
            policy: PluginAdmissionPolicy::default(),
        })
    }

    pub fn with_policy(mut self, policy: PluginAdmissionPolicy) -> Self {
        self.policy = policy;
        self
    }

    async fn package_dir(
        &self,
        plugin_id: &str,
        artifact_digest: &str,
    ) -> Result<PathBuf, DomainError> {
        if plugin_id.is_empty()
            || plugin_id.len() > 128
            || plugin_id.bytes().any(|byte| {
                !(byte.is_ascii_lowercase()
                    || byte.is_ascii_digit()
                    || byte == b'.'
                    || byte == b'-')
            })
        {
            return Err(DomainError::validation("invalid plugin package id"));
        }
        if !is_sha256_digest(artifact_digest) {
            return Err(DomainError::validation("invalid plugin artifact digest"));
        }
        let candidate = self.root.join(plugin_id).join(&artifact_digest[7..]);
        let package_dir = tokio::fs::canonicalize(candidate)
            .await
            .map_err(|_| DomainError::not_found("plugin package is not staged"))?;
        if !package_dir.starts_with(&self.root) || !package_dir.is_dir() {
            return Err(DomainError::capability_denied(
                "plugin package is outside the configured directory",
            ));
        }
        Ok(package_dir)
    }
}

#[async_trait]
impl PluginPackageSource for DirectoryPluginPackageSource {
    async fn load_verified(
        &self,
        plugin_id: &str,
        artifact_digest: &str,
    ) -> Result<VerifiedPluginPackage, DomainError> {
        let package_dir = self.package_dir(plugin_id, artifact_digest).await?;
        let envelope_bytes =
            read_contained_file(&self.root, &package_dir, "package.json", 2 * 1024 * 1024).await?;
        let runtime_bytes =
            read_contained_file(&self.root, &package_dir, "plugin", 128 * 1024 * 1024).await?;
        ensure_runtime_executable(&package_dir).await?;
        let sbom_bytes =
            read_contained_file(&self.root, &package_dir, "sbom.json", 16 * 1024 * 1024).await?;
        let envelope: PluginPackageEnvelope = serde_json::from_slice(&envelope_bytes)
            .map_err(|_| DomainError::validation("plugin package envelope is invalid"))?;
        if envelope.manifest.id != plugin_id || envelope.artifact.artifact_digest != artifact_digest
        {
            return Err(DomainError::capability_denied(
                "staged plugin package identity does not match the request",
            ));
        }
        verify_package_with_policy(
            envelope,
            &runtime_bytes,
            &sbom_bytes,
            &self.trust,
            &self.policy,
        )
    }
}

async fn read_contained_file(
    root: &Path,
    package_dir: &Path,
    name: &str,
    max_bytes: u64,
) -> Result<Vec<u8>, DomainError> {
    let path = tokio::fs::canonicalize(package_dir.join(name))
        .await
        .map_err(|_| DomainError::not_found(format!("plugin package is missing {name}")))?;
    if !path.starts_with(root) || !path.starts_with(package_dir) || !path.is_file() {
        return Err(DomainError::capability_denied(
            "plugin package file escapes its immutable directory",
        ));
    }
    let metadata = tokio::fs::metadata(&path)
        .await
        .map_err(|_| DomainError::not_found(format!("plugin package is missing {name}")))?;
    if metadata.len() > max_bytes {
        return Err(DomainError::validation(format!(
            "plugin package {name} exceeds its size limit"
        )));
    }
    let bytes = tokio::fs::read(path)
        .await
        .map_err(|_| DomainError::not_found(format!("plugin package is missing {name}")))?;
    if bytes.len() as u64 > max_bytes {
        return Err(DomainError::validation(format!(
            "plugin package {name} exceeds its size limit"
        )));
    }
    Ok(bytes)
}

#[cfg(unix)]
async fn ensure_runtime_executable(package_dir: &Path) -> Result<(), DomainError> {
    use std::os::unix::fs::PermissionsExt;
    let metadata = tokio::fs::metadata(package_dir.join("plugin"))
        .await
        .map_err(|_| DomainError::not_found("plugin package is missing plugin"))?;
    if metadata.permissions().mode() & 0o111 == 0 {
        return Err(DomainError::validation(
            "plugin runtime is not marked executable",
        ));
    }
    Ok(())
}

#[cfg(not(unix))]
async fn ensure_runtime_executable(_package_dir: &Path) -> Result<(), DomainError> {
    Ok(())
}

#[derive(Serialize)]
struct PackageAttestation<'a> {
    kind: &'static str,
    plugin_id: &'a str,
    plugin_version: &'a str,
    artifact_ref: &'a str,
    artifact_digest: &'a str,
    manifest_digest: &'a str,
    runtime_digest: &'a str,
    sbom_digest: &'a str,
}

pub fn sha256_digest(bytes: &[u8]) -> String {
    format!("sha256:{:x}", Sha256::digest(bytes))
}

pub fn package_signing_payload(
    manifest: &PluginManifest,
    artifact: &PluginArtifactDescriptor,
) -> Result<Vec<u8>, DomainError> {
    serde_json::to_vec(&PackageAttestation {
        kind: ATTESTATION_KIND,
        plugin_id: &manifest.id,
        plugin_version: &manifest.version,
        artifact_ref: &artifact.reference,
        artifact_digest: &artifact.artifact_digest,
        manifest_digest: &artifact.manifest_digest,
        runtime_digest: &artifact.runtime_digest,
        sbom_digest: &artifact.sbom_digest,
    })
    .map_err(|_| DomainError::internal())
}

/// Verify bytes already fetched to a quarantine area. The OCI resolver must
/// separately guarantee that `artifact_digest` is the registry manifest it
/// fetched; that digest is signed here so it cannot be swapped afterwards.
pub fn verify_package(
    envelope: PluginPackageEnvelope,
    runtime_bytes: &[u8],
    sbom_bytes: &[u8],
    trust: &PluginTrustStore,
) -> Result<VerifiedPluginPackage, DomainError> {
    verify_package_with_policy(
        envelope,
        runtime_bytes,
        sbom_bytes,
        trust,
        &PluginAdmissionPolicy::default(),
    )
}

/// Verify a package and apply the operator's SBOM admission policy. This is
/// deliberately a separate function from `verify_package` so cryptographic
/// verification remains reusable while production registry wiring can fail
/// closed on vulnerable components.
pub fn verify_package_with_policy(
    envelope: PluginPackageEnvelope,
    runtime_bytes: &[u8],
    sbom_bytes: &[u8],
    trust: &PluginTrustStore,
    policy: &PluginAdmissionPolicy,
) -> Result<VerifiedPluginPackage, DomainError> {
    validate_manifest(&envelope.manifest)?;
    validate_artifact_descriptor(&envelope.artifact)?;
    let manifest_bytes =
        serde_json::to_vec(&envelope.manifest).map_err(|_| DomainError::internal())?;
    verify_digest(
        "plugin manifest",
        &envelope.artifact.manifest_digest,
        &manifest_bytes,
    )?;
    verify_digest(
        "plugin runtime",
        &envelope.artifact.runtime_digest,
        runtime_bytes,
    )?;
    verify_digest("plugin SBOM", &envelope.artifact.sbom_digest, sbom_bytes)?;
    validate_sbom(sbom_bytes)?;
    enforce_sbom_policy(sbom_bytes, policy)?;

    let payload = package_signing_payload(&envelope.manifest, &envelope.artifact)?;
    trust.verify_signature(&envelope.signature, &payload)?;

    let provenance = PluginPackageProvenance {
        artifact_ref: envelope.artifact.reference,
        artifact_digest: envelope.artifact.artifact_digest,
        manifest_digest: envelope.artifact.manifest_digest,
        runtime_digest: envelope.artifact.runtime_digest,
        sbom_digest: envelope.artifact.sbom_digest,
        signer_key_id: envelope.signature.key_id,
        verified_at: OffsetDateTime::now_utc(),
    };
    Ok(VerifiedPluginPackage {
        manifest: envelope.manifest,
        security: PluginSecurity::verified(provenance),
    })
}

fn validate_artifact_descriptor(artifact: &PluginArtifactDescriptor) -> Result<(), DomainError> {
    if !artifact.reference.starts_with("oci://") || !artifact.reference.contains("@sha256:") {
        return Err(DomainError::validation(
            "plugin artifact reference must be an immutable oci:// reference with @sha256 digest",
        ));
    }
    for digest in [
        &artifact.artifact_digest,
        &artifact.manifest_digest,
        &artifact.runtime_digest,
        &artifact.sbom_digest,
    ] {
        if !is_sha256_digest(digest) {
            return Err(DomainError::validation(
                "plugin package contains an invalid sha256 digest",
            ));
        }
    }
    let reference_digest = artifact
        .reference
        .rsplit_once('@')
        .map(|(_, digest)| digest)
        .ok_or_else(|| DomainError::validation("plugin artifact reference is not immutable"))?;
    if reference_digest != artifact.artifact_digest {
        return Err(DomainError::validation(
            "plugin artifact reference digest does not match its descriptor",
        ));
    }
    Ok(())
}

pub(crate) fn is_sha256_digest(value: &str) -> bool {
    value.len() == 71
        && value.starts_with("sha256:")
        && value[7..]
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

fn verify_digest(label: &str, expected: &str, bytes: &[u8]) -> Result<(), DomainError> {
    if sha256_digest(bytes) != expected {
        return Err(DomainError::capability_denied(format!(
            "{label} digest verification failed"
        )));
    }
    Ok(())
}

fn validate_sbom(bytes: &[u8]) -> Result<(), DomainError> {
    let value: serde_json::Value = serde_json::from_slice(bytes)
        .map_err(|_| DomainError::validation("plugin SBOM is not valid JSON"))?;
    let object = value
        .as_object()
        .ok_or_else(|| DomainError::validation("plugin SBOM must be a JSON object"))?;
    let cyclone_dx = object.get("bomFormat").and_then(|v| v.as_str()) == Some("CycloneDX")
        && object.get("specVersion").and_then(|v| v.as_str()).is_some();
    let spdx = object
        .get("spdxVersion")
        .and_then(|v| v.as_str())
        .is_some_and(|version| version.starts_with("SPDX-"));
    if !cyclone_dx && !spdx {
        return Err(DomainError::validation(
            "plugin SBOM must be a CycloneDX or SPDX JSON document",
        ));
    }
    Ok(())
}

fn enforce_sbom_policy(bytes: &[u8], policy: &PluginAdmissionPolicy) -> Result<(), DomainError> {
    if policy.denied_components.is_empty()
        && policy.denied_vulnerability_ids.is_empty()
        && policy.deny_severity_at_or_above.is_none()
    {
        return Ok(());
    }
    let value: serde_json::Value = serde_json::from_slice(bytes)
        .map_err(|_| DomainError::validation("plugin SBOM is not valid JSON"))?;
    let object = value
        .as_object()
        .ok_or_else(|| DomainError::validation("plugin SBOM must be a JSON object"))?;

    for collection_name in ["components", "packages"] {
        if let Some(items) = object
            .get(collection_name)
            .and_then(serde_json::Value::as_array)
        {
            for item in items {
                let Some(item) = item.as_object() else {
                    continue;
                };
                for field in ["name", "purl", "bom-ref", "SPDXID", "downloadLocation"] {
                    if let Some(candidate) = item.get(field).and_then(serde_json::Value::as_str)
                        && policy
                            .denied_components
                            .iter()
                            .any(|denied| denied.eq_ignore_ascii_case(candidate))
                    {
                        return Err(DomainError::capability_denied(
                            "plugin SBOM contains a denied component",
                        ));
                    }
                }
            }
        }
    }

    if let Some(vulnerabilities) = object
        .get("vulnerabilities")
        .and_then(serde_json::Value::as_array)
    {
        for vulnerability in vulnerabilities {
            let Some(vulnerability) = vulnerability.as_object() else {
                continue;
            };
            let id = vulnerability
                .get("id")
                .or_else(|| vulnerability.get("vulnerabilityId"))
                .and_then(serde_json::Value::as_str);
            if let Some(id) = id
                && policy
                    .denied_vulnerability_ids
                    .iter()
                    .any(|denied| denied.eq_ignore_ascii_case(id))
            {
                return Err(DomainError::capability_denied(
                    "plugin SBOM contains a denied vulnerability",
                ));
            }
            let severity = vulnerability_severity(vulnerability);
            if let (Some(actual), Some(threshold)) = (severity, policy.deny_severity_at_or_above)
                && actual >= threshold
            {
                return Err(DomainError::capability_denied(
                    "plugin SBOM contains a vulnerability above the allowed severity",
                ));
            }
        }
    }
    Ok(())
}

fn vulnerability_severity(
    object: &serde_json::Map<String, serde_json::Value>,
) -> Option<SbomSeverity> {
    if let Some(severity) = object.get("severity").and_then(serde_json::Value::as_str)
        && let Some(parsed) = SbomSeverity::parse(severity)
    {
        return Some(parsed);
    }
    object
        .get("ratings")
        .and_then(serde_json::Value::as_array)
        .and_then(|ratings| {
            ratings.iter().find_map(|rating| {
                rating
                    .get("severity")
                    .and_then(serde_json::Value::as_str)
                    .and_then(SbomSeverity::parse)
            })
        })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{PLUGIN_API_VERSION, PluginAction, PluginPack, PluginPermissions, PluginSurface};
    use base64::Engine;
    use ed25519_dalek::{Signer, SigningKey};
    use veilway_domain::{Idempotency, Risk, SideEffect};

    fn manifest() -> PluginManifest {
        PluginManifest {
            id: "com.example.crm".into(),
            version: "1.0.0".into(),
            plugin_api: PLUGIN_API_VERSION.into(),
            namespace: "crm".into(),
            display_name: "CRM".into(),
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
                input_schema: serde_json::json!({"type":"object","additionalProperties":false}),
                output_schema: serde_json::json!({"type":"object"}),
                risk: Risk::Read,
                side_effect: SideEffect::None,
                idempotency: Idempotency::NaturallyIdempotent,
                timeout_ms: 1_000,
                max_output_bytes: 4_096,
                resource_binding: None,
                connector: "crm-api".into(),
                output_profile: None,
            }],
        }
    }

    fn signed_package(runtime: &[u8], sbom: &[u8]) -> (PluginPackageEnvelope, PluginTrustStore) {
        let manifest = manifest();
        let manifest_bytes = serde_json::to_vec(&manifest).unwrap();
        let artifact_digest = format!("sha256:{}", "1".repeat(64));
        let artifact = PluginArtifactDescriptor {
            reference: format!("oci://registry.example.test/veilway/crm@{artifact_digest}"),
            artifact_digest,
            manifest_digest: sha256_digest(&manifest_bytes),
            runtime_digest: sha256_digest(runtime),
            sbom_digest: sha256_digest(sbom),
        };
        let signing_key = SigningKey::from_bytes(&[7; 32]);
        let signature = signing_key.sign(&package_signing_payload(&manifest, &artifact).unwrap());
        let envelope = PluginPackageEnvelope {
            manifest,
            artifact,
            signature: PluginSignature {
                key_id: "example-release".into(),
                algorithm: "ed25519".into(),
                value: base64::engine::general_purpose::STANDARD.encode(signature.to_bytes()),
            },
        };
        let mut trust = PluginTrustStore::new();
        trust
            .add_ed25519_key("example-release", signing_key.verifying_key().as_bytes())
            .unwrap();
        (envelope, trust)
    }

    #[test]
    fn valid_signed_package_produces_verified_provenance() {
        let runtime = b"runtime";
        let sbom = br#"{"bomFormat":"CycloneDX","specVersion":"1.5"}"#;
        let (envelope, trust) = signed_package(runtime, sbom);

        let verified = verify_package(envelope, runtime, sbom, &trust).unwrap();

        assert!(verified.security().is_verified());
        assert_eq!(
            verified
                .security()
                .provenance
                .as_ref()
                .unwrap()
                .signer_key_id,
            "example-release"
        );
    }

    #[test]
    fn admission_policy_rejects_denied_sbom_component() {
        let runtime = b"runtime";
        let sbom = br#"{
            "bomFormat":"CycloneDX",
            "specVersion":"1.5",
            "components":[{"name":"openssl","purl":"pkg:generic/openssl@3.0"}]
        }"#;
        let (envelope, trust) = signed_package(runtime, sbom);
        let mut policy = PluginAdmissionPolicy::default();
        policy
            .denied_components
            .insert("pkg:generic/openssl@3.0".into());
        let error =
            verify_package_with_policy(envelope, runtime, sbom, &trust, &policy).unwrap_err();
        assert_eq!(error.code, veilway_domain::ErrorCode::CapabilityDenied);
    }

    #[test]
    fn admission_policy_rejects_high_severity_vulnerability() {
        let runtime = b"runtime";
        let sbom = br#"{
            "bomFormat":"CycloneDX",
            "specVersion":"1.5",
            "vulnerabilities":[{"id":"CVE-2099-0001","ratings":[{"severity":"high"}]}]
        }"#;
        let (envelope, trust) = signed_package(runtime, sbom);
        let policy = PluginAdmissionPolicy {
            deny_severity_at_or_above: Some(SbomSeverity::High),
            ..PluginAdmissionPolicy::default()
        };
        let error =
            verify_package_with_policy(envelope, runtime, sbom, &trust, &policy).unwrap_err();
        assert_eq!(error.code, veilway_domain::ErrorCode::CapabilityDenied);
    }

    #[test]
    fn modified_runtime_is_rejected() {
        let sbom = br#"{"bomFormat":"CycloneDX","specVersion":"1.5"}"#;
        let (envelope, trust) = signed_package(b"expected", sbom);

        let error = verify_package(envelope, b"tampered", sbom, &trust).unwrap_err();

        assert_eq!(error.code, veilway_domain::ErrorCode::CapabilityDenied);
    }

    #[test]
    fn package_signed_by_unknown_key_is_rejected() {
        let runtime = b"runtime";
        let sbom = br#"{"spdxVersion":"SPDX-2.3"}"#;
        let (envelope, _) = signed_package(runtime, sbom);

        let error = verify_package(envelope, runtime, sbom, &PluginTrustStore::new()).unwrap_err();

        assert_eq!(error.code, veilway_domain::ErrorCode::CapabilityDenied);
    }

    #[tokio::test]
    async fn directory_source_loads_only_digest_addressed_package_files() {
        let runtime = b"runtime";
        let sbom = br#"{"bomFormat":"CycloneDX","specVersion":"1.5"}"#;
        let (envelope, trust) = signed_package(runtime, sbom);
        let artifact_digest = envelope.artifact.artifact_digest.clone();
        let root =
            std::env::temp_dir().join(format!("veilway-package-source-{}", uuid::Uuid::new_v4()));
        let package_dir = root
            .join(&envelope.manifest.id)
            .join(artifact_digest.trim_start_matches("sha256:"));
        std::fs::create_dir_all(&package_dir).unwrap();
        std::fs::write(
            package_dir.join("package.json"),
            serde_json::to_vec(&envelope).unwrap(),
        )
        .unwrap();
        std::fs::write(package_dir.join("plugin"), runtime).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let path = package_dir.join("plugin");
            let mut permissions = std::fs::metadata(&path).unwrap().permissions();
            permissions.set_mode(0o755);
            std::fs::set_permissions(path, permissions).unwrap();
        }
        std::fs::write(package_dir.join("sbom.json"), sbom).unwrap();
        let source = DirectoryPluginPackageSource::new(&root, trust).unwrap();

        let verified = source
            .load_verified("com.example.crm", &artifact_digest)
            .await
            .unwrap();

        assert!(verified.security().is_verified());
        std::fs::remove_dir_all(root).unwrap();
    }

    #[tokio::test]
    async fn directory_source_rejects_unaddressed_paths() {
        let root =
            std::env::temp_dir().join(format!("veilway-package-source-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&root).unwrap();
        let source = DirectoryPluginPackageSource::new(&root, PluginTrustStore::new()).unwrap();

        let error = source
            .load_verified(
                "../../escape",
                "sha256:1111111111111111111111111111111111111111111111111111111111111111",
            )
            .await
            .unwrap_err();

        assert_eq!(error.code, veilway_domain::ErrorCode::ValidationFailed);
        std::fs::remove_dir_all(root).unwrap();
    }
}
