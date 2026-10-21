//! Stages a locally built plugin for the isolated real-Agent smoke test.
//! The minimal SBOM and local artifact identity are test evidence, not a release.
use base64::Engine;
use ed25519_dalek::{Signer, SigningKey};
use std::{error::Error, fs, path::PathBuf};
use veilway_plugin::{
    PluginArtifactDescriptor, PluginManifest, PluginPackageEnvelope, PluginSignature,
    PluginTrustStore, package_signing_payload, sha256_digest, verify_package,
};

fn main() -> Result<(), Box<dyn Error>> {
    let args: Vec<_> = std::env::args().skip(1).collect();
    if args.len() != 4 {
        return Err(
            "usage: stage_test_package MANIFEST RUNTIME EMPTY_PACKAGE_ROOT SEED_FILE".into(),
        );
    }
    let manifest: PluginManifest = serde_json::from_slice(&fs::read(&args[0])?)?;
    let runtime = fs::read(&args[1])?;
    let seed: [u8; 32] = fs::read(&args[3])?.try_into().map_err(|_| "invalid seed")?;
    let key = SigningKey::from_bytes(&seed);
    let sbom = br#"{"bomFormat":"CycloneDX","specVersion":"1.5","metadata":{"component":{"name":"local-agent-test-only","type":"application"}}}"#;
    let digest = sha256_digest(&runtime);
    let artifact = PluginArtifactDescriptor {
        reference: format!("oci://fixture.local/{}/test@{digest}", manifest.id),
        artifact_digest: digest.clone(),
        manifest_digest: sha256_digest(&serde_json::to_vec(&manifest)?),
        runtime_digest: digest.clone(),
        sbom_digest: sha256_digest(sbom),
    };
    let signature = key.sign(&package_signing_payload(&manifest, &artifact)?);
    let envelope = PluginPackageEnvelope {
        manifest,
        artifact,
        signature: PluginSignature {
            key_id: "owned-agent-test".into(),
            algorithm: "ed25519".into(),
            value: base64::engine::general_purpose::STANDARD.encode(signature.to_bytes()),
        },
    };
    let mut trust = PluginTrustStore::new();
    trust.add_ed25519_key("owned-agent-test", key.verifying_key().as_bytes())?;
    verify_package(envelope.clone(), &runtime, sbom, &trust)?;
    let destination = PathBuf::from(&args[2])
        .join(&envelope.manifest.id)
        .join(digest.trim_start_matches("sha256:"));
    if destination.exists() {
        return Err("refusing to overwrite an existing package".into());
    }
    fs::create_dir_all(&destination)?;
    fs::write(
        destination.join("package.json"),
        serde_json::to_vec(&envelope)?,
    )?;
    fs::write(destination.join("sbom.json"), sbom)?;
    fs::copy(&args[1], destination.join("plugin"))?;
    println!(
        "{}",
        serde_json::json!({
            "plugin_id": envelope.manifest.id,
            "artifact_digest": digest,
            "trust_keys": { "owned-agent-test": base64::engine::general_purpose::STANDARD.encode(key.verifying_key().as_bytes()) }
        })
    );
    Ok(())
}
