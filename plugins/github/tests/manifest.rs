use serde_json::from_str;
use std::path::PathBuf;
use veilway_plugin::{PluginManifest, validate_manifest};

#[test]
fn reference_manifest_passes_core_conformance_lint() {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("manifest.json");
    let manifest: PluginManifest =
        from_str(&std::fs::read_to_string(path).expect("manifest exists")).expect("valid JSON");
    validate_manifest(&manifest).expect("reference manifest is compatible with Core");
    assert_eq!(manifest.namespace, "github");
    assert_eq!(manifest.packs.len(), 1);
    assert_eq!(manifest.actions.len(), 1);
}
