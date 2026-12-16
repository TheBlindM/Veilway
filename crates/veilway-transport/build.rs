use flate2::{Compression, GzBuilder};
use serde::Deserialize;
use std::{
    collections::BTreeMap,
    env, fs, io,
    path::{Path, PathBuf},
};
use tar::{Builder, Header};

#[derive(Deserialize)]
struct Package {
    version: String,
    files: Vec<String>,
    bin: BTreeMap<String, String>,
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let source = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../tools/agent-dpop-client");
    let output = PathBuf::from(env::var("OUT_DIR")?);
    let runtime = build_package(&source, "package.json", &output.join("veilway-agent.tgz"))?;
    build_package(
        &source,
        "launcher-package.json",
        &output.join("veilway-launcher.tgz"),
    )?;
    println!(
        "cargo:rustc-env=VEILWAY_RUNTIME_VERSION={}",
        runtime.version
    );
    Ok(())
}

fn build_package(
    source: &Path,
    manifest_name: &str,
    output: &Path,
) -> Result<Package, Box<dyn std::error::Error>> {
    let manifest_path = source.join(manifest_name);
    println!("cargo:rerun-if-changed={}", manifest_path.display());
    let manifest = fs::read(&manifest_path)?;
    let package: Package = serde_json::from_slice(&manifest)?;
    let gzip = GzBuilder::new().write(fs::File::create(output)?, Compression::default());
    let mut archive = Builder::new(gzip);
    append(&mut archive, "package.json", &manifest, 0o644)?;
    for name in &package.files {
        let path = source.join(name);
        println!("cargo:rerun-if-changed={}", path.display());
        let mode = if package.bin.values().any(|entry| entry == name) {
            0o755
        } else {
            0o644
        };
        append(&mut archive, name, &fs::read(path)?, mode)?;
    }
    archive.into_inner()?.finish()?;
    Ok(package)
}

fn append(
    archive: &mut Builder<impl io::Write>,
    name: &str,
    bytes: &[u8],
    mode: u32,
) -> io::Result<()> {
    let mut header = Header::new_gnu();
    header.set_size(bytes.len() as u64);
    header.set_mode(mode);
    archive.append_data(&mut header, format!("package/{name}"), bytes)
}
