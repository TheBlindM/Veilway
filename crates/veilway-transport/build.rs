use flate2::{Compression, GzBuilder};
use serde::Deserialize;
use std::{env, fs, io, path::PathBuf};
use tar::{Builder, Header};

#[derive(Deserialize)]
struct Package {
    version: String,
    files: Vec<String>,
    bin: Binaries,
}

#[derive(Deserialize)]
struct Binaries {
    veilway: String,
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let source = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../tools/agent-dpop-client");
    let manifest_path = source.join("package.json");
    println!("cargo:rerun-if-changed={}", manifest_path.display());
    let manifest = fs::read(&manifest_path)?;
    let package: Package = serde_json::from_slice(&manifest)?;
    println!(
        "cargo:rustc-env=VEILWAY_RUNTIME_VERSION={}",
        package.version
    );

    let output = PathBuf::from(env::var("OUT_DIR")?).join("veilway-agent.tgz");
    let gzip = GzBuilder::new().write(fs::File::create(output)?, Compression::default());
    let mut archive = Builder::new(gzip);
    append(&mut archive, "package.json", &manifest, 0o644)?;
    for name in package.files {
        let path = source.join(&name);
        println!("cargo:rerun-if-changed={}", path.display());
        let mode = if name == package.bin.veilway {
            0o755
        } else {
            0o644
        };
        append(&mut archive, &name, &fs::read(path)?, mode)?;
    }
    archive.into_inner()?.finish()?;
    Ok(())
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
