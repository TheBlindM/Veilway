fn main() {
    // sqlx::migrate! embeds SQL at compile time. Include added and changed
    // migrations in incremental builds, even when no Rust source changed.
    println!("cargo:rerun-if-changed=migrations");
}
