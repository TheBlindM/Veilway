fn main() {
    // sqlx::migrate! embeds SQL migrations at compile time; ensure Cargo
    // re-runs compilation whenever migration files are added or modified.
    println!("cargo:rerun-if-changed=migrations");
}
