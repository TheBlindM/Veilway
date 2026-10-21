//! Public, credential-free runtime metadata and the current immutable package.
use crate::AppState;
use axum::{
    Json,
    extract::{Path, State},
    http::StatusCode,
    response::IntoResponse,
};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
const PACKAGE: &[u8] =
    include_bytes!("../../../tools/agent-dpop-client/dist/veilway-agent-0.3.0-dev.3.tgz");
fn digest() -> String {
    format!("{:x}.tgz", Sha256::digest(PACKAGE))
}
pub async fn package(Path(id): Path<String>) -> axum::response::Response {
    if id != digest() {
        return StatusCode::NOT_FOUND.into_response();
    }
    (
        [
            ("content-type", "application/gzip"),
            ("x-content-type-options", "nosniff"),
        ],
        PACKAGE,
    )
        .into_response()
}
pub async fn settings(State(state): State<AppState>) -> Json<Value> {
    let origin = state.agent_auth.public_origin();
    let ready = origin.starts_with("https://")
        || url::Url::parse(origin)
            .ok()
            .and_then(|u| u.host_str().map(str::to_owned))
            .is_some_and(|host| {
                matches!(host.as_str(), "127.0.0.1" | "[::1]" | "::1" | "localhost")
            });
    Json(
        json!({"public_origin":origin,"audience":state.agent_auth.issuer_policy().audience(),"runtime_package_url":format!("{origin}/api/v1/agent-runtime/{}",digest()),"runtime_version":"0.3.0-dev.3","export_ready":ready}),
    )
}
