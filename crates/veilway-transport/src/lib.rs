//! Axum HTTP transport for Veilway.
//!
//! Routes (single port):
//! - `GET  /healthz`                     — liveness
//! - `GET  /readyz`                      — readiness (DB check)
//! - `POST /mcp`                         — MCP streamable HTTP endpoint
//! - `/api/v1/...`                       — control-plane admin API

pub mod account_security;
pub mod admin;
pub mod admin_auth;
pub mod agent_auth;
pub mod agent_runtime;
pub mod application_groups;
pub mod application_shares;
pub mod applications;
pub mod auth;
pub mod configuration_events;
mod connection_audit;
mod connection_budget;
mod connection_lifecycle;
mod credential_totp;
pub mod device_enrollments;
pub mod error;
pub mod execution_logs;
mod jump_assets;
mod jump_sync;
mod live_feed;
pub mod local_accounts;
pub mod mcp_route;
mod native_connection;
mod native_routing;
pub mod onboarding;
mod operation_reviews;
mod permission_templates;
pub mod secret_backends;
mod shutdown;
mod ssh_challenges;
pub mod state;
pub mod totp;
pub mod user_management;
pub mod webauthn;
pub mod workspace_sharing;

pub use shutdown::GatewayShutdown;
pub use state::AppState;

use axum::Router;
use axum::routing::{delete, get, patch, post, put};
use tower_http::request_id::{PropagateRequestIdLayer, SetRequestIdLayer};
use tower_http::trace::TraceLayer;

pub use native_connection::ssh::SshHostKey;

/// Build the application router around a shared [`AppState`].
pub fn build_router(state: AppState) -> Router {
    build_router_with_web(state, None)
}

/// Build the router, optionally serving a built SPA from `web_dist` with an
/// `index.html` fallback (decision D-009).
pub fn build_router_with_web(state: AppState, web_dist: Option<std::path::PathBuf>) -> Router {
    build_router_with_shutdown(state, web_dist, GatewayShutdown::default())
}

/// Build a router with a shutdown handle shared by the server and long-lived routes.
pub fn build_router_with_shutdown(
    state: AppState,
    web_dist: Option<std::path::PathBuf>,
    shutdown: GatewayShutdown,
) -> Router {
    let api = Router::new()
        .route(
            "/workspaces/{slug}/ownership",
            post(workspace_sharing::transfer_ownership),
        )
        .route(
            "/workspaces/{slug}/members",
            get(workspace_sharing::list_members),
        )
        .route(
            "/workspaces/{slug}/members/{user_id}",
            put(workspace_sharing::update_member).delete(workspace_sharing::remove_member),
        )
        .route(
            "/workspaces/{slug}/profile",
            get(workspace_sharing::get_profile).put(workspace_sharing::update_profile),
        )
        .route("/workspaces/{slug}/join", post(workspace_sharing::join))
        .route(
            "/workspaces/{slug}/join-settings",
            get(workspace_sharing::get_join_settings).put(workspace_sharing::update_join_settings),
        )
        .route(
            "/workspaces/{slug}/invite-code",
            post(workspace_sharing::rotate_invite_code),
        )
        .route(
            "/workspaces/{slug}/join-requests",
            get(workspace_sharing::list_join_requests),
        )
        .route(
            "/workspaces/{slug}/join-requests/{id}/approve",
            post(workspace_sharing::approve_join_request),
        )
        .route(
            "/workspaces/{slug}/join-requests/{id}/reject",
            post(workspace_sharing::reject_join_request),
        )
        .route(
            "/workspace-discovery",
            get(workspace_sharing::discover_workspaces),
        )
        .route(
            "/workspaces/{slug}/installations/{id}/sessions",
            get(device_enrollments::sessions),
        )
        .route(
            "/device-enrollments/lookup",
            post(device_enrollments::lookup),
        )
        .route(
            "/device-enrollments/{id}/approve",
            post(device_enrollments::approve),
        )
        .route(
            "/device-enrollments/{id}/reject",
            post(device_enrollments::reject),
        )
        .route(
            "/workspaces/{slug}/installations/{id}/revoke",
            post(device_enrollments::revoke),
        )
        .route(
            "/workspaces/{slug}/installations",
            get(device_enrollments::list),
        )
        .route(
            "/workspaces/{slug}/configuration-events",
            get(configuration_events::activity),
        )
        .route(
            "/application-types",
            get(applications::list_application_types),
        )
        .route(
            "/application-types/{type_id}",
            get(applications::get_application_type),
        )
        .route(
            "/workspaces/{slug}/applications",
            get(applications::list).post(applications::create_application),
        )
        .route(
            "/workspaces/{slug}/applications/latencies",
            post(applications::measure_latencies),
        )
        .route(
            "/workspaces/{slug}/applications/ssh-host-key",
            post(applications::discover_ssh_host_key),
        )
        .route(
            "/workspaces/{slug}/application-groups",
            get(application_groups::list).post(application_groups::create),
        )
        .route(
            "/workspaces/{slug}/application-groups/{id}",
            patch(application_groups::rename).delete(application_groups::delete),
        )
        .route(
            "/workspaces/{slug}/applications/{id}/group",
            put(application_groups::set_group),
        )
        .route(
            "/workspaces/{slug}/applications/{id}/shares",
            get(application_shares::list).post(application_shares::create),
        )
        .route(
            "/workspaces/{slug}/applications/{id}/shares/{share}",
            delete(application_shares::delete),
        )
        .route(
            "/workspaces/{slug}/applications/{id}",
            get(applications::get_application)
                .patch(applications::update_application)
                .delete(applications::delete_application),
        )
        .route(
            "/workspaces/{slug}/applications/{id}/access-policy/catalog",
            post(applications::sql_catalog),
        )
        .route(
            "/workspaces/{slug}/permission-templates",
            get(permission_templates::list).post(permission_templates::change),
        )
        .route(
            "/workspaces/{slug}/operation-reviews",
            get(operation_reviews::list),
        )
        .route(
            "/workspaces/{slug}/operation-reviews/{id}",
            post(operation_reviews::decide),
        )
        .route(
            "/workspaces/{slug}/operation-audits",
            get(connection_audit::operations),
        )
        .route(
            "/workspaces/{slug}/applications/{id}/check",
            post(applications::check_application),
        )
        .route(
            "/workspaces/{slug}/applications/{id}/policy",
            put(applications::set_policy),
        )
        .route(
            "/workspaces",
            post(admin::create_workspace).get(admin::list_workspaces),
        )
        .route(
            "/workspaces/{slug}/connection-sessions",
            get(connection_audit::list),
        )
        .route("/live-feed", get(live_feed::snapshot))
        .route("/live-feed/stream", get(live_feed::stream))
        .route(
            "/workspaces/{slug}/live-feed",
            get(live_feed::workspace_snapshot),
        )
        .route(
            "/workspaces/{slug}/live-feed/stream",
            get(live_feed::workspace_stream),
        )
        .route(
            "/workspaces/{slug}/connection-sessions/{id}",
            get(connection_audit::detail),
        )
        .route(
            "/workspaces/{slug}/connection-sessions/{id}/activities",
            get(connection_audit::activities),
        )
        .route(
            "/workspaces/{slug}/connection-sessions/{id}/content/{content_id}",
            get(connection_audit::content),
        )
        .route(
            "/workspaces/{slug}/connection-sessions/{id}/recordings/{recording_id}",
            get(connection_audit::terminal_recording),
        )
        .route(
            "/workspaces/{slug}/connection-sessions/{id}/recordings/{recording_id}/cast",
            get(connection_audit::terminal_recording_cast),
        )
        .route(
            "/workspaces/{slug}/audit-events",
            get(admin::list_audit_events),
        )
        .route(
            "/workspaces/{slug}/execution-log-policy",
            get(execution_logs::get_policy).put(execution_logs::update_policy),
        )
        .route(
            "/workspaces/{slug}/audit-events/{id}/content",
            get(execution_logs::detail),
        )
        .route(
            "/workspaces/{slug}/credentials",
            post(admin::create_credential).get(admin::list_credentials),
        )
        .route(
            "/workspaces/{slug}/credentials/{id}",
            get(admin::get_credential)
                .put(admin::update_credential)
                .delete(admin::delete_credential),
        )
        .route(
            "/workspaces/{slug}/credentials/{id}/usage",
            get(admin::credential_usage),
        )
        .route(
            "/workspaces/{slug}/credentials/{id}/totp",
            post(credential_totp::show),
        )
        .route(
            "/workspaces/{slug}/credentials/{id}/enable",
            post(admin::enable_credential),
        )
        .route(
            "/workspaces/{slug}/credentials/{id}/disable",
            post(admin::disable_credential),
        )
        .route(
            "/workspaces/{slug}/credentials/{id}/promote",
            post(admin::promote_credential),
        )
        .route(
            "/users",
            get(user_management::list_users).post(user_management::create_user),
        )
        .route(
            "/users/{id}",
            put(user_management::update_user).delete(user_management::delete_user),
        )
        .route(
            "/users/{id}/password",
            post(user_management::reset_password),
        )
        .route(
            "/settings",
            get(user_management::get_settings).put(user_management::update_settings),
        )
        .route(
            "/secret-backends/summary",
            get(secret_backends::list_summaries),
        )
        .route(
            "/secret-backends/test-resolve",
            post(secret_backends::test_resolve),
        )
        .route(
            "/secret-backends",
            get(secret_backends::list).post(secret_backends::create),
        )
        .route(
            "/secret-backends/{id}",
            get(secret_backends::get)
                .put(secret_backends::update)
                .delete(secret_backends::delete),
        )
        .route(
            "/secret-backends/{id}/check",
            post(secret_backends::check_health),
        )
        .route(
            "/account/security",
            get(account_security::security_overview),
        )
        .route("/account/password", post(account_security::change_password))
        .route("/account/totp/setup", post(account_security::totp_setup))
        .route("/account/totp/enable", post(account_security::totp_enable))
        .route(
            "/account/totp/disable",
            post(account_security::totp_disable),
        )
        .route(
            "/account/totp/recovery-codes",
            post(account_security::totp_recovery_codes),
        )
        .route(
            "/account/passkeys/options",
            post(account_security::passkey_register_options),
        )
        .route(
            "/account/passkeys",
            post(account_security::passkey_register_finish),
        )
        .route(
            "/account/passkeys/{id}",
            axum::routing::delete(account_security::passkey_delete),
        )
        .route(
            "/account",
            axum::routing::delete(account_security::delete_account),
        )
        .route("/onboarding/batches", get(onboarding::list_pending))
        .route("/onboarding/batches/{id}", get(onboarding::get_detail))
        .route("/onboarding/batches/{id}/commit", post(onboarding::commit))
        .route(
            "/onboarding/batches/{id}/discard",
            post(onboarding::discard),
        )
        .route(
            "/workspaces/{slug}/applications/{id}/assets",
            get(jump_assets::list)
                .post(jump_assets::upsert)
                .patch(jump_assets::update)
                .delete(jump_assets::delete),
        )
        .route(
            "/workspaces/{slug}/applications/{id}/assets/sync",
            post(jump_sync::sync).layer(axum::extract::DefaultBodyLimit::max(128 * 1024)),
        )
        .merge(ssh_challenges::routes())
        .route_layer(axum::middleware::from_fn_with_state(
            state.clone(),
            connection_lifecycle::notify_control_commit,
        ))
        .route_layer(axum::middleware::from_fn_with_state(
            state.clone(),
            admin_auth::guard,
        ))
        // Agent bootstrap and login routes deliberately do not inherit the
        // control-plane administrator guard.
        .route("/device-enrollments", post(device_enrollments::start))
        .route("/device-enrollments/token", post(device_enrollments::poll))
        .route("/auth/token", post(device_enrollments::token))
        .route(
            "/runtime-sessions/{id}/end",
            post(device_enrollments::end_runtime),
        )
        .route("/device-onboarding/batches", post(onboarding::stage_batch))
        .route(
            "/device-onboarding/batches/{id}",
            get(onboarding::poll_batch),
        )
        .route("/auth/setup", post(local_accounts::setup))
        .route("/auth/sign-in", post(local_accounts::sign_in))
        .route(
            "/auth/passkey/options",
            post(account_security::passkey_login_options),
        )
        .route(
            "/auth/passkey/verify",
            post(account_security::passkey_login_finish),
        )
        .route("/auth/register", post(local_accounts::register))
        .route("/auth/join-preview", post(local_accounts::join_preview))
        .route("/auth/config", get(admin_auth::config))
        .route("/auth/session", get(admin_auth::session))
        .route("/auth/logout", post(admin_auth::logout))
        .route("/auth/login", get(admin_auth::login))
        .route("/auth/callback", get(admin_auth::callback))
        .layer(axum::middleware::from_fn(prevent_admin_response_cache))
        .route("/agent-runtime/settings", get(agent_runtime::settings))
        .route("/agent-runtime/ca.crt", get(agent_runtime::ca_cert))
        .route("/agent-runtime/{digest}", get(agent_runtime::package));

    let router = Router::new()
        .route("/healthz", get(healthz))
        .route("/readyz", get(readyz))
        .route(
            "/api/v1/applications/{id}/assets",
            get(jump_assets::discover),
        )
        .route(
            "/api/v1/applications/{id}/connection",
            get(native_connection::describe),
        )
        .route(
            "/api/v1/applications/{id}/tunnel",
            get(native_connection::open),
        )
        .route(
            "/api/v1/applications/{id}/tunnel/{connection_id}/renew",
            post(native_connection::renew),
        )
        .layer(axum::Extension(
            native_connection::RenewalRegistry::default(),
        ))
        .layer(axum::Extension(native_connection::CancelRegistry::default()))
        .layer(axum::Extension(
            connection_budget::ConnectionBudget::default(),
        ))
        .route(
            "/mcp",
            post(mcp_route::mcp_endpoint)
                .get(mcp_route::mcp_event_stream)
                .layer(axum::Extension(std::sync::Arc::new(
                    mcp_route::McpHttpSessions::default(),
                ))),
        )
        .nest("/api/v1", api);

    // SPA static serving with an explicit index.html fallback. Only mounted
    // when the dist directory exists, so a bare API server keeps plain 404s.
    // The fallback only handles GET; API/MCP routes keep precedence.
    let router = match web_dist {
        Some(dir) if dir.join("index.html").exists() => {
            let index = dir.join("index.html");
            let dist = dir;
            router.fallback(get(move |uri: axum::http::Uri| {
                let dist = dist.clone();
                let index = index.clone();
                async move { spa_response(dist, index, uri).await }
            }))
        }
        _ => router,
    };

    let sync = jump_sync::Registry::default();
    sync.start(&state, &shutdown);
    router
        .layer(axum::Extension(sync))
        .layer(axum::Extension(ssh_challenges::Registry::default()))
        .layer(axum::Extension(shutdown))
        .layer(
            TraceLayer::new_for_http()
                .make_span_with(|request: &axum::extract::Request| {
                    // URI queries can contain OIDC codes; even path segments can
                    // contain resource secrets. Only log the router's template.
                    let route = request
                        .extensions()
                        .get::<axum::extract::MatchedPath>()
                        .map(axum::extract::MatchedPath::as_str)
                        .unwrap_or("unmatched");
                    tracing::debug_span!("http_request", method = %request.method(), route)
                })
                .on_failure(
                    |failure: tower_http::classify::ServerErrorsFailureClass,
                     latency: std::time::Duration,
                     _span: &tracing::Span| {
                        match failure {
                            tower_http::classify::ServerErrorsFailureClass::StatusCode(
                                axum::http::StatusCode::BAD_GATEWAY
                                | axum::http::StatusCode::SERVICE_UNAVAILABLE
                                | axum::http::StatusCode::GATEWAY_TIMEOUT,
                            ) => {
                                tracing::warn!(
                                    classification = %failure,
                                    ?latency,
                                    "upstream or readiness check failed"
                                );
                            }
                            _ => {
                                tracing::error!(
                                    classification = %failure,
                                    ?latency,
                                    "response failed"
                                );
                            }
                        }
                    },
                ),
        )
        .layer(PropagateRequestIdLayer::x_request_id())
        .layer(SetRequestIdLayer::x_request_id(
            tower_http::request_id::MakeRequestUuid,
        ))
        .with_state(state)
}

async fn healthz() -> &'static str {
    "ok"
}

/// Control-plane responses include one-time credentials and private metadata.
/// Cover errors as well, including extractor rejections.
async fn prevent_admin_response_cache(
    request: axum::extract::Request,
    next: axum::middleware::Next,
) -> axum::response::Response {
    let mut response = next.run(request).await;
    let headers = response.headers_mut();
    headers.insert(
        axum::http::header::CACHE_CONTROL,
        axum::http::HeaderValue::from_static("no-store"),
    );
    headers
        .entry(axum::http::header::X_CONTENT_TYPE_OPTIONS)
        .or_insert(axum::http::HeaderValue::from_static("nosniff"));
    headers
        .entry(axum::http::header::X_FRAME_OPTIONS)
        .or_insert(axum::http::HeaderValue::from_static("DENY"));
    headers
        .entry(axum::http::header::REFERRER_POLICY)
        .or_insert(axum::http::HeaderValue::from_static("same-origin"));
    response
}

/// Serve immutable SPA assets and navigation fallback. Reserved API paths,
/// missing assets and paths resolving outside the configured root are 404s.
async fn spa_response(
    dist: std::path::PathBuf,
    index: std::path::PathBuf,
    uri: axum::http::Uri,
) -> axum::response::Response {
    use axum::response::IntoResponse;
    let not_found = || (axum::http::StatusCode::NOT_FOUND, "not found").into_response();
    let rel = uri.path().trim_start_matches('/');
    let namespace = rel.split('/').next().unwrap_or_default();
    if matches!(namespace, "api" | "mcp" | "proxy" | "healthz" | "readyz")
        || rel.contains('\\')
        || rel.split('/').any(|segment| segment.starts_with('.'))
    {
        return not_found();
    }
    let candidate = dist.join(rel);
    let file = if tokio::fs::metadata(&candidate)
        .await
        .is_ok_and(|metadata| metadata.is_file())
    {
        candidate
    } else if namespace == "assets" || std::path::Path::new(rel).extension().is_some() {
        return not_found();
    } else {
        index
    };
    let Ok(root) = tokio::fs::canonicalize(&dist).await else {
        return not_found();
    };
    let Ok(file) = tokio::fs::canonicalize(file).await else {
        return not_found();
    };
    if !file.starts_with(root) {
        return not_found();
    }
    serve_file(file).await
}

async fn serve_file(path: std::path::PathBuf) -> axum::response::Response {
    use axum::http::{StatusCode, header};
    use axum::response::IntoResponse;

    match tokio::fs::read(&path).await {
        Ok(bytes) => {
            let mime = mime_for(&path);
            // The SPA entry point must never outlive a rebuild; hashed assets can
            // be cached forever because their name changes with their content.
            let cache = if path.file_name().and_then(|name| name.to_str()) == Some("index.html") {
                "no-store"
            } else if path
                .components()
                .any(|component| component.as_os_str() == "assets")
            {
                "public, max-age=31536000, immutable"
            } else {
                "no-cache"
            };
            (
                [
                    (header::CONTENT_TYPE, mime),
                    (header::CACHE_CONTROL, cache),
                    (header::X_CONTENT_TYPE_OPTIONS, "nosniff"),
                    (header::X_FRAME_OPTIONS, "DENY"),
                    (header::REFERRER_POLICY, "same-origin"),
                ],
                bytes,
            )
                .into_response()
        }
        Err(_) => (StatusCode::NOT_FOUND, "not found").into_response(),
    }
}

fn mime_for(path: &std::path::Path) -> &'static str {
    match path.extension().and_then(|e| e.to_str()) {
        Some("html") => "text/html; charset=utf-8",
        Some("css") => "text/css; charset=utf-8",
        Some("js") => "application/javascript; charset=utf-8",
        Some("json") => "application/json",
        Some("svg") => "image/svg+xml",
        Some("png") => "image/png",
        Some("webp") => "image/webp",
        Some("woff2") => "font/woff2",
        Some("ico") => "image/x-icon",
        _ => "application/octet-stream",
    }
}

async fn readyz(
    axum::extract::State(state): axum::extract::State<AppState>,
    axum::Extension(shutdown): axum::Extension<GatewayShutdown>,
) -> Result<&'static str, axum::http::StatusCode> {
    tokio::select! {
        biased;
        _ = shutdown.requested() => Err(axum::http::StatusCode::SERVICE_UNAVAILABLE),
        ready = state.store.ping() => if ready {
            Ok("ready")
        } else {
            Err(axum::http::StatusCode::SERVICE_UNAVAILABLE)
        },
    }
}

/// Helper for embedding the router in tests without a network socket.
pub fn app_for_test(state: AppState) -> Router {
    build_router(state)
}

#[cfg(test)]
mod tests {
    use super::mime_for;
    use std::path::Path;

    #[test]
    fn mime_for_covers_spa_image_assets() {
        assert_eq!(
            mime_for(Path::new("assets/gateway-optics.webp")),
            "image/webp"
        );
        assert_eq!(mime_for(Path::new("assets/mysql.png")), "image/png");
        assert_eq!(
            mime_for(Path::new("assets/app.js")),
            "application/javascript; charset=utf-8"
        );
    }
}
