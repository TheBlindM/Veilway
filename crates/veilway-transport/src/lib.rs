//! Axum HTTP transport for Veilway.
//!
//! Routes (single port):
//! - `GET  /healthz`                     — liveness
//! - `GET  /readyz`                      — readiness (DB check)
//! - `POST /mcp`                         — MCP streamable HTTP endpoint
//! - `/api/v1/...`                       — control-plane admin API

pub mod admin;
pub mod admin_auth;
pub mod agent_auth;
pub mod agent_runtime;
pub mod applications;
pub mod auth;
pub mod device_enrollments;
pub mod error;
pub mod execution_logs;
pub mod local_accounts;
pub mod mcp_route;
pub mod proposals;
pub mod proxy_route;
pub mod ssh_console;
pub mod state;
pub mod user_management;
pub mod workspace_sharing;

pub use state::AppState;

use axum::Router;
use axum::routing::{get, post, put};
use tower_http::request_id::{PropagateRequestIdLayer, SetRequestIdLayer};
use tower_http::trace::TraceLayer;

/// Build the application router around a shared [`AppState`].
pub fn build_router(state: AppState) -> Router {
    build_router_with_web(state, None)
}

/// Build the router, optionally serving a built SPA from `web_dist` with an
/// `index.html` fallback (decision D-009).
pub fn build_router_with_web(state: AppState, web_dist: Option<std::path::PathBuf>) -> Router {
    let api = Router::new()
        .route(
            "/workspaces/{slug}/ownership",
            post(workspace_sharing::transfer_ownership),
        )
        .route(
            "/workspaces/{slug}/members/{user}/applications",
            get(workspace_sharing::member_applications),
        )
        .route(
            "/workspaces/{slug}/members/{user}/applications/{application}",
            put(workspace_sharing::grant_operations),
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
            "/workspaces/{slug}/invitations",
            post(workspace_sharing::invite).get(workspace_sharing::list_invitations),
        )
        .route(
            "/workspaces/{slug}/invitations/{id}",
            axum::routing::delete(workspace_sharing::cancel_invitation),
        )
        .route(
            "/workspaces/invitations/accept",
            post(workspace_sharing::accept_invitation),
        )
        .route(
            "/workspaces/{slug}/installations/{id}/applications",
            put(device_enrollments::update_applications),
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
        .route("/workspaces/{slug}/ssh-console", get(ssh_console::list))
        .route(
            "/workspaces/{slug}/configuration-events",
            get(ssh_console::activity),
        )
        .route(
            "/workspaces/{slug}/ssh-targets/{name}/check",
            post(ssh_console::check),
        )
        .route(
            "/workspaces/{slug}/ssh-targets/{name}/restore-access",
            post(ssh_console::restore),
        )
        .route(
            "/workspaces/{slug}/ssh-connection-proposals",
            get(proposals::list).post(proposals::create),
        )
        .route(
            "/workspaces/{slug}/ssh-connection-proposals/{id}/approve",
            post(proposals::approve),
        )
        .route(
            "/workspaces/{slug}/ssh-connection-proposals/{id}/reject",
            post(proposals::reject),
        )
        .route(
            "/workspaces/{slug}/ssh-connection-proposals/{id}/cancel",
            post(proposals::cancel),
        )
        .route("/workspaces/{slug}/applications", get(applications::list))
        .route(
            "/workspaces/{slug}/mysql-targets",
            post(applications::create_mysql).get(applications::list_mysql_targets),
        )
        .route(
            "/workspaces/{slug}/mysql-targets/{id}",
            axum::routing::delete(applications::delete_mysql_target),
        )
        .route(
            "/workspaces/{slug}/redis-targets",
            post(applications::create_redis).get(applications::list_redis_targets),
        )
        .route(
            "/workspaces/{slug}/redis-targets/{id}",
            axum::routing::delete(applications::delete_redis_target),
        )
        .route(
            "/workspaces/{slug}/applications/{id}/policy",
            put(applications::set_policy),
        )
        .route("/session-policy", get(admin::session_policy))
        .route(
            "/workspaces",
            post(admin::create_workspace).get(admin::list_workspaces),
        )
        .route(
            "/workspaces/{slug}/agents",
            post(admin::create_agent).get(admin::list_agents),
        )
        .route(
            "/workspaces/{slug}/client-keys",
            post(admin::create_client_key).get(admin::list_client_keys),
        )
        .route(
            "/workspaces/{slug}/client-keys/{id}/rotate",
            post(admin::rotate_client_key),
        )
        .route(
            "/workspaces/{slug}/client-keys/{id}/revoke",
            post(admin::revoke_client_key),
        )
        .route(
            "/workspaces/{slug}/capabilities",
            post(admin::create_capability).get(admin::list_capabilities),
        )
        .route(
            "/workspaces/{slug}/capabilities/{id}/revoke",
            post(admin::revoke_capability),
        )
        .route(
            "/workspaces/{slug}/capabilities/{id}/events",
            get(admin::list_capability_events),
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
            "/workspaces/{slug}/proxy-rules",
            post(admin::create_proxy_rule).get(admin::list_proxy_rules),
        )
        .route(
            "/workspaces/{slug}/ssh-targets",
            post(admin::create_ssh_target).get(admin::list_ssh_targets),
        )
        .route(
            "/workspaces/{slug}/ssh-targets/{name}",
            get(admin::get_ssh_target)
                .put(admin::update_ssh_target)
                .delete(admin::delete_ssh_target),
        )
        .route(
            "/workspaces/{slug}/ssh-targets/{name}/connection",
            put(admin::update_ssh_connection),
        )
        .route(
            "/workspaces/{slug}/acr-credentials",
            post(admin::create_acr_credential).get(admin::list_acr_credentials),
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
            "/workspaces/{slug}/credentials/{id}/reveal",
            post(admin::reveal_credential),
        )
        .route(
            "/plugins",
            post(admin::install_plugin).get(admin::list_plugins),
        )
        .route("/plugin-catalog", get(admin::list_plugin_catalog))
        .route(
            "/plugin-catalog/{plugin_id}/install",
            post(admin::install_catalog_plugin),
        )
        .route("/plugins/packages/admit", post(admin::admit_plugin_package))
        .route(
            "/plugins/{plugin_id}/upgrade/preview",
            post(admin::preview_plugin_upgrade),
        )
        .route("/plugins/{plugin_id}/upgrade", post(admin::upgrade_plugin))
        .route(
            "/plugins/{plugin_id}/rollback",
            post(admin::rollback_plugin),
        )
        .route("/plugins/{plugin_id}/enable", post(admin::enable_plugin))
        .route("/plugins/{plugin_id}/disable", post(admin::disable_plugin))
        .route("/plugins/{plugin_id}/health", get(admin::plugin_health))
        .route(
            "/workspaces/{slug}/plugin-bindings/{plugin_id}",
            post(admin::bind_plugin).delete(admin::unbind_plugin),
        )
        .route("/sessions/{session_id}/revoke", post(admin::revoke_session))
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
        .route_layer(axum::middleware::from_fn_with_state(
            state.clone(),
            admin_auth::guard,
        ))
        // Agent bootstrap and login routes deliberately do not inherit the
        // control-plane administrator guard.
        .route("/device-enrollments", post(device_enrollments::start))
        .route("/device-enrollments/token", post(device_enrollments::poll))
        .route("/auth/token", post(device_enrollments::token))
        .route("/agent-runtime/settings", get(agent_runtime::settings))
        .route(
            "/runtime-sessions/{id}/end",
            post(device_enrollments::end_runtime),
        )
        .route("/agent-runtime/{digest}", get(agent_runtime::package))
        .route("/auth/setup", post(local_accounts::setup))
        .route("/auth/sign-in", post(local_accounts::sign_in))
        .route("/auth/register", post(local_accounts::register))
        .route("/auth/invitation", post(local_accounts::invitation))
        .route("/auth/config", get(admin_auth::config))
        .route("/auth/session", get(admin_auth::session))
        .route("/auth/logout", post(admin_auth::logout))
        .route("/auth/login", get(admin_auth::login))
        .route("/auth/callback", get(admin_auth::callback))
        .layer(axum::middleware::from_fn(prevent_admin_response_cache));

    let router = Router::new()
        .route("/healthz", get(healthz))
        .route("/readyz", get(readyz))
        .route(
            "/mcp",
            post(mcp_route::mcp_endpoint)
                .get(mcp_route::mcp_event_stream)
                .layer(axum::Extension(std::sync::Arc::new(
                    mcp_route::McpHttpSessions::default(),
                ))),
        )
        .route(
            "/proxy/{slug}/{*rest}",
            axum::routing::any(proxy_route::proxy_handler),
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

    router
        .layer(
            TraceLayer::new_for_http().make_span_with(|request: &axum::extract::Request| {
                // URI queries can contain OIDC codes; even path segments can
                // contain resource secrets. Only log the router's template.
                let route = request
                    .extensions()
                    .get::<axum::extract::MatchedPath>()
                    .map(axum::extract::MatchedPath::as_str)
                    .unwrap_or("unmatched");
                tracing::debug_span!("http_request", method = %request.method(), route)
            }),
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
    response.headers_mut().insert(
        axum::http::header::CACHE_CONTROL,
        axum::http::HeaderValue::from_static("no-store"),
    );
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
            ([(header::CONTENT_TYPE, mime)], bytes).into_response()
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
        Some("woff2") => "font/woff2",
        Some("ico") => "image/x-icon",
        _ => "application/octet-stream",
    }
}

async fn readyz(
    axum::extract::State(state): axum::extract::State<AppState>,
) -> Result<&'static str, axum::http::StatusCode> {
    match state.store.ping().await {
        true => Ok("ready"),
        false => Err(axum::http::StatusCode::SERVICE_UNAVAILABLE),
    }
}

/// Helper for embedding the router in tests without a network socket.
pub fn app_for_test(state: AppState) -> Router {
    build_router(state)
}
