//! Veilway server: single-port gateway serving health checks, the MCP
//! capability endpoint and the control-plane admin API.

mod config;
mod seed;
mod ssh_adapter;

use std::sync::Arc;

use veilway_mcp::{ActionExecutor, FixedActionExecutor, McpGateway, StoreToolCatalog, ToolCatalog};
use veilway_persistence::{DatabaseStore, connect_and_migrate};
use veilway_policy::CapabilityAuthorizer;
use veilway_transport::AppState;

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| "veilway=info,tower_http=info".into()),
        )
        .json()
        .init();

    // Release jobs can migrate without exposing an API listener or receiving
    // the admin credential. The persistence factory coordinates migrations
    // using each database's locking semantics.
    let arguments: Vec<_> = std::env::args_os().skip(1).collect();
    if !arguments.is_empty() {
        if arguments.len() != 1 || arguments[0] != "--migrate" {
            anyhow::bail!("supported command: veilway-server [--migrate]");
        }
        let url = std::env::var("VEILWAY_DATABASE_URL")
            .map_err(|_| anyhow::anyhow!("VEILWAY_DATABASE_URL is required for --migrate"))?;
        let pool = connect_and_migrate(&url).await?;
        pool.close().await;
        tracing::info!("database migrations complete");
        return Ok(());
    }

    let config = config::ServerConfig::from_env()?;
    let admin_auth = config.admin_auth.clone();
    // Persistence + migrations.
    let pool = connect_and_migrate(&config.database_url).await?;
    let directory = std::env::var_os("VEILWAY_DATA_DIR").map(std::path::PathBuf::from);
    let master_key = if config.dev_mode || directory.is_some() {
        if std::env::var_os("VEILWAY_MASTER_KEY").is_some()
            || !DatabaseStore::new(pool.clone())
                .has_encrypted_material()
                .await?
        {
            veilway_persistence::MasterKey::load_or_derive(directory.as_deref())?
        } else {
            veilway_persistence::MasterKey::load_existing_file(
                directory
                    .as_deref()
                    .unwrap_or_else(|| std::path::Path::new(".veilway")),
            )?
        }
    } else {
        let value = std::env::var("VEILWAY_MASTER_KEY").map_err(|_| {
            anyhow::anyhow!("VEILWAY_MASTER_KEY is required outside development mode")
        })?;
        veilway_persistence::MasterKey::from_hex_or_base64(&value)?
    };
    let store = Arc::new(DatabaseStore::with_master_key(pool, master_key));
    store.verify_credential_key().await?;
    store.verify_execution_log_key().await?;
    if store.local_initialized().await?
        && !matches!(
            admin_auth,
            veilway_transport::admin_auth::AdminAuth::Local(_)
        )
    {
        anyhow::bail!(
            "Local users exist; start with VEILWAY_ADMIN_AUTH_MODE=local to preserve workspace isolation"
        );
    }
    seed::seed_tool_contracts(&store).await?;

    // Deep-module seams.
    let authorizer: Arc<dyn veilway_policy::Authorize> =
        Arc::new(CapabilityAuthorizer::new(store.clone()));
    let caps: Arc<dyn veilway_policy::CapabilityStore> = store.clone();
    let contracts: Arc<dyn veilway_policy::ToolContractRegistry> = store.clone();
    let catalog: Arc<dyn ToolCatalog> = Arc::new(StoreToolCatalog::new(caps, contracts));
    let provider: Arc<dyn veilway_credential::CredentialProvider> = Arc::new(
        veilway_credential::CompositeCredentialProvider::try_from_env()?
            .with_vault_resolver(store.clone()),
    );
    let ssh_runner = Arc::new(ssh_adapter::RusshRunnerAdapter::new(Arc::new(
        veilway_ssh::RusshExecutor::new().with_credential_provider(provider.clone()),
    )));
    let core_executor: Arc<dyn ActionExecutor> = Arc::new(
        FixedActionExecutor::new(provider.clone())
            .with_deploy(store.clone())
            .with_ssh_runner(ssh_runner),
    );
    let core_executor = Arc::new(veilway_mcp::applications::ApplicationExecutor::new(
        core_executor,
        store.clone(),
    ));
    let executor = Arc::new(veilway_mcp::credentials::CredentialExecutor::new(
        core_executor,
        store.clone(),
    ));
    let audit: Arc<dyn veilway_domain::AuditSink> = store.clone();

    let gateway = Arc::new(McpGateway::new(
        catalog,
        authorizer.clone(),
        executor,
        audit.clone(),
    ));

    let proxy_credential = provider.clone();

    let state = AppState {
        store: store.clone(),
        gateway,
        authorizer,
        audit,
        proxy_credential,
        admin_auth,
        agent_auth: config.agent_auth,
    };

    // SPA static dir: VEILWAY_WEB_DIST, else ./web/dist when it exists.
    let web_dist = std::env::var("VEILWAY_WEB_DIST")
        .map(std::path::PathBuf::from)
        .ok()
        .or_else(|| {
            let default = std::path::PathBuf::from("web/dist");
            default.join("index.html").exists().then_some(default)
        });
    if let Some(dir) = &web_dist {
        tracing::info!(dir = %dir.display(), "serving admin SPA");
    }
    let ssh_host_key = veilway_transport::SshHostKey::load(
        directory.as_deref().unwrap_or_else(|| std::path::Path::new(".veilway")),
    )?;
    let app = veilway_transport::build_router_with_web(state, web_dist)
        .layer(axum::Extension(ssh_host_key));

    let listener = tokio::net::TcpListener::bind(&config.listen_addr).await?;
    tracing::info!(addr = %config.listen_addr, "veilway listening");
    // Each replica performs bounded cleanup. Database locking and the persisted
    // clock watermark protect replay state when cleanup races with admission.
    let (stop_cleanup, mut cleanup_stopped) = tokio::sync::watch::channel(false);
    let cleanup = tokio::spawn(async move {
        let mut interval = tokio::time::interval(std::time::Duration::from_secs(30));
        interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        loop {
            tokio::select! {
                biased;
                _ = cleanup_stopped.changed() => break,
                _ = interval.tick() => {
                    if store.purge_execution_logs(1_000).await.is_err() {
                        tracing::warn!("Execution-log cleanup failed; expired content remains inaccessible");
                    }
                    tokio::select! {
                        biased;
                        _ = cleanup_stopped.changed() => break,
                        result = store.purge_dpop_state(1_000) => {
                            if result.is_err() {
                                tracing::warn!("Agent proof-state cleanup failed; retained state will be retried");
                            }
                        }
                    }
                }
            }
        }
    });
    let stop_on_signal = stop_cleanup.clone();
    let result = axum::serve(listener, app)
        .with_graceful_shutdown(async move {
            shutdown_signal().await;
            let _ = stop_on_signal.send(true);
        })
        .await;
    let _ = stop_cleanup.send(true);
    cleanup.await?;
    result?;
    tracing::info!("veilway stopped");
    Ok(())
}

async fn shutdown_signal() {
    let ctrl_c = async {
        let _ = tokio::signal::ctrl_c().await;
    };
    #[cfg(unix)]
    let terminate = async {
        let mut sig = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
            .expect("install SIGTERM handler");
        sig.recv().await;
    };
    #[cfg(not(unix))]
    let terminate = std::future::pending::<()>();
    tokio::select! {
        _ = ctrl_c => {},
        _ = terminate => {},
    }
}
