//! Veilway server: single-port gateway serving health checks, the MCP
//! capability endpoint and the control-plane admin API.

mod config;
mod seed;

use std::{sync::Arc, time::Duration};

use veilway_mcp::{ActionExecutor, ApplicationExecutor, McpGateway, StoreToolCatalog, ToolCatalog};
use veilway_persistence::{DatabaseStore, connect_and_migrate};
use veilway_policy::CapabilityAuthorizer;
use veilway_transport::{AppState, GatewayShutdown};

const SHUTDOWN_BUDGET: Duration = Duration::from_secs(5);

fn main() -> anyhow::Result<()> {
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()?;
    let result = runtime.block_on(run());
    // The drain deadline also applies when a blocking worker has yet to return.
    runtime.shutdown_background();
    result
}

async fn run() -> anyhow::Result<()> {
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
    let _gateway_lock = veilway_persistence::lock_gateway(&pool)
        .await
        .map_err(|e| anyhow::anyhow!("{}", e.message))?;
    let directory = std::env::var_os("VEILWAY_DATA_DIR").map(std::path::PathBuf::from);
    let has_encrypted = DatabaseStore::new(pool.clone())
        .has_encrypted_material()
        .await?;
    let (keyring, ephemeral_dev_key) =
        veilway_persistence::Keyring::from_env(config.dev_mode, has_encrypted)
            .map_err(|e| anyhow::anyhow!("{}", e.message))?;
    if ephemeral_dev_key {
        tracing::warn!(
            fingerprint = %keyring.primary().fingerprint(),
            "development mode generated an ephemeral in-memory master key (never written to disk); set VEILWAY_MASTER_KEY to persist encrypted credentials across restarts"
        );
    }
    let data_dir = directory
        .clone()
        .unwrap_or_else(|| std::path::PathBuf::from(".veilway"));
    let store = Arc::new(
        DatabaseStore::with_keyring(pool, keyring).with_recording_dir(data_dir.join("recordings")),
    );
    store.verify_credential_key().await?;
    store.verify_totp_key().await?;
    store.verify_execution_log_key().await?;
    store.verify_secret_backend_key().await?;
    let reconciled_recordings = store.reconcile_recording_sizes().await?;
    if reconciled_recordings > 0 {
        tracing::info!(
            recordings = reconciled_recordings,
            "reconciled unclosed session recordings against disk sizes"
        );
    }
    let interrupted = store.mark_interrupted_connection_sessions().await?;
    if interrupted > 0 {
        tracing::info!(
            sessions = interrupted,
            "reconciled interrupted connection sessions from prior run"
        );
    }
    let reencrypted = store.backfill_encryption().await?;
    if reencrypted > 0 {
        tracing::info!(
            records = reencrypted,
            "re-encrypted stored secret records under the active master key"
        );
    }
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
    let backend_store: Arc<dyn veilway_credential::SecretBackendStore> = store.clone();
    let secret_backends = store.get_or_init_secret_backends(|| {
        Ok(Arc::new(veilway_credential::SecretBackendRegistry::new(
            Some(backend_store),
        )?))
    })?;
    let provider: Arc<dyn veilway_credential::CredentialProvider> = Arc::new(
        veilway_credential::CompositeCredentialProvider::new()
            .with_vault_resolver(store.clone())
            .with_secret_backends(secret_backends),
    );
    let executor: Arc<dyn ActionExecutor> = Arc::new(ApplicationExecutor::new(store.clone()));
    let audit: Arc<dyn veilway_domain::AuditSink> = store.clone();

    let gateway = Arc::new(McpGateway::new(
        catalog,
        authorizer.clone(),
        executor,
        audit.clone(),
    ));

    let proxy_credential = provider.clone();
    std::fs::create_dir_all(&data_dir)?;
    let approval_db_url = format!(
        "sqlite://{}?mode=rwc",
        data_dir.join("experimental_approval.db").display()
    );
    let approval = veilway_transport::experimental_approval::ApprovalRuntime::open(
        &approval_db_url,
        store.cloned_keyring(),
        Some(store.live_feed_hub()),
    )
    .await
    .map_err(|e| anyhow::anyhow!("{}", e.message))?;

    let state = AppState {
        store: store.clone(),
        gateway,
        authorizer,
        audit,
        proxy_credential,
        admin_auth,
        agent_auth: config.agent_auth,
        ssh_challenges: Default::default(),
        approval,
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
        directory
            .as_deref()
            .unwrap_or_else(|| std::path::Path::new(".veilway")),
    )?;
    let shutdown = GatewayShutdown::default();
    let sync_scheduler =
        veilway_transport::spawn_resource_sync_scheduler(state.clone(), shutdown.clone());
    let app = veilway_transport::build_router_with_shutdown(state, web_dist, shutdown.clone())
        .layer(axum::Extension(ssh_host_key));

    let listener = tokio::net::TcpListener::bind(&config.listen_addr).await?;
    tracing::info!(addr = %config.listen_addr, "veilway listening");
    // Each replica performs bounded cleanup. Database locking and the persisted
    // clock watermark protect replay state when cleanup races with admission.
    let cleanup_shutdown = shutdown.clone();
    let cleanup = tokio::spawn(async move {
        tokio::select! {
            biased;
            _ = cleanup_shutdown.requested() => {},
            _ = clean_store(store) => {},
        }
    });
    let http_shutdown = shutdown.clone();
    let server = async {
        axum::serve(listener, app)
            .with_graceful_shutdown(async move { http_shutdown.requested().await })
            .await
    };
    tokio::pin!(server);
    tokio::select! {
        biased;
        () = shutdown_signal() => {},
        result = &mut server => {
            cleanup.abort();
            sync_scheduler.abort();
            return result.map_err(Into::into);
        },
    }
    let deadline = tokio::time::Instant::now() + SHUTDOWN_BUDGET;
    shutdown.begin();
    match tokio::time::timeout_at(deadline, async {
        tokio::join!(server, shutdown.wait_for_tunnels(), cleanup, sync_scheduler)
    })
    .await
    {
        Ok((http, (), cleanup, sync_scheduler)) => {
            http?;
            cleanup?;
            sync_scheduler?;
        }
        Err(_) => tracing::warn!("Gateway shutdown deadline reached before all work drained"),
    }
    tracing::info!("veilway stopped");
    Ok(())
}

const ADMIN_AUTH_EVENT_RETENTION_DAYS: u32 = 90;

async fn clean_store(store: Arc<DatabaseStore>) {
    let mut interval = tokio::time::interval(Duration::from_secs(30));
    interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    loop {
        interval.tick().await;
        if store.purge_execution_logs(1_000).await.is_err() {
            tracing::warn!("Execution-log cleanup failed; expired content remains inaccessible");
        }
        if store.purge_expired_recordings(1_000).await.is_err() {
            tracing::warn!("Session recording cleanup failed; expired recordings will be retried");
        }
        if store.purge_dpop_state(1_000).await.is_err() {
            tracing::warn!("Agent proof-state cleanup failed; retained state will be retried");
        }
        if store
            .purge_admin_auth_events(ADMIN_AUTH_EVENT_RETENTION_DAYS, 1_000)
            .await
            .is_err()
        {
            tracing::warn!("Management audit cleanup failed; expired events will be retried");
        }
    }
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
