//! Veilway server: single-port gateway serving health checks, the MCP
//! capability endpoint and the control-plane admin API.

mod application_runners;
mod config;
mod plugin_broker;
mod redis_protocol;
mod seed;
mod ssh_adapter;

use std::sync::Arc;

use veilway_mcp::{
    ActionExecutor, FixedActionExecutor, McpGateway, PluginAwareCatalog, PluginAwareExecutor,
    StoreToolCatalog, ToolCatalog,
};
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
    let plugin_policy = veilway_plugin::PluginAdmissionPolicy {
        denied_components: config.plugin_deny_components.iter().cloned().collect(),
        denied_vulnerability_ids: config.plugin_deny_vulnerabilities.iter().cloned().collect(),
        deny_severity_at_or_above: config.plugin_deny_severity_at_or_above,
    };

    // Persistence + migrations.
    let pool = connect_and_migrate(&config.database_url).await?;
    let master_key = if config.dev_mode {
        let directory = std::env::var_os("VEILWAY_DATA_DIR").map(std::path::PathBuf::from);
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
    let core_catalog: Arc<dyn ToolCatalog> =
        Arc::new(StoreToolCatalog::new(caps.clone(), contracts));
    // One provider instance owns the configured credential backend. Plugins,
    // the restricted proxy and Core protocol adapters all share this seam;
    // no application-specific secret client is compiled into the server.
    let provider: Arc<dyn veilway_credential::CredentialProvider> = Arc::new(
        veilway_credential::CompositeCredentialProvider::try_from_env()?
            .with_vault_resolver(store.clone()),
    );
    let plugin_credential = provider.clone();
    let plugin_broker: Arc<dyn veilway_plugin::PluginCredentialBroker> = Arc::new(
        plugin_broker::CredentialPluginBroker::new(plugin_credential.clone()),
    );
    // The in-memory host is the development/conformance adapter.  Production
    // OCI/process hosting plugs into the same registry seam without compiling
    // application SDKs into this binary.  With no installed/bound plugins it
    // contributes no tools.
    let process_host = match &config.plugin_package_dir {
        Some(directory) => {
            veilway_plugin::ProcessPluginHost::from_directory_with_broker(directory, plugin_broker)?
        }
        None => veilway_plugin::ProcessPluginHost::new().with_broker(plugin_broker),
    };
    let process_host = if config.plugin_sandbox_mode == "container" {
        let image = config.plugin_sandbox_image.as_ref().ok_or_else(|| {
            anyhow::anyhow!(
                "VEILWAY_PLUGIN_SANDBOX_IMAGE is required when sandbox mode is container"
            )
        })?;
        let mut container =
            veilway_plugin::ContainerSandboxPolicy::new(&config.plugin_sandbox_runtime, image);
        container.require_rootless = config.plugin_sandbox_require_rootless;
        container.seccomp_profile = config.plugin_sandbox_seccomp_profile.clone();
        container.apparmor_profile = config.plugin_sandbox_apparmor_profile.clone();
        let state_dir = config.plugin_sandbox_state_dir.as_ref().ok_or_else(|| {
            anyhow::anyhow!(
                "VEILWAY_PLUGIN_SANDBOX_STATE_DIR is required when sandbox mode is container"
            )
        })?;
        container.verify_runtime().await?;
        process_host
            .with_default_sandbox(veilway_plugin::PluginSandboxPolicy {
                container: Some(container),
                ..Default::default()
            })?
            .with_container_recovery(state_dir, &config.plugin_sandbox_runtime)
            .await?
    } else {
        process_host
    };
    let plugin_host: Arc<dyn veilway_plugin::PluginHost> = Arc::new(process_host);
    let plugin_state_store: Arc<dyn veilway_plugin::PluginStateStore> = store.clone();
    let plugin_registry = Arc::new(veilway_plugin::PluginRegistry::persistent(
        plugin_host,
        plugin_state_store,
    ));
    plugin_registry.restore().await?;
    let plugin_packages: Option<Arc<dyn veilway_plugin::PluginPackageSource>> = match (
        &config.plugin_package_dir,
        &config.plugin_trust_keys_json,
    ) {
        (Some(directory), Some(keys_json)) => {
            let encoded_keys: std::collections::BTreeMap<String, String> =
                serde_json::from_str(keys_json).map_err(|_| {
                    anyhow::anyhow!("VEILWAY_PLUGIN_TRUST_KEYS_JSON must be a JSON object")
                })?;
            let mut trust = veilway_plugin::PluginTrustStore::new();
            for (key_id, encoded_key) in encoded_keys {
                trust.add_base64_ed25519_key(key_id, &encoded_key)?;
            }
            if let Some(endpoint) = &config.plugin_registry_url {
                let mut registry = veilway_plugin::OciRegistryConfig::new(
                    endpoint,
                    &config.plugin_registry_repository_prefix,
                )
                .allow_insecure_http(config.plugin_registry_allow_insecure_http);
                if let Some(token) = &config.plugin_registry_bearer_token {
                    registry = registry.with_bearer_token(token);
                }
                Some(Arc::new(
                    veilway_plugin::OciRegistryPackageSource::new(directory, trust, registry)?
                        .with_policy(plugin_policy.clone()),
                ))
            } else {
                Some(Arc::new(
                    veilway_plugin::DirectoryPluginPackageSource::new(directory, trust)?
                        .with_policy(plugin_policy.clone()),
                ))
            }
        }
        (Some(_), None) => {
            tracing::warn!(
                "plugin package directory is configured without trusted publisher keys; package admission is disabled"
            );
            None
        }
        _ => None,
    };
    let plugin_catalog: Option<Arc<dyn veilway_plugin::PluginCatalogSource>> = match (
        &config.plugin_catalog_path,
        &config.plugin_catalog_url,
        &config.plugin_catalog_oci,
    ) {
        (Some(_), Some(_), _) | (Some(_), _, Some(_)) | (_, Some(_), Some(_)) => {
            anyhow::bail!("local, HTTPS and OCI catalog sources are mutually exclusive")
        }
        (Some(path), None, None) => Some(Arc::new(
            veilway_plugin::JsonPluginCatalogSource::from_path(path)?,
        )),
        (None, Some(_), None) | (None, None, Some(_)) => {
            let keys_json = config
                .plugin_catalog_trust_keys_json
                .as_ref()
                .ok_or_else(|| {
                    anyhow::anyhow!(
                        "VEILWAY_PLUGIN_CATALOG_TRUST_KEYS_JSON is required for remote catalogs"
                    )
                })?;
            let encoded_keys: std::collections::BTreeMap<String, String> =
                serde_json::from_str(keys_json).map_err(|_| {
                    anyhow::anyhow!("VEILWAY_PLUGIN_CATALOG_TRUST_KEYS_JSON must be a JSON object")
                })?;
            if encoded_keys.is_empty() {
                anyhow::bail!("remote catalog requires a trusted signer");
            }
            let mut trust = veilway_plugin::PluginTrustStore::new();
            for (key_id, encoded_key) in encoded_keys {
                trust.add_base64_ed25519_key(key_id, &encoded_key)?;
            }
            if let Some(oci) = &config.plugin_catalog_oci {
                let registry = oci
                    .registry
                    .clone()
                    .allow_insecure_http(config.plugin_catalog_allow_insecure_http);
                Some(Arc::new(
                    veilway_plugin::SignedOciPluginCatalogSource::new(
                        registry,
                        &oci.reference,
                        trust,
                    )
                    .await?,
                ))
            } else {
                let url = config
                    .plugin_catalog_url
                    .as_ref()
                    .expect("remote source checked above");
                Some(Arc::new(
                    veilway_plugin::SignedHttpPluginCatalogSource::new(
                        url,
                        trust,
                        config.plugin_catalog_allow_insecure_http,
                    )
                    .await?,
                ))
            }
        }
        (None, None, None) => None,
    };
    let plugin_source: Arc<dyn veilway_plugin::PluginActionSource> = plugin_registry.clone();
    let catalog: Arc<dyn ToolCatalog> = Arc::new(PluginAwareCatalog::new(
        core_catalog,
        plugin_source.clone(),
        caps,
    ));
    let ssh_runner = Arc::new(ssh_adapter::RusshRunnerAdapter::new(Arc::new(
        veilway_ssh::RusshExecutor::new().with_credential_provider(provider.clone()),
    )));
    let core_executor: Arc<dyn ActionExecutor> = Arc::new(
        FixedActionExecutor::new(provider.clone())
            .with_deploy(store.clone())
            .with_ssh_runner(ssh_runner.clone()),
    );
    let redis_runner = Arc::new(application_runners::RedisRunnerAdapter::new(
        provider.clone(),
    ));
    let mysql_runner = Arc::new(application_runners::MysqlRunnerAdapter::new(
        provider.clone(),
    ));
    let core_executor = Arc::new(
        veilway_mcp::applications::ApplicationExecutor::new(
            core_executor,
            store.clone(),
            provider.clone(),
            ssh_runner,
        )
        .with_redis_runner(redis_runner)
        .with_mysql_runner(mysql_runner),
    );
    let core_executor = Arc::new(veilway_mcp::credentials::CredentialExecutor::new(
        core_executor,
        store.clone(),
    ));
    let executor: Arc<dyn ActionExecutor> =
        Arc::new(PluginAwareExecutor::new(core_executor, plugin_source));
    let audit: Arc<dyn veilway_domain::AuditSink> = store.clone();

    let gateway = Arc::new(McpGateway::new(
        catalog,
        authorizer.clone(),
        executor,
        audit.clone(),
    ));

    let proxy = Arc::new(veilway_proxy::ProxyService::new());
    let proxy_credential = provider.clone();

    let state = AppState {
        store: store.clone(),
        gateway,
        authorizer,
        audit,
        proxy,
        proxy_credential,
        plugins: plugin_registry,
        plugin_packages,
        plugin_catalog,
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
    let app = veilway_transport::build_router_with_web(state, web_dist);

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
