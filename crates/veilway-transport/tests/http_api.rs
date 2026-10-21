//! HTTP-layer integration tests: routing, bearer auth, error envelope and
//! the full admin → session → MCP flow over the Axum router (in-process,
//! no sockets).

#[path = "auth/local_members.rs"]
mod local_members;

#[path = "auth/bootstrap.rs"]
mod admin_identity;
#[path = "auth/oidc_audit_postgres.rs"]
mod oidc_audit_postgres;
#[path = "auth/oidc.rs"]
mod oidc_identity;
#[path = "auth/oidc_security.rs"]
mod oidc_security;

#[path = "client_keys/lifecycle.rs"]
mod client_key_lifecycle;

#[path = "capabilities/api.rs"]
mod capability_quota_api;

#[path = "capabilities/revocation.rs"]
mod capability_revocation_api;

#[path = "credentials/api.rs"]
mod credentials_api;

#[path = "auth/agent_scope.rs"]
mod agent_scope;

#[path = "auth/agent_dpop.rs"]
mod agent_dpop;

#[path = "support/agent_identity.rs"]
mod agent_identity;

use base64::Engine;
use ed25519_dalek::{Signer, SigningKey};
use serde_json::{Value, json};
use std::sync::Arc;
use std::time::Duration;
use time::OffsetDateTime;
use tokio_stream::StreamExt;
use tower::ServiceExt;
use veilway_domain::{
    ContractStatus, Idempotency, Risk, SideEffect, ToolContract, ids::ToolContractId,
};
use veilway_persistence::SqliteStore;
use veilway_transport::AppState;

#[path = "mcp/negotiation.rs"]
mod mcp_negotiation;

#[path = "mcp/quota.rs"]
mod mcp_quota;

#[path = "mcp/revocation.rs"]
mod mcp_revocation;

const ADMIN_TOKEN: &str = "test-admin-token";

async fn app() -> (
    axum::Router,
    Arc<SqliteStore>,
    Arc<veilway_plugin::PluginRegistry>,
) {
    app_with_sources(None, None).await
}

async fn app_with_package_source(
    plugin_packages: Option<Arc<dyn veilway_plugin::PluginPackageSource>>,
) -> (
    axum::Router,
    Arc<SqliteStore>,
    Arc<veilway_plugin::PluginRegistry>,
) {
    app_with_sources(plugin_packages, None).await
}

async fn app_with_catalog(
    plugin_catalog: Arc<dyn veilway_plugin::PluginCatalogSource>,
) -> (
    axum::Router,
    Arc<SqliteStore>,
    Arc<veilway_plugin::PluginRegistry>,
) {
    app_with_sources(None, Some(plugin_catalog)).await
}

async fn app_with_sources(
    plugin_packages: Option<Arc<dyn veilway_plugin::PluginPackageSource>>,
    plugin_catalog: Option<Arc<dyn veilway_plugin::PluginCatalogSource>>,
) -> (
    axum::Router,
    Arc<SqliteStore>,
    Arc<veilway_plugin::PluginRegistry>,
) {
    app_with_web(plugin_packages, plugin_catalog, None).await
}

async fn app_with_web(
    plugin_packages: Option<Arc<dyn veilway_plugin::PluginPackageSource>>,
    plugin_catalog: Option<Arc<dyn veilway_plugin::PluginCatalogSource>>,
    web_dist: Option<std::path::PathBuf>,
) -> (
    axum::Router,
    Arc<SqliteStore>,
    Arc<veilway_plugin::PluginRegistry>,
) {
    app_with_auth(
        plugin_packages,
        plugin_catalog,
        web_dist,
        veilway_transport::admin_auth::AdminAuth::bootstrap(ADMIN_TOKEN),
    )
    .await
}

async fn app_with_auth(
    plugin_packages: Option<Arc<dyn veilway_plugin::PluginPackageSource>>,
    plugin_catalog: Option<Arc<dyn veilway_plugin::PluginCatalogSource>>,
    web_dist: Option<std::path::PathBuf>,
    admin_auth: veilway_transport::admin_auth::AdminAuth,
) -> (
    axum::Router,
    Arc<SqliteStore>,
    Arc<veilway_plugin::PluginRegistry>,
) {
    let pool = veilway_persistence::connect_and_migrate("sqlite::memory:")
        .await
        .unwrap();
    // Public fixture key for the ephemeral in-memory credential store.
    let store = Arc::new(SqliteStore::with_master_key(
        pool,
        veilway_persistence::MasterKey::from_bytes([42; 32]),
    ));

    app_with_existing_store_auth(plugin_packages, plugin_catalog, web_dist, admin_auth, store).await
}

async fn app_with_existing_store_auth(
    plugin_packages: Option<Arc<dyn veilway_plugin::PluginPackageSource>>,
    plugin_catalog: Option<Arc<dyn veilway_plugin::PluginCatalogSource>>,
    web_dist: Option<std::path::PathBuf>,
    admin_auth: veilway_transport::admin_auth::AdminAuth,
    store: Arc<SqliteStore>,
) -> (
    axum::Router,
    Arc<SqliteStore>,
    Arc<veilway_plugin::PluginRegistry>,
) {
    app_with_existing_store_auth_policy(
        plugin_packages,
        plugin_catalog,
        web_dist,
        admin_auth,
        store,
        veilway_domain::SessionIssuerPolicy::new("https://gateway.test", 30).unwrap(),
    )
    .await
}

async fn app_with_existing_store_auth_policy(
    plugin_packages: Option<Arc<dyn veilway_plugin::PluginPackageSource>>,
    plugin_catalog: Option<Arc<dyn veilway_plugin::PluginCatalogSource>>,
    web_dist: Option<std::path::PathBuf>,
    admin_auth: veilway_transport::admin_auth::AdminAuth,
    store: Arc<SqliteStore>,
    agent_session_policy: veilway_domain::SessionIssuerPolicy,
) -> (
    axum::Router,
    Arc<SqliteStore>,
    Arc<veilway_plugin::PluginRegistry>,
) {
    let contract = ToolContract {
        id: ToolContractId::new(),
        name: "customer.summary.read".into(),
        pack: "crm-reader".into(),
        contract_version: 1,
        title: "Read customer summary".into(),
        description: "Read the authorized summary for one customer.".into(),
        input_schema: json!({
            "type": "object", "required": ["customer_id"], "additionalProperties": false,
            "properties": { "customer_id": { "type": "string", "pattern": "^cust_[a-z0-9_]+$" } }
        }),
        output_schema: json!({
            "type": "object", "required": ["customer_id", "status"],
            "properties": {
                "customer_id": { "type": "string" },
                "display_name": { "type": "string" },
                "status": { "type": "string", "enum": ["active", "inactive", "unknown"] },
                "tier": { "type": "string" }
            }
        }),
        risk: Risk::Read,
        side_effect: SideEffect::None,
        idempotency: Idempotency::NaturallyIdempotent,
        timeout_ms: 3000,
        max_output_bytes: 8192,
        resource_binding: Some("customer_id".into()),
        connector_ref: "mock-customer-api".into(),
        output_profile: Some("redact-pii".into()),
        implementation: None,
        status: ContractStatus::Active,
        published_at: OffsetDateTime::now_utc(),
    };
    store.upsert_tool_contract(&contract).await.unwrap();

    let authorizer: Arc<dyn veilway_policy::Authorize> =
        Arc::new(veilway_policy::CapabilityAuthorizer::new(store.clone()));
    let core_catalog: Arc<dyn veilway_mcp::ToolCatalog> = Arc::new(
        veilway_mcp::StoreToolCatalog::new(store.clone(), store.clone()),
    );
    let plugin_store: Arc<dyn veilway_plugin::PluginStateStore> = store.clone();
    let plugins = Arc::new(veilway_plugin::PluginRegistry::persistent(
        Arc::new(veilway_plugin::MockPluginHost::new()),
        plugin_store,
    ));
    plugins.restore().await.unwrap();
    let plugin_source: Arc<dyn veilway_plugin::PluginActionSource> = plugins.clone();
    let catalog = Arc::new(veilway_mcp::PluginAwareCatalog::new(
        core_catalog,
        plugin_source.clone(),
        store.clone(),
    ));
    let core_executor: Arc<dyn veilway_mcp::ActionExecutor> =
        Arc::new(veilway_mcp::FixedActionExecutor::new(Arc::new(
            veilway_credential::MockCredentialProvider::new(),
        )));
    let executor = Arc::new(veilway_mcp::PluginAwareExecutor::new(
        core_executor,
        plugin_source,
    ));
    let audit: Arc<dyn veilway_domain::AuditSink> = store.clone();
    let gateway = Arc::new(veilway_mcp::McpGateway::new(
        catalog,
        authorizer.clone(),
        executor,
        audit.clone(),
    ));
    let state = AppState {
        agent_auth: agent_identity::agent_auth(
            agent_session_policy.audience(),
            agent_session_policy.max_ttl_minutes(),
        ),
        store: store.clone(),
        gateway,
        authorizer,
        audit,
        proxy: Arc::new(veilway_proxy::ProxyService::new()),
        proxy_credential: Arc::new(veilway_credential::MockCredentialProvider::new()),
        plugins: plugins.clone(),
        plugin_packages,
        plugin_catalog,
        admin_auth,
    };
    (
        agent_identity::with_test_issuer(
            veilway_transport::build_router_with_web(state.clone(), web_dist),
            state,
        ),
        store,
        plugins,
    )
}

#[tokio::test]
async fn spa_fallback_serves_navigation_but_not_unknown_api_or_missing_assets() {
    let directory = tempfile::tempdir().unwrap();
    std::fs::write(
        directory.path().join("index.html"),
        "<html>Veilway SPA</html>",
    )
    .unwrap();
    std::fs::write(directory.path().join("app.js"), "console.log('Veilway');").unwrap();
    let (app, _, _) = app_with_web(None, None, Some(directory.path().into())).await;
    for path in ["/", "/settings", "/workspaces/demo"] {
        let (status, body) = get(&app, path, None).await;
        assert_eq!(status, 200, "{path}");
        assert_eq!(body["raw"], "<html>Veilway SPA</html>");
    }
    let (status, body) = get(&app, "/app.js", None).await;
    assert_eq!(status, 200);
    assert_eq!(body["raw"], "console.log('Veilway');");
    for path in [
        "/api/v1/typo",
        "/api/typo",
        "/mcp/typo",
        "/proxy/typo",
        "/assets/missing.js",
    ] {
        let (status, body) = get(&app, path, None).await;
        assert_eq!(status, 404, "{path}: {body}");
        assert!(!body.to_string().contains("Veilway SPA"));
    }
    assert_eq!(get(&app, "/api/v1/workspaces", None).await.0, 401);
}

#[cfg(unix)]
#[tokio::test]
async fn spa_files_and_index_cannot_escape_the_static_directory_through_symlinks() {
    let directory = tempfile::tempdir().unwrap();
    let web = directory.path().join("web");
    std::fs::create_dir(&web).unwrap();
    let secret = directory.path().join("private.txt");
    std::fs::write(&secret, "private-file-canary").unwrap();
    std::fs::write(web.join("index.html"), "<html>Veilway SPA</html>").unwrap();
    std::os::unix::fs::symlink(&secret, web.join("external.txt")).unwrap();
    let (app, _, _) = app_with_web(None, None, Some(web.clone())).await;
    let (status, body) = get(&app, "/external.txt", None).await;
    assert_eq!(status, 404);
    assert!(!body.to_string().contains("private-file-canary"));
    std::fs::remove_file(web.join("index.html")).unwrap();
    std::os::unix::fs::symlink(secret, web.join("index.html")).unwrap();
    let (status, body) = get(&app, "/settings", None).await;
    assert_eq!(status, 404);
    assert!(!body.to_string().contains("private-file-canary"));
}

#[derive(Clone)]
struct StaticPackageSource {
    package: veilway_plugin::VerifiedPluginPackage,
    artifact_digest: String,
}

#[async_trait::async_trait]
impl veilway_plugin::PluginPackageSource for StaticPackageSource {
    async fn load_verified(
        &self,
        plugin_id: &str,
        artifact_digest: &str,
    ) -> Result<veilway_plugin::VerifiedPluginPackage, veilway_domain::DomainError> {
        if self.package.manifest().id != plugin_id || self.artifact_digest != artifact_digest {
            return Err(veilway_domain::DomainError::not_found(
                "plugin package is not staged",
            ));
        }
        Ok(self.package.clone())
    }
}

struct RejectingPackageSource;

#[async_trait::async_trait]
impl veilway_plugin::PluginPackageSource for RejectingPackageSource {
    async fn load_verified(
        &self,
        _plugin_id: &str,
        _artifact_digest: &str,
    ) -> Result<veilway_plugin::VerifiedPluginPackage, veilway_domain::DomainError> {
        Err(veilway_domain::DomainError::capability_denied(
            "plugin signature verification failed",
        ))
    }
}

fn verified_package(
    manifest: veilway_plugin::PluginManifest,
) -> veilway_plugin::VerifiedPluginPackage {
    verified_package_with_artifact_character(manifest, '4')
}

fn verified_package_with_artifact_character(
    manifest: veilway_plugin::PluginManifest,
    digest_character: char,
) -> veilway_plugin::VerifiedPluginPackage {
    let runtime = b"mock-runtime";
    let sbom = br#"{"bomFormat":"CycloneDX","specVersion":"1.5"}"#;
    let artifact_digest = format!("sha256:{}", digest_character.to_string().repeat(64));
    let artifact = veilway_plugin::PluginArtifactDescriptor {
        reference: format!("oci://registry.example.test/plugins/crm@{artifact_digest}"),
        artifact_digest,
        manifest_digest: veilway_plugin::sha256_digest(&serde_json::to_vec(&manifest).unwrap()),
        runtime_digest: veilway_plugin::sha256_digest(runtime),
        sbom_digest: veilway_plugin::sha256_digest(sbom),
    };
    let key = SigningKey::from_bytes(&[6; 32]);
    let signature =
        key.sign(&veilway_plugin::package_signing_payload(&manifest, &artifact).unwrap());
    let envelope = veilway_plugin::PluginPackageEnvelope {
        manifest,
        artifact,
        signature: veilway_plugin::PluginSignature {
            key_id: "test-key".into(),
            algorithm: "ed25519".into(),
            value: base64::engine::general_purpose::STANDARD.encode(signature.to_bytes()),
        },
    };
    let mut trust = veilway_plugin::PluginTrustStore::new();
    trust
        .add_ed25519_key("test-key", key.verifying_key().as_bytes())
        .unwrap();
    veilway_plugin::verify_package(envelope, runtime, sbom, &trust).unwrap()
}

async fn post(app: &axum::Router, uri: &str, token: Option<&str>, body: Value) -> (u16, Value) {
    let body = if uri.ends_with("/client-keys") {
        agent_identity::bound_key_body(body)
    } else {
        body
    };
    let headers = if uri == "/mcp" {
        vec![("mcp-protocol-version", "2025-06-18")]
    } else {
        vec![]
    };
    let resp = agent_identity::request_with_headers(app, "POST", uri, token, body, &headers).await;
    let status = resp.status().as_u16();
    let bytes = axum::body::to_bytes(resp.into_body(), 1 << 20)
        .await
        .unwrap();
    let json =
        serde_json::from_slice(&bytes).unwrap_or(json!({"raw": String::from_utf8_lossy(&bytes)}));
    (status, json)
}

async fn get(app: &axum::Router, uri: &str, token: Option<&str>) -> (u16, Value) {
    let resp = agent_identity::request(app, "GET", uri, token, Value::Null).await;
    let status = resp.status().as_u16();
    let bytes = axum::body::to_bytes(resp.into_body(), 1 << 20)
        .await
        .unwrap();
    let json =
        serde_json::from_slice(&bytes).unwrap_or(json!({"raw": String::from_utf8_lossy(&bytes)}));
    (status, json)
}

async fn put(app: &axum::Router, uri: &str, token: Option<&str>, body: Value) -> (u16, Value) {
    let resp = agent_identity::request(app, "PUT", uri, token, body).await;
    let status = resp.status().as_u16();
    let bytes = axum::body::to_bytes(resp.into_body(), 1 << 20)
        .await
        .unwrap();
    let json =
        serde_json::from_slice(&bytes).unwrap_or(json!({"raw": String::from_utf8_lossy(&bytes)}));
    (status, json)
}

async fn delete(app: &axum::Router, uri: &str, token: Option<&str>) -> (u16, Value) {
    let resp = agent_identity::request(app, "DELETE", uri, token, Value::Null).await;
    let status = resp.status().as_u16();
    let bytes = axum::body::to_bytes(resp.into_body(), 1 << 20)
        .await
        .unwrap();
    let json =
        serde_json::from_slice(&bytes).unwrap_or(json!({"raw": String::from_utf8_lossy(&bytes)}));
    (status, json)
}

#[tokio::test]
async fn healthz_and_readyz() {
    let (app, _, _) = app().await;
    let (status, body) = get(&app, "/healthz", None).await;
    assert_eq!(status, 200);
    assert_eq!(body["raw"], "ok");
    let (status, _) = get(&app, "/readyz", None).await;
    assert_eq!(status, 200);
}

#[tokio::test]
async fn plugin_catalog_search_and_install_remain_separate_from_enablement() {
    let manifest: veilway_plugin::PluginManifest = serde_json::from_value(json!({
        "id": "com.example.catalog",
        "version": "1.0.0",
        "plugin_api": "1.0",
        "namespace": "catalogcrm",
        "display_name": "Catalog CRM",
        "publisher": "example",
        "packs": [{"id":"reader","surface":"direct","tools":["customer.read"]}],
        "actions": [{
            "id":"customer.read",
            "contract_version":1,
            "title":"Read customer",
            "description":"Read one customer",
            "input_schema":{"type":"object","additionalProperties":false},
            "output_schema":{"type":"object"},
            "risk":"read",
            "side_effect":"none",
            "idempotency":"naturally_idempotent",
            "timeout_ms":1000,
            "max_output_bytes":4096,
            "connector":"crm-api"
        }]
    }))
    .unwrap();
    let entry = veilway_plugin::PluginCatalogEntry {
        id: manifest.id.clone(),
        version: manifest.version.clone(),
        namespace: manifest.namespace.clone(),
        display_name: manifest.display_name.clone(),
        publisher: manifest.publisher.clone(),
        description: "A catalog test plugin".into(),
        categories: vec!["crm".into()],
        artifact_digest: format!("sha256:{}", "a".repeat(64)),
        manifest,
    };
    let source: Arc<dyn veilway_plugin::PluginCatalogSource> = Arc::new(
        veilway_plugin::JsonPluginCatalogSource::from_json(
            &serde_json::to_vec(&vec![entry]).unwrap(),
        )
        .unwrap(),
    );
    let (app, _, _) = app_with_catalog(source).await;
    let (status, catalog) = get(&app, "/api/v1/plugin-catalog?q=crm", Some(ADMIN_TOKEN)).await;
    assert_eq!(status, 200);
    assert_eq!(catalog.as_array().unwrap().len(), 1);
    assert!(catalog[0]["installed"].is_null());

    let (status, _) = post(
        &app,
        "/api/v1/plugin-catalog/com.example.catalog/install",
        Some(ADMIN_TOKEN),
        json!({"artifact_digest": format!("sha256:{}", "b".repeat(64))}),
    )
    .await;
    assert_eq!(status, 400);
    let (_, unchanged) = get(&app, "/api/v1/plugin-catalog", Some(ADMIN_TOKEN)).await;
    assert!(unchanged[0]["installed"].is_null());

    let (status, installed) = post(
        &app,
        "/api/v1/plugin-catalog/com.example.catalog/install",
        Some(ADMIN_TOKEN),
        json!({"artifact_digest": catalog[0]["artifact_digest"]}),
    )
    .await;
    assert_eq!(status, 201);
    assert_eq!(installed["security"]["status"], "unverified");

    let (status, catalog_after) = get(&app, "/api/v1/plugin-catalog", Some(ADMIN_TOKEN)).await;
    assert_eq!(status, 200);
    assert_eq!(catalog_after[0]["installed"]["lifecycle"], "installed");
    let (status, denied) = post(
        &app,
        "/api/v1/plugins/com.example.catalog/enable",
        Some(ADMIN_TOKEN),
        json!({}),
    )
    .await;
    assert_eq!(status, 403);
    assert_eq!(denied["error"]["code"], "CAPABILITY_DENIED");
}

#[tokio::test]
async fn workspace_list_includes_usage_summary_fields() {
    let (app, _, _) = app().await;
    let admin = Some(ADMIN_TOKEN);
    let (status, created) = post(
        &app,
        "/api/v1/workspaces",
        admin,
        json!({"slug":"summary","display_name":"Summary"}),
    )
    .await;
    assert_eq!(status, 201);
    // A bootstrap-created workspace has no members, applications or activity yet.
    assert_eq!(created["member_count"], 0);
    assert_eq!(created["application_count"], 0);
    assert!(created["last_activity_at"].is_null());

    let (status, list) = get(&app, "/api/v1/workspaces", admin).await;
    assert_eq!(status, 200);
    let item = list
        .as_array()
        .and_then(|rows| rows.iter().find(|row| row["slug"] == "summary"))
        .expect("created workspace is listed");
    assert_eq!(item["member_count"], 0);
    assert_eq!(item["application_count"], 0);
    assert!(item["last_activity_at"].is_null());
}

#[tokio::test]
async fn admin_api_requires_admin_token() {
    let (app, _, _) = app().await;
    // No token.
    let (status, body) = post(
        &app,
        "/api/v1/workspaces",
        None,
        json!({"slug":"w1","display_name":"W1"}),
    )
    .await;
    assert_eq!(status, 401);
    assert_eq!(body["error"]["code"], "AUTH_REQUIRED");
    assert!(body["error"]["request_id"].is_string());
    // Wrong token.
    let (status, _) = post(
        &app,
        "/api/v1/workspaces",
        Some("wrong"),
        json!({"slug":"w1","display_name":"W1"}),
    )
    .await;
    assert_eq!(status, 401);
}

#[tokio::test]
async fn plugin_admin_lifecycle_controls_agent_tool_visibility() {
    let (app, _, plugins_registry) = app().await;
    let admin = Some(ADMIN_TOKEN);

    let (status, _) = post(
        &app,
        "/api/v1/workspaces",
        admin,
        json!({"slug":"plug","display_name":"Plugin Workspace"}),
    )
    .await;
    assert_eq!(status, 201);
    let (status, _) = post(
        &app,
        "/api/v1/workspaces/plug/agents",
        admin,
        json!({"name":"Agent"}),
    )
    .await;
    assert_eq!(status, 201);

    let manifest = json!({
        "id": "com.example.crm",
        "version": "1.0.0",
        "plugin_api": "1.0",
        "namespace": "crm",
        "display_name": "Example CRM",
        "publisher": "example",
        "permissions": {
            "network_hosts": ["api.example.test"],
            "credential_types": ["oauth2"],
            "max_concurrency": 4
        },
        "packs": [{
            "id": "reader",
            "surface": "discovery",
            "tools": ["customer.read"]
        }],
        "actions": [{
            "id": "customer.read",
            "contract_version": 1,
            "title": "Read customer",
            "description": "Read one customer",
            "input_schema": {"type":"object","additionalProperties":false},
            "output_schema": {"type":"object","properties":{}},
            "risk": "read",
            "side_effect": "none",
            "idempotency": "naturally_idempotent",
            "timeout_ms": 1000,
            "max_output_bytes": 4096,
            "connector": "crm-api"
        }]
    });
    let typed_manifest: veilway_plugin::PluginManifest =
        serde_json::from_value(manifest.clone()).unwrap();
    let (status, installed) = post(&app, "/api/v1/plugins", admin, manifest).await;
    assert_eq!(status, 201);
    assert_eq!(installed["lifecycle"], "installed");
    assert_eq!(installed["packs"][0]["id"], "reader");
    assert_eq!(installed["packs"][0]["surface"], "discovery");
    assert_eq!(installed["action_count"], 1);
    assert_eq!(
        installed["permissions"]["network_hosts"][0],
        "api.example.test"
    );
    assert_eq!(installed["security"]["status"], "unverified");
    let (status, denied) = post(
        &app,
        "/api/v1/plugins/com.example.crm/enable",
        admin,
        json!({}),
    )
    .await;
    assert_eq!(status, 403);
    assert_eq!(denied["error"]["code"], "CAPABILITY_DENIED");

    plugins_registry
        .install_verified(verified_package(typed_manifest))
        .await
        .unwrap();
    let (status, admitted) = get(&app, "/api/v1/plugins", admin).await;
    assert_eq!(status, 200);
    assert_eq!(admitted[0]["security"]["status"], "verified");
    assert_eq!(
        admitted[0]["security"]["provenance"]["signer_key_id"],
        "test-key"
    );
    let (status, _) = post(
        &app,
        "/api/v1/plugins/com.example.crm/enable",
        admin,
        json!({}),
    )
    .await;
    assert_eq!(status, 204);
    let (status, _) = post(
        &app,
        "/api/v1/workspaces/plug/plugin-bindings/com.example.crm",
        admin,
        json!({
            "packs": ["reader"],
            "credential_refs": {"crm-account": "credential-ref-only"}
        }),
    )
    .await;
    assert_eq!(status, 204);
    let (status, plugins) = get(&app, "/api/v1/plugins", admin).await;
    assert_eq!(status, 200);
    assert_eq!(plugins[0]["lifecycle"], "bound");
    assert!(!plugins.to_string().contains("credential-ref-only"));
    let (status, health) = get(&app, "/api/v1/plugins/com.example.crm/health", admin).await;
    assert_eq!(status, 200);
    assert_eq!(health["status"], "healthy");

    let (_, key) = post(
        &app,
        "/api/v1/workspaces/plug/client-keys",
        admin,
        json!({"scopes":["mcp:access"],"max_session_ttl_minutes":30,"label":"plugin-agent"}),
    )
    .await;
    let client_key = key["client_key"].as_str().unwrap();
    let (status, _) = post(
        &app,
        "/api/v1/workspaces/plug/capabilities",
        admin,
        json!({"tool_patterns":["crm.customer.read"],"ttl_minutes":60}),
    )
    .await;
    assert_eq!(status, 201);
    let (_, session) = post(
        &app,
        "/test/session-issuer",
        Some(client_key),
        json!({"audience":"https://gateway.test","scopes":["mcp:access"],"workspace_slug":"plug","agent_name":"Agent"}),
    )
    .await;
    let session_token = session["session_token"].as_str().unwrap();
    let stream_response =
        agent_identity::request(&app, "GET", "/mcp", Some(session_token), Value::Null).await;
    assert_eq!(stream_response.status(), 200);
    assert_eq!(
        stream_response
            .headers()
            .get(axum::http::header::CONTENT_TYPE)
            .and_then(|value| value.to_str().ok())
            .map(|value| value.starts_with("text/event-stream")),
        Some(true)
    );
    let (_, tools) = post(
        &app,
        "/mcp",
        Some(session_token),
        json!({"jsonrpc":"2.0","id":1,"method":"tools/list"}),
    )
    .await;
    let tool_names: Vec<&str> = tools["result"]["tools"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|tool| tool["name"].as_str())
        .collect();
    assert_eq!(
        tool_names,
        vec!["search_actions", "get_action_guide", "execute_action"]
    );
    let (_, search) = post(
        &app,
        "/mcp",
        Some(session_token),
        json!({
            "jsonrpc":"2.0",
            "id":2,
            "method":"tools/call",
            "params": {
                "name":"search_actions",
                "arguments":{"query":"customer"}
            }
        }),
    )
    .await;
    assert_eq!(
        search["result"]["structuredContent"]["actions"][0]["name"],
        "crm.customer.read"
    );

    let (status, _) = post(
        &app,
        "/api/v1/plugins/com.example.crm/disable",
        admin,
        json!({}),
    )
    .await;
    assert_eq!(status, 204);
    let (_, tools_after_disable) = post(
        &app,
        "/mcp",
        Some(session_token),
        json!({"jsonrpc":"2.0","id":3,"method":"tools/list"}),
    )
    .await;
    assert_eq!(tools_after_disable["result"]["tools"], json!([]));
    let (_, stale_call) = post(
        &app,
        "/mcp",
        Some(session_token),
        json!({
            "jsonrpc":"2.0",
            "id":4,
            "method":"tools/call",
            "params": {
                "name":"crm.customer.read",
                "arguments":{}
            }
        }),
    )
    .await;
    assert_eq!(stale_call["result"]["isError"], true);
    assert!(
        stale_call["result"]["content"][0]["text"]
            .as_str()
            .unwrap()
            .contains("RESOURCE_NOT_FOUND")
    );
}

#[tokio::test]
async fn mcp_stream_only_notifies_visible_changes_and_closes_after_revocation() {
    let (app, _, registry) = app().await;
    for slug in ["stream-a", "stream-b"] {
        assert_eq!(
            post(
                &app,
                "/api/v1/workspaces",
                Some(ADMIN_TOKEN),
                json!({"slug":slug, "display_name":slug}),
            )
            .await
            .0,
            201
        );
    }
    assert_eq!(
        post(
            &app,
            "/api/v1/workspaces/stream-a/agents",
            Some(ADMIN_TOKEN),
            json!({"name":"Stream Agent"}),
        )
        .await
        .0,
        201
    );
    let manifest: veilway_plugin::PluginManifest = serde_json::from_value(json!({
        "id":"com.example.stream",
        "version":"1.0.0",
        "plugin_api":"1.0",
        "namespace":"stream",
        "display_name":"Stream test",
        "publisher":"example",
        "packs":[{"id":"reader","surface":"direct","tools":["record.read"]}],
        "actions":[{
            "id":"record.read",
            "contract_version":1,
            "title":"Read record",
            "description":"Read one record",
            "input_schema":{"type":"object","additionalProperties":false},
            "output_schema":{"type":"object"},
            "risk":"read",
            "side_effect":"none",
            "idempotency":"naturally_idempotent",
            "timeout_ms":1000,
            "max_output_bytes":4096,
            "connector":"stream-test"
        }]
    }))
    .unwrap();
    registry
        .install_verified(verified_package(manifest))
        .await
        .unwrap();
    registry.enable("com.example.stream").await.unwrap();
    assert_eq!(
        post(
            &app,
            "/api/v1/workspaces/stream-a/capabilities",
            Some(ADMIN_TOKEN),
            json!({"tool_patterns":["stream.record.read"],"ttl_minutes":60}),
        )
        .await
        .0,
        201
    );
    let (_, key) = post(
        &app,
        "/api/v1/workspaces/stream-a/client-keys",
        Some(ADMIN_TOKEN),
        json!({"scopes":["mcp:access"],"max_session_ttl_minutes":30,"label":"stream-client"}),
    )
    .await;
    let (_, session) = post(
        &app,
        "/test/session-issuer",
        key["client_key"].as_str(),
        json!({"audience":"https://gateway.test","scopes":["mcp:access"],"workspace_slug":"stream-a","agent_name":"Stream Agent"}),
    )
    .await;
    let session_token = session["session_token"].as_str().unwrap();
    let response =
        agent_identity::request(&app, "GET", "/mcp", Some(session_token), Value::Null).await;
    assert_eq!(response.status(), 200);
    let mut events = response.into_body().into_data_stream();

    assert_eq!(
        post(
            &app,
            "/api/v1/workspaces/stream-b/plugin-bindings/com.example.stream",
            Some(ADMIN_TOKEN),
            json!({"packs":["reader"],"credential_refs":{}}),
        )
        .await
        .0,
        204
    );
    assert!(
        tokio::time::timeout(Duration::from_millis(150), events.next())
            .await
            .is_err()
    );

    assert_eq!(
        post(
            &app,
            "/api/v1/workspaces/stream-a/plugin-bindings/com.example.stream",
            Some(ADMIN_TOKEN),
            json!({"packs":["reader"],"credential_refs":{}}),
        )
        .await
        .0,
        204
    );
    let event = tokio::time::timeout(Duration::from_secs(2), events.next())
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    assert!(String::from_utf8_lossy(&event).contains("notifications/tools/list_changed"));

    assert_eq!(
        post(
            &app,
            &format!(
                "/api/v1/sessions/{}/revoke",
                session["session_id"].as_str().unwrap()
            ),
            Some(ADMIN_TOKEN),
            json!({}),
        )
        .await
        .0,
        204
    );
    registry.notify_catalog_changed();
    assert!(
        tokio::time::timeout(Duration::from_secs(2), events.next())
            .await
            .unwrap()
            .is_none()
    );
}

#[tokio::test]
async fn plugin_upgrade_and_rollback_api_switch_verified_revision() {
    let base_manifest: veilway_plugin::PluginManifest = serde_json::from_value(json!({
        "id": "com.example.crm",
        "version": "1.0.0",
        "plugin_api": "1.0",
        "namespace": "crm",
        "display_name": "Example CRM",
        "publisher": "example",
        "packs": [{"id":"reader","surface":"direct","tools":["customer.read"]}],
        "actions": [{
            "id":"customer.read",
            "contract_version":1,
            "title":"Read customer",
            "description":"Read one customer",
            "input_schema":{"type":"object","additionalProperties":false},
            "output_schema":{"type":"object"},
            "risk":"read",
            "side_effect":"none",
            "idempotency":"naturally_idempotent",
            "timeout_ms":1000,
            "max_output_bytes":4096,
            "connector":"crm-api"
        }]
    }))
    .unwrap();
    let mut candidate_manifest = base_manifest.clone();
    candidate_manifest.version = "1.1.0".into();
    let candidate = verified_package_with_artifact_character(candidate_manifest, '5');
    let candidate_digest = candidate
        .security()
        .provenance
        .as_ref()
        .unwrap()
        .artifact_digest
        .clone();
    let source: Arc<dyn veilway_plugin::PluginPackageSource> = Arc::new(StaticPackageSource {
        package: candidate,
        artifact_digest: candidate_digest.clone(),
    });
    let (app, _, plugins) = app_with_package_source(Some(source)).await;
    let (status, _) = post(
        &app,
        "/api/v1/plugins",
        Some(ADMIN_TOKEN),
        serde_json::to_value(&base_manifest).unwrap(),
    )
    .await;
    assert_eq!(status, 201);
    plugins
        .install_verified(verified_package(base_manifest.clone()))
        .await
        .unwrap();
    plugins.enable(&base_manifest.id).await.unwrap();

    let (status, preview) = post(
        &app,
        "/api/v1/plugins/com.example.crm/upgrade/preview",
        Some(ADMIN_TOKEN),
        json!({"artifact_digest": candidate_digest}),
    )
    .await;
    assert_eq!(status, 200);
    assert_eq!(preview["current_version"], "1.0.0");
    assert_eq!(preview["candidate_version"], "1.1.0");
    assert!(
        preview["diff"]["added_actions"]
            .as_array()
            .unwrap()
            .is_empty()
    );

    let (status, upgraded) = post(
        &app,
        "/api/v1/plugins/com.example.crm/upgrade",
        Some(ADMIN_TOKEN),
        json!({"artifact_digest": candidate_digest}),
    )
    .await;
    assert_eq!(status, 200);
    assert_eq!(upgraded["version"], "1.1.0");

    let (status, rolled_back) = post(
        &app,
        "/api/v1/plugins/com.example.crm/rollback",
        Some(ADMIN_TOKEN),
        json!({}),
    )
    .await;
    assert_eq!(status, 200);
    assert_eq!(rolled_back["version"], "1.0.0");
}

#[tokio::test]
async fn plugin_upgrade_requires_acknowledgement_for_manifest_changes() {
    let base_manifest: veilway_plugin::PluginManifest = serde_json::from_value(json!({
        "id": "com.example.diff",
        "version": "1.0.0",
        "plugin_api": "1.0",
        "namespace": "diffcrm",
        "display_name": "Diff CRM",
        "publisher": "example",
        "packs": [{"id":"reader","surface":"direct","tools":["customer.read"]}],
        "actions": [{
            "id":"customer.read",
            "contract_version":1,
            "title":"Read customer",
            "description":"Read one customer",
            "input_schema":{"type":"object","additionalProperties":false},
            "output_schema":{"type":"object"},
            "risk":"read",
            "side_effect":"none",
            "idempotency":"naturally_idempotent",
            "timeout_ms":1000,
            "max_output_bytes":4096,
            "connector":"crm-api"
        }]
    }))
    .unwrap();
    let mut candidate_manifest = base_manifest.clone();
    candidate_manifest.version = "1.1.0".into();
    candidate_manifest.packs[0]
        .tools
        .push("customer.list".into());
    candidate_manifest.actions.push(
        serde_json::from_value(json!({
            "id":"customer.list",
            "contract_version":1,
            "title":"List customers",
            "description":"List bounded customers",
            "input_schema":{"type":"object","additionalProperties":false},
            "output_schema":{"type":"object"},
            "risk":"read",
            "side_effect":"none",
            "idempotency":"naturally_idempotent",
            "timeout_ms":1000,
            "max_output_bytes":4096,
            "connector":"crm-api"
        }))
        .unwrap(),
    );
    let candidate = verified_package_with_artifact_character(candidate_manifest, '8');
    let candidate_digest = candidate
        .security()
        .provenance
        .as_ref()
        .unwrap()
        .artifact_digest
        .clone();
    let source: Arc<dyn veilway_plugin::PluginPackageSource> = Arc::new(StaticPackageSource {
        package: candidate,
        artifact_digest: candidate_digest.clone(),
    });
    let (app, _, plugins) = app_with_package_source(Some(source)).await;
    let (status, _) = post(
        &app,
        "/api/v1/plugins",
        Some(ADMIN_TOKEN),
        serde_json::to_value(&base_manifest).unwrap(),
    )
    .await;
    assert_eq!(status, 201);
    plugins
        .install_verified(verified_package(base_manifest.clone()))
        .await
        .unwrap();
    plugins.enable(&base_manifest.id).await.unwrap();

    let (status, preview) = post(
        &app,
        "/api/v1/plugins/com.example.diff/upgrade/preview",
        Some(ADMIN_TOKEN),
        json!({"artifact_digest": candidate_digest}),
    )
    .await;
    assert_eq!(status, 200);
    assert_eq!(preview["diff"]["added_actions"], json!(["customer.list"]));

    let (status, error) = post(
        &app,
        "/api/v1/plugins/com.example.diff/upgrade",
        Some(ADMIN_TOKEN),
        json!({"artifact_digest": candidate_digest}),
    )
    .await;
    assert_eq!(status, 403);
    assert_eq!(error["error"]["code"], "CAPABILITY_DENIED");

    let (status, upgraded) = post(
        &app,
        "/api/v1/plugins/com.example.diff/upgrade",
        Some(ADMIN_TOKEN),
        json!({
            "artifact_digest": candidate_digest,
            "acknowledge_manifest_changes": true
        }),
    )
    .await;
    assert_eq!(status, 200);
    assert_eq!(upgraded["version"], "1.1.0");
}

#[tokio::test]
async fn trusted_package_admission_endpoint_installs_verified_plugin() {
    let manifest: veilway_plugin::PluginManifest = serde_json::from_value(json!({
        "id": "com.example.crm",
        "version": "1.0.0",
        "plugin_api": "1.0",
        "namespace": "crm",
        "display_name": "Example CRM",
        "publisher": "example",
        "packs": [{"id":"reader","surface":"direct","tools":["customer.read"]}],
        "actions": [{
            "id":"customer.read",
            "contract_version":1,
            "title":"Read customer",
            "description":"Read one customer",
            "input_schema":{"type":"object","additionalProperties":false},
            "output_schema":{"type":"object"},
            "risk":"read",
            "side_effect":"none",
            "idempotency":"naturally_idempotent",
            "timeout_ms":1000,
            "max_output_bytes":4096,
            "connector":"crm-api"
        }]
    }))
    .unwrap();
    let package = verified_package(manifest);
    let artifact_digest = package
        .security()
        .provenance
        .as_ref()
        .unwrap()
        .artifact_digest
        .clone();
    let source: Arc<dyn veilway_plugin::PluginPackageSource> = Arc::new(StaticPackageSource {
        package,
        artifact_digest: artifact_digest.clone(),
    });
    let (app, _, _) = app_with_package_source(Some(source)).await;

    let (status, installed) = post(
        &app,
        "/api/v1/plugins/packages/admit",
        Some(ADMIN_TOKEN),
        json!({
            "plugin_id":"com.example.crm",
            "artifact_digest":artifact_digest
        }),
    )
    .await;

    assert_eq!(status, 201);
    assert_eq!(installed["security"]["status"], "verified");
    assert_eq!(installed["lifecycle"], "installed");
    let (status, _) = post(
        &app,
        "/api/v1/plugins/com.example.crm/enable",
        Some(ADMIN_TOKEN),
        json!({}),
    )
    .await;
    assert_eq!(status, 204);
}

#[tokio::test]
async fn failed_package_admission_quarantines_registered_manifest() {
    let source: Arc<dyn veilway_plugin::PluginPackageSource> = Arc::new(RejectingPackageSource);
    let (app, store, _) = app_with_package_source(Some(source)).await;
    let manifest = json!({
        "id": "com.example.crm",
        "version": "1.0.0",
        "plugin_api": "1.0",
        "namespace": "crm",
        "display_name": "Example CRM",
        "publisher": "example",
        "packs": [{"id":"reader","surface":"direct","tools":["customer.read"]}],
        "actions": [{
            "id":"customer.read",
            "contract_version":1,
            "title":"Read customer",
            "description":"Read one customer",
            "input_schema":{"type":"object","additionalProperties":false},
            "output_schema":{"type":"object"},
            "risk":"read",
            "side_effect":"none",
            "idempotency":"naturally_idempotent",
            "timeout_ms":1000,
            "max_output_bytes":4096,
            "connector":"crm-api"
        }]
    });
    let (status, _) = post(&app, "/api/v1/plugins", Some(ADMIN_TOKEN), manifest).await;
    assert_eq!(status, 201);

    let (status, error) = post(
        &app,
        "/api/v1/plugins/packages/admit",
        Some(ADMIN_TOKEN),
        json!({
            "plugin_id":"com.example.crm",
            "artifact_digest":"sha256:1111111111111111111111111111111111111111111111111111111111111111"
        }),
    )
    .await;

    assert_eq!(status, 403);
    assert_eq!(error["error"]["code"], "CAPABILITY_DENIED");
    let (status, plugins) = get(&app, "/api/v1/plugins", Some(ADMIN_TOKEN)).await;
    assert_eq!(status, 200);
    assert_eq!(plugins[0]["security"]["status"], "quarantined");
    assert_eq!(
        plugins[0]["security"]["quarantine_reason"],
        "plugin signature verification failed"
    );
    let snapshots = veilway_plugin::PluginStateStore::load_plugins(store.as_ref())
        .await
        .unwrap();
    assert_eq!(
        snapshots[0].security.status,
        veilway_plugin::PluginSecurityStatus::Quarantined
    );
}

#[tokio::test]
async fn full_http_flow_admin_to_mcp() {
    let (app, _, _) = app().await;
    let admin = Some(ADMIN_TOKEN);

    // 1. Workspace + agent + client key + capability via admin API.
    let (s, _) = post(
        &app,
        "/api/v1/workspaces",
        admin,
        json!({"slug":"demo","display_name":"Demo"}),
    )
    .await;
    assert_eq!(s, 201);
    let (s, _) = post(
        &app,
        "/api/v1/workspaces/demo/agents",
        admin,
        json!({"name":"Kimi"}),
    )
    .await;
    assert_eq!(s, 201);
    let (s, key_resp) = post(
        &app,
        "/api/v1/workspaces/demo/client-keys",
        admin,
        json!({"scopes":["mcp:access"],"max_session_ttl_minutes":30,"label":"dev"}),
    )
    .await;
    assert_eq!(s, 201);
    let client_key = key_resp["client_key"].as_str().unwrap().to_string();
    assert!(client_key.starts_with("vwk_"));
    let (s, _) = post(
        &app,
        "/api/v1/workspaces/demo/capabilities",
        admin,
        json!({"tool_patterns":["customer.summary.read"], "ttl_minutes": 60}),
    )
    .await;
    assert_eq!(s, 201);

    // 2. Exchange client key for a session token.
    let (s, sess) = post(
        &app,
        "/test/session-issuer",
        Some(&client_key),
        json!({"audience":"https://gateway.test","scopes":["mcp:access"],"workspace_slug":"demo","agent_name":"Kimi","run_id":"run-42"}),
    )
    .await;
    assert_eq!(s, 201);
    let session_token = sess["session_token"].as_str().unwrap().to_string();
    assert_eq!(session_token.split('.').count(), 3);

    // 3. MCP initialize + tools/list + tools/call with the session token.
    let (s, init) = post(
        &app,
        "/mcp",
        Some(&session_token),
        json!({"jsonrpc":"2.0","id":1,"method":"initialize","params":{
            "protocolVersion":"2025-06-18","capabilities":{},
            "clientInfo":{"name":"Veilway HTTP test","version":"1.0"}
        }}),
    )
    .await;
    assert_eq!(s, 200);
    assert_eq!(init["result"]["serverInfo"]["name"], "veilway");

    let (s, list) = post(
        &app,
        "/mcp",
        Some(&session_token),
        json!({"jsonrpc":"2.0","id":2,"method":"tools/list"}),
    )
    .await;
    assert_eq!(s, 200);
    assert_eq!(list["result"]["tools"][0]["name"], "customer.summary.read");

    let (s, call) = post(
        &app,
        "/mcp",
        Some(&session_token),
        json!({"jsonrpc":"2.0","id":3,"method":"tools/call",
               "params":{"name":"customer.summary.read","arguments":{"customer_id":"cust_001"}}}),
    )
    .await;
    assert_eq!(s, 200);
    assert_eq!(call["result"]["isError"], false);
    assert_eq!(
        call["result"]["structuredContent"]["customer_id"],
        "cust_001"
    );
    // No secret material anywhere in the MCP response.
    assert!(!call.to_string().contains("internal_note"));
    assert!(!call.to_string().contains("hunter2"));

    // 4. Audit visible via admin API.
    let (s, audit) = get(&app, "/api/v1/workspaces/demo/audit-events", admin).await;
    assert_eq!(s, 200);
    let events = audit["events"].as_array().unwrap();
    assert!(
        events
            .iter()
            .any(|e| e["tool_name"] == "customer.summary.read" && e["status"] == "success")
    );
    let core_event = events
        .iter()
        .find(|e| e["tool_name"] == "customer.summary.read")
        .unwrap();
    assert_eq!(core_event["connector_ref"], "mock-customer-api");
    assert!(core_event["implementation"].is_null());
}

#[tokio::test]
async fn mcp_requires_session_token() {
    let (app, _, _) = app().await;
    let (s, body) = post(
        &app,
        "/mcp",
        None,
        json!({"jsonrpc":"2.0","id":1,"method":"tools/list"}),
    )
    .await;
    assert_eq!(s, 401);
    assert_eq!(body["error"]["code"], "AUTH_REQUIRED");
}

#[tokio::test]
async fn session_revocation_stops_mcp_access() {
    let (app, _, _) = app().await;
    let admin = Some(ADMIN_TOKEN);
    let _ = post(
        &app,
        "/api/v1/workspaces",
        admin,
        json!({"slug":"rev","display_name":"R"}),
    )
    .await;
    let _ = post(
        &app,
        "/api/v1/workspaces/rev/agents",
        admin,
        json!({"name":"Kimi"}),
    )
    .await;
    let (_, key_resp) = post(
        &app,
        "/api/v1/workspaces/rev/client-keys",
        admin,
        json!({"scopes":["mcp:access"],"max_session_ttl_minutes":30,"label":"k"}),
    )
    .await;
    let client_key = key_resp["client_key"].as_str().unwrap().to_string();
    let _ = post(
        &app,
        "/api/v1/workspaces/rev/capabilities",
        admin,
        json!({"tool_patterns":["customer.summary.read"],"ttl_minutes":60}),
    )
    .await;
    let (_, sess) = post(
        &app,
        "/test/session-issuer",
        Some(&client_key),
        json!({"audience":"https://gateway.test","scopes":["mcp:access"],"workspace_slug":"rev","agent_name":"Kimi"}),
    )
    .await;
    let token = sess["session_token"].as_str().unwrap().to_string();
    let session_id = sess["session_id"].as_str().unwrap().to_string();

    // Works before revocation.
    let (s, _) = post(
        &app,
        "/mcp",
        Some(&token),
        json!({"jsonrpc":"2.0","id":1,"method":"tools/list"}),
    )
    .await;
    assert_eq!(s, 200);

    let (s, _) = post(
        &app,
        &format!("/api/v1/sessions/{session_id}/revoke"),
        admin,
        json!({}),
    )
    .await;
    assert_eq!(s, 204);

    let (s, body) = post(
        &app,
        "/mcp",
        Some(&token),
        json!({"jsonrpc":"2.0","id":1,"method":"tools/list"}),
    )
    .await;
    assert_eq!(s, 401);
    assert_eq!(body["error"]["code"], "SESSION_REVOKED");
}
