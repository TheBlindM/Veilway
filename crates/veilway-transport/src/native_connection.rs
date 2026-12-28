//! Session lifecycle for gateway-owned connections.

mod cancellation;
mod client_auth;
mod http;
pub(crate) use http::connect_https;
mod observers;
mod operation_guard;
mod postgres;
pub(crate) use cancellation::CancelRegistry;
mod mysql;
mod redis;
mod relay;
mod renewal;
mod sql_activity;
pub(crate) use renewal::{RenewalRegistry, renew};
pub(crate) mod ssh;
mod tcp;
mod upstream;

use upstream::{Target, target};

use axum::{
    Extension,
    extract::{
        Path, Query, State, WebSocketUpgrade,
        ws::{CloseFrame, Message, WebSocket, close_code},
    },
    http::{HeaderMap, HeaderValue},
    response::Response,
};
use futures_util::{SinkExt, StreamExt};
use serde_json::json;
use std::{
    io,
    sync::atomic::{AtomicBool, Ordering},
    time::Duration,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt, DuplexStream};
use veilway_domain::*;
use veilway_persistence::{
    connection_audit::{ConnectionStatus, FinishConnectionSession, StartConnectionSession},
    session_recording::SessionActivityRecorder,
};

use crate::{
    AppState,
    auth::McpSessionAuth,
    connection_budget::{ConnectionBudget, ConnectionLimits, IdleActivity, Permit},
    connection_lifecycle::{ConnectionAccess, ConnectionGrant},
    error::{ApiError, request_id_from},
    native_routing,
    shutdown::{GatewayShutdown, TrackedTunnel, draining_error},
};

const FRAME_BYTES: usize = 16 * 1024;
const BUFFER_BYTES: usize = 64 * 1024;

pub(crate) const HTTP_TYPE: &str = "http-tunnel";

fn is_http(app: &Application) -> bool {
    app.type_id == HTTP_TYPE
}

pub(crate) fn http_declaration() -> ApplicationType {
    let mut selected = definition(
        HTTP_TYPE,
        "HTTP API (native connection)",
        "http.connect",
        "Connect to HTTP API",
        443,
    );
    selected.description = Some("Access an HTTP API through a local Veilway port.".into());
    let properties = selected.config_schema["properties"]
        .as_object_mut()
        .expect("built-in schema");
    properties.extend([
        ("scheme".into(), json!({"type":"string","enum":["https","http"],"default":"https","title":"Upstream scheme"})),
        ("authentication".into(), json!({"type":"string","enum":["none","bearer","header","query","basic"],"default":"none","title":"HTTP authentication"})),
        ("injection_name".into(), json!({"type":"string","maxLength":128,"title":"Authentication header or query name"})),
        (
            "allowed_methods".into(),
            json!({
                "type": "string",
                "maxLength": 128,
                "title": "Allowed methods (comma-separated)",
                "description": "Leave blank to allow all HTTP methods except CONNECT and TRACE.",
                "x-veilway-placeholder": "All methods (e.g. GET,POST)"
            }),
        ),
        (
            "allowed_headers".into(),
            json!({
                "type": "string",
                "maxLength": 2048,
                "title": "Allowed request headers (comma-separated)",
                "description": "Leave blank to forward all non-sensitive request headers.",
                "x-veilway-placeholder": "All non-sensitive headers (e.g. content-type,accept)"
            }),
        ),
        ("allowed_path_prefix".into(), json!({"type":"string","minLength":1,"maxLength":2048,"default":"/","title":"Allowed path prefix"})),
        ("max_request_bytes".into(), json!({"type":"integer","minimum":1,"maximum":67108864,"default":8388608,"title":"Maximum request bytes"})),
        ("max_response_bytes".into(), json!({"type":"integer","minimum":1,"maximum":268435456,"default":33554432,"title":"Maximum response bytes"})),
    ]);
    let primary = &mut selected.credential_slots[0];
    primary.accepted_kinds = vec![CredentialKind::Password, CredentialKind::Token];
    primary.required = false;
    primary.display_name = Some("HTTP authentication credential".into());
    selected.credential_slots.push(ApplicationCredentialSlot {
        alias: "tls_client".into(),
        accepted_kinds: vec![CredentialKind::Certificate],
        required: false,
        display_name: Some("TLS client certificate".into()),
        description: None,
    });
    selected
}

pub(crate) use veilway_domain::application::CONNECTION_TYPES as TYPES;

pub(crate) fn matches(app: &Application) -> bool {
    veilway_domain::application::is_connection_type(&app.type_id)
}

pub(crate) fn declaration_for(type_id: &str) -> Option<ApplicationType> {
    let mut def = match type_id {
        HTTP_TYPE => http_declaration(),
        ssh::TYPE => ssh::declaration(),
        _ => tcp::for_type(type_id)?.declaration(),
    };
    def.config_schema["properties"]["access_policy"] = AccessPolicy::schema(type_id);
    def.config_schema["properties"]["permission_template"] =
        veilway_domain::permission_template::Binding::schema();
    Some(def)
}

pub(crate) fn require_personal_scope(
    app: &Application,
    workspace: &Workspace,
) -> Result<(), DomainError> {
    if matches(app)
        && (app.workspace_id != workspace.id
            || app
                .owner_user_id
                .is_none_or(|owner| workspace.slug != format!("ws-{owner}")))
    {
        return Err(DomainError::capability_denied(
            "Manage the connection application from its owner's personal scope",
        ));
    }
    Ok(())
}

pub(super) fn definition(
    type_id: &str,
    name: &str,
    operation: &str,
    title: &str,
    default_port: u16,
) -> ApplicationType {
    let jump_slots = (0..4).map(|index| ApplicationCredentialSlot {
        alias: format!("route_jump_{index}"),
        accepted_kinds: vec![
            CredentialKind::Password,
            CredentialKind::Keypair,
            CredentialKind::Certificate,
            CredentialKind::SshCa,
        ],
        required: false,
        display_name: Some(format!("SSH jump {} credential", index + 1)),
        description: None,
    });
    ApplicationType {
        id: type_id.into(),
        display_name: name.into(),
        description: None,
        config_schema_version: 1,
        config_schema: json!({
            "type": "object",
            "additionalProperties": false,
            "required": ["host", "port"],
            "properties": {
                "host": {"type": "string", "minLength": 1, "maxLength": 253},
                "port": {"type": "integer", "minimum": 1, "maximum": 65535, "default": default_port},
                "tls_ca_pem": {"type": "string", "maxLength": 16384, "title": "Private CA certificate (PEM)"},
                "route": {"type": "string", "maxLength": 8192},
                "connect_timeout_seconds": {"type": "integer", "minimum": 1, "maximum": 60, "default": 10},
                "idle_timeout_seconds": {"type": "integer", "minimum": 1, "maximum": 3600, "default": 120},
                "session_timeout_seconds": {"type": "integer", "minimum": 1, "maximum": 28800, "default": 900},
                "max_connections": {"type": "integer", "minimum": 1, "maximum": 64, "default": 8}
            }
        }),
        credential_slots: vec![
            ApplicationCredentialSlot {
                alias: "primary".into(),
                accepted_kinds: vec![CredentialKind::Password],
                required: true,
                display_name: None,
                description: None,
            },
            ApplicationCredentialSlot {
                alias: "route_proxy".into(),
                accepted_kinds: vec![CredentialKind::Password],
                required: false,
                display_name: Some("Proxy credentials".into()),
                description: None,
            },
            ApplicationCredentialSlot {
                alias: "route_proxy_ca".into(),
                accepted_kinds: vec![CredentialKind::Certificate, CredentialKind::Token],
                required: false,
                display_name: Some("Proxy private CA".into()),
                description: None,
            },
        ]
        .into_iter()
        .chain(jump_slots)
        .collect(),
        network_slots: vec![ApplicationNetworkSlot {
            alias: "database".into(),
            transport: NetworkTransport::Tcp,
            host_pointer: "/host".into(),
            port_pointer: "/port".into(),
        }],
        connection_check: Some(ApplicationConnectionCheck {
            action: operation.into(),
            timeout_ms: 10_000,
        }),
        operations: vec![ApplicationOperationDeclaration {
            id: operation.into(),
            action: operation.into(),
            contract_version: 1,
            title: Some(title.into()),
            description: None,
        }],
        ui: ApplicationUi {
            icon: Some("database".into()),
            field_order: vec![
                "host".into(),
                "port".into(),
                "tls_ca_pem".into(),
                "route".into(),
            ],
        },
    }
}

fn add_database_name(definition: &mut ApplicationType) {
    definition.config_schema["properties"]["database"] = json!({"type": "string", "maxLength": 64});
    definition.ui.field_order.insert(2, "database".into());
}

fn add_database_tls(definition: &mut ApplicationType) {
    definition.config_schema["properties"]["tls"] = json!({
        "type": "boolean",
        "default": true,
        "title": "Use TLS",
        "description": "Encrypt the connection from Veilway to the upstream database."
    });
    definition.ui.field_order.insert(2, "tls".into());
}

fn unavailable() -> DomainError {
    DomainError::new(
        ErrorCode::UpstreamUnavailable,
        "Upstream connection, TLS or authentication failed",
    )
}

fn protocol_failure(error: io::Error, message: &'static str) -> DomainError {
    if let Some(route_error) = error
        .get_ref()
        .and_then(|source| source.downcast_ref::<DomainError>())
    {
        return route_error.clone();
    }
    let phase = if error
        .get_ref()
        .and_then(|source| source.downcast_ref::<rustls::Error>())
        .is_some()
    {
        "Upstream TLS identity verification or handshake failed"
    } else if error.kind() == io::ErrorKind::PermissionDenied {
        "Upstream authentication failed"
    } else {
        message
    };
    DomainError::new(ErrorCode::UpstreamUnavailable, phase)
}

pub(crate) async fn sql_catalog(
    state: &AppState,
    app: &Application,
    policy: &MysqlReadPolicy,
) -> Result<(Vec<MysqlTable>, String), DomainError> {
    static CATALOG: tokio::sync::Semaphore = tokio::sync::Semaphore::const_new(8);
    let _slot = CATALOG
        .try_acquire()
        .map_err(|_| DomainError::new(ErrorCode::RateLimited, "Too many SQL catalog checks"))?;
    let target = target(app)?;
    if !matches!(app.type_id.as_str(), mysql::TYPE | postgres::TYPE)
        || !target.tls
        || target.database.as_ref() != Some(&policy.database)
    {
        return Err(DomainError::validation(
            "Select a database and enable TLS first",
        ));
    }
    policy.validate()?;
    tokio::time::timeout(
        ConnectionLimits::for_application(app).authentication,
        async {
            let dialer = native_routing::dialer(state, app.workspace_id).await?;
            let upstream = tcp::Upstream {
                state,
                application: app,
                target: &target,
                dialer: &dialer,
            };
            if app.type_id == mysql::TYPE {
                mysql::catalog(upstream, policy).await
            } else {
                postgres::catalog(upstream, policy).await
            }
        },
    )
    .await
    .map_err(|_| {
        DomainError::new(
            ErrorCode::UpstreamUnavailable,
            "SQL catalog check timed out",
        )
    })?
}

pub(crate) async fn check(state: &AppState, app: &Application) -> Result<(), DomainError> {
    if app.type_id == ssh::TYPE {
        return ssh::check(state, app).await;
    }
    let target = target(app)?;
    let limits = ConnectionLimits::for_application(app);
    tokio::time::timeout(limits.authentication, async {
        let dialer = native_routing::dialer(state, app.workspace_id).await?;
        if let Some(AccessPolicy::Redis(policy)) = app.access_policy()? {
            return redis::strict_check(
                tcp::Upstream {
                    state,
                    application: app,
                    target: &target,
                    dialer: &dialer,
                },
                &policy,
            )
            .await;
        }
        if is_http(app) {
            let mut material = state.resolved_application_secrets(app).await?;
            if let Some(AccessPolicy::Http(policy)) = app.access_policy()? {
                for route in &policy.routes {
                    let method = route
                        .method
                        .parse()
                        .map_err(|_| DomainError::validation("Invalid HTTP method"))?;
                    let uri = route
                        .path
                        .parse()
                        .map_err(|_| DomainError::validation("Invalid HTTP route"))?;
                    http::RequestPlan::build(
                        app,
                        &target.endpoint,
                        &method,
                        &uri,
                        &HeaderMap::new(),
                        material.get("primary").cloned(),
                    )?;
                }
                // A configured operation may be stateful. Verify transport without invoking it.
                return http::connect(app, &target, &dialer, material.remove("tls_client"))
                    .await
                    .map(drop);
            }
            let method =
                http::AllowedMethods::parse(app.config["allowed_methods"].as_str())?.probe_method();
            let uri = app.config["allowed_path_prefix"]
                .as_str()
                .unwrap_or("/")
                .parse()
                .map_err(|_| DomainError::validation("Invalid HTTP path prefix"))?;
            let plan = http::RequestPlan::build(
                app,
                &target.endpoint,
                &method,
                &uri,
                &HeaderMap::new(),
                material.remove("primary"),
            )?;
            let stream =
                http::connect(app, &target, &dialer, material.remove("tls_client")).await?;
            http::check(plan, stream).await?;
        } else {
            let adapter = tcp::for_type(&app.type_id)
                .ok_or_else(|| DomainError::validation("Unknown native connection type"))?;
            adapter
                .check(tcp::Upstream {
                    state,
                    application: app,
                    target: &target,
                    dialer: &dialer,
                })
                .await?;
        }
        Ok::<_, DomainError>(())
    })
    .await
    .map_err(|_| {
        DomainError::new(
            ErrorCode::UpstreamUnavailable,
            "Upstream connection check timed out",
        )
    })??;
    Ok(())
}

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct ConnectionQuery {
    pub(crate) share: Option<ApplicationShareId>,
    pub(crate) asset: Option<uuid::Uuid>,
}

fn agent_ssh_profile(
    state: &AppState,
    access: &AuthorizedConnection,
) -> Result<SshProfile, DomainError> {
    let profile = SshProfile::parse(&access.application.config)?;
    if profile.is_menu()
        || (profile.is_interactive()
            && (!matches!(state.admin_auth, crate::admin_auth::AdminAuth::Local(_))
                || !matches!(access.source, ConnectionSource::Personal { .. })
                || access.application.owner_user_id != Some(access.user_id)))
    {
        return Err(DomainError::capability_denied(
            "SSH application is unavailable",
        ));
    }
    Ok(profile)
}

pub(crate) async fn describe(
    State(state): State<AppState>,
    host_key: Option<Extension<ssh::SshHostKey>>,
    McpSessionAuth(principal, _, _): McpSessionAuth,
    Path(id): Path<ConnectorId>,
    Query(query): Query<ConnectionQuery>,
    headers: HeaderMap,
) -> Result<axum::Json<serde_json::Value>, ApiError> {
    let fail = |error| ApiError::new(error, request_id_from(&headers));
    let access = state
        .store
        .authorize_native_connection(&principal, id, query.share)
        .await
        .map_err(fail)?;
    if !matches(&access.application) {
        return Err(fail(DomainError::capability_denied(
            "Native connection application is unavailable",
        )));
    }
    let asset = crate::jump_assets::select(&state, &access, query.asset, false)
        .await
        .map_err(fail)?;
    state
        .store
        .application_credential_versions(&access.application)
        .await
        .map_err(fail)?;
    let (protocol, mut parameters) =
        if let Some(adapter) = tcp::for_type(&access.application.type_id) {
            (adapter.name(), adapter.parameters())
        } else if access.application.type_id == ssh::TYPE {
            let key = host_key.ok_or_else(|| fail(unavailable()))?;
            let profile = agent_ssh_profile(&state, &access).map_err(fail)?;
            let mut params = key.parameters();
            if profile.is_interactive() || profile.ssh_reuse {
                params["interactive_auth"] = json!(profile.policy);
                params["interactive_timeout_seconds"] = json!(profile.timeout_seconds);
                params["exec_only"] = json!(profile.is_direct() || profile.is_inventory());
                if profile.is_inventory() {
                    params["asset_required"] = json!(asset.is_none());
                    if let Some(row) = asset {
                        params["asset"] = crate::jump_assets::public_row(&row);
                    }
                }
                params["ssh_reuse"] = json!(profile.ssh_reuse);
            }
            ("ssh", params)
        } else {
            ("http", json!({"tls":"disabled","authentication":"bearer"}))
        };
    if let Some(policy) = access.application.access_policy().map_err(fail)? {
        if matches!(&policy, veilway_domain::AccessPolicy::Ssh(p) if p.exec=="controlled") {
            parameters["exec_only"] = json!(false);
        }
        parameters["access_summary"] = policy.summary(access.application.config_version);
    }
    Ok(axum::Json(json!({
        "application_id": id,
        "source": access.source,
        "protocol": protocol,
        "parameters": parameters,
    })))
}

#[allow(clippy::too_many_arguments)]
pub(crate) async fn open(
    State(state): State<AppState>,
    Extension(budget): Extension<ConnectionBudget>,
    Extension(challenges): Extension<crate::ssh_challenges::Registry>,
    (Extension(cancellations), Extension(renewals), Extension(shutdown)): (
        Extension<CancelRegistry>,
        Extension<RenewalRegistry>,
        Extension<GatewayShutdown>,
    ),
    host_key: Option<Extension<ssh::SshHostKey>>,
    (McpSessionAuth(principal, claims, expires_at), headers): (McpSessionAuth, HeaderMap),
    Path(id): Path<ConnectorId>,
    Query(query): Query<ConnectionQuery>,
    upgrade: WebSocketUpgrade,
) -> Result<Response, ApiError> {
    let request_id = request_id_from(&headers);
    let fail = |error| ApiError::new(error, &request_id);
    if shutdown.is_draining() {
        return Err(fail(draining_error()));
    }
    // Subscribe before admission so a commit during the upgrade cannot be missed.
    let revoked = state
        .store
        .watch_native_revocation(id, principal.agent_id, query.share);
    let access = state
        .store
        .authorize_native_connection(&principal, id, query.share)
        .await
        .map_err(fail)?;
    if !matches(&access.application) {
        return Err(fail(DomainError::capability_denied(
            "Native connection application is unavailable",
        )));
    }
    let asset = crate::jump_assets::select(&state, &access, query.asset, true)
        .await
        .map_err(fail)?;
    let versions = state
        .store
        .application_credential_versions(&access.application)
        .await
        .map_err(fail)?;
    let target = target(&access.application).map_err(fail)?;
    let limits = ConnectionLimits::for_application(&access.application);
    let mut interactive = false;
    let adapter = match access.application.type_id.as_str() {
        HTTP_TYPE => {
            Adapter::Http(client_auth::ClientVerifier::from_upgrade(&headers).map_err(fail)?)
        }
        ssh::TYPE => {
            interactive = agent_ssh_profile(&state, &access)
                .map_err(fail)?
                .is_interactive();
            let host_key = host_key.ok_or_else(|| fail(unavailable()))?.0;
            let mut values = headers.get_all(ssh::IDENTITY_HEADER).iter();
            let identity = values
                .next()
                .and_then(|value| value.to_str().ok())
                .and_then(ssh::parse_identity)
                .filter(|_| values.next().is_none())
                .ok_or_else(|| {
                    fail(DomainError::validation(
                        "SSH listener identity is missing or invalid",
                    ))
                })?;
            Adapter::Ssh(ssh::Admission { host_key, identity })
        }
        type_id => Adapter::Tcp(
            tcp::for_type(type_id).ok_or_else(|| fail(unavailable()))?,
            client_auth::ClientVerifier::from_upgrade(&headers).map_err(fail)?,
        ),
    };
    let tracked = shutdown
        .track_tunnel()
        .ok_or_else(|| fail(draining_error()))?;
    let protocol = adapter.name();
    let renewable = matches!(&adapter, Adapter::Ssh(_));
    let permit = if matches!(&adapter, Adapter::Tcp(tcp, _) if tcp.separate_startup_budget()) {
        budget.acquire_postgres_startup(access.user_id, principal.agent_id, id)
    } else {
        budget.acquire(access.user_id, principal.agent_id, id, limits.maximum)
    }
    .map_err(|scope| {
        crate::connection_audit::budget_rejected(
            &state,
            &principal,
            &access,
            protocol,
            scope,
            &request_id,
        )
    })?;
    let connection_id = uuid::Uuid::new_v4();
    let mut response = upgrade
        .write_buffer_size(0)
        .max_write_buffer_size(BUFFER_BYTES)
        .max_frame_size(FRAME_BYTES + 1)
        .max_message_size(FRAME_BYTES + 1)
        .on_upgrade(move |socket| {
            run(
                state,
                socket,
                shutdown,
                tracked,
                NativeSession {
                    revoked,
                    principal,
                    claims,
                    admission: access,
                    asset,
                    target,
                    expires_at,
                    limits,
                    permit,
                    budget,
                    credential_versions: versions,
                    cancellations,
                    renewals,
                    challenges: interactive.then_some(challenges),
                    adapter,
                    connection_id,
                },
            )
        });
    response.headers_mut().insert(
        "veilway-connection-id",
        HeaderValue::from_str(&connection_id.to_string()).expect("UUID is a valid header value"),
    );
    if interactive {
        response
            .headers_mut()
            .insert("veilway-ssh-interactive", HeaderValue::from_static("1"));
    }
    if renewable {
        response
            .headers_mut()
            .insert("veilway-ssh-renewal", HeaderValue::from_static("1"));
    }
    Ok(response)
}

struct NativeSession {
    revoked: tokio::sync::oneshot::Receiver<&'static str>,
    principal: Principal,
    claims: AgentJwtClaims,
    admission: AuthorizedConnection,
    asset: Option<std::sync::Arc<veilway_persistence::JumpAsset>>,
    target: Target,
    expires_at: tokio::time::Instant,
    limits: ConnectionLimits,
    permit: Permit,
    budget: ConnectionBudget,
    credential_versions: std::collections::BTreeMap<String, String>,
    cancellations: CancelRegistry,
    renewals: RenewalRegistry,
    challenges: Option<crate::ssh_challenges::Registry>,
    adapter: Adapter,
    connection_id: uuid::Uuid,
}

enum Adapter {
    Tcp(Box<dyn tcp::Protocol>, client_auth::ClientVerifier),
    Http(client_auth::ClientVerifier),
    Ssh(ssh::Admission),
}

impl Adapter {
    fn name(&self) -> &'static str {
        match self {
            Self::Tcp(adapter, _) => adapter.name(),
            Self::Http(_) => "http",
            Self::Ssh(_) => "ssh",
        }
    }
}

async fn run(
    state: AppState,
    mut socket: WebSocket,
    shutdown: GatewayShutdown,
    _tracked: TrackedTunnel,
    session: NativeSession,
) {
    let NativeSession {
        revoked,
        principal,
        claims,
        admission,
        asset,
        target,
        expires_at,
        limits,
        permit,
        budget,
        credential_versions,
        cancellations,
        renewals,
        challenges,
        adapter,
        connection_id: session,
    } = session;
    let AuthorizedConnection {
        application: app,
        user_id,
        resource_owner_user_id: owner,
        source,
    } = admission;
    let share = match &source {
        ConnectionSource::Personal { .. } => None,
        ConnectionSource::Shared { share_id, .. } => Some(*share_id),
    };
    let protocol = adapter.name();
    let (client, transport) = tokio::io::duplex(BUFFER_BYTES);
    let changes = state.store.watch_connection_changes();
    let started = tokio::time::Instant::now();
    let activity = IdleActivity::new(started);
    let resource = AuditResource {
        application_id: app.id,
        operation: format!("{protocol}.connect"),
    };
    let deadline = (started + limits.authentication).min(expires_at);
    let snapshot = tokio::select! {
        biased;
        _ = shutdown.requested() => {
            close_tunnel(&mut socket, "gateway_shutdown").await;
            return;
        }
        result = tokio::time::timeout_at(deadline, state.audit.snapshot(&principal, Some(&resource))) => result,
    };
    let Ok(Ok(Some(mut context))) = snapshot else {
        tracing::warn!(connection_session_id = %session, "Connection metadata is unavailable");
        return;
    };
    let workspace_id = source.workspace_id();
    let source_kind = match &source {
        ConnectionSource::Personal { .. } => "personal",
        ConnectionSource::Shared { .. } => "shared",
    };
    context.user_id = Some(user_id);
    context.connection = Some(ConnectionAuditContext {
        id: session,
        config_version: app.config_version,
        credential_versions: credential_versions.clone(),
        source: source.clone(),
        resource_owner_user_id: owner,
        close_reason: None,
        budget_scope: None,
        established: None,
        http_request: None,
        jumpserver_asset: asset.as_deref().map(crate::jump_assets::audit),
    });
    let started_at = time::OffsetDateTime::now_utc();
    let active_guard = state.store.track_active_session(session);
    let start_input = StartConnectionSession {
        id: session,
        workspace_id,
        user_id: Some(user_id),
        resource_owner_user_id: owner,
        device_id: principal.agent_id,
        application_id: app.id,
        protocol: protocol.to_owned(),
        source_kind,
        config_version: app.config_version,
        context: context.clone(),
        started_at,
    };
    if !matches!(
        tokio::time::timeout_at(
            (started + limits.authentication).min(expires_at),
            state.store.start_connection_session(&start_input),
        )
        .await,
        Ok(Ok(()))
    ) {
        tracing::warn!(connection_session_id = %session, failures = state.store.record_connection_audit_failure(), "Connection start could not be recorded");
        drop(active_guard);
        return;
    }
    let log_policy = state
        .store
        .execution_log_policy(workspace_id)
        .await
        .unwrap_or_default();
    let activity_recorder = SessionActivityRecorder::start(
        (*state.store).clone(),
        workspace_id,
        session,
        protocol,
        &log_policy,
    );
    let activity_emitter = activity_recorder.emitter();
    let ssh_totals = std::sync::Arc::new(ssh::SshRecordingTotals::default());
    let (grant_updates, grants) = tokio::sync::watch::channel(ConnectionGrant {
        principal: principal.clone(),
        claims,
        expires_at,
    });
    let renewal = matches!(&adapter, Adapter::Ssh(_)).then(|| {
        renewals.register(
            session,
            renewal::RenewableSshConnection {
                application: app.id,
                config_version: app.config_version,
                share,
                asset: asset.clone(),
                grants: grant_updates,
            },
        )
    });
    let access = ConnectionAccess::new(
        &state,
        &grants,
        &app,
        &source,
        &credential_versions,
        asset.as_deref(),
    );
    let mut ssh_end = ssh::SessionEnd::default();
    let ssh_totals_for_session = ssh_totals.clone();
    let mut established = false;
    let client_eof = AtomicBool::new(false);
    let mut counts = (0, 0);
    let mut permit = Some(permit);
    let mut budget_scope = None;
    let (ssh_cleanup, ssh_closed) = matches!(&adapter, Adapter::Ssh(_))
        .then(tokio::sync::oneshot::channel)
        .unzip();
    let (drained, downstream_finished) = tokio::sync::oneshot::channel();
    let reason = {
        let state_ref = &state;
        let app_ref = &app;
        let target_ref = &target;
        let principal_ref = &principal;
        let audit_context = &context;
        let source_ref = &source;
        let credential_versions_ref = &credential_versions;
        let access_ref = &access;
        let cancellations_ref = &cancellations;
        let budget_ref = &budget;
        let client_eof_ref = &client_eof;
        let log_policy_ref = &log_policy;
        let ssh_end_ref = &mut ssh_end;
        let established_ref = &mut established;
        let permit_ref = &mut permit;
        let budget_scope_ref = &mut budget_scope;
        let asset_ref = asset.as_deref();
        let protocol_session = async move {
            if let Some(reason) = access_ref.invalidated().await {
                return reason;
            }
            let mut client = client;
            let policy = match app_ref.access_policy() {
                Ok(policy) => policy,
                Err(_) => return "invalid_access_policy",
            };
            let guard = if policy.is_some() {
                match operation_guard::Guard::create(
                    access_ref,
                    session,
                    workspace_id,
                    budget_ref,
                    activity_emitter.clone(),
                )
                .await
                {
                    Ok(guard) => Some(guard),
                    Err(reason) => return reason,
                }
            } else {
                None
            };
            let adapter = match adapter {
                Adapter::Ssh(admission) => {
                    let selected = match asset_ref
                        .map(|row| crate::jump_assets::target(app_ref, row))
                        .transpose()
                    {
                        Ok(selected) => selected,
                        Err(_) => return "access_revoked",
                    };
                    let ssh_app = selected.as_ref().unwrap_or(app_ref);
                    let login = match challenges
                        .as_ref()
                        .map(|r| r.native(session, user_id, ssh_app, principal_ref, audit_context))
                        .transpose()
                    {
                        Ok(login) => login,
                        Err(_) => return "ssh_interaction_limit",
                    };
                    let responder = login.as_ref().map(|l| l.responder(state_ref, access_ref));
                    let serving = ssh::serve(
                        client,
                        ssh_app,
                        state_ref,
                        admission,
                        workspace_id,
                        session,
                        log_policy_ref.clone(),
                        activity_emitter.clone(),
                        ssh_totals_for_session,
                        guard,
                        ssh_end_ref,
                        deadline,
                        ssh_cleanup.expect("SSH cleanup sender"),
                        responder
                            .as_ref()
                            .map(|r| r as &dyn veilway_connect::SshChallengeResponder),
                        async {
                            if let Some(reason) = access_ref.invalidated().await {
                                return Err(reason);
                            }
                            let audit_deadline = if let Some(login) = &login {
                                if !login.commit(state_ref).await {
                                    return Err("ssh_interaction_cancelled");
                                }
                                tokio::time::Instant::now() + limits.authentication
                            } else {
                                deadline
                            };
                            record_established(state_ref, session, audit_deadline).await?;
                            if let Some(asset) = asset_ref {
                                crate::jump_assets::record_use(state_ref, app_ref, user_id, asset)
                                    .await;
                                if let Some(reason) = access_ref.invalidated().await {
                                    return Err(reason);
                                }
                            }
                            if let Some(login) = &login {
                                login.success();
                            }
                            *established_ref = true;
                            Ok(())
                        },
                    );
                    return match &login {
                        None => serving.await,
                        Some(login) => tokio::select! {
                            biased;
                            _ = login.cancelled(state_ref) => "ssh_interaction_cancelled",
                            reason = serving => reason,
                        },
                    };
                }
                adapter => adapter,
            };
            let (mut adapter, verifier) = match adapter {
                Adapter::Tcp(adapter, verifier) => (adapter, verifier),
                Adapter::Ssh(_) => unreachable!("SSH is handled above"),
                Adapter::Http(verifier) => {
                    let routes = match &policy {
                        Some(AccessPolicy::Http(routes)) => Some(routes),
                        None => None,
                        _ => return "invalid_access_policy",
                    };
                    let http_emitter = activity_emitter.clone();
                    let service = hyper::service::service_fn(
                        |request: hyper::Request<hyper::body::Incoming>| {
                            let http_emitter = http_emitter.clone();
                            let verifier = verifier.clone();
                            let guarded = guard.clone();
                            async move {
                                if let Some(mut guard) = guarded {
                                    let response = if !verifier.matches_http(request.headers()) {
                                        // There is no authorized operation here. Never persist
                                        // any part of the untrusted request or login material.
                                        let recorded = http_emitter.emit_async(
                                            veilway_domain::SessionActivityPayload::HttpRequest {
                                                method: "HTTP".into(),
                                                path: "[unauthenticated]".into(),
                                                route_id: "none".into(),
                                                authentication: "local".into(),
                                                status: Some(401),
                                                outcome: "client_auth_failed".into(),
                                                bytes_in: 0,
                                                bytes_out: 0,
                                                latency_ms: 0,
                                            }
                                        ).await;
                                        axum::response::IntoResponse::into_response(
                                            if recorded.is_ok() {
                                                axum::http::StatusCode::UNAUTHORIZED
                                            } else {
                                                axum::http::StatusCode::SERVICE_UNAVAILABLE
                                            },
                                        )
                                    } else if let Some(routes) = routes {
                                        http::handle(
                                            request, state_ref, app_ref, target_ref, routes,
                                            &mut guard,
                                        )
                                        .await
                                    } else {
                                        axum::response::IntoResponse::into_response(
                                            axum::http::StatusCode::FORBIDDEN,
                                        )
                                    };
                                    return Ok::<_, std::convert::Infallible>(response);
                                }
                                let request_id = InvocationId::new();
                                let mut request_audit = http::RequestAudit::start(
                                    http_emitter.clone(),
                                    app_ref,
                                    request.method(),
                                    request.uri(),
                                );
                                if http_emitter.mode() == BackpressureMode::Strict
                                    && http_emitter.wait_strict_capacity().await.is_err()
                                {
                                    request_audit.rejected(ErrorCode::Internal);
                                    return Ok::<_, std::convert::Infallible>(
                                        axum::response::IntoResponse::into_response(
                                            axum::http::StatusCode::SERVICE_UNAVAILABLE,
                                        ),
                                    );
                                }
                                if !verifier.matches_http(request.headers()) {
                                    request_audit.rejected(ErrorCode::AuthRequired);
                                    return Ok::<_, std::convert::Infallible>(
                                        axum::response::IntoResponse::into_response((
                                            axum::http::StatusCode::UNAUTHORIZED,
                                            [(axum::http::header::WWW_AUTHENTICATE, "Bearer")],
                                        )),
                                    );
                                }
                                let mut request_audit = Some(request_audit);
                                let result = async {
                                    if access_ref.invalidated().await.is_some() {
                                        if let Some(audit) = &mut request_audit {
                                            audit.set_outcome("access_revoked");
                                        }
                                        return Err(DomainError::capability_denied(
                                            "HTTP application access expired",
                                        ));
                                    }
                                    let mut material =
                                        state_ref.resolved_application_secrets(app_ref).await?;
                                    let plan = http::RequestPlan::build_with_audit(
                                        app_ref,
                                        &target_ref.endpoint,
                                        request.method(),
                                        request.uri(),
                                        request.headers(),
                                        material.remove("primary"),
                                        |outcome| {
                                            if let Some(audit) = &mut request_audit {
                                                audit.set_outcome(outcome);
                                            }
                                        },
                                    )?;
                                    let dialer =
                                        native_routing::dialer(state_ref, app_ref.workspace_id)
                                            .await?;
                                    let stream = tokio::time::timeout(
                                        limits.authentication,
                                        http::connect(
                                            app_ref,
                                            target_ref,
                                            &dialer,
                                            material.remove("tls_client"),
                                        ),
                                    )
                                    .await
                                    .map_err(|_| {
                                        unavailable().at_connection_stage(ConnectionStage::Timeout)
                                    })??;
                                    http::forward(
                                        request,
                                        plan,
                                        stream,
                                        app_ref.config["max_request_bytes"]
                                            .as_u64()
                                            .unwrap_or(8 * 1024 * 1024)
                                            as usize,
                                        app_ref.config["max_response_bytes"]
                                            .as_u64()
                                            .unwrap_or(32 * 1024 * 1024)
                                            as usize,
                                        limits
                                            .lifetime
                                            .expect("HTTP has a default session lifetime"),
                                        &mut request_audit,
                                    )
                                    .await
                                }
                                .await;
                                let response = match result {
                                    Ok(response) => response,
                                    Err(error) => {
                                        if let Some(audit) = &mut request_audit {
                                            audit.rejected(error.code);
                                        }
                                        let failure = ApiError::new(error, request_id.to_string());
                                        let mut details = failure
                                            .details
                                            .as_deref()
                                            .cloned()
                                            .unwrap_or_else(|| json!({}));
                                        details["connection_id"] = json!(session);
                                        axum::response::IntoResponse::into_response(
                                            failure.with_details(details),
                                        )
                                    }
                                };
                                Ok::<_, std::convert::Infallible>(response)
                            }
                        },
                    );
                    if record_established(state_ref, session, deadline)
                        .await
                        .is_err()
                    {
                        return "audit_write_failed";
                    }
                    *established_ref = true;
                    return match hyper::server::conn::http1::Builder::new()
                        .max_buf_size(32 * 1024)
                        .timer(hyper_util::rt::TokioTimer::new())
                        .header_read_timeout(limits.authentication)
                        .serve_connection(hyper_util::rt::TokioIo::new(&mut client), service)
                        .await
                    {
                        Ok(_) => "closed",
                        Err(_) => "http_transport_error",
                    };
                }
            };
            // The restricted protocol owns both streams. It never hands a
            // partially parsed packet to the transparent relay, even on error.
            if let Some(mut guard) = guard {
                enum Strict {
                    Mysql(Box<mysql::StrictMysql>),
                    Postgres(Box<postgres::StrictPostgres>),
                    Redis(Box<redis::StrictRedis>),
                }
                let authentication = tokio::time::timeout_at(deadline, async {
                    let dialer = native_routing::dialer(state_ref, app_ref.workspace_id).await?;
                    let startup = tcp::Startup {
                        upstream: tcp::Upstream {
                            state: state_ref,
                            application: app_ref,
                            target: target_ref,
                            dialer: &dialer,
                        },
                        principal: principal_ref,
                        verifier: &verifier,
                        share,
                        cancellations: cancellations_ref,
                        budget: budget_ref,
                        user_id,
                        maximum: limits.maximum,
                        relay_permit: permit_ref,
                        rejected_scope: budget_scope_ref,
                    };
                    match &policy {
                        Some(AccessPolicy::Sql(p)) if app_ref.type_id == mysql::TYPE => {
                            mysql::strict_login(&mut client, startup, p, guard.fingerprint())
                                .await
                                .map(Box::new)
                                .map(Strict::Mysql)
                        }
                        Some(AccessPolicy::Sql(p)) if app_ref.type_id == postgres::TYPE => {
                            postgres::strict_login(&mut client, startup, p, guard.fingerprint())
                                .await
                                .map(Box::new)
                                .map(Strict::Postgres)
                        }
                        Some(AccessPolicy::Redis(p)) => {
                            redis::strict_login(&mut client, startup, p)
                                .await
                                .map(Box::new)
                                .map(Strict::Redis)
                        }
                        _ => Err(DomainError::internal()),
                    }
                })
                .await;
                let strict = match authentication {
                    Ok(Ok(strict)) => strict,
                    Ok(Err(error)) => {
                        if error.code == ErrorCode::Conflict {
                            let _ = state_ref
                                .store
                                .invalidate_catalog(app_ref, guard.fingerprint())
                                .await;
                        }
                        return "policy_check_failed";
                    }
                    Err(_) => return "authentication_timeout",
                };
                if let Some(reason) = access_ref.invalidated().await {
                    return reason;
                }
                if let Err(reason) = record_established(state_ref, session, deadline).await {
                    return reason;
                }
                *established_ref = true;
                let reason = match (strict, &policy) {
                    (Strict::Mysql(s), Some(AccessPolicy::Sql(p))) => {
                        s.serve(&mut client, &mut guard, p).await
                    }
                    (Strict::Postgres(s), _) => s.serve(&mut client, &mut guard).await,
                    (Strict::Redis(s), _) => s.serve(&mut client, &mut guard).await,
                    _ => return "invalid_access_policy",
                };
                if matches!(
                    reason,
                    "mysql_catalog_changed" | "postgres_catalog_changed" | "sql_catalog_changed"
                ) {
                    let _ = state_ref
                        .store
                        .invalidate_catalog(app_ref, guard.fingerprint())
                        .await;
                }
                if matches!(reason, "audit_write_failed" | "audit_write_timeout") {
                    tracing::warn!(connection_session_id=%session,failures=state_ref.store.record_connection_audit_failure(),"Guarded operation audit unavailable");
                }
                return reason;
            }
            let authentication = tokio::time::timeout_at(deadline, async {
                if state_ref
                    .store
                    .application_credential_versions(app_ref)
                    .await
                    .map_err(|_| unavailable())?
                    != *credential_versions_ref
                {
                    return Err(unavailable());
                }
                let dialer = native_routing::dialer(state_ref, app_ref.workspace_id)
                    .await
                    .map_err(|_| unavailable())?;
                adapter
                    .authenticate(
                        &mut client,
                        tcp::Startup {
                            upstream: tcp::Upstream {
                                state: state_ref,
                                application: app_ref,
                                target: target_ref,
                                dialer: &dialer,
                            },
                            principal: principal_ref,
                            verifier: &verifier,
                            share,
                            cancellations: cancellations_ref,
                            budget: budget_ref,
                            user_id,
                            maximum: limits.maximum,
                            relay_permit: permit_ref,
                            rejected_scope: budget_scope_ref,
                        },
                    )
                    .await
            })
            .await;
            match authentication {
                Ok(Ok(None)) => "cancel_forwarded",
                Ok(Ok(Some(mut upstream))) => {
                    if let Some(reason) = access_ref.invalidated().await {
                        return reason;
                    }
                    if let Err(reason) = record_established(state_ref, session, deadline).await {
                        adapter
                            .reject(&mut client, false, "Connection recording failed")
                            .await;
                        return reason;
                    }
                    // Metadata must be emitted before the client receives success.
                    tracing::info!(
                        connection_session_id = %session, application_id = %app_ref.id,
                        user_id = %user_id, resource_owner_user_id = %owner, device_id = %principal_ref.agent_id,
                        config_version = app_ref.config_version, source_workspace_id = %source_ref.workspace_id(),
                        "native.connection.established"
                    );
                    *established_ref = true;
                    if let Err(reason) = adapter.accept(&mut client, &mut upstream, deadline).await
                    {
                        return reason;
                    }
                    let mut observer = adapter.create_observer(activity_emitter.clone());
                    match relay::copy_bidirectional_observed(
                        &mut client,
                        &mut upstream,
                        &mut *observer,
                        Some(&activity_emitter),
                    )
                    .await
                    {
                        Ok(()) => "closed",
                        Err(relay::RelayError::AuditWriteFailed) => "audit_write_failed",
                        Err(relay::RelayError::Io(error)) => {
                            tracing::debug!(kind = ?error.kind(), "Relay ended with an I/O error");
                            if error.kind() == io::ErrorKind::UnexpectedEof
                                && client_eof_ref.load(Ordering::Relaxed)
                            {
                                "upstream_closed_after_client_eof"
                            } else if error.kind() == io::ErrorKind::UnexpectedEof {
                                "upstream_tls_eof"
                            } else if error.kind() == io::ErrorKind::ConnectionReset {
                                "upstream_reset"
                            } else {
                                "relay_error"
                            }
                        }
                    }
                }
                failure => {
                    // Before writing a greeting the first server packet may be an
                    // ERR. After a login, send it with the frontend's next sequence.
                    let exhausted =
                        matches!(&failure, Ok(Err(error)) if error.code == ErrorCode::RateLimited);
                    if adapter.cancelling() {
                        return "cancel_denied";
                    }
                    let message = match &failure {
                        Ok(Err(error))
                            if matches!(
                                error.code,
                                ErrorCode::AuthRequired
                                    | ErrorCode::UpstreamUnavailable
                                    | ErrorCode::CapabilityDenied
                                    | ErrorCode::RateLimited
                            ) =>
                        {
                            error.message.as_str()
                        }
                        Err(_) => "Connection authentication timed out",
                        _ => "Connection failed",
                    };
                    adapter.reject(&mut client, exhausted, message).await;
                    if exhausted {
                        "connection_budget_reached"
                    } else if failure.is_err() {
                        "authentication_timeout"
                    } else if let Ok(Err(error)) = failure {
                        upstream_failure_reason(&error, "authentication_failed")
                    } else {
                        "authentication_failed"
                    }
                }
            }
        };
        // Keep the protocol future in place while selecting over its lifetime.
        let protocol_session = std::pin::pin!(protocol_session);
        let mut link = std::pin::pin!(bridge(
            &mut socket,
            transport,
            &mut counts,
            &client_eof,
            &activity,
            drained,
        ));
        tokio::select! {
            biased;
            _ = shutdown.requested() => "gateway_shutdown",
            Ok(reason) = revoked => reason,
            reason = access.wait_for_invalidation(changes) => reason,
            _ = tokio::time::sleep_until(started + limits.lifetime.unwrap_or_default()), if limits.lifetime.is_some() => "session_lifetime_reached",
            _ = activity.expired(limits.idle.unwrap_or_default()), if limits.idle.is_some() => "idle_timeout",
            reason = protocol_session => {
                // Flush native bytes without waiting for the client to close its WebSocket.
                tokio::select! {
                    biased;
                    _ = shutdown.requested() => "gateway_shutdown",
                    _ = &mut link => reason,
                    _ = downstream_finished => reason,
                    _ = tokio::time::sleep(Duration::from_secs(1)) => reason,
                }
            },
            result = &mut link => match result {
                Ok(()) => "client_closed",
                Err(error) if error.kind() == io::ErrorKind::ConnectionAborted => "client_closed",
                Err(error) if error.kind() == io::ErrorKind::TimedOut => "heartbeat_timeout",
                Err(_) => "transport_error",
            },
        }
    };
    let reason = ssh_end.resolve(reason);
    drop(renewal);
    drop(grants);
    // A revoked SSH client must not wait for remote channel teardown or
    // recording flush. Keep its budget slot until the cleanup deadline.
    let urgent = ssh_closed.is_some()
        && matches!(
            reason,
            "access_revoked"
                | "device_revoked"
                | "session_revoked"
                | "application_disabled"
                | "application_removed"
                | "application_changed"
                | "credentials_changed"
        );
    let cleanup = async move {
        if let Some(closed) = ssh_closed {
            let _ = tokio::time::timeout(Duration::from_secs(4), closed).await;
        }
        drop(permit);
    };
    let disconnect = async move {
        close_tunnel(&mut socket, reason).await;
        drop(socket);
    };
    if urgent {
        tokio::join!(disconnect, cleanup);
    } else {
        cleanup.await;
        disconnect.await;
    }

    let activity_stats = activity_recorder.finish().await;
    let ssh_term_count = ssh_totals.terminal_recordings.load(Ordering::Relaxed);
    let ssh_term_bytes = ssh_totals.terminal_bytes.load(Ordering::Relaxed);
    let ssh_term_dropped = ssh_totals.terminal_dropped.load(Ordering::Relaxed);
    let ssh_term_failed = ssh_totals.terminal_write_failed.load(Ordering::Acquire);
    let ssh_max_exp = ssh_totals.max_expires_at.load(Ordering::Relaxed);

    let final_reason = if log_policy.backpressure_mode == BackpressureMode::Strict
        && (activity_stats.write_failed || ssh_term_failed)
        && matches!(
            reason,
            "closed" | "client_closed" | "upstream_closed_after_client_eof"
        ) {
        "audit_write_failed"
    } else {
        reason
    };

    let final_status = if budget_scope.is_some() {
        ConnectionStatus::Failed
    } else if matches!(
        final_reason,
        "closed" | "client_closed" | "upstream_closed_after_client_eof"
    ) && established
        || final_reason == "cancel_forwarded"
    {
        ConnectionStatus::Closed
    } else {
        ConnectionStatus::Failed
    };
    if let Some(connection) = context.connection.as_mut() {
        connection.close_reason = Some(final_reason.into());
        connection.budget_scope = budget_scope.map(str::to_owned);
        connection.established = Some(established);
    }
    let recording_bytes = activity_stats.size_bytes + ssh_term_bytes;
    let has_recording = activity_stats.recording_id.is_some() || ssh_term_count > 0;
    let recording_expires_at = match (
        activity_stats.expires_at,
        (ssh_max_exp > 0).then_some(ssh_max_exp),
    ) {
        (Some(a), Some(b)) => Some(a.max(b)),
        (Some(a), None) => Some(a),
        (None, Some(b)) => Some(b),
        (None, None) => None,
    };
    let finish = FinishConnectionSession {
        id: session,
        status: final_status,
        context,
        ended_at: time::OffsetDateTime::now_utc(),
        close_reason: final_reason.into(),
        budget_scope: budget_scope.map(str::to_owned),
        duration_ms: started.elapsed().as_millis() as u64,
        bytes_in: counts.0,
        bytes_out: counts.1,
        activity_count: activity_stats.item_count,
        dropped_events: activity_stats.dropped_events + ssh_term_dropped,
        observer_degraded: activity_stats.degraded,
        has_recording,
        recording_bytes,
        recording_expires_at,
    };
    if state
        .store
        .finish_connection_session(&finish)
        .await
        .is_err()
    {
        tracing::warn!(connection_session_id = %session, failures = state.store.record_connection_audit_failure(), "Connection end could not be recorded");
    }
    drop(active_guard);
    tracing::info!(
        connection_session_id = %session, application_id = %app.id,
        user_id = %user_id, resource_owner_user_id = %owner, device_id = %principal.agent_id,
        config_version = app.config_version, source_workspace_id = %source.workspace_id(),
        established, reason = final_reason, elapsed_ms = started.elapsed().as_millis() as u64,
        bytes_in = counts.0, bytes_out = counts.1,
        activity_count = activity_stats.item_count,
        dropped_events = activity_stats.dropped_events + ssh_term_dropped,
        observer_degraded = activity_stats.degraded,
        "native.connection.ended"
    );
}

async fn close_tunnel(socket: &mut WebSocket, reason: &'static str) {
    // Diagnostic metadata travels on the WebSocket control channel only.
    // A broken transport may prevent delivery, so the audit remains authoritative.
    if matches!(reason, "client_closed" | "transport_error") {
        return;
    }
    let frame = if matches!(
        reason,
        "closed" | "upstream_closed_after_client_eof" | "cancel_forwarded"
    ) {
        CloseFrame {
            code: close_code::NORMAL,
            reason: "".into(),
        }
    } else {
        CloseFrame {
            code: close_code::ERROR,
            reason: reason.into(),
        }
    };
    let _ = tokio::time::timeout(
        Duration::from_millis(250),
        socket.send(Message::Close(Some(frame))),
    )
    .await;
}

async fn record_established(
    state: &AppState,
    session_id: uuid::Uuid,
    deadline: tokio::time::Instant,
) -> Result<(), &'static str> {
    if matches!(
        tokio::time::timeout_at(
            deadline,
            state
                .store
                .mark_connection_session_established(session_id, time::OffsetDateTime::now_utc()),
        )
        .await,
        Ok(Ok(()))
    ) {
        return Ok(());
    }
    tracing::warn!(
        failures = state.store.record_connection_audit_failure(),
        "Connection establishment could not be recorded"
    );
    Err("audit_write_failed")
}

fn upstream_failure_reason(error: &DomainError, fallback: &'static str) -> &'static str {
    match error.connection.as_ref().map(|failure| failure.stage) {
        Some(ConnectionStage::Resolve) => "upstream_resolution_failed",
        Some(ConnectionStage::Connect) => "upstream_connect_failed",
        Some(ConnectionStage::Proxy) => "upstream_proxy_failed",
        Some(ConnectionStage::HostKey) => "upstream_host_key_failed",
        Some(ConnectionStage::Handshake) => "upstream_handshake_failed",
        Some(ConnectionStage::Authentication) => "upstream_authentication_failed",
        Some(ConnectionStage::Channel) => "upstream_channel_failed",
        Some(ConnectionStage::Timeout) => "upstream_timeout",
        None => fallback,
    }
}

// Binary messages carry a one-byte tag: 0 = TCP data, 1 = write-side EOF.
// Each direction has its own bounded buffer and propagates backpressure.
async fn bridge(
    socket: &mut WebSocket,
    transport: DuplexStream,
    (bytes_in, bytes_out): &mut (u64, u64),
    client_eof: &AtomicBool,
    activity: &IdleActivity,
    drained: tokio::sync::oneshot::Sender<()>,
) -> io::Result<()> {
    let (mut ws_out, mut ws_in) = socket.split();
    let peer = IdleActivity::new(tokio::time::Instant::now());
    let (mut read, mut write) = tokio::io::split(transport);
    let from_client = async {
        let mut eof = false;
        while let Some(message) = ws_in.next().await {
            peer.touch();
            match message.map_err(io::Error::other)? {
                Message::Binary(bytes) => match bytes.as_ref() {
                    [0, data @ ..] if !eof && !data.is_empty() => {
                        write.write_all(data).await?;
                        *bytes_in += data.len() as u64;
                        activity.touch();
                    }
                    [1] if !eof => {
                        eof = true;
                        client_eof.store(true, Ordering::Relaxed);
                        write.shutdown().await?;
                    }
                    _ => {
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            "invalid tunnel data frame",
                        ));
                    }
                },
                Message::Close(_) => {
                    return Err(io::Error::new(
                        io::ErrorKind::ConnectionAborted,
                        "tunnel closed",
                    ));
                }
                Message::Ping(_) | Message::Pong(_) => {}
                Message::Text(_) => {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "tunnel requires binary frames",
                    ));
                }
            }
        }
        Err::<(), _>(io::Error::new(io::ErrorKind::UnexpectedEof, "tunnel ended"))
    };
    let to_client = async {
        let mut drained = Some(drained);
        let mut buffer = vec![0; FRAME_BYTES + 1];
        let mut heartbeat = tokio::time::interval_at(
            tokio::time::Instant::now() + Duration::from_secs(15),
            Duration::from_secs(15),
        );
        heartbeat.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        let mut local_eof = false;
        loop {
            tokio::select! {
                count = read.read(&mut buffer[1..]), if !local_eof => {
                    let count = count?;
                    if count == 0 {
                        ws_out.send(Message::Binary(vec![1].into())).await.map_err(io::Error::other)?;
                        if let Some(drained) = drained.take() {
                            let _ = drained.send(());
                        }
                        local_eof = true;
                    } else {
                        ws_out.send(Message::Binary(buffer[..count + 1].to_vec().into())).await.map_err(io::Error::other)?;
                        *bytes_out += count as u64;
                        activity.touch();
                    }
                }
                _ = heartbeat.tick() => {
                    ws_out.send(Message::Ping(Vec::new().into())).await.map_err(io::Error::other)?;
                }
            }
        }
        #[allow(unreachable_code)]
        Ok::<(), io::Error>(())
    };
    tokio::select! {
        result = async { tokio::try_join!(from_client, to_client).map(|_| ()) } => result,
        _ = peer.expired(Duration::from_secs(45)) => Err(io::Error::new(io::ErrorKind::TimedOut, "WebSocket heartbeat timed out")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_connection_audit_uses_only_stable_stage_codes() {
        for (stage, reason) in [
            (ConnectionStage::Resolve, "upstream_resolution_failed"),
            (ConnectionStage::Connect, "upstream_connect_failed"),
            (ConnectionStage::Proxy, "upstream_proxy_failed"),
            (ConnectionStage::HostKey, "upstream_host_key_failed"),
            (ConnectionStage::Handshake, "upstream_handshake_failed"),
            (
                ConnectionStage::Authentication,
                "upstream_authentication_failed",
            ),
            (ConnectionStage::Channel, "upstream_channel_failed"),
            (ConnectionStage::Timeout, "upstream_timeout"),
        ] {
            let error = unavailable().at_connection_stage(stage).at_ssh_jump(2);
            assert_eq!(
                upstream_failure_reason(&error, "ssh_upstream_failed"),
                reason
            );
        }
        let error = DomainError::validation("invalid SSH configuration");
        assert_eq!(
            upstream_failure_reason(&error, "ssh_upstream_failed"),
            "ssh_upstream_failed"
        );
    }
}
