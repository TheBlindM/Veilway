//! Session lifecycle for gateway-owned connections.

mod cancellation;
mod client_auth;
mod http;
mod postgres;
pub(crate) use cancellation::CancelRegistry;
mod mysql;
mod redis;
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

use crate::{
    AppState,
    auth::McpSessionAuth,
    connection_budget::{ConnectionBudget, ConnectionLimits, IdleActivity, Permit},
    connection_lifecycle::ConnectionAccess,
    error::{ApiError, request_id_from},
    native_routing,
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
        ("allowed_methods".into(), json!({"type":"string","maxLength":128,"default":"GET","title":"Allowed methods (comma-separated)"})),
        ("allowed_headers".into(), json!({"type":"string","maxLength":2048,"default":"content-type,accept,range","title":"Allowed request headers (comma-separated)"})),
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
    match type_id {
        HTTP_TYPE => Some(http_declaration()),
        ssh::TYPE => Some(ssh::declaration()),
        _ => tcp::for_type(type_id).map(|protocol| protocol.declaration()),
    }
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

pub(crate) async fn check(state: &AppState, app: &Application) -> Result<(), DomainError> {
    if app.type_id == ssh::TYPE {
        return ssh::check(state, app).await;
    }
    let target = target(app)?;
    let limits = ConnectionLimits::for_application(app);
    tokio::time::timeout(limits.authentication, async {
        let dialer = native_routing::dialer(state, app.workspace_id).await?;
        if is_http(app) {
            let mut material = state.store.application_secret_material(app).await?;
            let method = app.config["allowed_methods"]
                .as_str()
                .unwrap_or("GET")
                .split(',')
                .next()
                .unwrap_or("GET")
                .trim()
                .parse()
                .map_err(|_| DomainError::validation("Invalid allowed HTTP method"))?;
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
    state
        .store
        .application_credential_versions(&access.application)
        .await
        .map_err(fail)?;
    let (protocol, parameters) = if let Some(adapter) = tcp::for_type(&access.application.type_id) {
        (adapter.name(), adapter.parameters())
    } else if access.application.type_id == ssh::TYPE {
        let key = host_key.ok_or_else(|| fail(unavailable()))?;
        ("ssh", key.parameters())
    } else {
        ("http", json!({"tls":"disabled","authentication":"bearer"}))
    };
    Ok(axum::Json(json!({
        "application_id": id,
        "source": access.source,
        "protocol": protocol,
        "parameters": parameters,
    })))
}

pub(crate) async fn open(
    State(state): State<AppState>,
    Extension(budget): Extension<ConnectionBudget>,
    Extension(cancellations): Extension<CancelRegistry>,
    host_key: Option<Extension<ssh::SshHostKey>>,
    (McpSessionAuth(principal, claims, expires_at), headers): (McpSessionAuth, HeaderMap),
    Path(id): Path<ConnectorId>,
    Query(query): Query<ConnectionQuery>,
    upgrade: WebSocketUpgrade,
) -> Result<Response, ApiError> {
    let request_id = request_id_from(&headers);
    let fail = |error| ApiError::new(error, &request_id);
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
    let versions = state
        .store
        .application_credential_versions(&access.application)
        .await
        .map_err(fail)?;
    let target = target(&access.application).map_err(fail)?;
    let limits = ConnectionLimits::for_application(&access.application);
    let adapter = match access.application.type_id.as_str() {
        HTTP_TYPE => {
            Adapter::Http(client_auth::ClientVerifier::from_upgrade(&headers).map_err(fail)?)
        }
        ssh::TYPE => {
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
    let protocol = adapter.name();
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
                NativeSession {
                    principal,
                    claims,
                    admission: access,
                    target,
                    expires_at,
                    limits,
                    permit,
                    budget,
                    credential_versions: versions,
                    cancellations,
                    adapter,
                    connection_id,
                },
            )
        });
    response.headers_mut().insert(
        "veilway-connection-id",
        HeaderValue::from_str(&connection_id.to_string()).expect("UUID is a valid header value"),
    );
    Ok(response)
}

struct NativeSession {
    principal: Principal,
    claims: AgentJwtClaims,
    admission: AuthorizedConnection,
    target: Target,
    expires_at: tokio::time::Instant,
    limits: ConnectionLimits,
    permit: Permit,
    budget: ConnectionBudget,
    credential_versions: std::collections::BTreeMap<String, String>,
    cancellations: CancelRegistry,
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

async fn run(state: AppState, socket: WebSocket, session: NativeSession) {
    let NativeSession {
        principal,
        claims,
        admission,
        target,
        expires_at,
        limits,
        permit,
        budget,
        credential_versions,
        cancellations,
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
    let lifetime = if matches!(&adapter, Adapter::Ssh(_)) {
        limits
            .lifetime
            .min(Duration::from_secs(app.policy.max_duration_seconds.into()))
    } else {
        limits.lifetime
    };
    let session_deadline = started + lifetime;
    let activity = IdleActivity::new(started);
    let resource = AuditResource {
        application_id: app.id,
        operation: format!("{protocol}.connect"),
    };
    let deadline = (started + limits.authentication).min(expires_at);
    let snapshot =
        tokio::time::timeout_at(deadline, state.audit.snapshot(&principal, Some(&resource))).await;
    let Ok(Ok(Some(mut context))) = snapshot else {
        tracing::warn!(connection_session_id = %session, "Connection metadata is unavailable");
        return;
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
    });
    let event = AuditEvent {
        context: Some(context),
        id: InvocationId::new(),
        workspace_id: source.workspace_id(),
        agent_id: principal.agent_id,
        session_id: principal.session_id,
        run_id: principal.run_id.clone(),
        mcp_request_id: None,
        tool_name: format!("{protocol}.connection.started"),
        contract_version: Some(1),
        capability_id: None,
        normalized_input_hash: String::new(),
        decision_allow: true,
        status: AuditStatus::Success,
        error_code: None,
        latency_ms: 0,
        bytes_in: 0,
        bytes_out: 0,
        connector_ref: None,
        implementation: None,
        occurred_at: time::OffsetDateTime::now_utc(),
    };
    if !matches!(
        tokio::time::timeout_at(
            (started + limits.authentication).min(expires_at),
            state.audit.record(event.clone())
        )
        .await,
        Ok(Ok(()))
    ) {
        tracing::warn!(connection_session_id = %session, failures = state.store.record_connection_audit_failure(), "Connection start could not be recorded");
        return;
    }
    let access = ConnectionAccess::new(
        &state,
        &principal,
        &claims,
        &app,
        &source,
        &credential_versions,
    );
    let mut established = false;
    let client_eof = AtomicBool::new(false);
    let mut counts = (0, 0);
    let mut permit = Some(permit);
    let mut budget_scope = None;
    let (ssh_cleanup, ssh_closed) = matches!(&adapter, Adapter::Ssh(_))
        .then(tokio::sync::oneshot::channel)
        .unzip();
    let protocol_session = async {
        if let Some(reason) = access.invalidated().await {
            return reason;
        }
        let mut client = client;
        let adapter = match adapter {
            Adapter::Ssh(admission) => {
                return ssh::serve(
                    client,
                    &app,
                    &state,
                    admission,
                    deadline,
                    ssh_cleanup.expect("SSH cleanup sender"),
                    async {
                        if let Some(reason) = access.invalidated().await {
                            return Err(reason);
                        }
                        record_established(&state, &event, protocol, deadline).await?;
                        established = true;
                        Ok(())
                    },
                )
                .await;
            }
            adapter => adapter,
        };
        let (mut adapter, verifier) = match adapter {
            Adapter::Tcp(adapter, verifier) => (adapter, verifier),
            Adapter::Ssh(_) => unreachable!("SSH is handled above"),
            Adapter::Http(verifier) => {
                let service = hyper::service::service_fn(
                    |request: hyper::Request<hyper::body::Incoming>| async {
                        let request_id = InvocationId::new();
                        let mut request_audit =
                            http::RequestAudit::start(&state, event.clone(), &app, request_id);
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
                            if access.invalidated().await.is_some() {
                                return Err(DomainError::capability_denied(
                                    "HTTP application access expired",
                                ));
                            }
                            let mut material =
                                state.store.application_secret_material(&app).await?;
                            let plan = http::RequestPlan::build(
                                &app,
                                &target.endpoint,
                                request.method(),
                                request.uri(),
                                request.headers(),
                                material.remove("primary"),
                            )?;
                            let dialer = native_routing::dialer(&state, app.workspace_id).await?;
                            let stream = tokio::time::timeout(
                                limits.authentication,
                                http::connect(
                                    &app,
                                    &target,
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
                                app.config["max_request_bytes"]
                                    .as_u64()
                                    .unwrap_or(8 * 1024 * 1024)
                                    as usize,
                                app.config["max_response_bytes"]
                                    .as_u64()
                                    .unwrap_or(32 * 1024 * 1024)
                                    as usize,
                                limits.lifetime,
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
                    },
                );
                let mut recorded = event.clone();
                recorded.id = InvocationId::new();
                recorded.tool_name = "http.connection.established".into();
                recorded.occurred_at = time::OffsetDateTime::now_utc();
                if state.audit.record(recorded).await.is_err() {
                    tracing::warn!(
                        failures = state.store.record_connection_audit_failure(),
                        "HTTP connection establishment write failed"
                    );
                    return "audit_write_failed";
                }
                established = true;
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
        let authentication = tokio::time::timeout_at(deadline, async {
            if state
                .store
                .application_credential_versions(&app)
                .await
                .map_err(|_| unavailable())?
                != credential_versions
            {
                return Err(unavailable());
            }
            let dialer = native_routing::dialer(&state, app.workspace_id)
                .await
                .map_err(|_| unavailable())?;
            adapter
                .authenticate(
                    &mut client,
                    tcp::Startup {
                        upstream: tcp::Upstream {
                            state: &state,
                            application: &app,
                            target: &target,
                            dialer: &dialer,
                        },
                        principal: &principal,
                        verifier: &verifier,
                        share,
                        cancellations: &cancellations,
                        budget: &budget,
                        user_id,
                        maximum: limits.maximum,
                        relay_permit: &mut permit,
                        rejected_scope: &mut budget_scope,
                    },
                )
                .await
        })
        .await;
        match authentication {
            Ok(Ok(None)) => "cancel_forwarded",
            Ok(Ok(Some(mut upstream))) => {
                if let Some(reason) = access.invalidated().await {
                    return reason;
                }
                if let Err(reason) = record_established(&state, &event, protocol, deadline).await {
                    adapter
                        .reject(&mut client, false, "Connection recording failed")
                        .await;
                    return reason;
                }
                // Metadata must be emitted before the client receives success.
                tracing::info!(
                    connection_session_id = %session, application_id = %app.id,
                    user_id = %user_id, resource_owner_user_id = %owner, device_id = %principal.agent_id,
                    config_version = app.config_version, source_workspace_id = %source.workspace_id(),
                    "native.connection.established"
                );
                established = true;
                if let Err(reason) = adapter.accept(&mut client, &mut upstream, deadline).await {
                    return reason;
                }
                match tokio::io::copy_bidirectional(&mut client, &mut upstream).await {
                    Ok(_) => "closed",
                    Err(error) => {
                        tracing::debug!(kind = ?error.kind(), "Relay ended with an I/O error");
                        if error.kind() == io::ErrorKind::UnexpectedEof
                            && client_eof.load(Ordering::Relaxed)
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
    let mut socket = socket;
    let (drained, downstream_finished) = tokio::sync::oneshot::channel();
    let reason = {
        let mut link = std::pin::pin!(bridge(
            &mut socket,
            transport,
            &mut counts,
            &client_eof,
            &activity,
            drained,
        ));
        tokio::select! {
        reason = protocol_session => {
            // Flush native bytes without waiting for the client to close its WebSocket.
            tokio::select! {
                _ = &mut link => {},
                _ = downstream_finished => {},
                _ = tokio::time::sleep(Duration::from_secs(1)) => {},
            }
            reason
        },
        result = &mut link => match result {
            Ok(()) => "client_closed",
            Err(error) if error.kind() == io::ErrorKind::ConnectionAborted => "client_closed",
            Err(error) if error.kind() == io::ErrorKind::TimedOut => "heartbeat_timeout",
            Err(_) => "transport_error",
        },
            reason = access.wait_for_invalidation(changes) => reason,
        _ = tokio::time::sleep_until(expires_at) => "session_expired",
        _ = tokio::time::sleep_until(session_deadline) => "session_lifetime_reached",
        _ = activity.expired(limits.idle) => "idle_timeout",
        }
    };
    if let Some(closed) = ssh_closed {
        let _ = tokio::time::timeout(Duration::from_secs(3), closed).await;
    }
    drop(permit);
    // Diagnostic metadata travels on the WebSocket control channel only.
    // A broken transport may prevent delivery, so the audit remains authoritative.
    if !matches!(reason, "client_closed" | "transport_error") {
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
    let mut event = event;
    event.id = InvocationId::new();
    event.occurred_at = time::OffsetDateTime::now_utc();
    event.tool_name = format!("{protocol}.connection.ended");
    event.latency_ms = started.elapsed().as_millis() as u64;
    (event.bytes_in, event.bytes_out) = counts;
    if budget_scope.is_some() {
        event.status = AuditStatus::Denied;
        event.decision_allow = false;
        event.error_code = Some(ErrorCode::RateLimited);
    } else {
        event.status = if matches!(
            reason,
            "closed" | "client_closed" | "upstream_closed_after_client_eof"
        ) && established
            || reason == "cancel_forwarded"
        {
            AuditStatus::Success
        } else {
            AuditStatus::Error
        };
    }
    if let Some(connection) = event
        .context
        .as_mut()
        .and_then(|context| context.connection.as_mut())
    {
        connection.close_reason = Some(reason.into());
        connection.budget_scope = budget_scope.map(str::to_owned);
        connection.established = Some(established);
    }
    if state.audit.record(event).await.is_err() {
        tracing::warn!(connection_session_id = %session, failures = state.store.record_connection_audit_failure(), "Connection end could not be recorded");
    }
    tracing::info!(
        connection_session_id = %session, application_id = %app.id,
        user_id = %user_id, resource_owner_user_id = %owner, device_id = %principal.agent_id,
        config_version = app.config_version, source_workspace_id = %source.workspace_id(),
        established, reason, elapsed_ms = started.elapsed().as_millis() as u64,
        bytes_in = counts.0, bytes_out = counts.1,
        "native.connection.ended"
    );
}

async fn record_established(
    state: &AppState,
    event: &AuditEvent,
    protocol: &str,
    deadline: tokio::time::Instant,
) -> Result<(), &'static str> {
    let mut event = event.clone();
    event.id = InvocationId::new();
    event.occurred_at = time::OffsetDateTime::now_utc();
    event.tool_name = format!("{protocol}.connection.established");
    if matches!(
        tokio::time::timeout_at(deadline, state.audit.record(event)).await,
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
