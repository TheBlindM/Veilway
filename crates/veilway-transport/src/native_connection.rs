//! Session lifecycle for gateway-owned connections.

mod cancellation;
mod client_auth;
mod http;
mod http_auth;
mod http_signing;
mod observers;
mod postgres;
pub(crate) use cancellation::CancelRegistry;
mod mysql;
mod redis;
mod relay;
mod renewal;
pub(crate) use renewal::{RenewalRegistry, renew};
pub(crate) mod ssh;
mod tcp;
pub(crate) mod token_exchange;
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
        ("authentication".into(), json!({"type":"string","enum":["none","bearer","header","query","basic","token_exchange","request_signing"],"default":"none","title":"HTTP authentication"})),
        ("injection_name".into(), json!({"type":"string","maxLength":128,"title":"Authentication header or query name"})),
        ("healthcheck_path".into(), json!({"type":"string","maxLength":2048,"title":"Read-only healthcheck path (optional)"})),
        (
            "request_signing".into(),
            json!({
                "type": "object",
                "additionalProperties": false,
                "title": "Dynamic request signing",
                "properties": {
                    "dialect": {
                        "type": "string",
                        "enum": [
                            "aws_sigv4",
                            "s3_sigv4",
                            "volcengine_v4",
                            "volcengine_tos",
                            "tc3_hmac_sha256",
                            "hmac_sha256_header",
                            "feishu_bot_sign"
                        ],
                        "default": "s3_sigv4"
                    },
                    "region": { "type": "string", "maxLength": 128 },
                    "service": { "type": "string", "maxLength": 128 },
                    "payload_signing": {
                        "type": "string",
                        "enum": ["hashed", "unsigned_payload"],
                        "default": "hashed"
                    },
                    "virtual_hosted_bucket": { "type": "string", "maxLength": 128 },
                    "signature_header": { "type": "string", "maxLength": 128 },
                    "timestamp_header": { "type": "string", "maxLength": 128 },
                    "payload_template": {
                        "type": "string",
                        "enum": ["raw_body", "timestamp_dot_body", "timestamp_newline_body"],
                        "default": "raw_body"
                    },
                    "output_encoding": {
                        "type": "string",
                        "enum": ["hex_lower", "base64"],
                        "default": "hex_lower"
                    },
                    "signature_prefix": { "type": "string", "maxLength": 32 }
                }
            }),
        ),
        (
            "token_exchange".into(),
            json!({
                "type": "object",
                "additionalProperties": false,
                "title": "Dynamic token exchange",
                "properties": {
                    "preset": {
                        "type": "string",
                        "enum": [
                            "feishu_internal",
                            "oauth2_client_credentials",
                            "wecom_corp",
                            "dingtalk_internal",
                            "custom"
                        ],
                        "default": "feishu_internal"
                    },
                    "host": { "type": "string", "maxLength": 253 },
                    "port": { "type": "integer", "minimum": 1, "maximum": 65535, "default": 443 },
                    "path": { "type": "string", "minLength": 1, "maxLength": 2048 },
                    "method": { "type": "string", "enum": ["POST", "GET"], "default": "POST" },
                    "credential_encoding": {
                        "type": "string",
                        "enum": ["basic_auth", "form_body", "json_body", "query_params"],
                        "default": "json_body"
                    },
                    "id_field": { "type": "string", "minLength": 1, "maxLength": 128 },
                    "secret_field": { "type": "string", "minLength": 1, "maxLength": 128 },
                    "scope": { "type": "string", "maxLength": 1024 },
                    "audience": { "type": "string", "maxLength": 512 },
                    "resource": { "type": "string", "maxLength": 512 },
                    "extra_params": {
                        "type": "array",
                        "maxItems": 8,
                        "items": {
                            "type": "object",
                            "additionalProperties": false,
                            "required": ["name", "value"],
                            "properties": {
                                "name": { "type": "string", "minLength": 1, "maxLength": 128 },
                                "value": { "type": "string", "maxLength": 1024 }
                            }
                        }
                    },
                    "token_pointer": { "type": "string", "minLength": 2, "maxLength": 256 },
                    "expires_in_pointer": { "type": "string", "maxLength": 256 },
                    "default_ttl_seconds": { "type": "integer", "minimum": 30, "maximum": 86400, "default": 3600 },
                    "success_code_pointer": { "type": "string", "maxLength": 256 },
                    "success_code_value": { "type": "string", "maxLength": 64 },
                    "injection_mode": {
                        "type": "string",
                        "enum": ["bearer", "header", "query"],
                        "default": "bearer"
                    },
                    "injection_name": { "type": "string", "maxLength": 128 }
                }
            }),
        ),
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
        ("max_request_bytes".into(), json!({"type":"integer","minimum":1,"maximum":1073741824,"default":8388608,"title":"Maximum request bytes"})),
        ("max_response_bytes".into(), json!({"type":"integer","minimum":1,"maximum":1073741824,"default":33554432,"title":"Maximum response bytes"})),
    ]);
    let primary = &mut selected.credential_slots[0];
    primary.accepted_kinds = vec![
        CredentialKind::Password,
        CredentialKind::Token,
        CredentialKind::AccessKey,
    ];
    primary.required = false;
    primary.display_name = Some("HTTP authentication credential".into());
    selected.credential_slots.push(ApplicationCredentialSlot {
        alias: "tls_client".into(),
        accepted_kinds: vec![CredentialKind::Certificate],
        required: false,
        display_name: Some("TLS client certificate".into()),
        description: None,
    });
    selected.network_slots.push(ApplicationNetworkSlot {
        alias: "token_endpoint".into(),
        transport: NetworkTransport::Tcp,
        host_pointer: "/token_exchange/host".into(),
        port_pointer: "/token_exchange/port".into(),
        required: false,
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
                "max_connections": {"type": "integer", "minimum": 1, "maximum": 64, "default": 8},
                "experimental_approval": {
                    "type": "object",
                    "additionalProperties": true,
                    "title": "Experimental operation guard & approval (Beta)"
                }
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
            required: true,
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

#[cfg(feature = "experimental-approval")]
pub(crate) async fn discover_sql_catalog(
    state: &AppState,
    app: &Application,
) -> Result<(String, Vec<veilway_approval::SqlTableRule>), DomainError> {
    let target = target(app)?;
    let limits = ConnectionLimits::for_application(app);
    let database = app
        .config
        .get("experimental_approval")
        .and_then(|v| v.get("policy"))
        .and_then(|v| v.get("database"))
        .and_then(|v| v.as_str())
        .filter(|s| !s.trim().is_empty())
        .or(target.database.as_deref())
        .ok_or_else(|| DomainError::validation("Database name is required to load schema catalog"))?
        .to_owned();
    let db_clone = database.clone();
    let tables = tokio::time::timeout(limits.authentication, async move {
        let dialer = native_routing::dialer(state, app.workspace_id).await?;
        let up = tcp::Upstream {
            state,
            application: app,
            target: &target,
            dialer: &dialer,
        };
        match app.type_id.as_str() {
            mysql::TYPE => {
                let mut stream = mysql::connect_for_catalog(up).await?;
                veilway_approval::discover_mysql_catalog(&mut stream, &db_clone)
                    .await
                    .map_err(|reason| {
                        DomainError::validation(format!(
                            "Guarded MySQL catalog discovery failed ({reason})"
                        ))
                    })
            }
            postgres::TYPE => {
                let mut stream = postgres::connect_for_catalog(up).await?;
                veilway_approval::discover_postgres_catalog(&mut stream, &db_clone)
                    .await
                    .map_err(|reason| {
                        DomainError::validation(format!(
                            "Guarded PostgreSQL catalog discovery failed ({reason})"
                        ))
                    })
            }
            _ => Err(DomainError::validation(
                "Schema catalog discovery is only supported for MySQL and PostgreSQL applications",
            )),
        }
    })
    .await
    .map_err(|_| unavailable().at_connection_stage(ConnectionStage::Timeout))??;
    Ok((database, tables))
}

pub(crate) async fn check(state: &AppState, app: &Application) -> Result<(), DomainError> {
    if crate::experimental_approval::is_guarded_application(app) && !state.approval.is_enabled() {
        return Err(crate::experimental_approval::fail_closed_disabled_error());
    }
    if app.type_id == ssh::TYPE {
        return ssh::check(state, app).await;
    }
    let target = target(app)?;
    let limits = ConnectionLimits::for_application(app);
    tokio::time::timeout(limits.authentication, async {
        let dialer = native_routing::dialer(state, app.workspace_id).await?;
        if is_http(app) {
            http::check_application(state, app, &target, &dialer).await?;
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
    if crate::experimental_approval::is_guarded_application(&access.application)
        && !state.approval.is_enabled()
    {
        return Err(
            fail(crate::experimental_approval::fail_closed_disabled_error())
                .with_details(json!({"reason": "experimental_feature_disabled"})),
        );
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
        let settings =
            SshInteractiveSettings::from_application(&access.application).map_err(fail)?;
        let mut params = key.parameters();
        if settings.is_interactive() || settings.ssh_reuse {
            params["interactive_auth"] = json!(settings.interactive_auth);
            params["interactive_timeout_seconds"] = json!(settings.interactive_timeout_seconds);
            params["ssh_reuse"] = json!(settings.ssh_reuse);
        }
        ("ssh", params)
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

#[allow(clippy::too_many_arguments)]
pub(crate) async fn open(
    State(state): State<AppState>,
    Extension(budget): Extension<ConnectionBudget>,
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
    let mut watch = state
        .store
        .watch_native_revocation(id, principal.agent_id, query.share);
    let access = state
        .store
        .authorize_native_connection(&principal, id, query.share)
        .await
        .map_err(fail)?;
    watch.bind_authorized(&access);
    let revoked = watch.into_receiver();
    if !matches(&access.application) {
        return Err(fail(DomainError::capability_denied(
            "Native connection application is unavailable",
        )));
    }
    if crate::experimental_approval::is_guarded_application(&access.application)
        && !state.approval.is_enabled()
    {
        return Err(
            fail(crate::experimental_approval::fail_closed_disabled_error())
                .with_details(json!({"reason": "experimental_feature_disabled"})),
        );
    }
    let versions = state
        .store
        .application_credential_versions(&access.application)
        .await
        .map_err(fail)?;
    let target = target(&access.application).map_err(fail)?;
    let limits = ConnectionLimits::for_application(&access.application);
    let mut challenge_actor = None;
    let mut uses_auto_totp = false;
    let adapter = match access.application.type_id.as_str() {
        HTTP_TYPE => {
            Adapter::Http(client_auth::ClientVerifier::from_upgrade(&headers).map_err(fail)?)
        }
        ssh::TYPE => {
            let settings =
                SshInteractiveSettings::from_application(&access.application).map_err(fail)?;
            uses_auto_totp = settings.uses_auto_totp();
            if settings.is_interactive() {
                challenge_actor = Some(
                    crate::ssh_challenges::ChallengeActor::for_native(&state, &access, &principal)
                        .await
                        .map_err(fail)?,
                );
            }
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
    let interactive = challenge_actor.is_some() && !uses_auto_totp;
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
                    target,
                    expires_at,
                    limits,
                    permit,
                    budget,
                    credential_versions: versions,
                    cancellations,
                    renewals,
                    challenge_actor,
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
    target: Target,
    expires_at: tokio::time::Instant,
    limits: ConnectionLimits,
    permit: Permit,
    budget: ConnectionBudget,
    credential_versions: std::collections::BTreeMap<String, String>,
    cancellations: CancelRegistry,
    renewals: RenewalRegistry,
    challenge_actor: Option<crate::ssh_challenges::ChallengeActor>,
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
        target,
        expires_at,
        limits,
        permit,
        budget,
        credential_versions,
        cancellations,
        renewals,
        challenge_actor,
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
                grants: grant_updates,
            },
        )
    });
    let access = ConnectionAccess::new(&state, &grants, &app, &source, &credential_versions);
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
        let activity_ref = &activity;
        let source_ref = &source;
        let credential_versions_ref = &credential_versions;
        let access_ref = &access;
        let cancellations_ref = &cancellations;
        let budget_ref = &budget;
        let client_eof_ref = &client_eof;
        let log_policy_ref = &log_policy;
        let established_ref = &mut established;
        let permit_ref = &mut permit;
        let budget_scope_ref = &mut budget_scope;
        let protocol_session = async move {
            if let Some(reason) = access_ref.invalidated().await {
                return reason;
            }
            #[cfg(not(feature = "experimental-approval"))]
            if crate::experimental_approval::is_guarded_application(app_ref) {
                return "experimental_feature_disabled";
            }
            #[cfg(feature = "experimental-approval")]
            let guarded_session = if crate::experimental_approval::is_guarded_application(app_ref) {
                if !state_ref.approval.is_enabled() {
                    return "experimental_feature_disabled";
                }
                let (initiator, fallback_owner) = match &state_ref.admin_auth {
                    crate::admin_auth::AdminAuth::Local(_) => {
                        let init = veilway_approval::ApprovalPrincipal::local(user_id);
                        let own = veilway_approval::ApprovalPrincipal::local(owner);
                        (init, Some(own))
                    }
                    crate::admin_auth::AdminAuth::Oidc(_) => {
                        let Ok(inst) = state_ref
                            .store
                            .get_installation(principal_ref.agent_id)
                            .await
                        else {
                            return "experimental_guard_error";
                        };
                        let init = veilway_approval::ApprovalPrincipal::new(
                            inst.installation.approved_by.issuer,
                            inst.installation.approved_by.subject,
                        );
                        (init, None)
                    }
                };
                let scope_kind = match source_ref {
                    ConnectionSource::Personal { .. } => {
                        veilway_approval::ConnectionScopeKind::Personal
                    }
                    ConnectionSource::Shared {
                        workspace_id: shared_ws,
                        ..
                    } => veilway_approval::ConnectionScopeKind::Shared {
                        shared_workspace_id: *shared_ws,
                    },
                };
                let epoch = state_ref.approval.template_epoch();
                let Ok(groups) = state_ref
                    .store
                    .application_guard_chain(app_ref.workspace_id, app_ref.id)
                    .await
                else {
                    return "experimental_guard_error";
                };
                match state_ref
                    .approval
                    .prepare_guarded_session_with_groups(
                        app_ref,
                        session,
                        workspace_id,
                        fallback_owner,
                        initiator,
                        principal_ref.agent_id.to_string(),
                        scope_kind,
                        access_ref.live_rechecker(),
                        &groups,
                    )
                    .await
                {
                    Ok(prepared) => {
                        if !access_ref.watch_guard(&groups, epoch, &prepared.0, prepared.1.family())
                        {
                            return "experimental_guard_error";
                        }
                        // Close the read/compile race before opening any upstream connection.
                        if let Some(reason) = access_ref.invalidated().await {
                            return reason;
                        }
                        Some(prepared)
                    }
                    Err(reason) => return reason,
                }
            } else {
                None
            };
            let mut client = client;
            let adapter = match adapter {
                Adapter::Ssh(admission) => {
                    let owner_initiated = Some(user_id) == app_ref.owner_user_id;
                    let login = match challenge_actor
                        .map(|actor| {
                            state_ref.ssh_challenges.register_native(
                                session,
                                actor,
                                app_ref,
                                owner_initiated,
                                principal_ref,
                                audit_context,
                            )
                        })
                        .transpose()
                    {
                        Ok(login) => login,
                        Err(_) => return "ssh_interaction_limit",
                    };
                    if login.is_some() {
                        activity_ref.set_authenticating(true);
                    }
                    let responder = login.as_ref().map(|l| l.responder(state_ref, access_ref));
                    #[cfg(feature = "experimental-approval")]
                    if let Some((guarded_ctx, guard_policy)) = guarded_session {
                        let veilway_approval::GuardPolicy::SshRestricted(ssh_policy) = guard_policy
                        else {
                            if let Some(cleanup_tx) = ssh_cleanup {
                                let _ = cleanup_tx.send(());
                            }
                            activity_ref.set_authenticating(false);
                            return "experimental_guard_error";
                        };
                        let max_output_bytes =
                            app_ref.config["max_output_bytes"].as_u64().unwrap_or(65536);
                        let exec_timeout = limits.idle.unwrap_or(Duration::from_secs(60));
                        let mut serving = Box::pin(veilway_approval::ApprovalRuntime::serve_ssh(
                            client,
                            admission.host_key.server_config(),
                            admission.identity,
                            || async {
                                if let Some(reason) = access_ref.invalidated().await {
                                    return Err(reason);
                                }
                                let conn = ssh::connect_guarded(
                                    state_ref,
                                    app_ref,
                                    responder
                                        .as_ref()
                                        .map(|r| r as &dyn veilway_connect::SshChallengeResponder),
                                    deadline,
                                )
                                .await?;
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
                                if let Some(login) = &login {
                                    login.success(state_ref);
                                }
                                activity_ref.set_authenticating(false);
                                *established_ref = true;
                                Ok(conn)
                            },
                            ssh_policy,
                            guarded_ctx,
                            max_output_bytes,
                            exec_timeout,
                            deadline,
                        ));
                        let outcome = match &login {
                            None => serving.await,
                            Some(login) => {
                                let reason = tokio::select! {
                                    biased;
                                    _ = login.cancelled(state_ref) => "ssh_interaction_cancelled",
                                    reason = &mut serving => reason,
                                };
                                if reason.starts_with("ssh_interaction_") {
                                    login.record_totp_rejection(state_ref);
                                }
                                reason
                            }
                        };
                        if let Some(cleanup_tx) = ssh_cleanup {
                            let _ = cleanup_tx.send(());
                        }
                        activity_ref.set_authenticating(false);
                        return outcome;
                    }
                    let mut serving = Box::pin(ssh::serve(
                        client,
                        app_ref,
                        state_ref,
                        admission,
                        workspace_id,
                        session,
                        log_policy_ref.clone(),
                        activity_emitter.clone(),
                        ssh_totals_for_session,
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
                            if let Some(login) = &login {
                                login.success(state_ref);
                            }
                            activity_ref.set_authenticating(false);
                            *established_ref = true;
                            Ok(())
                        },
                    ));
                    let outcome = match &login {
                        None => serving.await,
                        Some(login) => {
                            let reason = tokio::select! {
                                biased;
                                _ = login.cancelled(state_ref) => "ssh_interaction_cancelled",
                                reason = &mut serving => reason,
                            };
                            if reason.starts_with("ssh_interaction_") {
                                login.record_totp_rejection(state_ref);
                            }
                            reason
                        }
                    };
                    activity_ref.set_authenticating(false);
                    return outcome;
                }
                adapter => adapter,
            };
            let (mut adapter, verifier) = match adapter {
                Adapter::Tcp(adapter, verifier) => (adapter, verifier),
                Adapter::Ssh(_) => unreachable!("SSH is handled above"),
                Adapter::Http(verifier) => {
                    #[cfg(feature = "experimental-approval")]
                    if let Some((guarded_ctx, guard_policy)) = guarded_session {
                        let veilway_approval::GuardPolicy::HttpRoutes(http_policy) = guard_policy
                        else {
                            return "experimental_guard_error";
                        };
                        if record_established(state_ref, session, deadline)
                            .await
                            .is_err()
                        {
                            return "audit_write_failed";
                        }
                        *established_ref = true;
                        return veilway_approval::ApprovalRuntime::run_isolated(
                            http::serve_guarded(
                                &mut client,
                                state_ref,
                                app_ref,
                                target_ref,
                                verifier,
                                access_ref,
                                limits.authentication,
                                limits.lifetime,
                                session,
                                activity_emitter,
                                guarded_ctx,
                                http_policy,
                            ),
                        )
                        .await;
                    }
                    let http_emitter = activity_emitter.clone();
                    let service = hyper::service::service_fn(
                        |request: hyper::Request<hyper::body::Incoming>| {
                            let http_emitter = http_emitter.clone();
                            let verifier = verifier.clone();
                            async move {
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
                                    let _ = request_audit.finish().await;
                                    return Ok::<_, std::convert::Infallible>(
                                        axum::response::IntoResponse::into_response(
                                            axum::http::StatusCode::SERVICE_UNAVAILABLE,
                                        ),
                                    );
                                }
                                let Some(client_auth) =
                                    verifier.authenticate_http(request.headers())
                                else {
                                    request_audit.rejected(ErrorCode::AuthRequired);
                                    if request_audit.finish().await.is_err() {
                                        return Ok::<_, std::convert::Infallible>(
                                            axum::response::IntoResponse::into_response(
                                                axum::http::StatusCode::SERVICE_UNAVAILABLE,
                                            ),
                                        );
                                    }
                                    return Ok::<_, std::convert::Infallible>(
                                        axum::response::IntoResponse::into_response((
                                            axum::http::StatusCode::UNAUTHORIZED,
                                            [(axum::http::header::WWW_AUTHENTICATE, "Bearer")],
                                        )),
                                    );
                                };
                                let mut request_audit = Some(request_audit);
                                let response = match http::dispatch_request(
                                    state_ref,
                                    app_ref,
                                    target_ref,
                                    access_ref,
                                    client_auth,
                                    request,
                                    limits.authentication,
                                    limits
                                        .lifetime
                                        .expect("HTTP has a default session lifetime"),
                                    &mut request_audit,
                                )
                                .await
                                {
                                    Ok(response) => response,
                                    Err(http::DispatchFailure::PayloadTooLarge) => {
                                        if let Some(audit) = &mut request_audit {
                                            audit.set_outcome("request_limit");
                                            audit.metadata.status = Some(
                                                axum::http::StatusCode::PAYLOAD_TOO_LARGE.as_u16(),
                                            );
                                        }
                                        let failure = ApiError::new(
                                            DomainError::validation(
                                                "HTTP request body exceeds maximum buffered size",
                                            ),
                                            request_id.to_string(),
                                        );
                                        axum::response::IntoResponse::into_response((
                                            axum::http::StatusCode::PAYLOAD_TOO_LARGE,
                                            axum::Json(serde_json::json!({
                                                "error": {
                                                    "code": "PAYLOAD_TOO_LARGE",
                                                    "message": failure.domain.message,
                                                    "request_id": request_id.to_string(),
                                                    "details": { "connection_id": session }
                                                }
                                            })),
                                        ))
                                    }
                                    Err(http::DispatchFailure::Domain(error)) => {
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
                                if let Some(mut audit) = request_audit.take()
                                    && audit.finish().await.is_err()
                                {
                                    return Ok::<_, std::convert::Infallible>(
                                        axum::response::IntoResponse::into_response(
                                            axum::http::StatusCode::SERVICE_UNAVAILABLE,
                                        ),
                                    );
                                }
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
                    let http_conn = hyper::server::conn::http1::Builder::new()
                        .max_buf_size(32 * 1024)
                        .timer(hyper_util::rt::TokioTimer::new())
                        .header_read_timeout(limits.authentication)
                        .serve_connection(hyper_util::rt::TokioIo::new(&mut client), service);
                    return tokio::select! {
                        biased;
                        () = activity_emitter.wait_failed() => "audit_write_failed",
                        res = http_conn => match res {
                            Ok(_) if activity_emitter.has_failed() => "audit_write_failed",
                            Ok(_) => "closed",
                            Err(_) if activity_emitter.has_failed() => "audit_write_failed",
                            Err(_) => "http_transport_error",
                        },
                    };
                }
            };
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
                    #[cfg(feature = "experimental-approval")]
                    if let Some((guarded_ctx, guard_policy)) = guarded_session {
                        let outcome = match guard_policy {
                            veilway_approval::GuardPolicy::MysqlQueryOnly(p)
                                if adapter.name() == "mysql" =>
                            {
                                veilway_approval::ApprovalRuntime::serve_mysql(
                                    client,
                                    upstream,
                                    p,
                                    guarded_ctx,
                                )
                                .await
                            }
                            veilway_approval::GuardPolicy::PostgresQueryOnly(p)
                                if adapter.name() == "postgres" =>
                            {
                                veilway_approval::ApprovalRuntime::serve_postgres(
                                    client,
                                    upstream,
                                    p,
                                    guarded_ctx,
                                )
                                .await
                            }
                            veilway_approval::GuardPolicy::RedisQueryOnly(p)
                                if adapter.name() == "redis" =>
                            {
                                veilway_approval::ApprovalRuntime::serve_redis(
                                    client,
                                    upstream,
                                    adapter.redis_forwarded_hello(),
                                    p,
                                    guarded_ctx,
                                )
                                .await
                            }
                            _ => "experimental_guard_error",
                        };
                        return outcome;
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
                | "credentials_unavailable"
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
