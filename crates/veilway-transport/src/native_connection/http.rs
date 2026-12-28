mod restricted;
mod upload;
pub(super) use restricted::handle;
use upload::RecordedUpload;

use std::{
    io,
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
    },
    time::Duration,
};

use axum::{
    body::{Body, Bytes},
    http::{
        HeaderMap, HeaderName, HeaderValue, Method, Request, Response, StatusCode, Uri, header,
    },
};
use base64::{Engine, engine::general_purpose::STANDARD};
use futures_util::{TryStreamExt, stream};
use http_body_util::{BodyDataStream, BodyExt, Limited};
use hyper::body::{Body as _, Incoming};
use hyper_util::rt::TokioIo;
use rustls::{
    ClientConfig, RootCertStore,
    pki_types::{CertificateDer, PrivateKeyDer, ServerName, pem::PemObject},
};
use veilway_connect::{ConnectionDialer, ConnectionStream};
use veilway_domain::{
    Application, CredentialData, DomainError, ErrorCode, NetworkEndpoint, SessionActivityPayload,
};
use veilway_persistence::session_recording::ActivityEmitter;
use zeroize::Zeroizing;

use super::upstream::Target;

struct AbortOnDrop(tokio::task::JoinHandle<()>);

impl Drop for AbortOnDrop {
    fn drop(&mut self) {
        self.0.abort();
    }
}

pub(super) struct RequestAuditMetadata {
    pub route_id: String,
    pub authentication: String,
    pub status: Option<u16>,
    pub outcome: String,
}

pub(super) struct RequestAudit {
    emitter: Option<ActivityEmitter>,
    method: String,
    path: String,
    pub metadata: RequestAuditMetadata,
    started: tokio::time::Instant,
    uploaded: Arc<AtomicU64>,
    downloaded: u64,
}

/// Strip query parameter values so audit logs record route + query keys only
/// without ever leaking query tokens or secrets.
pub(super) fn redact_request_path(uri: &Uri) -> String {
    request_path(uri, false)
}

fn request_path(uri: &Uri, restricted: bool) -> String {
    let path = uri.path();
    // Rejected requests may include an encoded query, userinfo or arbitrary
    // credentials where a literal route was expected.
    if restricted
        && !path
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"/._-".contains(&b))
    {
        return "[REDACTED]".into();
    }
    let Some(query) = uri.query() else {
        return path.to_owned();
    };
    if query.is_empty() {
        return path.to_owned();
    }
    let mut keys = Vec::new();
    for part in query.split('&') {
        let key = part.split('=').next().unwrap_or_default();
        if restricted
            && (!part.contains('=')
                || key.len() > 64
                || !key
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-')))
        {
            continue;
        }
        if !key.is_empty() {
            keys.push(key);
            if keys.len() == 32 {
                break;
            }
        }
    }
    if keys.is_empty() {
        path.to_owned()
    } else {
        format!("{path}?{}", keys.join("&"))
    }
}

fn authentication_kind(config: &serde_json::Value) -> &str {
    config["authentication"]
        .as_str()
        .filter(|mode| matches!(*mode, "header" | "bearer" | "query" | "basic"))
        .unwrap_or("none")
}

impl RequestAudit {
    pub(super) fn start(
        emitter: ActivityEmitter,
        app: &Application,
        method: &Method,
        uri: &Uri,
    ) -> Self {
        Self {
            emitter: Some(emitter.with_content()),
            method: method.as_str().to_owned(),
            path: redact_request_path(uri),
            metadata: RequestAuditMetadata {
                route_id: "configured_path".into(),
                authentication: authentication_kind(&app.config).into(),
                status: None,
                outcome: "request_interrupted".into(),
            },
            started: tokio::time::Instant::now(),
            uploaded: Arc::new(AtomicU64::new(0)),
            downloaded: 0,
        }
    }

    pub(super) fn set_outcome(&mut self, outcome: &'static str) {
        self.metadata.outcome = outcome.into();
    }

    pub(super) fn rejected(&mut self, code: ErrorCode) {
        if self.metadata.outcome != "request_interrupted" {
            return;
        }
        self.metadata.outcome = match code {
            ErrorCode::CapabilityDenied => "policy_blocked",
            ErrorCode::RateLimited => "rate_limited",
            ErrorCode::AuthRequired => "client_auth_failed",
            ErrorCode::ValidationFailed => "request_invalid",
            ErrorCode::UpstreamUnavailable => "upstream_failed",
            _ => "request_failed",
        }
        .into();
    }
}

impl Drop for RequestAudit {
    fn drop(&mut self) {
        let Some(emitter) = self.emitter.take() else {
            return;
        };
        emitter.emit_sync(SessionActivityPayload::HttpRequest {
            method: std::mem::take(&mut self.method),
            path: std::mem::take(&mut self.path),
            route_id: std::mem::take(&mut self.metadata.route_id),
            authentication: std::mem::take(&mut self.metadata.authentication),
            status: self.metadata.status,
            outcome: std::mem::take(&mut self.metadata.outcome),
            bytes_in: self.uploaded.load(Ordering::Relaxed),
            bytes_out: self.downloaded,
            latency_ms: self.started.elapsed().as_millis() as u64,
        });
    }
}

fn invalid(msg: &'static str) -> DomainError {
    DomainError::validation(msg)
}

fn upstream_failure() -> DomainError {
    DomainError::new(
        veilway_domain::ErrorCode::UpstreamUnavailable,
        "HTTP upstream connection failed",
    )
}

pub(super) async fn connect(
    app: &Application,
    target: &Target,
    dialer: &ConnectionDialer,
    identity: Option<CredentialData>,
) -> Result<Box<dyn ConnectionStream>, DomainError> {
    let stream = dialer.connect(&target.endpoint, &target.route).await?;
    if app.config["scheme"].as_str() == Some("http") {
        if identity.is_some() || target.ca_pem.is_some() {
            return Err(invalid("TLS material requires an HTTPS upstream"));
        }
        return Ok(Box::new(stream));
    }
    secure_stream(stream, &target.endpoint, target.ca_pem.as_deref(), identity).await
}

/// The JumpServer catalog uses the same routed dialer and TLS trust policy
/// as HTTPS tunnels, without exposing a plaintext or client-identity option.
pub(crate) async fn connect_https(
    dialer: &ConnectionDialer,
    endpoint: &NetworkEndpoint,
    route: &veilway_domain::ConnectionRoute,
    ca_pem: Option<&str>,
) -> Result<Box<dyn ConnectionStream>, DomainError> {
    let stream = dialer.connect(endpoint, route).await?;
    secure_stream(stream, endpoint, ca_pem, None).await
}

async fn secure_stream(
    stream: impl ConnectionStream + 'static,
    endpoint: &NetworkEndpoint,
    ca_pem: Option<&str>,
    identity: Option<CredentialData>,
) -> Result<Box<dyn ConnectionStream>, DomainError> {
    let mut roots = RootCertStore::from_iter(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    if let Some(pem) = ca_pem {
        let mut count = 0;
        for certificate in CertificateDer::pem_slice_iter(pem.as_bytes()) {
            roots
                .add(certificate.map_err(|_| invalid("Invalid upstream CA"))?)
                .map_err(|_| invalid("Invalid upstream CA"))?;
            count += 1;
        }
        if count == 0 {
            return Err(invalid("Invalid upstream CA"));
        }
    }
    let config =
        ClientConfig::builder_with_provider(Arc::new(rustls::crypto::ring::default_provider()))
            .with_safe_default_protocol_versions()
            .map_err(|_| upstream_failure())?
            .with_root_certificates(roots);
    let config = if let Some(identity) = identity {
        let CredentialData::Certificate {
            client_cert,
            private_key,
            ..
        } = identity
        else {
            return Err(invalid("Upstream client identity must be a certificate"));
        };
        let private_key = Zeroizing::new(private_key);
        let chain = CertificateDer::pem_slice_iter(client_cert.as_bytes())
            .collect::<Result<Vec<_>, _>>()
            .map_err(|_| invalid("Invalid upstream client certificate"))?;
        let key = PrivateKeyDer::from_pem_slice(private_key.as_bytes())
            .map_err(|_| invalid("Invalid upstream client key"))?;
        config
            .with_client_auth_cert(chain, key)
            .map_err(|_| invalid("Invalid upstream client identity"))?
    } else {
        config.with_no_client_auth()
    };
    let name =
        ServerName::try_from(endpoint.host.clone()).map_err(|_| invalid("Invalid HTTPS host"))?;
    let stream = tokio_rustls::TlsConnector::from(Arc::new(config))
        .connect(name, stream)
        .await
        .map_err(|_| upstream_failure())?;
    Ok(Box::new(stream))
}

pub(super) enum AllowedMethods {
    Any,
    Allowlist(Vec<Method>),
}

impl AllowedMethods {
    pub(super) fn parse(raw: Option<&str>) -> Result<Self, DomainError> {
        let Some(raw) = raw.map(str::trim).filter(|value| !value.is_empty()) else {
            return Ok(Self::Any);
        };
        let mut wildcard = false;
        let mut methods = Vec::new();
        for entry in raw
            .split(',')
            .map(str::trim)
            .filter(|entry| !entry.is_empty())
        {
            if entry == "*" {
                wildcard = true;
                continue;
            }
            let parsed = Method::from_bytes(entry.to_ascii_uppercase().as_bytes())
                .map_err(|_| invalid("Invalid allowed HTTP method"))?;
            if matches!(parsed, Method::CONNECT | Method::TRACE) {
                return Err(DomainError::capability_denied(
                    "HTTP method is not permitted by this application",
                ));
            }
            methods.push(parsed);
        }
        if wildcard || methods.is_empty() {
            Ok(Self::Any)
        } else {
            Ok(Self::Allowlist(methods))
        }
    }

    pub(super) fn permits(&self, method: &Method) -> bool {
        if matches!(*method, Method::CONNECT | Method::TRACE) {
            return false;
        }
        match self {
            Self::Any => true,
            Self::Allowlist(methods) => methods
                .iter()
                .any(|allowed| allowed.as_str().eq_ignore_ascii_case(method.as_str())),
        }
    }

    pub(super) fn probe_method(&self) -> Method {
        match self {
            Self::Any => Method::GET,
            Self::Allowlist(methods) => methods.first().cloned().unwrap_or(Method::GET),
        }
    }
}

fn hop_by_hop_headers(headers: &HeaderMap) -> Vec<String> {
    headers
        .get_all(header::CONNECTION)
        .iter()
        .filter_map(|value| value.to_str().ok())
        .flat_map(|value| value.split(','))
        .map(|name| name.trim().to_ascii_lowercase())
        .filter(|name| !name.is_empty())
        .collect()
}

fn request_header_allowed(config: Option<&str>, name: &str) -> bool {
    let Some(raw) = config.map(str::trim).filter(|value| !value.is_empty()) else {
        return true;
    };
    let mut saw_entry = false;
    for entry in raw
        .split(',')
        .map(str::trim)
        .filter(|entry| !entry.is_empty())
    {
        saw_entry = true;
        if entry == "*" || entry.eq_ignore_ascii_case(name) {
            return true;
        }
    }
    !saw_entry
}

pub(super) struct RequestPlan {
    uri: Uri,
    headers: HeaderMap,
    secrets: Vec<Zeroizing<Vec<u8>>>,
}

impl RequestPlan {
    pub(super) fn build(
        app: &Application,
        target: &NetworkEndpoint,
        method: &Method,
        requested: &Uri,
        received: &HeaderMap,
        credential: Option<CredentialData>,
    ) -> Result<Self, DomainError> {
        Self::build_with_audit(app, target, method, requested, received, credential, |_| {})
    }

    pub(super) fn build_with_audit(
        app: &Application,
        target: &NetworkEndpoint,
        method: &Method,
        requested: &Uri,
        received: &HeaderMap,
        credential: Option<CredentialData>,
        mut on_policy_block: impl FnMut(&'static str),
    ) -> Result<Self, DomainError> {
        let allowed_methods = AllowedMethods::parse(app.config["allowed_methods"].as_str())?;
        if !allowed_methods.permits(method) {
            on_policy_block("method_blocked");
            return Err(DomainError::capability_denied(
                "HTTP method is not permitted by this application",
            ));
        }
        let prefix = app.config["allowed_path_prefix"]
            .as_str()
            .unwrap_or("/")
            .trim_end_matches('/');
        let path = requested.path();
        if requested.authority().is_some()
            || requested.scheme().is_some()
            || !path.starts_with('/')
            || path.starts_with("//")
            || path.contains('\\')
            || path.split('/').any(|segment| matches!(segment, "." | ".."))
            || path.as_bytes().windows(3).any(|part| {
                part[0] == b'%'
                    && (part[1..].eq_ignore_ascii_case(b"2e")
                        || part[1..].eq_ignore_ascii_case(b"2f")
                        || part[1..].eq_ignore_ascii_case(b"5c")
                        || part[1..].eq_ignore_ascii_case(b"25")
                        || part[1..] == *b"00")
            })
            || !(path == prefix
                || path
                    .strip_prefix(prefix)
                    .is_some_and(|suffix| suffix.starts_with('/')))
        {
            on_policy_block("path_blocked");
            return Err(DomainError::capability_denied(
                "HTTP path is not permitted by this application",
            ));
        }

        let allowed = app.config["allowed_headers"].as_str();
        let hop_headers = hop_by_hop_headers(received);
        let sensitive = |name: &str| {
            matches!(
                name,
                "authorization"
                    | "proxy-authorization"
                    | super::client_auth::VERIFIER_HEADER
                    | "cookie"
                    | "dpop"
                    | "host"
                    | "connection"
                    | "keep-alive"
                    | "transfer-encoding"
                    | "te"
                    | "trailer"
                    | "upgrade"
                    | "proxy-connection"
                    | "accept-encoding"
                    | "content-length"
            ) || name.starts_with("x-forwarded-")
                || name == "forwarded"
        };
        let mut headers = HeaderMap::new();
        for (name, value) in received {
            if !sensitive(name.as_str())
                && !hop_headers.iter().any(|hop| hop == name.as_str())
                && request_header_allowed(allowed, name.as_str())
            {
                headers.append(name.clone(), value.clone());
            }
        }
        headers.insert(
            header::HOST,
            HeaderValue::from_str(&target.authority()).map_err(|_| invalid("Invalid HTTP host"))?,
        );
        headers.insert(
            header::ACCEPT_ENCODING,
            HeaderValue::from_static("identity"),
        );
        let mut path_and_query = Zeroizing::new(
            requested
                .path_and_query()
                .map(|value| value.as_str())
                .unwrap_or("/")
                .to_owned(),
        );
        let mut secrets = Vec::new();
        let mode = app.config["authentication"].as_str().unwrap_or("none");
        let injection_name = || {
            app.config["injection_name"]
                .as_str()
                .filter(|value| !value.is_empty())
                .ok_or_else(|| invalid("HTTP authentication requires a configured name"))
        };
        if mode != "none" {
            if app.config["scheme"].as_str() == Some("http") {
                return Err(invalid("HTTP credentials require an HTTPS upstream"));
            }
            match (mode, credential) {
                (
                    "basic",
                    Some(CredentialData::Password {
                        username: Some(username),
                        password,
                    }),
                ) => {
                    let password = Zeroizing::new(password);
                    if username.is_empty()
                        || username.contains(':')
                        || username.chars().any(char::is_control)
                        || password.is_empty()
                        || password.len() > 4096
                    {
                        return Err(invalid("Invalid Basic Auth credentials"));
                    }
                    let pair = Zeroizing::new(format!("{username}:{}", password.as_str()));
                    let encoded = Zeroizing::new(STANDARD.encode(pair.as_bytes()));
                    secrets.extend([
                        Zeroizing::new(password.as_bytes().to_vec()),
                        Zeroizing::new(encoded.as_bytes().to_vec()),
                    ]);
                    headers.insert(
                        header::AUTHORIZATION,
                        HeaderValue::from_str(&format!("Basic {}", encoded.as_str()))
                            .map_err(|_| invalid("Invalid Basic Auth credentials"))?,
                    );
                }
                ("bearer" | "header" | "query", Some(CredentialData::Token { secret })) => {
                    let secret = Zeroizing::new(secret);
                    if secret.is_empty() || secret.len() > 4096 {
                        return Err(invalid("Invalid HTTP token length"));
                    }
                    secrets.push(Zeroizing::new(secret.as_bytes().to_vec()));
                    match mode {
                        "bearer" => {
                            let value = Zeroizing::new(format!("Bearer {}", secret.as_str()));
                            headers.insert(
                                header::AUTHORIZATION,
                                HeaderValue::from_str(&value)
                                    .map_err(|_| invalid("Invalid bearer token"))?,
                            );
                        }
                        "header" => {
                            let name = HeaderName::from_bytes(injection_name()?.as_bytes())
                                .map_err(|_| invalid("Invalid credential header"))?;
                            if sensitive(name.as_str()) {
                                return Err(invalid("Header is reserved for HTTP transport"));
                            }
                            headers.insert(
                                name,
                                HeaderValue::from_str(&secret)
                                    .map_err(|_| invalid("Invalid header token"))?,
                            );
                        }
                        _ => {
                            let name = injection_name()?;
                            if url::form_urlencoded::parse(
                                requested.query().unwrap_or("").as_bytes(),
                            )
                            .any(|(key, _)| key == name)
                            {
                                return Err(invalid(
                                    "Request already contains the configured authentication field",
                                ));
                            }
                            let pair = Zeroizing::new(
                                url::form_urlencoded::Serializer::new(String::new())
                                    .append_pair(name, &secret)
                                    .finish(),
                            );
                            let encoded = pair
                                .split_once('=')
                                .map(|(_, value)| value)
                                .unwrap_or_default();
                            secrets.push(Zeroizing::new(encoded.as_bytes().to_vec()));
                            path_and_query.push(if requested.query().is_some() {
                                '&'
                            } else {
                                '?'
                            });
                            path_and_query.push_str(&pair);
                        }
                    }
                }
                _ => {
                    return Err(invalid(
                        "HTTP authentication credential is unavailable or incompatible",
                    ));
                }
            }
        }
        let uri = path_and_query
            .parse()
            .map_err(|_| invalid("Invalid HTTP request path"))?;
        Ok(Self {
            uri,
            headers,
            secrets,
        })
    }
}

pub(super) async fn check(
    plan: RequestPlan,
    stream: Box<dyn ConnectionStream>,
) -> Result<(), DomainError> {
    let (mut sender, connection) = hyper::client::conn::http1::handshake(TokioIo::new(stream))
        .await
        .map_err(|_| upstream_failure())?;
    let driver = tokio::spawn(async move {
        let _ = connection.await;
    });
    let _driver = AbortOnDrop(driver);
    let mut request = Request::new(Body::empty());
    *request.method_mut() = Method::HEAD;
    *request.uri_mut() = plan.uri;
    *request.headers_mut() = plan.headers;
    let response = sender
        .send_request(request)
        .await
        .map_err(|_| upstream_failure())?;
    if matches!(
        response.status(),
        StatusCode::UNAUTHORIZED | StatusCode::FORBIDDEN
    ) {
        return Err(upstream_failure());
    }
    Ok(())
}

struct ResponseStream {
    data: BodyDataStream<Incoming>,
    pending: Zeroizing<Vec<u8>>,
    secrets: Vec<Zeroizing<Vec<u8>>>,
    retained: usize,
    remaining: usize,
    deadline: tokio::time::Instant,
    _connection: AbortOnDrop,
    audit: RequestAudit,
    finished: bool,
}

impl ResponseStream {
    fn fail(mut self, outcome: &'static str) -> io::Error {
        self.audit.metadata.outcome = outcome.into();
        drop(self);
        io::Error::other("HTTP response stopped before completion")
    }

    // Capture only bytes cleared by the rolling credential-echo filter, including
    // the final tail. This applies to non-2xx responses as well.
    async fn release(mut self, bytes: Bytes) -> Result<Option<(Bytes, Self)>, io::Error> {
        if let Some(emitter) = &self.audit.emitter
            && emitter
                .record_content("http_response", &bytes)
                .await
                .is_err()
        {
            return Err(self.fail("audit_write_failed"));
        }
        self.audit.downloaded += bytes.len() as u64;
        Ok(Some((bytes, self)))
    }
}

fn contains_secret(data: &[u8], secrets: &[Zeroizing<Vec<u8>>]) -> bool {
    secrets
        .iter()
        .any(|needle| !needle.is_empty() && memchr::memmem::find(data, needle).is_some())
}

fn is_blocked_response_header(name: &str) -> bool {
    matches!(
        name,
        "connection"
            | "keep-alive"
            | "proxy-authenticate"
            | "proxy-authorization"
            | "proxy-connection"
            | "te"
            | "trailer"
            | "transfer-encoding"
            | "upgrade"
            | "content-length"
            | "content-encoding"
            | "set-cookie"
            | "authorization"
            | "dpop"
            | super::client_auth::VERIFIER_HEADER
    )
}

fn filter_response_headers(
    received: &HeaderMap,
    secrets: &[Zeroizing<Vec<u8>>],
) -> Result<HeaderMap, DomainError> {
    let hop_headers = hop_by_hop_headers(received);
    let mut allowed = HeaderMap::new();
    for (name, value) in received {
        if is_blocked_response_header(name.as_str())
            || hop_headers.iter().any(|hop| hop == name.as_str())
        {
            continue;
        }
        if contains_secret(value.as_bytes(), secrets) {
            return Err(upstream_failure());
        }
        allowed.append(name.clone(), value.clone());
    }
    Ok(allowed)
}

pub(super) async fn forward(
    request: Request<Incoming>,
    plan: RequestPlan,
    stream: Box<dyn ConnectionStream>,
    max_request: usize,
    max_response: usize,
    duration: Duration,
    audit: &mut Option<RequestAudit>,
) -> Result<Response<Body>, DomainError> {
    let deadline = tokio::time::Instant::now() + duration;
    let RequestPlan {
        uri,
        headers,
        secrets,
    } = plan;
    let (mut parts, body) = request.into_parts();
    parts.uri = uri;
    parts.headers = headers;
    let (mut sender, connection) = tokio::time::timeout_at(
        deadline,
        hyper::client::conn::http1::handshake(TokioIo::new(stream)),
    )
    .await
    .map_err(|_| upstream_failure())?
    .map_err(|_| upstream_failure())?;
    let connection = AbortOnDrop(tokio::spawn(async move {
        let _ = connection.await;
    }));
    let metadata = audit.as_mut().ok_or_else(DomainError::internal)?;
    let uploaded = metadata.uploaded.clone();
    let emitter = metadata.emitter.clone().ok_or_else(DomainError::internal)?;
    let body = RecordedUpload::new(
        body,
        emitter.is_enabled(),
        Box::new(move |bytes| {
            let emitter = emitter.clone();
            Box::pin(async move { emitter.record_content("http_request", &bytes).await })
        }),
    )
    .await
    .map_err(|_| DomainError::internal())?;
    let body = Limited::new(body, max_request).map_frame(move |frame| {
        if let Some(bytes) = frame.data_ref() {
            uploaded.fetch_add(bytes.len() as u64, Ordering::Relaxed);
        }
        frame
    });
    let request = Request::from_parts(parts, body);
    let response = match tokio::time::timeout_at(deadline, sender.send_request(request)).await {
        Ok(Ok(response)) => response,
        _ => return Err(upstream_failure()),
    };
    let (mut parts, body) = response.into_parts();
    metadata.metadata.status = Some(parts.status.as_u16());
    let identity_encoding = parts
        .headers
        .get_all(header::CONTENT_ENCODING)
        .iter()
        .all(|value| value.as_bytes().eq_ignore_ascii_case(b"identity"));
    let known_length_exceeds_budget = parts
        .headers
        .get(header::CONTENT_LENGTH)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.parse::<usize>().ok())
        .is_some_and(|size| size > max_response);
    if !identity_encoding || known_length_exceeds_budget {
        return Err(upstream_failure());
    }
    if parts.status == StatusCode::SWITCHING_PROTOCOLS {
        return Err(upstream_failure());
    }
    parts.headers = match filter_response_headers(&parts.headers, &secrets) {
        Ok(headers) => headers,
        Err(error) => {
            metadata.metadata.outcome = "credential_echo_blocked".into();
            return Err(error);
        }
    };
    if body.is_end_stream() {
        if let Some(emitter) = &metadata.emitter {
            emitter
                .record_content("http_response", &[])
                .await
                .map_err(|_| DomainError::internal())?;
        }
        metadata.metadata.outcome = "completed".into();
        return Ok(Response::from_parts(parts, Body::empty()));
    }
    let retained = secrets
        .iter()
        .map(|secret| secret.len().saturating_sub(1))
        .max()
        .unwrap_or(0);
    let state = ResponseStream {
        data: body.into_data_stream(),
        pending: Zeroizing::new(Vec::new()),
        secrets,
        retained,
        remaining: max_response,
        deadline,
        _connection: connection,
        audit: audit.take().ok_or_else(DomainError::internal)?,
        finished: false,
    };
    let stream = stream::try_unfold(state, |mut state| async move {
        if state.finished {
            return Ok(None);
        }
        loop {
            let frame = match tokio::time::timeout_at(state.deadline, state.data.try_next()).await {
                Ok(Ok(frame)) => frame,
                Ok(Err(_)) => return Err(state.fail("response_incomplete")),
                Err(_) => return Err(state.fail("response_timeout")),
            };
            if let Some(bytes) = frame {
                let Some(remaining) = state.remaining.checked_sub(bytes.len()) else {
                    return Err(state.fail("response_limit"));
                };
                state.remaining = remaining;
                state.pending.extend_from_slice(&bytes);
                if contains_secret(&state.pending, &state.secrets) {
                    return Err(state.fail("credential_echo_blocked"));
                }
                let count = state.pending.len().saturating_sub(state.retained);
                if count > 0 {
                    let remainder = state.pending.split_off(count);
                    let result = Bytes::from(std::mem::replace(&mut *state.pending, remainder));
                    return state.release(result).await;
                }
            } else {
                state.finished = true;
                state.audit.metadata.outcome = "completed".into();
                if state.pending.is_empty() {
                    if state.audit.downloaded == 0
                        && let Some(emitter) = &state.audit.emitter
                        && emitter.record_content("http_response", &[]).await.is_err()
                    {
                        return Err(state.fail("audit_write_failed"));
                    }
                    return Ok(None);
                }
                let result = Bytes::from(std::mem::take(&mut *state.pending));
                return state.release(result).await;
            }
        }
    });
    Ok(Response::from_parts(parts, Body::from_stream(stream)))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_http_app(config: serde_json::Value) -> Application {
        let now = time::OffsetDateTime::now_utc();
        Application {
            id: veilway_domain::ConnectorId::new(),
            workspace_id: veilway_domain::WorkspaceId::new(),
            name: "HTTP fixture".into(),
            type_id: super::super::HTTP_TYPE.into(),
            config_schema_version: 1,
            config,
            credential_bindings: Default::default(),
            network_bindings: Default::default(),
            operations: vec![],
            policy: Default::default(),
            config_version: 1,
            connection_state: Default::default(),
            legacy_kind: None,
            owner_user_id: None,
            created_by: None,
            created_at: now,
            updated_at: now,
        }
    }

    fn test_target() -> NetworkEndpoint {
        NetworkEndpoint {
            host: "api.example.test".into(),
            port: 443,
        }
    }

    #[test]
    fn redact_request_path_strips_query_values_preserving_keys() {
        let uri: Uri = "/v1/orders?page=2&api_key=secret-token&status=open"
            .parse()
            .unwrap();
        assert_eq!(redact_request_path(&uri), "/v1/orders?page&api_key&status");
        let plain: Uri = "/v1/health".parse().unwrap();
        assert_eq!(redact_request_path(&plain), "/v1/health");
    }

    #[test]
    fn http_declaration_leaves_methods_and_headers_unrestricted_by_default() {
        let declaration = super::super::http_declaration();
        veilway_domain::validate_config_schema(&declaration.config_schema)
            .expect("valid built-in HTTP config schema");
        let properties = declaration.config_schema["properties"]
            .as_object()
            .expect("schema properties");

        let methods = &properties["allowed_methods"];
        assert!(
            methods.get("default").is_none(),
            "allowed_methods should not default to a restrictive value"
        );
        assert!(methods["description"].as_str().is_some());
        assert!(methods["x-veilway-placeholder"].as_str().is_some());

        let headers = &properties["allowed_headers"];
        assert!(
            headers.get("default").is_none(),
            "allowed_headers should not default to a restrictive allowlist"
        );
        assert!(headers["description"].as_str().is_some());
        assert!(headers["x-veilway-placeholder"].as_str().is_some());
    }

    #[test]
    fn request_plan_allows_all_standard_methods_when_allowed_methods_unconfigured_or_wildcard() {
        let target = test_target();
        let uri: Uri = "/v1/items".parse().unwrap();
        let headers = HeaderMap::new();

        for config in [
            serde_json::json!({"scheme": "https", "allowed_path_prefix": "/"}),
            serde_json::json!({"scheme": "https", "allowed_path_prefix": "/", "allowed_methods": ""}),
            serde_json::json!({"scheme": "https", "allowed_path_prefix": "/", "allowed_methods": "   "}),
            serde_json::json!({"scheme": "https", "allowed_path_prefix": "/", "allowed_methods": "*"}),
        ] {
            let app = test_http_app(config);
            for method in [
                Method::GET,
                Method::POST,
                Method::PUT,
                Method::PATCH,
                Method::DELETE,
                Method::HEAD,
                Method::OPTIONS,
            ] {
                RequestPlan::build(&app, &target, &method, &uri, &headers, None)
                    .unwrap_or_else(|err| panic!("expected {method} allowed, got {err:?}"));
            }
            for blocked in [Method::CONNECT, Method::TRACE] {
                let err = RequestPlan::build(&app, &target, &blocked, &uri, &headers, None)
                    .err()
                    .unwrap_or_else(|| panic!("expected {blocked} to be denied"));
                assert_eq!(err.code, ErrorCode::CapabilityDenied);
            }
        }
    }

    #[test]
    fn request_plan_enforces_explicit_allowed_methods_case_insensitively() {
        let target = test_target();
        let uri: Uri = "/v1/items".parse().unwrap();
        let headers = HeaderMap::new();
        let app = test_http_app(serde_json::json!({
            "scheme": "https",
            "allowed_path_prefix": "/",
            "allowed_methods": "get, post"
        }));

        assert!(RequestPlan::build(&app, &target, &Method::GET, &uri, &headers, None).is_ok());
        assert!(RequestPlan::build(&app, &target, &Method::POST, &uri, &headers, None).is_ok());
        let err = RequestPlan::build(&app, &target, &Method::DELETE, &uri, &headers, None)
            .err()
            .expect("DELETE should be denied by allowlist");
        assert_eq!(err.code, ErrorCode::CapabilityDenied);

        let blocked_cfg = test_http_app(serde_json::json!({
            "scheme": "https",
            "allowed_path_prefix": "/",
            "allowed_methods": "GET,TRACE"
        }));
        let err = RequestPlan::build(&blocked_cfg, &target, &Method::GET, &uri, &headers, None)
            .err()
            .expect("TRACE in allowed_methods should be denied");
        assert_eq!(err.code, ErrorCode::CapabilityDenied);

        let invalid_cfg = test_http_app(serde_json::json!({
            "scheme": "https",
            "allowed_path_prefix": "/",
            "allowed_methods": "GET, bad method"
        }));
        let err = RequestPlan::build(&invalid_cfg, &target, &Method::GET, &uri, &headers, None)
            .err()
            .expect("invalid method token should fail validation");
        assert_eq!(err.code, ErrorCode::ValidationFailed);

        assert_eq!(
            AllowedMethods::parse(None).unwrap().probe_method(),
            Method::GET
        );
        assert_eq!(
            AllowedMethods::parse(Some("")).unwrap().probe_method(),
            Method::GET
        );
        assert_eq!(
            AllowedMethods::parse(Some("*")).unwrap().probe_method(),
            Method::GET
        );
        assert_eq!(
            AllowedMethods::parse(Some("post, put"))
                .unwrap()
                .probe_method(),
            Method::POST
        );
    }

    #[test]
    fn request_plan_forwards_non_sensitive_headers_by_default_and_strips_sensitive_ones() {
        let target = test_target();
        let uri: Uri = "/v1/items".parse().unwrap();
        let mut received = HeaderMap::new();
        received.insert("content-type", HeaderValue::from_static("application/json"));
        received.insert("x-request-id", HeaderValue::from_static("req-123"));
        received.insert("idempotency-key", HeaderValue::from_static("idem-456"));
        received.insert("user-agent", HeaderValue::from_static("agent-sdk/1.0"));
        received.insert(
            "x-service-token",
            HeaderValue::from_static("caller-spoofed"),
        );
        received.insert(
            header::AUTHORIZATION,
            HeaderValue::from_static("Bearer local"),
        );
        received.insert(header::COOKIE, HeaderValue::from_static("session=abc"));
        received.insert(
            header::CONNECTION,
            HeaderValue::from_static("keep-alive, x-hop"),
        );
        received.insert("x-hop", HeaderValue::from_static("should-strip"));
        received.insert(header::UPGRADE, HeaderValue::from_static("websocket"));
        received.insert("x-forwarded-for", HeaderValue::from_static("10.0.0.1"));
        received.insert("forwarded", HeaderValue::from_static("for=10.0.0.1"));
        received.insert(header::ACCEPT_ENCODING, HeaderValue::from_static("gzip"));
        received.insert(header::CONTENT_LENGTH, HeaderValue::from_static("999"));

        for config in [
            serde_json::json!({
                "scheme": "https",
                "allowed_path_prefix": "/",
                "authentication": "header",
                "injection_name": "x-service-token"
            }),
            serde_json::json!({
                "scheme": "https",
                "allowed_path_prefix": "/",
                "allowed_headers": "",
                "authentication": "header",
                "injection_name": "x-service-token"
            }),
            serde_json::json!({
                "scheme": "https",
                "allowed_path_prefix": "/",
                "allowed_headers": "*",
                "authentication": "header",
                "injection_name": "x-service-token"
            }),
        ] {
            let app = test_http_app(config);
            let plan = RequestPlan::build(
                &app,
                &target,
                &Method::POST,
                &uri,
                &received,
                Some(CredentialData::Token {
                    secret: "managed-upstream-secret".into(),
                }),
            )
            .expect("request plan should build");

            assert_eq!(plan.headers["content-type"], "application/json");
            assert_eq!(plan.headers["x-request-id"], "req-123");
            assert_eq!(plan.headers["idempotency-key"], "idem-456");
            assert_eq!(plan.headers["user-agent"], "agent-sdk/1.0");
            assert_eq!(
                plan.headers
                    .get_all("x-service-token")
                    .iter()
                    .collect::<Vec<_>>(),
                vec![&HeaderValue::from_static("managed-upstream-secret")]
            );
            assert_eq!(plan.headers[header::HOST], "api.example.test:443");
            assert_eq!(plan.headers[header::ACCEPT_ENCODING], "identity");
            for stripped in [
                "authorization",
                "cookie",
                "connection",
                "x-hop",
                "upgrade",
                "x-forwarded-for",
                "forwarded",
                "content-length",
            ] {
                assert!(
                    !plan.headers.contains_key(stripped),
                    "header {stripped} must be stripped"
                );
            }
        }
    }

    #[test]
    fn request_plan_enforces_explicit_allowed_headers_allowlist() {
        let target = test_target();
        let uri: Uri = "/v1/items".parse().unwrap();
        let mut received = HeaderMap::new();
        received.insert("content-type", HeaderValue::from_static("application/json"));
        received.insert("x-api-version", HeaderValue::from_static("2026-01"));
        received.insert("x-request-id", HeaderValue::from_static("req-123"));
        received.insert(
            header::AUTHORIZATION,
            HeaderValue::from_static("Bearer local"),
        );

        let app = test_http_app(serde_json::json!({
            "scheme": "https",
            "allowed_path_prefix": "/",
            "allowed_headers": "Content-Type, X-API-Version, authorization"
        }));
        let plan = RequestPlan::build(&app, &target, &Method::GET, &uri, &received, None)
            .expect("request plan should build");

        assert_eq!(plan.headers["content-type"], "application/json");
        assert_eq!(plan.headers["x-api-version"], "2026-01");
        assert!(!plan.headers.contains_key("x-request-id"));
        assert!(!plan.headers.contains_key(header::AUTHORIZATION));
    }

    async fn run_forward_against_raw_upstream(
        app: &Application,
        credential: Option<CredentialData>,
        raw_upstream_response: &'static [u8],
    ) -> Result<Response<Body>, DomainError> {
        forward_with_upload(
            app,
            credential,
            raw_upstream_response,
            b"",
            ActivityEmitter::disabled("http"),
        )
        .await
    }

    async fn forward_with_upload(
        app: &Application,
        credential: Option<CredentialData>,
        raw_upstream_response: &'static [u8],
        upload: &'static [u8],
        emitter: ActivityEmitter,
    ) -> Result<Response<Body>, DomainError> {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let target = test_target();
        let uri: Uri = "/v1/items".parse().unwrap();
        let method = if upload.is_empty() {
            Method::GET
        } else {
            Method::POST
        };
        let plan = RequestPlan::build(app, &target, &method, &uri, &HeaderMap::new(), credential)?;

        let (client_io, server_io) = tokio::io::duplex(4096);
        let (mut tx, client_conn) = hyper::client::conn::http1::handshake(TokioIo::new(client_io))
            .await
            .unwrap();
        let client_driver = tokio::spawn(async move {
            let _ = client_conn.await;
        });

        let (req_tx, req_rx) = tokio::sync::oneshot::channel::<Request<Incoming>>();
        let req_tx = std::sync::Mutex::new(Some(req_tx));
        let server_driver = tokio::spawn(async move {
            let service = hyper::service::service_fn(move |req: Request<Incoming>| {
                if let Some(sender) = req_tx.lock().unwrap().take() {
                    let _ = sender.send(req);
                }
                async { Ok::<_, std::convert::Infallible>(Response::new(Body::empty())) }
            });
            let _ = hyper::server::conn::http1::Builder::new()
                .serve_connection(TokioIo::new(server_io), service)
                .await;
        });

        let request_method = method.clone();
        let _response_future = tokio::spawn(async move {
            let _ = tx
                .send_request(
                    Request::builder()
                        .method(request_method)
                        .uri("/v1/items")
                        .body(Body::from(upload))
                        .unwrap(),
                )
                .await;
        });
        let incoming_req = req_rx.await.unwrap();

        let (proxy_upstream, mut fake_upstream) = tokio::io::duplex(4096);
        let upstream_task = tokio::spawn(async move {
            let mut buf = [0u8; 2048];
            let mut n = 0;
            loop {
                let read = fake_upstream.read(&mut buf[n..]).await.unwrap();
                assert_ne!(read, 0);
                n += read;
                if let Some(end) = memchr::memmem::find(&buf[..n], b"\r\n\r\n") {
                    let headers = std::str::from_utf8(&buf[..end])
                        .unwrap()
                        .to_ascii_lowercase();
                    let bytes = &buf[end + 4..n];
                    if headers.contains("transfer-encoding: chunked") {
                        if !bytes.ends_with(b"0\r\n\r\n") {
                            continue;
                        }
                        let prefix = format!("{:X}\r\n", upload.len());
                        assert_eq!(
                            bytes,
                            [prefix.as_bytes(), upload, b"\r\n0\r\n\r\n"].concat()
                        );
                    } else if bytes.len() < upload.len() {
                        continue;
                    } else {
                        assert_eq!(bytes, upload);
                    }
                    break;
                }
            }
            fake_upstream
                .write_all(raw_upstream_response)
                .await
                .unwrap();
            fake_upstream.shutdown().await.unwrap();
        });

        let mut audit = Some(RequestAudit::start(emitter, app, &method, &uri));
        let result = forward(
            incoming_req,
            plan,
            Box::new(proxy_upstream),
            1024 * 1024,
            1024 * 1024,
            Duration::from_secs(5),
            &mut audit,
        )
        .await;

        upstream_task.await.unwrap();
        client_driver.abort();
        server_driver.abort();
        result
    }

    #[tokio::test]
    async fn content_round_trips_entities_including_errors_without_auth_or_cross_request_leaks() {
        use veilway_domain::{AgentId, BackpressureMode, UserId};
        use veilway_persistence::{
            DatabaseStore, Keyring, MasterKey, connect_and_migrate,
            connection_audit::StartConnectionSession, execution_logs::ExecutionLogPolicy,
            session_recording::SessionActivityRecorder,
        };

        let app = test_http_app(serde_json::json!({"scheme":"https","authentication":"bearer"}));
        let ws = app.workspace_id;
        let sid = uuid::Uuid::new_v4();
        let owner = UserId::new();
        let dir = tempfile::tempdir().unwrap();
        let store = DatabaseStore::with_keyring(
            connect_and_migrate("sqlite::memory:").await.unwrap(),
            Keyring::from_single(MasterKey::generate_ephemeral()),
        )
        .with_recording_dir(dir.path().to_owned());
        store
            .start_connection_session(&StartConnectionSession {
                id: sid,
                workspace_id: ws,
                user_id: Some(owner),
                resource_owner_user_id: owner,
                device_id: AgentId::new(),
                application_id: app.id,
                protocol: "http".into(),
                source_kind: "personal",
                config_version: 1,
                context: serde_json::from_str("{}").unwrap(),
                started_at: time::OffsetDateTime::now_utc(),
            })
            .await
            .unwrap();
        let policy = ExecutionLogPolicy {
            record_protocol_content: true,
            backpressure_mode: BackpressureMode::Strict,
            ..Default::default()
        };
        let recorder = SessionActivityRecorder::start(store.clone(), ws, sid, "http", &policy);
        let token = || {
            Some(CredentialData::Token {
                secret: "secret-token".into(),
            })
        };
        let upload = b"\0binary-post\xff";
        let error = b"HTTP/1.1 422 Invalid\r\nTransfer-Encoding: chunked\r\nSet-Cookie: private\r\n\r\n7\r\nfailure\r\n8\r\n\0binary\xff\r\n0\r\n\r\n";
        let reply = forward_with_upload(&app, token(), error, upload, recorder.emitter())
            .await
            .unwrap();
        assert_eq!(reply.status(), StatusCode::UNPROCESSABLE_ENTITY);
        assert_eq!(
            reply.into_body().collect().await.unwrap().to_bytes(),
            b"failure\0binary\xff".as_slice()
        );

        let empty = b"HTTP/1.1 204 No Content\r\n\r\n";
        let reply = forward_with_upload(&app, token(), empty, b"", recorder.emitter())
            .await
            .unwrap();
        assert!(
            reply
                .into_body()
                .collect()
                .await
                .unwrap()
                .to_bytes()
                .is_empty()
        );

        let echo = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n6\r\nsecret\r\n6\r\n-token\r\n0\r\n\r\n";
        let reply = forward_with_upload(&app, token(), echo, b"", recorder.emitter())
            .await
            .unwrap();
        assert!(reply.into_body().collect().await.is_err());

        let stats = recorder.finish().await;
        assert!(!stats.write_failed);
        let events = store
            .read_session_activities(ws, sid, None, 0, 10)
            .await
            .unwrap()
            .events;
        assert_eq!(events.len(), 3);
        let mut ids = std::collections::HashSet::new();
        for (index, event) in events.iter().enumerate() {
            let content = event.content.as_ref().unwrap();
            assert!(ids.insert(content.id));
            let page = store
                .read_session_content(ws, sid, None, content.id, 0)
                .await
                .unwrap();
            let mut request = Vec::new();
            let mut response = Vec::new();
            for chunk in page.chunks {
                let data = STANDARD.decode(chunk.data).unwrap();
                match chunk.stream.as_str() {
                    "http_request" => request.push(data),
                    "http_response" => response.push(data),
                    _ => panic!("headers are not body streams"),
                }
            }
            assert!(!request.is_empty());
            assert_eq!(
                request.concat(),
                if index == 0 { upload.as_slice() } else { b"" }
            );
            assert_eq!(response.is_empty(), index == 2);
            assert_eq!(
                response.concat(),
                if index == 0 {
                    b"failure\0binary\xff".as_slice()
                } else {
                    b""
                }
            );
        }
    }

    #[tokio::test]
    async fn forward_preserves_api_response_headers_and_strips_hop_by_hop_and_cookies() {
        let app = test_http_app(serde_json::json!({
            "scheme": "https",
            "allowed_path_prefix": "/"
        }));
        let raw_response = concat!(
            "HTTP/1.1 200 OK\r\n",
            "Content-Type: application/json\r\n",
            "Link: <https://api.example.test/v1/items?page=2>; rel=\"next\"\r\n",
            "X-RateLimit-Remaining: 4999\r\n",
            "X-Request-Id: req-up-1\r\n",
            "Set-Cookie: session=upstream-cookie; HttpOnly\r\n",
            "Connection: keep-alive, x-upstream-hop\r\n",
            "X-Upstream-Hop: drop-me\r\n",
            "Authorization: Bearer leaked\r\n",
            "Content-Length: 2\r\n",
            "\r\n",
            "ok"
        )
        .as_bytes();

        let response = run_forward_against_raw_upstream(&app, None, raw_response)
            .await
            .expect("response should forward");

        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(response.headers()["content-type"], "application/json");
        assert_eq!(
            response.headers()["link"],
            "<https://api.example.test/v1/items?page=2>; rel=\"next\""
        );
        assert_eq!(response.headers()["x-ratelimit-remaining"], "4999");
        assert_eq!(response.headers()["x-request-id"], "req-up-1");
        for stripped in [
            "set-cookie",
            "connection",
            "x-upstream-hop",
            "authorization",
            "content-length",
        ] {
            assert!(
                !response.headers().contains_key(stripped),
                "response header {stripped} must be stripped"
            );
        }
        let body = response.into_body().collect().await.unwrap().to_bytes();
        assert_eq!(&body[..], b"ok");
    }

    #[tokio::test]
    async fn forward_blocks_secret_echo_in_custom_response_headers() {
        let app = test_http_app(serde_json::json!({
            "scheme": "https",
            "allowed_path_prefix": "/",
            "authentication": "bearer"
        }));
        let raw_response = concat!(
            "HTTP/1.1 200 OK\r\n",
            "Content-Type: application/json\r\n",
            "X-Debug-Echo: prefix managed-upstream-secret suffix\r\n",
            "Content-Length: 2\r\n",
            "\r\n",
            "ok"
        )
        .as_bytes();

        let err = run_forward_against_raw_upstream(
            &app,
            Some(CredentialData::Token {
                secret: "managed-upstream-secret".into(),
            }),
            raw_response,
        )
        .await
        .expect_err("secret echo in custom response header must be blocked");
        assert_eq!(err.code, ErrorCode::UpstreamUnavailable);
    }
}
