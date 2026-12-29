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
    let path = uri.path();
    let Some(query) = uri.query() else {
        return path.to_owned();
    };
    if query.is_empty() {
        return path.to_owned();
    }
    let mut keys = Vec::new();
    for part in query.split('&') {
        let key = part.split('=').next().unwrap_or_default();
        if !key.is_empty() && keys.len() < 32 {
            keys.push(key);
        }
    }
    if keys.is_empty() {
        path.to_owned()
    } else {
        format!("{path}?{}", keys.join("&"))
    }
}

impl RequestAudit {
    pub(super) fn start(
        emitter: ActivityEmitter,
        app: &Application,
        method: &Method,
        uri: &Uri,
    ) -> Self {
        Self {
            emitter: Some(emitter),
            method: method.as_str().to_owned(),
            path: redact_request_path(uri),
            metadata: RequestAuditMetadata {
                route_id: "configured_path".into(),
                authentication: app.config["authentication"]
                    .as_str()
                    .filter(|mode| matches!(*mode, "header" | "bearer" | "query" | "basic"))
                    .unwrap_or("none")
                    .into(),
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

    pub(super) async fn finish(&mut self) -> Result<(), &'static str> {
        let Some(emitter) = self.emitter.take() else {
            return Ok(());
        };
        emitter
            .emit_async(SessionActivityPayload::HttpRequest {
                method: std::mem::take(&mut self.method),
                path: std::mem::take(&mut self.path),
                route_id: std::mem::take(&mut self.metadata.route_id),
                authentication: std::mem::take(&mut self.metadata.authentication),
                status: self.metadata.status,
                outcome: std::mem::take(&mut self.metadata.outcome),
                bytes_in: self.uploaded.load(Ordering::Relaxed),
                bytes_out: self.downloaded,
                latency_ms: self.started.elapsed().as_millis() as u64,
            })
            .await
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
    let mut roots = RootCertStore::from_iter(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    if let Some(pem) = &target.ca_pem {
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
    let name = ServerName::try_from(target.endpoint.host.clone())
        .map_err(|_| invalid("Invalid HTTPS host"))?;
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
                    state.audit.downloaded += result.len() as u64;
                    return Ok(Some((result, state)));
                }
            } else {
                state.finished = true;
                state.audit.metadata.outcome = "completed".into();
                if state.pending.is_empty() {
                    return Ok(None);
                }
                let result = Bytes::from(std::mem::take(&mut *state.pending));
                state.audit.downloaded += result.len() as u64;
                return Ok(Some((result, state)));
            }
        }
    });
    Ok(Response::from_parts(parts, Body::from_stream(stream)))
}

#[cfg(feature = "experimental-approval")]
pub(super) async fn collect_request_body(
    body: Incoming,
    max_request: usize,
    audit: &mut RequestAudit,
) -> Result<Bytes, &'static str> {
    let limited = Limited::new(body, max_request);
    match limited.collect().await {
        Ok(collected) => {
            let bytes = collected.to_bytes();
            audit.uploaded.store(bytes.len() as u64, Ordering::Relaxed);
            Ok(bytes)
        }
        Err(_) => {
            audit.set_outcome("request_limit");
            Err("REQUEST_TOO_LARGE")
        }
    }
}

#[cfg(feature = "experimental-approval")]
#[allow(clippy::too_many_arguments)]
pub(super) async fn forward_guarded(
    method: Method,
    canonical_body: Bytes,
    plan: RequestPlan,
    stream: Box<dyn ConnectionStream>,
    max_response: usize,
    duration: Duration,
    response_fields: &[String],
    audit: &mut RequestAudit,
) -> Result<(Response<Body>, u64), DomainError> {
    let deadline = tokio::time::Instant::now() + duration;
    let RequestPlan {
        uri,
        mut headers,
        secrets,
    } = plan;
    if !canonical_body.is_empty()
        && let Ok(len_hdr) = HeaderValue::from_str(&canonical_body.len().to_string())
    {
        headers.insert(header::CONTENT_LENGTH, len_hdr);
    }
    let (mut sender, connection) = tokio::time::timeout_at(
        deadline,
        hyper::client::conn::http1::handshake(TokioIo::new(stream)),
    )
    .await
    .map_err(|_| upstream_failure())?
    .map_err(|_| upstream_failure())?;
    let _connection = AbortOnDrop(tokio::spawn(async move {
        let _ = connection.await;
    }));
    let mut outbound = Request::new(Body::from(canonical_body));
    *outbound.method_mut() = method;
    *outbound.uri_mut() = uri;
    *outbound.headers_mut() = headers;
    let response = match tokio::time::timeout_at(deadline, sender.send_request(outbound)).await {
        Ok(Ok(response)) => response,
        _ => return Err(upstream_failure()),
    };
    let (mut parts, body) = response.into_parts();
    audit.metadata.status = Some(parts.status.as_u16());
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
    if !identity_encoding
        || known_length_exceeds_budget
        || parts.status == StatusCode::SWITCHING_PROTOCOLS
    {
        return Err(upstream_failure());
    }
    parts.headers = match filter_response_headers(&parts.headers, &secrets) {
        Ok(filtered) => filtered,
        Err(error) => {
            audit.metadata.outcome = "credential_echo_blocked".into();
            return Err(error);
        }
    };
    let raw_resp_bytes =
        match tokio::time::timeout_at(deadline, Limited::new(body, max_response).collect()).await {
            Ok(Ok(collected)) => collected.to_bytes(),
            Ok(Err(_)) => {
                audit.metadata.outcome = "response_limit".into();
                return Err(upstream_failure());
            }
            Err(_) => {
                audit.metadata.outcome = "response_timeout".into();
                return Err(upstream_failure());
            }
        };
    if contains_secret(&raw_resp_bytes, &secrets) {
        audit.metadata.outcome = "credential_echo_blocked".into();
        return Err(upstream_failure());
    }
    let content_type = parts
        .headers
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok());
    let filtered_bytes =
        veilway_approval::filter_http_response_body(response_fields, content_type, raw_resp_bytes)
            .map_err(|reason| {
                audit.metadata.outcome = "policy_blocked".into();
                DomainError::capability_denied(reason)
            })?;
    let out_len = filtered_bytes.len() as u64;
    audit.downloaded = out_len;
    audit.metadata.outcome = "completed".into();
    if let Ok(len_hdr) = HeaderValue::from_str(&out_len.to_string()) {
        parts.headers.insert(header::CONTENT_LENGTH, len_hdr);
    }
    Ok((
        Response::from_parts(parts, Body::from(filtered_bytes)),
        out_len,
    ))
}

#[cfg(feature = "experimental-approval")]
#[allow(clippy::too_many_arguments)]
pub(super) async fn serve_guarded(
    client: &mut tokio::io::DuplexStream,
    state: &crate::AppState,
    app: &Application,
    target: &Target,
    verifier: super::client_auth::ClientVerifier,
    access: &crate::connection_lifecycle::ConnectionAccess<'_>,
    auth_timeout: Duration,
    lifetime: Option<Duration>,
    session_id: uuid::Uuid,
    activity_emitter: ActivityEmitter,
    guarded_ctx: veilway_approval::GuardedSessionContext,
    http_policy: veilway_approval::HttpGuardPolicy,
) -> &'static str {
    use crate::error::ApiError;
    use axum::response::IntoResponse;
    use serde_json::json;
    use veilway_domain::{BackpressureMode, ConnectionStage, InvocationId};

    let http_emitter = activity_emitter.clone();
    let http_policy = Arc::new(http_policy);
    let (abort_tx, mut abort_rx) = tokio::sync::watch::channel::<Option<&'static str>>(None);
    let service = hyper::service::service_fn(|request: hyper::Request<Incoming>| {
        let http_emitter = http_emitter.clone();
        let verifier = verifier.clone();
        let guarded_ctx = guarded_ctx.clone();
        let http_policy = http_policy.clone();
        let abort_tx = abort_tx.clone();
        async move {
            let request_id = InvocationId::new();
            let mut request_audit =
                RequestAudit::start(http_emitter.clone(), app, request.method(), request.uri());
            if http_emitter.mode() == BackpressureMode::Strict
                && http_emitter.wait_strict_capacity().await.is_err()
            {
                request_audit.rejected(ErrorCode::Internal);
                let _ = request_audit.finish().await;
                return Ok::<_, std::convert::Infallible>(
                    StatusCode::SERVICE_UNAVAILABLE.into_response(),
                );
            }
            if !verifier.matches_http(request.headers()) {
                request_audit.rejected(ErrorCode::AuthRequired);
                if request_audit.finish().await.is_err() {
                    return Ok::<_, std::convert::Infallible>(
                        StatusCode::SERVICE_UNAVAILABLE.into_response(),
                    );
                }
                return Ok::<_, std::convert::Infallible>(
                    (
                        StatusCode::UNAUTHORIZED,
                        [(header::WWW_AUTHENTICATE, "Bearer")],
                    )
                        .into_response(),
                );
            }
            let max_request = app.config["max_request_bytes"]
                .as_u64()
                .unwrap_or(8 * 1024 * 1024) as usize;
            let max_response = app.config["max_response_bytes"]
                .as_u64()
                .unwrap_or(32 * 1024 * 1024) as usize;
            let (parts, incoming_body) = request.into_parts();
            let raw_body =
                match collect_request_body(incoming_body, max_request, &mut request_audit).await {
                    Ok(bytes) => bytes,
                    Err(reason) => {
                        request_audit.metadata.status =
                            Some(StatusCode::PAYLOAD_TOO_LARGE.as_u16());
                        let _ = request_audit.finish().await;
                        return Ok::<_, std::convert::Infallible>(
                            (
                                StatusCode::PAYLOAD_TOO_LARGE,
                                axum::Json(veilway_approval::http_denied_json_body(
                                    uuid::Uuid::nil(),
                                    reason,
                                )),
                            )
                                .into_response(),
                        );
                    }
                };
            let eval = veilway_approval::guards::http::evaluate_request(
                &guarded_ctx,
                &http_policy,
                &parts.method,
                &parts.uri,
                &parts.headers,
                &raw_body,
            )
            .await;
            let (operation_id, canonical_uri, canonical_body, response_fields) = match eval {
                veilway_approval::HttpGuardEvaluation::Allowed {
                    operation_id,
                    canonical_uri,
                    canonical_body,
                    response_fields,
                } => (operation_id, canonical_uri, canonical_body, response_fields),
                veilway_approval::HttpGuardEvaluation::Denied {
                    operation_id,
                    status,
                    reason,
                } => {
                    request_audit.set_outcome("policy_blocked");
                    request_audit.metadata.status = Some(status.as_u16());
                    if request_audit.finish().await.is_err() {
                        return Ok::<_, std::convert::Infallible>(
                            StatusCode::SERVICE_UNAVAILABLE.into_response(),
                        );
                    }
                    return Ok::<_, std::convert::Infallible>(
                        (
                            status,
                            axum::Json(veilway_approval::http_denied_json_body(
                                operation_id,
                                reason,
                            )),
                        )
                            .into_response(),
                    );
                }
                veilway_approval::HttpGuardEvaluation::AbortSession(stop_reason) => {
                    let _ = abort_tx.send(Some(stop_reason));
                    request_audit.set_outcome("access_revoked");
                    let _ = request_audit.finish().await;
                    return Ok::<_, std::convert::Infallible>(
                        (
                            StatusCode::FORBIDDEN,
                            axum::Json(veilway_approval::http_denied_json_body(
                                uuid::Uuid::nil(),
                                stop_reason,
                            )),
                        )
                            .into_response(),
                    );
                }
            };

            let op_started = tokio::time::Instant::now();
            let forwarded = async {
                let _buf_permit = guarded_ctx
                    .acquire_buffer_budget(max_response.min(32 * 1024 * 1024))
                    .map_err(|_| {
                        DomainError::new(ErrorCode::RateLimited, "Guarded buffer budget reached")
                    })?;
                if access.invalidated().await.is_some() {
                    request_audit.set_outcome("access_revoked");
                    return Err(DomainError::capability_denied(
                        "HTTP application access expired",
                    ));
                }
                let mut material = state.resolved_application_secrets(app).await?;
                let plan = RequestPlan::build_with_audit(
                    app,
                    &target.endpoint,
                    &parts.method,
                    &canonical_uri,
                    &parts.headers,
                    material.remove("primary"),
                    |outcome| {
                        request_audit.set_outcome(outcome);
                    },
                )?;
                let dialer = crate::native_routing::dialer(state, app.workspace_id).await?;
                let stream = tokio::time::timeout(
                    auth_timeout,
                    connect(app, target, &dialer, material.remove("tls_client")),
                )
                .await
                .map_err(|_| {
                    super::unavailable().at_connection_stage(ConnectionStage::Timeout)
                })??;
                forward_guarded(
                    parts.method,
                    canonical_body,
                    plan,
                    stream,
                    max_response,
                    lifetime.unwrap_or(Duration::from_secs(300)),
                    &response_fields,
                    &mut request_audit,
                )
                .await
            }
            .await;

            let response = match forwarded {
                Ok((resp, out_bytes)) => {
                    if let Err(stop) = guarded_ctx
                        .complete_operation(
                            operation_id,
                            "ok",
                            1,
                            out_bytes,
                            op_started.elapsed(),
                            false,
                        )
                        .await
                    {
                        let _ = abort_tx.send(Some(stop));
                    }
                    resp
                }
                Err(error) => {
                    request_audit.rejected(error.code);
                    let outcome_label = if error.code == ErrorCode::CapabilityDenied {
                        "response_denied"
                    } else {
                        "upstream_error"
                    };
                    if let Err(stop) = guarded_ctx
                        .complete_operation(
                            operation_id,
                            outcome_label,
                            0,
                            0,
                            op_started.elapsed(),
                            true,
                        )
                        .await
                    {
                        let _ = abort_tx.send(Some(stop));
                    }
                    let failure = ApiError::new(error, request_id.to_string());
                    let mut details = failure
                        .details
                        .as_deref()
                        .cloned()
                        .unwrap_or_else(|| json!({}));
                    details["connection_id"] = json!(session_id);
                    failure.with_details(details).into_response()
                }
            };
            if request_audit.finish().await.is_err() {
                return Ok::<_, std::convert::Infallible>(
                    StatusCode::SERVICE_UNAVAILABLE.into_response(),
                );
            }
            Ok::<_, std::convert::Infallible>(response)
        }
    });
    let http_conn = hyper::server::conn::http1::Builder::new()
        .max_buf_size(32 * 1024)
        .timer(hyper_util::rt::TokioTimer::new())
        .header_read_timeout(auth_timeout)
        .serve_connection(TokioIo::new(client), service);
    tokio::select! {
        biased;
        () = activity_emitter.wait_failed() => "audit_write_failed",
        Ok(()) = abort_rx.changed() => {
            let reason_opt = *abort_rx.borrow();
            reason_opt.unwrap_or("closed")
        }
        res = http_conn => {
            if let Some(reason) = *abort_rx.borrow() {
                reason
            } else {
                match res {
                    Ok(_) if activity_emitter.has_failed() => "audit_write_failed",
                    Ok(_) => "closed",
                    Err(_) if activity_emitter.has_failed() => "audit_write_failed",
                    Err(_) => "http_transport_error",
                }
            }
        }
    }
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
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let target = test_target();
        let uri: Uri = "/v1/items".parse().unwrap();
        let plan = RequestPlan::build(
            app,
            &target,
            &Method::GET,
            &uri,
            &HeaderMap::new(),
            credential,
        )?;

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

        let _response_future = tokio::spawn(async move {
            let _ = tx
                .send_request(
                    Request::builder()
                        .uri("/v1/items")
                        .body(Body::empty())
                        .unwrap(),
                )
                .await;
        });
        let incoming_req = req_rx.await.unwrap();

        let (proxy_upstream, mut fake_upstream) = tokio::io::duplex(4096);
        let upstream_task = tokio::spawn(async move {
            let mut buf = [0u8; 2048];
            let _ = fake_upstream.read(&mut buf).await;
            fake_upstream
                .write_all(raw_upstream_response)
                .await
                .unwrap();
            fake_upstream.shutdown().await.unwrap();
        });

        let mut audit = Some(RequestAudit::start(
            ActivityEmitter::disabled("http"),
            app,
            &Method::GET,
            &uri,
        ));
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

        let _ = upstream_task.await;
        client_driver.abort();
        server_driver.abort();
        result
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
