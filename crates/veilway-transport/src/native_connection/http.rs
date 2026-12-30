use std::{
    io,
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicU64, Ordering},
    },
    time::Duration,
};

use axum::{
    body::{Body, Bytes},
    http::{HeaderMap, HeaderValue, Method, Request, Response, StatusCode, Uri, header},
};
use futures_util::{TryStreamExt, stream};
use http_body_util::{BodyDataStream, BodyExt, Limited};
use hyper::body::{Body as _, Incoming};
use hyper_util::rt::TokioIo;
use rustls::{
    ClientConfig, RootCertStore,
    pki_types::{CertificateDer, PrivateKeyDer, ServerName, pem::PemObject},
};
use time::OffsetDateTime;
use veilway_connect::{ConnectionDialer, ConnectionStream};
use veilway_domain::{
    Application, ConnectionStage, CredentialData, DomainError, ErrorCode, NetworkEndpoint,
    SessionActivityPayload,
};
use veilway_persistence::session_recording::ActivityEmitter;
use zeroize::Zeroizing;

use super::{
    client_auth::ClientHttpAuthSource,
    http_auth::{
        MAX_BUFFERED_REQUEST_BYTES, OutboundHttpAuth, PayloadRequirement,
        has_unsafe_path_traversal_bytes, host_header_value, is_reserved_transport_header,
    },
    http_signing::strip_volatile_client_signing_headers,
    upstream::Target,
};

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
                authentication: OutboundHttpAuth::audit_label_for(app).into(),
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
    if app.config["scheme"].as_str() == Some("http") {
        let stream = dialer.connect(&target.endpoint, &target.route).await?;
        if identity.is_some() || target.ca_pem.is_some() {
            return Err(invalid("TLS material requires an HTTPS upstream"));
        }
        return Ok(Box::new(stream));
    }
    connect_https_target(target, dialer, identity).await
}

pub(super) async fn connect_https_target(
    target: &Target,
    dialer: &ConnectionDialer,
    identity: Option<CredentialData>,
) -> Result<Box<dyn ConnectionStream>, DomainError> {
    let stream = dialer.connect(&target.endpoint, &target.route).await?;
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

    pub(super) fn read_only_probe_method(&self) -> Option<Method> {
        if self.permits(&Method::HEAD) {
            Some(Method::HEAD)
        } else if self.permits(&Method::GET) {
            Some(Method::GET)
        } else {
            None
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

fn is_safe_relative_request_uri(requested: &Uri) -> bool {
    requested.authority().is_none()
        && requested.scheme().is_none()
        && !has_unsafe_path_traversal_bytes(requested.path())
}

pub(super) fn align_sdk_bucket_uri(
    auth: &OutboundHttpAuth,
    client_auth: ClientHttpAuthSource,
    requested: &Uri,
    mut on_policy_block: impl FnMut(&'static str),
) -> Result<Uri, DomainError> {
    if !is_safe_relative_request_uri(requested) {
        on_policy_block("path_blocked");
        return Err(DomainError::capability_denied(
            "HTTP path is not permitted by this application",
        ));
    }
    if client_auth == ClientHttpAuthSource::SdkSignatureCredential
        && let Some(bucket) = auth.virtual_hosted_bucket()
    {
        let path = requested.path();
        let bucket_root = format!("/{bucket}");
        let bucket_slash = format!("/{bucket}/");
        let stripped_path = if path == bucket_root {
            "/".to_owned()
        } else if let Some(rest) = path.strip_prefix(&bucket_slash) {
            format!("/{rest}")
        } else {
            on_policy_block("path_blocked");
            return Err(DomainError::capability_denied(
                "S3 request targets an unauthorized bucket",
            ));
        };
        if stripped_path.starts_with("//") {
            on_policy_block("path_blocked");
            return Err(DomainError::capability_denied(
                "HTTP path is not permitted by this application",
            ));
        }
        let next_pq = match requested.query() {
            Some(q) => format!("{stripped_path}?{q}"),
            None => stripped_path,
        };
        return next_pq
            .parse()
            .map_err(|_| invalid("Invalid HTTP request path"));
    }
    Ok(requested.clone())
}

const MAX_AWS_CHUNK_HEADER_LINE: usize = 512;
const MAX_AWS_TRAILER_BYTES: usize = 4096;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum AwsChunkStage {
    HeaderLine,
    Data { remaining: usize },
    DataCr,
    DataLf,
    TrailerLine,
    Done,
}

pub(super) struct AwsChunkedParser {
    stage: AwsChunkStage,
    line_buf: Vec<u8>,
    trailer_bytes: usize,
    decoded_total: usize,
    declared_len: usize,
    max_len: usize,
}

impl AwsChunkedParser {
    pub(super) fn new(declared_len: usize, max_len: usize) -> Self {
        Self {
            stage: AwsChunkStage::HeaderLine,
            line_buf: Vec::with_capacity(128),
            trailer_bytes: 0,
            decoded_total: 0,
            declared_len,
            max_len,
        }
    }

    pub(super) fn feed(&mut self, mut input: &[u8], out: &mut Vec<u8>) -> Result<(), &'static str> {
        while !input.is_empty() {
            match &mut self.stage {
                AwsChunkStage::HeaderLine => {
                    let take = input
                        .iter()
                        .position(|&b| b == b'\n')
                        .map_or(input.len(), |i| i + 1);
                    if self.line_buf.len() + take > MAX_AWS_CHUNK_HEADER_LINE {
                        return Err("aws-chunked header line exceeds maximum length");
                    }
                    self.line_buf.extend_from_slice(&input[..take]);
                    input = &input[take..];
                    if self.line_buf.last() == Some(&b'\n') {
                        if self.line_buf.len() < 2
                            || self.line_buf[self.line_buf.len() - 2] != b'\r'
                        {
                            return Err("aws-chunked header line missing CRLF");
                        }
                        let line = std::str::from_utf8(&self.line_buf[..self.line_buf.len() - 2])
                            .map_err(|_| "aws-chunked header line is not valid ASCII")?;
                        let size_hex = line.split(';').next().unwrap_or("");
                        if size_hex.is_empty()
                            || size_hex.len() > 16
                            || !size_hex.bytes().all(|b| b.is_ascii_hexdigit())
                        {
                            return Err("aws-chunked header has invalid hex size");
                        }
                        let chunk_size = usize::from_str_radix(size_hex, 16)
                            .map_err(|_| "aws-chunked size overflow")?;
                        self.line_buf.clear();
                        if chunk_size == 0 {
                            if self.decoded_total != self.declared_len {
                                return Err(
                                    "aws-chunked decoded size does not match declared decoded-content-length",
                                );
                            }
                            self.stage = AwsChunkStage::TrailerLine;
                        } else {
                            let next_total = self
                                .decoded_total
                                .checked_add(chunk_size)
                                .ok_or("aws-chunked decoded size overflow")?;
                            if next_total > self.declared_len || next_total > self.max_len {
                                return Err(
                                    "aws-chunked payload exceeds declared or maximum request size",
                                );
                            }
                            self.stage = AwsChunkStage::Data {
                                remaining: chunk_size,
                            };
                        }
                    }
                }
                AwsChunkStage::Data { remaining } => {
                    let take = input.len().min(*remaining);
                    out.extend_from_slice(&input[..take]);
                    input = &input[take..];
                    self.decoded_total += take;
                    *remaining -= take;
                    if *remaining == 0 {
                        self.stage = AwsChunkStage::DataCr;
                    }
                }
                AwsChunkStage::DataCr => {
                    if input[0] != b'\r' {
                        return Err("aws-chunked data missing trailing CR");
                    }
                    input = &input[1..];
                    self.stage = AwsChunkStage::DataLf;
                }
                AwsChunkStage::DataLf => {
                    if input[0] != b'\n' {
                        return Err("aws-chunked data missing trailing LF");
                    }
                    input = &input[1..];
                    self.stage = AwsChunkStage::HeaderLine;
                }
                AwsChunkStage::TrailerLine => {
                    let take = input
                        .iter()
                        .position(|&b| b == b'\n')
                        .map_or(input.len(), |i| i + 1);
                    self.trailer_bytes = self.trailer_bytes.saturating_add(take);
                    if self.trailer_bytes > MAX_AWS_TRAILER_BYTES {
                        return Err("aws-chunked trailer section exceeds maximum size");
                    }
                    self.line_buf.extend_from_slice(&input[..take]);
                    input = &input[take..];
                    if self.line_buf.last() == Some(&b'\n') {
                        if self.line_buf.len() < 2
                            || self.line_buf[self.line_buf.len() - 2] != b'\r'
                        {
                            return Err("aws-chunked trailer missing CRLF");
                        }
                        if self.line_buf.len() == 2 {
                            self.line_buf.clear();
                            self.stage = AwsChunkStage::Done;
                        } else {
                            if !self.line_buf[..self.line_buf.len() - 2].contains(&b':') {
                                return Err("aws-chunked trailer line is malformed");
                            }
                            self.line_buf.clear();
                        }
                    }
                }
                AwsChunkStage::Done => {
                    return Err("aws-chunked stream contains unexpected trailing bytes");
                }
            }
        }
        Ok(())
    }

    pub(super) fn finish(&self) -> Result<(), &'static str> {
        if self.stage == AwsChunkStage::Done && self.decoded_total == self.declared_len {
            Ok(())
        } else {
            Err("aws-chunked stream ended before terminal chunk")
        }
    }
}

fn is_aws_chunked_request(headers: &HeaderMap) -> bool {
    let sha_streaming = ["x-amz-content-sha256", "x-tos-content-sha256"]
        .into_iter()
        .filter_map(|name| headers.get(name))
        .filter_map(|v| v.to_str().ok())
        .any(|val| {
            let trimmed = val.trim();
            trimmed.eq_ignore_ascii_case("STREAMING-AWS4-HMAC-SHA256-PAYLOAD")
                || trimmed.eq_ignore_ascii_case("STREAMING-AWS4-HMAC-SHA256-PAYLOAD-TRAILER")
                || trimmed.eq_ignore_ascii_case("STREAMING-AWS4-ECDSA-P256-SHA256-PAYLOAD")
                || trimmed.eq_ignore_ascii_case("STREAMING-AWS4-ECDSA-P256-SHA256-PAYLOAD-TRAILER")
                || trimmed.eq_ignore_ascii_case("STREAMING-UNSIGNED-PAYLOAD-TRAILER")
                || trimmed.eq_ignore_ascii_case("STREAMING-TOS4-HMAC-SHA256-PAYLOAD")
                || trimmed.eq_ignore_ascii_case("STREAMING-TOS4-HMAC-SHA256-PAYLOAD-TRAILER")
        });
    if sha_streaming {
        return true;
    }
    headers
        .get_all(header::CONTENT_ENCODING)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|v| v.split(','))
        .any(|enc| enc.trim().eq_ignore_ascii_case("aws-chunked"))
}

fn detect_aws_chunked_decoded_length(
    headers: &HeaderMap,
    max_request: usize,
) -> Result<Option<usize>, DispatchFailure> {
    if !is_aws_chunked_request(headers) {
        return Ok(None);
    }
    let mut parsed_len: Option<u64> = None;
    for name in [
        "x-amz-decoded-content-length",
        "x-tos-decoded-content-length",
    ] {
        for val in headers.get_all(name) {
            let raw = val
                .to_str()
                .ok()
                .and_then(|s| s.trim().parse::<u64>().ok())
                .ok_or_else(|| {
                    DispatchFailure::Domain(invalid(
                        "Invalid decoded-content-length header on aws-chunked upload",
                    ))
                })?;
            if let Some(prev) = parsed_len
                && prev != raw
            {
                return Err(DispatchFailure::Domain(invalid(
                    "Conflicting decoded-content-length headers on aws-chunked upload",
                )));
            }
            parsed_len = Some(raw);
        }
    }
    let Some(len_u64) = parsed_len else {
        return Err(DispatchFailure::Domain(invalid(
            "aws-chunked upload requires x-amz-decoded-content-length or x-tos-decoded-content-length",
        )));
    };
    if len_u64 > max_request as u64 {
        return Err(DispatchFailure::PayloadTooLarge);
    }
    Ok(Some(len_u64 as usize))
}

fn strip_aws_chunked_framing_headers(headers: &mut HeaderMap) {
    let remaining_encodings: Vec<String> = headers
        .get_all(header::CONTENT_ENCODING)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|v| v.split(','))
        .map(str::trim)
        .filter(|enc| !enc.is_empty() && !enc.eq_ignore_ascii_case("aws-chunked"))
        .map(ToOwned::to_owned)
        .collect();
    headers.remove(header::CONTENT_ENCODING);
    if !remaining_encodings.is_empty()
        && let Ok(hv) = HeaderValue::from_str(&remaining_encodings.join(", "))
    {
        headers.insert(header::CONTENT_ENCODING, hv);
    }
    for name in [
        "x-amz-trailer",
        "x-tos-trailer",
        "x-amz-sdk-checksum-algorithm",
        "x-tos-sdk-checksum-algorithm",
    ] {
        headers.remove(name);
    }
}

pub(super) struct RequestPlan {
    pub(super) method: Method,
    pub(super) uri: Uri,
    pub(super) headers: HeaderMap,
    pub(super) mutated_body: Option<Bytes>,
    pub(super) secrets: Vec<Zeroizing<Vec<u8>>>,
}

impl RequestPlan {
    #[cfg(test)]
    pub(super) fn build(
        app: &Application,
        target: &NetworkEndpoint,
        method: &Method,
        requested: &Uri,
        received: &HeaderMap,
        credential: Option<CredentialData>,
    ) -> Result<Self, DomainError> {
        Self::build_with_body_and_clock(
            app,
            target,
            method,
            requested,
            received,
            None,
            credential,
            None,
            OffsetDateTime::now_utc(),
            |_| {},
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) fn build_with_body_and_clock(
        app: &Application,
        target: &NetworkEndpoint,
        method: &Method,
        requested: &Uri,
        received: &HeaderMap,
        body: Option<&Bytes>,
        credential: Option<CredentialData>,
        exchanged: Option<&super::token_exchange::ResolvedExchangedToken>,
        now: OffsetDateTime,
        on_policy_block: impl FnMut(&'static str),
    ) -> Result<Self, DomainError> {
        Self::build_with_client_auth(
            app,
            target,
            method,
            requested,
            received,
            body,
            credential,
            exchanged,
            ClientHttpAuthSource::Bearer,
            now,
            on_policy_block,
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) fn build_with_client_auth(
        app: &Application,
        target: &NetworkEndpoint,
        method: &Method,
        requested: &Uri,
        received: &HeaderMap,
        body: Option<&Bytes>,
        credential: Option<CredentialData>,
        exchanged: Option<&super::token_exchange::ResolvedExchangedToken>,
        client_auth: ClientHttpAuthSource,
        now: OffsetDateTime,
        mut on_policy_block: impl FnMut(&'static str),
    ) -> Result<Self, DomainError> {
        let allowed_methods = AllowedMethods::parse(app.config["allowed_methods"].as_str())?;
        if !allowed_methods.permits(method) {
            on_policy_block("method_blocked");
            return Err(DomainError::capability_denied(
                "HTTP method is not permitted by this application",
            ));
        }
        let auth = OutboundHttpAuth::from_application(app)?;
        let effective_uri =
            align_sdk_bucket_uri(&auth, client_auth, requested, &mut on_policy_block)?;
        let prefix = app.config["allowed_path_prefix"]
            .as_str()
            .unwrap_or("/")
            .trim_end_matches('/');
        let path = effective_uri.path();
        if !is_safe_relative_request_uri(&effective_uri)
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
        let mut headers = HeaderMap::new();
        for (name, value) in received {
            if !is_reserved_transport_header(name.as_str())
                && !hop_headers.iter().any(|hop| hop == name.as_str())
                && request_header_allowed(allowed, name.as_str())
            {
                headers.append(name.clone(), value.clone());
            }
        }
        strip_volatile_client_signing_headers(&mut headers);
        let scheme = app.config["scheme"].as_str().unwrap_or("https");
        let host_hdr = host_header_value(scheme, target);
        headers.insert(
            header::HOST,
            HeaderValue::from_str(&host_hdr).map_err(|_| invalid("Invalid HTTP host"))?,
        );
        headers.insert(
            header::ACCEPT_ENCODING,
            HeaderValue::from_static("identity"),
        );

        let applied = auth.apply(
            method,
            &effective_uri,
            &mut headers,
            body,
            credential,
            exchanged,
            now,
        )?;
        let uri = applied
            .path_and_query
            .parse()
            .map_err(|_| invalid("Invalid HTTP request path"))?;
        Ok(Self {
            method: method.clone(),
            uri,
            headers,
            mutated_body: applied.mutated_body,
            secrets: applied.echo_needles,
        })
    }
}

fn configured_healthcheck_uri(app: &Application) -> Result<Option<Uri>, DomainError> {
    let Some(raw) = app.config["healthcheck_path"]
        .as_str()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    else {
        return Ok(None);
    };
    let clean =
        super::token_exchange::validate_safe_relative_path(raw, "Invalid HTTP healthcheck_path")?;
    let prefix = app.config["allowed_path_prefix"]
        .as_str()
        .unwrap_or("/")
        .trim_end_matches('/');
    if !(clean == prefix
        || clean
            .strip_prefix(prefix)
            .is_some_and(|suffix| suffix.starts_with('/')))
    {
        return Err(invalid(
            "healthcheck_path must reside under allowed_path_prefix",
        ));
    }
    clean
        .parse()
        .map(Some)
        .map_err(|_| invalid("Invalid HTTP healthcheck_path"))
}

pub(super) async fn check_application(
    state: &crate::AppState,
    app: &Application,
    target: &Target,
    dialer: &ConnectionDialer,
) -> Result<(), DomainError> {
    let auth = OutboundHttpAuth::from_application(app)?;
    let allowed = AllowedMethods::parse(app.config["allowed_methods"].as_str())?;
    let explicit_hc = configured_healthcheck_uri(app)?;

    if let OutboundHttpAuth::TokenExchange(spec) = &auth {
        // Stage 1: Force a real, uncached live token exchange (validates credentials,
        // SSRF/route/TLS on token endpoint, HTTP status & business code pointer, and warms cache).
        let exchanged = state
            .token_exchange()
            .acquire_token(
                state,
                app,
                spec,
                target,
                dialer,
                Duration::from_secs(10),
                true,
            )
            .await?;
        let mut material = state.resolved_application_secrets(app).await?;
        let tls_client = material.remove("tls_client");
        // Stage 2: If an explicit healthcheck_path was provided and GET/HEAD is allowed,
        // probe it with the fresh token; otherwise verify primary API route dial & TLS handshake.
        if let Some(hc_uri) = explicit_hc {
            let probe_method = if allowed.permits(&Method::GET) {
                Method::GET
            } else if allowed.permits(&Method::HEAD) {
                Method::HEAD
            } else {
                return Err(invalid(
                    "healthcheck_path requires GET or HEAD in allowed_methods",
                ));
            };
            let empty_body = Bytes::new();
            let plan = RequestPlan::build_with_body_and_clock(
                app,
                &target.endpoint,
                &probe_method,
                &hc_uri,
                &HeaderMap::new(),
                Some(&empty_body),
                None,
                Some(&exchanged),
                OffsetDateTime::now_utc(),
                |_| {},
            )?;
            let stream = connect(app, target, dialer, tls_client).await?;
            return check(plan, stream).await;
        }
        let _stream = connect(app, target, dialer, tls_client).await?;
        return Ok(());
    }

    let mut material = state.resolved_application_secrets(app).await?;
    let uri: Uri = match &explicit_hc {
        Some(hc) => hc.clone(),
        None => app.config["allowed_path_prefix"]
            .as_str()
            .unwrap_or("/")
            .parse()
            .map_err(|_| DomainError::validation("Invalid HTTP path prefix"))?,
    };
    let empty_body = Bytes::new();
    let now = OffsetDateTime::now_utc();
    let probe_opt = if explicit_hc.is_some() {
        if auth.payload_requirement() == PayloadRequirement::MutateJsonBody {
            return Err(invalid(
                "healthcheck_path is not supported for JSON-body-mutating webhooks",
            ));
        }
        if allowed.permits(&Method::GET) {
            Some(Method::GET)
        } else if allowed.permits(&Method::HEAD) {
            Some(Method::HEAD)
        } else {
            return Err(invalid(
                "healthcheck_path requires GET or HEAD in allowed_methods",
            ));
        }
    } else if auth.prefers_tls_only_default_probe() {
        None
    } else {
        allowed.read_only_probe_method()
    };
    if let Some(probe_method) = probe_opt {
        let plan = RequestPlan::build_with_body_and_clock(
            app,
            &target.endpoint,
            &probe_method,
            &uri,
            &HeaderMap::new(),
            Some(&empty_body),
            material.remove("primary"),
            None,
            now,
            |_| {},
        )?;
        let stream = connect(app, target, dialer, material.remove("tls_client")).await?;
        check(plan, stream).await
    } else {
        let (dry_method, dry_body) =
            if auth.payload_requirement() == PayloadRequirement::MutateJsonBody {
                if !allowed.permits(&Method::POST) {
                    return Err(invalid(
                        "Feishu signed bot webhook requires POST in allowed_methods",
                    ));
                }
                (Method::POST, Bytes::from_static(b"{}"))
            } else {
                (allowed.probe_method(), empty_body)
            };
        let _ = RequestPlan::build_with_body_and_clock(
            app,
            &target.endpoint,
            &dry_method,
            &uri,
            &HeaderMap::new(),
            Some(&dry_body),
            material.remove("primary"),
            None,
            now,
            |_| {},
        )?;
        let _stream = connect(app, target, dialer, material.remove("tls_client")).await?;
        Ok(())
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
    *request.method_mut() = plan.method;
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
    no_newline_in_secrets: bool,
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
            | super::client_auth::TUNNEL_TOKEN_HEADER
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

/// Validates upstream `Content-Length` headers on a `HEAD` response (RFC 9110 §9.3.2 & §8.6).
/// A `HEAD` response carries zero body bytes on the wire while reporting representation size
/// required by S3/TOS `HeadObject` / `StatObject`. Rejects malformed or conflicting values.
fn validated_head_content_length(headers: &HeaderMap) -> Result<Option<HeaderValue>, DomainError> {
    let mut parsed_len: Option<u64> = None;
    for raw in headers.get_all(header::CONTENT_LENGTH) {
        let s = raw.to_str().map_err(|_| upstream_failure())?;
        for item in s.split(',') {
            let trimmed = item.trim();
            if trimmed.is_empty() || !trimmed.bytes().all(|b| b.is_ascii_digit()) {
                return Err(upstream_failure());
            }
            let val = trimmed.parse::<u64>().map_err(|_| upstream_failure())?;
            if let Some(prev) = parsed_len
                && prev != val
            {
                return Err(upstream_failure());
            }
            parsed_len = Some(val);
        }
    }
    Ok(parsed_len.and_then(|v| HeaderValue::from_str(&v.to_string()).ok()))
}

fn set_content_length_for_len(method: &Method, len: u64, headers: &mut HeaderMap) {
    if (len > 0 || matches!(*method, Method::POST | Method::PUT | Method::PATCH))
        && let Ok(len_hdr) = HeaderValue::from_str(&len.to_string())
    {
        headers.insert(header::CONTENT_LENGTH, len_hdr);
    }
}

fn set_buffered_content_length(method: &Method, body: &Bytes, headers: &mut HeaderMap) {
    set_content_length_for_len(method, body.len() as u64, headers);
}

#[allow(clippy::too_many_arguments)]
fn stream_filtered_response(
    is_head: bool,
    mut parts: axum::http::response::Parts,
    body: Incoming,
    secrets: Vec<Zeroizing<Vec<u8>>>,
    max_response: usize,
    deadline: tokio::time::Instant,
    connection: AbortOnDrop,
    audit: &mut Option<RequestAudit>,
) -> Result<Response<Body>, DomainError> {
    let metadata = audit.as_mut().ok_or_else(DomainError::internal)?;
    metadata.metadata.status = Some(parts.status.as_u16());
    let identity_encoding = parts
        .headers
        .get_all(header::CONTENT_ENCODING)
        .iter()
        .all(|value| value.as_bytes().eq_ignore_ascii_case(b"identity"));
    let head_content_length = if is_head {
        validated_head_content_length(&parts.headers)?
    } else {
        None
    };
    let known_length_exceeds_budget = !is_head
        && parts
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
    if is_head || body.is_end_stream() {
        if let Some(cl) = head_content_length {
            parts.headers.insert(header::CONTENT_LENGTH, cl);
        }
        metadata.metadata.outcome = "completed".into();
        return Ok(Response::from_parts(parts, Body::empty()));
    }
    let retained = secrets
        .iter()
        .map(|secret| secret.len().saturating_sub(1))
        .max()
        .unwrap_or(0);
    let no_newline_in_secrets = secrets.iter().all(|secret| !secret.contains(&b'\n'));
    let state = ResponseStream {
        data: body.into_data_stream(),
        pending: Zeroizing::new(Vec::new()),
        secrets,
        no_newline_in_secrets,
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
                let effective_retain = if state.no_newline_in_secrets {
                    let tail_after_nl = state
                        .pending
                        .iter()
                        .rev()
                        .position(|&b| b == b'\n')
                        .unwrap_or(state.pending.len());
                    state.retained.min(tail_after_nl)
                } else {
                    state.retained
                };
                let count = state.pending.len().saturating_sub(effective_retain);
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

pub(super) enum DispatchFailure {
    PayloadTooLarge,
    Domain(DomainError),
}

impl From<DomainError> for DispatchFailure {
    fn from(value: DomainError) -> Self {
        Self::Domain(value)
    }
}

#[allow(clippy::too_many_arguments)]
pub(super) async fn dispatch_request(
    state: &crate::AppState,
    app: &Application,
    target: &Target,
    access: &crate::connection_lifecycle::ConnectionAccess<'_>,
    client_auth: ClientHttpAuthSource,
    request: Request<Incoming>,
    auth_timeout: Duration,
    duration: Duration,
    audit: &mut Option<RequestAudit>,
) -> Result<Response<Body>, DispatchFailure> {
    if access.invalidated().await.is_some() {
        if let Some(a) = audit {
            a.set_outcome("access_revoked");
        }
        return Err(DomainError::capability_denied("HTTP application access expired").into());
    }
    let auth = OutboundHttpAuth::from_application(app)?;
    let max_request = app.config["max_request_bytes"]
        .as_u64()
        .unwrap_or(8 * 1024 * 1024) as usize;
    let max_response = app.config["max_response_bytes"]
        .as_u64()
        .unwrap_or(32 * 1024 * 1024) as usize;

    if let OutboundHttpAuth::TokenExchange(spec) = &auth {
        if request
            .body()
            .size_hint()
            .exact()
            .is_some_and(|n| n > max_request as u64)
        {
            if let Some(a) = audit {
                a.set_outcome("request_limit");
            }
            return Err(DispatchFailure::PayloadTooLarge);
        }
        let dialer = crate::native_routing::dialer(state, app.workspace_id).await?;
        let exchanged = state
            .token_exchange()
            .acquire_token(state, app, spec, target, &dialer, auth_timeout, false)
            .await?;
        let tls_client = if app.credential_bindings.contains_key("tls_client") {
            state
                .resolved_application_secrets(app)
                .await?
                .remove("tls_client")
        } else {
            None
        };
        let plan = RequestPlan::build_with_client_auth(
            app,
            &target.endpoint,
            request.method(),
            request.uri(),
            request.headers(),
            None,
            None,
            Some(&exchanged),
            client_auth,
            OffsetDateTime::now_utc(),
            |outcome| {
                if let Some(a) = audit {
                    a.set_outcome(outcome);
                }
            },
        )?;
        let stream = tokio::time::timeout(auth_timeout, connect(app, target, &dialer, tls_client))
            .await
            .map_err(|_| super::unavailable().at_connection_stage(ConnectionStage::Timeout))??;
        let resp = forward(
            request,
            plan,
            stream,
            max_request,
            max_response,
            duration,
            audit,
        )
        .await
        .map_err(DispatchFailure::Domain)?;
        if resp.status() == StatusCode::UNAUTHORIZED {
            state
                .token_exchange()
                .invalidate_on_unauthorized(&exchanged.cache_key, exchanged.generation)
                .await;
        }
        return Ok(resp);
    }

    match auth.payload_requirement() {
        PayloadRequirement::StreamPassthrough => {
            let aws_chunked_len = if auth.supports_aws_chunked_streaming() {
                match detect_aws_chunked_decoded_length(request.headers(), max_request) {
                    Ok(v) => v,
                    Err(err) => {
                        if let Some(a) = audit {
                            match &err {
                                DispatchFailure::PayloadTooLarge => a.set_outcome("request_limit"),
                                DispatchFailure::Domain(_) => a.set_outcome("request_invalid"),
                            }
                        }
                        return Err(err);
                    }
                }
            } else {
                None
            };
            if aws_chunked_len.is_none()
                && request
                    .body()
                    .size_hint()
                    .exact()
                    .is_some_and(|n| n > max_request as u64)
            {
                if let Some(a) = audit {
                    a.set_outcome("request_limit");
                }
                return Err(DispatchFailure::PayloadTooLarge);
            }
            let mut cleaned_headers;
            let effective_headers = if aws_chunked_len.is_some() {
                cleaned_headers = request.headers().clone();
                strip_aws_chunked_framing_headers(&mut cleaned_headers);
                &cleaned_headers
            } else {
                request.headers()
            };
            let mut material = state.resolved_application_secrets(app).await?;
            let mut plan = RequestPlan::build_with_client_auth(
                app,
                &target.endpoint,
                request.method(),
                request.uri(),
                effective_headers,
                None,
                material.remove("primary"),
                None,
                client_auth,
                OffsetDateTime::now_utc(),
                |outcome| {
                    if let Some(a) = audit {
                        a.set_outcome(outcome);
                    }
                },
            )?;
            if let Some(decoded_len) = aws_chunked_len {
                plan.headers.insert(
                    header::CONTENT_LENGTH,
                    HeaderValue::from_str(&decoded_len.to_string())
                        .map_err(|_| DomainError::internal())?,
                );
            }
            let dialer = crate::native_routing::dialer(state, app.workspace_id).await?;
            let stream = tokio::time::timeout(
                auth_timeout,
                connect(app, target, &dialer, material.remove("tls_client")),
            )
            .await
            .map_err(|_| super::unavailable().at_connection_stage(ConnectionStage::Timeout))??;
            if let Some(decoded_len) = aws_chunked_len {
                forward_aws_chunked(
                    request,
                    plan,
                    decoded_len,
                    stream,
                    max_request,
                    max_response,
                    duration,
                    audit,
                )
                .await
                .map_err(DispatchFailure::Domain)
            } else {
                forward(
                    request,
                    plan,
                    stream,
                    max_request,
                    max_response,
                    duration,
                    audit,
                )
                .await
                .map_err(DispatchFailure::Domain)
            }
        }
        PayloadRequirement::ReadOnlyBuffer | PayloadRequirement::MutateJsonBody => {
            let buf_limit = max_request.min(MAX_BUFFERED_REQUEST_BYTES);
            let aws_chunked_len = detect_aws_chunked_decoded_length(request.headers(), buf_limit)
                .inspect_err(|err| {
                if let Some(a) = audit {
                    match err {
                        DispatchFailure::PayloadTooLarge => a.set_outcome("request_limit"),
                        DispatchFailure::Domain(_) => a.set_outcome("request_invalid"),
                    }
                }
            })?;
            let (mut parts, incoming) = request.into_parts();
            // Allow small framing overhead for aws-chunked headers/signatures when buffered.
            let wire_limit = if aws_chunked_len.is_some() {
                buf_limit.saturating_add(1024 * 1024)
            } else {
                buf_limit
            };
            let raw_collected = match Limited::new(incoming, wire_limit).collect().await {
                Ok(c) => c.to_bytes(),
                Err(_) => return Err(DispatchFailure::PayloadTooLarge),
            };
            let collected = if let Some(decoded_len) = aws_chunked_len {
                strip_aws_chunked_framing_headers(&mut parts.headers);
                let mut parser = AwsChunkedParser::new(decoded_len, buf_limit);
                let mut out = Vec::with_capacity(decoded_len.min(64 * 1024));
                if let Err(reason) = parser
                    .feed(&raw_collected, &mut out)
                    .and_then(|()| parser.finish())
                {
                    if let Some(a) = audit {
                        a.set_outcome("request_invalid");
                    }
                    return Err(invalid(reason).into());
                }
                Bytes::from(out)
            } else {
                raw_collected
            };
            if let Some(a) = audit {
                a.uploaded.store(collected.len() as u64, Ordering::Relaxed);
            }
            let mut material = state.resolved_application_secrets(app).await?;
            let plan = RequestPlan::build_with_client_auth(
                app,
                &target.endpoint,
                &parts.method,
                &parts.uri,
                &parts.headers,
                Some(&collected),
                material.remove("primary"),
                None,
                client_auth,
                OffsetDateTime::now_utc(),
                |outcome| {
                    if let Some(a) = audit {
                        a.set_outcome(outcome);
                    }
                },
            )?;
            let final_body = plan.mutated_body.clone().unwrap_or(collected);
            if let Some(a) = audit {
                a.uploaded.store(final_body.len() as u64, Ordering::Relaxed);
            }
            let dialer = crate::native_routing::dialer(state, app.workspace_id).await?;
            let stream = tokio::time::timeout(
                auth_timeout,
                connect(app, target, &dialer, material.remove("tls_client")),
            )
            .await
            .map_err(|_| super::unavailable().at_connection_stage(ConnectionStage::Timeout))??;
            forward_buffered(
                parts.method,
                final_body,
                plan,
                stream,
                max_response,
                duration,
                audit,
            )
            .await
            .map_err(DispatchFailure::Domain)
        }
    }
}

pub(super) async fn forward_buffered(
    method: Method,
    body_bytes: Bytes,
    plan: RequestPlan,
    stream: Box<dyn ConnectionStream>,
    max_response: usize,
    duration: Duration,
    audit: &mut Option<RequestAudit>,
) -> Result<Response<Body>, DomainError> {
    let deadline = tokio::time::Instant::now() + duration;
    let RequestPlan {
        uri,
        mut headers,
        secrets,
        ..
    } = plan;
    set_buffered_content_length(&method, &body_bytes, &mut headers);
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
    let is_head = method == Method::HEAD;
    let mut outbound = Request::new(Body::from(body_bytes));
    *outbound.method_mut() = method;
    *outbound.uri_mut() = uri;
    *outbound.headers_mut() = headers;
    let response = match tokio::time::timeout_at(deadline, sender.send_request(outbound)).await {
        Ok(Ok(response)) => response,
        _ => return Err(upstream_failure()),
    };
    let (parts, body) = response.into_parts();
    stream_filtered_response(
        is_head,
        parts,
        body,
        secrets,
        max_response,
        deadline,
        connection,
        audit,
    )
}

#[allow(clippy::too_many_arguments)]
pub(super) async fn forward_aws_chunked(
    request: Request<Incoming>,
    plan: RequestPlan,
    declared_len: usize,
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
        ..
    } = plan;
    let (mut parts, incoming) = request.into_parts();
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
    let invalid_frame = Arc::new(AtomicBool::new(false));
    let invalid_flag = invalid_frame.clone();

    struct UnwrapState {
        data: BodyDataStream<Incoming>,
        parser: AwsChunkedParser,
        uploaded: Arc<AtomicU64>,
        invalid_flag: Arc<AtomicBool>,
        done: bool,
    }

    let unwrap_state = UnwrapState {
        data: incoming.into_data_stream(),
        parser: AwsChunkedParser::new(declared_len, max_request),
        uploaded,
        invalid_flag,
        done: false,
    };

    let decoded_stream = stream::try_unfold(unwrap_state, |mut st| async move {
        if st.done {
            return Ok(None);
        }
        loop {
            match st.data.try_next().await {
                Ok(Some(chunk)) => {
                    let mut out = Vec::with_capacity(chunk.len());
                    if let Err(reason) = st.parser.feed(&chunk, &mut out) {
                        st.invalid_flag.store(true, Ordering::Release);
                        return Err(io::Error::new(io::ErrorKind::InvalidData, reason));
                    }
                    if !out.is_empty() {
                        st.uploaded.fetch_add(out.len() as u64, Ordering::Relaxed);
                        return Ok(Some((Bytes::from(out), st)));
                    }
                }
                Ok(None) => {
                    st.done = true;
                    if let Err(reason) = st.parser.finish() {
                        st.invalid_flag.store(true, Ordering::Release);
                        return Err(io::Error::new(io::ErrorKind::InvalidData, reason));
                    }
                    return Ok(None);
                }
                Err(err) => {
                    return Err(io::Error::other(err));
                }
            }
        }
    });

    let is_head = parts.method == Method::HEAD;
    let outbound = Request::from_parts(parts, Body::from_stream(decoded_stream));
    let response = match tokio::time::timeout_at(deadline, sender.send_request(outbound)).await {
        Ok(Ok(response)) if !invalid_frame.load(Ordering::Acquire) => response,
        _ => {
            if invalid_frame.load(Ordering::Acquire) {
                if let Some(a) = audit {
                    a.set_outcome("request_invalid");
                }
                return Err(invalid("Invalid or truncated aws-chunked request stream"));
            }
            return Err(upstream_failure());
        }
    };
    let (parts, body) = response.into_parts();
    stream_filtered_response(
        is_head,
        parts,
        body,
        secrets,
        max_response,
        deadline,
        connection,
        audit,
    )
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
        ..
    } = plan;
    let (mut parts, body) = request.into_parts();
    parts.uri = uri;
    parts.headers = headers;
    // Preserve Hyper's already-validated exact body length when streaming through
    // `Limited<Incoming>`, whose `size_hint().exact()` is `None` and would otherwise
    // cause Hyper's HTTP/1.1 client to emit `Transfer-Encoding: chunked` (breaking
    // strict upstreams like S3/MinIO `DeleteObjects` and `CompleteMultipartUpload`).
    if let Some(exact_len) = body.size_hint().exact()
        && exact_len <= max_request as u64
        && !parts.headers.contains_key(header::CONTENT_LENGTH)
    {
        set_content_length_for_len(&parts.method, exact_len, &mut parts.headers);
    }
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
    let is_head = parts.method == Method::HEAD;
    let request = Request::from_parts(parts, body);
    let response = match tokio::time::timeout_at(deadline, sender.send_request(request)).await {
        Ok(Ok(response)) => response,
        _ => return Err(upstream_failure()),
    };
    let (parts, body) = response.into_parts();
    stream_filtered_response(
        is_head,
        parts,
        body,
        secrets,
        max_response,
        deadline,
        connection,
        audit,
    )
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
        mutated_body,
        secrets,
        ..
    } = plan;
    let outbound_body = mutated_body.unwrap_or(canonical_body);
    audit
        .uploaded
        .store(outbound_body.len() as u64, Ordering::Relaxed);
    set_buffered_content_length(&method, &outbound_body, &mut headers);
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
    let is_head = method == Method::HEAD;
    let mut outbound = Request::new(Body::from(outbound_body));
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
    let head_content_length = if is_head {
        validated_head_content_length(&parts.headers)?
    } else {
        None
    };
    let known_length_exceeds_budget = !is_head
        && parts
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
    if is_head {
        if let Some(cl) = head_content_length {
            parts.headers.insert(header::CONTENT_LENGTH, cl);
        }
        audit.downloaded = 0;
        audit.metadata.outcome = "completed".into();
        return Ok((Response::from_parts(parts, Body::empty()), 0));
    }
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
            let Some(client_auth) = verifier.authenticate_http(request.headers()) else {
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
            };
            let max_request = (app.config["max_request_bytes"]
                .as_u64()
                .unwrap_or(8 * 1024 * 1024) as usize)
                .min(MAX_BUFFERED_REQUEST_BYTES);
            let max_response = app.config["max_response_bytes"]
                .as_u64()
                .unwrap_or(32 * 1024 * 1024) as usize;
            let (mut parts, incoming_body) = request.into_parts();
            strip_volatile_client_signing_headers(&mut parts.headers);
            if client_auth == ClientHttpAuthSource::SdkSignatureCredential
                && let Ok(auth_cfg) = OutboundHttpAuth::from_application(app)
            {
                match align_sdk_bucket_uri(&auth_cfg, client_auth, &parts.uri, |outcome| {
                    request_audit.set_outcome(outcome);
                }) {
                    Ok(aligned) => parts.uri = aligned,
                    Err(error) => {
                        request_audit.rejected(error.code);
                        let failure = ApiError::new(error, request_id.to_string());
                        let _ = request_audit.finish().await;
                        return Ok::<_, std::convert::Infallible>(failure.into_response());
                    }
                }
            }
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
                let dialer = crate::native_routing::dialer(state, app.workspace_id).await?;
                let auth = OutboundHttpAuth::from_application(app)?;
                let mut material = state.resolved_application_secrets(app).await?;
                let exchanged = if let OutboundHttpAuth::TokenExchange(spec) = &auth {
                    Some(
                        state
                            .token_exchange()
                            .acquire_token(state, app, spec, target, &dialer, auth_timeout, false)
                            .await?,
                    )
                } else {
                    None
                };
                let plan = RequestPlan::build_with_body_and_clock(
                    app,
                    &target.endpoint,
                    &parts.method,
                    &canonical_uri,
                    &parts.headers,
                    Some(&canonical_body),
                    if exchanged.is_some() {
                        None
                    } else {
                        material.remove("primary")
                    },
                    exchanged.as_ref(),
                    OffsetDateTime::now_utc(),
                    |outcome| {
                        request_audit.set_outcome(outcome);
                    },
                )?;
                let stream = tokio::time::timeout(
                    auth_timeout,
                    connect(app, target, &dialer, material.remove("tls_client")),
                )
                .await
                .map_err(|_| {
                    super::unavailable().at_connection_stage(ConnectionStage::Timeout)
                })??;
                let res = forward_guarded(
                    parts.method,
                    canonical_body,
                    plan,
                    stream,
                    max_response,
                    lifetime.unwrap_or(Duration::from_secs(300)),
                    &response_fields,
                    &mut request_audit,
                )
                .await;
                if let (Ok((resp, _)), Some(ex)) = (&res, &exchanged)
                    && resp.status() == StatusCode::UNAUTHORIZED
                {
                    state
                        .token_exchange()
                        .invalidate_on_unauthorized(&ex.cache_key, ex.generation)
                        .await;
                }
                res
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
            assert_eq!(plan.headers[header::HOST], "api.example.test");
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

    #[test]
    fn host_header_elides_default_ports_and_preserves_custom_ports_and_ipv6() {
        let https_default = NetworkEndpoint {
            host: "api.example.test".into(),
            port: 443,
        };
        assert_eq!(
            host_header_value("https", &https_default),
            "api.example.test"
        );
        assert_eq!(
            host_header_value("http", &https_default),
            "api.example.test:443"
        );

        let http_default = NetworkEndpoint {
            host: "api.example.test".into(),
            port: 80,
        };
        assert_eq!(host_header_value("http", &http_default), "api.example.test");
        assert_eq!(
            host_header_value("https", &http_default),
            "api.example.test:80"
        );

        let ipv6 = NetworkEndpoint {
            host: "2001:db8::1".into(),
            port: 443,
        };
        assert_eq!(host_header_value("https", &ipv6), "[2001:db8::1]");
        let ipv6_custom = NetworkEndpoint {
            host: "2001:db8::1".into(),
            port: 8443,
        };
        assert_eq!(
            host_header_value("https", &ipv6_custom),
            "[2001:db8::1]:8443"
        );
    }

    #[tokio::test]
    async fn check_transmits_exact_planned_method_and_forward_buffered_sets_zero_content_length() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let app = test_http_app(serde_json::json!({
            "scheme": "https",
            "allowed_path_prefix": "/v1",
            "allowed_methods": "GET,POST"
        }));
        let allowed = AllowedMethods::parse(app.config["allowed_methods"].as_str()).unwrap();
        assert_eq!(allowed.read_only_probe_method(), Some(Method::GET));

        let uri: Uri = "/v1".parse().unwrap();
        let plan = RequestPlan::build(
            &app,
            &test_target(),
            &Method::GET,
            &uri,
            &HeaderMap::new(),
            None,
        )
        .unwrap();
        assert_eq!(plan.method, Method::GET);

        let (proxy_io, mut fake_up) = tokio::io::duplex(4096);
        let upstream_capture = tokio::spawn(async move {
            let mut buf = vec![0u8; 1024];
            let n = fake_up.read(&mut buf).await.unwrap();
            let req_str = String::from_utf8_lossy(&buf[..n]).into_owned();
            fake_up
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n")
                .await
                .unwrap();
            req_str
        });
        check(plan, Box::new(proxy_io)).await.unwrap();
        let wire_req = upstream_capture.await.unwrap();
        assert!(
            wire_req.starts_with("GET /v1 HTTP/1.1\r\n"),
            "expected GET probe matching RequestPlan, got: {wire_req}"
        );

        // 0-byte buffered POST writes deterministic Content-Length: 0.
        let post_plan = RequestPlan::build(
            &app,
            &test_target(),
            &Method::POST,
            &uri,
            &HeaderMap::new(),
            None,
        )
        .unwrap();
        let (buf_io, mut fake_post_up) = tokio::io::duplex(4096);
        let post_capture = tokio::spawn(async move {
            let mut buf = vec![0u8; 1024];
            let n = fake_post_up.read(&mut buf).await.unwrap();
            let req_str = String::from_utf8_lossy(&buf[..n]).into_owned();
            fake_post_up
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
                .await
                .unwrap();
            req_str
        });
        let mut audit = Some(RequestAudit::start(
            ActivityEmitter::disabled("http"),
            &app,
            &Method::POST,
            &uri,
        ));
        let resp = forward_buffered(
            Method::POST,
            Bytes::new(),
            post_plan,
            Box::new(buf_io),
            1024 * 1024,
            Duration::from_secs(5),
            &mut audit,
        )
        .await
        .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let wire_post = post_capture.await.unwrap();
        assert!(
            wire_post
                .to_ascii_lowercase()
                .contains("\r\ncontent-length: 0\r\n"),
            "expected Content-Length: 0 on empty buffered POST, got: {wire_post}"
        );
    }

    #[tokio::test]
    async fn long_jwt_token_streams_small_sse_events_immediately_while_blocking_cross_chunk_echo() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let app = test_http_app(serde_json::json!({
            "scheme": "https",
            "allowed_path_prefix": "/v1",
            "authentication": "bearer"
        }));
        let long_jwt = format!(
            "eyJhbGciOiJSUzI1NiIsInR5cCI6IkpXVCJ9.{}.{}",
            "aB3dE5fG7hJ9kL1mN3pQ5rS7tU9vW1xY".repeat(70),
            "SIG_UNIQUE_TAIL_9876543210_ABCDEFGHIJKLMNOPQRSTUVWXYZ_0123456789abcd"
        );
        assert!(long_jwt.len() > 2300);

        let uri: Uri = "/v1/stream".parse().unwrap();
        let plan = RequestPlan::build(
            &app,
            &test_target(),
            &Method::POST,
            &uri,
            &HeaderMap::new(),
            Some(CredentialData::Token {
                secret: long_jwt.clone(),
            }),
        )
        .unwrap();
        assert!(
            plan.secrets.iter().all(|s| s.len() <= 64),
            "all echo needles must be bounded to <= 64 bytes"
        );

        let (proxy_io, mut fake_up) = tokio::io::duplex(4096);
        let (ack_tx, ack_rx) = tokio::sync::oneshot::channel::<()>();
        let upstream_sse = tokio::spawn(async move {
            let mut buf = [0u8; 4096];
            let _ = fake_up.read(&mut buf).await;
            fake_up
                .write_all(
                    b"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nTransfer-Encoding: chunked\r\n\r\n",
                )
                .await
                .unwrap();
            let event1 = b"data: {\"delta\":\"hi\"}\n\n";
            fake_up
                .write_all(format!("{:x}\r\n", event1.len()).as_bytes())
                .await
                .unwrap();
            fake_up.write_all(event1).await.unwrap();
            fake_up.write_all(b"\r\n").await.unwrap();
            fake_up.flush().await.unwrap();

            // Wait until the downstream caller actually receives event1 BEFORE closing stream!
            ack_rx.await.unwrap();
            fake_up.write_all(b"0\r\n\r\n").await.unwrap();
            fake_up.shutdown().await.unwrap();
        });

        let mut audit = Some(RequestAudit::start(
            ActivityEmitter::disabled("http"),
            &app,
            &Method::POST,
            &uri,
        ));
        let resp = forward_buffered(
            Method::POST,
            Bytes::from_static(b"{}"),
            plan,
            Box::new(proxy_io),
            1024 * 1024,
            Duration::from_secs(5),
            &mut audit,
        )
        .await
        .unwrap();

        let mut body_stream = resp.into_body().into_data_stream();
        let first_chunk = tokio::time::timeout(Duration::from_millis(500), body_stream.try_next())
            .await
            .expect("small SSE event must flush immediately without waiting for 2 KiB buffer")
            .unwrap()
            .expect("expected first SSE chunk");
        assert_eq!(&first_chunk[..], b"data: {\"delta\":\"hi\"}\n\n");
        let _ = ack_tx.send(());
        let _ = upstream_sse.await;

        // Now verify cross-chunk echo of the JWT tail signature is still caught and blocked!
        let plan2 = RequestPlan::build(
            &app,
            &test_target(),
            &Method::POST,
            &uri,
            &HeaderMap::new(),
            Some(CredentialData::Token {
                secret: long_jwt.clone(),
            }),
        )
        .unwrap();
        let tail = &long_jwt.as_bytes()[long_jwt.len() - 64..];
        let (part_a_slice, part_b_slice) = tail.split_at(31);
        let part_a = part_a_slice.to_vec();
        let part_b = part_b_slice.to_vec();
        let (proxy_io2, mut fake_up2) = tokio::io::duplex(4096);
        tokio::spawn(async move {
            let mut buf = [0u8; 4096];
            let _ = fake_up2.read(&mut buf).await;
            fake_up2
                .write_all(
                    b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nTransfer-Encoding: chunked\r\n\r\n",
                )
                .await
                .unwrap();
            fake_up2
                .write_all(format!("{:x}\r\n", part_a.len()).as_bytes())
                .await
                .unwrap();
            fake_up2.write_all(&part_a).await.unwrap();
            fake_up2.write_all(b"\r\n").await.unwrap();
            fake_up2
                .write_all(format!("{:x}\r\n", part_b.len()).as_bytes())
                .await
                .unwrap();
            fake_up2.write_all(&part_b).await.unwrap();
            fake_up2.write_all(b"\r\n0\r\n\r\n").await.unwrap();
        });
        let mut audit2 = Some(RequestAudit::start(
            ActivityEmitter::disabled("http"),
            &app,
            &Method::POST,
            &uri,
        ));
        let resp2 = forward_buffered(
            Method::POST,
            Bytes::from_static(b"{}"),
            plan2,
            Box::new(proxy_io2),
            1024 * 1024,
            Duration::from_secs(5),
            &mut audit2,
        )
        .await
        .unwrap();
        let collect_res = resp2.into_body().collect().await;
        assert!(
            collect_res.is_err(),
            "cross-chunk echo of long JWT signature slice must abort the response stream"
        );
    }

    #[tokio::test]
    async fn cloud_request_signing_streams_unsigned_s3_and_buffers_hashed_volcengine_v4() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        // 1. S3 UNSIGNED-PAYLOAD streaming passthrough + STS session_token + read-only probe eligibility
        let s3_app = test_http_app(serde_json::json!({
            "scheme": "https",
            "host": "my-bucket.s3.us-east-1.amazonaws.com",
            "port": 443,
            "allowed_path_prefix": "/",
            "authentication": "request_signing",
            "request_signing": {
                "dialect": "s3_sigv4",
                "region": "us-east-1",
                "payload_signing": "unsigned_payload"
            }
        }));
        let s3_auth = OutboundHttpAuth::from_application(&s3_app).unwrap();
        assert_eq!(
            s3_auth.payload_requirement(),
            PayloadRequirement::StreamPassthrough
        );
        assert!(!s3_auth.prefers_tls_only_default_probe());

        let put_uri: Uri = "/uploads/chunk.bin".parse().unwrap();
        let mut in_headers = HeaderMap::new();
        in_headers.insert(
            header::CONTENT_TYPE,
            HeaderValue::from_static("application/octet-stream"),
        );
        in_headers.insert(header::CONTENT_LENGTH, HeaderValue::from_static("11"));
        // Stale client signing headers must be stripped and overwritten by gateway signing:
        in_headers.insert(
            axum::http::HeaderName::from_static("x-amz-security-token"),
            HeaderValue::from_static("spoofed-token"),
        );
        let s3_plan = RequestPlan::build_with_body_and_clock(
            &s3_app,
            &NetworkEndpoint {
                host: "my-bucket.s3.us-east-1.amazonaws.com".into(),
                port: 443,
            },
            &Method::PUT,
            &put_uri,
            &in_headers,
            None,
            Some(CredentialData::AccessKey {
                access_key_id: "AKIAIOSFODNN7EXAMPLE".into(),
                secret_access_key: "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY".into(),
                session_token: Some("STS_REAL_SESSION_TOKEN".into()),
            }),
            None,
            OffsetDateTime::from_unix_timestamp(1_700_000_000).unwrap(),
            |_| {},
        )
        .unwrap();
        assert_eq!(s3_plan.headers["x-amz-content-sha256"], "UNSIGNED-PAYLOAD");
        assert_eq!(
            s3_plan.headers["x-amz-security-token"],
            "STS_REAL_SESSION_TOKEN"
        );
        assert!(
            s3_plan.headers[header::AUTHORIZATION]
                .to_str()
                .unwrap()
                .starts_with("AWS4-HMAC-SHA256 Credential=AKIAIOSFODNN7EXAMPLE/")
        );

        // 2. Volcengine OpenAPI V4 (`volcSMS`, POST-only) uses ReadOnlyBuffer + TLS-only default probe
        let sms_app = test_http_app(serde_json::json!({
            "scheme": "https",
            "host": "sms.volcengineapi.com",
            "port": 443,
            "allowed_path_prefix": "/",
            "allowed_methods": "POST",
            "authentication": "request_signing",
            "request_signing": {
                "dialect": "volcengine_v4",
                "region": "cn-north-1",
                "service": "volcSMS",
                "payload_signing": "hashed"
            }
        }));
        let sms_auth = OutboundHttpAuth::from_application(&sms_app).unwrap();
        assert_eq!(
            sms_auth.payload_requirement(),
            PayloadRequirement::ReadOnlyBuffer
        );
        assert!(!sms_auth.prefers_tls_only_default_probe());
        assert_eq!(
            AllowedMethods::parse(sms_app.config["allowed_methods"].as_str())
                .unwrap()
                .read_only_probe_method(),
            None
        );

        let sms_uri: Uri = "/?Action=SendSms&Version=2020-01-01".parse().unwrap();
        let sms_body = Bytes::from_static(br#"{"SmsAccount":"acc1"}"#);
        let mut sms_headers = HeaderMap::new();
        sms_headers.insert(
            header::CONTENT_TYPE,
            HeaderValue::from_static("application/json"),
        );
        let sms_plan = RequestPlan::build_with_body_and_clock(
            &sms_app,
            &NetworkEndpoint {
                host: "sms.volcengineapi.com".into(),
                port: 443,
            },
            &Method::POST,
            &sms_uri,
            &sms_headers,
            Some(&sms_body),
            Some(CredentialData::AccessKey {
                access_key_id: "AKLTVOLC123".into(),
                secret_access_key: "SKVOLCSECRET456".into(),
                session_token: None,
            }),
            None,
            OffsetDateTime::from_unix_timestamp(1_700_000_000).unwrap(),
            |_| {},
        )
        .unwrap();

        let (proxy_io, mut fake_up) = tokio::io::duplex(4096);
        let up_task = tokio::spawn(async move {
            let mut buf = vec![0u8; 2048];
            let n = fake_up.read(&mut buf).await.unwrap();
            let req = String::from_utf8_lossy(&buf[..n]).into_owned();
            fake_up
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 2\r\n\r\n{}")
                .await
                .unwrap();
            req
        });
        let mut audit = Some(RequestAudit::start(
            ActivityEmitter::disabled("http"),
            &sms_app,
            &Method::POST,
            &sms_uri,
        ));
        let resp = forward_buffered(
            Method::POST,
            sms_body.clone(),
            sms_plan,
            Box::new(proxy_io),
            1024 * 1024,
            Duration::from_secs(5),
            &mut audit,
        )
        .await
        .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let wire = up_task.await.unwrap();
        assert!(wire.starts_with("POST /?Action=SendSms&Version=2020-01-01 HTTP/1.1\r\n"));
        assert!(
            wire.contains("HMAC-SHA256 Credential=AKLTVOLC123/20231114/cn-north-1/volcSMS/request")
        );
        assert!(wire.to_ascii_lowercase().contains(&format!(
            "x-content-sha256: {}",
            super::super::http_signing::sha256_hex(&sms_body)
        )));
    }

    #[cfg(feature = "experimental-approval")]
    #[tokio::test]
    async fn guarded_feishu_signed_webhook_evaluates_raw_json_before_mutating_body_and_blocks_sign_echo()
     {
        use base64::{Engine, engine::general_purpose::STANDARD};
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use veilway_approval::{
            ApprovalDecisionChoice, ApprovalPrincipal, ApprovalRuntime, ConnectionScopeKind,
            ExperimentalApprovalConfig, GuardPolicy, HttpGuardEvaluation, HttpGuardPolicy,
            HttpRouteRule, PermissionRules, UpdateExperimentalApprovalSettings,
        };

        let runtime = ApprovalRuntime::lazy_in_memory(None, None);
        runtime
            .update_settings(&UpdateExperimentalApprovalSettings {
                enabled: Some(true),
                ai_enabled: None,
                endpoint_url: None,
                model: None,
                api_key: None,
                clear_api_key: false,
                include_redacted_summary: None,
            })
            .await
            .unwrap();

        let owner = ApprovalPrincipal {
            issuer: "local".into(),
            subject: "owner@example.test".into(),
        };
        let guard_cfg = ExperimentalApprovalConfig {
            enabled: true,
            // Allowlist ONLY business fields `msg_type` and `text` (NOT `timestamp` or `sign`!):
            // if signing happened before guard evaluation, `validate_flat_json_body` would reject it!
            policy: Some(GuardPolicy::HttpRoutes(HttpGuardPolicy {
                routes: vec![HttpRouteRule {
                    method: "POST".into(),
                    path: "/open-apis/bot/v2/hook/test".into(),
                    query_fields: vec![],
                    request_fields: vec!["msg_type".into(), "text".into()],
                    response_fields: vec!["code".into(), "msg".into()],
                }],
            })),
            rules: PermissionRules {
                deny: vec![],
                approve: vec!["post".into()],
                ai: false,
            },
            template_binding: None,
            owner: Some(owner.clone()),
        };

        let app = test_http_app(serde_json::json!({
            "scheme": "https",
            "host": "open.feishu.cn",
            "port": 443,
            "allowed_path_prefix": "/open-apis/bot/v2/hook/test",
            "allowed_methods": "POST",
            "authentication": "request_signing",
            "request_signing": {
                "dialect": "feishu_bot_sign"
            },
            "experimental_approval": guard_cfg
        }));

        let (guarded_ctx, policy_enum) = runtime
            .prepare_guarded_session(
                &app,
                uuid::Uuid::new_v4(),
                app.workspace_id,
                Some(owner.clone()),
                owner.clone(),
                "dev-test".into(),
                ConnectionScopeKind::Personal,
                Arc::new(|| Box::pin(async { None })),
            )
            .await
            .unwrap();
        let GuardPolicy::HttpRoutes(http_policy) = policy_enum else {
            panic!("expected HttpRoutes policy");
        };

        // Spawn human approver verifying pending summary sees ONLY raw business JSON (no timestamp/sign)
        let rt_approver = runtime.clone();
        let approver_owner = owner.clone();
        let approver_task = tokio::spawn(async move {
            for _ in 0..50 {
                let pending = rt_approver.queue().list_for_approver(&approver_owner, &[]);
                if let Some(item) = pending.first() {
                    assert!(!item.summary.contains("sign"));
                    assert!(!item.summary.contains("timestamp"));
                    rt_approver
                        .queue()
                        .decide(
                            item.id,
                            &approver_owner,
                            false,
                            ApprovalDecisionChoice::AllowOnce,
                        )
                        .unwrap();
                    return;
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
            panic!("expected pending approval request");
        });

        let uri: Uri = "/open-apis/bot/v2/hook/test".parse().unwrap();
        let mut req_headers = HeaderMap::new();
        req_headers.insert(
            header::CONTENT_TYPE,
            HeaderValue::from_static("application/json"),
        );
        let raw_body = Bytes::from_static(br#"{"msg_type":"text","text":"deploy ok"}"#);
        let eval = veilway_approval::guards::http::evaluate_request(
            &guarded_ctx,
            &http_policy,
            &Method::POST,
            &uri,
            &req_headers,
            &raw_body,
        )
        .await;
        approver_task.await.unwrap();

        let HttpGuardEvaluation::Allowed {
            canonical_uri,
            canonical_body,
            response_fields,
            ..
        } = eval
        else {
            panic!("expected raw Feishu JSON request to pass HttpGuardPolicy");
        };

        let fixed_now = OffsetDateTime::from_unix_timestamp(1_700_000_123).unwrap();
        let bot_secret = "FEISHU_GUARDED_BOT_SECRET_XYZ";
        let expected_sign = STANDARD.encode(super::super::http_signing::hmac_sha256(
            format!("1700000123\n{bot_secret}").as_bytes(),
            b"",
        ));

        // 1. Post-approval signing & forwarding delivers mutated JSON with valid timestamp + sign + Content-Length:
        let plan = RequestPlan::build_with_body_and_clock(
            &app,
            &NetworkEndpoint {
                host: "open.feishu.cn".into(),
                port: 443,
            },
            &Method::POST,
            &canonical_uri,
            &req_headers,
            Some(&canonical_body),
            Some(CredentialData::Token {
                secret: bot_secret.into(),
            }),
            None,
            fixed_now,
            |_| {},
        )
        .unwrap();

        let (proxy_io, mut fake_up) = tokio::io::duplex(4096);
        let up_task = tokio::spawn(async move {
            let mut buf = vec![0u8; 2048];
            let n = fake_up.read(&mut buf).await.unwrap();
            let wire = String::from_utf8_lossy(&buf[..n]).into_owned();
            let resp_body = br#"{"code":0,"msg":"ok"}"#;
            fake_up
                .write_all(
                    format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n",
                        resp_body.len()
                    )
                    .as_bytes(),
                )
                .await
                .unwrap();
            fake_up.write_all(resp_body).await.unwrap();
            wire
        });
        let mut audit = RequestAudit::start(
            ActivityEmitter::disabled("http"),
            &app,
            &Method::POST,
            &canonical_uri,
        );
        let (resp, _) = forward_guarded(
            Method::POST,
            canonical_body.clone(),
            plan,
            Box::new(proxy_io),
            1024 * 1024,
            Duration::from_secs(5),
            &response_fields,
            &mut audit,
        )
        .await
        .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let wire = up_task.await.unwrap();
        let (_, body_part) = wire.split_once("\r\n\r\n").unwrap();
        let sent_json: serde_json::Value = serde_json::from_str(body_part).unwrap();
        assert_eq!(sent_json["msg_type"], "text");
        assert_eq!(sent_json["text"], "deploy ok");
        assert_eq!(sent_json["timestamp"], "1700000123");
        assert_eq!(sent_json["sign"], expected_sign);
        assert!(
            wire.to_ascii_lowercase()
                .contains(&format!("content-length: {}\r\n", body_part.len()))
        );

        // 2. If upstream attempts to echo the 1-hour capability `sign` value, response echo blocker aborts with 503!
        let plan_echo = RequestPlan::build_with_body_and_clock(
            &app,
            &NetworkEndpoint {
                host: "open.feishu.cn".into(),
                port: 443,
            },
            &Method::POST,
            &canonical_uri,
            &req_headers,
            Some(&canonical_body),
            Some(CredentialData::Token {
                secret: bot_secret.into(),
            }),
            None,
            fixed_now,
            |_| {},
        )
        .unwrap();
        let (proxy_io2, mut fake_up2) = tokio::io::duplex(4096);
        let leaked_resp = format!(r#"{{"code":0,"msg":"echoed {expected_sign}"}}"#);
        tokio::spawn(async move {
            let mut buf = vec![0u8; 2048];
            let _ = fake_up2.read(&mut buf).await;
            fake_up2
                .write_all(
                    format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{leaked_resp}",
                        leaked_resp.len()
                    )
                    .as_bytes(),
                )
                .await
                .unwrap();
        });
        let mut audit2 = RequestAudit::start(
            ActivityEmitter::disabled("http"),
            &app,
            &Method::POST,
            &canonical_uri,
        );
        let err = forward_guarded(
            Method::POST,
            canonical_body,
            plan_echo,
            Box::new(proxy_io2),
            1024 * 1024,
            Duration::from_secs(5),
            &response_fields,
            &mut audit2,
        )
        .await
        .expect_err("echoing Feishu `sign` must trigger credential_echo_blocked");
        assert_eq!(err.code, ErrorCode::UpstreamUnavailable);
        assert_eq!(audit2.metadata.outcome, "credential_echo_blocked");
    }

    #[test]
    fn aws_chunked_parser_unwraps_split_frames_and_trailers_and_rejects_truncation_or_overflow() {
        // 1. Byte-by-byte streaming feed with multiple chunks + CRC32 trailer block
        let raw_stream = concat!(
            "5;chunk-signature=1111111111111111111111111111111111111111111111111111111111111111\r\n",
            "hello\r\n",
            "6;chunk-signature=2222222222222222222222222222222222222222222222222222222222222222\r\n",
            " world\r\n",
            "0;chunk-signature=3333333333333333333333333333333333333333333333333333333333333333\r\n",
            "x-amz-checksum-crc32: AAAAAA==\r\n",
            "x-amz-trailer-signature: 4444444444444444\r\n",
            "\r\n"
        )
        .as_bytes();
        let mut parser = AwsChunkedParser::new(11, 1024);
        let mut out = Vec::new();
        for byte in raw_stream {
            parser.feed(std::slice::from_ref(byte), &mut out).unwrap();
        }
        parser.finish().unwrap();
        assert_eq!(out, b"hello world");

        // 2. Truncated stream (missing terminal 0-size chunk) fails finish()
        let truncated = b"5;chunk-signature=aa\r\nhello\r\n";
        let mut p_trunc = AwsChunkedParser::new(5, 1024);
        let mut out_trunc = Vec::new();
        p_trunc.feed(truncated, &mut out_trunc).unwrap();
        assert!(p_trunc.finish().is_err());

        // 3. Declared length mismatch at terminal chunk fails feed()
        let mismatch = b"5;chunk-signature=aa\r\nhello\r\n0;chunk-signature=bb\r\n\r\n";
        let mut p_mismatch = AwsChunkedParser::new(6, 1024);
        assert!(p_mismatch.feed(mismatch, &mut Vec::new()).is_err());

        // 4. Pre-connection decoded-content-length > max_request returns PayloadTooLarge
        let mut hdrs = HeaderMap::new();
        hdrs.insert(
            axum::http::HeaderName::from_static("x-amz-content-sha256"),
            HeaderValue::from_static("STREAMING-AWS4-HMAC-SHA256-PAYLOAD"),
        );
        hdrs.insert(
            axum::http::HeaderName::from_static("x-amz-decoded-content-length"),
            HeaderValue::from_static("1048577"),
        );
        assert!(matches!(
            detect_aws_chunked_decoded_length(&hdrs, 1024 * 1024),
            Err(DispatchFailure::PayloadTooLarge)
        ));
    }

    #[tokio::test]
    async fn sdk_path_style_s3_and_tos_requests_strip_bound_bucket_block_cross_bucket_and_resign_aws_chunked_uploads()
     {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let tunnel_secret = "vw_tunnel_ephemeral_secret_token_123456";
        let verifier = super::super::client_auth::test_verifier(tunnel_secret.as_bytes());
        let app = test_http_app(serde_json::json!({
            "scheme": "https",
            "host": "geo-assets.tos-cn-beijing.volces.com",
            "port": 443,
            "allowed_path_prefix": "/reports",
            "authentication": "request_signing",
            "request_signing": {
                "dialect": "volcengine_tos",
                "region": "cn-beijing",
                "payload_signing": "unsigned_payload",
                "virtual_hosted_bucket": "geo-assets"
            }
        }));
        let target = NetworkEndpoint {
            host: "geo-assets.tos-cn-beijing.volces.com".into(),
            port: 443,
        };
        let real_cred = CredentialData::AccessKey {
            access_key_id: "AKLT_REAL_UPSTREAM_ID".into(),
            secret_access_key: "SK_REAL_UPSTREAM_SECRET".into(),
            session_token: None,
        };

        // 1. SDK request targeting a different bucket or prefix-colliding bucket is rejected with 403 CapabilityDenied!
        let mut sdk_headers = HeaderMap::new();
        sdk_headers.insert(
            header::AUTHORIZATION,
            format!(
                "AWS4-HMAC-SHA256 Credential={tunnel_secret}/20261229/cn-beijing/s3/aws4_request, SignedHeaders=host;x-amz-date, Signature=fakeclient000"
            )
            .parse()
            .unwrap(),
        );
        let client_auth = verifier
            .authenticate_http(&sdk_headers)
            .expect("SDK Credential=<tunnel_secret> must pass admission");
        assert_eq!(client_auth, ClientHttpAuthSource::SdkSignatureCredential);

        for unauthorized_uri in [
            "/other-bucket/reports/q1.pdf",
            "/geo-assets-prod/reports/q1.pdf",
            "/",
        ] {
            let bad_uri: Uri = unauthorized_uri.parse().unwrap();
            let err = RequestPlan::build_with_client_auth(
                &app,
                &target,
                &Method::GET,
                &bad_uri,
                &sdk_headers,
                None,
                Some(real_cred.clone()),
                None,
                client_auth,
                OffsetDateTime::from_unix_timestamp(1_700_000_000).unwrap(),
                |_| {},
            )
            .err()
            .expect("cross-bucket SDK access must be denied");
            assert_eq!(err.code, ErrorCode::CapabilityDenied);
        }

        // 2. SDK request inside the right bucket (`geo-assets`) but outside `allowed_path_prefix` (`/reports`) is also 403!
        let outside_prefix: Uri = "/geo-assets/private/keys.json".parse().unwrap();
        let err_prefix = RequestPlan::build_with_client_auth(
            &app,
            &target,
            &Method::GET,
            &outside_prefix,
            &sdk_headers,
            None,
            Some(real_cred.clone()),
            None,
            client_auth,
            OffsetDateTime::from_unix_timestamp(1_700_000_000).unwrap(),
            |_| {},
        )
        .err()
        .expect("path outside allowed_path_prefix after bucket strip must be denied");
        assert_eq!(err_prefix.code, ErrorCode::CapabilityDenied);

        // 3. Raw HTTP client via Bearer / Veilway-Tunnel-Token addresses `/reports/...` directly without `/<bucket>`!
        let direct_uri: Uri = "/reports/q1.pdf".parse().unwrap();
        let direct_plan = RequestPlan::build_with_client_auth(
            &app,
            &target,
            &Method::GET,
            &direct_uri,
            &HeaderMap::new(),
            None,
            Some(real_cred.clone()),
            None,
            ClientHttpAuthSource::TunnelTokenHeader,
            OffsetDateTime::from_unix_timestamp(1_700_000_000).unwrap(),
            |_| {},
        )
        .unwrap();
        assert_eq!(direct_plan.uri, "/reports/q1.pdf");

        // 4. End-to-end streaming `aws-chunked` upload from unmodified S3 SDK (`PUT /geo-assets/reports/big.bin?partNumber=1`)
        //    unwraps chunks + trailers on the fly and delivers clean raw payload + real TOS4 signature to upstream!
        let mut upload_headers = sdk_headers.clone();
        upload_headers.insert(
            header::CONTENT_ENCODING,
            HeaderValue::from_static("aws-chunked"),
        );
        upload_headers.insert(
            axum::http::HeaderName::from_static("x-amz-content-sha256"),
            HeaderValue::from_static("STREAMING-AWS4-HMAC-SHA256-PAYLOAD-TRAILER"),
        );
        upload_headers.insert(
            axum::http::HeaderName::from_static("x-amz-decoded-content-length"),
            HeaderValue::from_static("16"),
        );
        upload_headers.insert(
            axum::http::HeaderName::from_static("x-amz-trailer"),
            HeaderValue::from_static("x-amz-checksum-crc32"),
        );
        upload_headers.insert(
            axum::http::HeaderName::from_static("x-amz-date"),
            HeaderValue::from_static("19990101T000000Z"),
        );

        let decoded_len = detect_aws_chunked_decoded_length(&upload_headers, 1024 * 1024)
            .ok()
            .flatten()
            .expect("must detect aws-chunked upload");
        assert_eq!(decoded_len, 16);

        let mut cleaned_headers = upload_headers.clone();
        strip_aws_chunked_framing_headers(&mut cleaned_headers);
        let upload_uri: Uri = "/geo-assets/reports/big.bin?partNumber=1".parse().unwrap();
        let mut plan = RequestPlan::build_with_client_auth(
            &app,
            &target,
            &Method::PUT,
            &upload_uri,
            &cleaned_headers,
            None,
            Some(real_cred.clone()),
            None,
            client_auth,
            OffsetDateTime::from_unix_timestamp(1_700_000_000).unwrap(),
            |_| {},
        )
        .unwrap();
        plan.headers
            .insert(header::CONTENT_LENGTH, HeaderValue::from_static("16"));
        assert_eq!(plan.uri, "/reports/big.bin?partNumber=1");
        assert!(!plan.headers.contains_key(header::CONTENT_ENCODING));
        assert!(!plan.headers.contains_key("x-amz-trailer"));
        assert!(!plan.headers.contains_key("x-amz-date"));
        assert_eq!(plan.headers["x-tos-content-sha256"], "UNSIGNED-PAYLOAD");
        assert!(
            plan.headers[header::AUTHORIZATION]
                .to_str()
                .unwrap()
                .starts_with("TOS4-HMAC-SHA256 Credential=AKLT_REAL_UPSTREAM_ID/20231114/cn-beijing/tos/request")
        );

        // Drive an actual Incoming HTTP/1.1 request body over duplex into `forward_aws_chunked`
        let (client_io, server_io) = tokio::io::duplex(4096);
        let (mut client_tx, client_conn) =
            hyper::client::conn::http1::handshake(TokioIo::new(client_io))
                .await
                .unwrap();
        tokio::spawn(async move {
            let _ = client_conn.await;
        });

        let (up_proxy_io, mut fake_upstream) = tokio::io::duplex(4096);
        let upstream_task = tokio::spawn(async move {
            let mut buf = Vec::new();
            let mut tmp = [0u8; 1024];
            loop {
                let n = fake_upstream.read(&mut tmp).await.unwrap();
                assert!(n > 0, "unexpected upstream EOF");
                buf.extend_from_slice(&tmp[..n]);
                if let Some(hdr_end) = buf.windows(4).position(|w| w == b"\r\n\r\n")
                    && buf.len() >= hdr_end + 4 + 16
                {
                    break;
                }
            }
            fake_upstream
                .write_all(b"HTTP/1.1 200 OK\r\nETag: \"etag-1\"\r\nContent-Length: 0\r\n\r\n")
                .await
                .unwrap();
            String::from_utf8(buf).unwrap()
        });

        let (req_tx, req_rx) = tokio::sync::oneshot::channel::<Request<Incoming>>();
        let req_tx = Arc::new(std::sync::Mutex::new(Some(req_tx)));
        let http_srv = tokio::spawn(async move {
            let _ = hyper::server::conn::http1::Builder::new()
                .serve_connection(
                    TokioIo::new(server_io),
                    hyper::service::service_fn(move |req: Request<Incoming>| {
                        if let Some(tx) = req_tx.lock().unwrap().take() {
                            let _ = tx.send(req);
                        }
                        async { Ok::<_, std::convert::Infallible>(Response::new(Body::empty())) }
                    }),
                )
                .await;
        });

        let aws_chunked_wire = concat!(
            "8;chunk-signature=aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\r\n",
            "01234567\r\n",
            "8;chunk-signature=bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb\r\n",
            "89abcdef\r\n",
            "0;chunk-signature=cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc\r\n",
            "x-amz-checksum-crc32: ZZZZZZ==\r\n",
            "\r\n"
        );
        let sdk_req = Request::builder()
            .method(Method::PUT)
            .uri("/geo-assets/reports/big.bin?partNumber=1")
            .body(Body::from(aws_chunked_wire))
            .unwrap();
        tokio::spawn(async move {
            let _ = client_tx.send_request(sdk_req).await;
        });

        let incoming_req = req_rx.await.unwrap();
        let mut audit = Some(RequestAudit::start(
            ActivityEmitter::disabled("http"),
            &app,
            &Method::PUT,
            &upload_uri,
        ));
        let resp = forward_aws_chunked(
            incoming_req,
            plan,
            16,
            Box::new(up_proxy_io),
            1024 * 1024,
            1024 * 1024,
            Duration::from_secs(5),
            &mut audit,
        )
        .await
        .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        assert_eq!(audit.as_ref().unwrap().uploaded.load(Ordering::Relaxed), 16);
        let received_wire = upstream_task.await.unwrap();
        assert!(received_wire.starts_with("PUT /reports/big.bin?partNumber=1 HTTP/1.1\r\n"));
        assert!(
            received_wire
                .to_ascii_lowercase()
                .contains("content-length: 16\r\n")
        );
        assert!(received_wire.ends_with("\r\n\r\n0123456789abcdef"));
        http_srv.abort();
    }

    #[tokio::test]
    async fn stream_forward_preserves_exact_content_length_for_s3_post_and_zero_length_uploads() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        async fn run_case(method: Method, uri_str: &str, body_bytes: &'static [u8]) -> String {
            let app = test_http_app(serde_json::json!({
                "scheme": "https",
                "host": "s3.internal.example",
                "port": 9000,
                "allowed_path_prefix": "/bucket",
                "allowed_methods": "GET,POST,PUT,DELETE",
                "authentication": "request_signing",
                "request_signing": {
                    "dialect": "s3_sigv4",
                    "region": "us-east-1",
                    "payload_signing": "unsigned_payload"
                }
            }));
            let target = NetworkEndpoint {
                host: "s3.internal.example".into(),
                port: 9000,
            };
            let uri: Uri = uri_str.parse().unwrap();
            let mut in_headers = HeaderMap::new();
            in_headers.insert(header::HOST, HeaderValue::from_static("127.0.0.1:41234"));
            if !body_bytes.is_empty() {
                in_headers.insert(
                    header::CONTENT_LENGTH,
                    HeaderValue::from_str(&body_bytes.len().to_string()).unwrap(),
                );
            }
            let plan = RequestPlan::build_with_client_auth(
                &app,
                &target,
                &method,
                &uri,
                &in_headers,
                None,
                Some(CredentialData::AccessKey {
                    access_key_id: "AK_REAL".into(),
                    secret_access_key: "SK_REAL".into(),
                    session_token: None,
                }),
                None,
                ClientHttpAuthSource::TunnelTokenHeader,
                OffsetDateTime::from_unix_timestamp(1_767_000_000).unwrap(),
                |_| {},
            )
            .expect("plan builds");

            let (client_io, server_io) = tokio::io::duplex(32 * 1024);
            let (mut client_tx, client_conn) =
                hyper::client::conn::http1::handshake(TokioIo::new(client_io))
                    .await
                    .unwrap();
            tokio::spawn(async move {
                let _ = client_conn.await;
            });

            let (up_proxy_io, mut fake_upstream) = tokio::io::duplex(32 * 1024);
            let expected_len = body_bytes.len();
            let upstream_task = tokio::spawn(async move {
                let mut buf = Vec::new();
                let mut tmp = [0u8; 4096];
                loop {
                    let n = fake_upstream.read(&mut tmp).await.unwrap();
                    if n == 0 {
                        break;
                    }
                    buf.extend_from_slice(&tmp[..n]);
                    if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n")
                        && buf.len() >= pos + 4 + expected_len
                    {
                        break;
                    }
                }
                fake_upstream
                    .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n")
                    .await
                    .unwrap();
                String::from_utf8(buf).unwrap()
            });

            let (req_tx, req_rx) = tokio::sync::oneshot::channel::<Request<Incoming>>();
            let req_tx = Arc::new(std::sync::Mutex::new(Some(req_tx)));
            let http_srv = tokio::spawn(async move {
                let _ = hyper::server::conn::http1::Builder::new()
                    .serve_connection(
                        TokioIo::new(server_io),
                        hyper::service::service_fn(move |req: Request<Incoming>| {
                            if let Some(tx) = req_tx.lock().unwrap().take() {
                                let _ = tx.send(req);
                            }
                            async {
                                Ok::<_, std::convert::Infallible>(Response::new(Body::empty()))
                            }
                        }),
                    )
                    .await;
            });

            let sdk_req = Request::builder()
                .method(method.clone())
                .uri(uri_str)
                .body(Body::from(Bytes::from_static(body_bytes)))
                .unwrap();
            tokio::spawn(async move {
                let _ = client_tx.send_request(sdk_req).await;
            });

            let incoming_req = req_rx.await.unwrap();
            let mut audit = Some(RequestAudit::start(
                ActivityEmitter::disabled("http"),
                &app,
                &method,
                &uri,
            ));
            let resp = forward(
                incoming_req,
                plan,
                Box::new(up_proxy_io),
                1024 * 1024,
                1024 * 1024,
                Duration::from_secs(5),
                &mut audit,
            )
            .await
            .unwrap();
            assert_eq!(resp.status(), StatusCode::OK);
            let wire = upstream_task.await.unwrap();
            http_srv.abort();
            wire
        }

        // 1. S3 DeleteObjects / CompleteMultipartUpload fixed-length POST preserves Content-Length
        let xml = br#"<Delete><Object><Key>a.txt</Key></Object></Delete>"#;
        let post_wire = run_case(Method::POST, "/bucket/?delete=", xml).await;
        let post_lower = post_wire.to_ascii_lowercase();
        assert!(
            post_lower.contains(&format!("content-length: {}\r\n", xml.len())),
            "expected exact Content-Length on streamed POST, got: {post_wire}"
        );
        assert!(
            !post_lower.contains("transfer-encoding: chunked"),
            "must not downgrade fixed-length POST to chunked: {post_wire}"
        );
        assert!(post_wire.ends_with(&format!("\r\n\r\n{}", std::str::from_utf8(xml).unwrap())));

        // 2. Empty POST (?uploads=) emits deterministic Content-Length: 0
        let empty_post_wire = run_case(Method::POST, "/bucket/obj?uploads=", b"").await;
        let empty_lower = empty_post_wire.to_ascii_lowercase();
        assert!(
            empty_lower.contains("content-length: 0\r\n"),
            "expected Content-Length: 0 on empty POST, got: {empty_post_wire}"
        );
        assert!(!empty_lower.contains("transfer-encoding: chunked"));

        // 3. GET without body does not add Content-Length
        let get_wire = run_case(Method::GET, "/bucket/obj", b"").await;
        let get_lower = get_wire.to_ascii_lowercase();
        assert!(
            !get_lower.contains("content-length:"),
            "GET with empty body should omit Content-Length: {get_wire}"
        );
    }

    #[test]
    fn head_content_length_validator_preserves_size_metadata_and_rejects_smuggling() {
        let mut empty = HeaderMap::new();
        assert_eq!(validated_head_content_length(&empty).unwrap(), None);

        empty.insert(
            header::CONTENT_LENGTH,
            HeaderValue::from_static("104857600"),
        );
        assert_eq!(
            validated_head_content_length(&empty).unwrap().unwrap(),
            "104857600"
        );

        let mut dup_same = HeaderMap::new();
        dup_same.append(header::CONTENT_LENGTH, HeaderValue::from_static("52"));
        dup_same.append(header::CONTENT_LENGTH, HeaderValue::from_static("52"));
        assert_eq!(
            validated_head_content_length(&dup_same).unwrap().unwrap(),
            "52"
        );

        let mut conflict = HeaderMap::new();
        conflict.append(header::CONTENT_LENGTH, HeaderValue::from_static("52"));
        conflict.append(header::CONTENT_LENGTH, HeaderValue::from_static("99"));
        assert!(validated_head_content_length(&conflict).is_err());

        let mut malformed = HeaderMap::new();
        malformed.insert(header::CONTENT_LENGTH, HeaderValue::from_static("+52"));
        assert!(validated_head_content_length(&malformed).is_err());
    }
}
