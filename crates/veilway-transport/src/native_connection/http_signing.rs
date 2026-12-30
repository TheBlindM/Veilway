use axum::{
    body::Bytes,
    http::{HeaderMap, HeaderName, HeaderValue, Method, Uri, header},
};
use base64::{Engine, engine::general_purpose::STANDARD};
use hmac::{Hmac, Mac};
use serde_json::Value;
use sha2::{Digest, Sha256};
use time::OffsetDateTime;
use veilway_domain::{Application, CredentialData, DomainError};
use zeroize::Zeroizing;

use super::http_auth::{AppliedOutboundAuth, PayloadRequirement, push_echo_secret};

type HmacSha256 = Hmac<Sha256>;

pub(crate) const EMPTY_SHA256_HEX: &str =
    "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";

fn invalid(msg: &'static str) -> DomainError {
    DomainError::validation(msg)
}

pub(crate) fn sha256_hex(data: &[u8]) -> String {
    let digest = Sha256::digest(data);
    hex_lower(&digest)
}

pub(crate) fn hex_lower(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

pub(crate) fn hmac_sha256(key: &[u8], msg: &[u8]) -> [u8; 32] {
    let mut mac = HmacSha256::new_from_slice(key).expect("HMAC accepts any key size");
    mac.update(msg);
    mac.finalize().into_bytes().into()
}

pub(crate) fn rfc3986_encode(bytes: &[u8], encode_slash: bool) -> String {
    const HEX_UPPER: &[u8; 16] = b"0123456789ABCDEF";
    let mut out = String::with_capacity(bytes.len());
    for &b in bytes {
        let unreserved = b.is_ascii_alphanumeric()
            || matches!(b, b'-' | b'.' | b'_' | b'~')
            || (!encode_slash && b == b'/');
        if unreserved {
            out.push(b as char);
        } else {
            out.push('%');
            out.push(HEX_UPPER[(b >> 4) as usize] as char);
            out.push(HEX_UPPER[(b & 0x0f) as usize] as char);
        }
    }
    out
}

fn from_hex_digit(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

pub(crate) fn percent_decode(raw: &str) -> Vec<u8> {
    let bytes = raw.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%'
            && i + 2 < bytes.len()
            && let (Some(hi), Some(lo)) =
                (from_hex_digit(bytes[i + 1]), from_hex_digit(bytes[i + 2]))
        {
            out.push((hi << 4) | lo);
            i += 3;
            continue;
        }
        out.push(bytes[i]);
        i += 1;
    }
    out
}

pub(crate) fn canonical_uri(path: &str, collapse_slashes: bool, double_encode: bool) -> String {
    if path.is_empty() {
        return "/".into();
    }
    if double_encode {
        let normalized = if collapse_slashes {
            let mut s = String::with_capacity(path.len());
            let mut prev_slash = false;
            for ch in path.chars() {
                if ch == '/' {
                    if !prev_slash {
                        s.push('/');
                    }
                    prev_slash = true;
                } else {
                    s.push(ch);
                    prev_slash = false;
                }
            }
            if s.is_empty() { "/".into() } else { s }
        } else {
            path.to_owned()
        };
        return rfc3986_encode(normalized.as_bytes(), false);
    }
    // Single-encode mode (S3, Volcengine TOS, Volcengine OpenAPI V4):
    // decode each segment once, then RFC 3986 encode once while preserving segment boundaries.
    let encoded_segments: Vec<String> = path
        .split('/')
        .map(|seg| rfc3986_encode(&percent_decode(seg), true))
        .collect();
    let joined = encoded_segments.join("/");
    if joined.is_empty() {
        "/".into()
    } else {
        joined
    }
}

pub(crate) fn canonical_query_string(query: Option<&str>) -> String {
    let Some(query) = query.filter(|q| !q.is_empty()) else {
        return String::new();
    };
    let mut pairs: Vec<(String, String)> = Vec::new();
    for part in query.split('&') {
        if part.is_empty() {
            continue;
        }
        let (raw_k, raw_v) = part.split_once('=').unwrap_or((part, ""));
        let enc_k = rfc3986_encode(&percent_decode(raw_k), true);
        let enc_v = rfc3986_encode(&percent_decode(raw_v), true);
        pairs.push((enc_k, enc_v));
    }
    pairs.sort();
    pairs
        .into_iter()
        .map(|(k, v)| format!("{k}={v}"))
        .collect::<Vec<_>>()
        .join("&")
}

fn collapse_header_value_whitespace(raw: &str, force_lowercase: bool) -> String {
    let trimmed = raw.trim();
    let mut out = String::with_capacity(trimmed.len());
    let mut in_space = false;
    for ch in trimmed.chars() {
        if ch == ' ' || ch == '\t' {
            if !in_space {
                out.push(' ');
                in_space = true;
            }
        } else {
            in_space = false;
            if force_lowercase {
                out.push(ch.to_ascii_lowercase());
            } else {
                out.push(ch);
            }
        }
    }
    out
}

pub(crate) fn strip_volatile_client_signing_headers(headers: &mut HeaderMap) {
    for name in [
        "x-amz-date",
        "x-amz-content-sha256",
        "x-amz-security-token",
        "x-amz-decoded-content-length",
        "x-tos-date",
        "x-tos-content-sha256",
        "x-tos-security-token",
        "x-tos-decoded-content-length",
        "x-date",
        "x-content-sha256",
        "x-security-token",
        "x-tc-timestamp",
        "x-tc-token",
        "x-tc-content-sha256",
    ] {
        headers.remove(name);
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum PayloadSigningMode {
    Hashed,
    UnsignedPayload,
}

#[derive(Debug, Clone, Copy)]
pub(crate) struct SigV4DialectSpec {
    pub algorithm: &'static str,
    pub secret_prefix: &'static [u8],
    pub termination: &'static str,
    pub date_header: &'static str,
    pub content_sha256_header: Option<&'static str>,
    pub security_token_header: &'static str,
    pub header_prefix_to_sign: &'static str,
    pub collapse_uri_slashes: bool,
    pub double_encode_uri: bool,
    pub allow_unsigned_payload: bool,
}

pub(crate) const AWS_STANDARD_SPEC: SigV4DialectSpec = SigV4DialectSpec {
    algorithm: "AWS4-HMAC-SHA256",
    secret_prefix: b"AWS4",
    termination: "aws4_request",
    date_header: "x-amz-date",
    content_sha256_header: None,
    security_token_header: "x-amz-security-token",
    header_prefix_to_sign: "x-amz-",
    collapse_uri_slashes: true,
    double_encode_uri: true,
    allow_unsigned_payload: false,
};

pub(crate) const S3_SIGV4_SPEC: SigV4DialectSpec = SigV4DialectSpec {
    algorithm: "AWS4-HMAC-SHA256",
    secret_prefix: b"AWS4",
    termination: "aws4_request",
    date_header: "x-amz-date",
    content_sha256_header: Some("x-amz-content-sha256"),
    security_token_header: "x-amz-security-token",
    header_prefix_to_sign: "x-amz-",
    collapse_uri_slashes: false,
    double_encode_uri: false,
    allow_unsigned_payload: true,
};

pub(crate) const VOLCENGINE_V4_SPEC: SigV4DialectSpec = SigV4DialectSpec {
    algorithm: "HMAC-SHA256",
    secret_prefix: b"",
    termination: "request",
    date_header: "x-date",
    content_sha256_header: Some("x-content-sha256"),
    security_token_header: "x-security-token",
    header_prefix_to_sign: "x-",
    collapse_uri_slashes: false,
    double_encode_uri: false,
    allow_unsigned_payload: false,
};

pub(crate) const VOLCENGINE_TOS_SPEC: SigV4DialectSpec = SigV4DialectSpec {
    algorithm: "TOS4-HMAC-SHA256",
    secret_prefix: b"",
    termination: "request",
    date_header: "x-tos-date",
    content_sha256_header: Some("x-tos-content-sha256"),
    security_token_header: "x-tos-security-token",
    header_prefix_to_sign: "x-tos-",
    collapse_uri_slashes: false,
    double_encode_uri: false,
    allow_unsigned_payload: true,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum HmacPayloadTemplate {
    Raw,
    TimestampDot,
    TimestampNewline,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum HmacOutputEncoding {
    HexLower,
    Base64,
}

#[derive(Debug, Clone)]
pub(crate) enum RequestSigner {
    SigV4Family {
        spec: &'static SigV4DialectSpec,
        region: String,
        service: String,
        payload_mode: PayloadSigningMode,
        virtual_hosted_bucket: Option<String>,
    },
    Tc3 {
        service: String,
        region: Option<String>,
        payload_mode: PayloadSigningMode,
    },
    HmacHeader {
        signature_header: HeaderName,
        timestamp_header: Option<HeaderName>,
        payload_template: HmacPayloadTemplate,
        output_encoding: HmacOutputEncoding,
        signature_prefix: String,
    },
    FeishuBotSign,
}

fn is_volcengine_tos_s3_host(host_lower: &str) -> bool {
    let is_volc = host_lower.ends_with(".volces.com") || host_lower.ends_with(".ivolces.com");
    is_volc && (host_lower.starts_with("tos-s3-") || host_lower.contains(".tos-s3-"))
}

fn is_volcengine_tos_native_host(host_lower: &str) -> bool {
    let is_volc = host_lower.ends_with(".volces.com") || host_lower.ends_with(".ivolces.com");
    is_volc
        && !is_volcengine_tos_s3_host(host_lower)
        && (host_lower.starts_with("tos-") || host_lower.contains(".tos-"))
}

fn validate_identifier(raw: &str, err: &'static str) -> Result<String, DomainError> {
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || trimmed.len() > 128
        || trimmed
            .chars()
            .any(|c| c.is_control() || c == '/' || c.is_whitespace())
    {
        return Err(invalid(err));
    }
    Ok(trimmed.to_owned())
}

impl RequestSigner {
    pub(crate) fn from_application(app: &Application) -> Result<Self, DomainError> {
        let cfg = app
            .config
            .get("request_signing")
            .and_then(Value::as_object)
            .ok_or_else(|| invalid("request_signing configuration is required"))?;

        let dialect = cfg
            .get("dialect")
            .and_then(Value::as_str)
            .unwrap_or("s3_sigv4");

        let payload_mode = match cfg
            .get("payload_signing")
            .and_then(Value::as_str)
            .unwrap_or("hashed")
        {
            "hashed" => PayloadSigningMode::Hashed,
            "unsigned_payload" => PayloadSigningMode::UnsignedPayload,
            _ => return Err(invalid("Unsupported request_signing.payload_signing")),
        };

        let host_lower = app.config["host"]
            .as_str()
            .unwrap_or_default()
            .trim()
            .to_ascii_lowercase();

        let non_empty = |key: &str| {
            cfg.get(key)
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
        };

        let virtual_hosted_bucket = match non_empty("virtual_hosted_bucket") {
            Some(b) => Some(validate_identifier(b, "Invalid virtual_hosted_bucket")?),
            None => None,
        };

        match dialect {
            "aws_sigv4" => {
                if payload_mode == PayloadSigningMode::UnsignedPayload {
                    return Err(invalid("aws_sigv4 requires hashed payload_signing"));
                }
                let region = validate_identifier(
                    non_empty("region")
                        .ok_or_else(|| invalid("request_signing.region is required"))?,
                    "Invalid request_signing.region",
                )?;
                let service = validate_identifier(
                    non_empty("service")
                        .ok_or_else(|| invalid("request_signing.service is required"))?,
                    "Invalid request_signing.service",
                )?;
                Ok(Self::SigV4Family {
                    spec: &AWS_STANDARD_SPEC,
                    region,
                    service,
                    payload_mode,
                    virtual_hosted_bucket: None,
                })
            }
            "s3_sigv4" => {
                if is_volcengine_tos_native_host(&host_lower) {
                    return Err(invalid(
                        "Volcengine native TOS endpoint (tos-*) requires volcengine_tos signing dialect",
                    ));
                }
                let region = validate_identifier(
                    non_empty("region")
                        .ok_or_else(|| invalid("request_signing.region is required"))?,
                    "Invalid request_signing.region",
                )?;
                let service = validate_identifier(
                    non_empty("service").unwrap_or("s3"),
                    "Invalid request_signing.service",
                )?;
                Ok(Self::SigV4Family {
                    spec: &S3_SIGV4_SPEC,
                    region,
                    service,
                    payload_mode,
                    virtual_hosted_bucket,
                })
            }
            "volcengine_v4" => {
                if payload_mode == PayloadSigningMode::UnsignedPayload {
                    return Err(invalid("volcengine_v4 requires hashed payload_signing"));
                }
                let region = validate_identifier(
                    non_empty("region").unwrap_or("cn-north-1"),
                    "Invalid request_signing.region",
                )?;
                let service = validate_identifier(
                    non_empty("service")
                        .ok_or_else(|| invalid("request_signing.service is required"))?,
                    "Invalid request_signing.service",
                )?;
                Ok(Self::SigV4Family {
                    spec: &VOLCENGINE_V4_SPEC,
                    region,
                    service,
                    payload_mode,
                    virtual_hosted_bucket: None,
                })
            }
            "volcengine_tos" => {
                if is_volcengine_tos_s3_host(&host_lower) {
                    return Err(invalid(
                        "Volcengine S3-compatible endpoint (tos-s3-*) requires s3_sigv4 signing dialect",
                    ));
                }
                let region = validate_identifier(
                    non_empty("region")
                        .ok_or_else(|| invalid("request_signing.region is required"))?,
                    "Invalid request_signing.region",
                )?;
                let service = validate_identifier(
                    non_empty("service").unwrap_or("tos"),
                    "Invalid request_signing.service",
                )?;
                Ok(Self::SigV4Family {
                    spec: &VOLCENGINE_TOS_SPEC,
                    region,
                    service,
                    payload_mode,
                    virtual_hosted_bucket,
                })
            }
            "tc3_hmac_sha256" => {
                let service = validate_identifier(
                    non_empty("service")
                        .ok_or_else(|| invalid("request_signing.service is required"))?,
                    "Invalid request_signing.service",
                )?;
                let region = match non_empty("region") {
                    Some(r) => Some(validate_identifier(r, "Invalid request_signing.region")?),
                    None => None,
                };
                Ok(Self::Tc3 {
                    service,
                    region,
                    payload_mode,
                })
            }
            "hmac_sha256_header" => {
                if payload_mode == PayloadSigningMode::UnsignedPayload {
                    return Err(invalid(
                        "hmac_sha256_header requires hashed payload_signing",
                    ));
                }
                let raw_sig_hdr = non_empty("signature_header").ok_or_else(|| {
                    invalid("request_signing.signature_header is required for hmac_sha256_header")
                })?;
                if raw_sig_hdr.len() > 128 {
                    return Err(invalid("request_signing.signature_header is too long"));
                }
                let signature_header = HeaderName::from_bytes(raw_sig_hdr.as_bytes())
                    .map_err(|_| invalid("Invalid request_signing.signature_header"))?;
                if super::http_auth::is_reserved_transport_header(signature_header.as_str()) {
                    return Err(invalid(
                        "request_signing.signature_header is reserved for HTTP transport",
                    ));
                }
                let timestamp_header = match non_empty("timestamp_header") {
                    Some(raw_ts) => {
                        if raw_ts.len() > 128 {
                            return Err(invalid("request_signing.timestamp_header is too long"));
                        }
                        let hdr = HeaderName::from_bytes(raw_ts.as_bytes())
                            .map_err(|_| invalid("Invalid request_signing.timestamp_header"))?;
                        if super::http_auth::is_reserved_transport_header(hdr.as_str()) {
                            return Err(invalid(
                                "request_signing.timestamp_header is reserved for HTTP transport",
                            ));
                        }
                        if hdr == signature_header {
                            return Err(invalid(
                                "timestamp_header and signature_header must be distinct",
                            ));
                        }
                        Some(hdr)
                    }
                    None => None,
                };
                let payload_template = match cfg
                    .get("payload_template")
                    .and_then(Value::as_str)
                    .unwrap_or("raw_body")
                {
                    "raw_body" => HmacPayloadTemplate::Raw,
                    "timestamp_dot_body" => HmacPayloadTemplate::TimestampDot,
                    "timestamp_newline_body" => HmacPayloadTemplate::TimestampNewline,
                    _ => return Err(invalid("Unsupported request_signing.payload_template")),
                };
                let output_encoding = match cfg
                    .get("output_encoding")
                    .and_then(Value::as_str)
                    .unwrap_or("hex_lower")
                {
                    "hex_lower" => HmacOutputEncoding::HexLower,
                    "base64" => HmacOutputEncoding::Base64,
                    _ => return Err(invalid("Unsupported request_signing.output_encoding")),
                };
                let signature_prefix = match cfg.get("signature_prefix").and_then(Value::as_str) {
                    Some(p) => {
                        if p.len() > 32 || p.chars().any(char::is_control) {
                            return Err(invalid("Invalid request_signing.signature_prefix"));
                        }
                        p.to_owned()
                    }
                    None => String::new(),
                };
                Ok(Self::HmacHeader {
                    signature_header,
                    timestamp_header,
                    payload_template,
                    output_encoding,
                    signature_prefix,
                })
            }
            "feishu_bot_sign" => {
                if payload_mode == PayloadSigningMode::UnsignedPayload {
                    return Err(invalid("feishu_bot_sign requires buffered JSON signing"));
                }
                Ok(Self::FeishuBotSign)
            }
            _ => Err(invalid("Unsupported request_signing.dialect")),
        }
    }

    pub(crate) fn payload_requirement(&self) -> PayloadRequirement {
        match self {
            Self::SigV4Family {
                spec, payload_mode, ..
            } if spec.allow_unsigned_payload
                && *payload_mode == PayloadSigningMode::UnsignedPayload =>
            {
                PayloadRequirement::StreamPassthrough
            }
            Self::Tc3 {
                payload_mode: PayloadSigningMode::UnsignedPayload,
                ..
            } => PayloadRequirement::StreamPassthrough,
            Self::FeishuBotSign => PayloadRequirement::MutateJsonBody,
            Self::SigV4Family { .. } | Self::Tc3 { .. } | Self::HmacHeader { .. } => {
                PayloadRequirement::ReadOnlyBuffer
            }
        }
    }

    pub(crate) fn prefers_tls_only_default_probe(&self) -> bool {
        match self {
            // Outbound signed webhooks (Feishu bot / HMAC webhooks) use dry-run signing + TLS
            // handshake so checks never send spam messages unless an explicit `healthcheck_path`
            // is configured; cloud AK/SK dialects send a real signed read-only probe whenever
            // `GET` or `HEAD` is allowed, and fall back to dry-run + TLS when `allowed_methods`
            // excludes `GET` and `HEAD`.
            Self::HmacHeader { .. } | Self::FeishuBotSign => true,
            Self::SigV4Family { .. } | Self::Tc3 { .. } => false,
        }
    }

    pub(crate) fn virtual_hosted_bucket(&self) -> Option<&str> {
        match self {
            Self::SigV4Family {
                virtual_hosted_bucket,
                ..
            } => virtual_hosted_bucket.as_deref(),
            Self::Tc3 { .. } | Self::HmacHeader { .. } | Self::FeishuBotSign => None,
        }
    }

    pub(crate) fn supports_aws_chunked_streaming(&self) -> bool {
        matches!(
            self,
            Self::SigV4Family {
                spec,
                payload_mode: PayloadSigningMode::UnsignedPayload,
                ..
            } if spec.allow_unsigned_payload
        )
    }

    pub(crate) fn sign(
        &self,
        method: &Method,
        requested: &Uri,
        headers: &mut HeaderMap,
        body: Option<&Bytes>,
        credential: Option<CredentialData>,
        now: OffsetDateTime,
    ) -> Result<AppliedOutboundAuth, DomainError> {
        strip_volatile_client_signing_headers(headers);
        match self {
            Self::SigV4Family {
                spec,
                region,
                service,
                payload_mode,
                ..
            } => sign_sigv4_family(
                spec,
                region,
                service,
                *payload_mode,
                method,
                requested,
                headers,
                body,
                credential,
                now,
            ),
            Self::Tc3 {
                service,
                region,
                payload_mode,
            } => sign_tc3(
                service,
                region.as_deref(),
                *payload_mode,
                method,
                requested,
                headers,
                body,
                credential,
                now,
            ),
            Self::HmacHeader {
                signature_header,
                timestamp_header,
                payload_template,
                output_encoding,
                signature_prefix,
            } => sign_hmac_header(
                signature_header,
                timestamp_header.as_ref(),
                *payload_template,
                *output_encoding,
                signature_prefix,
                requested,
                headers,
                body,
                credential,
                now,
            ),
            Self::FeishuBotSign => {
                sign_feishu_bot(method, requested, headers, body, credential, now)
            }
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn sign_sigv4_family(
    spec: &SigV4DialectSpec,
    region: &str,
    service: &str,
    payload_mode: PayloadSigningMode,
    method: &Method,
    requested: &Uri,
    headers: &mut HeaderMap,
    body: Option<&Bytes>,
    credential: Option<CredentialData>,
    now: OffsetDateTime,
) -> Result<AppliedOutboundAuth, DomainError> {
    let Some(CredentialData::AccessKey {
        access_key_id,
        secret_access_key,
        session_token,
    }) = credential
    else {
        return Err(invalid(
            "Cloud request signing requires an access_key credential",
        ));
    };
    let ak = access_key_id.trim();
    let sk = Zeroizing::new(secret_access_key.trim().to_owned());
    if ak.is_empty() || sk.is_empty() {
        return Err(invalid("Invalid access_key credential"));
    }
    let mut echo_needles = Vec::new();
    // Never include public `access_key_id` in echo_needles; only secret material!
    push_echo_secret(&mut echo_needles, sk.as_bytes());

    let utc = now.to_offset(time::UtcOffset::UTC);
    let date_short = format!(
        "{:04}{:02}{:02}",
        utc.year(),
        u8::from(utc.month()),
        utc.day()
    );
    let iso_timestamp = format!(
        "{date_short}T{:02}{:02}{:02}Z",
        utc.hour(),
        utc.minute(),
        utc.second()
    );

    headers.insert(
        HeaderName::from_static(spec.date_header),
        HeaderValue::from_str(&iso_timestamp).map_err(|_| DomainError::internal())?,
    );

    if let Some(tok) = session_token
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        push_echo_secret(&mut echo_needles, tok.as_bytes());
        headers.insert(
            HeaderName::from_static(spec.security_token_header),
            HeaderValue::from_str(tok).map_err(|_| invalid("Invalid STS session_token header"))?,
        );
    }

    let hashed_payload =
        if spec.allow_unsigned_payload && payload_mode == PayloadSigningMode::UnsignedPayload {
            "UNSIGNED-PAYLOAD".to_owned()
        } else {
            match body {
                Some(bytes) if !bytes.is_empty() => sha256_hex(bytes),
                _ => EMPTY_SHA256_HEX.to_owned(),
            }
        };

    if let Some(sha_hdr) = spec.content_sha256_header {
        headers.insert(
            HeaderName::from_static(sha_hdr),
            HeaderValue::from_str(&hashed_payload).map_err(|_| DomainError::internal())?,
        );
    }

    // Collect deterministic canonical headers (excluding volatile hop headers like accept-encoding & user-agent).
    let mut canonical_map: std::collections::BTreeMap<String, Vec<String>> =
        std::collections::BTreeMap::new();
    for (name, val) in headers.iter() {
        let lower_name = name.as_str().to_ascii_lowercase();
        let should_sign = matches!(
            lower_name.as_str(),
            "host" | "content-type" | "content-md5" | "range"
        ) || lower_name.starts_with(spec.header_prefix_to_sign);
        if !should_sign {
            continue;
        }
        let val_str = val
            .to_str()
            .map_err(|_| invalid("Non-ASCII header cannot be signed"))?;
        canonical_map
            .entry(lower_name)
            .or_default()
            .push(collapse_header_value_whitespace(val_str, false));
    }

    let mut canonical_headers = String::new();
    let mut signed_header_names = Vec::with_capacity(canonical_map.len());
    for (name, values) in &canonical_map {
        canonical_headers.push_str(name);
        canonical_headers.push(':');
        canonical_headers.push_str(&values.join(","));
        canonical_headers.push('\n');
        signed_header_names.push(name.as_str());
    }
    let signed_headers = signed_header_names.join(";");

    let can_uri = canonical_uri(
        requested.path(),
        spec.collapse_uri_slashes,
        spec.double_encode_uri,
    );
    let can_query = canonical_query_string(requested.query());
    let canonical_request = format!(
        "{}\n{can_uri}\n{can_query}\n{canonical_headers}\n{signed_headers}\n{hashed_payload}",
        method.as_str().to_ascii_uppercase()
    );

    let scope = format!("{date_short}/{region}/{service}/{}", spec.termination);
    let string_to_sign = format!(
        "{}\n{iso_timestamp}\n{scope}\n{}",
        spec.algorithm,
        sha256_hex(canonical_request.as_bytes())
    );

    let mut initial_key = Zeroizing::new(Vec::with_capacity(spec.secret_prefix.len() + sk.len()));
    initial_key.extend_from_slice(spec.secret_prefix);
    initial_key.extend_from_slice(sk.as_bytes());
    let k_date = Zeroizing::new(hmac_sha256(&initial_key, date_short.as_bytes()));
    let k_region = Zeroizing::new(hmac_sha256(&k_date[..], region.as_bytes()));
    let k_service = Zeroizing::new(hmac_sha256(&k_region[..], service.as_bytes()));
    let k_signing = Zeroizing::new(hmac_sha256(&k_service[..], spec.termination.as_bytes()));
    let signature = hex_lower(&hmac_sha256(&k_signing[..], string_to_sign.as_bytes()));

    let auth_val = format!(
        "{} Credential={ak}/{scope}, SignedHeaders={signed_headers}, Signature={signature}",
        spec.algorithm
    );
    headers.insert(
        header::AUTHORIZATION,
        HeaderValue::from_str(&auth_val).map_err(|_| invalid("Invalid signature header"))?,
    );

    let path_and_query = Zeroizing::new(
        requested
            .path_and_query()
            .map(|v| v.as_str())
            .unwrap_or("/")
            .to_owned(),
    );
    Ok(AppliedOutboundAuth {
        path_and_query,
        mutated_body: None,
        echo_needles,
    })
}

#[allow(clippy::too_many_arguments)]
fn sign_hmac_header(
    signature_header: &HeaderName,
    timestamp_header: Option<&HeaderName>,
    payload_template: HmacPayloadTemplate,
    output_encoding: HmacOutputEncoding,
    signature_prefix: &str,
    requested: &Uri,
    headers: &mut HeaderMap,
    body: Option<&Bytes>,
    credential: Option<CredentialData>,
    now: OffsetDateTime,
) -> Result<AppliedOutboundAuth, DomainError> {
    let Some(CredentialData::Token { secret }) = credential else {
        return Err(invalid("Header HMAC signing requires a token credential"));
    };
    let secret = Zeroizing::new(secret);
    if secret.is_empty() || secret.len() > 16_384 {
        return Err(invalid("Invalid webhook HMAC secret length"));
    }
    let mut echo_needles = Vec::new();
    push_echo_secret(&mut echo_needles, secret.as_bytes());

    headers.remove(signature_header);
    if let Some(ts_hdr) = timestamp_header {
        headers.remove(ts_hdr);
    }

    let unix_ts = now.to_offset(time::UtcOffset::UTC).unix_timestamp();
    if unix_ts < 0 {
        return Err(invalid("Invalid clock timestamp for HMAC signature"));
    }
    let ts_str = unix_ts.to_string();
    if let Some(ts_hdr) = timestamp_header {
        headers.insert(
            ts_hdr.clone(),
            HeaderValue::from_str(&ts_str).map_err(|_| DomainError::internal())?,
        );
    }

    let raw_body = body.map(|b| b.as_ref()).unwrap_or(b"");
    let mut mac = HmacSha256::new_from_slice(secret.as_bytes()).expect("HMAC accepts any key size");
    match payload_template {
        HmacPayloadTemplate::Raw => {
            mac.update(raw_body);
        }
        HmacPayloadTemplate::TimestampDot => {
            mac.update(ts_str.as_bytes());
            mac.update(b".");
            mac.update(raw_body);
        }
        HmacPayloadTemplate::TimestampNewline => {
            mac.update(ts_str.as_bytes());
            mac.update(b"\n");
            mac.update(raw_body);
        }
    }
    let digest: [u8; 32] = mac.finalize().into_bytes().into();
    let encoded_sig = match output_encoding {
        HmacOutputEncoding::HexLower => hex_lower(&digest),
        HmacOutputEncoding::Base64 => STANDARD.encode(digest),
    };
    let full_val = format!("{signature_prefix}{encoded_sig}");
    headers.insert(
        signature_header.clone(),
        HeaderValue::from_str(&full_val).map_err(|_| invalid("Invalid HMAC signature header"))?,
    );

    let path_and_query = Zeroizing::new(
        requested
            .path_and_query()
            .map(|v| v.as_str())
            .unwrap_or("/")
            .to_owned(),
    );
    Ok(AppliedOutboundAuth {
        path_and_query,
        mutated_body: None,
        echo_needles,
    })
}

fn sign_feishu_bot(
    method: &Method,
    requested: &Uri,
    headers: &mut HeaderMap,
    body: Option<&Bytes>,
    credential: Option<CredentialData>,
    now: OffsetDateTime,
) -> Result<AppliedOutboundAuth, DomainError> {
    let Some(CredentialData::Token { secret }) = credential else {
        return Err(invalid("Feishu bot signing requires a token credential"));
    };
    let secret = Zeroizing::new(secret);
    if secret.is_empty() || secret.len() > 16_384 {
        return Err(invalid("Invalid Feishu bot signing secret length"));
    }
    if *method != Method::POST {
        return Err(invalid("Feishu signed bot webhook requires POST method"));
    }
    let raw_body = body
        .ok_or_else(|| invalid("Feishu signed bot webhook requires a JSON object request body"))?;
    let mut parsed: Value = serde_json::from_slice(raw_body).map_err(|_| {
        invalid("Feishu signed bot webhook requires a valid JSON object request body")
    })?;
    let Some(obj) = parsed.as_object_mut() else {
        return Err(invalid(
            "Feishu signed bot webhook request body must be a JSON object",
        ));
    };

    let unix_ts = now.to_offset(time::UtcOffset::UTC).unix_timestamp();
    if unix_ts < 0 {
        return Err(invalid("Invalid clock timestamp for Feishu bot signature"));
    }
    let ts_str = unix_ts.to_string();

    // Official Feishu Custom Bot specification (`client-docs/bot-v3/add-custom-bot`):
    // Key = "{timestamp}\n{secret}", Message = b"" (inverted HMAC-SHA256!), Standard Base64.
    let inverted_key = Zeroizing::new(format!("{ts_str}\n{}", secret.as_str()));
    let sign_b64 = STANDARD.encode(hmac_sha256(inverted_key.as_bytes(), b""));

    obj.insert("timestamp".into(), Value::String(ts_str));
    obj.insert("sign".into(), Value::String(sign_b64.clone()));

    let mutated = Bytes::from(serde_json::to_vec(&parsed).map_err(|_| DomainError::internal())?);
    if !headers.contains_key(header::CONTENT_TYPE) {
        headers.insert(
            header::CONTENT_TYPE,
            HeaderValue::from_static("application/json; charset=utf-8"),
        );
    }

    let mut echo_needles = Vec::new();
    push_echo_secret(&mut echo_needles, secret.as_bytes());
    // Feishu `sign` does NOT cover `content` (valid for 1 hour as a content-unbound capability),
    // so the generated `sign` string itself MUST be blocked from upstream response echoing!
    push_echo_secret(&mut echo_needles, sign_b64.as_bytes());

    let path_and_query = Zeroizing::new(
        requested
            .path_and_query()
            .map(|v| v.as_str())
            .unwrap_or("/")
            .to_owned(),
    );
    Ok(AppliedOutboundAuth {
        path_and_query,
        mutated_body: Some(mutated),
        echo_needles,
    })
}

#[allow(clippy::too_many_arguments)]
fn sign_tc3(
    service: &str,
    default_region: Option<&str>,
    payload_mode: PayloadSigningMode,
    method: &Method,
    requested: &Uri,
    headers: &mut HeaderMap,
    body: Option<&Bytes>,
    credential: Option<CredentialData>,
    now: OffsetDateTime,
) -> Result<AppliedOutboundAuth, DomainError> {
    let Some(CredentialData::AccessKey {
        access_key_id,
        secret_access_key,
        session_token,
    }) = credential
    else {
        return Err(invalid(
            "Tencent Cloud TC3 signing requires an access_key credential",
        ));
    };
    let secret_id = access_key_id.trim();
    let secret_key = Zeroizing::new(secret_access_key.trim().to_owned());
    if secret_id.is_empty() || secret_key.is_empty() {
        return Err(invalid("Invalid access_key credential"));
    }
    let mut echo_needles = Vec::new();
    push_echo_secret(&mut echo_needles, secret_key.as_bytes());

    let utc = now.to_offset(time::UtcOffset::UTC);
    let unix_ts = utc.unix_timestamp();
    if unix_ts < 0 {
        return Err(invalid("Invalid clock timestamp for TC3 signature"));
    }
    let utc_date = format!(
        "{:04}-{:02}-{:02}",
        utc.year(),
        u8::from(utc.month()),
        utc.day()
    );

    headers.insert(
        HeaderName::from_static("x-tc-timestamp"),
        HeaderValue::from_str(&unix_ts.to_string()).map_err(|_| DomainError::internal())?,
    );

    if !headers.contains_key("x-tc-region")
        && let Some(reg) = default_region
    {
        headers.insert(
            HeaderName::from_static("x-tc-region"),
            HeaderValue::from_str(reg).map_err(|_| invalid("Invalid region"))?,
        );
    }
    if !headers.contains_key(header::CONTENT_TYPE) {
        let ct = if matches!(*method, Method::GET | Method::HEAD) {
            "application/x-www-form-urlencoded"
        } else {
            "application/json; charset=utf-8"
        };
        headers.insert(header::CONTENT_TYPE, HeaderValue::from_static(ct));
    }

    if let Some(tok) = session_token
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        push_echo_secret(&mut echo_needles, tok.as_bytes());
        headers.insert(
            HeaderName::from_static("x-tc-token"),
            HeaderValue::from_str(tok).map_err(|_| invalid("Invalid X-TC-Token"))?,
        );
    }

    // TC3 specification trap: UNSIGNED-PAYLOAD hashes the literal string "UNSIGNED-PAYLOAD"!
    let hashed_payload = if payload_mode == PayloadSigningMode::UnsignedPayload {
        headers.insert(
            HeaderName::from_static("x-tc-content-sha256"),
            HeaderValue::from_static("UNSIGNED-PAYLOAD"),
        );
        sha256_hex(b"UNSIGNED-PAYLOAD")
    } else {
        match body {
            Some(bytes) if !bytes.is_empty() => sha256_hex(bytes),
            _ => EMPTY_SHA256_HEX.to_owned(),
        }
    };

    // TC3 specification trap: CanonicalHeaders lowercases BOTH header names and trimmed header values!
    let mut canonical_map: std::collections::BTreeMap<String, Vec<String>> =
        std::collections::BTreeMap::new();
    for (name, val) in headers.iter() {
        let lower_name = name.as_str().to_ascii_lowercase();
        if !matches!(lower_name.as_str(), "content-type" | "host" | "x-tc-action") {
            continue;
        }
        let val_str = val
            .to_str()
            .map_err(|_| invalid("Non-ASCII header cannot be signed"))?;
        canonical_map
            .entry(lower_name)
            .or_default()
            .push(collapse_header_value_whitespace(val_str, true));
    }

    let mut canonical_headers = String::new();
    let mut signed_names = Vec::with_capacity(canonical_map.len());
    for (name, vals) in &canonical_map {
        canonical_headers.push_str(name);
        canonical_headers.push(':');
        canonical_headers.push_str(&vals.join(","));
        canonical_headers.push('\n');
        signed_names.push(name.as_str());
    }
    let signed_headers = signed_names.join(";");

    let can_uri = if requested.path().is_empty() {
        "/"
    } else {
        requested.path()
    };
    let can_query = if matches!(*method, Method::POST) {
        String::new()
    } else {
        canonical_query_string(requested.query())
    };
    let canonical_request = format!(
        "{}\n{can_uri}\n{can_query}\n{canonical_headers}\n{signed_headers}\n{hashed_payload}",
        method.as_str().to_ascii_uppercase()
    );

    let scope = format!("{utc_date}/{service}/tc3_request");
    let string_to_sign = format!(
        "TC3-HMAC-SHA256\n{unix_ts}\n{scope}\n{}",
        sha256_hex(canonical_request.as_bytes())
    );

    let mut initial_key = Zeroizing::new(Vec::with_capacity(3 + secret_key.len()));
    initial_key.extend_from_slice(b"TC3");
    initial_key.extend_from_slice(secret_key.as_bytes());
    let k_date = Zeroizing::new(hmac_sha256(&initial_key, utc_date.as_bytes()));
    let k_service = Zeroizing::new(hmac_sha256(&k_date[..], service.as_bytes()));
    let k_signing = Zeroizing::new(hmac_sha256(&k_service[..], b"tc3_request"));
    let signature = hex_lower(&hmac_sha256(&k_signing[..], string_to_sign.as_bytes()));

    let auth_val = format!(
        "TC3-HMAC-SHA256 Credential={secret_id}/{scope}, SignedHeaders={signed_headers}, Signature={signature}"
    );
    headers.insert(
        header::AUTHORIZATION,
        HeaderValue::from_str(&auth_val).map_err(|_| invalid("Invalid TC3 signature header"))?,
    );

    let path_and_query = Zeroizing::new(
        requested
            .path_and_query()
            .map(|v| v.as_str())
            .unwrap_or("/")
            .to_owned(),
    );
    Ok(AppliedOutboundAuth {
        path_and_query,
        mutated_body: None,
        echo_needles,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn signing_app(host: &str, rs: Value) -> Application {
        let now = OffsetDateTime::now_utc();
        Application {
            id: veilway_domain::ConnectorId::new(),
            workspace_id: veilway_domain::WorkspaceId::new(),
            name: "Signing fixture".into(),
            type_id: "http-tunnel".into(),
            config_schema_version: 1,
            config: json!({
                "scheme": "https",
                "host": host,
                "port": 443,
                "allowed_path_prefix": "/",
                "authentication": "request_signing",
                "request_signing": rs,
            }),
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

    #[test]
    fn matches_volcengine_tos_native_official_test_vector_and_blocks_dual_endpoint_mismatch() {
        // Official Volcengine TOS V4 header signature test vector (`docs/6349/74839`):
        // AK=testAK, SK=testSK, Date=20220101T000000Z, Region=cn-beijing, GET / on examplebucket.tos-cn-beijing.volces.com
        let app = signing_app(
            "examplebucket.tos-cn-beijing.volces.com",
            json!({
                "dialect": "volcengine_tos",
                "region": "cn-beijing",
                "virtual_hosted_bucket": "examplebucket",
                "payload_signing": "hashed"
            }),
        );
        let signer = RequestSigner::from_application(&app).unwrap();
        assert_eq!(signer.virtual_hosted_bucket(), Some("examplebucket"));
        let mut headers = HeaderMap::new();
        headers.insert(
            header::HOST,
            HeaderValue::from_static("examplebucket.tos-cn-beijing.volces.com"),
        );
        headers.insert(
            header::ACCEPT_ENCODING,
            HeaderValue::from_static("identity"),
        );
        let ts = OffsetDateTime::from_unix_timestamp(1_640_995_200).unwrap(); // 2022-01-01T00:00:00Z
        let uri: Uri = "/exampleobject".parse().unwrap();
        let applied = signer
            .sign(
                &Method::GET,
                &uri,
                &mut headers,
                Some(&Bytes::new()),
                Some(CredentialData::AccessKey {
                    access_key_id: "testAK".into(),
                    secret_access_key: "testSK".into(),
                    session_token: None,
                }),
                ts,
            )
            .unwrap();

        assert_eq!(
            headers[header::AUTHORIZATION].to_str().unwrap(),
            "TOS4-HMAC-SHA256 Credential=testAK/20220101/cn-beijing/tos/request, SignedHeaders=host;x-tos-content-sha256;x-tos-date, Signature=d40b66cf0054d1642843670d10fa095e1609c7896f25df217770b0abe717693b"
        );
        // Public AK must never be pushed to echo_needles!
        assert!(
            !applied
                .echo_needles
                .iter()
                .any(|n| n.as_slice() == b"testAK")
        );
        assert!(
            applied
                .echo_needles
                .iter()
                .any(|n| n.as_slice() == b"testSK")
        );

        // Mismatch guards: tos-s3-* rejects volcengine_tos, tos-* rejects s3_sigv4!
        let bad_s3_on_native = signing_app(
            "examplebucket.tos-cn-beijing.volces.com",
            json!({"dialect": "s3_sigv4", "region": "cn-beijing"}),
        );
        assert!(RequestSigner::from_application(&bad_s3_on_native).is_err());

        let bad_native_on_s3 = signing_app(
            "examplebucket.tos-s3-cn-beijing.volces.com",
            json!({"dialect": "volcengine_tos", "region": "cn-beijing"}),
        );
        assert!(RequestSigner::from_application(&bad_native_on_s3).is_err());
    }

    #[test]
    fn matches_volcengine_openapi_v4_official_key_derivation_vector() {
        // Official Volcengine OpenAPI V4 doc vector (`docs/6369/67269` Step 4):
        // kSecret = "WkRZeE1EQmxPVGhsWWpWak5HVmtNbUUxTXpZeU9UVXlOMlE1TmpZeVlqTQ==", Date = "20250329"
        let sk = b"WkRZeE1EQmxPVGhsWWpWak5HVmtNbUUxTXpZeU9UVXlOMlE1TmpZeVlqTQ==";
        let k_date = hex_lower(&hmac_sha256(sk, b"20250329"));
        assert_eq!(
            k_date,
            "069b1da2ba9c0ecbd8e8aaf2a5742696ebc22f3fe95a649983d31b433ba94ff3"
        );
    }

    #[test]
    fn matches_aws_sigv4_iam_official_test_vector_and_s3_single_vs_double_uri_encoding() {
        // Official AWS IAM SigV4 test vector:
        // AKIDEXAMPLE / wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY, 20150830T123600Z, us-east-1, iam
        // GET https://iam.amazonaws.com/?Action=ListUsers&Version=2010-05-08
        let app = signing_app(
            "iam.amazonaws.com",
            json!({
                "dialect": "aws_sigv4",
                "region": "us-east-1",
                "service": "iam"
            }),
        );
        let signer = RequestSigner::from_application(&app).unwrap();
        let mut headers = HeaderMap::new();
        headers.insert(
            header::CONTENT_TYPE,
            HeaderValue::from_static("application/x-www-form-urlencoded; charset=utf-8"),
        );
        headers.insert(header::HOST, HeaderValue::from_static("iam.amazonaws.com"));
        let ts = OffsetDateTime::from_unix_timestamp(1_440_938_160).unwrap(); // 2015-08-30T12:36:00Z
        let uri: Uri = "/?Action=ListUsers&Version=2010-05-08".parse().unwrap();
        signer
            .sign(
                &Method::GET,
                &uri,
                &mut headers,
                Some(&Bytes::new()),
                Some(CredentialData::AccessKey {
                    access_key_id: "AKIDEXAMPLE".into(),
                    secret_access_key: "wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY".into(),
                    session_token: None,
                }),
                ts,
            )
            .unwrap();
        assert_eq!(
            headers[header::AUTHORIZATION].to_str().unwrap(),
            "AWS4-HMAC-SHA256 Credential=AKIDEXAMPLE/20150830/us-east-1/iam/aws4_request, SignedHeaders=content-type;host;x-amz-date, Signature=5d672d79c15b13162d9279b0855cfba6789a8edb4c82c400e06b5924a6f2b5d7"
        );

        // Verify double-encode for AWS standard vs single-encode without slash-collapsing for S3
        assert_eq!(canonical_uri("/a//b%20c", true, true), "/a/b%2520c");
        assert_eq!(canonical_uri("/a//b%20c", false, false), "/a//b%20c");
    }

    #[test]
    fn matches_tencent_cloud_tc3_official_test_vector_and_lowercases_header_values() {
        // Official Tencent Cloud TC3 doc vector (`product/213/30654`):
        // SecretKey = Gu5t9xGARNpq86cd98joQYCN3EXAMPLE (SecretId is non-cryptographic Credential= prefix;
        // omit 36-char AKID literal so GitHub secret scanning does not flag the public doc vector).
        // Timestamp = 1551113065 (2019-02-25 UTC), service = cvm, host = cvm.tencentcloudapi.com
        const TC_DOC_ID: &str = "TC3_DOC_EXAMPLE_ID";
        let app = signing_app(
            "cvm.tencentcloudapi.com",
            json!({
                "dialect": "tc3_hmac_sha256",
                "service": "cvm"
            }),
        );
        let signer = RequestSigner::from_application(&app).unwrap();
        let mut headers = HeaderMap::new();
        headers.insert(
            header::CONTENT_TYPE,
            HeaderValue::from_static("application/json; charset=utf-8"),
        );
        headers.insert(
            header::HOST,
            HeaderValue::from_static("cvm.tencentcloudapi.com"),
        );
        // Official doc test vector signs `content-type;host` when X-TC-Action is checked:
        // first test without X-TC-Action to match the exact official doc signature hex!
        let body = Bytes::from_static(
            br#"{"Limit": 1, "Filters": [{"Values": ["\u672a\u547d\u540d"], "Name": "instance-name"}]}"#,
        );
        let ts = OffsetDateTime::from_unix_timestamp(1_551_113_065).unwrap();
        let uri: Uri = "/".parse().unwrap();
        signer
            .sign(
                &Method::POST,
                &uri,
                &mut headers,
                Some(&body),
                Some(CredentialData::AccessKey {
                    access_key_id: TC_DOC_ID.into(),
                    secret_access_key: "Gu5t9xGARNpq86cd98joQYCN3EXAMPLE".into(),
                    session_token: None,
                }),
                ts,
            )
            .unwrap();
        assert_eq!(
            headers[header::AUTHORIZATION].to_str().unwrap(),
            "TC3-HMAC-SHA256 Credential=TC3_DOC_EXAMPLE_ID/2019-02-25/cvm/tc3_request, SignedHeaders=content-type;host, Signature=72e494ea809ad7a8c8f7a4507b9bddcbaa8e581f516e8da2f66e2c5a96525168"
        );

        // Verify TC3 header-value lowercasing invariant (`X-TC-Action: DescribeInstances` and
        // `Content-Type: application/json; charset=UTF-8` produce the exact same signature as
        // pre-lowercased values in CanonicalHeaders):
        let mut headers_mixed_case = HeaderMap::new();
        headers_mixed_case.insert(
            header::CONTENT_TYPE,
            HeaderValue::from_static("application/json; charset=UTF-8"),
        );
        headers_mixed_case.insert(
            header::HOST,
            HeaderValue::from_static("CVM.TencentCloudApi.COM"),
        );
        headers_mixed_case.insert(
            HeaderName::from_static("x-tc-action"),
            HeaderValue::from_static("DescribeInstances"),
        );
        let mut headers_lower_case = HeaderMap::new();
        headers_lower_case.insert(
            header::CONTENT_TYPE,
            HeaderValue::from_static("application/json; charset=utf-8"),
        );
        headers_lower_case.insert(
            header::HOST,
            HeaderValue::from_static("cvm.tencentcloudapi.com"),
        );
        headers_lower_case.insert(
            HeaderName::from_static("x-tc-action"),
            HeaderValue::from_static("describeinstances"),
        );
        for hdrs in [&mut headers_mixed_case, &mut headers_lower_case] {
            signer
                .sign(
                    &Method::POST,
                    &uri,
                    hdrs,
                    Some(&body),
                    Some(CredentialData::AccessKey {
                        access_key_id: TC_DOC_ID.into(),
                        secret_access_key: "Gu5t9xGARNpq86cd98joQYCN3EXAMPLE".into(),
                        session_token: None,
                    }),
                    ts,
                )
                .unwrap();
        }
        assert_eq!(
            headers_mixed_case[header::AUTHORIZATION],
            headers_lower_case[header::AUTHORIZATION]
        );
        assert!(
            headers_mixed_case[header::AUTHORIZATION]
                .to_str()
                .unwrap()
                .contains("SignedHeaders=content-type;host;x-tc-action")
        );

        // Now verify X-TC-Action PascalCase value is lowercased in CanonicalHeaders (`x-tc-action:describeinstances`)
        // and UNSIGNED-PAYLOAD uses double SHA-256!
        let app_unsigned = signing_app(
            "hunyuan.tencentcloudapi.com",
            json!({
                "dialect": "tc3_hmac_sha256",
                "service": "hunyuan",
                "payload_signing": "unsigned_payload"
            }),
        );
        let signer_unsigned = RequestSigner::from_application(&app_unsigned).unwrap();
        assert_eq!(
            signer_unsigned.payload_requirement(),
            PayloadRequirement::StreamPassthrough
        );
        let mut h2 = HeaderMap::new();
        h2.insert(
            header::HOST,
            HeaderValue::from_static("hunyuan.tencentcloudapi.com"),
        );
        h2.insert(
            HeaderName::from_static("x-tc-action"),
            HeaderValue::from_static("ChatCompletions"),
        );
        signer_unsigned
            .sign(
                &Method::POST,
                &uri,
                &mut h2,
                None,
                Some(CredentialData::AccessKey {
                    access_key_id: "AKID123".into(),
                    secret_access_key: "SK456".into(),
                    session_token: Some("STS_TOK_789".into()),
                }),
                ts,
            )
            .unwrap();
        assert_eq!(h2["x-tc-content-sha256"], "UNSIGNED-PAYLOAD");
        assert_eq!(h2["x-tc-token"], "STS_TOK_789");
        assert!(
            h2[header::AUTHORIZATION]
                .to_str()
                .unwrap()
                .contains("SignedHeaders=content-type;host;x-tc-action")
        );
    }

    #[test]
    fn matches_feishu_custom_bot_official_inverted_hmac_vector_and_registers_sign_echo_needle() {
        let app = signing_app(
            "open.feishu.cn",
            json!({
                "dialect": "feishu_bot_sign"
            }),
        );
        let signer = RequestSigner::from_application(&app).unwrap();
        assert_eq!(
            signer.payload_requirement(),
            PayloadRequirement::MutateJsonBody
        );
        assert!(signer.prefers_tls_only_default_probe());

        let ts = OffsetDateTime::from_unix_timestamp(1_599_360_473).unwrap();
        let secret = "FEISHU_BOT_SEC_test_secret_12345";
        let expected_sign =
            STANDARD.encode(hmac_sha256(format!("1599360473\n{secret}").as_bytes(), b""));
        let normal_non_inverted = STANDARD.encode(hmac_sha256(secret.as_bytes(), b"1599360473"));
        assert_ne!(expected_sign, normal_non_inverted);

        let uri: Uri = "/open-apis/bot/v2/hook/11111111-2222-3333-4444-555555555555"
            .parse()
            .unwrap();
        let mut headers = HeaderMap::new();
        // Client-supplied spoofed timestamp/sign must be unconditionally overwritten:
        let raw_body = Bytes::from_static(
            br#"{"timestamp":"1","sign":"spoof","msg_type":"text","content":{"text":"hello"}}"#,
        );
        let applied = signer
            .sign(
                &Method::POST,
                &uri,
                &mut headers,
                Some(&raw_body),
                Some(CredentialData::Token {
                    secret: secret.into(),
                }),
                ts,
            )
            .unwrap();
        let mutated = applied.mutated_body.expect("expected mutated JSON body");
        let parsed: Value = serde_json::from_slice(&mutated).unwrap();
        assert_eq!(parsed["timestamp"], "1599360473");
        assert_eq!(parsed["sign"], expected_sign);
        assert_eq!(parsed["content"]["text"], "hello");

        // Both long-lived `secret` AND 1-hour capability `expected_sign` must be in echo_needles!
        assert!(
            applied
                .echo_needles
                .iter()
                .any(|n| n.as_slice() == secret.as_bytes())
        );
        assert!(
            applied
                .echo_needles
                .iter()
                .any(|n| n.as_slice() == expected_sign.as_bytes())
        );

        // Non-Object JSON (e.g. array) or non-POST method must be rejected locally:
        let arr_body = Bytes::from_static(b"[1,2,3]");
        assert!(
            signer
                .sign(
                    &Method::POST,
                    &uri,
                    &mut HeaderMap::new(),
                    Some(&arr_body),
                    Some(CredentialData::Token {
                        secret: secret.into(),
                    }),
                    ts,
                )
                .is_err()
        );
        assert!(
            signer
                .sign(
                    &Method::GET,
                    &uri,
                    &mut HeaderMap::new(),
                    Some(&Bytes::from_static(b"{}")),
                    Some(CredentialData::Token {
                        secret: secret.into(),
                    }),
                    ts,
                )
                .is_err()
        );
    }

    #[test]
    fn signs_generic_hmac_sha256_headers_across_templates_and_encodings() {
        // 1. GitHub-style `X-Hub-Signature-256: sha256=<hex>` over raw body
        let gh_app = signing_app(
            "hooks.example.com",
            json!({
                "dialect": "hmac_sha256_header",
                "signature_header": "X-Hub-Signature-256",
                "payload_template": "raw_body",
                "output_encoding": "hex_lower",
                "signature_prefix": "sha256="
            }),
        );
        let gh_signer = RequestSigner::from_application(&gh_app).unwrap();
        assert_eq!(
            gh_signer.payload_requirement(),
            PayloadRequirement::ReadOnlyBuffer
        );
        assert!(gh_signer.prefers_tls_only_default_probe());

        let ts = OffsetDateTime::from_unix_timestamp(1_700_000_000).unwrap();
        let body = Bytes::from_static(br#"{"event":"deploy"}"#);
        let uri: Uri = "/webhook".parse().unwrap();
        let mut headers = HeaderMap::new();
        let applied = gh_signer
            .sign(
                &Method::POST,
                &uri,
                &mut headers,
                Some(&body),
                Some(CredentialData::Token {
                    secret: "whsec_key_123".into(),
                }),
                ts,
            )
            .unwrap();
        assert!(applied.mutated_body.is_none());
        let expected_hex = hex_lower(&hmac_sha256(b"whsec_key_123", &body));
        assert_eq!(
            headers["x-hub-signature-256"].to_str().unwrap(),
            format!("sha256={expected_hex}")
        );

        // 2. Timestamp + dot + body with Base64 encoding
        let ts_app = signing_app(
            "hooks.example.com",
            json!({
                "dialect": "hmac_sha256_header",
                "signature_header": "X-Webhook-Signature",
                "timestamp_header": "X-Webhook-Timestamp",
                "payload_template": "timestamp_dot_body",
                "output_encoding": "base64",
                "signature_prefix": "v1,"
            }),
        );
        let ts_signer = RequestSigner::from_application(&ts_app).unwrap();
        let mut h2 = HeaderMap::new();
        ts_signer
            .sign(
                &Method::POST,
                &uri,
                &mut h2,
                Some(&body),
                Some(CredentialData::Token {
                    secret: "whsec_key_123".into(),
                }),
                ts,
            )
            .unwrap();
        assert_eq!(h2["x-webhook-timestamp"], "1700000000");
        let expected_b64 = STANDARD.encode(hmac_sha256(
            b"whsec_key_123",
            b"1700000000.{\"event\":\"deploy\"}",
        ));
        assert_eq!(
            h2["x-webhook-signature"].to_str().unwrap(),
            format!("v1,{expected_b64}")
        );

        // Reserved transport headers must be rejected:
        let bad_hdr_app = signing_app(
            "hooks.example.com",
            json!({
                "dialect": "hmac_sha256_header",
                "signature_header": "Authorization"
            }),
        );
        assert!(RequestSigner::from_application(&bad_hdr_app).is_err());
    }
}
