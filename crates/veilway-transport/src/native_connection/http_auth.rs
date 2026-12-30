use axum::{
    body::Bytes,
    http::{HeaderMap, HeaderName, HeaderValue, Method, Uri, header},
};
use base64::{Engine, engine::general_purpose::STANDARD};
use time::OffsetDateTime;
use veilway_domain::{Application, CredentialData, DomainError, NetworkEndpoint};
use zeroize::Zeroizing;

use super::{
    http_signing::RequestSigner,
    token_exchange::{ResolvedExchangedToken, TokenExchangeSpec},
};
/// Hard ceiling for any HTTP request path that buffers the request body in gateway RAM.
pub(crate) const MAX_BUFFERED_REQUEST_BYTES: usize = 64 * 1024 * 1024;

/// Maximum length of a single secret-echo needle so `ResponseStream` cross-frame
/// retention never exceeds 63 bytes.
pub(crate) const MAX_ECHO_NEEDLE_BYTES: usize = 64;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum PayloadRequirement {
    /// Request body streams directly with O(1) gateway memory.
    StreamPassthrough,
    /// Request body is buffered up to `<= 64 MiB` for read-only hashing/signing.
    ReadOnlyBuffer,
    /// Request body is buffered up to `<= 64 MiB` and replaced with a signed JSON payload.
    MutateJsonBody,
}

pub(crate) struct AppliedOutboundAuth {
    pub path_and_query: Zeroizing<String>,
    pub mutated_body: Option<Bytes>,
    pub echo_needles: Vec<Zeroizing<Vec<u8>>>,
}

#[derive(Debug, Clone)]
pub(crate) enum OutboundHttpAuth {
    None,
    Basic,
    Bearer,
    Header { name: HeaderName },
    Query { name: String },
    TokenExchange(Box<TokenExchangeSpec>),
    RequestSigning(RequestSigner),
}

fn invalid(msg: &'static str) -> DomainError {
    DomainError::validation(msg)
}

pub(crate) fn is_reserved_transport_header(name: &str) -> bool {
    matches!(
        name,
        "authorization"
            | "proxy-authorization"
            | super::client_auth::VERIFIER_HEADER
            | super::client_auth::TUNNEL_TOKEN_HEADER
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
}

/// Format the upstream `Host` header, eliding standard default ports (`:443` for `https`,
/// `:80` for `http`) while preserving explicit non-default ports and IPv6 brackets.
pub(crate) fn host_header_value(scheme: &str, target: &NetworkEndpoint) -> String {
    let default_port = if scheme == "http" { 80 } else { 443 };
    let host = if target.host.contains(':') && !target.host.starts_with('[') {
        format!("[{}]", target.host)
    } else {
        target.host.clone()
    };
    if target.port == default_port {
        host
    } else {
        format!("{host}:{}", target.port)
    }
}

/// Register a secret material into bounded response-echo needles (`<= 64` bytes per needle).
/// Public identifiers (such as `access_key_id`) must never be passed to this function.
pub(crate) fn push_echo_secret(needles: &mut Vec<Zeroizing<Vec<u8>>>, raw: &[u8]) {
    if raw.is_empty() {
        return;
    }
    let mut push_unique = |slice: &[u8]| {
        if !slice.is_empty() && !needles.iter().any(|existing| existing.as_slice() == slice) {
            needles.push(Zeroizing::new(slice.to_vec()));
        }
    };
    if raw.len() <= MAX_ECHO_NEEDLE_BYTES {
        push_unique(raw);
        return;
    }
    // For long tokens (e.g. multi-KiB JWTs or STS session tokens), extract a 64-byte
    // interior payload slice and the 64-byte trailing signature slice so generic JWT
    // headers (`eyJhbGci...`) never trigger false positives while cross-frame retention
    // stays capped at 63 bytes.
    let mid_start = (raw.len() / 2).saturating_sub(MAX_ECHO_NEEDLE_BYTES / 2);
    let mid_end = (mid_start + MAX_ECHO_NEEDLE_BYTES).min(raw.len());
    if mid_end - mid_start >= 8 {
        push_unique(&raw[mid_start..mid_end]);
    }
    let tail_start = raw.len() - MAX_ECHO_NEEDLE_BYTES;
    push_unique(&raw[tail_start..]);
}

/// Register both the raw token bytes and its `application/x-www-form-urlencoded` form into
/// `echo_needles` so URL-encoded echoes in headers or bodies are blocked across all modes.
pub(crate) fn push_echo_secret_with_url_encoded(needles: &mut Vec<Zeroizing<Vec<u8>>>, raw: &str) {
    push_echo_secret(needles, raw.as_bytes());
    let url_encoded =
        Zeroizing::new(url::form_urlencoded::byte_serialize(raw.as_bytes()).collect::<String>());
    if url_encoded.as_str() != raw {
        push_echo_secret(needles, url_encoded.as_bytes());
    }
}

pub(crate) fn has_unsafe_path_traversal_bytes(path: &str) -> bool {
    !path.starts_with('/')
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
}

pub(crate) fn append_query_token(
    requested: &Uri,
    path_and_query: &mut String,
    param: &str,
    secret: &str,
    echo_needles: &mut Vec<Zeroizing<Vec<u8>>>,
) -> Result<(), DomainError> {
    if url::form_urlencoded::parse(requested.query().unwrap_or("").as_bytes())
        .any(|(key, _)| key == param)
    {
        return Err(invalid(
            "Request already contains the configured authentication field",
        ));
    }
    push_echo_secret_with_url_encoded(echo_needles, secret);
    let pair = Zeroizing::new(
        url::form_urlencoded::Serializer::new(String::new())
            .append_pair(param, secret)
            .finish(),
    );
    path_and_query.push(if requested.query().is_some() {
        '&'
    } else {
        '?'
    });
    path_and_query.push_str(&pair);
    Ok(())
}

impl OutboundHttpAuth {
    pub(crate) fn from_application(app: &Application) -> Result<Self, DomainError> {
        let mode = app.config["authentication"].as_str().unwrap_or("none");
        let scheme = app.config["scheme"].as_str().unwrap_or("https");
        if mode != "none" && scheme == "http" {
            return Err(invalid("HTTP credentials require an HTTPS upstream"));
        }
        let injection_name = || {
            app.config["injection_name"]
                .as_str()
                .filter(|value| !value.is_empty())
                .ok_or_else(|| invalid("HTTP authentication requires a configured name"))
        };
        match mode {
            "none" => Ok(Self::None),
            "basic" => Ok(Self::Basic),
            "bearer" => Ok(Self::Bearer),
            "header" => {
                let raw_name = injection_name()?;
                let name = HeaderName::from_bytes(raw_name.as_bytes())
                    .map_err(|_| invalid("Invalid credential header"))?;
                if is_reserved_transport_header(name.as_str()) {
                    return Err(invalid("Header is reserved for HTTP transport"));
                }
                Ok(Self::Header { name })
            }
            "query" => Ok(Self::Query {
                name: injection_name()?.to_owned(),
            }),
            "token_exchange" => Ok(Self::TokenExchange(Box::new(
                TokenExchangeSpec::from_application(app)?,
            ))),
            "request_signing" => Ok(Self::RequestSigning(RequestSigner::from_application(app)?)),
            _ => Err(invalid(
                "HTTP authentication credential is unavailable or incompatible",
            )),
        }
    }

    pub(crate) fn audit_label_for(app: &Application) -> &'static str {
        match app.config["authentication"].as_str() {
            Some("header") => "header",
            Some("bearer") => "bearer",
            Some("query") => "query",
            Some("basic") => "basic",
            Some("token_exchange") => "token_exchange",
            Some("request_signing") => "request_signing",
            _ => "none",
        }
    }

    pub(crate) fn payload_requirement(&self) -> PayloadRequirement {
        match self {
            Self::None
            | Self::Basic
            | Self::Bearer
            | Self::Header { .. }
            | Self::Query { .. }
            | Self::TokenExchange(_) => PayloadRequirement::StreamPassthrough,
            Self::RequestSigning(signer) => signer.payload_requirement(),
        }
    }

    pub(crate) fn prefers_tls_only_default_probe(&self) -> bool {
        match self {
            Self::RequestSigning(signer) => signer.prefers_tls_only_default_probe(),
            _ => false,
        }
    }

    pub(crate) fn virtual_hosted_bucket(&self) -> Option<&str> {
        match self {
            Self::RequestSigning(signer) => signer.virtual_hosted_bucket(),
            _ => None,
        }
    }

    pub(crate) fn supports_aws_chunked_streaming(&self) -> bool {
        match self {
            Self::RequestSigning(signer) => signer.supports_aws_chunked_streaming(),
            _ => false,
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) fn apply(
        &self,
        method: &Method,
        requested: &Uri,
        headers: &mut HeaderMap,
        body: Option<&Bytes>,
        credential: Option<CredentialData>,
        exchanged: Option<&ResolvedExchangedToken>,
        now: OffsetDateTime,
    ) -> Result<AppliedOutboundAuth, DomainError> {
        if let Self::TokenExchange(spec) = self {
            let token = exchanged.ok_or_else(|| {
                invalid("HTTP token_exchange requires a resolved exchanged token")
            })?;
            return spec.apply_exchanged_token(requested, headers, token);
        }
        if let Self::RequestSigning(signer) = self {
            return signer.sign(method, requested, headers, body, credential, now);
        }
        let mut path_and_query = Zeroizing::new(
            requested
                .path_and_query()
                .map(|value| value.as_str())
                .unwrap_or("/")
                .to_owned(),
        );
        let mut echo_needles = Vec::new();

        match (self, credential) {
            (Self::None, _) => {}
            (
                Self::Basic,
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
                push_echo_secret(&mut echo_needles, password.as_bytes());
                push_echo_secret(&mut echo_needles, encoded.as_bytes());
                headers.insert(
                    header::AUTHORIZATION,
                    HeaderValue::from_str(&format!("Basic {}", encoded.as_str()))
                        .map_err(|_| invalid("Invalid Basic Auth credentials"))?,
                );
            }
            (Self::Bearer, Some(CredentialData::Token { secret })) => {
                let secret = Zeroizing::new(secret);
                if secret.is_empty() || secret.len() > 16_384 {
                    return Err(invalid("Invalid HTTP token length"));
                }
                push_echo_secret(&mut echo_needles, secret.as_bytes());
                let value = Zeroizing::new(format!("Bearer {}", secret.as_str()));
                headers.insert(
                    header::AUTHORIZATION,
                    HeaderValue::from_str(&value).map_err(|_| invalid("Invalid bearer token"))?,
                );
            }
            (Self::Header { name }, Some(CredentialData::Token { secret })) => {
                let secret = Zeroizing::new(secret);
                if secret.is_empty() || secret.len() > 16_384 {
                    return Err(invalid("Invalid HTTP token length"));
                }
                push_echo_secret(&mut echo_needles, secret.as_bytes());
                headers.insert(
                    name.clone(),
                    HeaderValue::from_str(&secret).map_err(|_| invalid("Invalid header token"))?,
                );
            }
            (Self::Query { name }, Some(CredentialData::Token { secret })) => {
                let secret = Zeroizing::new(secret);
                if secret.is_empty() || secret.len() > 16_384 {
                    return Err(invalid("Invalid HTTP token length"));
                }
                append_query_token(
                    requested,
                    &mut path_and_query,
                    name,
                    &secret,
                    &mut echo_needles,
                )?;
            }
            _ => {
                return Err(invalid(
                    "HTTP authentication credential is unavailable or incompatible",
                ));
            }
        }

        Ok(AppliedOutboundAuth {
            path_and_query,
            mutated_body: None,
            echo_needles,
        })
    }
}
