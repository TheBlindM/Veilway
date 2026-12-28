//! Only fixed JumpServer API paths are requested. The owner explicitly supplies
//! a web origin and web credentials, never an SSH secret from application storage.
use super::{diagnostics, invalid_request, invalid_response, timed_out};
use crate::{AppState, native_connection, native_routing};
use axum::{
    body::Bytes,
    http::{HeaderValue, Method, Request, StatusCode, header, response::Parts},
};
use http_body_util::{BodyExt, Full, Limited};
use hyper::client::conn::http1::{self, SendRequest};
use hyper_util::rt::TokioIo;
use serde_json::Value;
use std::{net::IpAddr, sync::Mutex, time::Duration};
use time::OffsetDateTime;
use tokio::time::timeout;
use url::{Position, Url};
use uuid::Uuid;
use veilway_connect::{ConnectionDialer, ConnectionStream};
use veilway_domain::{Application, ConnectionRoute, DomainError, ErrorCode, NetworkEndpoint};
use zeroize::Zeroizing;

#[path = "signature.rs"]
mod signature;

/// Borrow the secret only for requests in the current sync. No Debug or
/// Serialize implementation: an access key or bearer must never enter logs.
#[derive(Clone, Copy)]
pub(super) enum Auth<'a> {
    Bearer(&'a str),
    AccessKey { id: &'a str, secret: &'a str },
}

enum Transport {
    Https { ca_pem: Option<String> },
    PrivateHttp,
}

impl Transport {
    fn unreachable(&self) -> DomainError {
        let message = match self {
            Self::Https { .. } => "Check the JumpServer address, route and TLS certificate",
            Self::PrivateHttp => "Check the JumpServer HTTP address, port and network route",
        };
        DomainError::new(ErrorCode::UpstreamUnavailable, message)
    }
}

fn private_ip(ip: IpAddr) -> bool {
    // The routed dialer still applies its protected endpoints and dev-only
    // loopback policy. Include shared IPv4 space for private overlay networks.
    match ip.to_canonical() {
        IpAddr::V4(v4) => {
            v4.is_private() || v4.is_loopback() || matches!(v4.octets(), [100, 64..=127, _, _])
        }
        IpAddr::V6(v6) => v6.is_unique_local() || v6.is_loopback(),
    }
}

// Resolve exactly once for the entire sign-in, MFA and catalog exchange.
// Pass only the chosen literal to the normal dialer, including via a proxy.
async fn pin_private(endpoint: &mut NetworkEndpoint) -> Result<(), DomainError> {
    let selected = timeout(
        Duration::from_secs(10),
        tokio::net::lookup_host((endpoint.host.as_str(), endpoint.port)),
    )
    .await
    .map_err(|_| timed_out())?
    .map_err(|_| Transport::PrivateHttp.unreachable())?
    .map(|addr| addr.ip().to_canonical())
    .find(|ip| private_ip(*ip))
    .ok_or_else(|| {
        DomainError::capability_denied("JumpServer HTTP sync requires a private network address")
    })?;
    endpoint.host = selected.to_string();
    Ok(())
}

pub(super) fn authentication_failed() -> DomainError {
    DomainError::validation("JumpServer API authentication failed")
}

pub(super) struct Site {
    pub(super) origin: String,
    authority: String,
    endpoint: NetworkEndpoint,
    transport: Transport,
}

impl Site {
    pub(super) fn ca_pem(&self) -> Option<&str> {
        match &self.transport {
            Transport::Https { ca_pem } => ca_pem.as_deref(),
            Transport::PrivateHttp => None,
        }
    }

    pub(super) fn is_http(&self) -> bool {
        matches!(self.transport, Transport::PrivateHttp)
    }

    pub(super) async fn parse(
        input: &str,
        ca_pem: Option<String>,
        allow_insecure_http: bool,
        auto_refresh: bool,
    ) -> Result<Self, DomainError> {
        let bad = || DomainError::validation("Enter the JumpServer HTTP or HTTPS origin");
        if input.len() > 2048
            || input.contains(['@', '\\', '%'])
            || input.chars().any(|c| c.is_control() || c.is_whitespace())
        {
            return Err(bad());
        }
        let url = Url::parse(input).map_err(|_| bad())?;
        let port = url.port_or_known_default().ok_or_else(bad)?;
        if !matches!(url.scheme(), "https" | "http")
            || url.path() != "/"
            || url.query().is_some()
            || url.fragment().is_some()
            || !url.username().is_empty()
            || url.password().is_some()
            || matches!(port, 0 | 2222)
            || input
                .split_once("://")
                .is_none_or(|(_, rest)| rest.strip_suffix('/').unwrap_or(rest).contains('/'))
        {
            return Err(bad());
        }
        let host = url
            .host_str()
            .ok_or_else(bad)?
            .trim_matches(['[', ']'])
            .to_string();
        let authority = url[Position::BeforeHost..Position::AfterPort].to_owned();
        let ca_pem = ca_pem.filter(|s| !s.trim().is_empty());
        if ca_pem.as_ref().is_some_and(|pem| {
            pem.len() > 65536
                || pem.contains("PRIVATE KEY")
                || !pem.trim_start().starts_with("-----BEGIN CERTIFICATE-----")
        }) {
            return Err(invalid_request());
        }
        let mut endpoint = NetworkEndpoint { host, port };
        endpoint.validate().map_err(|_| bad())?;
        let transport = if url.scheme() == "http" {
            if !allow_insecure_http {
                return Err(DomainError::validation(
                    "Confirm the risk before using HTTP on a trusted network",
                ));
            }
            if auto_refresh || ca_pem.is_some() {
                return Err(invalid_request());
            }
            pin_private(&mut endpoint).await?;
            Transport::PrivateHttp
        } else {
            if allow_insecure_http {
                return Err(invalid_request());
            }
            Transport::Https { ca_pem }
        };
        Ok(Self {
            origin: url.origin().ascii_serialization(),
            authority,
            endpoint,
            transport,
        })
    }
}

struct Connection {
    sender: SendRequest<Full<Bytes>>,
    task: tokio::task::JoinHandle<()>,
}

impl Drop for Connection {
    fn drop(&mut self) {
        self.task.abort();
    }
}

pub(super) struct Client<'a> {
    site: &'a Site,
    dialer: ConnectionDialer,
    route: ConnectionRoute,
    pool: Mutex<Vec<Connection>>,
}

impl<'a> Client<'a> {
    pub(super) async fn new(
        state: &AppState,
        app: &Application,
        site: &'a Site,
    ) -> Result<Self, DomainError> {
        Ok(Self {
            site,
            dialer: native_routing::dialer(state, app.workspace_id)
                .await
                .map_err(|_| site.transport.unreachable())?,
            route: native_routing::route(app).map_err(|_| site.transport.unreachable())?,
            pool: Mutex::default(),
        })
    }

    async fn connection(&self) -> Result<Connection, DomainError> {
        loop {
            let cached = self.pool.lock().unwrap_or_else(|p| p.into_inner()).pop();
            let Some(mut conn) = cached else { break };
            if conn.sender.ready().await.is_ok() {
                return Ok(conn);
            }
        }
        let stream: Box<dyn ConnectionStream> = match &self.site.transport {
            Transport::Https { ca_pem } => native_connection::connect_https(
                &self.dialer,
                &self.site.endpoint,
                &self.route,
                ca_pem.as_deref(),
            )
            .await
            .map_err(|_| self.site.transport.unreachable())?,
            Transport::PrivateHttp => Box::new(
                self.dialer
                    .connect(&self.site.endpoint, &self.route)
                    .await
                    .map_err(|_| self.site.transport.unreachable())?,
            ),
        };
        let (sender, transport) = http1::handshake(TokioIo::new(stream))
            .await
            .map_err(|_| self.site.transport.unreachable())?;
        let task = tokio::spawn(async move {
            let _ = transport.await;
        });
        Ok(Connection { sender, task })
    }

    async fn send(
        &self,
        mut req: Request<Full<Bytes>>,
        stage: &'static str,
        auth: Option<Auth<'_>>,
    ) -> Result<(Parts, Value), DomainError> {
        timeout(Duration::from_secs(25), async {
            let mut conn = self.connection().await?;
            if let Some(auth) = auth {
                auth.apply(&mut req, OffsetDateTime::now_utc())?;
            }
            // Never follow redirects or retry an authentication request.
            let response = conn
                .sender
                .send_request(req)
                .await
                .map_err(|_| self.site.transport.unreachable())?;
            let status = response.status();
            if !matches!(status, StatusCode::OK | StatusCode::CREATED) {
                let reason = match status {
                    StatusCode::BAD_REQUEST | StatusCode::UNAUTHORIZED => {
                        diagnostics::rejection(response.into_body()).await
                    }
                    StatusCode::FORBIDDEN => "forbidden",
                    StatusCode::TOO_MANY_REQUESTS => "rate_limited",
                    _ if status.is_redirection() => "redirect",
                    _ => "unexpected_status",
                };
                diagnostics::warn(stage, status, reason);
                return Err(match status {
                    StatusCode::UNAUTHORIZED if matches!(auth, Some(Auth::AccessKey { .. })) => {
                        DomainError::validation("JumpServer access key authentication failed")
                    }
                    StatusCode::BAD_REQUEST | StatusCode::UNAUTHORIZED => authentication_failed(),
                    StatusCode::FORBIDDEN => {
                        DomainError::capability_denied("JumpServer API access denied")
                    }
                    StatusCode::TOO_MANY_REQUESTS => DomainError::new(
                        ErrorCode::RateLimited,
                        "JumpServer API rate limit reached",
                    ),
                    _ => invalid_response(),
                });
            }
            let (parts, body) = response.into_parts();
            let body = Limited::new(body, 4 * 1024 * 1024)
                .collect()
                .await
                .map_err(|_| invalid_response())?
                .to_bytes();
            let data = serde_json::from_slice(&body).map_err(|_| invalid_response())?;
            if !conn.sender.is_closed() {
                self.pool
                    .lock()
                    .unwrap_or_else(|p| p.into_inner())
                    .push(conn);
            }
            Ok((parts, data))
        })
        .await
        .map_err(|_| timed_out())?
    }

    fn request(
        &self,
        path: &str,
        method: Method,
    ) -> Result<axum::http::request::Builder, DomainError> {
        if !path.starts_with("/api/v1/") || path.contains("..") {
            return Err(invalid_request());
        }
        Ok(Request::builder()
            .method(method)
            .uri(path)
            .header(header::HOST, &self.site.authority)
            .header(header::ACCEPT, "application/json"))
    }

    pub(super) async fn get(
        &self,
        path: &str,
        auth: Auth<'_>,
        organization: Option<Uuid>,
    ) -> Result<Value, DomainError> {
        let mut request = self.request(path, Method::GET)?;
        if let Some(id) = organization {
            request = request.header("X-JMS-ORG", id.to_string());
        }
        let req = request
            .body(Full::default())
            .map_err(|_| invalid_request())?;
        let stage = diagnostics::catalog_stage(path);
        let (parts, data) = self.send(req, stage, Some(auth)).await?;
        if data.get("error").is_some() {
            diagnostics::warn(stage, parts.status, "unexpected_response");
        }
        Ok(data)
    }

    pub(super) async fn auth(
        &self,
        method: Method,
        suffix: &'static str,
        body: Vec<u8>,
        cookie: &mut Option<Zeroizing<String>>,
    ) -> Result<Value, DomainError> {
        let stage = diagnostics::auth_stage(suffix, cookie.is_some());
        let cancel = method == Method::DELETE;
        let mut request = self
            .request(&format!("/api/v1/authentication/{suffix}/"), method)?
            .header(header::CONTENT_TYPE, "application/json");
        if let Some(session) = cookie {
            let mut header = HeaderValue::from_str(session).map_err(|_| invalid_response())?;
            header.set_sensitive(true);
            request = request.header(header::COOKIE, header);
        }
        let (parts, data) = self
            .send(
                request
                    .body(Full::new(Bytes::from(body)))
                    .map_err(|_| invalid_request())?,
                stage,
                None,
            )
            .await?;
        // JumpServer 4.10.16 uses SESSION_COOKIE_NAME_PREFIX + "sessionid".
        // Scope the cookie to this exact origin and this single sign-in exchange.
        for value in parts.headers.get_all(header::SET_COOKIE) {
            if let Ok(raw) = value.to_str()
                && let Some(pair) = raw.split(';').next()
                && let Some((name, value)) = pair.split_once('=')
                && name.ends_with("sessionid")
                && name
                    .bytes()
                    .all(|c| c.is_ascii_alphanumeric() || b"_.-".contains(&c))
            {
                if pair.len() > 4096 {
                    return Err(invalid_response());
                }
                if matches!(self.site.transport, Transport::PrivateHttp)
                    && raw.split(';').skip(1).any(|attr| {
                        attr.split('=')
                            .next()
                            .is_some_and(|name| name.trim().eq_ignore_ascii_case("secure"))
                    })
                {
                    diagnostics::warn(stage, parts.status, "secure_cookie_requires_https");
                    return Err(DomainError::new(
                        ErrorCode::UpstreamUnavailable,
                        "JumpServer requires HTTPS for this session",
                    ));
                }
                *cookie = (!value.is_empty()).then(|| Zeroizing::new(pair.to_owned()));
            }
        }
        if !cancel {
            diagnostics::auth_result(stage, parts.status, &data, cookie.is_some());
        }
        Ok(data)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[tokio::test]
    async fn https_remains_the_default_and_requires_an_origin() {
        for origin in [
            "http://jump.example",
            "https://user:pass@jump.example",
            "https://jump.example:2222",
            "https://jump.example/api",
            "https://jump.example?x=a",
            "https://jump.example/#secret",
            "https://jump.example/a/..",
            "https://jump.example\\evil",
        ] {
            assert!(Site::parse(origin, None, false, false).await.is_err());
        }
        let site = Site::parse("https://[::1]:8443/", None, false, true)
            .await
            .unwrap();
        assert_eq!(site.authority, "[::1]:8443");
        assert_eq!(site.endpoint.host, "::1");
        assert!(
            Site::parse(
                "https://jump.example",
                Some("-----BEGIN PRIVATE KEY-----".into()),
                false,
                false
            )
            .await
            .is_err()
        );
    }

    #[tokio::test]
    async fn http_requires_confirmation_and_never_saves_a_refresh_token() {
        let origin = "http://10.2.3.4";
        let site = Site::parse(origin, None, true, false).await.unwrap();
        assert!(matches!(site.transport, Transport::PrivateHttp));
        assert_eq!(site.endpoint.port, 80);
        assert_eq!(site.authority, "10.2.3.4");
        assert!(Site::parse(origin, None, false, false).await.is_err());
        assert!(Site::parse(origin, None, true, true).await.is_err());
        assert!(
            Site::parse(
                origin,
                Some("-----BEGIN CERTIFICATE-----".into()),
                true,
                false
            )
            .await
            .is_err()
        );
        assert!(
            Site::parse("https://10.2.3.4", None, true, false)
                .await
                .is_err()
        );
        assert!(
            Site::parse("http://10.2.3.4:2222", None, true, false)
                .await
                .is_err()
        );
        assert!(
            Site::parse("http://10.2.3.4/path", None, true, false)
                .await
                .is_err()
        );
        let ipv6 = Site::parse("http://[fd00::a]:8080", None, true, false)
            .await
            .unwrap();
        assert_eq!(ipv6.endpoint.host, "fd00::a");
        assert_eq!(ipv6.authority, "[fd00::a]:8080");
    }

    #[test]
    fn restrict_cleartext_to_internal_targets_even_for_mapped_addresses() {
        for ip in [
            "127.0.0.1",
            "::1",
            "192.168.1.8",
            "172.16.1.1",
            "::ffff:10.1.2.3",
            "fd00::5",
            "100.64.1.2",
        ] {
            assert!(private_ip(ip.parse().unwrap()));
        }
        for ip in [
            "0.0.0.0",
            "100.128.1.2",
            "169.254.169.254",
            "::ffff:192.0.2.12",
            "2001:db8::1",
            "::",
            "fe80::3",
            "192.0.2.1",
        ] {
            assert!(!private_ip(ip.parse().unwrap()));
        }
    }
}
