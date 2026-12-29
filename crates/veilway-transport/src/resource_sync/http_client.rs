//! Pinned, zero-redirect HTTP/1.1 client & HTTP risk policy enforcement for
//! outbound Resource Sync Provider control-plane calls (`ADR-0033`).

use std::{
    net::{IpAddr, SocketAddr},
    sync::{Arc, Mutex},
    time::Duration,
};

use axum::{
    body::Bytes,
    http::{HeaderMap, HeaderValue, Method, Request, StatusCode, header},
};
use http_body_util::{BodyExt, Full, Limited};
use hyper::client::conn::http1::{self, SendRequest};
use hyper_util::rt::TokioIo;
use rustls::{
    ClientConfig, RootCertStore,
    pki_types::{CertificateDer, ServerName, pem::PemObject},
};
use serde_json::{Value, json};
use url::{Position, Url};
use veilway_connect::{ConnectionAddressPolicy, ConnectionDialer, ConnectionStream};
use veilway_domain::{ConnectionRoute, DomainError, ErrorCode, NetworkEndpoint, WorkspaceId};

use crate::{AppState, error::ApiError, native_routing};

use super::provider::ResourceSyncError;

pub const SYNC_CONNECT_TIMEOUT: Duration = Duration::from_secs(15);
pub const SYNC_REQUEST_TIMEOUT: Duration = Duration::from_secs(240);
const MAX_RESPONSE_BODY_BYTES: usize = 4 * 1024 * 1024;

pub fn is_private_or_allowed_loopback(ip: IpAddr, allow_loopback: bool) -> bool {
    let canonical = match ip {
        IpAddr::V6(v6) => v6.to_ipv4_mapped().map_or(IpAddr::V6(v6), IpAddr::V4),
        other => other,
    };
    match canonical {
        IpAddr::V4(v4) => {
            v4.is_private()
                || matches!(v4.octets(), [100, 64..=127, _, _])
                || (allow_loopback && v4.is_loopback())
        }
        IpAddr::V6(v6) => v6.is_unique_local() || (allow_loopback && v6.is_loopback()),
    }
}

pub async fn build_address_policy(
    state: &AppState,
) -> Result<ConnectionAddressPolicy, DomainError> {
    let mut policy = ConnectionAddressPolicy {
        allow_loopback: state.admin_auth.loopback_development(),
        ..Default::default()
    };
    let listen = std::env::var("VEILWAY_LISTEN_ADDR").unwrap_or_else(|_| "127.0.0.1:8080".into());
    if let Ok(address) = listen.parse::<SocketAddr>() {
        policy.protected.push(address);
    }
    let database_url = std::env::var("VEILWAY_DATABASE_URL").ok();
    let vault_url = std::env::var("VEILWAY_VAULT_ADDR").ok();
    let configured_backends: Vec<String> = state
        .store
        .list_secret_backends()
        .await
        .unwrap_or_default()
        .into_iter()
        .map(|b| b.address)
        .collect();
    for endpoint in [
        Some(state.agent_auth.public_origin()),
        database_url.as_deref(),
        vault_url.as_deref(),
    ]
    .into_iter()
    .flatten()
    .chain(configured_backends.iter().map(String::as_str))
    {
        if let Ok(url) = Url::parse(endpoint)
            && let Some(host) = url.host_str()
            && let Some(port) = url.port_or_known_default()
        {
            let host = host.trim_start_matches('[').trim_end_matches(']');
            if let Ok(addresses) = tokio::net::lookup_host((host, port)).await {
                policy.protected.extend(addresses);
            }
        }
    }
    Ok(policy)
}

#[derive(Debug, Clone)]
pub struct ValidatedSyncSite {
    pub normalized_base_url: String,
    pub scheme_is_https: bool,
    pub allow_insecure_http: bool,
    pub host: String,
    pub port: u16,
    pub authority: String,
    pub tls_ca_pem: Option<String>,
}

fn validate_ca_pem(raw: Option<&str>, is_https: bool) -> Result<Option<String>, DomainError> {
    let Some(trimmed) = raw.map(str::trim).filter(|s| !s.is_empty()) else {
        return Ok(None);
    };
    if !is_https {
        return Err(DomainError::validation(
            "tls_ca_pem requires an https:// api_base_url",
        ));
    }
    if trimmed.len() > 65536 || trimmed.contains("PRIVATE KEY") {
        return Err(DomainError::validation(
            "tls_ca_pem must be a valid PEM certificate bundle without private keys",
        ));
    }
    let mut count = 0usize;
    for cert in CertificateDer::pem_slice_iter(trimmed.as_bytes()) {
        cert.map_err(|_| DomainError::validation("tls_ca_pem is not valid PEM"))?;
        count += 1;
    }
    if count == 0 {
        return Err(DomainError::validation(
            "tls_ca_pem must contain at least one X.509 certificate",
        ));
    }
    Ok(Some(trimmed.to_owned()))
}

pub fn parse_sync_site_syntax(
    raw_url: &str,
    tls_ca_pem: Option<&str>,
) -> Result<ValidatedSyncSite, DomainError> {
    let trimmed = raw_url.trim();
    let bad = || DomainError::validation("api_base_url must be a valid HTTP or HTTPS origin");
    if trimmed.is_empty()
        || trimmed.len() > 2048
        || trimmed.contains(['@', '\\', '%'])
        || trimmed.chars().any(|c| c.is_control() || c.is_whitespace())
    {
        return Err(bad());
    }
    let url = Url::parse(trimmed).map_err(|_| bad())?;
    if !matches!(url.scheme(), "https" | "http")
        || url.path() != "/"
        || url.query().is_some()
        || url.fragment().is_some()
        || !url.username().is_empty()
        || url.password().is_some()
        || trimmed
            .split_once("://")
            .is_none_or(|(_, rest)| rest.strip_suffix('/').unwrap_or(rest).contains('/'))
    {
        return Err(bad());
    }
    let port = url
        .port_or_known_default()
        .filter(|p| *p != 0)
        .ok_or_else(bad)?;
    let host = url
        .host_str()
        .ok_or_else(bad)?
        .trim_matches(['[', ']'])
        .to_string();
    let endpoint = NetworkEndpoint {
        host: host.clone(),
        port,
    };
    endpoint.validate().map_err(|_| bad())?;

    let scheme_is_https = url.scheme() == "https";
    let validated_ca = validate_ca_pem(tls_ca_pem, scheme_is_https)?;
    let authority = url[Position::BeforeHost..Position::AfterPort].to_owned();
    let normalized_base_url = url.origin().ascii_serialization();

    Ok(ValidatedSyncSite {
        normalized_base_url,
        scheme_is_https,
        allow_insecure_http: !scheme_is_https,
        host,
        port,
        authority,
        tls_ca_pem: validated_ca,
    })
}

/// Validate `api_base_url`, private-IP HTTP restrictions, SSRF address policy,
/// and explicit risk confirmation for cleartext `http://` on private networks.
pub async fn validate_sync_site_policy(
    state: &AppState,
    raw_url: &str,
    allow_insecure_http: bool,
    tls_ca_pem: Option<&str>,
    require_http_risk_confirmation: bool,
    confirm_insecure_http_risk: bool,
    request_id: &str,
) -> Result<ValidatedSyncSite, ApiError> {
    let fail = |e| ApiError::new(e, request_id);
    let mut site = parse_sync_site_syntax(raw_url, tls_ca_pem).map_err(fail)?;
    let policy = build_address_policy(state).await.map_err(fail)?;

    if site.scheme_is_https {
        site.allow_insecure_http = false;
        if let Ok(ip) = site.host.parse::<IpAddr>() {
            let addr = SocketAddr::new(ip, site.port);
            let endpoint = NetworkEndpoint {
                host: ip.to_string(),
                port: site.port,
            };
            if is_reserved_under_policy(&policy, addr, &endpoint) {
                return Err(fail(DomainError::validation(
                    "api_base_url points to a reserved or protected network address",
                )));
            }
        }
        return Ok(site);
    }

    // Plain `http://`: resolve DNS and verify it resolves to a private/loopback IP
    // allowed by Veilway's address policy. Public addresses are rejected with 400.
    let resolved = tokio::time::timeout(
        SYNC_CONNECT_TIMEOUT,
        tokio::net::lookup_host((site.host.as_str(), site.port)),
    )
    .await
    .map_err(|_| {
        fail(DomainError::validation(
            "Timed out resolving HTTP api_base_url",
        ))
    })?
    .map_err(|_| {
        fail(DomainError::validation(
            "Could not resolve HTTP api_base_url",
        ))
    })?;

    let mut has_any = false;
    let mut found_valid_private = false;
    for addr in resolved {
        has_any = true;
        let endpoint = NetworkEndpoint {
            host: addr.ip().to_string(),
            port: addr.port(),
        };
        if is_private_or_allowed_loopback(addr.ip(), policy.allow_loopback)
            && !is_reserved_under_policy(&policy, addr, &endpoint)
        {
            found_valid_private = true;
            break;
        }
    }
    if !has_any || !found_valid_private {
        return Err(fail(DomainError::validation(
            "Plain HTTP resource sync is only allowed for private network addresses",
        )));
    }
    if !allow_insecure_http {
        return Err(fail(DomainError::validation(
            "Plain HTTP resource sync requires allow_insecure_http to be enabled",
        )));
    }
    if require_http_risk_confirmation && !confirm_insecure_http_risk {
        return Err(ApiError::new(
            DomainError::conflict(
                "Plain HTTP resource sync on a private network requires explicit risk confirmation",
            ),
            request_id,
        )
        .with_details(json!({
            "reason": "insecure_http_risk_confirmation_required"
        })));
    }
    site.allow_insecure_http = true;
    Ok(site)
}

fn is_reserved_under_policy(
    policy: &ConnectionAddressPolicy,
    addr: SocketAddr,
    _endpoint: &NetworkEndpoint,
) -> bool {
    let original = addr.ip();
    let ip = match original {
        IpAddr::V6(v6) => v6.to_ipv4_mapped().map_or(original, IpAddr::V4),
        _ => original,
    };
    if policy.protected.iter().any(|p| {
        p.port() == addr.port() && (p.ip().is_unspecified() || p.ip() == ip || p.ip() == original)
    }) || ip.is_unspecified()
        || ip.is_multicast()
    {
        return true;
    }
    if ip.is_loopback() {
        return !policy.allow_loopback;
    }
    match ip {
        IpAddr::V4(v4) => {
            v4.is_link_local()
                || v4.is_broadcast()
                || v4.octets()[0] == 0
                || v4 == std::net::Ipv4Addr::new(100, 100, 100, 200)
                || v4 == std::net::Ipv4Addr::new(168, 63, 129, 16)
        }
        IpAddr::V6(v6) => {
            v6.is_unicast_link_local()
                || v6 == std::net::Ipv6Addr::new(0xfd00, 0x0ec2, 0, 0, 0, 0, 0, 0x0254)
        }
    }
}

struct PooledConnection {
    sender: SendRequest<Full<Bytes>>,
    task: tokio::task::JoinHandle<()>,
}

impl Drop for PooledConnection {
    fn drop(&mut self) {
        self.task.abort();
    }
}

pub struct PinnedSyncHttpClient {
    site: ValidatedSyncSite,
    pinned_endpoint: NetworkEndpoint,
    dialer: ConnectionDialer,
    tls_config: Option<Arc<ClientConfig>>,
    pool: Mutex<Vec<PooledConnection>>,
}

pub struct RawHttpResponse {
    pub status: StatusCode,
    pub headers: HeaderMap,
    pub body: Bytes,
}

impl PinnedSyncHttpClient {
    pub async fn connect_new(
        state: &AppState,
        workspace_id: WorkspaceId,
        raw_url: &str,
        allow_insecure_http: bool,
        tls_ca_pem: Option<&str>,
    ) -> Result<Self, ResourceSyncError> {
        let site =
            parse_sync_site_syntax(raw_url, tls_ca_pem).map_err(ResourceSyncError::Validation)?;
        if !site.scheme_is_https && !allow_insecure_http {
            return Err(ResourceSyncError::Validation(DomainError::validation(
                "Plain HTTP sync is disabled on this resource sync source",
            )));
        }

        let policy = build_address_policy(state)
            .await
            .map_err(ResourceSyncError::from_domain)?;
        let dialer = native_routing::dialer(state, workspace_id)
            .await
            .map_err(ResourceSyncError::from_domain)?;

        // Resolve DNS once and pin to a validated IP literal for the entire session.
        let resolved = tokio::time::timeout(
            SYNC_CONNECT_TIMEOUT,
            tokio::net::lookup_host((site.host.as_str(), site.port)),
        )
        .await
        .map_err(|_| {
            ResourceSyncError::upstream_unreachable("Timed out resolving upstream sync address")
        })?
        .map_err(|_| {
            ResourceSyncError::upstream_unreachable("Could not resolve upstream sync address")
        })?;

        let selected_ip = resolved
            .filter(|addr| {
                let ep = NetworkEndpoint {
                    host: addr.ip().to_string(),
                    port: addr.port(),
                };
                if is_reserved_under_policy(&policy, *addr, &ep) {
                    return false;
                }
                if !site.scheme_is_https {
                    is_private_or_allowed_loopback(addr.ip(), policy.allow_loopback)
                } else {
                    true
                }
            })
            .map(|addr| addr.ip())
            .next()
            .ok_or_else(|| {
                if !site.scheme_is_https {
                    ResourceSyncError::Validation(DomainError::validation(
                        "Plain HTTP resource sync requires a private network address",
                    ))
                } else {
                    ResourceSyncError::Validation(DomainError::capability_denied(
                        "Upstream sync address is reserved or protected",
                    ))
                }
            })?;

        let pinned_endpoint = NetworkEndpoint {
            host: selected_ip.to_string(),
            port: site.port,
        };

        let tls_config = if site.scheme_is_https {
            let mut roots =
                RootCertStore::from_iter(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
            if let Some(pem) = &site.tls_ca_pem {
                for cert in CertificateDer::pem_slice_iter(pem.as_bytes()) {
                    let der = cert.map_err(|_| {
                        ResourceSyncError::Validation(DomainError::validation(
                            "Invalid upstream CA certificate",
                        ))
                    })?;
                    roots.add(der).map_err(|_| {
                        ResourceSyncError::Validation(DomainError::validation(
                            "Invalid upstream CA certificate",
                        ))
                    })?;
                }
            }
            let cfg = ClientConfig::builder_with_provider(Arc::new(
                rustls::crypto::ring::default_provider(),
            ))
            .with_safe_default_protocol_versions()
            .map_err(|_| ResourceSyncError::upstream_unreachable("TLS configuration failed"))?
            .with_root_certificates(roots)
            .with_no_client_auth();
            Some(Arc::new(cfg))
        } else {
            None
        };

        Ok(Self {
            site,
            pinned_endpoint,
            dialer,
            tls_config,
            pool: Mutex::new(Vec::new()),
        })
    }

    async fn checkout(&self) -> Result<PooledConnection, ResourceSyncError> {
        loop {
            let cached = self.pool.lock().unwrap_or_else(|p| p.into_inner()).pop();
            let Some(mut conn) = cached else { break };
            if conn.sender.ready().await.is_ok() {
                return Ok(conn);
            }
        }

        let stream: Box<dyn ConnectionStream> = tokio::time::timeout(SYNC_CONNECT_TIMEOUT, async {
            let tcp = self
                .dialer
                .connect(&self.pinned_endpoint, &ConnectionRoute::default())
                .await
                .map_err(|e| {
                    if e.code == ErrorCode::CapabilityDenied {
                        ResourceSyncError::Validation(e)
                    } else {
                        ResourceSyncError::upstream_unreachable(
                            "Could not connect to upstream sync API",
                        )
                    }
                })?;

            if let Some(tls_cfg) = &self.tls_config {
                let server_name = ServerName::try_from(self.site.host.clone()).map_err(|_| {
                    ResourceSyncError::Validation(DomainError::validation("Invalid HTTPS hostname"))
                })?;
                let tls_stream = tokio_rustls::TlsConnector::from(tls_cfg.clone())
                    .connect(server_name, tcp)
                    .await
                    .map_err(|_| {
                        ResourceSyncError::upstream_unreachable(
                            "Upstream TLS handshake or certificate verification failed",
                        )
                    })?;
                Ok::<Box<dyn ConnectionStream>, ResourceSyncError>(Box::new(tls_stream))
            } else {
                let boxed: Box<dyn ConnectionStream> = Box::new(tcp);
                Ok(boxed)
            }
        })
        .await
        .map_err(|_| {
            ResourceSyncError::upstream_unreachable("Timed out connecting to upstream sync API")
        })??;

        let (sender, conn_task) = http1::handshake(TokioIo::new(stream)).await.map_err(|_| {
            ResourceSyncError::upstream_unreachable("Upstream HTTP handshake failed")
        })?;
        let task = tokio::spawn(async move {
            let _ = conn_task.await;
        });
        Ok(PooledConnection { sender, task })
    }

    pub fn authority(&self) -> &str {
        &self.site.authority
    }

    pub fn is_plain_http(&self) -> bool {
        !self.site.scheme_is_https
    }

    pub async fn send(
        &self,
        req: Request<Full<Bytes>>,
    ) -> Result<RawHttpResponse, ResourceSyncError> {
        let mut conn = self.checkout().await?;
        let response = tokio::time::timeout(Duration::from_secs(60), conn.sender.send_request(req))
            .await
            .map_err(|_| {
                ResourceSyncError::upstream_unreachable("Upstream sync API request timed out")
            })?
            .map_err(|_| {
                ResourceSyncError::upstream_unreachable("Upstream sync API connection failed")
            })?;

        let status = response.status();
        // Redirects are strictly forbidden to prevent credential leakage.
        if status.is_redirection() {
            return Err(ResourceSyncError::protocol_error(
                "Upstream sync API returned an HTTP redirect, which is not permitted",
            ));
        }

        let (parts, body) = response.into_parts();
        let bytes = Limited::new(body, MAX_RESPONSE_BODY_BYTES)
            .collect()
            .await
            .map_err(|_| {
                ResourceSyncError::protocol_error(
                    "Upstream sync API response exceeded size limit or broke mid-transfer",
                )
            })?
            .to_bytes();

        if !conn.sender.is_closed() {
            self.pool
                .lock()
                .unwrap_or_else(|p| p.into_inner())
                .push(conn);
        }

        Ok(RawHttpResponse {
            status: parts.status,
            headers: parts.headers,
            body: bytes,
        })
    }

    pub fn request_builder(
        &self,
        method: Method,
        path_and_query: &str,
    ) -> Result<axum::http::request::Builder, ResourceSyncError> {
        if !path_and_query.starts_with('/') || path_and_query.contains("..") {
            return Err(ResourceSyncError::protocol_error(
                "Invalid upstream API path",
            ));
        }
        let mut host_header = HeaderValue::from_str(self.authority())
            .map_err(|_| ResourceSyncError::protocol_error("Invalid upstream Host header"))?;
        host_header.set_sensitive(false);
        Ok(Request::builder()
            .method(method)
            .uri(path_and_query)
            .header(header::HOST, host_header)
            .header(header::ACCEPT, "application/json"))
    }

    pub fn parse_json(bytes: &Bytes) -> Result<Value, ResourceSyncError> {
        serde_json::from_slice(bytes).map_err(|_| {
            ResourceSyncError::protocol_error("Upstream sync API did not return valid JSON")
        })
    }
}
