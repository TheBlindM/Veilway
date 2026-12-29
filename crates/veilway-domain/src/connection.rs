//! Operator-managed network routes shared by SSH and database connectors.
//! Every secret is an opaque reference; Agent inputs cannot provide routes.

use crate::DomainError;
use serde::{Deserialize, Serialize};

/// Administrator-selected authentication; secret material remains in the broker.
#[derive(Debug, Clone, Copy, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum SshAuthentication {
    #[default]
    Password,
    PrivateKey,
    Certificate,
}
impl SshAuthentication {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Password => "password",
            Self::PrivateKey => "private_key",
            Self::Certificate => "certificate",
        }
    }
}
impl std::str::FromStr for SshAuthentication {
    type Err = DomainError;
    fn from_str(value: &str) -> Result<Self, Self::Err> {
        match value {
            "password" => Ok(Self::Password),
            "private_key" => Ok(Self::PrivateKey),
            "certificate" => Ok(Self::Certificate),
            _ => Err(DomainError::validation("invalid SSH authentication mode")),
        }
    }
}

/// Vendor-neutral SSH `keyboard-interactive` policy (`ADR-0032`).
#[derive(Debug, Clone, Copy, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum SshInteractionPolicy {
    #[default]
    Off,
    IfRequested,
    RequireInput,
}

impl SshInteractionPolicy {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Off => "off",
            Self::IfRequested => "if_requested",
            Self::RequireInput => "require_input",
        }
    }

    pub fn is_enabled(self) -> bool {
        self != Self::Off
    }
}

impl std::fmt::Display for SshInteractionPolicy {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

impl std::str::FromStr for SshInteractionPolicy {
    type Err = DomainError;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        match value {
            "off" => Ok(Self::Off),
            "if_requested" => Ok(Self::IfRequested),
            "require_input" => Ok(Self::RequireInput),
            _ => Err(DomainError::validation(
                "invalid SSH interactive_auth policy",
            )),
        }
    }
}

/// Submission mode for an optional SSH `totp` credential binding (`ADR-0032`).
#[derive(Debug, Clone, Copy, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum TotpMode {
    Auto,
    Confirm,
    #[default]
    Manual,
}

impl TotpMode {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Auto => "auto",
            Self::Confirm => "confirm",
            Self::Manual => "manual",
        }
    }
}

impl std::fmt::Display for TotpMode {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

impl std::str::FromStr for TotpMode {
    type Err = DomainError;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        match value {
            "auto" => Ok(Self::Auto),
            "confirm" => Ok(Self::Confirm),
            "manual" => Ok(Self::Manual),
            _ => Err(DomainError::validation("invalid SSH totp_mode")),
        }
    }
}

/// Validated interactive authentication, TOTP, and connection-reuse settings for an `ssh-tunnel` application.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SshInteractiveSettings {
    pub authentication: SshAuthentication,
    pub interactive_auth: SshInteractionPolicy,
    pub interactive_timeout_seconds: u64,
    pub ssh_reuse: bool,
    pub totp_credential: Option<crate::CredentialId>,
    pub totp_mode: TotpMode,
    pub totp_prompt_patterns: Vec<String>,
}

impl SshInteractiveSettings {
    pub fn from_application(app: &crate::Application) -> Result<Self, DomainError> {
        Self::parse_with_bindings(&app.config, &app.credential_bindings)
    }

    pub fn parse(config: &serde_json::Value) -> Result<Self, DomainError> {
        Self::parse_with_bindings(config, &std::collections::BTreeMap::new())
    }

    pub fn parse_with_bindings(
        config: &serde_json::Value,
        credential_bindings: &std::collections::BTreeMap<String, String>,
    ) -> Result<Self, DomainError> {
        let authentication: SshAuthentication = match config.get("authentication") {
            None | Some(serde_json::Value::Null) => SshAuthentication::PrivateKey,
            Some(value) => value
                .as_str()
                .ok_or_else(|| DomainError::validation("$.authentication must be of type string"))?
                .parse()?,
        };
        let totp_credential = match credential_bindings
            .get("totp")
            .map(String::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            None => None,
            Some(raw) => Some(
                raw.strip_prefix("cred_")
                    .unwrap_or(raw)
                    .parse::<crate::CredentialId>()
                    .map_err(|_| DomainError::validation("invalid TOTP credential reference"))?,
            ),
        };
        let totp_mode = match config.get("totp_mode") {
            None | Some(serde_json::Value::Null) => {
                if totp_credential.is_some() {
                    TotpMode::Auto
                } else {
                    TotpMode::Manual
                }
            }
            Some(value) => value
                .as_str()
                .ok_or_else(|| DomainError::validation("$.totp_mode must be of type string"))?
                .parse()?,
        };
        let totp_prompt_patterns = match config.get("totp_prompt_pattern") {
            None | Some(serde_json::Value::Null) => Vec::new(),
            Some(value) => {
                let raw = value.as_str().ok_or_else(|| {
                    DomainError::validation("$.totp_prompt_pattern must be of type string")
                })?;
                if raw.len() > 512
                    || raw
                        .chars()
                        .any(|c| c.is_control() && c != '\n' && c != '\r')
                {
                    return Err(DomainError::validation(
                        "$.totp_prompt_pattern exceeds 512 bytes or contains control characters",
                    ));
                }
                let patterns: Vec<String> = raw
                    .split([',', '\n'])
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(str::to_owned)
                    .collect();
                if patterns.len() > 16 || patterns.iter().any(|p| p.len() > 128) {
                    return Err(DomainError::validation(
                        "$.totp_prompt_pattern supports at most 16 patterns of up to 128 bytes",
                    ));
                }
                patterns
            }
        };
        let interactive_auth = match config.get("interactive_auth") {
            None | Some(serde_json::Value::Null) => {
                if totp_credential.is_some() {
                    SshInteractionPolicy::IfRequested
                } else {
                    SshInteractionPolicy::Off
                }
            }
            Some(value) => value
                .as_str()
                .ok_or_else(|| {
                    DomainError::validation("$.interactive_auth must be of type string")
                })?
                .parse()?,
        };
        let interactive_timeout_seconds = match config.get("interactive_timeout_seconds") {
            None | Some(serde_json::Value::Null) => 120,
            Some(value) => {
                let secs = value.as_u64().ok_or_else(|| {
                    DomainError::validation("$.interactive_timeout_seconds must be of type integer")
                })?;
                if !(15..=300).contains(&secs) {
                    return Err(DomainError::validation(
                        "$.interactive_timeout_seconds must be between 15 and 300",
                    ));
                }
                secs
            }
        };
        let ssh_reuse = match config.get("ssh_reuse") {
            None | Some(serde_json::Value::Null) => {
                interactive_auth.is_enabled() || totp_credential.is_some()
            }
            Some(value) => value
                .as_bool()
                .ok_or_else(|| DomainError::validation("$.ssh_reuse must be of type boolean"))?,
        };
        let effective_auth = if interactive_auth.is_enabled() {
            interactive_auth
        } else if totp_credential.is_some() {
            SshInteractionPolicy::IfRequested
        } else {
            SshInteractionPolicy::Off
        };
        Ok(Self {
            authentication,
            interactive_auth: effective_auth,
            interactive_timeout_seconds,
            ssh_reuse,
            totp_credential,
            totp_mode,
            totp_prompt_patterns,
        })
    }

    pub fn is_interactive(&self) -> bool {
        self.interactive_auth.is_enabled()
    }

    pub fn uses_auto_totp(&self) -> bool {
        self.totp_credential.is_some() && self.totp_mode == TotpMode::Auto
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct NetworkEndpoint {
    pub host: String,
    pub port: u16,
}

impl NetworkEndpoint {
    pub fn validate(&self) -> Result<(), DomainError> {
        let is_ip = self.host.parse::<std::net::IpAddr>().is_ok();
        let is_hostname = !self.host.is_empty()
            && self.host.len() <= 253
            && self
                .host
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'-')
            && !self.host.starts_with(['.', '-']);
        if self.port == 0 || (!is_ip && !is_hostname) {
            return Err(DomainError::validation(
                "connection requires a valid host and nonzero port",
            ));
        }
        Ok(())
    }

    pub fn authority(&self) -> String {
        if self.host.contains(':') {
            format!("[{}]:{}", self.host, self.port)
        } else {
            format!("{}:{}", self.host, self.port)
        }
    }
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum ProxyProtocol {
    HttpConnect,
    Socks5,
}

/// A proxy URL: `http://host:port`, `https://host:port`, `socks5://host:port`
/// or `socks5s://host:port`. The scheme alone decides whether this leg uses TLS.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct ConnectionProxy {
    pub url: String,
    /// Optional private CA bundle for an `https`/`socks5s` proxy leg.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tls_ca_ref: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub credential_ref: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedProxy {
    pub protocol: ProxyProtocol,
    pub endpoint: NetworkEndpoint,
    pub tls: bool,
}

impl ConnectionProxy {
    pub fn parse(&self) -> Result<ParsedProxy, DomainError> {
        let url = self.url.trim();
        if url.is_empty()
            || url.len() > 512
            || url
                .chars()
                .any(|character| character.is_control() || character.is_whitespace())
        {
            return Err(DomainError::validation("proxy URL is empty or invalid"));
        }
        let (scheme, authority) = url
            .split_once("://")
            .ok_or_else(|| DomainError::validation("proxy URL must start with a scheme"))?;
        let (protocol, tls, default_port) = match scheme.to_ascii_lowercase().as_str() {
            "http" => (ProxyProtocol::HttpConnect, false, 80),
            "https" => (ProxyProtocol::HttpConnect, true, 443),
            "socks" | "socks5" | "socks5h" => (ProxyProtocol::Socks5, false, 1080),
            "socks5s" | "socks5+tls" => (ProxyProtocol::Socks5, true, 1080),
            _ => {
                return Err(DomainError::validation(
                    "proxy scheme must be http, https, socks5 or socks5s",
                ));
            }
        };
        let authority = authority.strip_suffix('/').unwrap_or(authority);
        if authority.is_empty() || authority.contains(['/', '?', '#', '@']) {
            return Err(DomainError::validation(
                "proxy URL must be scheme://host:port without path or userinfo",
            ));
        }
        let (host, port) = if let Some(rest) = authority.strip_prefix('[') {
            let (host, tail) = rest
                .split_once(']')
                .ok_or_else(|| DomainError::validation("proxy IPv6 host is not closed"))?;
            let port = match tail.strip_prefix(':') {
                Some(port) => port
                    .parse::<u16>()
                    .map_err(|_| DomainError::validation("proxy port is invalid"))?,
                None if tail.is_empty() => default_port,
                None => return Err(DomainError::validation("proxy port is invalid")),
            };
            (host.to_string(), port)
        } else {
            match authority.rsplit_once(':') {
                Some((host, port)) => {
                    if host.contains(':') {
                        return Err(DomainError::validation(
                            "IPv6 proxy hosts must use brackets",
                        ));
                    }
                    (
                        host.to_string(),
                        port.parse::<u16>()
                            .map_err(|_| DomainError::validation("proxy port is invalid"))?,
                    )
                }
                None => (authority.to_string(), default_port),
            }
        };
        let endpoint = NetworkEndpoint { host, port };
        endpoint.validate()?;
        Ok(ParsedProxy {
            protocol,
            endpoint,
            tls,
        })
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct SshJumpHost {
    pub endpoint: NetworkEndpoint,
    pub user: String,
    pub credential_ref: String,
    #[serde(default)]
    pub authentication: SshAuthentication,
    pub host_key_sha256: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct ConnectionRoute {
    #[serde(default)]
    pub proxy: Option<ConnectionProxy>,
    #[serde(default)]
    pub jump_hosts: Vec<SshJumpHost>,
}

impl ConnectionRoute {
    pub fn validate(&self) -> Result<(), DomainError> {
        self.validate_inner(false)
    }

    /// Only administrator setup may discover missing host identities. Runtime
    /// routes continue to require every pin via `validate`.
    pub fn validate_for_discovery(&self) -> Result<(), DomainError> {
        self.validate_inner(true)
    }

    fn validate_inner(&self, allow_missing_pins: bool) -> Result<(), DomainError> {
        if self.jump_hosts.len() > 4 {
            return Err(DomainError::validation(
                "connection supports at most four SSH jump hosts",
            ));
        }
        if let Some(proxy) = &self.proxy {
            let parsed = proxy.parse()?;
            for reference in [proxy.credential_ref.as_ref(), proxy.tls_ca_ref.as_ref()]
                .into_iter()
                .flatten()
            {
                validate_credential_reference(reference)?;
            }
            if !parsed.tls && proxy.tls_ca_ref.is_some() {
                return Err(DomainError::validation(
                    "a proxy CA reference requires an https:// or socks5s:// URL",
                ));
            }
        }
        let mut seen = std::collections::BTreeSet::new();
        for hop in &self.jump_hosts {
            hop.endpoint.validate()?;
            validate_ssh_user(&hop.user)?;
            validate_credential_reference(&hop.credential_ref)?;
            if !allow_missing_pins || !hop.host_key_sha256.is_empty() {
                validate_host_key_pin(&hop.host_key_sha256)?;
            }
            if !seen.insert(hop.endpoint.authority()) {
                return Err(DomainError::validation("SSH jump route repeats a host"));
            }
        }
        Ok(())
    }
}

pub fn validate_credential_reference(reference: &str) -> Result<(), DomainError> {
    if reference.is_empty()
        || reference.len() > 256
        || reference
            .chars()
            .any(|c| c.is_whitespace() || c.is_control())
    {
        return Err(DomainError::validation("invalid credential reference"));
    }
    Ok(())
}

pub const SSH_USER_MAX_BYTES: usize = 128;

pub fn validate_ssh_user(user: &str) -> Result<(), DomainError> {
    if user.is_empty()
        || user.len() > SSH_USER_MAX_BYTES
        || user.chars().any(|c| c.is_control() || c.is_whitespace())
    {
        return Err(DomainError::validation("invalid SSH user"));
    }
    Ok(())
}

pub fn validate_host_key_pin(pin: &str) -> Result<(), DomainError> {
    let digest = pin.strip_prefix("SHA256:").unwrap_or_default();
    if digest.len() != 43
        || !digest
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'+' || b == b'/')
    {
        return Err(DomainError::validation(
            "SSH host key must be an OpenSSH SHA256 fingerprint",
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn proxy(url: &str) -> ConnectionProxy {
        ConnectionProxy {
            url: url.into(),
            tls_ca_ref: None,
            credential_ref: None,
        }
    }

    #[test]
    fn proxy_url_scheme_selects_protocol_and_tls() {
        let http = proxy("http://proxy.internal:3128").parse().unwrap();
        assert_eq!(http.protocol, ProxyProtocol::HttpConnect);
        assert!(!http.tls);
        assert_eq!(http.endpoint.port, 3128);

        let https = proxy("https://proxy.internal").parse().unwrap();
        assert_eq!(https.protocol, ProxyProtocol::HttpConnect);
        assert!(https.tls);
        assert_eq!(https.endpoint.port, 443);

        let socks = proxy("socks5://proxy.internal").parse().unwrap();
        assert_eq!(socks.protocol, ProxyProtocol::Socks5);
        assert!(!socks.tls);
        assert_eq!(socks.endpoint.port, 1080);

        let socks_tls = proxy("socks5s://[::1]:1081").parse().unwrap();
        assert!(socks_tls.tls);
        assert_eq!(socks_tls.endpoint.host, "::1");
        assert_eq!(socks_tls.endpoint.port, 1081);
    }

    #[test]
    fn proxy_url_rejects_paths_unknown_schemes_and_bad_ports() {
        for url in [
            "",
            "proxy.internal:3128",
            "ftp://proxy.internal:3128",
            "http://proxy.internal:3128/path",
            "http://proxy.internal:0",
            "http://proxy.internal:99999",
            "http://:3128",
            "http://::1:3128",
        ] {
            assert!(proxy(url).parse().is_err(), "accepted {url:?}");
        }
    }

    #[test]
    fn proxy_ca_reference_requires_a_tls_scheme() {
        let route = ConnectionRoute {
            proxy: Some(ConnectionProxy {
                url: "http://proxy.internal:3128".into(),
                tls_ca_ref: Some("proxy-ca".into()),
                credential_ref: None,
            }),
            jump_hosts: vec![],
        };
        assert!(route.validate().is_err());

        let route = ConnectionRoute {
            proxy: Some(ConnectionProxy {
                url: "https://proxy.internal:3128".into(),
                tls_ca_ref: Some("proxy-ca".into()),
                credential_ref: None,
            }),
            jump_hosts: vec![],
        };
        assert!(route.validate().is_ok());
    }

    #[test]
    fn ssh_user_accepts_composite_bastion_usernames_up_to_128_bytes() {
        let composite = "alice#root#550e8400-e29b-41d4-a716-446655440000";
        assert!(validate_ssh_user(composite).is_ok());
        assert!(validate_ssh_user(&"u".repeat(128)).is_ok());
        assert!(validate_ssh_user(&"u".repeat(129)).is_err());
        assert!(validate_ssh_user("alice bob").is_err());
    }
}
