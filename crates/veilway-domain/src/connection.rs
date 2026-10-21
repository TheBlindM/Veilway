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

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct ConnectionProxy {
    pub protocol: ProxyProtocol,
    pub endpoint: NetworkEndpoint,
    #[serde(default)]
    pub credential_ref: Option<String>,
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
        if self.jump_hosts.len() > 4 {
            return Err(DomainError::validation(
                "connection supports at most four SSH jump hosts",
            ));
        }
        if let Some(proxy) = &self.proxy {
            proxy.endpoint.validate()?;
            if let Some(reference) = &proxy.credential_ref {
                validate_credential_reference(reference)?;
            }
        }
        let mut seen = std::collections::BTreeSet::new();
        for hop in &self.jump_hosts {
            hop.endpoint.validate()?;
            validate_ssh_user(&hop.user)?;
            validate_credential_reference(&hop.credential_ref)?;
            validate_host_key_pin(&hop.host_key_sha256)?;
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

pub fn validate_ssh_user(user: &str) -> Result<(), DomainError> {
    if user.is_empty()
        || user.len() > 64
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
