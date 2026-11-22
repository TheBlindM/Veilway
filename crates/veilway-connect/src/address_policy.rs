use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

use veilway_domain::{ConnectionStage, DomainError, NetworkEndpoint};

#[derive(Clone, Default)]
pub struct ConnectionAddressPolicy {
    pub allow_loopback: bool,
    pub protected: Vec<SocketAddr>,
}

impl ConnectionAddressPolicy {
    fn allows(&self, address: SocketAddr) -> bool {
        let original = address.ip();
        let ip = match original {
            IpAddr::V6(ip) => ip.to_ipv4_mapped().map_or(original, IpAddr::V4),
            _ => original,
        };
        if self.protected.iter().any(|endpoint| {
            endpoint.port() == address.port()
                && (endpoint.ip().is_unspecified()
                    || endpoint.ip() == ip
                    || endpoint.ip() == original)
        }) || ip.is_unspecified()
            || ip.is_multicast()
        {
            return false;
        }
        if ip.is_loopback() {
            return self.allow_loopback;
        }
        match ip {
            IpAddr::V4(ip) => {
                !ip.is_link_local()
                    && !ip.is_broadcast()
                    && ip.octets()[0] != 0
                    && ip != Ipv4Addr::new(100, 100, 100, 200)
                    && ip != Ipv4Addr::new(168, 63, 129, 16)
            }
            IpAddr::V6(ip) => {
                !ip.is_unicast_link_local()
                    && ip != Ipv6Addr::new(0xfd00, 0x0ec2, 0, 0, 0, 0, 0, 0x0254)
            }
        }
    }

    /// Resolve once and pass a validated literal to TCP, CONNECT and SSH forwarding.
    pub(crate) async fn pin(
        &self,
        endpoint: &NetworkEndpoint,
        role: &str,
    ) -> Result<NetworkEndpoint, DomainError> {
        let addresses = tokio::net::lookup_host((endpoint.host.as_str(), endpoint.port))
            .await
            .map_err(|_| {
                crate::unavailable(format!("connection {role} DNS resolution failed"))
                    .at_connection_stage(ConnectionStage::Resolve)
            })?;
        self.pin_resolved(addresses, role)
    }

    pub(crate) fn pin_resolved(
        &self,
        mut addresses: impl Iterator<Item = SocketAddr>,
        role: &str,
    ) -> Result<NetworkEndpoint, DomainError> {
        let address = addresses
            .find(|address| self.allows(*address))
            .ok_or_else(|| {
                DomainError::capability_denied(format!("connection {role} address is reserved"))
                    .at_connection_stage(ConnectionStage::Connect)
            })?;
        Ok(NetworkEndpoint {
            host: address.ip().to_string(),
            port: address.port(),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn configured_private_targets_are_available_without_network_settings() {
        let protected = SocketAddr::from(([10, 0, 0, 20], 8080));
        let policy = ConnectionAddressPolicy {
            protected: vec![protected],
            ..Default::default()
        };
        for address in [
            "10.0.0.20:22",
            "172.16.0.5:5432",
            "192.168.1.5:3306",
            "100.64.0.5:22",
            "198.18.0.5:22",
            "[fd00::5]:6379",
        ] {
            let address: SocketAddr = address.parse().unwrap();
            let pinned = policy
                .pin_resolved([address].into_iter(), "target")
                .unwrap();
            assert_eq!(pinned.host, address.ip().to_string());
            assert_eq!(pinned.port, address.port());
        }
        for address in [
            protected,
            SocketAddr::from(([169, 254, 169, 254], 80)),
            "[::ffff:169.254.169.254]:80".parse().unwrap(),
        ] {
            assert!(
                policy
                    .pin_resolved([address].into_iter(), "target")
                    .is_err()
            );
        }
    }
}
