use std::{
    collections::BTreeMap,
    net::{IpAddr, SocketAddr},
    sync::Arc,
};

use async_trait::async_trait;
use veilway_connect::{ConnectionAddressPolicy, ConnectionDialer};
use veilway_credential::{
    CompositeCredentialProvider, CredentialProvider, CredentialRef, OutboundRequest,
    OutboundResponse, VaultCredentialResolver,
};
use veilway_domain::{
    Application, ConnectionRoute, CredentialData, CredentialId, DomainError, WorkspaceId,
};

use crate::AppState;

struct EphemeralVaultResolver {
    workspace: WorkspaceId,
    secrets: BTreeMap<CredentialId, CredentialData>,
}

#[async_trait]
impl VaultCredentialResolver for EphemeralVaultResolver {
    async fn resolve_vault_credential(
        &self,
        workspace_id: WorkspaceId,
        id: &str,
    ) -> Result<Option<CredentialData>, DomainError> {
        if workspace_id != self.workspace {
            return Ok(None);
        }
        let Ok(cred_id) = id.parse::<CredentialId>() else {
            return Ok(None);
        };
        Ok(self.secrets.get(&cred_id).cloned())
    }
}

struct OverlayCredentialProvider {
    ephemeral_refs: std::collections::BTreeSet<String>,
    ephemeral: CompositeCredentialProvider,
    fallback: Arc<dyn CredentialProvider>,
}

#[async_trait]
impl CredentialProvider for OverlayCredentialProvider {
    async fn execute_with_credential(
        &self,
        cred_ref: &CredentialRef,
        request: OutboundRequest,
    ) -> Result<OutboundResponse, DomainError> {
        if self.ephemeral_refs.contains(&cred_ref.0) {
            return self
                .ephemeral
                .execute_with_credential(cred_ref, request)
                .await;
        }
        self.fallback
            .execute_with_credential(cred_ref, request)
            .await
    }
}

pub(crate) async fn dialer(
    state: &AppState,
    workspace: WorkspaceId,
) -> Result<ConnectionDialer, DomainError> {
    dialer_with_ephemeral(state, workspace, BTreeMap::new()).await
}

pub(crate) async fn dialer_with_ephemeral(
    state: &AppState,
    workspace: WorkspaceId,
    ephemeral_secrets: BTreeMap<CredentialId, CredentialData>,
) -> Result<ConnectionDialer, DomainError> {
    let mut policy = ConnectionAddressPolicy {
        allow_loopback: matches!(&state.admin_auth, crate::admin_auth::AdminAuth::Local(auth) if auth.loopback_development),
        ..Default::default()
    };
    let listen = std::env::var("VEILWAY_LISTEN_ADDR").unwrap_or_else(|_| "127.0.0.1:8080".into());
    if let Ok(address) = listen.parse::<SocketAddr>() {
        if address.ip().is_unspecified() {
            policy.protected.extend(
                local_addresses(&address)?
                    .into_iter()
                    .map(|ip| SocketAddr::new(ip, address.port())),
            );
        } else {
            policy.protected.push(address);
        }
    }
    let database_url = std::env::var("VEILWAY_DATABASE_URL").ok();
    let vault_url = std::env::var("VEILWAY_VAULT_ADDR").ok();
    let infisical_url = std::env::var("VEILWAY_INFISICAL_ADDR").ok();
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
        infisical_url.as_deref(),
    ]
    .into_iter()
    .flatten()
    .chain(configured_backends.iter().map(String::as_str))
    {
        if let Ok(url) = url::Url::parse(endpoint)
            && let Some(host) = url.host_str()
        {
            let host = host.trim_start_matches('[').trim_end_matches(']');
            let port = url.port_or_known_default();
            if let Some(port) = port {
                let addresses = tokio::net::lookup_host((host, port)).await.map_err(|_| {
                    DomainError::validation("Could not resolve a protected gateway address")
                })?;
                policy.protected.extend(addresses);
            }
        }
    }

    let provider: Arc<dyn CredentialProvider> = if ephemeral_secrets.is_empty() {
        state.proxy_credential.clone()
    } else {
        let ephemeral_refs = ephemeral_secrets
            .keys()
            .map(|id| format!("cred_{id}"))
            .collect();
        let resolver = Arc::new(EphemeralVaultResolver {
            workspace,
            secrets: ephemeral_secrets,
        });
        let ephemeral = CompositeCredentialProvider::new()
            .with_vault_resolver(resolver)
            .with_secret_backends(state.secret_backends()?);
        Arc::new(OverlayCredentialProvider {
            ephemeral_refs,
            ephemeral,
            fallback: state.proxy_credential.clone(),
        })
    };

    Ok(ConnectionDialer::with_provider(provider)
        .for_workspace(workspace)
        .with_address_policy(policy))
}

#[cfg(unix)]
fn local_addresses(_: &SocketAddr) -> Result<Vec<IpAddr>, DomainError> {
    let mut head = std::ptr::null_mut();
    // getifaddrs owns the linked list until freeifaddrs. The address family
    // identifies the concrete sockaddr type at each non-null entry.
    unsafe {
        if libc::getifaddrs(&mut head) != 0 {
            return Err(DomainError::validation(
                "Could not identify protected listener addresses",
            ));
        }
        let mut local = Vec::new();
        let mut entry = head;
        while let Some(interface) = entry.as_ref() {
            if let Some(address) = interface.ifa_addr.as_ref() {
                match i32::from(address.sa_family) {
                    libc::AF_INET => {
                        let address = &*interface.ifa_addr.cast::<libc::sockaddr_in>();
                        local.push(IpAddr::from(address.sin_addr.s_addr.to_ne_bytes()));
                    }
                    libc::AF_INET6 => {
                        let address = &*interface.ifa_addr.cast::<libc::sockaddr_in6>();
                        local.push(IpAddr::from(address.sin6_addr.s6_addr));
                    }
                    _ => {}
                }
            }
            entry = interface.ifa_next;
        }
        libc::freeifaddrs(head);
        Ok(local)
    }
}

#[cfg(not(unix))]
fn local_addresses(address: &SocketAddr) -> Result<Vec<IpAddr>, DomainError> {
    Ok(vec![address.ip()])
}

pub(crate) fn route(application: &Application) -> Result<ConnectionRoute, DomainError> {
    let route: ConnectionRoute = application.config["route"]
        .as_str()
        .filter(|route| !route.trim().is_empty())
        .map(|route| {
            serde_json::from_str(route)
                .map_err(|_| DomainError::validation("Invalid connection route"))
        })
        .transpose()?
        .unwrap_or_default();
    let route = bind_route(route, &application.credential_bindings)?;
    route.validate()?;
    Ok(route)
}

/// Apply the same binding boundary to unsaved administrator probes and runtime
/// application snapshots. Validation of unknown pins is owned by the caller.
pub(crate) fn bind_route(
    mut route: ConnectionRoute,
    bindings: &BTreeMap<String, String>,
) -> Result<ConnectionRoute, DomainError> {
    for (index, hop) in route.jump_hosts.iter_mut().enumerate() {
        let reference = bindings
            .get(&format!("route_jump_{index}"))
            .ok_or_else(|| {
                DomainError::validation(format!(
                    "SSH jump {} requires a bound credential",
                    index + 1
                ))
            })?;
        if &hop.credential_ref != reference {
            return Err(DomainError::validation(format!(
                "SSH jump {} credentials must be bound to this application",
                index + 1
            )));
        }
    }
    if let Some(proxy) = route.proxy.as_mut() {
        let credential = bindings.get("route_proxy");
        let ca = bindings.get("route_proxy_ca");
        if proxy
            .credential_ref
            .as_ref()
            .is_some_and(|reference| Some(reference) != credential)
            || proxy
                .tls_ca_ref
                .as_ref()
                .is_some_and(|reference| Some(reference) != ca)
        {
            return Err(DomainError::validation(
                "Proxy credentials must be bound to this application",
            ));
        }
        proxy.credential_ref = credential.cloned();
        proxy.tls_ca_ref = ca.cloned();
    }
    Ok(route)
}
