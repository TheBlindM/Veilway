//! Core-side adapter for plugin broker requests.
//!
//! Plugins submit a relative target and an opaque credential reference. The
//! adapter resolves the reference inside the gateway trust domain, derives a
//! fixed HTTPS base from the signed manifest's egress hosts, and delegates to
//! the existing credential provider. The provider response is still checked
//! by `ProcessPluginHost` before it crosses back into plugin code.

use async_trait::async_trait;
use std::sync::Arc;
use veilway_credential::{CredentialProvider, CredentialRef, OutboundRequest};
use veilway_domain::DomainError;
use veilway_plugin::{
    PluginBrokerExecution, PluginBrokerResponse, PluginCredentialBroker,
    normalize_plugin_http_target,
};

pub struct CredentialPluginBroker {
    provider: Arc<dyn CredentialProvider>,
}

impl CredentialPluginBroker {
    pub fn new(provider: Arc<dyn CredentialProvider>) -> Self {
        Self { provider }
    }
}

#[async_trait]
impl PluginCredentialBroker for CredentialPluginBroker {
    async fn execute(
        &self,
        request: PluginBrokerExecution,
    ) -> Result<PluginBrokerResponse, DomainError> {
        if request.operation == "mysql.read" {
            return veilway_mysql::MysqlCredentialBroker::new(self.provider.clone())
                .execute(request)
                .await;
        }
        if request.operation == "redis.get" {
            return crate::redis_protocol::execute_get(request, self.provider.clone()).await;
        }
        if request.operation != "http" {
            return Err(DomainError::capability_denied(
                "plugin broker operation is not enabled by the server",
            ));
        }
        let host = request
            .allowed_network_hosts
            .first()
            .ok_or_else(|| DomainError::capability_denied("plugin has no allowed egress host"))?;
        validate_host(host)?;
        let target = normalize_plugin_http_target(&request.target)?;
        let mut params = request.params;
        params
            .entry("method".into())
            .or_insert_with(|| "GET".into());
        params
            .entry("max_response_bytes".into())
            .or_insert_with(|| "1000000".into());
        let response = self
            .provider
            .execute_with_credential(
                &CredentialRef::new(request.credential_ref),
                OutboundRequest {
                    workspace_id: Some(request.principal.workspace_id),
                    operation: "http".into(),
                    target: format!("https://{host}{target}"),
                    params,
                },
            )
            .await?;
        Ok(PluginBrokerResponse {
            request_id: request.request_id,
            status: response.status,
            body: response.body,
        })
    }
}

fn validate_host(host: &str) -> Result<(), DomainError> {
    if host.is_empty()
        || host.len() > 253
        || host.contains('/')
        || host.contains(':')
        || host.contains('@')
        || host.chars().any(char::is_control)
        || host.parse::<std::net::IpAddr>().is_ok()
    {
        return Err(DomainError::capability_denied(
            "plugin egress host is not an allowed public hostname",
        ));
    }
    if !host.split('.').all(|part| {
        !part.is_empty()
            && part
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
    }) {
        return Err(DomainError::capability_denied(
            "plugin egress host is invalid",
        ));
    }
    Ok(())
}
