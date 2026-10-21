//! Core-trust-domain adapter for administrator-approved MySQL read plans and
//! direct application SQL.
use async_trait::async_trait;
use std::sync::Arc;
use veilway_credential::CredentialProvider;
use veilway_domain::DomainError;
use veilway_plugin::{PluginBrokerExecution, PluginBrokerResponse, PluginCredentialBroker};

pub struct MysqlCredentialBroker {
    provider: Arc<dyn CredentialProvider>,
}
impl MysqlCredentialBroker {
    pub fn new(provider: Arc<dyn CredentialProvider>) -> Self {
        Self { provider }
    }
}
#[async_trait]
impl PluginCredentialBroker for MysqlCredentialBroker {
    async fn execute(
        &self,
        request: PluginBrokerExecution,
    ) -> Result<PluginBrokerResponse, DomainError> {
        #[cfg(unix)]
        {
            tokio::time::timeout(
                std::time::Duration::from_secs(30),
                executor::execute(request, self.provider.clone()),
            )
            .await
            .map_err(|_| unavailable("MySQL operation timed out"))?
        }
        #[cfg(not(unix))]
        {
            let _ = (request, &self.provider);
            Err(DomainError::capability_denied(
                "MySQL requires an authenticated local driver transport on this platform",
            ))
        }
    }
}
fn unavailable(message: &'static str) -> DomainError {
    DomainError::new(veilway_domain::ErrorCode::UpstreamUnavailable, message)
}

/// Executes one agent-supplied statement for an authorized application.
pub async fn execute_sql(
    principal: &veilway_domain::Principal,
    target: &veilway_domain::MysqlTarget,
    sql: &str,
    provider: Arc<dyn CredentialProvider>,
) -> Result<serde_json::Value, DomainError> {
    #[cfg(unix)]
    {
        tokio::time::timeout(
            std::time::Duration::from_secs(30),
            executor::execute_sql(
                principal,
                &target.credential_ref,
                &target.connection,
                sql,
                provider,
            ),
        )
        .await
        .map_err(|_| {
            unavailable("MySQL statement timed out; the outcome is unknown and it was not retried")
        })?
    }
    #[cfg(not(unix))]
    {
        let _ = (principal, target, sql, provider);
        Err(DomainError::capability_denied(
            "MySQL requires an authenticated local driver transport on this platform",
        ))
    }
}
#[cfg(unix)]
mod driver_route;
#[cfg(unix)]
mod executor;
#[cfg(unix)]
mod tls;
