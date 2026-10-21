//! Adapters bridging Redis and MySQL wire brokers to ApplicationExecutor runner traits.

use async_trait::async_trait;
use std::sync::Arc;
use veilway_credential::CredentialProvider;
use veilway_domain::{DomainError, MysqlTarget, Principal, RedisTarget};
use veilway_mcp::{MysqlRunner, RedisRunner};

pub struct RedisRunnerAdapter {
    provider: Arc<dyn CredentialProvider>,
}

impl RedisRunnerAdapter {
    pub fn new(provider: Arc<dyn CredentialProvider>) -> Self {
        Self { provider }
    }
}

#[async_trait]
impl RedisRunner for RedisRunnerAdapter {
    async fn exec_command(
        &self,
        principal: &Principal,
        target: &RedisTarget,
        args: &[String],
    ) -> Result<serde_json::Value, DomainError> {
        crate::redis_protocol::execute_command(
            principal,
            &target.credential_ref,
            &target.connection,
            args,
            self.provider.clone(),
        )
        .await
    }
}

pub struct MysqlRunnerAdapter {
    provider: Arc<dyn CredentialProvider>,
}

impl MysqlRunnerAdapter {
    pub fn new(provider: Arc<dyn CredentialProvider>) -> Self {
        Self { provider }
    }
}

#[async_trait]
impl MysqlRunner for MysqlRunnerAdapter {
    async fn exec_sql(
        &self,
        principal: &Principal,
        target: &MysqlTarget,
        sql: &str,
    ) -> Result<serde_json::Value, DomainError> {
        veilway_mysql::execute_sql(principal, target, sql, self.provider.clone()).await
    }
}
