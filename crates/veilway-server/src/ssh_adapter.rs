//! Adapter bridging the `veilway-ssh` executor to the `SshRunner` trait the
//! MCP executor expects, without making the ssh crate depend on the MCP
//! crate.

use async_trait::async_trait;
use std::sync::Arc;
use veilway_domain::{DomainError, SshTarget};
use veilway_mcp::executor::SshRunner;
use veilway_ssh::RusshExecutor;

pub struct RusshRunnerAdapter {
    executor: Arc<RusshExecutor>,
}

impl RusshRunnerAdapter {
    pub fn new(executor: Arc<RusshExecutor>) -> Self {
        Self { executor }
    }
}

#[async_trait]
impl SshRunner for RusshRunnerAdapter {
    async fn exec_command(
        &self,
        target: &SshTarget,
        ssh_secret: &str,
        command: &str,
        timeout_seconds: u32,
    ) -> Result<serde_json::Value, DomainError> {
        self.executor
            .run_command(target, ssh_secret, command, timeout_seconds)
            .await
    }
    async fn pull_image(
        &self,
        target: &SshTarget,
        ssh_secret: &str,
        registry: &str,
        acr_secret: &str,
        image: &str,
    ) -> Result<serde_json::Value, DomainError> {
        let out = self
            .executor
            .run_pull_image(target, ssh_secret, registry, acr_secret, image)
            .await?;
        Ok(serde_json::json!({
            "step": out.step,
            "exit_ok": out.exit_ok,
            "stdout_tail": out.stdout_tail,
        }))
    }
}
