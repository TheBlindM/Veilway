//! Action executor seam for authorized MCP tool invocations.

use async_trait::async_trait;
use serde_json::Value;
use veilway_domain::{DomainError, Principal, ToolContract};

#[async_trait]
pub trait ActionExecutor: Send + Sync {
    async fn execute(
        &self,
        contract: &ToolContract,
        input: &Value,
        principal: &Principal,
    ) -> Result<Value, DomainError>;
}
