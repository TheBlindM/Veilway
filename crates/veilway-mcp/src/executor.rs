//! Action executor: turns an authorized invocation into a bounded outbound
//! operation via the credential broker.
//!
//! The executor NEVER accepts URLs, SQL, Redis commands or connector refs
//! from tool input. The mapping from tool name to outbound operation is a
//! fixed server-side table — the core "no generic capability" invariant
//! (docs/05-mcp-design.md §2.1).

use async_trait::async_trait;
use serde_json::Value;
use std::collections::BTreeMap;
use std::sync::Arc;
use veilway_credential::{CredentialProvider, CredentialRef, OutboundRequest};
use veilway_domain::{
    DomainError, ErrorCode, Principal, SshTarget, ToolContract, WorkspaceId, validate_image_ref,
};

#[async_trait]
pub trait ActionExecutor: Send + Sync {
    /// Optional server-generated execution facts, never part of Agent output.
    async fn execute_audited(
        &self,
        contract: &ToolContract,
        input: &Value,
        principal: &Principal,
    ) -> Result<ExecutedAction, DomainError> {
        Ok(ExecutedAction {
            result: self.execute(contract, input, principal).await?,
            audit_input: None,
        })
    }
    async fn execute(
        &self,
        contract: &ToolContract,
        input: &Value,
        principal: &Principal,
    ) -> Result<Value, DomainError>;
}

pub struct ExecutedAction {
    pub result: Value,
    pub audit_input: Option<Value>,
}

// `DeployStore` is defined in veilway-policy so the persistence layer does
// not depend on the MCP crate.
pub use veilway_policy::DeployStore;

/// Fixed-action executor backed by a credential provider.
pub struct FixedActionExecutor {
    provider: Arc<dyn CredentialProvider>,
    deploy: Option<Arc<dyn DeployStore>>,
    ssh_runner: Option<Arc<dyn SshRunner>>,
}

impl FixedActionExecutor {
    pub fn new(provider: Arc<dyn CredentialProvider>) -> Self {
        Self {
            provider,
            deploy: None,
            ssh_runner: None,
        }
    }

    /// Attach deploy configuration lookup for `deploy.*` actions.
    pub fn with_deploy(mut self, deploy: Arc<dyn DeployStore>) -> Self {
        self.deploy = Some(deploy);
        self
    }

    /// The server-side table mapping tool names to outbound operations.
    /// Adding a new action means adding a row here *and* registering its
    /// manifest — never passing raw input through.
    fn plan(contract: &ToolContract, input: &Value) -> Result<OutboundRequest, DomainError> {
        match contract.name.as_str() {
            "customer.summary.read" => {
                let customer_id = input
                    .get("customer_id")
                    .and_then(|v| v.as_str())
                    .ok_or_else(|| DomainError::validation("customer_id is required"))?;
                let mut params = BTreeMap::new();
                params.insert("customer_id".to_string(), customer_id.to_string());
                Ok(OutboundRequest {
                    workspace_id: None,
                    operation: "read_customer_summary".into(),
                    target: format!("customers/{customer_id}"),
                    params,
                })
            }
            other => Err(DomainError::new(
                ErrorCode::Internal,
                format!("no executor registered for tool '{other}'"),
            )),
        }
    }
}

/// SSH command executor seam (implemented by veilway-ssh; mocked in tests).
#[async_trait]
pub trait SshRunner: Send + Sync {
    async fn exec_command(
        &self,
        _target: &SshTarget,
        _ssh_secret: &str,
        _command: &str,
        _timeout_seconds: u32,
    ) -> Result<Value, DomainError> {
        Err(DomainError::new(
            ErrorCode::UpstreamUnavailable,
            "SSH command execution is unavailable",
        ))
    }
    async fn pull_image(
        &self,
        target: &SshTarget,
        ssh_secret: &str,
        registry: &str,
        acr_secret: &str,
        image: &str,
    ) -> Result<serde_json::Value, DomainError>;
}

#[async_trait]
impl ActionExecutor for FixedActionExecutor {
    async fn execute(
        &self,
        contract: &ToolContract,
        input: &Value,
        principal: &Principal,
    ) -> Result<Value, DomainError> {
        if contract.name == "deploy.image.pull" {
            return self
                .execute_deploy_pull(input, principal.workspace_id)
                .await;
        }
        let request = Self::plan(contract, input)?;
        let cred_ref = CredentialRef::new(contract.connector_ref.clone());
        // The connector_ref in the contract is the internal connector id;
        // map it to the credential reference understood by the provider.
        let provider_ref = match cred_ref.0.as_str() {
            "mock-customer-api" => CredentialRef::new("mock-customer-read"),
            other => CredentialRef::new(other),
        };
        let response = self
            .provider
            .execute_with_credential(&provider_ref, request)
            .await?;
        Ok(response.body)
    }
}

/// Route plugin-owned contracts to the PluginHost while retaining the fixed
/// Core executor for built-in actions.  Plugin results still return through
/// `McpGateway`'s schema validation, projection, secret scrub and audit.
pub struct PluginAwareExecutor {
    core: Arc<dyn ActionExecutor>,
    plugins: Arc<dyn veilway_plugin::PluginActionSource>,
}

impl PluginAwareExecutor {
    pub fn new(
        core: Arc<dyn ActionExecutor>,
        plugins: Arc<dyn veilway_plugin::PluginActionSource>,
    ) -> Self {
        Self { core, plugins }
    }
}

#[async_trait]
impl ActionExecutor for PluginAwareExecutor {
    async fn execute_audited(
        &self,
        contract: &ToolContract,
        input: &Value,
        principal: &Principal,
    ) -> Result<ExecutedAction, DomainError> {
        if contract.connector_ref.starts_with("plugin:") {
            return Ok(ExecutedAction {
                result: self.execute(contract, input, principal).await?,
                audit_input: None,
            });
        }
        self.core.execute_audited(contract, input, principal).await
    }
    async fn execute(
        &self,
        contract: &ToolContract,
        input: &Value,
        principal: &Principal,
    ) -> Result<Value, DomainError> {
        if contract.connector_ref.starts_with("plugin:") {
            return self
                .plugins
                .invoke(principal, contract, input.clone())
                .await;
        }
        self.core.execute(contract, input, principal).await
    }
}

impl FixedActionExecutor {
    /// `deploy.image.pull { target, image }`: pull a container image on a
    /// configured SSH host using ACR credentials held by the broker.
    ///
    /// The SSH runner is attached via `with_ssh_runner`; without it the
    /// action is unavailable (tests of the rest of the pipeline don't need
    /// a live SSH client).
    pub fn with_ssh_runner(mut self, runner: Arc<dyn SshRunner>) -> Self {
        self.ssh_runner = Some(runner);
        self
    }

    async fn execute_deploy_pull(
        &self,
        input: &Value,
        workspace_id: WorkspaceId,
    ) -> Result<Value, DomainError> {
        let target_name = input
            .get("target")
            .and_then(|v| v.as_str())
            .ok_or_else(|| DomainError::validation("target is required"))?;
        let image = input
            .get("image")
            .and_then(|v| v.as_str())
            .ok_or_else(|| DomainError::validation("image is required"))?;

        validate_image_ref(image).map_err(DomainError::validation)?;

        let deploy = self.deploy.as_ref().ok_or_else(DomainError::internal)?;
        let runner = self.ssh_runner.as_ref().ok_or_else(DomainError::internal)?;

        let target = deploy
            .ssh_target(workspace_id, target_name)
            .await?
            .ok_or_else(|| DomainError::not_found("ssh target not found"))?;

        if !target.image_allowed(image) {
            return Err(DomainError::capability_denied(
                "image repository is not allowed on this target",
            ));
        }

        // Resolve the registry from the image's first path segment.
        let registry = image.split('/').next().unwrap_or_default().to_string();
        // Find an ACR credential in this workspace matching the registry.
        let acr_name = input
            .get("credential")
            .and_then(|v| v.as_str())
            .unwrap_or("default");
        let acr = deploy
            .acr_credential(workspace_id, acr_name)
            .await?
            .filter(|c| c.registry == registry)
            .ok_or_else(|| {
                DomainError::not_found("no registry credential matches the image registry")
            })?;

        // Both secrets are fetched through the same broker seam: the
        // provider executes an opaque "return the secret for injection"
        // operation understood only by trust-domain executors.
        let ssh_secret = self
            .read_secret(workspace_id, &target.credential_ref, true)
            .await?;
        let acr_secret = self
            .read_secret(workspace_id, &acr.credential_ref, false)
            .await?;

        let result = runner
            .pull_image(&target, &ssh_secret, &registry, &acr_secret, image)
            .await?;
        // A completed SSH command is not necessarily a successful deployment.
        // Propagate failure so MCP isError and the append-only audit agree.
        // Never use upstream stdout/stderr as a public error message.
        if result["exit_ok"].as_bool() != Some(true) {
            let message = match result["step"].as_str() {
                Some("login") => "registry login failed on SSH target",
                Some("prepare") => "deployment preparation failed on SSH target",
                Some("pull") => "image pull failed on SSH target",
                _ => "deployment failed on SSH target",
            };
            return Err(DomainError::new(ErrorCode::UpstreamUnavailable, message));
        }

        Ok(serde_json::json!({
            "target": target.name,
            "image": image,
            "status": "pulled",
            "step": result["step"],
            "output_tail": result["stdout_tail"],
        }))
    }

    /// Fetch a raw secret for a trust-domain executor. This deliberately
    /// goes through `execute_with_credential` with a privileged operation,
    /// keeping the "no `get_secret()`" rule: only executors inside the
    /// trust domain ever ask for `raw`, and the provider decides whether to
    /// honour it.
    async fn read_secret(
        &self,
        workspace_id: WorkspaceId,
        cred_ref: &str,
        ssh: bool,
    ) -> Result<String, DomainError> {
        let mut params = BTreeMap::new();
        params.insert("mode".to_string(), "raw".to_string());
        if ssh {
            params.insert("credential_format".into(), "ssh".into());
        }
        let resp = self
            .provider
            .execute_with_credential(
                &CredentialRef::new(cred_ref),
                OutboundRequest {
                    workspace_id: Some(workspace_id),
                    operation: "resolve_secret".into(),
                    target: String::new(),
                    params,
                },
            )
            .await?;
        resp.body
            .get("secret")
            .and_then(|v| v.as_str())
            .map(String::from)
            .ok_or_else(DomainError::internal)
    }
}
