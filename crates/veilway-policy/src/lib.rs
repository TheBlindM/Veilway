//! Capability policy evaluation and committed execution admission.
//!
//! Semantics (docs/03-architecture-design.md §4.2, docs/05-mcp-design.md §6.1):
//! - **Deny by default**: no matching capability ⇒ deny.
//! - Call-time re-authorization: discovery filtering never substitutes for
//!   this check.
//! - Workspace isolation: a capability only applies to its own workspace.
//! - Agent binding: a capability bound to an agent only applies to sessions
//!   of that agent.
//! - Expiry: expired capabilities never allow.
//! - Resource constraints: when the contract declares a `resource_binding`,
//!   the input value must be within the capability's allowed values for that
//!   binding. Proxy method/path constraints are checked by the proxy rule.
//! - Read-only authorization supports discovery and previews. Execution uses
//!   `admit_execution` and begins only after its quota transaction commits.

pub use veilway_domain::ExecutionDenied;

use async_trait::async_trait;
use time::OffsetDateTime;
use veilway_domain::{
    Capability, Decision, DomainError, Principal, ToolContract, tool_pattern_matches,
};

/// An authorization request, normalized before reaching the authorizer.
#[derive(Debug, Clone)]
pub struct Intent {
    pub tool_name: String,
    /// Schema-validated input (used for resource-binding checks).
    pub input: serde_json::Value,
}

/// Server-resolved execution surface. The ToolContract is not caller input.
#[derive(Debug, Clone, Copy)]
pub enum ExecutionContext<'a> {
    Tool(&'a ToolContract),
    Proxy,
}

/// The authorization port used by gateways and adapters, so they can depend
/// on a trait object rather than the concrete store generic.
#[async_trait]
pub trait Authorize: Send + Sync {
    /// Revalidate current policy and consume one execution budget atomically.
    /// Ok requires allow=true, approval_required=false, and a committed quota
    /// admission. Implementations must not substitute read-only authorization.
    async fn admit_execution(
        &self,
        principal: &Principal,
        intent: &Intent,
        context: ExecutionContext<'_>,
    ) -> Result<Decision, ExecutionDenied>;

    async fn authorize(
        &self,
        principal: &Principal,
        intent: &Intent,
        contract: &ToolContract,
    ) -> Result<Decision, DomainError>;

    /// Authorize a non-tool action (e.g. a proxy rule `proxy.<slug>`) that
    /// has no ToolContract. Deny-by-default over capability tool patterns.
    async fn authorize_proxy(
        &self,
        principal: &Principal,
        intent: &Intent,
    ) -> Result<Decision, DomainError>;
}

/// Read-only source of tool contracts. Implemented by the persistence layer
/// and consumed by both the policy engine and the MCP catalog — kept here so
/// lower layers never depend on the gateway crate.
#[async_trait]
pub trait ToolContractRegistry: Send + Sync {
    async fn list_active_contracts(&self) -> Result<Vec<ToolContract>, DomainError>;
    async fn get_contract_by_name(&self, name: &str) -> Result<Option<ToolContract>, DomainError>;
}

/// Read-only deploy configuration lookup (SSH targets, registry
/// credentials). Implemented by the persistence layer; consumed by the MCP
/// fixed-action executor for `deploy.*` tools.
#[async_trait]
pub trait DeployStore: Send + Sync {
    async fn ssh_target(
        &self,
        workspace_id: veilway_domain::WorkspaceId,
        name: &str,
    ) -> Result<Option<veilway_domain::SshTarget>, DomainError>;
    async fn acr_credential(
        &self,
        workspace_id: veilway_domain::WorkspaceId,
        name: &str,
    ) -> Result<Option<veilway_domain::AcrCredential>, DomainError>;
}

/// Trusted application lookup. Access is evaluated again immediately before
/// execution; a workspace-wide legacy capability alone never selects an app.
#[async_trait]
pub trait ApplicationStore: Send + Sync {
    async fn accessible_applications(
        &self,
        principal: &Principal,
    ) -> Result<Vec<veilway_domain::ApplicationSummary>, DomainError>;
    async fn authorized_ssh_application(
        &self,
        principal: &Principal,
        id: veilway_domain::ConnectorId,
    ) -> Result<
        (
            veilway_domain::ApplicationSummary,
            veilway_domain::SshTarget,
        ),
        DomainError,
    >;
    async fn authorized_redis_application(
        &self,
        principal: &Principal,
        id: veilway_domain::ConnectorId,
        operation: &str,
    ) -> Result<
        (
            veilway_domain::ApplicationSummary,
            veilway_domain::RedisTarget,
        ),
        DomainError,
    >;
    async fn authorized_mysql_application(
        &self,
        principal: &Principal,
        id: veilway_domain::ConnectorId,
        operation: &str,
    ) -> Result<
        (
            veilway_domain::ApplicationSummary,
            veilway_domain::MysqlTarget,
        ),
        DomainError,
    >;
}

/// Storage interface for workspace credential discovery and agent blind enrollment.
#[async_trait]
pub trait CredentialVaultStore: Send + Sync {
    async fn list_credentials(
        &self,
        workspace_id: veilway_domain::WorkspaceId,
    ) -> Result<Vec<veilway_domain::CredentialSummary>, DomainError>;

    async fn create_credential(
        &self,
        cred: &veilway_domain::Credential,
        data: &veilway_domain::CredentialData,
    ) -> Result<(), DomainError>;
}

/// Capability lookup and atomic execution admission, backed by persistence.
/// Lookup remains read-only for discovery, catalog filtering, and previews.
#[async_trait]
pub trait CapabilityStore: Send + Sync {
    /// Select and revalidate the current grant under database locks and time,
    /// then commit its execution budget before returning an allowed decision.
    async fn admit_execution(
        &self,
        principal: &Principal,
        intent: &Intent,
        context: ExecutionContext<'_>,
    ) -> Result<Decision, ExecutionDenied>;

    /// Candidate grants for one authenticated actor. Managed installations
    /// may require explicit device binding instead of workspace-wide grants.
    async fn capabilities_for_principal(
        &self,
        principal: &Principal,
    ) -> Result<Vec<Capability>, DomainError> {
        self.capabilities_for_workspace(principal.workspace_id)
            .await
    }

    /// Candidate capabilities for the workspace. The
    /// authorizer applies agent binding, expiry and constraint checks itself.
    async fn capabilities_for_workspace(
        &self,
        workspace_id: veilway_domain::WorkspaceId,
    ) -> Result<Vec<Capability>, DomainError>;
}

/// The deny-by-default policy authorizer.
pub struct CapabilityAuthorizer<S: CapabilityStore> {
    store: S,
}

impl<S: CapabilityStore> CapabilityAuthorizer<S> {
    pub fn new(store: S) -> Self {
        Self { store }
    }

    /// Read-only policy preview. Execution must use admit_execution instead.
    pub async fn authorize(
        &self,
        principal: &Principal,
        intent: &Intent,
        contract: &ToolContract,
    ) -> Result<Decision, DomainError> {
        let candidates = self
            .store
            .capabilities_for_principal(principal)
            .await
            .map_err(|_| DomainError::internal())?;
        Ok(evaluate(
            principal,
            intent,
            ExecutionContext::Tool(contract),
            &candidates,
            OffsetDateTime::now_utc(),
        ))
    }
}

/// Pure policy selection using an explicit clock. The database admission path
/// calls this after locking; read-only previews may use their own clock.
/// Quota exhaustion and approval never cause fallback to another grant.
pub fn evaluate(
    principal: &Principal,
    intent: &Intent,
    context: ExecutionContext<'_>,
    candidates: &[Capability],
    now: OffsetDateTime,
) -> Decision {
    let deny = |reason: &str| Decision {
        allow: false,
        capability_id: None,
        tool_name: intent.tool_name.clone(),
        approval_required: false,
        deny_reason: Some(reason.to_owned()),
        decided_at: now,
    };
    // Whole-second deadlines deliberately round down, never extending the
    // grant/session beyond the database clock's precision.
    let epoch = now.unix_timestamp();
    if principal.session_expires_at.unix_timestamp() <= epoch {
        return deny("session has expired");
    }
    if let ExecutionContext::Tool(contract) = context {
        if contract.status != veilway_domain::ContractStatus::Active {
            return deny("tool contract is not active");
        }
        if contract.name != intent.tool_name {
            return deny("tool contract does not match the requested action");
        }
    }
    let mut ordered: Vec<_> = candidates.iter().collect();
    ordered.sort_by_key(|cap| (cap.created_at, cap.id));
    let selected = ordered.into_iter().find(|cap| {
        cap.workspace_id == principal.workspace_id
            && cap.revoked_at.is_none()
            && cap.agent_id.is_none_or(|agent| agent == principal.agent_id)
            && cap.expires_at.unix_timestamp() > epoch
            && cap
                .tool_patterns
                .iter()
                .any(|pattern| tool_pattern_matches(pattern, &intent.tool_name))
            && match context {
                ExecutionContext::Tool(contract) => {
                    resource_constraints_satisfied(cap, contract, intent)
                }
                // Proxy rules validate methods and paths before admission;
                // capabilities do not introduce a separate proxy constraint
                // language.
                ExecutionContext::Proxy => true,
            }
    });
    match selected {
        Some(cap) => Decision {
            allow: true,
            capability_id: Some(cap.id),
            tool_name: intent.tool_name.clone(),
            approval_required: cap
                .approval_required
                .iter()
                .any(|action| action == &intent.tool_name),
            deny_reason: None,
            decided_at: now,
        },
        None => deny("no capability grants this action to the current session"),
    }
}

// Allow `Arc<T>` to satisfy the ports so a single shared store can back the
// authorizer, catalog and gateway without wrapping glue.
#[async_trait]
impl<T: CapabilityStore + ?Sized> CapabilityStore for std::sync::Arc<T> {
    async fn admit_execution(
        &self,
        principal: &Principal,
        intent: &Intent,
        context: ExecutionContext<'_>,
    ) -> Result<Decision, ExecutionDenied> {
        (**self).admit_execution(principal, intent, context).await
    }

    async fn capabilities_for_principal(
        &self,
        principal: &Principal,
    ) -> Result<Vec<Capability>, DomainError> {
        (**self).capabilities_for_principal(principal).await
    }

    async fn capabilities_for_workspace(
        &self,
        workspace_id: veilway_domain::WorkspaceId,
    ) -> Result<Vec<Capability>, DomainError> {
        (**self).capabilities_for_workspace(workspace_id).await
    }
}

#[async_trait]
impl<T: ToolContractRegistry + ?Sized> ToolContractRegistry for std::sync::Arc<T> {
    async fn list_active_contracts(&self) -> Result<Vec<ToolContract>, DomainError> {
        (**self).list_active_contracts().await
    }
    async fn get_contract_by_name(&self, name: &str) -> Result<Option<ToolContract>, DomainError> {
        (**self).get_contract_by_name(name).await
    }
}

#[async_trait]
impl<T: ApplicationStore + ?Sized> ApplicationStore for std::sync::Arc<T> {
    async fn accessible_applications(
        &self,
        principal: &Principal,
    ) -> Result<Vec<veilway_domain::ApplicationSummary>, DomainError> {
        (**self).accessible_applications(principal).await
    }

    async fn authorized_ssh_application(
        &self,
        principal: &Principal,
        id: veilway_domain::ConnectorId,
    ) -> Result<
        (
            veilway_domain::ApplicationSummary,
            veilway_domain::SshTarget,
        ),
        DomainError,
    > {
        (**self).authorized_ssh_application(principal, id).await
    }

    async fn authorized_redis_application(
        &self,
        principal: &Principal,
        id: veilway_domain::ConnectorId,
        operation: &str,
    ) -> Result<
        (
            veilway_domain::ApplicationSummary,
            veilway_domain::RedisTarget,
        ),
        DomainError,
    > {
        (**self)
            .authorized_redis_application(principal, id, operation)
            .await
    }

    async fn authorized_mysql_application(
        &self,
        principal: &Principal,
        id: veilway_domain::ConnectorId,
        operation: &str,
    ) -> Result<
        (
            veilway_domain::ApplicationSummary,
            veilway_domain::MysqlTarget,
        ),
        DomainError,
    > {
        (**self)
            .authorized_mysql_application(principal, id, operation)
            .await
    }
}

#[async_trait]
impl<S: CapabilityStore> Authorize for CapabilityAuthorizer<S> {
    async fn admit_execution(
        &self,
        principal: &Principal,
        intent: &Intent,
        context: ExecutionContext<'_>,
    ) -> Result<Decision, ExecutionDenied> {
        self.store.admit_execution(principal, intent, context).await
    }

    async fn authorize(
        &self,
        principal: &Principal,
        intent: &Intent,
        contract: &ToolContract,
    ) -> Result<Decision, DomainError> {
        CapabilityAuthorizer::authorize(self, principal, intent, contract).await
    }

    async fn authorize_proxy(
        &self,
        principal: &Principal,
        intent: &Intent,
    ) -> Result<Decision, DomainError> {
        let candidates = self
            .store
            .capabilities_for_principal(principal)
            .await
            .map_err(|_| DomainError::internal())?;
        Ok(evaluate(
            principal,
            intent,
            ExecutionContext::Proxy,
            &candidates,
            OffsetDateTime::now_utc(),
        ))
    }
}

/// If the contract declares a `resource_binding` (e.g. `customer_id`) and the
/// capability carries a constraint list for that field, the input value must
/// be in the list. Absence of a constraint list means unconstrained.
fn resource_constraints_satisfied(
    cap: &Capability,
    contract: &ToolContract,
    intent: &Intent,
) -> bool {
    let Some(binding_field) = &contract.resource_binding else {
        return true;
    };
    let Some(allowed) = cap.resource_constraints.get(binding_field) else {
        return true;
    };
    let Some(value) = intent.input.get(binding_field).and_then(|v| v.as_str()) else {
        return false;
    };
    allowed.iter().any(|a| a == value)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeMap;
    use std::sync::Mutex;
    use veilway_domain::ids::*;
    use veilway_domain::*;

    struct MockStore {
        caps: Mutex<Vec<Capability>>,
    }

    #[async_trait]
    impl CapabilityStore for MockStore {
        async fn admit_execution(
            &self,
            _principal: &Principal,
            _intent: &Intent,
            _context: ExecutionContext<'_>,
        ) -> Result<Decision, ExecutionDenied> {
            // These existing unit fixtures test read-only evaluation only.
            Err(ExecutionDenied::new(DomainError::internal(), None))
        }

        async fn capabilities_for_workspace(
            &self,
            _ws: WorkspaceId,
        ) -> Result<Vec<Capability>, DomainError> {
            Ok(self.caps.lock().unwrap().clone())
        }
    }

    fn test_contract() -> ToolContract {
        ToolContract {
            id: ToolContractId::new(),
            name: "customer.summary.read".into(),
            pack: "crm-reader".into(),
            contract_version: 1,
            title: "Read customer summary".into(),
            description: "Read the authorized summary for one customer.".into(),
            input_schema: serde_json::json!({"type": "object"}),
            output_schema: serde_json::json!({"type": "object"}),
            risk: Risk::Read,
            side_effect: SideEffect::None,
            idempotency: Idempotency::NaturallyIdempotent,
            timeout_ms: 3000,
            max_output_bytes: 32768,
            resource_binding: Some("customer_id".into()),
            connector_ref: "mock-customer-api".into(),
            output_profile: Some("redact-pii".into()),
            implementation: None,
            status: ContractStatus::Active,
            published_at: OffsetDateTime::now_utc(),
        }
    }

    fn principal(ws: WorkspaceId, agent: AgentId) -> Principal {
        Principal {
            session_id: SessionId::new(),
            agent_id: agent,
            workspace_id: ws,
            run_id: None,
            session_expires_at: OffsetDateTime::now_utc() + time::Duration::minutes(30),
        }
    }

    fn cap(ws: WorkspaceId, patterns: Vec<&str>, ttl_min: i64) -> Capability {
        Capability {
            revoked_at: None,
            id: CapabilityId::new(),
            workspace_id: ws,
            agent_id: None,
            tool_patterns: patterns.into_iter().map(String::from).collect(),
            resource_constraints: BTreeMap::new(),
            rate_limit_per_minute: None,
            approval_required: vec![],
            expires_at: OffsetDateTime::now_utc() + time::Duration::minutes(ttl_min),
            created_at: OffsetDateTime::now_utc(),
        }
    }

    fn intent(input: serde_json::Value) -> Intent {
        Intent {
            tool_name: "customer.summary.read".into(),
            input,
        }
    }

    #[tokio::test]
    async fn deny_by_default_when_no_capability() {
        let ws = WorkspaceId::new();
        let authz = CapabilityAuthorizer::new(MockStore {
            caps: Mutex::new(vec![]),
        });
        let d = authz
            .authorize(
                &principal(ws, AgentId::new()),
                &intent(serde_json::json!({"customer_id": "cust_1"})),
                &test_contract(),
            )
            .await
            .unwrap();
        assert!(!d.allow);
    }

    #[tokio::test]
    async fn allow_with_matching_capability() {
        let ws = WorkspaceId::new();
        let authz = CapabilityAuthorizer::new(MockStore {
            caps: Mutex::new(vec![cap(ws, vec!["customer.summary.read"], 30)]),
        });
        let d = authz
            .authorize(
                &principal(ws, AgentId::new()),
                &intent(serde_json::json!({"customer_id": "cust_1"})),
                &test_contract(),
            )
            .await
            .unwrap();
        assert!(d.allow);
    }

    #[tokio::test]
    async fn deny_expired_capability() {
        let ws = WorkspaceId::new();
        let authz = CapabilityAuthorizer::new(MockStore {
            caps: Mutex::new(vec![cap(ws, vec!["customer.summary.read"], -1)]),
        });
        let d = authz
            .authorize(
                &principal(ws, AgentId::new()),
                &intent(serde_json::json!({"customer_id": "cust_1"})),
                &test_contract(),
            )
            .await
            .unwrap();
        assert!(!d.allow);
    }

    #[tokio::test]
    async fn deny_agent_mismatch() {
        let ws = WorkspaceId::new();
        let mut c = cap(ws, vec!["customer.summary.read"], 30);
        c.agent_id = Some(AgentId::new()); // bound to a different agent
        let authz = CapabilityAuthorizer::new(MockStore {
            caps: Mutex::new(vec![c]),
        });
        let d = authz
            .authorize(
                &principal(ws, AgentId::new()),
                &intent(serde_json::json!({"customer_id": "cust_1"})),
                &test_contract(),
            )
            .await
            .unwrap();
        assert!(!d.allow);
    }

    #[tokio::test]
    async fn deny_resource_outside_constraint() {
        let ws = WorkspaceId::new();
        let mut c = cap(ws, vec!["customer.summary.read"], 30);
        c.resource_constraints
            .insert("customer_id".into(), vec!["cust_allowed".into()]);
        let authz = CapabilityAuthorizer::new(MockStore {
            caps: Mutex::new(vec![c]),
        });
        let p = principal(ws, AgentId::new());
        let contract = test_contract();

        let allowed = authz
            .authorize(
                &p,
                &intent(serde_json::json!({"customer_id": "cust_allowed"})),
                &contract,
            )
            .await
            .unwrap();
        assert!(allowed.allow);

        let denied = authz
            .authorize(
                &p,
                &intent(serde_json::json!({"customer_id": "cust_other"})),
                &contract,
            )
            .await
            .unwrap();
        assert!(!denied.allow);
    }

    #[tokio::test]
    async fn deny_inactive_contract() {
        let ws = WorkspaceId::new();
        let authz = CapabilityAuthorizer::new(MockStore {
            caps: Mutex::new(vec![cap(ws, vec!["*"], 30)]),
        });
        let mut contract = test_contract();
        contract.status = ContractStatus::Retired;
        let d = authz
            .authorize(
                &principal(ws, AgentId::new()),
                &intent(serde_json::json!({"customer_id": "cust_1"})),
                &contract,
            )
            .await
            .unwrap();
        assert!(!d.allow);
    }
}
