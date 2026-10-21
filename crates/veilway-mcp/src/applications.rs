//! Stable application tools. Type-specific executors stay behind this boundary.
use crate::{ActionExecutor, SshRunner};
use async_trait::async_trait;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::{collections::BTreeMap, sync::Arc};
use veilway_credential::{CredentialProvider, CredentialRef, OutboundRequest};
use veilway_domain::*;
use veilway_policy::ApplicationStore;

pub fn application_contracts() -> Vec<ToolContract> {
    [false, true].into_iter().map(|invoke| ToolContract {
        id: ToolContractId::new(), name: if invoke { "applications.invoke" } else { "applications.list" }.into(), pack: "applications".into(), contract_version: 1,
        title: if invoke { "Run an operation on an authorized application" } else { "List authorized applications" }.into(),
        description: if invoke { "Invoke a listed operation using a stable application_id. SSH ssh.exec input is {command: string}; executes with the configured remote account permissions and can change remote state. Redis redis.exec input is {args: string[]} and is forwarded to the bound ACL user. MySQL mysql.exec input is {sql: string} and runs with the bound account. Both may change state and are never retried. Cannot override connection details or credentials." } else { "Fetch the current authorized application directory. Call again after application access changes; no MCP reconfiguration is needed. Connection details and credentials are never returned." }.into(),
        input_schema: if invoke { json!({"type":"object", "required":["application_id","operation","input"], "additionalProperties":false,"properties":{"application_id":{"type":"string"},"operation":{"type":"string","enum":["ssh.exec","redis.exec","mysql.exec"]},"input":{"type":"object"}}}) } else { json!({"type":"object","additionalProperties":false}) },
        output_schema: if invoke { json!({"type":"object","required":["application_id","config_version"],"properties":{"application_id":{"type":"string"},"config_version":{"type":"string"},"exit_code":{"type":["integer","null"]},"stdout":{"type":"string"},"stderr":{"type":"string"},"truncated":{"type":"boolean"},"rows":{"type":"array"},"row_count":{"type":"integer"},"affected_rows":{"type":"integer"},"command":{"type":"string"},"result":{}}}) } else { json!({"type":"object","required":["applications"],"properties":{"applications":{"type":"array","items":{"type":"object","required":["id","name","type_id","operations"],"additionalProperties":false,"properties":{"id":{"type":"string"},"name":{"type":"string"},"type_id":{"type":"string"},"operations":{"type":"array","items":{"type":"string"}}}}}}}) },
        risk: if invoke { Risk::Write } else { Risk::Read }, side_effect: if invoke { SideEffect::External } else { SideEffect::None }, idempotency: if invoke { Idempotency::NotIdempotent } else { Idempotency::NaturallyIdempotent },
        timeout_ms: if invoke { 125000 } else { 5000 }, max_output_bytes: 256 * 1024, resource_binding: invoke.then(|| "application_id".into()), connector_ref: "applications".into(), output_profile: None, implementation: None, status: ContractStatus::Active, published_at: time::OffsetDateTime::now_utc(),
    }).collect()
}

#[async_trait]
pub trait RedisRunner: Send + Sync {
    async fn exec_command(
        &self,
        _principal: &Principal,
        _target: &RedisTarget,
        _args: &[String],
    ) -> Result<Value, DomainError> {
        Err(DomainError::new(
            ErrorCode::UpstreamUnavailable,
            "Redis operation execution is unavailable",
        ))
    }
}

#[async_trait]
pub trait MysqlRunner: Send + Sync {
    async fn exec_sql(
        &self,
        _principal: &Principal,
        _target: &MysqlTarget,
        _sql: &str,
    ) -> Result<Value, DomainError> {
        Err(DomainError::new(
            ErrorCode::UpstreamUnavailable,
            "MySQL operation execution is unavailable",
        ))
    }
}

pub struct ApplicationExecutor {
    fallback: Arc<dyn ActionExecutor>,
    store: Arc<dyn ApplicationStore>,
    provider: Arc<dyn CredentialProvider>,
    ssh: Arc<dyn SshRunner>,
    redis: Option<Arc<dyn RedisRunner>>,
    mysql: Option<Arc<dyn MysqlRunner>>,
}

impl ApplicationExecutor {
    pub fn new(
        fallback: Arc<dyn ActionExecutor>,
        store: Arc<dyn ApplicationStore>,
        provider: Arc<dyn CredentialProvider>,
        ssh: Arc<dyn SshRunner>,
    ) -> Self {
        Self {
            fallback,
            store,
            provider,
            ssh,
            redis: None,
            mysql: None,
        }
    }

    pub fn with_redis_runner(mut self, redis: Arc<dyn RedisRunner>) -> Self {
        self.redis = Some(redis);
        self
    }

    pub fn with_mysql_runner(mut self, mysql: Arc<dyn MysqlRunner>) -> Self {
        self.mysql = Some(mysql);
        self
    }
}

fn version<T: serde::Serialize>(
    app: &ApplicationSummary,
    target: &T,
) -> Result<String, DomainError> {
    let encoded = serde_json::to_vec(&(app, target)).map_err(|_| DomainError::internal())?;
    Ok(format!("{:x}", Sha256::digest(encoded)))
}

/// Audit keeps the statement text but bounds how much of it is persisted.
fn truncate(value: &str, limit: usize) -> String {
    if value.len() <= limit {
        return value.to_string();
    }
    let mut end = limit;
    while !value.is_char_boundary(end) {
        end -= 1;
    }
    format!("{}...", &value[..end])
}

impl ApplicationExecutor {
    async fn execute_with_log(
        &self,
        contract: &ToolContract,
        input: &Value,
        principal: &Principal,
        audit_input: &mut Option<Value>,
    ) -> Result<Value, DomainError> {
        if contract.name == "applications.list" {
            let apps = self.store.accessible_applications(principal).await?;
            return Ok(
                json!({"applications": apps.into_iter().map(|app| json!({"id":app.id,"name":app.name,"type_id":app.type_id,"operations":app.operations})).collect::<Vec<_>>()}),
            );
        }
        if contract.name != "applications.invoke" {
            return self.fallback.execute(contract, input, principal).await;
        }
        let id: ConnectorId = input["application_id"]
            .as_str()
            .ok_or_else(|| DomainError::validation("application_id is required"))?
            .parse()
            .map_err(|_| DomainError::validation("invalid application_id"))?;
        let operation = input["operation"]
            .as_str()
            .ok_or_else(|| DomainError::validation("operation is required"))?;

        match operation {
            "ssh.exec" => {
                let command = input["input"]["command"]
                    .as_str()
                    .filter(|s| !s.is_empty() && s.len() <= 8192 && !s.contains('\0'))
                    .ok_or_else(|| DomainError::validation("invalid SSH command"))?;
                let (app, target) = self.store.authorized_ssh_application(principal, id).await?;
                let config_version = version(&app, &target)?;
                let response = self
                    .provider
                    .execute_with_credential(
                        &CredentialRef::new(&target.credential_ref),
                        OutboundRequest {
                            workspace_id: Some(principal.workspace_id),
                            operation: "resolve_secret".into(),
                            target: String::new(),
                            params: BTreeMap::from([("credential_format".into(), "ssh".into())]),
                        },
                    )
                    .await?;
                let secret = response.body["secret"]
                    .as_str()
                    .ok_or_else(DomainError::internal)?;
                let (current, current_target) =
                    self.store.authorized_ssh_application(principal, id).await?;
                if version(&current, &current_target)? != config_version {
                    return Err(DomainError::capability_denied(
                        "application configuration changed; issue a new request",
                    ));
                }
                let mut result = self
                    .ssh
                    .exec_command(&target, secret, command, app.policy.max_duration_seconds)
                    .await?;
                result["application_id"] = json!(id);
                result["config_version"] = json!(config_version);
                Ok(result)
            }
            "redis.exec" => {
                let args = input["input"]["args"]
                    .as_array()
                    .filter(|args| (1..=8).contains(&args.len()))
                    .ok_or_else(|| DomainError::validation("args must contain 1 to 8 values"))?;
                let mut command = Vec::with_capacity(args.len());
                for value in args {
                    let value = value
                        .as_str()
                        .filter(|value| !value.is_empty() && value.len() <= 16_384)
                        .ok_or_else(|| DomainError::validation("Redis args must be strings"))?;
                    command.push(value.to_string());
                }
                let (app, target) = self
                    .store
                    .authorized_redis_application(principal, id, "redis.exec")
                    .await?;
                let config_version = version(&app, &target)?;
                let runner = self.redis.as_ref().ok_or_else(|| {
                    DomainError::new(
                        ErrorCode::UpstreamUnavailable,
                        "Redis execution is unavailable",
                    )
                })?;
                let mut result = runner.exec_command(principal, &target, &command).await?;
                let recorded = json!({"operation": "redis.exec", "args": command});
                *audit_input = Some(recorded);
                result["application_id"] = json!(id);
                result["config_version"] = json!(config_version);
                Ok(result)
            }
            "mysql.exec" => {
                let sql = input["input"]["sql"]
                    .as_str()
                    .filter(|sql| !sql.trim().is_empty() && sql.len() <= 64 * 1024)
                    .ok_or_else(|| DomainError::validation("invalid or missing sql"))?;
                if sql.contains('\0') {
                    return Err(DomainError::validation("sql must not contain NUL"));
                }
                let (app, target) = self
                    .store
                    .authorized_mysql_application(principal, id, "mysql.exec")
                    .await?;
                let config_version = version(&app, &target)?;
                let runner = self.mysql.as_ref().ok_or_else(|| {
                    DomainError::new(
                        ErrorCode::UpstreamUnavailable,
                        "MySQL execution is unavailable",
                    )
                })?;
                let mut result = runner.exec_sql(principal, &target, sql).await?;
                let recorded = json!({
                    "operation": "mysql.exec",
                    "sql": truncate(sql, 8 * 1024),
                });
                *audit_input = Some(recorded);
                result["application_id"] = json!(id);
                result["config_version"] = json!(config_version);
                Ok(result)
            }
            _ => Err(DomainError::validation("unsupported application operation")),
        }
    }
}

#[async_trait]
impl ActionExecutor for ApplicationExecutor {
    async fn execute(
        &self,
        contract: &ToolContract,
        input: &Value,
        principal: &Principal,
    ) -> Result<Value, DomainError> {
        self.execute_with_log(contract, input, principal, &mut None)
            .await
    }
    async fn execute_audited(
        &self,
        contract: &ToolContract,
        input: &Value,
        principal: &Principal,
    ) -> Result<crate::executor::ExecutedAction, DomainError> {
        let mut audit_input = None;
        let result = self
            .execute_with_log(contract, input, principal, &mut audit_input)
            .await?;
        Ok(crate::executor::ExecutedAction {
            result,
            audit_input,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use time::OffsetDateTime;
    use veilway_credential::OutboundResponse;

    struct DummyFallback;
    #[async_trait]
    impl ActionExecutor for DummyFallback {
        async fn execute(
            &self,
            _contract: &ToolContract,
            _input: &Value,
            _principal: &Principal,
        ) -> Result<Value, DomainError> {
            Ok(json!({"fallback": true}))
        }
    }

    struct DummyProvider;
    #[async_trait]
    impl CredentialProvider for DummyProvider {
        async fn execute_with_credential(
            &self,
            _reference: &CredentialRef,
            _request: OutboundRequest,
        ) -> Result<OutboundResponse, DomainError> {
            Ok(OutboundResponse {
                status: 200,
                body: json!({"secret": "test-secret"}),
            })
        }
    }

    struct DummySsh;
    #[async_trait]
    impl SshRunner for DummySsh {
        async fn pull_image(
            &self,
            _target: &SshTarget,
            _ssh_secret: &str,
            _registry: &str,
            _acr_secret: &str,
            _image: &str,
        ) -> Result<Value, DomainError> {
            Ok(json!({}))
        }
    }

    struct MockRedisRunner;
    #[async_trait]
    impl RedisRunner for MockRedisRunner {
        async fn exec_command(
            &self,
            _principal: &Principal,
            target: &RedisTarget,
            args: &[String],
        ) -> Result<Value, DomainError> {
            assert_eq!(args, &["GET", "user:123"]);
            assert_eq!(target.name, "redis-app");
            Ok(json!({"command": "GET", "result": "cached-user-data"}))
        }
    }

    struct MockMysqlRunner;
    #[async_trait]
    impl MysqlRunner for MockMysqlRunner {
        async fn exec_sql(
            &self,
            _principal: &Principal,
            target: &MysqlTarget,
            sql: &str,
        ) -> Result<Value, DomainError> {
            assert_eq!(sql, "SELECT id, total FROM orders");
            assert_eq!(target.name, "mysql-app");
            Ok(json!({
                "rows": [{"id": 1, "total": 100}],
                "row_count": 1,
                "affected_rows": 0
            }))
        }
    }

    struct MockStore {
        redis_id: ConnectorId,
        mysql_id: ConnectorId,
    }

    fn app(id: ConnectorId, name: &str, type_id: &str, operation: &str) -> ApplicationSummary {
        ApplicationSummary {
            id,
            name: name.into(),
            type_id: type_id.into(),
            operations: vec![operation.into()],
            policy: ApplicationPolicy {
                enabled: true,
                max_duration_seconds: 30,
            },
        }
    }

    #[async_trait]
    impl ApplicationStore for MockStore {
        async fn accessible_applications(
            &self,
            _principal: &Principal,
        ) -> Result<Vec<ApplicationSummary>, DomainError> {
            Ok(vec![
                app(self.redis_id, "redis-app", "redis", "redis.exec"),
                app(self.mysql_id, "mysql-app", "mysql", "mysql.exec"),
            ])
        }

        async fn authorized_ssh_application(
            &self,
            _principal: &Principal,
            _id: ConnectorId,
        ) -> Result<(ApplicationSummary, SshTarget), DomainError> {
            Err(DomainError::not_found("not ssh"))
        }

        async fn authorized_redis_application(
            &self,
            _principal: &Principal,
            id: ConnectorId,
            operation: &str,
        ) -> Result<(ApplicationSummary, RedisTarget), DomainError> {
            if id != self.redis_id || operation != "redis.exec" {
                return Err(DomainError::not_found("not found"));
            }
            let target = RedisTarget {
                id: self.redis_id,
                workspace_id: WorkspaceId::new(),
                name: "redis-app".into(),
                connection: RedisConnection {
                    endpoint: NetworkEndpoint {
                        host: "127.0.0.1".into(),
                        port: 6379,
                    },
                    key_prefix: "cache:".into(),
                    database: 0,
                    tls: false,
                    tls_ca_ref: None,
                    tls_client_identity_ref: None,
                    route: ConnectionRoute::default(),
                },
                credential_ref: "redis-cred".into(),
                created_at: OffsetDateTime::now_utc(),
            };
            Ok((
                app(self.redis_id, "redis-app", "redis", "redis.exec"),
                target,
            ))
        }

        async fn authorized_mysql_application(
            &self,
            _principal: &Principal,
            id: ConnectorId,
            operation: &str,
        ) -> Result<(ApplicationSummary, MysqlTarget), DomainError> {
            if id != self.mysql_id || operation != "mysql.exec" {
                return Err(DomainError::not_found("not found"));
            }
            let target = MysqlTarget {
                id: self.mysql_id,
                workspace_id: WorkspaceId::new(),
                name: "mysql-app".into(),
                connection: MysqlConnection {
                    endpoint: NetworkEndpoint {
                        host: "127.0.0.1".into(),
                        port: 3306,
                    },
                    database: "appdb".into(),
                    queries: BTreeMap::new(),
                    tls: false,
                    tls_ca_ref: None,
                    tls_client_identity_ref: None,
                    route: ConnectionRoute::default(),
                },
                credential_ref: "mysql-cred".into(),
                created_at: OffsetDateTime::now_utc(),
            };
            Ok((
                app(self.mysql_id, "mysql-app", "mysql", "mysql.exec"),
                target,
            ))
        }
    }

    fn test_principal() -> Principal {
        Principal {
            session_id: SessionId::new(),
            agent_id: AgentId::new(),
            workspace_id: WorkspaceId::new(),
            run_id: None,
            session_expires_at: OffsetDateTime::now_utc() + time::Duration::minutes(15),
        }
    }

    fn invoke_contract() -> ToolContract {
        application_contracts()
            .into_iter()
            .find(|contract| contract.name == "applications.invoke")
            .unwrap()
    }

    #[tokio::test]
    async fn test_applications_list() {
        let redis_id = ConnectorId::new();
        let mysql_id = ConnectorId::new();
        let store = Arc::new(MockStore { redis_id, mysql_id });
        let executor = ApplicationExecutor::new(
            Arc::new(DummyFallback),
            store,
            Arc::new(DummyProvider),
            Arc::new(DummySsh),
        );

        let list_contract = application_contracts()
            .into_iter()
            .find(|contract| contract.name == "applications.list")
            .unwrap();
        let res = executor
            .execute(&list_contract, &json!({}), &test_principal())
            .await
            .unwrap();
        let apps = res["applications"].as_array().unwrap();
        assert_eq!(apps.len(), 2);
        assert_eq!(apps[0]["operations"], json!(["redis.exec"]));
        assert_eq!(apps[1]["operations"], json!(["mysql.exec"]));
    }

    #[tokio::test]
    async fn test_redis_exec_invoke() {
        let redis_id = ConnectorId::new();
        let mysql_id = ConnectorId::new();
        let store = Arc::new(MockStore { redis_id, mysql_id });
        let executor = ApplicationExecutor::new(
            Arc::new(DummyFallback),
            store,
            Arc::new(DummyProvider),
            Arc::new(DummySsh),
        )
        .with_redis_runner(Arc::new(MockRedisRunner));

        let input = json!({
            "application_id": redis_id.to_string(),
            "operation": "redis.exec",
            "input": { "args": ["GET", "user:123"] }
        });
        let res = executor
            .execute(&invoke_contract(), &input, &test_principal())
            .await
            .unwrap();
        assert_eq!(res["application_id"], redis_id.to_string());
        assert_eq!(res["command"], "GET");
        assert_eq!(res["result"], "cached-user-data");
        assert!(res["config_version"].is_string());
    }

    #[tokio::test]
    async fn test_mysql_exec_invoke() {
        let redis_id = ConnectorId::new();
        let mysql_id = ConnectorId::new();
        let store = Arc::new(MockStore { redis_id, mysql_id });
        let executor = ApplicationExecutor::new(
            Arc::new(DummyFallback),
            store,
            Arc::new(DummyProvider),
            Arc::new(DummySsh),
        )
        .with_mysql_runner(Arc::new(MockMysqlRunner));

        let input = json!({
            "application_id": mysql_id.to_string(),
            "operation": "mysql.exec",
            "input": { "sql": "SELECT id, total FROM orders" }
        });
        let res = executor
            .execute(&invoke_contract(), &input, &test_principal())
            .await
            .unwrap();
        assert_eq!(res["application_id"], mysql_id.to_string());
        assert_eq!(res["rows"].as_array().unwrap().len(), 1);
        assert!(res["config_version"].is_string());
    }
}
