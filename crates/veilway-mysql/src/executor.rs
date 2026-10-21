use super::{driver_route::DriverRoute, unavailable};
use futures_util::TryStreamExt;
use sqlx::{
    Column, ConnectOptions, Connection, Executor, Row,
    mysql::{MySqlConnectOptions, MySqlConnection, MySqlSslMode},
};
use std::{collections::BTreeMap, sync::Arc};
use veilway_connect::ConnectionDialer;
use veilway_credential::{CredentialProvider, CredentialRef, OutboundRequest};
use veilway_domain::{DomainError, Principal};
use veilway_plugin::{PluginBrokerExecution, PluginBrokerResponse, PluginConnection};

const MAX_SQL_BYTES: usize = 64 * 1024;
const MAX_RESULT_ROWS: usize = 1000;
const MAX_RESULT_COLUMNS: usize = 64;
const MAX_RESULT_BYTES: usize = 256 * 1024;
const MAX_CELL_BYTES: usize = 16384;

pub(super) async fn execute(
    request: PluginBrokerExecution,
    provider: Arc<dyn CredentialProvider>,
) -> Result<PluginBrokerResponse, DomainError> {
    if request.operation != "mysql.read" || request.target != request.action {
        return Err(DomainError::capability_denied(
            "MySQL permits only the bound business read action",
        ));
    }
    let Some(PluginConnection::Mysql(connection)) = request.connection else {
        return Err(DomainError::capability_denied(
            "MySQL connection is not bound",
        ));
    };
    connection.validate()?;
    let plan = connection
        .queries
        .get(&request.target)
        .ok_or_else(|| DomainError::capability_denied("MySQL read plan is not approved"))?;
    let limit = request
        .params
        .get("limit")
        .and_then(|value| value.parse::<u16>().ok())
        .filter(|limit| *limit > 0 && *limit <= plan.max_rows)
        .ok_or_else(|| DomainError::capability_denied("MySQL row limit exceeds approved bounds"))?;
    if request.params.len() != plan.filters.len() + 1
        || plan.filters.keys().any(|parameter| {
            !request
                .params
                .get(parameter)
                .is_some_and(|value| !value.is_empty() && value.len() <= 1024)
        })
    {
        return Err(DomainError::capability_denied(
            "MySQL requires exactly the approved filter parameters",
        ));
    }
    let provider: Arc<dyn CredentialProvider> =
        Arc::new(veilway_credential::WorkspaceCredentialProvider::new(
            provider,
            request.principal.workspace_id,
        ));
    let (mut database, _route, secret, password) = open(
        provider,
        request.principal.workspace_id,
        &request.credential_ref,
        &connection,
    )
    .await?;
    database
        .execute("START TRANSACTION READ ONLY")
        .await
        .map_err(|_| unavailable("MySQL read-only transaction could not start"))?;
    let sql = plan.prepared_sql()?;
    let mut query = sqlx::query(&sql);
    for parameter in plan.filters.keys() {
        query = query.bind(&request.params[parameter]);
    }
    let mut cursor = query.bind(u32::from(limit)).fetch(&mut database);
    let mut rows = Vec::new();
    let mut total_bytes = 0;
    while let Some(row) = cursor
        .try_next()
        .await
        .map_err(|_| unavailable("MySQL approved read failed"))?
    {
        if rows.len() >= usize::from(limit) || row.columns().len() != plan.columns.len() {
            return Err(unavailable(
                "MySQL response exceeds approved shape or row limit",
            ));
        }
        let mut output = serde_json::Map::new();
        for (index, column) in plan.columns.iter().enumerate() {
            let value: Option<String> = row
                .try_get(index)
                .map_err(|_| unavailable("MySQL response type is invalid"))?;
            if let Some(text) = &value {
                total_bytes += text.len();
                if text.len() > 16_384 || total_bytes > 262_144 {
                    return Err(unavailable("MySQL response exceeds output size limit"));
                }
                if text.contains(&secret) || text.contains(&password) {
                    return Err(DomainError::capability_denied(
                        "MySQL response contains credential material",
                    ));
                }
            }
            output.insert(
                column.clone(),
                serde_json::to_value(value).map_err(|_| DomainError::internal())?,
            );
        }
        rows.push(output);
    }
    drop(cursor);
    database
        .execute("ROLLBACK")
        .await
        .map_err(|_| unavailable("MySQL read-only transaction cleanup failed"))?;
    database
        .close()
        .await
        .map_err(|_| unavailable("MySQL connection cleanup failed"))?;
    Ok(PluginBrokerResponse {
        request_id: request.request_id,
        status: 200,
        body: serde_json::json!({"rows": rows}),
    })
}

/// Executes one agent-supplied statement through the workspace credential.
///
/// The statement runs on an autocommit connection: the gateway does not open a
/// read-only or otherwise constrained transaction, so the bound account and the
/// server enforce whatever privileges apply.
pub(crate) async fn execute_sql(
    principal: &Principal,
    credential_ref: &str,
    connection: &veilway_domain::MysqlConnection,
    sql: &str,
    provider: Arc<dyn CredentialProvider>,
) -> Result<serde_json::Value, DomainError> {
    connection.validate()?;
    validate_sql(sql)?;
    let provider: Arc<dyn CredentialProvider> = Arc::new(
        veilway_credential::WorkspaceCredentialProvider::new(provider, principal.workspace_id),
    );
    let (mut database, _route, secret, password) =
        open(provider, principal.workspace_id, credential_ref, connection).await?;
    let outcome = run_statement(&mut database, sql, &secret, &password).await;
    let _ = database.close().await;
    outcome
}

/// Never accepts a second statement. A trailing semicolon is tolerated.
fn validate_sql(sql: &str) -> Result<(), DomainError> {
    if sql.trim().is_empty() {
        return Err(DomainError::validation("sql must not be empty"));
    }
    if sql.len() > MAX_SQL_BYTES || sql.contains('\0') {
        return Err(DomainError::validation("sql exceeds the allowed size"));
    }
    let trimmed = sql.trim_end();
    let body = trimmed.strip_suffix(';').unwrap_or(trimmed);
    if body.contains(';') {
        return Err(DomainError::validation(
            "only a single SQL statement is allowed",
        ));
    }
    Ok(())
}

async fn run_statement(
    database: &mut MySqlConnection,
    sql: &str,
    secret: &str,
    password: &str,
) -> Result<serde_json::Value, DomainError> {
    let mut stream = sqlx::raw_sql(sql).fetch_many(database);
    let mut rows = Vec::new();
    let mut affected_rows: u64 = 0;
    let mut total_bytes = 0usize;
    while let Some(item) = stream
        .try_next()
        .await
        .map_err(|_| unavailable("MySQL statement failed"))?
    {
        match item {
            sqlx::Either::Left(result) => affected_rows = result.rows_affected(),
            sqlx::Either::Right(row) => {
                if rows.len() >= MAX_RESULT_ROWS {
                    return Err(unavailable("MySQL result exceeds the row limit"));
                }
                let columns = row.columns();
                if columns.is_empty() || columns.len() > MAX_RESULT_COLUMNS {
                    return Err(unavailable("MySQL result exceeds the column limit"));
                }
                let mut output = serde_json::Map::new();
                for (index, column) in columns.iter().enumerate() {
                    let value = cell_value(&row, index, secret, password)?;
                    let size = value.to_string().len();
                    total_bytes += size;
                    if size > MAX_CELL_BYTES || total_bytes > MAX_RESULT_BYTES {
                        return Err(unavailable("MySQL result exceeds the size limit"));
                    }
                    output.insert(column.name().to_string(), value);
                }
                rows.push(serde_json::Value::Object(output));
            }
        }
    }
    drop(stream);
    let row_count = rows.len();
    Ok(serde_json::json!({
        "rows": rows,
        "row_count": row_count,
        "affected_rows": affected_rows,
    }))
}

fn cell_value(
    row: &sqlx::mysql::MySqlRow,
    index: usize,
    secret: &str,
    password: &str,
) -> Result<serde_json::Value, DomainError> {
    use serde_json::Value;
    // MySQL text-protocol values decode into several Rust shapes; take the
    // first that fits and never fail the whole statement for one odd column.
    if let Ok(value) = row.try_get::<Option<String>, _>(index) {
        if let Some(text) = value {
            if text.contains(secret) || text.contains(password) {
                return Err(DomainError::capability_denied(
                    "MySQL response contains credential material",
                ));
            }
            return Ok(Value::String(text));
        }
        return Ok(Value::Null);
    }
    if let Ok(value) = row.try_get::<Option<i64>, _>(index) {
        return Ok(value.map_or(Value::Null, Value::from));
    }
    if let Ok(value) = row.try_get::<Option<u64>, _>(index) {
        return Ok(value.map_or(Value::Null, Value::from));
    }
    if let Ok(value) = row.try_get::<Option<f64>, _>(index) {
        return Ok(value.map_or(Value::Null, Value::from));
    }
    if let Ok(value) = row.try_get::<Option<bool>, _>(index) {
        return Ok(value.map_or(Value::Null, Value::from));
    }
    if let Ok(value) = row.try_get::<Option<Vec<u8>>, _>(index) {
        return Ok(value.map_or(Value::Null, |bytes| Value::String(hex(&bytes))));
    }
    Ok(Value::Null)
}

fn hex(bytes: &[u8]) -> String {
    let mut output = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        use std::fmt::Write;
        let _ = write!(output, "{byte:02x}");
    }
    output
}

async fn open(
    provider: Arc<dyn CredentialProvider>,
    workspace_id: veilway_domain::WorkspaceId,
    credential_ref: &str,
    connection: &veilway_domain::MysqlConnection,
) -> Result<(MySqlConnection, DriverRoute, String, String), DomainError> {
    let resolved = provider
        .execute_with_credential(
            &CredentialRef::new(credential_ref),
            OutboundRequest {
                workspace_id: Some(workspace_id),
                operation: "resolve_secret".into(),
                target: String::new(),
                params: BTreeMap::from([("mode".into(), "raw".into())]),
            },
        )
        .await
        .map_err(|_| unavailable("MySQL credential resolution failed"))?;
    let secret = resolved.body["secret"]
        .as_str()
        .filter(|value| resolved.status == 200 && value.len() <= 4096)
        .ok_or_else(|| unavailable("MySQL credential resolution failed"))?;
    let (username, password) = secret
        .split_once(':')
        .filter(|(user, password)| {
            !user.is_empty()
                && user.len() <= 128
                && !password.is_empty()
                && !user.chars().any(char::is_control)
        })
        .ok_or_else(|| {
            DomainError::validation("MySQL credential must contain username:password")
        })?;
    let options = MySqlConnectOptions::new()
        .host(&connection.endpoint.host)
        .port(connection.endpoint.port)
        .username(username)
        .password(password)
        .database(&connection.database)
        .ssl_mode(if connection.tls {
            MySqlSslMode::VerifyIdentity
        } else {
            MySqlSslMode::Disabled
        })
        .statement_cache_capacity(0)
        .disable_statement_logging();
    let options = super::tls::configure(options, connection, provider.as_ref()).await?;
    let stream = ConnectionDialer::with_provider(provider)
        .connect(&connection.endpoint, &connection.route)
        .await?;
    let route = DriverRoute::new(stream)
        .map_err(|_| unavailable("MySQL private transport could not be created"))?;
    let options = options.socket(route.path());
    let database = MySqlConnection::connect_with(&options)
        .await
        .map_err(|_| unavailable("MySQL authentication, TLS verification or connection failed"))?;
    Ok((database, route, secret.to_string(), password.to_string()))
}

#[cfg(test)]
mod tests {
    use super::validate_sql;

    #[test]
    fn accepts_any_single_statement() {
        assert!(validate_sql("SELECT 1").is_ok());
        assert!(validate_sql("select 1;").is_ok());
        assert!(validate_sql("  UPDATE orders SET status='paid' WHERE id=1").is_ok());
        assert!(validate_sql("SET autocommit=1").is_ok());
        assert!(validate_sql("CREATE TABLE t (id INT)").is_ok());
        assert!(validate_sql("/* audit: agent */ SELECT 1").is_ok());
        assert!(validate_sql("-- note\nSELECT 1").is_ok());
        assert!(validate_sql("# note\nSELECT 1").is_ok());
    }

    #[test]
    fn rejects_multiple_statements() {
        assert!(validate_sql("SELECT 1; DROP TABLE orders").is_err());
        assert!(validate_sql("SELECT 1; SELECT 2").is_err());
    }

    #[test]
    fn rejects_empty_oversized_and_nul_statements() {
        assert!(validate_sql("").is_err());
        assert!(validate_sql("   ").is_err());
        assert!(validate_sql("SELECT 1\0").is_err());
        assert!(validate_sql(&format!("SELECT '{}'", "a".repeat(70 * 1024))).is_err());
    }
}
