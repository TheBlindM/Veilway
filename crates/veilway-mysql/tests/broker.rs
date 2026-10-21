#![cfg(unix)]
use async_trait::async_trait;
use opensrv_mysql::*;
use serde_json::json;
use std::{collections::BTreeMap, io, sync::Arc};
use tokio::{io::AsyncWrite, net::TcpListener};
use veilway_credential::{CredentialProvider, CredentialRef, OutboundRequest, OutboundResponse};
use veilway_domain::*;
use veilway_mysql::MysqlCredentialBroker;
use veilway_plugin::{PluginBrokerExecution, PluginCredentialBroker};

struct TlsSecrets {
    ca: String,
    identity: String,
}
#[async_trait]
impl CredentialProvider for TlsSecrets {
    async fn execute_with_credential(
        &self,
        reference: &CredentialRef,
        request: OutboundRequest,
    ) -> Result<OutboundResponse, DomainError> {
        assert_eq!(request.operation, "resolve_secret");
        let value = match reference.0.as_str() {
            "mysql-ca" => &self.ca,
            "mysql-identity" => &self.identity,
            _ => return Secrets.execute_with_credential(reference, request).await,
        };
        Ok(OutboundResponse {
            status: 200,
            body: json!({"secret": value}),
        })
    }
}
fn tls_identity() -> (Arc<rustls_022::ServerConfig>, TlsSecrets) {
    tls_identity_for("127.0.0.1")
}
fn tls_identity_for(host: &str) -> (Arc<rustls_022::ServerConfig>, TlsSecrets) {
    use rcgen::{
        BasicConstraints, CertificateParams, ExtendedKeyUsagePurpose, IsCa, KeyPair,
        KeyUsagePurpose,
    };
    let key = KeyPair::generate().unwrap();
    let mut params = CertificateParams::default();
    params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
    let ca = params.self_signed(&key).unwrap();
    let server_key = KeyPair::generate().unwrap();
    let mut params = CertificateParams::new(vec![host.into()]).unwrap();
    params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
    let server = params.signed_by(&server_key, &ca, &key).unwrap();
    let client_key = KeyPair::generate().unwrap();
    let mut params = CertificateParams::new(vec!["veilway".into()]).unwrap();
    params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ClientAuth];
    let client = params.signed_by(&client_key, &ca, &key).unwrap();
    let mut roots = rustls_022::RootCertStore::empty();
    roots.add(ca.der().clone()).unwrap();
    let provider = Arc::new(rustls_022::crypto::ring::default_provider());
    let verifier = rustls_022::server::WebPkiClientVerifier::builder_with_provider(
        Arc::new(roots),
        provider.clone(),
    )
    .build()
    .unwrap();
    let config = rustls_022::ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_client_cert_verifier(verifier)
        .with_single_cert(
            vec![server.der().clone()],
            rustls_022::pki_types::PrivatePkcs8KeyDer::from(server_key.serialize_der()).into(),
        )
        .unwrap();
    (Arc::new(config), TlsSecrets { ca: ca.pem(), identity: json!({"certificate_chain_pem": client.pem(), "private_key_pem": client_key.serialize_pem()}).to_string() })
}

struct Secrets;
#[async_trait]
impl CredentialProvider for Secrets {
    async fn execute_with_credential(
        &self,
        reference: &CredentialRef,
        request: OutboundRequest,
    ) -> Result<OutboundResponse, DomainError> {
        assert_eq!(reference.0, "orders-test");
        assert_eq!(request.operation, "resolve_secret");
        Ok(OutboundResponse {
            status: 200,
            body: json!({"secret": "orders_reader:mysql-password"}),
        })
    }
}

fn column(name: &str, coltype: ColumnType) -> Column {
    Column {
        table: "recent_orders".into(),
        column: name.into(),
        coltype,
        colflags: ColumnFlags::empty(),
    }
}
fn columns() -> Vec<Column> {
    ["order_id", "status", "created_at"]
        .into_iter()
        .map(|name| column(name, ColumnType::MYSQL_TYPE_VAR_STRING))
        .collect()
}
struct Database;
#[async_trait]
impl<W: AsyncWrite + Send + Unpin> AsyncMysqlShim<W> for Database {
    type Error = io::Error;
    async fn authenticate(&self, plugin: &str, username: &[u8], salt: &[u8], data: &[u8]) -> bool {
        assert_eq!(plugin, "mysql_native_password");
        assert_eq!(username, b"orders_reader");
        mysql_common::scramble::scramble_native(salt, b"mysql-password")
            .is_some_and(|expected| expected.as_slice() == data)
    }
    async fn on_init<'a>(
        &'a mut self,
        database: &'a str,
        writer: InitWriter<'a, W>,
    ) -> io::Result<()> {
        assert_eq!(database, "ops");
        writer.ok().await
    }
    async fn on_prepare<'a>(
        &'a mut self,
        sql: &'a str,
        writer: StatementMetaWriter<'a, W>,
    ) -> io::Result<()> {
        assert_eq!(
            sql,
            "SELECT CAST(`order_id` AS CHAR) AS `order_id`, CAST(`status` AS CHAR) AS `status`, CAST(`created_at` AS CHAR) AS `created_at` FROM `recent_orders` WHERE `customer_id` = ? ORDER BY `created_at` DESC LIMIT ?"
        );
        writer
            .reply(
                42,
                &[
                    column("customer_id", ColumnType::MYSQL_TYPE_VAR_STRING),
                    column("limit", ColumnType::MYSQL_TYPE_LONG),
                ],
                &columns(),
            )
            .await
    }
    async fn on_execute<'a>(
        &'a mut self,
        id: u32,
        params: ParamParser<'a>,
        writer: QueryResultWriter<'a, W>,
    ) -> io::Result<()> {
        assert_eq!(id, 42);
        let mut params = params.into_iter();
        // Hostile text remains one literal parameter, never executable SQL.
        assert_eq!(
            params.next().unwrap().value.into_inner(),
            ValueInner::Bytes(b"cust_1' OR 1=1 --")
        );
        assert_eq!(u32::from(params.next().unwrap().value), 10);
        assert!(params.next().is_none());
        let columns = columns();
        let mut rows = writer.start(&columns).await?;
        rows.write_row(["ord_100", "shipped", "2026-09-01 10:20:30"])
            .await?;
        rows.finish().await
    }
    async fn on_close(&mut self, _: u32) {}
    async fn on_query<'a>(
        &'a mut self,
        sql: &'a str,
        writer: QueryResultWriter<'a, W>,
    ) -> io::Result<()> {
        if sql == "SELECT order_id, status, created_at FROM recent_orders WHERE customer_id = 7" {
            let columns = columns();
            let mut rows = writer.start(&columns).await?;
            rows.write_row(["ord_100", "shipped", "2026-09-01 10:20:30"])
                .await?;
            return rows.finish().await;
        }
        if sql == "UPDATE orders SET status='paid' WHERE id=7" {
            return writer
                .completed(OkResponse {
                    affected_rows: 1,
                    ..Default::default()
                })
                .await;
        }
        assert!(
            sql.starts_with("SET ")
                || sql == "START TRANSACTION"
                || sql == "START TRANSACTION READ ONLY"
                || sql == "COMMIT"
                || sql == "ROLLBACK",
            "unexpected non-prepared SQL: {sql}"
        );
        writer.completed(OkResponse::default()).await
    }
}
fn request(port: u16) -> PluginBrokerExecution {
    PluginBrokerExecution {
        plugin_id: "com.veilway.mysql".into(), action: "orders.recent.list".into(),
        principal: Principal { session_id: SessionId::new(), agent_id: AgentId::new(), workspace_id: WorkspaceId::new(), run_id: None, session_expires_at: time::OffsetDateTime::now_utc() + time::Duration::minutes(1) },
        request_id: "orders-read".into(), credential_ref: "orders-test".into(), operation: "mysql.read".into(), target: "orders.recent.list".into(),
        params: BTreeMap::from([("customer_id".into(), "cust_1' OR 1=1 --".into()), ("limit".into(), "10".into())]),
        allowed_network_hosts: vec![],
        connection: Some(serde_json::from_value(json!({
            "protocol": "mysql", "endpoint": {"host": "127.0.0.1", "port": port},
            "database": "ops", "tls": false,
            "queries": {"orders.recent.list": {"view": "recent_orders", "columns": ["order_id", "status", "created_at"], "filters": {"customer_id": "customer_id"}, "order_by": [{"column": "created_at", "direction": "desc"}], "max_rows": 50}}
        })).unwrap()),
    }
}

#[tokio::test]
async fn scoped_mysql_read_uses_bound_parameters_and_projects_rows() {
    exercise_prepared_read(false).await;
}

#[tokio::test]
async fn coalesced_execute_and_close_preserve_bound_parameters() {
    // A valid TCP segmentation that previously exposed the test server's
    // borrowed-packet lifetime bug, without depending on OS scheduling.
    exercise_prepared_read(true).await;
}

async fn mysql_packet(
    reader: &mut (impl tokio::io::AsyncRead + Unpin),
) -> io::Result<Option<Vec<u8>>> {
    use tokio::io::AsyncReadExt;
    let mut header = [0u8; 4];
    if reader.read(&mut header[..1]).await? == 0 {
        return Ok(None);
    }
    reader.read_exact(&mut header[1..]).await?;
    let length =
        usize::from(header[0]) | (usize::from(header[1]) << 8) | (usize::from(header[2]) << 16);
    assert!(length > 0 && length <= 16_384);
    let mut packet = header.to_vec();
    packet.resize(length + 4, 0);
    reader.read_exact(&mut packet[4..]).await?;
    Ok(Some(packet))
}

async fn exercise_prepared_read(coalesce: bool) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let task = tokio::spawn(async move {
        let (stream, _) = listener.accept().await.unwrap();
        let (mut reader, writer) = stream.into_split();
        if coalesce {
            use tokio::io::AsyncWriteExt;
            let (mut input, batched) = tokio::io::duplex(8192);
            let forward = tokio::spawn(async move {
                while let Some(mut packet) = mysql_packet(&mut reader).await.unwrap() {
                    if packet[4] == 0x17 {
                        let close = mysql_packet(&mut reader).await.unwrap().unwrap();
                        assert_eq!(close[4], 0x19, "uncached execute is followed by close");
                        packet.extend(close);
                    }
                    input.write_all(&packet).await.unwrap();
                }
            });
            let result = AsyncMysqlIntermediary::run_on(Database, batched, writer).await;
            forward.abort();
            result.unwrap();
        } else {
            AsyncMysqlIntermediary::run_on(Database, reader, writer)
                .await
                .unwrap();
        }
    });
    let response = MysqlCredentialBroker::new(Arc::new(Secrets))
        .execute(request(port))
        .await;
    if response.is_err() {
        task.abort();
    }
    let response = response.unwrap();
    assert_eq!(response.request_id, "orders-read");
    assert_eq!(
        response.body,
        json!({"rows": [{"order_id": "ord_100", "status": "shipped", "created_at": "2026-09-01 10:20:30"}]})
    );
    tokio::time::timeout(std::time::Duration::from_secs(3), task)
        .await
        .unwrap()
        .unwrap();
}

#[tokio::test]
async fn private_ca_and_client_identity_protect_mysql_reads() {
    let (config, secrets) = tls_identity();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let task = tokio::spawn(async move {
        let (stream, _) = listener.accept().await.unwrap();
        let (reader, mut writer) = stream.into_split();
        let (ssl, init) = AsyncMysqlIntermediary::init_before_ssl(
            &mut Database,
            reader,
            &mut writer,
            &Some(config.clone()),
        )
        .await
        .unwrap();
        assert!(ssl, "MySQL client must negotiate TLS");
        secure_run_with_options(
            Database,
            writer,
            IntermediaryOptions::default(),
            config,
            init,
        )
        .await
        .unwrap();
    });
    let mut request = request(port);
    let Some(veilway_plugin::PluginConnection::Mysql(connection)) = request.connection.as_mut()
    else {
        unreachable!()
    };
    connection.tls = true;
    connection.tls_ca_ref = Some("mysql-ca".into());
    connection.tls_client_identity_ref = Some("mysql-identity".into());
    let response = MysqlCredentialBroker::new(Arc::new(secrets))
        .execute(request)
        .await;
    if response.is_err() {
        task.abort();
    }
    assert_eq!(response.unwrap().body["rows"][0]["order_id"], "ord_100");
    tokio::time::timeout(std::time::Duration::from_secs(3), task)
        .await
        .unwrap()
        .unwrap();
}

#[tokio::test]
async fn invalid_tls_trust_hostname_or_client_identity_cannot_downgrade() {
    for scenario in [
        "wrong-ca",
        "wrong-host",
        "missing-client",
        "plaintext-server",
    ] {
        let (config, mut secrets) = tls_identity_for(if scenario == "wrong-host" {
            "not-database.example"
        } else {
            "127.0.0.1"
        });
        if scenario == "wrong-ca" {
            secrets.ca = tls_identity().1.ca;
        }
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let task = tokio::spawn(async move {
            let (stream, _) = listener.accept().await.unwrap();
            let (reader, mut writer) = stream.into_split();
            if scenario == "plaintext-server" {
                return AsyncMysqlIntermediary::run_on(Database, reader, writer).await;
            }
            let (ssl, init) = AsyncMysqlIntermediary::init_before_ssl(
                &mut Database,
                reader,
                &mut writer,
                &Some(config.clone()),
            )
            .await?;
            assert!(ssl);
            secure_run_with_options(
                Database,
                writer,
                IntermediaryOptions::default(),
                config,
                init,
            )
            .await
        });
        let mut request = request(port);
        let Some(veilway_plugin::PluginConnection::Mysql(connection)) = request.connection.as_mut()
        else {
            unreachable!()
        };
        connection.tls = true;
        connection.tls_ca_ref = Some("mysql-ca".into());
        connection.tls_client_identity_ref =
            (scenario != "missing-client").then(|| "mysql-identity".into());
        let error = MysqlCredentialBroker::new(Arc::new(secrets))
            .execute(request)
            .await
            .unwrap_err();
        assert!(!error.message.contains("mysql-password"));
        assert!(!error.message.contains("PRIVATE KEY"));
        assert!(
            tokio::time::timeout(std::time::Duration::from_secs(3), task)
                .await
                .unwrap()
                .unwrap()
                .is_err(),
            "server accepted {scenario}"
        );
    }
}

#[tokio::test]
async fn cancelling_mysql_handshake_closes_the_upstream() {
    use tokio::io::AsyncReadExt;
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let (accepted, entry) = tokio::sync::oneshot::channel();
    let task = tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.unwrap();
        accepted.send(()).unwrap();
        // No greeting: the driver must be cancelled while awaiting MySQL.
        stream.read(&mut [0; 1]).await.unwrap()
    });
    let invocation = tokio::spawn(async move {
        MysqlCredentialBroker::new(Arc::new(Secrets))
            .execute(request(port))
            .await
    });
    tokio::time::timeout(std::time::Duration::from_secs(3), entry)
        .await
        .unwrap()
        .unwrap();
    invocation.abort();
    assert!(invocation.await.unwrap_err().is_cancelled());
    assert_eq!(
        tokio::time::timeout(std::time::Duration::from_secs(3), task)
            .await
            .unwrap()
            .unwrap(),
        0
    );
}

struct FaultyDatabase(&'static str);
#[async_trait]
impl<W: AsyncWrite + Send + Unpin> AsyncMysqlShim<W> for FaultyDatabase {
    type Error = io::Error;
    async fn on_init<'a>(&'a mut self, name: &'a str, writer: InitWriter<'a, W>) -> io::Result<()> {
        <Database as AsyncMysqlShim<W>>::on_init(&mut Database, name, writer).await
    }
    async fn on_prepare<'a>(
        &'a mut self,
        sql: &'a str,
        writer: StatementMetaWriter<'a, W>,
    ) -> io::Result<()> {
        <Database as AsyncMysqlShim<W>>::on_prepare(&mut Database, sql, writer).await
    }
    async fn on_execute<'a>(
        &'a mut self,
        _: u32,
        _: ParamParser<'a>,
        writer: QueryResultWriter<'a, W>,
    ) -> io::Result<()> {
        if self.0 == "server-error" {
            return writer
                .error(
                    ErrorKind::ER_UNKNOWN_ERROR,
                    b"mysql-password must never leave this server error",
                )
                .await;
        }
        let columns = columns();
        let mut rows = writer.start(&columns).await?;
        let value = match self.0 {
            "secret-echo" => "mysql-password".to_string(),
            "oversized-value" => "x".repeat(16_385),
            _ => "ord_100".to_string(),
        };
        for _ in 0..if self.0 == "too-many-rows" { 11 } else { 1 } {
            rows.write_row([value.as_str(), "shipped", "2026-09-01"])
                .await?;
        }
        rows.finish().await
    }
    async fn on_close(&mut self, _: u32) {}
    async fn on_query<'a>(
        &'a mut self,
        sql: &'a str,
        writer: QueryResultWriter<'a, W>,
    ) -> io::Result<()> {
        <Database as AsyncMysqlShim<W>>::on_query(&mut Database, sql, writer).await
    }
}

#[tokio::test]
async fn unsafe_mysql_results_never_cross_the_credential_broker() {
    for mode in [
        "secret-echo",
        "oversized-value",
        "too-many-rows",
        "server-error",
    ] {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let task = tokio::spawn(async move {
            let (stream, _) = listener.accept().await.unwrap();
            let (reader, writer) = stream.into_split();
            let _ = AsyncMysqlIntermediary::run_on(FaultyDatabase(mode), reader, writer).await;
        });
        let error = MysqlCredentialBroker::new(Arc::new(Secrets))
            .execute(request(port))
            .await
            .unwrap_err();
        assert!(
            !error.message.contains("mysql-password"),
            "leaked via {mode}"
        );
        assert!(!error.message.contains("must never leave"));
        tokio::time::timeout(std::time::Duration::from_secs(3), task)
            .await
            .unwrap()
            .unwrap();
    }
}

#[tokio::test]
async fn direct_sql_reads_project_rows_without_a_gateway_transaction() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let task = tokio::spawn(async move {
        let (stream, _) = listener.accept().await.unwrap();
        let (reader, writer) = stream.into_split();
        AsyncMysqlIntermediary::run_on(Database, reader, writer)
            .await
            .unwrap();
    });
    let target = MysqlTarget {
        id: ConnectorId::new(),
        workspace_id: WorkspaceId::new(),
        name: "ops-db".into(),
        connection: MysqlConnection {
            endpoint: NetworkEndpoint {
                host: "127.0.0.1".into(),
                port,
            },
            database: "ops".into(),
            queries: BTreeMap::new(),
            tls: false,
            tls_ca_ref: None,
            tls_client_identity_ref: None,
            route: ConnectionRoute::default(),
        },
        credential_ref: "orders-test".into(),
        created_at: time::OffsetDateTime::now_utc(),
    };
    target.validate().unwrap();
    let principal = Principal {
        session_id: SessionId::new(),
        agent_id: AgentId::new(),
        workspace_id: WorkspaceId::new(),
        run_id: None,
        session_expires_at: time::OffsetDateTime::now_utc() + time::Duration::minutes(1),
    };
    let value = veilway_mysql::execute_sql(
        &principal,
        &target,
        "SELECT order_id, status, created_at FROM recent_orders WHERE customer_id = 7",
        Arc::new(Secrets),
    )
    .await
    .unwrap();
    assert_eq!(value["row_count"], 1);
    assert_eq!(value["rows"][0]["order_id"], "ord_100");
    assert_eq!(value["affected_rows"], 0);
    tokio::time::timeout(std::time::Duration::from_secs(3), task)
        .await
        .unwrap()
        .unwrap();
}

#[tokio::test]
async fn direct_sql_writes_report_affected_rows() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let task = tokio::spawn(async move {
        let (stream, _) = listener.accept().await.unwrap();
        let (reader, writer) = stream.into_split();
        AsyncMysqlIntermediary::run_on(Database, reader, writer)
            .await
            .unwrap();
    });
    let target = MysqlTarget {
        id: ConnectorId::new(),
        workspace_id: WorkspaceId::new(),
        name: "ops-db".into(),
        connection: MysqlConnection {
            endpoint: NetworkEndpoint {
                host: "127.0.0.1".into(),
                port,
            },
            database: "ops".into(),
            queries: BTreeMap::new(),
            tls: false,
            tls_ca_ref: None,
            tls_client_identity_ref: None,
            route: ConnectionRoute::default(),
        },
        credential_ref: "orders-test".into(),
        created_at: time::OffsetDateTime::now_utc(),
    };
    target.validate().unwrap();
    let principal = Principal {
        session_id: SessionId::new(),
        agent_id: AgentId::new(),
        workspace_id: WorkspaceId::new(),
        run_id: None,
        session_expires_at: time::OffsetDateTime::now_utc() + time::Duration::minutes(1),
    };
    let value = veilway_mysql::execute_sql(
        &principal,
        &target,
        "UPDATE orders SET status='paid' WHERE id=7",
        Arc::new(Secrets),
    )
    .await
    .unwrap();
    assert_eq!(value["affected_rows"], 1);
    assert_eq!(value["row_count"], 0);
    tokio::time::timeout(std::time::Duration::from_secs(3), task)
        .await
        .unwrap()
        .unwrap();
}
