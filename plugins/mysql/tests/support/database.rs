use async_trait::async_trait;
use opensrv_mysql::*;
use serde_json::json;
use std::{io, sync::Arc};
use tokio::io::AsyncWrite;
pub struct TlsSecrets {
    pub ca: String,
    pub identity: String,
    pub server_certificate: String,
    pub server_key: String,
}
pub fn tls_identity() -> (Arc<rustls_022::ServerConfig>, TlsSecrets) {
    use rcgen::{
        BasicConstraints, CertificateParams, ExtendedKeyUsagePurpose, IsCa, KeyPair,
        KeyUsagePurpose,
    };
    let key = KeyPair::generate().unwrap();
    let mut params = CertificateParams::default();
    params
        .distinguished_name
        .push(rcgen::DnType::CommonName, "Veilway MySQL test CA");
    params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
    let ca = params.self_signed(&key).unwrap();
    let server_key = KeyPair::generate().unwrap();
    let mut params = CertificateParams::new(vec!["127.0.0.1".into()]).unwrap();
    params
        .distinguished_name
        .push(rcgen::DnType::CommonName, "Veilway MySQL test server");
    params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
    let server = params.signed_by(&server_key, &ca, &key).unwrap();
    let client_key = KeyPair::generate().unwrap();
    let mut params = CertificateParams::new(vec!["veilway".into()]).unwrap();
    params
        .distinguished_name
        .push(rcgen::DnType::CommonName, "Veilway MySQL test reader");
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
    (Arc::new(config), TlsSecrets { ca: ca.pem(), identity: json!({"certificate_chain_pem": client.pem(), "private_key_pem": client_key.serialize_pem()}).to_string(), server_certificate: server.pem(), server_key: server_key.serialize_pem() })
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
#[derive(Default)]
pub struct Database {
    database: String,
}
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
        assert!(matches!(database, "ops" | "other"));
        self.database = database.into();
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
            ValueInner::Bytes(b"cust_1")
        );
        assert_eq!(u32::from(params.next().unwrap().value), 10);
        assert!(params.next().is_none());
        let columns = columns();
        let mut rows = writer.start(&columns).await?;
        rows.write_row([
            if self.database == "ops" {
                "ord_100"
            } else {
                "ord_other"
            },
            "shipped",
            "2026-09-01 10:20:30",
        ])
        .await?;
        rows.finish().await
    }
    async fn on_close(&mut self, _: u32) {}
    async fn on_query<'a>(
        &'a mut self,
        sql: &'a str,
        writer: QueryResultWriter<'a, W>,
    ) -> io::Result<()> {
        assert!(
            sql.starts_with("SET ") || sql == "START TRANSACTION READ ONLY" || sql == "ROLLBACK",
            "unexpected non-prepared SQL: {sql}"
        );
        writer.completed(OkResponse::default()).await
    }
}
