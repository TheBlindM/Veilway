use async_trait::async_trait;
use serde_json::{Value, json};
use std::{collections::BTreeMap, sync::Arc};
use time::OffsetDateTime;
use veilway_domain::{AgentId, Principal, SessionId, WorkspaceId};
use veilway_plugin::{
    PluginBrokerExecution, PluginBrokerResponse, PluginCredentialBroker, PluginHost,
    PluginInvocationContext, PluginManifest, PluginPackageProvenance, ProcessPluginHost,
    ProcessPluginSpec, sha256_digest,
};

struct Broker;

#[async_trait]
impl PluginCredentialBroker for Broker {
    async fn execute(
        &self,
        request: PluginBrokerExecution,
    ) -> Result<PluginBrokerResponse, veilway_domain::DomainError> {
        assert_eq!(request.operation, "mysql.read");
        assert_eq!(request.target, "orders.recent.list");
        assert_eq!(request.credential_ref, "opaque-orders-ref");
        assert_eq!(
            request.params,
            BTreeMap::from([
                ("customer_id".into(), "cust_1".into()),
                ("limit".into(), "10".into())
            ])
        );
        assert!(matches!(
            request.connection,
            Some(veilway_plugin::PluginConnection::Mysql(_))
        ));
        Ok(PluginBrokerResponse {
            request_id: request.request_id,
            status: 200,
            body: json!({
                "rows": [{"order_id": "ord_100", "status": "shipped", "created_at": "2026-09-01T10:20:30Z", "internal_note": "not-for-agent"}]
            }),
        })
    }
}

fn connection() -> Value {
    json!({
        "protocol": "mysql", "endpoint": {"host": "orders.internal", "port": 3306}, "database": "ops",
        "queries": {"orders.recent.list": {
            "view": "recent_orders", "columns": ["order_id", "status", "created_at"],
            "filters": {"customer_id": "customer_id"},
            "order_by": [{"column": "created_at", "direction": "desc"}], "max_rows": 50
        }}
    })
}

fn context() -> PluginInvocationContext {
    PluginInvocationContext {
        principal: Principal {
            session_id: SessionId::new(),
            agent_id: AgentId::new(),
            workspace_id: WorkspaceId::new(),
            run_id: None,
            session_expires_at: OffsetDateTime::now_utc() + time::Duration::minutes(1),
        },
        action: "orders.recent.list".into(),
        credential_refs: BTreeMap::from([("orders".into(), "opaque-orders-ref".into())]),
        connections: BTreeMap::from([(
            "orders".into(),
            serde_json::from_value(connection()).unwrap(),
        )]),
    }
}

fn provenance(manifest: &PluginManifest) -> PluginPackageProvenance {
    let runtime = std::fs::read(env!("CARGO_BIN_EXE_veilway-plugin-mysql")).unwrap();
    PluginPackageProvenance {
        artifact_ref: format!(
            "oci://registry.example.test/veilway/mysql@sha256:{}",
            "1".repeat(64)
        ),
        artifact_digest: format!("sha256:{}", "1".repeat(64)),
        manifest_digest: sha256_digest(&serde_json::to_vec(manifest).unwrap()),
        runtime_digest: sha256_digest(&runtime),
        sbom_digest: format!("sha256:{}", "2".repeat(64)),
        signer_key_id: "test-key".into(),
        verified_at: OffsetDateTime::now_utc(),
    }
}

#[tokio::test]
async fn mysql_plugin_reads_recent_orders_without_exposing_connection_or_extra_columns() {
    let manifest: PluginManifest = serde_json::from_str(include_str!("../manifest.json")).unwrap();
    let host = ProcessPluginHost::new().with_broker(Arc::new(Broker));
    host.register(
        &manifest.id,
        ProcessPluginSpec::new(env!("CARGO_BIN_EXE_veilway-plugin-mysql")),
    )
    .await
    .unwrap();
    let handle = host.start(&manifest, &provenance(&manifest)).await.unwrap();
    let output = host
        .invoke(
            &handle,
            "recent.list",
            json!({"customer_id": "cust_1"}),
            context(),
        )
        .await
        .unwrap();
    assert_eq!(
        output.body,
        json!({"orders": [{"order_id": "ord_100", "status": "shipped", "created_at": "2026-09-01T10:20:30Z"}]})
    );
    host.stop(&handle).await.unwrap();
}

#[tokio::test]
async fn invalid_mysql_read_plans_never_reach_the_broker() {
    let manifest: PluginManifest = serde_json::from_str(include_str!("../manifest.json")).unwrap();
    let host = ProcessPluginHost::new().with_broker(Arc::new(Broker));
    host.register(
        &manifest.id,
        ProcessPluginSpec::new(env!("CARGO_BIN_EXE_veilway-plugin-mysql")),
    )
    .await
    .unwrap();
    for (pointer, value) in [
        ("/database", json!("ops`; DROP DATABASE ops; --")),
        ("/queries/orders.recent.list/view", json!("other.orders")),
        (
            "/queries/orders.recent.list/columns",
            json!(["order_id", "(SELECT secret FROM vault)"]),
        ),
        ("/queries/orders.recent.list/columns", json!([])),
        (
            "/queries/orders.recent.list/columns",
            json!(["order_id", "order_id"]),
        ),
        (
            "/queries/orders.recent.list/order_by/0/column",
            json!("created_at DESC; SELECT 1"),
        ),
        ("/queries/orders.recent.list/max_rows", json!(101)),
        (
            "/queries/orders.recent.list/filters/customer_id",
            json!("customer_id OR 1=1"),
        ),
    ] {
        let mut invalid = connection();
        *invalid.pointer_mut(pointer).unwrap() = value;
        let mut context = context();
        context
            .connections
            .insert("orders".into(), serde_json::from_value(invalid).unwrap());
        let handle = host.start(&manifest, &provenance(&manifest)).await.unwrap();
        let output = host
            .invoke(
                &handle,
                "recent.list",
                json!({"customer_id": "cust_1"}),
                context,
            )
            .await;
        host.stop(&handle).await.unwrap();
        assert!(output.is_err(), "accepted invalid read plan at {pointer}");
    }
}
