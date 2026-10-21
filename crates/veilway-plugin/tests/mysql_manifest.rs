#[test]
fn mysql_plugin_declares_scoped_reads_without_http_egress() {
    let manifest: veilway_plugin::PluginManifest =
        serde_json::from_str(include_str!("../../../plugins/mysql/manifest.json")).unwrap();
    veilway_plugin::validate_manifest(&manifest).unwrap();
}

#[test]
fn mysql_binding_defaults_to_tls_and_never_enters_plugin_rpc() {
    let connection: veilway_plugin::PluginConnection = serde_json::from_value(serde_json::json!({
        "protocol": "mysql", "endpoint": {"host": "orders.internal", "port": 3306},
        "database": "orders_ops",
        "queries": {"orders.recent.list": {
            "view": "recent_orders", "columns": ["order_id", "status", "created_at"],
            "filters": {"customer_id": "customer_id"},
            "order_by": [{"column": "created_at", "direction": "desc"}], "max_rows": 50
        }}
    }))
    .unwrap();
    assert_eq!(serde_json::to_value(&connection).unwrap()["tls"], true);
    let context = veilway_plugin::PluginInvocationContext {
        principal: veilway_domain::Principal {
            session_id: veilway_domain::SessionId::new(),
            agent_id: veilway_domain::AgentId::new(),
            workspace_id: veilway_domain::WorkspaceId::new(),
            run_id: None,
            session_expires_at: time::OffsetDateTime::now_utc() + time::Duration::minutes(10),
        },
        action: "orders.recent.list".into(),
        credential_refs: Default::default(),
        connections: std::collections::BTreeMap::from([("orders".into(), connection)]),
    };
    let encoded = serde_json::to_value(context).unwrap();
    assert!(encoded.get("connections").is_none());
    for private in ["orders.internal", "orders_ops", "recent_orders"] {
        assert!(!encoded.to_string().contains(private));
    }
}
