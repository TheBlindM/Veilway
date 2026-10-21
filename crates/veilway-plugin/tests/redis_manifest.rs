#[test]
fn redis_plugin_uses_bound_connections_instead_of_http_egress_permissions() {
    let manifest: veilway_plugin::PluginManifest =
        serde_json::from_str(include_str!("../../../plugins/redis/manifest.json")).unwrap();
    veilway_plugin::validate_manifest(&manifest).unwrap();
}

#[test]
fn redis_connection_is_tls_by_default_and_cannot_escape_its_namespace() {
    let connection: veilway_plugin::RedisConnection = serde_json::from_value(serde_json::json!({
        "endpoint": {"host": "cache.internal", "port": 6379}, "key_prefix": "project-a:"
    }))
    .unwrap();
    assert!(connection.tls);
    connection.validate().unwrap();
    assert_eq!(connection.key("build-1").unwrap(), "project-a:build-1");
    for invalid in ["other:build", "../build", "*", ""] {
        assert!(connection.key(invalid).is_err());
    }
    for prefix in ["", "*", "project-*:", "project-a"] {
        let mut invalid = connection.clone();
        invalid.key_prefix = prefix.into();
        assert!(invalid.validate().is_err());
    }
    assert!(connection.tls_ca_ref.is_none());
    for reference in ["", "white space", "newline\n"] {
        let mut invalid = connection.clone();
        invalid.tls_ca_ref = Some(reference.into());
        assert!(invalid.validate().is_err());
        invalid.tls_ca_ref = None;
        invalid.tls_client_identity_ref = Some(reference.into());
        assert!(invalid.validate().is_err());
    }
    let mut invalid = connection;
    invalid.tls = false;
    invalid.tls_ca_ref = Some("private-ca".into());
    assert!(
        invalid.validate().is_err(),
        "TLS references must never be silently ignored"
    );
}

#[test]
fn connection_configuration_never_enters_plugin_rpc_context() {
    let context: veilway_plugin::PluginInvocationContext = serde_json::from_value(serde_json::json!({
        "principal": {
            "workspace_id": veilway_domain::WorkspaceId::new(), "agent_id": veilway_domain::AgentId::new(),
            "session_id": veilway_domain::SessionId::new(), "run_id": null,
            "session_expires_at": time::OffsetDateTime::now_utc()
        },
        "action": "project.cache.get", "credential_refs": {},
        "connections": {"cache": {"protocol": "redis", "endpoint": {"host": "untrusted-input", "port": 6379}, "key_prefix": "untrusted:"}}
    })).unwrap();
    assert!(
        context.connections.is_empty(),
        "runtime-supplied configuration must be ignored"
    );
    let mut trusted = context;
    trusted.connections.insert("cache".into(), serde_json::from_value(serde_json::json!({
        "protocol": "redis", "endpoint": {"host": "private.internal", "port": 6379}, "key_prefix": "project-a:",
        "tls_ca_ref": "private-ca", "tls_client_identity_ref": "private-identity"
    })).unwrap());
    let wire = serde_json::to_value(&trusted).unwrap();
    assert!(wire.get("connections").is_none());
    assert!(!wire.to_string().contains("private.internal"));
    assert!(!wire.to_string().contains("private-ca"));
    assert!(!wire.to_string().contains("private-identity"));
}
