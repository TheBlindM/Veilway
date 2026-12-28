//! Protocol contracts from saved application JSON through policy selection.
use serde_json::{Value, json};
use time::OffsetDateTime;
use veilway_domain::{
    AccessPolicy, Application, ApplicationSummary, ApplicationType, ErrorCode,
    application::CONNECTION_TYPES, validate_config_schema, validate_instance,
};

fn fixture(protocol: &str) -> Application {
    let limits = json!({"rows":1000,"response_bytes":8388608,"timeout_ms":10000});
    let mut config = json!({});
    config["access_policy"] = match protocol {
        "mysql-tunnel" | "postgres-tunnel" => {
            config["database"] = json!("orders");
            let kind = if protocol == "mysql-tunnel" {
                "mysql_query_only"
            } else {
                "postgres_query_only"
            };
            json!({"kind":kind,"database":"orders","tables":[{"name":"products","columns":["id"]}],
                "allow_catalog":false,"limits":limits})
        }
        "redis-tunnel" => json!({"kind":"redis_query_only","database":2,"key_prefixes":["app:"],
            "commands":["GET","MGET"],"limits":limits}),
        "http-tunnel" => json!({"kind":"http_routes","routes":[
            {"method":"GET","path":"/api/orders","query":["id"],"body_fields":[]},
            {"method":"POST","path":"/api/orders","query":[],"body_fields":["name"]}
        ]}),
        "ssh-tunnel" => {
            config["user"] = json!("alice");
            json!({"kind":"ssh_restricted","exec":"fixed","commands":["id","uname -a"],
                "allow_shell":false,"allow_pty":false})
        }
        _ => unreachable!(),
    };
    Application {
        id: Default::default(),
        workspace_id: Default::default(),
        name: "Policy fixture".into(),
        type_id: protocol.into(),
        config_schema_version: 1,
        config,
        credential_bindings: Default::default(),
        network_bindings: Default::default(),
        operations: vec![],
        policy: Default::default(),
        config_version: 19,
        connection_state: Default::default(),
        legacy_kind: None,
        owner_user_id: None,
        created_by: None,
        created_at: OffsetDateTime::UNIX_EPOCH,
        updated_at: OffsetDateTime::UNIX_EPOCH,
    }
}

fn rejects(app: &Application) {
    let failure = app
        .access_policy()
        .expect_err("invalid policy must fail closed");
    assert_eq!(failure.code, ErrorCode::ValidationFailed, "{}", app.config);
}

fn reject_values(app: &Application, pointer: &str, values: impl IntoIterator<Item = Value>) {
    for value in values {
        let mut changed = app.clone();
        *changed.config["access_policy"]
            .pointer_mut(pointer)
            .unwrap() = value;
        rejects(&changed);
    }
}

#[test]
fn schema_and_policy_match_the_protocol_and_revision() {
    for protocol in CONNECTION_TYPES {
        let app = fixture(protocol);
        let schema = AccessPolicy::schema(protocol);
        validate_config_schema(&schema).unwrap();
        validate_instance(&schema, &app.config["access_policy"], "$").unwrap();
        let policy = app.access_policy().unwrap().unwrap();
        let info = ApplicationSummary::from_application(&app);
        assert_eq!(info.access_policy_kind.as_deref(), Some(policy.kind()));
        let hints = info.access_summary.as_ref().unwrap();
        assert_eq!(hints["policy_revision"], app.config_version);
        assert_eq!(hints["enforced_by"], "gateway");
        assert_eq!(hints["kind"], policy.kind());
        assert!(
            serde_json::to_value(&info)
                .unwrap()
                .get("access_summary")
                .is_none()
        );

        for other in CONNECTION_TYPES {
            if other != protocol {
                let mut swapped = app.clone();
                swapped.config["access_policy"] = fixture(other).config["access_policy"].take();
                rejects(&swapped);
            }
        }
    }
}

#[test]
fn only_absence_or_explicit_transparent_selects_the_legacy_path() {
    for protocol in CONNECTION_TYPES {
        let mut app = fixture(protocol);
        app.config.as_object_mut().unwrap().remove("access_policy");
        assert!(app.access_policy().unwrap().is_none());
        app.config["access_policy"] = json!({"kind":"transparent"});
        assert!(app.access_policy().unwrap().is_none());
        assert_eq!(
            ApplicationSummary::from_application(&app)
                .access_policy_kind
                .as_deref(),
            Some("transparent")
        );
        let policy = fixture(protocol).config["access_policy"].take();
        let mut extra = policy.clone();
        extra["unknown"] = json!(true);
        for invalid in [
            Value::Null,
            json!(false),
            json!({}),
            json!("transparent"),
            json!({"kind":"transparent","commands":[]}),
            json!({"kind":"unknown"}),
            json!({"kind":policy["kind"]}),
            extra,
        ] {
            app.config["access_policy"] = invalid;
            rejects(&app);
            let summary = ApplicationSummary::from_application(&app);
            assert_eq!(summary.access_policy_kind.as_deref(), Some("invalid"));
            assert!(summary.access_summary.is_none());
        }
    }
}

#[test]
fn database_policies_require_tls_and_bounded_query_limits() {
    for protocol in ["mysql-tunnel", "postgres-tunnel", "redis-tunnel"] {
        let mut app = fixture(protocol);
        for tls in [json!(false), json!(null), json!("true")] {
            app.config["tls"] = tls;
            rejects(&app);
        }
        app.config["tls"] = json!(true);
        for (key, min, max) in [
            ("rows", 1, 1000),
            ("timeout_ms", 1000, 10000),
            ("response_bytes", 1024, 8388608),
        ] {
            reject_values(
                &app,
                &format!("/limits/{key}"),
                [json!(min - 1), json!(max + 1)],
            );
            app.config["access_policy"]["limits"][key] = json!(min);
        }
        assert!(app.access_policy().unwrap().is_some());
        app.config["access_policy"]["limits"]["unexpected"] = json!(123);
        rejects(&app);
    }
}

#[test]
fn empty_sql_scope_is_a_disabled_draft_only() {
    for protocol in ["mysql-tunnel", "postgres-tunnel"] {
        let mut app = fixture(protocol);
        reject_values(&app, "/database", [json!("other")]);
        reject_values(&app, "/tables/0/columns", [json!([]), json!(["id", "ID"])]);
        app.config["access_policy"]["tables"] = json!([]);
        assert!(app.access_policy().unwrap().unwrap().empty());
        let declaration: ApplicationType = serde_json::from_value(json!({
            "id":protocol, "display_name":"SQL fixture", "config_schema_version":1,
            "config_schema":{"type":"object","properties":{
                "database":{"type":"string"},"access_policy":AccessPolicy::schema(protocol)
            }}
        }))
        .unwrap();
        let check = |app: &Application, credentials: bool| {
            app.validate_against_type(&declaration, &Default::default(), credentials)
        };
        check(&app, false).unwrap();
        assert!(check(&app, true).is_err());
        app.policy.enabled = true;
        assert!(check(&app, false).is_err());
    }
}

#[test]
fn redis_requires_literal_non_empty_prefixes_and_read_commands() {
    let mut app = fixture("redis-tunnel");
    reject_values(&app, "/database", [json!(-1), json!(65536), json!("0")]);
    reject_values(
        &app,
        "/commands",
        [
            json!([]),
            json!(["GET", "GET"]),
            json!(["get"]),
            json!(["SET"]),
            json!(["GET", "EVAL"]),
            json!(["CONFIG"]),
            json!(["KEYS"]),
            json!(["SELECT"]),
        ],
    );
    reject_values(
        &app,
        "/key_prefixes",
        [
            json!([]),
            json!([""]),
            json!(["app:", "app:"]),
            json!(["app: "]),
            json!(["\0"]),
            json!(["app:\nx"]),
            json!(["app:*"]),
            json!(["app:?"]),
            json!(["app:[ab]"]),
            json!(["app:\\"]),
            json!(["猫".repeat(43)]),
            json!((0..65).map(|i| format!("key{i}")).collect::<Vec<_>>()),
        ],
    );
    app.config["access_policy"]["database"] = json!(65535);
    app.config["access_policy"]["key_prefixes"] = json!(["a".repeat(128), "APP:", "app:"]);
    assert!(matches!(
        app.access_policy().unwrap(),
        Some(AccessPolicy::Redis(_))
    ));
}

#[test]
fn http_requires_one_unambiguous_rule_per_method_and_exact_path() {
    let mut app = fixture("http-tunnel");
    reject_values(&app, "/routes", [json!([])]);
    reject_values(
        &app,
        "/routes/0/path",
        [
            "orders",
            "//orders",
            "/../orders",
            "/api/./orders",
            "/api//orders",
            "/api\\orders",
            "/api/%6Frders",
            "/orders?x",
            "/orders#x",
            "/orders/*",
        ]
        .map(Value::from),
    );
    reject_values(
        &app,
        "/routes/0/method",
        ["get", "TRACE", "CONNECT", "OPTIONS", "*"].map(Value::from),
    );
    for method in ["GET", "HEAD", "DELETE"] {
        let mut changed = app.clone();
        changed.config["access_policy"]["routes"][0]["method"] = json!(method);
        changed.config["access_policy"]["routes"][0]["body_fields"] = json!(["name"]);
        rejects(&changed);
    }
    let mut other = app.config["access_policy"]["routes"][0].clone();
    other["query"] = json!(["second"]);
    app.config["access_policy"]["routes"]
        .as_array_mut()
        .unwrap()
        .push(other);
    rejects(&app);
}

#[test]
fn http_rejects_override_keys_nested_names_and_duplicate_fields() {
    let app = fixture("http-tunnel");
    for pointer in ["/routes/0/query", "/routes/1/body_fields"] {
        reject_values(
            &app,
            pointer,
            [
                "",
                "name.first",
                "name[]",
                "_MeTHoD",
                "X-HTTP-Method-Override",
                "x-method-override",
                "__proto__",
                "Prototype",
                "CONSTRUCTOR",
                "%61",
                "a b",
            ]
            .map(|name| json!([name])),
        );
        reject_values(
            &app,
            pointer,
            [
                json!(["id", "id"]),
                json!(["x".repeat(65)]),
                json!((0..33).map(|i| format!("x{i}")).collect::<Vec<_>>()),
            ],
        );
    }
    reject_values(
        &app,
        "/routes/0",
        [
            json!({"method":"GET","path":"/api/orders","query":[],"body_fields":[],"allow_headers":true}),
        ],
    );
}

#[test]
fn fixed_ssh_blocks_shell_grammar_and_additional_channels() {
    let mut app = fixture("ssh-tunnel");
    reject_values(
        &app,
        "/commands",
        [
            json!([]),
            json!(["id", "id"]),
            json!(["x".repeat(257)]),
            json!((0..65).map(|i| format!("command{i}")).collect::<Vec<_>>()),
        ],
    );
    reject_values(
        &app,
        "/commands",
        [
            "",
            " id",
            "id ",
            "uname  -a",
            "id\n",
            "id\t-u",
            "id; date",
            "id | cat",
            "echo $PWD",
            "echo $(id)",
            "echo *",
            "echo 'x'",
            "id > file",
            "id && id",
            "id\0",
        ]
        .map(|command| json!([command])),
    );
    for (field, value) in [
        ("/allow_shell", json!(true)),
        ("/allow_pty", json!(true)),
        ("/exec", json!("any")),
        ("/exec", json!("disabled")),
    ] {
        reject_values(&app, field, [value]);
    }
    for extra in [
        "allow_tcp_forwarding",
        "allow_remote_tcp_forwarding",
        "allow_streamlocal_forwarding",
        "allow_agent_forwarding",
        "allow_x11_forwarding",
        "allow_sftp",
    ] {
        app.config[extra] = json!(true);
        rejects(&app);
        app.config[extra] = json!(false);
    }
    app.config["access_policy"]["commands"] = json!(["/usr/bin/uname -a"]);
    assert!(app.access_policy().unwrap().is_some());
}

#[test]
fn jumpserver_accepts_only_fixed_exec_for_direct_or_inventory() {
    let mut app = fixture("ssh-tunnel");
    app.config["profile"] = json!("jumpserver");
    for target in [
        json!({"mode":"inventory"}),
        json!({"mode":"direct","account":"deploy",
        "asset_id":"4405ae64-2a21-43d6-89df-a13f35182bb9"}),
    ] {
        app.config["jumpserver"] = target;
        assert!(app.ssh_profile().unwrap().unwrap().is_interactive());
        assert!(app.access_policy().unwrap().is_some());
        for mode in ["any", "disabled"] {
            let mut changed = app.clone();
            changed.config["access_policy"]["commands"] = json!([]);
            changed.config["access_policy"]["exec"] = json!(mode);
            rejects(&changed);
        }
    }
    app.config["jumpserver"] = json!({"mode":"menu"});
    rejects(&app);
}

#[test]
fn standard_ssh_can_authorize_a_shell_without_exec() {
    let mut app = fixture("ssh-tunnel");
    let mut rule = app.config["access_policy"].take();
    rule["commands"] = json!([]);
    rule["exec"] = json!("disabled");
    rule["allow_pty"] = json!(true);
    app.config["access_policy"] = rule;
    rejects(&app);
    app.config["access_policy"]["allow_shell"] = json!(true);
    assert!(app.access_policy().unwrap().is_some());
    app.config["access_policy"]["exec"] = json!("any");
    assert!(app.access_policy().unwrap().is_some());
}
