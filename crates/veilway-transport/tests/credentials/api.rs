use super::*;

#[tokio::test]
async fn jumpserver_access_key_rotation_is_write_only_and_cannot_bind_to_tunnels() {
    use veilway_domain::{CredentialData, CredentialKind, ErrorCode};
    const ID: &str = "41d1938c-52fc-4eb6-a940-1fb71103545a";
    const SECOND: &str = "60f64d26-cc98-42d9-823b-7871f450065c";
    const SECRET: &str = "jms-key-canary";
    const ROTATED: &str = "jms-rotated-canary";
    let redacted = |text: &str| {
        for private in [ID, SECOND, SECRET, ROTATED] {
            assert!(!text.contains(private));
        }
    };
    let (app, store) = app_with_auth(None, agent_identity::local_admin_auth()).await;
    let user = agent_identity::seed_local_admin(&store).await;
    let slug = format!("ws-{}", user.id);
    let ws = store.get_workspace_by_slug(&slug).await.unwrap();
    let path = format!("/api/v1/workspaces/{slug}/credentials");
    let admin = Some(ADMIN_SESSION);
    let create = async |data: Value| {
        post(
            &app,
            &path,
            admin,
            json!({"name":"JMS API","kind":"access_key","data":data}),
        )
        .await
    };
    for data in [
        json!({"id":ID}),
        json!({"id":ID,"secret":SECRET,"username":"alice"}),
        json!({"id":SECRET,"secret":ROTATED}),
        json!({"type":"token","secret":SECRET}),
    ] {
        let (status, body) = create(data).await;
        assert_eq!(status, 400);
        redacted(&body.to_string());
    }
    let material = json!({"type":"access_key","id":ID,"secret":SECRET});
    let (status, created) = create(material.clone()).await;
    assert_eq!(status, 201);
    assert_eq!(created["kind"], "access_key");
    assert_eq!(created["material_owner_id"], user.id.to_string());
    let id = created["id"].as_str().unwrap();
    let single = format!("{path}/{id}");
    redacted(&created.to_string());
    redacted(&get(&app, &single, admin).await.1.to_string());
    redacted(&get(&app, &path, admin).await.1.to_string());
    assert_eq!(
        store.credential_binding_kind(ws.id, id).await.unwrap(),
        Some(CredentialKind::AccessKey)
    );
    for binding in [
        json!({"credential_bindings":{"primary":format!("cred_{id}")}}),
        json!({"inline_credentials":{"primary":material}}),
    ] {
        let mut body = json!({"name":"invalid tunnel","type_id":"ssh-tunnel","save_as_draft":true,
            "config":{"access_policy":{"kind":"transparent"},
                "host":"host.example.test","user":"user","authentication":"password","port":22}});
        body.as_object_mut()
            .unwrap()
            .extend(binding.as_object().unwrap().clone());
        let (status, response) = post(
            &app,
            &format!("/api/v1/workspaces/{slug}/applications"),
            admin,
            body,
        )
        .await;
        assert_eq!(status, 400, "{response}");
        redacted(&response.to_string());
    }
    let (status, error) = put(
        &app,
        &single,
        admin,
        json!({"data":{"type":"token","secret":SECRET}}),
    )
    .await;
    assert_eq!(status, 400);
    redacted(&error.to_string());
    let (status, changed) = put(
        &app,
        &single,
        admin,
        json!({"data":{"id":SECOND,"secret":ROTATED}}),
    )
    .await;
    assert_eq!(status, 200);
    redacted(&changed.to_string());
    let resolve = async || store.resolve_credential_by_id(ws.id, id).await;
    let (status, disabled) = post(&app, &format!("{single}/disable"), admin, json!({})).await;
    assert_eq!(status, 200);
    redacted(&disabled.to_string());
    assert_eq!(
        resolve().await.unwrap_err().code,
        ErrorCode::CredentialDisabled
    );
    assert_eq!(
        post(&app, &format!("{single}/enable"), admin, json!({}))
            .await
            .0,
        200
    );
    assert_eq!(
        resolve().await.unwrap(),
        Some(CredentialData::AccessKey {
            id: SECOND.into(),
            secret: ROTATED.into()
        })
    );
    assert_eq!(delete(&app, &single, admin).await.0, 204);
    assert!(resolve().await.unwrap().is_none());
    redacted(&format!(
        "{:?}",
        store.list_admin_auth_events(None, None, 128).await.unwrap()
    ));
}

#[tokio::test]
async fn credential_full_crud_lifecycle_and_masking() {
    let (app, store) = app().await;
    let admin = Some(ADMIN_SESSION);

    // 1. Create workspace
    let (status, _) = post(
        &app,
        "/api/v1/workspaces",
        admin,
        json!({"slug": "cred-test", "display_name": "Credential Testing"}),
    )
    .await;
    assert_eq!(status, 201);

    // 2. Create Password Credential
    let (status, created) = post(
        &app,
        "/api/v1/workspaces/cred-test/credentials",
        admin,
        json!({
            "name": "db-pass",
            "kind": "password",
            "description": "Main DB password",
            "data": {
                "username": "postgres",
                "password": "supersecretpassword123"
            }
        }),
    )
    .await;
    assert_eq!(status, 201, "failed to create credential: {created}");

    let cred_id = created["id"]
        .as_str()
        .expect("id must be string")
        .to_string();
    assert!(
        uuid::Uuid::parse_str(&cred_id).is_ok(),
        "id must be valid UUID string"
    );
    assert_eq!(created["name"], "db-pass");
    assert_eq!(created["kind"], "password");
    assert_eq!(created["description"], "Main DB password");
    assert_eq!(created["referenced_count"], 0);
    let created_by = created["created_by"]
        .as_str()
        .expect("created_by must be string");
    assert!(
        created_by
            .strip_prefix("user:")
            .is_some_and(|id| id.parse::<veilway_domain::UserId>().is_ok()),
        "credential created_by must identify the local user: {created_by}"
    );
    assert!(
        created.get("password").is_none(),
        "secret material must never leak in summary"
    );
    assert!(
        created.get("data").is_none(),
        "raw data must never leak in summary"
    );

    // 3. List credentials
    let (status, list) = get(&app, "/api/v1/workspaces/cred-test/credentials", admin).await;
    assert_eq!(status, 200);
    let items = list.as_array().expect("list must be array");
    assert_eq!(items.len(), 1);
    assert_eq!(items[0]["id"], cred_id);
    assert_eq!(items[0]["name"], "db-pass");
    assert!(items[0].get("password").is_none());

    // 4. Get single credential summary
    let (status, single) = get(
        &app,
        &format!("/api/v1/workspaces/cred-test/credentials/{cred_id}"),
        admin,
    )
    .await;
    assert_eq!(status, 200);
    assert_eq!(single["id"], cred_id);
    assert_eq!(single["name"], "db-pass");
    assert!(single.get("password").is_none());

    // 5. Update credential (rotate secret and update description)
    let (status, updated) = put(
        &app,
        &format!("/api/v1/workspaces/cred-test/credentials/{cred_id}"),
        admin,
        json!({
            "name": "db-master-pass",
            "description": "Rotated DB master password",
            "data": {
                "username": "postgres",
                "password": "newsupersecret456"
            }
        }),
    )
    .await;
    assert_eq!(status, 200, "failed to update credential: {updated}");
    assert_eq!(updated["name"], "db-master-pass");
    assert_eq!(updated["description"], "Rotated DB master password");
    assert!(updated.get("password").is_none());

    // 6. The reveal route is unmounted; secret material is never disclosed.
    let (status, refused) = post(
        &app,
        &format!("/api/v1/workspaces/cred-test/credentials/{cred_id}/reveal"),
        admin,
        json!({}),
    )
    .await;
    assert_eq!(status, 404, "reveal route must be unmounted: {refused}");
    assert!(!refused.to_string().contains("newsupersecret456"));
    assert!(!refused.to_string().contains("supersecretpassword123"));
    let audit_events = store.list_admin_auth_events(None, None, 20).await.unwrap();
    assert!(
        !audit_events
            .iter()
            .any(|e| e.action == "credential.reveal" && e.outcome == "success"),
        "no successful secret disclosure may be audited"
    );

    // 7. Delete credential
    let (status, _) = delete(
        &app,
        &format!("/api/v1/workspaces/cred-test/credentials/{cred_id}"),
        admin,
    )
    .await;
    assert_eq!(status, 204);

    // 8. Confirm deleted
    let (status, _) = get(
        &app,
        &format!("/api/v1/workspaces/cred-test/credentials/{cred_id}"),
        admin,
    )
    .await;
    assert_eq!(status, 404);
}

#[tokio::test]
async fn duplicate_credential_name_returns_409_conflict() {
    let (app, _) = app().await;
    let admin = Some(ADMIN_SESSION);

    let (status, _) = post(
        &app,
        "/api/v1/workspaces",
        admin,
        json!({"slug": "dup-test", "display_name": "Duplicate Test"}),
    )
    .await;
    assert_eq!(status, 201);

    // First creation succeeds
    let (status, _) = post(
        &app,
        "/api/v1/workspaces/dup-test/credentials",
        admin,
        json!({
            "name": "cluster-key",
            "kind": "token",
            "data": {
                "secret": "initial-secret-token"
            }
        }),
    )
    .await;
    assert_eq!(status, 201);

    // Second creation with the same name fails with 409 Conflict
    let (status, err) = post(
        &app,
        "/api/v1/workspaces/dup-test/credentials",
        admin,
        json!({
            "name": "cluster-key",
            "kind": "token",
            "data": {
                "secret": "another-secret-token"
            }
        }),
    )
    .await;
    assert_eq!(status, 409);
    assert_eq!(err["error"]["code"], "CONFLICT");
    assert!(
        err["error"]["message"]
            .as_str()
            .unwrap()
            .contains("already exists")
    );
}

#[tokio::test]
async fn referential_integrity_blocks_deletion_with_409_conflict() {
    let (app, store) = app().await;
    let admin = Some(ADMIN_SESSION);

    let (status, _) = post(
        &app,
        "/api/v1/workspaces",
        admin,
        json!({"slug": "ref-test", "display_name": "Reference Test"}),
    )
    .await;
    assert_eq!(status, 201);

    let ws = store.get_workspace_by_slug("ref-test").await.unwrap();

    // 1. Create Keypair Credential
    let (status, created) = post(
        &app,
        "/api/v1/workspaces/ref-test/credentials",
        admin,
        json!({
            "name": "ssh-cluster-key",
            "kind": "keypair",
            "description": "Cluster SSH Key",
            "data": {
                "private_key": "-----BEGIN OPENSSH PRIVATE KEY-----\ntest\n-----END OPENSSH PRIVATE KEY-----",
                "public_key": "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIG..."
            }
        }),
    )
    .await;
    assert_eq!(status, 201);
    let cred_id = created["id"].as_str().unwrap().to_string();

    // 2. Bind credential to a native SSH tunnel application
    let app_id = veilway_domain::ConnectorId::new();
    let now = time::OffsetDateTime::now_utc();
    store
        .create_application(
            &veilway_domain::Application {
                id: app_id,
                workspace_id: ws.id,
                name: "worker-node-1".into(),
                type_id: "ssh-tunnel".into(),
                config_schema_version: 1,
                config: json!({
                    "host": "192.168.1.10",
                    "port": 22,
                    "user": "ubuntu",
                    "authentication": "private_key",
                    "host_key_sha256": "dummy-key"
                }),
                credential_bindings: std::collections::BTreeMap::from([(
                    "primary".into(),
                    format!("cred_{cred_id}"),
                )]),
                network_bindings: Default::default(),
                operations: vec!["ssh.connect".into()],
                policy: Default::default(),
                config_version: 1,
                connection_state: veilway_domain::ApplicationConnectionState::Draft,
                legacy_kind: None,
                owner_user_id: None,
                created_by: None,
                created_at: now,
                updated_at: now,
            },
            None,
            None,
        )
        .await
        .unwrap();

    // 3. Summary reflects referenced_count == 1
    let (status, summary) = get(
        &app,
        &format!("/api/v1/workspaces/ref-test/credentials/{cred_id}"),
        admin,
    )
    .await;
    assert_eq!(status, 200);
    assert_eq!(summary["referenced_count"], 1);

    // 4. Attempt to delete referenced credential -> 409 Conflict
    let (status, err) = delete(
        &app,
        &format!("/api/v1/workspaces/ref-test/credentials/{cred_id}"),
        admin,
    )
    .await;
    assert_eq!(
        status, 409,
        "deleting referenced credential must return 409: {err}"
    );
    assert_eq!(err["error"]["code"], "CREDENTIAL_IN_USE");
    assert_eq!(
        err["error"]["details"]["applications"][0]["name"],
        "worker-node-1"
    );
    assert_eq!(
        err["error"]["details"]["applications"]
            .as_array()
            .unwrap()
            .len(),
        1
    );
    assert!(
        err["error"]["message"]
            .as_str()
            .unwrap()
            .contains("still referenced by 1"),
        "error message must state referenced count: {err}"
    );

    // 5. Remove referencing application
    store.delete_application(ws.id, app_id, None).await.unwrap();

    // 6. Delete now succeeds with 204
    let (status, _) = delete(
        &app,
        &format!("/api/v1/workspaces/ref-test/credentials/{cred_id}"),
        admin,
    )
    .await;
    assert_eq!(status, 204);
}

#[tokio::test]
async fn all_credential_kinds_are_stored_without_ever_returning_secret_material() {
    let (app, _) = app().await;
    let admin = Some(ADMIN_SESSION);

    let (status, _) = post(
        &app,
        "/api/v1/workspaces",
        admin,
        json!({"slug": "all-kinds", "display_name": "All Kinds"}),
    )
    .await;
    assert_eq!(status, 201);

    let kinds = [
        (
            "api-token",
            "token",
            json!({"secret": "tok_xyz789"}),
            "tok_xyz789",
        ),
        (
            "client-tls",
            "certificate",
            json!({
                "client_cert": "-----BEGIN CERTIFICATE-----\nclient\n-----END CERTIFICATE-----",
                "private_key": "-----BEGIN RSA PRIVATE KEY-----\nkey\n-----END RSA PRIVATE KEY-----",
                "ca_cert": "-----BEGIN CERTIFICATE-----\nca\n-----END CERTIFICATE-----"
            }),
            "-----BEGIN RSA PRIVATE KEY-----",
        ),
        (
            "ssh-key",
            "keypair",
            json!({
                "private_key": "-----BEGIN OPENSSH PRIVATE KEY-----\nkey\n-----END OPENSSH PRIVATE KEY-----",
                "public_key": "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIFixture"
            }),
            "BEGIN OPENSSH PRIVATE KEY",
        ),
        (
            "db-password",
            "password",
            json!({"username": "postgres", "password": "fixture-password-42"}),
            "fixture-password-42",
        ),
    ];
    for (name, credential_kind, data, kind) in kinds {
        let (status, created) = post(
            &app,
            "/api/v1/workspaces/all-kinds/credentials",
            admin,
            json!({
                "name": name,
                "kind": credential_kind,
                "data": data
            }),
        )
        .await;
        assert_eq!(status, 201, "creating {name}: {created}");
        assert!(created.get("data").is_none());
        let id = created["id"].as_str().unwrap();
        let (status, refused) = post(
            &app,
            &format!("/api/v1/workspaces/all-kinds/credentials/{id}/reveal"),
            admin,
            json!({}),
        )
        .await;
        assert_eq!(status, 404, "reveal of {name} must be unmounted: {refused}");
        assert!(!refused.to_string().contains(kind));
    }
}

#[tokio::test]
async fn totp_credentials_are_personal_and_only_emit_current_codes() {
    use veilway_domain::UserId;
    use veilway_transport::totp;
    const SECRET: &str = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ";
    let pool = veilway_persistence::connect_and_migrate("sqlite::memory:")
        .await
        .unwrap();
    let store = Arc::new(SqliteStore::with_master_key(
        pool.clone(),
        veilway_persistence::MasterKey::from_bytes([42; 32]),
    ));
    let (app, store) =
        app_with_existing_store_auth(None, agent_identity::local_admin_auth(), store).await;
    let user = agent_identity::seed_local_admin(&store).await;
    let slug = format!("ws-{}", user.id);
    let ws = store.get_workspace_by_slug(&slug).await.unwrap();
    let path = format!("/api/v1/workspaces/{slug}/credentials");
    let admin = Some(ADMIN_SESSION);
    let input = json!({"name":"Gateway MFA","kind":"totp","data":{"secret":SECRET}});
    let redacted = |value: &Value| assert!(!value.to_string().contains(SECRET));
    assert_eq!(
        post(
            &app,
            "/api/v1/workspaces",
            admin,
            json!({
                "slug":"shared-space","display_name":"Shared"
            })
        )
        .await
        .0,
        201
    );
    let (status, denied) = post(
        &app,
        "/api/v1/workspaces/shared-space/credentials",
        admin,
        input.clone(),
    )
    .await;
    assert_eq!(status, 403);
    redacted(&denied);
    for data in [
        json!({"secret":SECRET,"algorithm":"MD5"}),
        json!({"secret":SECRET,"period":0}),
        json!({"secret":SECRET,"digits":9}),
        json!({"secret":"123456"}),
        json!({"secret":SECRET,"time":1}),
    ] {
        let mut bad = input.clone();
        bad["data"] = data;
        let (status, value) = post(&app, &path, admin, bad).await;
        assert_eq!(status, 400);
        redacted(&value);
    }
    let (status, created) = post(&app, &path, admin, input).await;
    assert_eq!(status, 201);
    assert_eq!(created["kind"], "totp");
    redacted(&created);
    let id = created["id"].as_str().unwrap();
    let single = format!("{path}/{id}");
    let code_uri = format!("{single}/totp");
    for uri in [&path, &single] {
        let (status, summary) = get(&app, uri, admin).await;
        assert_eq!(status, 200);
        redacted(&summary);
        assert!(!summary.to_string().contains("\"code\""));
    }
    let payload: String =
        sqlx::query_scalar("SELECT encrypted_payload FROM credentials WHERE id=$1")
            .bind(id)
            .fetch_one(&pool)
            .await
            .unwrap();
    assert!(!payload.contains(SECRET));
    assert!(
        store
            .resolve_credential_by_id(ws.id, id)
            .await
            .unwrap()
            .is_none()
    );
    assert!(
        store
            .resolve_personal_totp(ws.id, UserId::new(), id.parse().unwrap())
            .await
            .is_err()
    );
    assert_eq!(post(&app, &code_uri, None, json!({})).await.0, 401);
    assert_eq!(get(&app, &code_uri, admin).await.0, 405);
    assert_eq!(
        agent_identity::request_with_headers(
            &app,
            "POST",
            &code_uri,
            admin,
            json!({}),
            &[("origin", "https://other.test")]
        )
        .await
        .status(),
        403
    );
    let before = OffsetDateTime::now_utc().unix_timestamp();
    let response = agent_identity::request(&app, "POST", &code_uri, admin, json!({})).await;
    let after = OffsetDateTime::now_utc().unix_timestamp();
    assert_eq!(response.status(), 200);
    assert_eq!(response.headers()["cache-control"], "no-store");
    let bytes = axum::body::to_bytes(response.into_body(), 1024)
        .await
        .unwrap();
    let code: Value = serde_json::from_slice(&bytes).unwrap();
    redacted(&code);
    let expires = code["expires_at"].as_i64().unwrap();
    assert!(expires > before && expires <= after + 30);
    assert_eq!(expires % 30, 0);
    let expected = totp::code_for_step(&totp::base32_decode(SECRET).unwrap(), expires / 30 - 1);
    assert_eq!(
        code,
        json!({"code":expected,"period":30,"expires_at":expires})
    );
    let (status, rotated) = put(
        &app,
        &single,
        admin,
        json!({
            "data":{"secret":"JBSWY3DPEHPK3PXP","algorithm":"SHA512","digits":8,"period":60}
        }),
    )
    .await;
    assert_eq!(status, 200);
    assert!(!rotated.to_string().contains("JBSWY3DPEHPK3PXP"));
    let (status, next) = post(&app, &code_uri, admin, json!({})).await;
    assert_eq!(status, 200);
    assert_eq!(next["period"], 60);
    assert_eq!(next["code"].as_str().unwrap().len(), 8);
    assert_eq!(
        post(&app, &format!("{single}/disable"), admin, json!({}))
            .await
            .0,
        200
    );
    assert_eq!(post(&app, &code_uri, admin, json!({})).await.0, 403);
    assert_eq!(
        post(&app, &format!("{single}/enable"), admin, json!({}))
            .await
            .0,
        200
    );
    assert_eq!(post(&app, &code_uri, admin, json!({})).await.0, 200);
    assert_eq!(delete(&app, &single, admin).await.0, 204);
    assert_eq!(post(&app, &code_uri, admin, json!({})).await.0, 403);

    let audit = format!(
        "{:?}",
        store.list_admin_auth_events(None, None, 128).await.unwrap()
    );
    assert!(!audit.contains(SECRET));
    assert!(!audit.contains("JBSWY3DPEHPK3PXP"));
}

#[tokio::test]
async fn totp_is_private_even_if_a_maintainer_has_workspace_access() {
    let pool = veilway_persistence::connect_and_migrate("sqlite::memory:")
        .await
        .unwrap();
    let store = Arc::new(SqliteStore::with_master_key(
        pool.clone(),
        veilway_persistence::MasterKey::from_bytes([42; 32]),
    ));
    let (app, store) =
        app_with_existing_store_auth(None, agent_identity::local_admin_auth(), store).await;
    let owner = agent_identity::seed_local_admin(&store).await;
    let slug = format!("ws-{}", owner.id);
    let workspace = store.get_workspace_by_slug(&slug).await.unwrap();
    let path = format!("/api/v1/workspaces/{slug}/credentials");
    let (status, created) = post(
        &app,
        &path,
        Some(ADMIN_SESSION),
        json!({
            "name":"Private authenticator","kind":"totp","data":{"secret":"JBSWY3DPEHPK3PXP"}
        }),
    )
    .await;
    assert_eq!(status, 201);
    let single = format!("{path}/{}", created["id"].as_str().unwrap());

    let editor = store
        .create_local_user("editor", "Editor", "$argon2id$fixture", false)
        .await
        .unwrap();
    let token = "BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB";
    let now = OffsetDateTime::now_utc().unix_timestamp();
    store
        .create_admin_session(
            &veilway_persistence::AdminSession {
                id: uuid::Uuid::now_v7().to_string(),
                token_hash: veilway_domain::hash_token(token),
                issuer: "veilway:local".into(),
                subject: editor.id.to_string(),
                display_name: None,
                created_at: now,
                expires_at: now + 3600,
                revoked_at: None,
            },
            None,
        )
        .await
        .unwrap();
    sqlx::query(
        "INSERT INTO workspace_members(workspace_id,user_id,role,active,version,created_at)
         VALUES($1,$2,'editor',1,1,$3)",
    )
    .bind(workspace.id.to_string())
    .bind(editor.id.to_string())
    .bind(now)
    .execute(&pool)
    .await
    .unwrap();
    let actor = Some(token);
    let (status, list) = get(&app, &path, actor).await;
    assert_eq!(status, 200);
    assert_eq!(list, json!([]));
    assert_eq!(get(&app, &single, actor).await.0, 404);
    assert_eq!(get(&app, &format!("{single}/usage"), actor).await.0, 404);
    assert_eq!(
        post(&app, &format!("{single}/totp"), actor, json!({}))
            .await
            .0,
        403
    );
    assert_eq!(
        post(&app, &format!("{single}/disable"), actor, json!({}))
            .await
            .0,
        403
    );
    assert_eq!(
        put(&app, &single, actor, json!({"name":"Wrong owner"}))
            .await
            .0,
        403
    );
    assert_eq!(delete(&app, &single, actor).await.0, 403);
    assert_eq!(
        get(&app, &single, Some(ADMIN_SESSION)).await.1["name"],
        "Private authenticator"
    );
}
