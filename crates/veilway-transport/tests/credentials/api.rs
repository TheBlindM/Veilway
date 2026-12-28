use super::*;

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
