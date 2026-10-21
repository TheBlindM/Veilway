use super::*;

#[tokio::test]
async fn credential_full_crud_lifecycle_and_masking() {
    let (app, store, _) = app().await;
    let admin = Some(ADMIN_TOKEN);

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
    assert_eq!(created["created_by"], "user:bootstrap");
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

    // 6. Reveal credential with mandatory audit logging
    let (status, revealed) = post(
        &app,
        &format!("/api/v1/workspaces/cred-test/credentials/{cred_id}/reveal"),
        admin,
        json!({}),
    )
    .await;
    assert_eq!(status, 200, "reveal failed: {revealed}");
    assert_eq!(revealed["type"], "password");
    assert_eq!(revealed["username"], "postgres");
    assert_eq!(revealed["password"], "newsupersecret456");

    // Verify audit event persisted in admin_auth_events
    let audit_events = store.list_admin_auth_events(None, None, 20).await.unwrap();
    let reveal_event = audit_events
        .iter()
        .find(|e| e.action == "credential.reveal")
        .expect("credential.reveal audit event must be persisted");
    assert_eq!(reveal_event.outcome, "success");
    assert_eq!(reveal_event.subject.as_deref(), Some("bootstrap"));
    assert!(
        reveal_event
            .route
            .as_deref()
            .unwrap_or_default()
            .contains("/reveal"),
        "audit event route must match reveal endpoint"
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
    let (app, _, _) = app().await;
    let admin = Some(ADMIN_TOKEN);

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
    let (app, store, _) = app().await;
    let admin = Some(ADMIN_TOKEN);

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

    // 2. Bind credential to an SSH Target
    store
        .create_ssh_target(&veilway_domain::SshTarget {
            id: veilway_domain::ConnectorId::new(),
            workspace_id: ws.id,
            name: "worker-node-1".into(),
            description: None,
            host: "192.168.1.10".into(),
            port: 22,
            user: "ubuntu".into(),
            credential_ref: format!("cred_{cred_id}"),
            authentication: veilway_domain::SshAuthentication::PrivateKey,
            host_key_sha256: "dummy-key".into(),
            connection_route: veilway_domain::ConnectionRoute::default(),
            image_repo_allowlist: vec![],
            created_at: time::OffsetDateTime::now_utc(),
        })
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
    assert_eq!(err["error"]["code"], "CONFLICT");
    assert!(
        err["error"]["message"]
            .as_str()
            .unwrap()
            .contains("in use by 1 application(s)"),
        "error message must state referenced count: {err}"
    );

    // 5. Remove SSH target
    store
        .delete_ssh_target(ws.id, "worker-node-1")
        .await
        .unwrap();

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
async fn all_credential_kinds_create_and_reveal_roundtrip() {
    let (app, _, _) = app().await;
    let admin = Some(ADMIN_TOKEN);

    let (status, _) = post(
        &app,
        "/api/v1/workspaces",
        admin,
        json!({"slug": "all-kinds", "display_name": "All Kinds"}),
    )
    .await;
    assert_eq!(status, 201);

    // Token
    let (status, tok) = post(
        &app,
        "/api/v1/workspaces/all-kinds/credentials",
        admin,
        json!({
            "name": "api-token",
            "kind": "token",
            "data": {
                "secret": "tok_xyz789"
            }
        }),
    )
    .await;
    assert_eq!(status, 201);
    let tok_id = tok["id"].as_str().unwrap();
    let (status, tok_rev) = post(
        &app,
        &format!("/api/v1/workspaces/all-kinds/credentials/{tok_id}/reveal"),
        admin,
        json!({}),
    )
    .await;
    assert_eq!(status, 200);
    assert_eq!(tok_rev["type"], "token");
    assert_eq!(tok_rev["secret"], "tok_xyz789");

    // Certificate
    let (status, cert) = post(
        &app,
        "/api/v1/workspaces/all-kinds/credentials",
        admin,
        json!({
            "name": "client-tls",
            "kind": "certificate",
            "data": {
                "client_cert": "-----BEGIN CERTIFICATE-----\nclient\n-----END CERTIFICATE-----",
                "private_key": "-----BEGIN RSA PRIVATE KEY-----\nkey\n-----END RSA PRIVATE KEY-----",
                "ca_cert": "-----BEGIN CERTIFICATE-----\nca\n-----END CERTIFICATE-----"
            }
        }),
    )
    .await;
    assert_eq!(status, 201);
    let cert_id = cert["id"].as_str().unwrap();
    let (status, cert_rev) = post(
        &app,
        &format!("/api/v1/workspaces/all-kinds/credentials/{cert_id}/reveal"),
        admin,
        json!({}),
    )
    .await;
    assert_eq!(status, 200);
    assert_eq!(cert_rev["type"], "certificate");
    assert_eq!(
        cert_rev["client_cert"],
        "-----BEGIN CERTIFICATE-----\nclient\n-----END CERTIFICATE-----"
    );
    assert_eq!(
        cert_rev["private_key"],
        "-----BEGIN RSA PRIVATE KEY-----\nkey\n-----END RSA PRIVATE KEY-----"
    );
    assert_eq!(
        cert_rev["ca_cert"],
        "-----BEGIN CERTIFICATE-----\nca\n-----END CERTIFICATE-----"
    );
}
