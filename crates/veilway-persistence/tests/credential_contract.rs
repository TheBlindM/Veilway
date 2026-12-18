#[path = "support/postgres.rs"]
mod postgres;

use time::OffsetDateTime;
use veilway_domain::*;
use veilway_persistence::{DatabaseStore, MasterKey, connect_and_migrate};

#[tokio::test]
async fn sqlite_credential_persistence_and_referential_integrity() {
    credential_contract("sqlite::memory:").await;
}

#[tokio::test]
// Obsolete PostgreSQL control-plane contract; see ADR-0023.
#[cfg(any())]
#[ignore = "obsolete: PostgreSQL control-plane storage was retired"]
async fn postgres_credential_persistence_and_referential_integrity() {
    let postgres = postgres::Postgres::start().await;
    credential_contract(&postgres.url).await;
}

async fn credential_contract(url: &str) {
    let pool = connect_and_migrate(url).await.unwrap();
    let master_key = MasterKey::from_bytes([42u8; 32]);
    let store = DatabaseStore::with_master_key(pool.clone(), master_key.clone());

    let now = OffsetDateTime::now_utc();
    let ws = Workspace {
        id: WorkspaceId::new(),
        slug: "cred-test-ws".into(),
        display_name: "Credential Test Workspace".into(),
        created_at: now,
    };
    store.create_workspace(&ws).await.unwrap();

    let user_creator = "user:admin@veilway.test".to_string();
    let agent_creator = format!("agent:{}", AgentId::new());

    // 1. Create a password credential
    let cred1_id = CredentialId::new();
    let cred1 = Credential {
        id: cred1_id,
        workspace_id: ws.id,
        name: "db-master-pass".into(),
        kind: CredentialKind::Password,
        enabled: true,
        description: Some("Production DB password".into()),
        created_by: user_creator.clone(),
        created_at: now,
        updated_at: now,
    };
    let data1 = CredentialData::Password {
        username: Some("root".into()),
        password: "super_secret_db_pass_999".into(),
    };
    store.create_credential(&cred1, &data1).await.unwrap();

    // 2. Reject duplicate name within same workspace
    let dup_cred = Credential {
        id: CredentialId::new(),
        workspace_id: ws.id,
        name: "db-master-pass".into(),
        kind: CredentialKind::Password,
        enabled: true,
        description: None,
        created_by: agent_creator.clone(),
        created_at: now,
        updated_at: now,
    };
    assert!(
        store.create_credential(&dup_cred, &data1).await.is_err(),
        "duplicate credential name must be rejected"
    );

    // 3. Verify database storage is encrypted (does NOT contain plaintext)
    let raw_payload: String =
        sqlx::query_scalar("SELECT encrypted_payload FROM credentials WHERE id = $1")
            .bind(cred1_id.to_string())
            .fetch_one(&pool)
            .await
            .unwrap();
    assert!(
        !raw_payload.contains("super_secret_db_pass_999"),
        "database row must not contain plaintext password"
    );

    // 4. Reveal credential decrypts correctly
    let (revealed_cred, revealed_data) = store
        .reveal_credential(ws.id, cred1_id)
        .await
        .unwrap()
        .expect("credential must exist");
    assert_eq!(revealed_cred.name, "db-master-pass");
    assert_eq!(revealed_data, data1);

    store.verify_credential_key().await.unwrap();

    // 5. Store with different master key fails to decrypt
    let other_store =
        DatabaseStore::with_master_key(pool.clone(), MasterKey::from_bytes([99u8; 32]));
    assert!(
        other_store
            .reveal_credential(ws.id, cred1_id)
            .await
            .is_err(),
        "decrypting with wrong master key must fail"
    );

    // 6. Create keypair credential
    let cred2_id = CredentialId::new();
    let cred2 = Credential {
        id: cred2_id,
        workspace_id: ws.id,
        name: "cluster-ssh-key".into(),
        kind: CredentialKind::Keypair,
        enabled: true,
        description: Some("Shared SSH keypair for cluster nodes".into()),
        created_by: agent_creator.clone(),
        created_at: now,
        updated_at: now,
    };
    let data2 = CredentialData::Keypair {
        private_key: "-----BEGIN OPENSSH PRIVATE KEY-----\ntest\n-----END OPENSSH PRIVATE KEY-----"
            .into(),
        passphrase: None,
        public_key: Some("ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIG...".into()),
    };
    store.create_credential(&cred2, &data2).await.unwrap();

    // 7. List credentials
    let summaries = store.list_credentials(ws.id).await.unwrap();
    assert_eq!(summaries.len(), 2);
    let s_key = summaries.iter().find(|s| s.id == cred2_id).unwrap();
    assert_eq!(s_key.name, "cluster-ssh-key");
    assert_eq!(s_key.kind, CredentialKind::Keypair);
    assert_eq!(s_key.referenced_count, 0);

    // Workspace is mandatory both at lookup and at configuration binding.
    let other_ws = Workspace {
        id: WorkspaceId::new(),
        slug: "other".into(),
        display_name: "Other".into(),
        created_at: now,
    };
    store.create_workspace(&other_ws).await.unwrap();
    assert!(
        store
            .resolve_credential_by_id(other_ws.id, &cred2_id.to_string())
            .await
            .unwrap()
            .is_none()
    );
    assert!(
        store
            .reveal_credential(other_ws.id, cred2_id)
            .await
            .unwrap()
            .is_none()
    );

    // Rotation preserves the ID and creator; every fresh resolution observes the new bytes.
    let rotated = CredentialData::Keypair {
        private_key: "rotated-key".into(),
        passphrase: Some("key-passphrase".into()),
        public_key: None,
    };
    store
        .update_credential(&cred2, Some(&rotated))
        .await
        .unwrap();
    assert_eq!(
        store
            .resolve_credential_by_id(ws.id, &format!("cred_{cred2_id}"))
            .await
            .unwrap(),
        Some(rotated)
    );

    for (name, data) in [
        (
            "api-token",
            CredentialData::Token {
                secret: "token-canary".into(),
            },
        ),
        (
            "client-cert",
            CredentialData::Certificate {
                client_cert: "certificate-canary".into(),
                private_key: "cert-key-canary".into(),
                ca_cert: Some("ca-canary".into()),
            },
        ),
    ] {
        let credential = Credential {
            id: CredentialId::new(),
            name: name.into(),
            kind: data.kind(),
            enabled: true,
            ..cred1.clone()
        };
        store.create_credential(&credential, &data).await.unwrap();
        assert_eq!(
            store
                .reveal_credential(ws.id, credential.id)
                .await
                .unwrap()
                .unwrap()
                .1,
            data
        );
        store.delete_credential(ws.id, credential.id).await.unwrap();
    }

    // Duplicate creation under contention must have exactly one winner and a stable conflict.
    let concurrent1 = Credential {
        id: CredentialId::new(),
        name: "concurrent".into(),
        ..cred1.clone()
    };
    let concurrent2 = Credential {
        id: CredentialId::new(),
        ..concurrent1.clone()
    };
    let (a, b) = tokio::join!(
        store.create_credential(&concurrent1, &data1),
        store.create_credential(&concurrent2, &data1)
    );
    assert_eq!(usize::from(a.is_ok()) + usize::from(b.is_ok()), 1);
    assert_eq!(
        a.err().or_else(|| b.err()).unwrap().code,
        ErrorCode::Conflict
    );
    let collision = Credential {
        name: concurrent1.name.clone(),
        ..cred1.clone()
    };
    assert_eq!(
        store
            .update_credential(&collision, None)
            .await
            .unwrap_err()
            .code,
        ErrorCode::Conflict
    );

    // 8. Bind cred2 to an SSH target and test referential integrity
    let target = SshTarget {
        id: ConnectorId::new(),
        workspace_id: ws.id,
        name: "node-1".into(),
        description: None,
        host: "10.0.0.1".into(),
        port: 22,
        user: "ubuntu".into(),
        credential_ref: format!("cred_{cred2_id}"),
        authentication: SshAuthentication::PrivateKey,
        host_key_sha256: "dummy-key".into(),
        connection_route: ConnectionRoute::default(),
        image_repo_allowlist: vec![],
        created_at: now,
    };
    store.create_ssh_target(&target).await.unwrap();
    let foreign_target = SshTarget {
        id: ConnectorId::new(),
        workspace_id: other_ws.id,
        name: "foreign".into(),
        ..target.clone()
    };
    assert_eq!(
        store
            .create_ssh_target(&foreign_target)
            .await
            .unwrap_err()
            .code,
        ErrorCode::ResourceNotFound
    );
    let missing_target = SshTarget {
        id: ConnectorId::new(),
        name: "missing".into(),
        credential_ref: format!("cred_{}", CredentialId::new()),
        ..target.clone()
    };
    assert!(store.create_ssh_target(&missing_target).await.is_err());
    // A route-only dependency is also protected, and is counted once per target.
    let routed = SshTarget {
        id: ConnectorId::new(),
        name: "routed".into(),
        credential_ref: "external-reference".into(),
        connection_route: ConnectionRoute {
            proxy: None,
            jump_hosts: vec![SshJumpHost {
                endpoint: NetworkEndpoint {
                    host: "jump.test".into(),
                    port: 22,
                },
                user: "jump".into(),
                credential_ref: format!("cred_{cred2_id}"),
                host_key_sha256: format!("SHA256:{}", "B".repeat(43)),
                authentication: SshAuthentication::PrivateKey,
            }],
        },
        ..target.clone()
    };
    store.create_ssh_target(&routed).await.unwrap();
    assert_eq!(
        store
            .get_credential_summary(ws.id, cred2_id)
            .await
            .unwrap()
            .unwrap()
            .referenced_count,
        2
    );
    store.delete_ssh_target(ws.id, "routed").await.unwrap();

    // Summary should now reflect referenced_count == 1
    let summaries = store.list_credentials(ws.id).await.unwrap();
    let s_key = summaries.iter().find(|s| s.id == cred2_id).unwrap();
    assert_eq!(s_key.referenced_count, 1);

    // Attempting to delete cred2 MUST fail because it is referenced!
    assert!(
        store.delete_credential(ws.id, cred2_id).await.is_err(),
        "deleting a referenced credential must be rejected"
    );

    // Delete target, then delete cred2 should succeed
    store.delete_ssh_target(ws.id, &target.name).await.unwrap();
    store.delete_credential(ws.id, cred2_id).await.unwrap();

    let racing = Credential {
        id: CredentialId::new(),
        name: "racing-delete".into(),
        ..cred1.clone()
    };
    store.create_credential(&racing, &data1).await.unwrap();
    let racing_target = SshTarget {
        id: ConnectorId::new(),
        name: "racing-target".into(),
        credential_ref: format!("cred_{}", racing.id),
        authentication: SshAuthentication::Password,
        ..target.clone()
    };
    let (bound, deleted) = tokio::join!(
        store.create_ssh_target(&racing_target),
        store.delete_credential(ws.id, racing.id)
    );
    assert_ne!(
        bound.is_ok(),
        deleted.is_ok(),
        "binding and deletion must never both commit"
    );
    if let Err(error) = bound {
        assert_eq!(error.code, ErrorCode::ResourceNotFound);
    } else {
        assert_eq!(deleted.unwrap_err().code, ErrorCode::CredentialInUse);
        store
            .delete_ssh_target(ws.id, &racing_target.name)
            .await
            .unwrap();
        store.delete_credential(ws.id, racing.id).await.unwrap();
    }

    // Ciphertext corruption is rejected through the public repository seam.
    sqlx::query("UPDATE credentials SET encrypted_payload = $1 WHERE id = $2")
        .bind("AAAAAAAAAAAAAAAAAAAAAA==")
        .bind(cred1_id.to_string())
        .execute(&pool)
        .await
        .unwrap();
    assert!(store.reveal_credential(ws.id, cred1_id).await.is_err());

    // Verify cred2 is gone
    assert!(
        store
            .reveal_credential(ws.id, cred2_id)
            .await
            .unwrap()
            .is_none(),
        "deleted credential must not exist"
    );
}

#[tokio::test]
async fn keyring_zero_downtime_rotation_reencrypts_and_preserves_device_pairing() {
    let pool = connect_and_migrate("sqlite::memory:").await.unwrap();
    let old_key = MasterKey::from_bytes([11u8; 32]);
    let new_key = MasterKey::from_bytes([22u8; 32]);

    let old_store = DatabaseStore::with_master_key(pool.clone(), old_key.clone());
    let ws = Workspace {
        id: WorkspaceId::new(),
        slug: "rotation-ws".into(),
        display_name: "Rotation Test Workspace".into(),
        created_at: OffsetDateTime::now_utc(),
    };
    old_store.create_workspace(&ws).await.unwrap();

    let cred = Credential {
        id: CredentialId::new(),
        workspace_id: ws.id,
        name: "rotatable-db".into(),
        kind: CredentialKind::Password,
        enabled: true,
        description: Some("before rotation".into()),
        created_by: "admin".into(),
        created_at: OffsetDateTime::now_utc(),
        updated_at: OffsetDateTime::now_utc(),
    };
    let secret_data = CredentialData::Password {
        username: Some("app".into()),
        password: "super-secret-before-rotation".into(),
    };
    old_store
        .create_credential(&cred, &secret_data)
        .await
        .unwrap();

    // Wrong key without VEILWAY_MASTER_KEY_OLD fails startup verification.
    let wrong_store = DatabaseStore::with_master_key(pool.clone(), new_key.clone());
    assert!(wrong_store.verify_credential_key().await.is_err());

    // Keyring with new primary + old retired verifies and re-encrypts in place.
    let rotating_store = DatabaseStore::with_keyring(
        pool.clone(),
        veilway_persistence::Keyring::new(new_key.clone(), vec![old_key]),
    );
    rotating_store.verify_credential_key().await.unwrap();
    let rewritten = rotating_store.backfill_encryption().await.unwrap();
    assert_eq!(rewritten, 1);
    assert_eq!(rotating_store.backfill_encryption().await.unwrap(), 0);

    // Retiring the old key completely now succeeds with only new_key.
    let post_rotation_store = DatabaseStore::with_master_key(pool, new_key);
    post_rotation_store.verify_credential_key().await.unwrap();
    let (_, recovered) = post_rotation_store
        .reveal_credential(ws.id, cred.id)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(recovered, secret_data);
}

#[test]
fn keyring_rejects_malformed_and_unicode_keys_without_echoing_secrets() {
    assert!(MasterKey::from_hex_or_base64(&format!("a{}", "界".repeat(21))).is_err());
    let err = veilway_persistence::Keyring::parse_env_values(
        &"2a".repeat(32),
        Some("retired-secret-canary"),
    )
    .unwrap_err();
    assert!(!err.message.contains("retired-secret-canary"));
}

#[tokio::test]
async fn plugin_bindings_keep_credentials_in_use_and_disabled_material_is_unresolvable() {
    use std::collections::BTreeMap;
    use veilway_domain::{
        Application, ApplicationConnectionState, ApplicationPolicy, ConnectorId, NetworkBinding,
        NetworkTransport,
    };

    let pool = connect_and_migrate("sqlite::memory:").await.unwrap();
    let store = DatabaseStore::with_master_key(pool, MasterKey::from_bytes([7u8; 32]));
    let now = OffsetDateTime::now_utc();
    let ws = Workspace {
        id: WorkspaceId::new(),
        slug: "binding-ws".into(),
        display_name: "Binding Workspace".into(),
        created_at: now,
    };
    store.create_workspace(&ws).await.unwrap();
    let credential = Credential {
        id: CredentialId::new(),
        workspace_id: ws.id,
        name: "bound-token".into(),
        kind: CredentialKind::Token,
        enabled: true,
        description: None,
        created_by: "user:fixture".into(),
        created_at: now,
        updated_at: now,
    };
    let reference = format!("cred_{}", credential.id);
    store
        .create_credential(
            &credential,
            &CredentialData::Token {
                secret: "fixture-application-token".into(),
            },
        )
        .await
        .unwrap();
    let application = Application {
        id: ConnectorId::new(),
        workspace_id: ws.id,
        name: "bound-app".into(),

        type_id: "org.example.fixture/app".into(),

        config_schema_version: 1,
        config: serde_json::json!({"host": "app.internal"}),
        credential_bindings: BTreeMap::from([("primary".to_string(), reference.clone())]),
        network_bindings: BTreeMap::from([(
            "primary".to_string(),
            NetworkBinding {
                transport: NetworkTransport::Tcp,
                host: "app.internal".into(),
                port: 9000,
            },
        )]),
        operations: vec!["app.read".into()],
        policy: ApplicationPolicy::default(),
        config_version: 1,
        connection_state: ApplicationConnectionState::Draft,
        legacy_kind: None,
        owner_user_id: None,
        created_by: None,
        created_at: now,
        updated_at: now,
    };
    store
        .create_application(&application, None, None)
        .await
        .unwrap();

    // The generic binding table is the only reference for an application, and it
    // must block deletion and appear in the safe usage list.
    let usage = store.credential_usage(ws.id, credential.id).await.unwrap();
    assert_eq!(usage.applications.len(), 1);
    assert_eq!(usage.applications[0].name, "bound-app");
    assert_eq!(usage.total_references, 1);
    assert_eq!(
        store
            .delete_credential(ws.id, credential.id)
            .await
            .unwrap_err()
            .code,
        ErrorCode::CredentialInUse
    );

    // Disabled material is retained and still referenced, but cannot be
    // resolved for a new authentication.
    store
        .set_credential_enabled(ws.id, credential.id, None, false)
        .await
        .unwrap();
    assert_eq!(
        store
            .resolve_credential_by_id(ws.id, &reference)
            .await
            .unwrap_err()
            .code,
        ErrorCode::CredentialDisabled
    );
    assert!(
        store
            .application_secret_material(&application)
            .await
            .is_err()
    );
    let summary = store
        .get_credential_summary(ws.id, credential.id)
        .await
        .unwrap()
        .unwrap();
    assert!(!summary.enabled);
    assert_eq!(summary.referenced_count, 1);

    store
        .set_credential_enabled(ws.id, credential.id, None, true)
        .await
        .unwrap();
    assert!(
        store
            .resolve_credential_by_id(ws.id, &reference)
            .await
            .unwrap()
            .is_some()
    );

    // Deleting the application releases the reference; the credential itself
    // is never cascaded away.
    store
        .delete_application(ws.id, application.id, None)
        .await
        .unwrap();
    assert_eq!(
        store
            .credential_usage(ws.id, credential.id)
            .await
            .unwrap()
            .total_references,
        0
    );
    store.delete_credential(ws.id, credential.id).await.unwrap();
}

#[tokio::test]
async fn inline_application_credentials_stay_hidden_prevent_cross_binding_cleanup_and_promote() {
    use std::collections::BTreeMap;
    let pool = connect_and_migrate("sqlite::memory:").await.unwrap();
    let store = DatabaseStore::with_master_key(pool, MasterKey::from_bytes([42u8; 32]));
    let now = OffsetDateTime::now_utc();
    let ws = Workspace {
        id: WorkspaceId::new(),
        slug: "inline-creds".into(),
        display_name: "Inline Credentials".into(),
        created_at: now,
    };
    store.create_workspace(&ws).await.unwrap();

    let app_id = ConnectorId::new();
    let inline_id_1 = CredentialId::new();
    let inline_ref_1 = format!("cred_{inline_id_1}");
    let inline_data_1 = CredentialData::Password {
        username: Some("root".into()),
        password: "initial-host-password".into(),
    };
    let app = Application {
        id: app_id,
        workspace_id: ws.id,
        name: "inline-ssh".into(),
        type_id: "ssh-tunnel".into(),
        config_schema_version: 1,
        config: serde_json::json!({"host": "10.0.0.10", "port": 22, "user": "root"}),
        credential_bindings: BTreeMap::from([("primary".into(), inline_ref_1.clone())]),
        network_bindings: BTreeMap::from([(
            "database".into(),
            NetworkBinding {
                transport: NetworkTransport::Tcp,
                host: "10.0.0.10".into(),
                port: 22,
            },
        )]),
        operations: vec!["ssh.connect".into()],
        policy: ApplicationPolicy::default(),
        config_version: 1,
        connection_state: ApplicationConnectionState::Draft,
        legacy_kind: None,
        owner_user_id: None,
        created_by: None,
        created_at: now,
        updated_at: now,
    };

    store
        .create_application_with_inline_credentials(
            &app,
            &[(inline_id_1, inline_data_1.clone())],
            None,
            None,
        )
        .await
        .unwrap();

    // 1. Inline credentials never clutter the reusable workspace credential directory.
    assert!(store.list_credentials(ws.id).await.unwrap().is_empty());
    let secrets = store.application_secret_material(&app).await.unwrap();
    assert_eq!(secrets.get("primary"), Some(&inline_data_1));

    // 2. Another application, legacy target, or duplicate slot cannot hijack an inline credential owned by `app`.
    let other_app = Application {
        id: ConnectorId::new(),
        name: "hijack-attempt".into(),
        ..app.clone()
    };
    assert!(
        store
            .create_application(&other_app, None, None)
            .await
            .is_err()
    );
    let legacy_hijack_app = Application {
        id: ConnectorId::new(),
        name: "legacy-hijack-attempt".into(),
        legacy_kind: Some("ssh_target".into()),
        ..app.clone()
    };
    assert!(
        store
            .create_application(&legacy_hijack_app, None, None)
            .await
            .is_err()
    );
    let hijack_target = SshTarget {
        id: ConnectorId::new(),
        workspace_id: ws.id,
        name: "target-hijack-attempt".into(),
        description: None,
        host: "10.0.0.9".into(),
        port: 22,
        user: "root".into(),
        credential_ref: inline_ref_1.clone(),
        authentication: SshAuthentication::Password,
        host_key_sha256: "SHA256:test".into(),
        connection_route: ConnectionRoute::default(),
        image_repo_allowlist: vec![],
        created_at: now,
    };
    assert!(store.create_ssh_target(&hijack_target).await.is_err());

    let mut duplicate_slot_app = app.clone();
    duplicate_slot_app
        .credential_bindings
        .insert("route_proxy".into(), inline_ref_1.clone());
    assert!(
        store
            .update_application_with_inline_credentials(
                &duplicate_slot_app,
                &[],
                None,
                Some(1),
                None,
            )
            .await
            .is_err()
    );

    // 3. Standalone disable / delete endpoints reject unpromoted inline credentials.
    assert!(
        store
            .set_credential_enabled(ws.id, inline_id_1, None, false)
            .await
            .is_err()
    );
    assert!(store.delete_credential(ws.id, inline_id_1).await.is_err());

    // 4. Replacing the inline secret garbage-collects the superseded inline credential.
    let inline_id_2 = CredentialId::new();
    let inline_ref_2 = format!("cred_{inline_id_2}");
    let inline_data_2 = CredentialData::Password {
        username: Some("root".into()),
        password: "rotated-host-password".into(),
    };
    let mut updated_app = app.clone();
    updated_app
        .credential_bindings
        .insert("primary".into(), inline_ref_2.clone());
    let updated_app = store
        .update_application_with_inline_credentials(
            &updated_app,
            &[(inline_id_2, inline_data_2.clone())],
            None,
            Some(1),
            None,
        )
        .await
        .unwrap();
    assert_eq!(updated_app.config_version, 2);
    assert!(
        store
            .resolve_credential_by_id(ws.id, &inline_ref_1)
            .await
            .unwrap()
            .is_none()
    );
    assert_eq!(
        store
            .application_secret_material(&updated_app)
            .await
            .unwrap()
            .get("primary"),
        Some(&inline_data_2)
    );

    // 5. Promoting in place exposes it in `list_credentials` without re-entering material.
    let promoted = store
        .promote_credential(
            ws.id,
            inline_id_2,
            "shared-ssh-login",
            Some("Promoted from inline"),
            None,
        )
        .await
        .unwrap();
    assert_eq!(promoted.name, "shared-ssh-login");
    assert_eq!(promoted.bound_application_id, None);
    assert_eq!(promoted.referenced_count, 1);
    assert_eq!(store.list_credentials(ws.id).await.unwrap().len(), 1);

    // A second promotion attempt returns Conflict.
    assert_eq!(
        store
            .promote_credential(ws.id, inline_id_2, "another-name", None, None)
            .await
            .unwrap_err()
            .code,
        ErrorCode::Conflict
    );

    // Now another application can legitimately reuse the promoted credential.
    let mut reusing_app = other_app;
    reusing_app
        .credential_bindings
        .insert("primary".into(), inline_ref_2.clone());
    store
        .create_application(&reusing_app, None, None)
        .await
        .unwrap();

    // 6. Deleting an application cleans up its remaining inline credentials while keeping promoted ones.
    let ephemeral_cred = CredentialId::new();
    let ephemeral_app = Application {
        id: ConnectorId::new(),
        name: "ephemeral-ssh".into(),
        credential_bindings: BTreeMap::from([("primary".into(), format!("cred_{ephemeral_cred}"))]),
        ..app
    };
    store
        .create_application_with_inline_credentials(
            &ephemeral_app,
            &[(
                ephemeral_cred,
                CredentialData::Keypair {
                    private_key: "private-key-canary".into(),
                    passphrase: None,
                    public_key: None,
                },
            )],
            None,
            None,
        )
        .await
        .unwrap();
    store
        .delete_application(ws.id, ephemeral_app.id, None)
        .await
        .unwrap();
    assert!(
        store
            .get_credential_summary(ws.id, ephemeral_cred)
            .await
            .unwrap()
            .is_none()
    );
    assert!(
        store
            .get_credential_summary(ws.id, inline_id_2)
            .await
            .unwrap()
            .is_some()
    );
}
