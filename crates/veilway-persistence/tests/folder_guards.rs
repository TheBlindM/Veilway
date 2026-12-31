//! Exercise the real SQLite transaction boundary without an approval runtime.
use serde_json::{Value, json};
use veilway_domain::{
    AgentId, Application, ApplicationConnectionState, ApplicationPolicy, ConnectorId, ErrorCode,
    Workspace, WorkspaceId,
};
use veilway_persistence::{AdminAuthEvent, DatabaseStore, connect_and_migrate};

fn ssh_app(workspace_id: WorkspaceId, name: &str, config: Value) -> Application {
    let now = time::OffsetDateTime::now_utc();
    Application {
        id: ConnectorId::new(),
        workspace_id,
        name: name.into(),
        type_id: "ssh-tunnel".into(),
        config_schema_version: 1,
        config,
        credential_bindings: Default::default(),
        network_bindings: Default::default(),
        operations: vec!["ssh.connect".into()],
        policy: ApplicationPolicy {
            enabled: true,
            max_duration_seconds: 60,
        },
        config_version: 1,
        connection_state: ApplicationConnectionState::Connected {
            checked_config_version: 1,
            checked_at: now,
            latency_ms: None,
            message: None,
        },
        legacy_kind: None,
        owner_user_id: None,
        created_by: None,
        created_at: now,
        updated_at: now,
    }
}

fn audit(workspace_id: WorkspaceId) -> AdminAuthEvent {
    AdminAuthEvent {
        id: uuid::Uuid::now_v7().to_string(),
        issuer: Some("test".into()),
        subject: Some("owner".into()),
        session_id: None,
        action: "application_group.templates.updated".into(),
        outcome: "success".into(),
        method: Some("PUT".into()),
        route: Some(
            "/api/v1/experimental/approval/workspaces/{slug}/application-groups/{id}/templates"
                .into(),
        ),
        request_id: "test".into(),
        occurred_at: time::OffsetDateTime::now_utc().unix_timestamp(),
        workspace_id: Some(workspace_id),
        capability_id: None,
    }
}

#[tokio::test]
async fn folder_guard_changes_are_atomic_preserve_checks_and_protect_moves() {
    let store = DatabaseStore::new(connect_and_migrate("sqlite::memory:").await.unwrap());
    let ws = WorkspaceId::new();
    let other = WorkspaceId::new();
    for id in [ws, other] {
        store
            .create_workspace(&Workspace {
                id,
                slug: id.to_string(),
                display_name: "Test".into(),
                created_at: time::OffsetDateTime::now_utc(),
            })
            .await
            .unwrap();
    }
    let prod = store.create_application_group(ws, "prod").await.unwrap();
    let orders = store
        .create_application_group_with_parent(ws, "orders", Some(prod.id))
        .await
        .unwrap();
    let sibling = store
        .create_application_group_with_parent(ws, "payments", Some(prod.id))
        .await
        .unwrap();
    let foreign = store
        .create_application_group(other, "orders")
        .await
        .unwrap();
    let guarded = ssh_app(
        ws,
        "guarded",
        json!({"experimental_approval": {"enabled":true}}),
    );
    let standard = ssh_app(ws, "standard", json!({}));
    let create = |group| store.create_application_in_group(&guarded, Some(group), &[], None, None);
    assert_eq!(
        create(foreign.id).await.unwrap_err().code,
        ErrorCode::ResourceNotFound
    );
    assert!(
        store
            .get_application(ws, guarded.id)
            .await
            .unwrap()
            .is_none()
    );
    create(orders.id).await.unwrap();
    store
        .create_application_in_group(&standard, Some(orders.id), &[], None, None)
        .await
        .unwrap();
    let mut watcher = store
        .watch_native_revocation(guarded.id, AgentId::new(), None)
        .into_receiver();
    let mut unaffected = store
        .watch_native_revocation(standard.id, AgentId::new(), None)
        .into_receiver();
    let binding = json!({"owner":{"issuer":"test","subject":"owner"},
        "templates":{"shell":{"template_id":"shell-diagnostic","version":1}}});
    store
        .update_group_guard(ws, prod.id, 0, Some(&binding), &audit(ws))
        .await
        .unwrap();
    assert_eq!(watcher.try_recv(), Ok("application_changed"));
    assert!(unaffected.try_recv().is_err());
    assert_eq!(
        store
            .get_application(ws, guarded.id)
            .await
            .unwrap()
            .unwrap()
            .connection_state,
        guarded.connection_state
    );
    let chain = store.application_guard_chain(ws, guarded.id).await.unwrap();
    assert_eq!(chain.len(), 2);
    assert_eq!(chain[0].config.as_ref(), Some(&binding));
    assert_eq!(chain[1].group_id, orders.id);
    assert_eq!(
        store
            .update_group_guard(ws, prod.id, 0, None, &audit(ws))
            .await
            .unwrap_err()
            .code,
        ErrorCode::Conflict
    );
    // Neither direct assignment, nor deleting a child, nor moving a subtree can
    // bypass the parent's restriction. Failed operations leave the chain intact.
    assert!(
        store
            .set_application_group(ws, guarded.id, None)
            .await
            .is_err()
    );
    assert!(store.delete_application_group(ws, orders.id).await.is_err());
    assert!(
        store
            .update_application_group(ws, orders.id, None, Some(None))
            .await
            .is_err()
    );
    assert!(store.delete_application_group(ws, prod.id).await.is_err());
    assert_eq!(
        store.application_guard_chain(ws, guarded.id).await.unwrap(),
        chain
    );
    store
        .set_application_group(ws, guarded.id, Some(sibling.id))
        .await
        .unwrap();
    store
        .set_application_group(ws, standard.id, None)
        .await
        .unwrap();
    store
        .update_group_guard(ws, prod.id, 1, None, &audit(ws))
        .await
        .unwrap();
    store
        .set_application_group(ws, guarded.id, None)
        .await
        .unwrap();
    assert!(
        store
            .application_guard_chain(ws, guarded.id)
            .await
            .unwrap()
            .is_empty()
    );
}

#[tokio::test]
async fn nested_folder_owners_cannot_be_mixed_even_before_first_sync() {
    let store = DatabaseStore::new(connect_and_migrate("sqlite::memory:").await.unwrap());
    let ws = WorkspaceId::new();
    store
        .create_workspace(&Workspace {
            id: ws,
            slug: "two-admins".into(),
            display_name: "Two admins".into(),
            created_at: time::OffsetDateTime::now_utc(),
        })
        .await
        .unwrap();
    let root = store.create_application_group(ws, "root").await.unwrap();
    let child = store
        .create_application_group_with_parent(ws, "child", Some(root.id))
        .await
        .unwrap();
    let other = store.create_application_group(ws, "other").await.unwrap();
    let config = |subject: &str| {
        json!({
            "owner":{"issuer":"test","subject":subject},
            "templates":{"shell":{"template_id":"shell-strict","version":1}},
            "auto_ssh":{"kind":"ssh_restricted","mode":"controlled","controlled":{"template":"diagnostic"}}
        })
    };
    let second_actor = || AdminAuthEvent {
        subject: Some("second".into()),
        ..audit(ws)
    };
    store
        .update_group_guard(ws, child.id, 0, Some(&config("owner")), &audit(ws))
        .await
        .unwrap();
    let wrong_parent = store
        .update_group_guard(ws, root.id, 0, Some(&config("second")), &second_actor())
        .await;
    assert_eq!(wrong_parent.unwrap_err().code, ErrorCode::CapabilityDenied);
    store
        .update_group_guard(ws, other.id, 0, Some(&config("second")), &second_actor())
        .await
        .unwrap();
    let wrong_move = store
        .update_application_group(ws, root.id, None, Some(Some(other.id)))
        .await;
    assert_eq!(wrong_move.unwrap_err().code, ErrorCode::CapabilityDenied);
    let empty = store
        .create_application_group_with_parent(ws, "future", Some(other.id))
        .await
        .unwrap();
    assert_eq!(
        store
            .update_application_group(ws, empty.id, None, Some(None))
            .await
            .unwrap_err()
            .code,
        ErrorCode::Conflict
    );
    assert_eq!(
        store.group_guard_chain(ws, empty.id).await.unwrap()[0].group_id,
        other.id
    );
}

#[tokio::test]
async fn shared_space_cannot_strip_owner_folder_guards_and_oidc_principals_stay_isolated() {
    use veilway_domain::{
        Credential, CredentialData, CredentialId, CredentialKind, ResourceSyncSourceId,
    };
    use veilway_persistence::{
        MasterKey,
        resource_sync::{
            CommitResourceSyncInput, FolderMapping, NewResourceSyncSource, SourceFolder,
            SyncedApplicationCandidate,
        },
    };

    let pool = connect_and_migrate("sqlite::memory:").await.unwrap();
    let store = DatabaseStore::with_master_key(pool.clone(), MasterKey::from_bytes([7u8; 32]));
    store.set_registration_allowed(true).await.unwrap();
    let owner = store
        .register_open_user("owner1", "Owner", "$argon2id$v=19$m=19456,t=2,p=1$f$f")
        .await
        .unwrap();
    let editor = store
        .register_open_user("editor1", "Editor", "$argon2id$v=19$m=19456,t=2,p=1$f$f")
        .await
        .unwrap();
    let owner_ws = store
        .get_workspace_by_slug(&format!("ws-{}", owner.id))
        .await
        .unwrap();
    let shared_ws = Workspace {
        id: WorkspaceId::new(),
        slug: "shared-team".into(),
        display_name: "Shared Team".into(),
        created_at: time::OffsetDateTime::now_utc(),
    };
    store.create_workspace(&shared_ws).await.unwrap();
    for (uid, role) in [(owner.id, "owner"), (editor.id, "editor")] {
        sqlx::query(
            "INSERT INTO workspace_members(workspace_id,user_id,role,active,version,created_at) VALUES($1,$2,$3,1,1,0)",
        )
        .bind(shared_ws.id.to_string())
        .bind(uid.to_string())
        .bind(role)
        .execute(&pool)
        .await
        .unwrap();
    }

    let prod = store
        .create_application_group(owner_ws.id, "prod")
        .await
        .unwrap();
    let shared_group = store
        .create_application_group(shared_ws.id, "team-folder")
        .await
        .unwrap();
    let mut guarded = ssh_app(
        owner_ws.id,
        "shared-guarded",
        json!({
            "experimental_approval": {
                "enabled": true,
                "owner": {"issuer": "veilway:local", "subject": owner.id.to_string()}
            }
        }),
    );
    guarded.owner_user_id = Some(owner.id);
    guarded.created_by = Some(owner.id);
    store
        .create_application_in_group(&guarded, Some(prod.id), &[], Some(owner.id), None)
        .await
        .unwrap();
    let owner_audit = AdminAuthEvent {
        issuer: Some("veilway:local".into()),
        subject: Some(owner.id.to_string()),
        ..audit(owner_ws.id)
    };
    let owner_binding = json!({
        "owner": {"issuer": "veilway:local", "subject": owner.id.to_string()},
        "templates": {"shell": {"template_id": "shell-strict", "version": 1}}
    });
    store
        .update_group_guard(owner_ws.id, prod.id, 0, Some(&owner_binding), &owner_audit)
        .await
        .unwrap();
    store
        .create_application_share(guarded.id, shared_ws.id, owner.id)
        .await
        .unwrap();

    // 1. A shared space cannot reparent or clear a shared application's folder membership
    // to clobber the owner's personal-scope folder guard chain.
    assert_eq!(
        store
            .set_application_group(shared_ws.id, guarded.id, Some(shared_group.id))
            .await
            .unwrap_err()
            .code,
        ErrorCode::CapabilityDenied
    );
    assert_eq!(
        store
            .set_application_group(shared_ws.id, guarded.id, None)
            .await
            .unwrap_err()
            .code,
        ErrorCode::CapabilityDenied
    );
    let chain_after = store
        .application_guard_chain(owner_ws.id, guarded.id)
        .await
        .unwrap();
    assert_eq!(chain_after.len(), 1);
    assert_eq!(chain_after[0].group_id, prod.id);

    // 2. OIDC application/folder cross-principal isolation (preventing wedged guarded apps).
    let oidc_ws = WorkspaceId::new();
    store
        .create_workspace(&Workspace {
            id: oidc_ws,
            slug: "oidc-main".into(),
            display_name: "OIDC".into(),
            created_at: time::OffsetDateTime::now_utc(),
        })
        .await
        .unwrap();
    let folder_unowned = store
        .create_application_group(oidc_ws, "team-a")
        .await
        .unwrap();
    let folder_b = store
        .create_application_group(oidc_ws, "team-b")
        .await
        .unwrap();
    let audit_b = AdminAuthEvent {
        issuer: Some("https://idp-b.example".into()),
        subject: Some("ops".into()),
        ..audit(oidc_ws)
    };
    let binding_b = json!({
        "owner": {"issuer": "https://idp-b.example", "subject": "ops"},
        "templates": {"shell": {"template_id": "shell-strict", "version": 1}},
        "auto_ssh": {"kind": "ssh_restricted", "mode": "controlled", "controlled": {"template": "diagnostic"}}
    });
    store
        .update_group_guard(oidc_ws, folder_b.id, 0, Some(&binding_b), &audit_b)
        .await
        .unwrap();

    let app_in_unowned = ssh_app(
        oidc_ws,
        "oidc-app-a",
        json!({
            "experimental_approval": {
                "enabled": true,
                "owner": {"issuer": "https://idp-a.example", "subject": "ops"}
            }
        }),
    );
    store
        .create_application_in_group(&app_in_unowned, Some(folder_unowned.id), &[], None, None)
        .await
        .unwrap();
    // Admin B (different issuer, same subject "ops") cannot bind a folder guard onto a folder containing Admin A's guarded app.
    assert_eq!(
        store
            .update_group_guard(oidc_ws, folder_unowned.id, 0, Some(&binding_b), &audit_b)
            .await
            .unwrap_err()
            .code,
        ErrorCode::CapabilityDenied
    );
    // Reparenting `folder_unowned` (containing Admin A's guarded app) under Admin B's guarded `folder_b` must also fail.
    assert_eq!(
        store
            .update_application_group(oidc_ws, folder_unowned.id, None, Some(Some(folder_b.id)))
            .await
            .unwrap_err()
            .code,
        ErrorCode::CapabilityDenied
    );
    // Moving an ungrouped guarded app owned by Admin A into Admin B's guarded folder must also fail.
    let ungrouped_a = ssh_app(
        oidc_ws,
        "oidc-ungrouped-a",
        json!({
            "experimental_approval": {
                "enabled": true,
                "owner": {"issuer": "https://idp-a.example", "subject": "ops"}
            }
        }),
    );
    store
        .create_application_in_group(&ungrouped_a, None, &[], None, None)
        .await
        .unwrap();
    assert_eq!(
        store
            .set_application_group(oidc_ws, ungrouped_a.id, Some(folder_b.id))
            .await
            .unwrap_err()
            .code,
        ErrorCode::CapabilityDenied
    );

    // 3. OIDC sync source created under `https://idp-a.example` (`sub = "ops"`) must NOT match
    // a folder `auto_ssh` preset owned by `https://idp-b.example` (`sub = "ops"`).
    let now_dt = time::OffsetDateTime::now_utc();
    let now_epoch = now_dt.unix_timestamp();
    let cred_id = CredentialId::new();
    store
        .create_credential(
            &Credential {
                id: cred_id,
                workspace_id: oidc_ws,
                name: "jms-ssh".into(),
                kind: CredentialKind::Password,
                enabled: true,
                description: None,
                created_by: "user:ops".into(),
                created_at: now_dt,
                updated_at: now_dt,
            },
            &CredentialData::Password {
                username: None,
                password: "pw".into(),
            },
        )
        .await
        .unwrap();
    let src_id = ResourceSyncSourceId::new();
    let create_audit_a = AdminAuthEvent {
        issuer: Some("https://idp-a.example".into()),
        subject: Some("ops".into()),
        action: "resource_sync_source.created".into(),
        ..audit(oidc_ws)
    };
    store
        .create_resource_sync_source(
            &NewResourceSyncSource {
                id: src_id,
                workspace_id: oidc_ws,
                owner_user_id: None,
                created_by: "user:ops".into(),
                name: "OIDC Source A".into(),
                provider_kind: "jumpserver".into(),
                api_base_url: "https://jms.example.com".into(),
                allow_insecure_http: false,
                tls_ca_pem: None,
                gateway_host: "jms.example.com".into(),
                gateway_port: 2222,
                gateway_host_key_sha256: "SHA256:BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB"
                    .into(),
                ssh_credential_id: cred_id,
                totp_credential_id: None,
                access_key_credential_id: None,
                organization_id: Some("org-1".into()),
                organization_name: Some("Org 1".into()),
                root_group_name: None,
                default_enabled: false,
                schedule_enabled: false,
                schedule_interval_minutes: None,
                now_epoch,
            },
            Some(&create_audit_a),
        )
        .await
        .unwrap();
    let (_, lease) = store
        .acquire_resource_sync_lease(oidc_ws, src_id, now_epoch, 60)
        .await
        .unwrap();
    let folders = vec![SourceFolder {
        id: "node-1".into(),
        parent_id: None,
        name: "Nodes".into(),
        path: "Nodes".into(),
    }];
    let mappings = vec![FolderMapping {
        source_node_id: "node-1".into(),
        destination_group_id: Some(folder_b.id),
    }];
    let candidates = vec![SyncedApplicationCandidate {
        external_id: "jms:asset-1:root".into(),
        display_name: "host-1".into(),
        target_host: None,
        target_port: None,
        ssh_user: "ops#root#asset-1".into(),
        primary_folder_segments: vec!["Nodes".into()],
        node_ids: vec!["node-1".into()],
        extra_paths: vec![],
        description: None,
        metadata: json!({}),
    }];
    let mismatched_sync = store
        .commit_resource_sync_snapshot(CommitResourceSyncInput {
            workspace_id: oidc_ws,
            source_id: src_id,
            lease_token: &lease,
            organization_id: Some("org-1".into()),
            organization_name: Some("Org 1".into()),
            save_organization: true,
            candidates: &candidates,
            folders: &folders,
            folder_mappings: Some(&mappings),
            preview: false,
            skipped_count: 0,
            now_epoch,
            audit: Some(&create_audit_a),
        })
        .await;
    assert_eq!(
        mismatched_sync.unwrap_err().code,
        ErrorCode::CapabilityDenied
    );
}
