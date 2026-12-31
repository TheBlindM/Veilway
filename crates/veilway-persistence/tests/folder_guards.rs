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
