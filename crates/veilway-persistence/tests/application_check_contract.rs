use std::collections::BTreeMap;
use time::OffsetDateTime;
use veilway_domain::*;
use veilway_persistence::{DatabaseStore, MasterKey, connect_and_migrate};

#[tokio::test]
async fn an_old_check_cannot_mark_an_application_ready_after_credential_disable() {
    let store = DatabaseStore::with_master_key(
        connect_and_migrate("sqlite::memory:").await.unwrap(),
        MasterKey::from_bytes([7; 32]),
    );
    let now = OffsetDateTime::now_utc();
    let workspace = Workspace {
        id: WorkspaceId::new(),
        slug: "check-contract".into(),
        display_name: "Checks".into(),
        created_at: now,
    };
    store.create_workspace(&workspace).await.unwrap();
    let credential = Credential {
        id: CredentialId::new(),
        workspace_id: workspace.id,
        name: "check-key".into(),
        kind: CredentialKind::Password,
        enabled: true,
        description: None,
        created_by: "user:fixture".into(),
        created_at: now,
        updated_at: now,
    };
    store
        .create_credential(
            &credential,
            &CredentialData::Password {
                username: None,
                password: "fixture-password".into(),
            },
        )
        .await
        .unwrap();
    let application = Application {
        id: ConnectorId::new(),
        workspace_id: workspace.id,
        name: "Checked SSH".into(),
        type_id: "ssh-tunnel".into(),
        config_schema_version: 1,
        config: serde_json::json!({"host":"ssh.internal","port":22}),
        credential_bindings: BTreeMap::from([(
            "primary".into(),
            format!("cred_{}", credential.id),
        )]),
        network_bindings: BTreeMap::new(),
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
        .create_application(&application, None, None)
        .await
        .unwrap();
    let versions = store
        .application_credential_versions(&application)
        .await
        .unwrap();
    store
        .set_credential_enabled(workspace.id, credential.id, None, false)
        .await
        .unwrap();
    let result = store
        .set_checked_application_connection_state(
            workspace.id,
            application.id,
            1,
            Some(&versions),
            ApplicationConnectionState::Connected {
                checked_config_version: 1,
                checked_at: now,
                latency_ms: None,
                message: None,
            },
        )
        .await;
    assert_eq!(result.unwrap_err().code, ErrorCode::CredentialDisabled);
    let current = store
        .get_application(workspace.id, application.id)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(current.connection_state, ApplicationConnectionState::Draft);
    store
        .set_credential_enabled(workspace.id, credential.id, None, true)
        .await
        .unwrap();
    let old = store
        .set_checked_application_connection_state(
            workspace.id,
            application.id,
            1,
            Some(&versions),
            ApplicationConnectionState::Connected {
                checked_config_version: 1,
                checked_at: now,
                latency_ms: None,
                message: None,
            },
        )
        .await;
    assert_eq!(old.unwrap_err().code, ErrorCode::Conflict);
    let fresh = store
        .application_credential_versions(&application)
        .await
        .unwrap();
    store
        .set_checked_application_connection_state(
            workspace.id,
            application.id,
            1,
            Some(&fresh),
            ApplicationConnectionState::Connected {
                checked_config_version: 1,
                checked_at: now,
                latency_ms: Some(42),
                message: None,
            },
        )
        .await
        .unwrap();
    let checked = store
        .get_application(workspace.id, application.id)
        .await
        .unwrap()
        .unwrap();
    assert!(matches!(
        checked.connection_state,
        ApplicationConnectionState::Connected {
            latency_ms: Some(42),
            ..
        }
    ));
}
