//! Inventory and grant behavior through the same store used by the gateway.
use serde_json::json;
use time::OffsetDateTime;
use uuid::Uuid;
use veilway_domain::*;
use veilway_persistence::{
    AdminAuthEvent, DatabaseStore, JumpAssetChange::*, JumpAssetInput, connect_and_migrate,
};

#[path = "jump_assets/schedule.rs"]
mod schedule;

#[path = "jump_assets/sync.rs"]
mod sync;

async fn fixture() -> (DatabaseStore, Application, UserId) {
    let store = DatabaseStore::new(connect_and_migrate("sqlite::memory:").await.unwrap());
    setup(store).await
}

async fn setup(store: DatabaseStore) -> (DatabaseStore, Application, UserId) {
    let user = store
        .initialize_local_user("owner", "Owner", "$argon2id$fixture")
        .await
        .unwrap()
        .id;
    let workspace = store
        .get_workspace_by_slug(&format!("ws-{user}"))
        .await
        .unwrap();
    let now = OffsetDateTime::now_utc();
    let app = Application {
        id: ConnectorId::new(),
        workspace_id: workspace.id,
        name: "KoKo".into(),
        type_id: "ssh-tunnel".into(),
        config_schema_version: 1,
        config: json!({
            "user":"alice", "host":"jump.example", "port":2222, "profile":"jumpserver",
            "jumpserver":{"mode":"inventory"}, "interactive_auth":"require_input",
            "authentication":"password","host_key_sha256":"SHA256:fixture"
        }),
        credential_bindings: Default::default(),
        network_bindings: Default::default(),
        operations: vec!["ssh.connect".into()],
        policy: ApplicationPolicy {
            enabled: true,
            max_duration_seconds: 30,
        },
        config_version: 1,
        connection_state: ApplicationConnectionState::Connected {
            checked_config_version: 1,
            checked_at: now,
            latency_ms: None,
            message: None,
        },
        legacy_kind: None,
        owner_user_id: Some(user),
        created_by: Some(user),
        created_at: now,
        updated_at: now,
    };
    store
        .create_application(&app, Some(user), None)
        .await
        .unwrap();
    (store, app, user)
}

fn audit(app: &Application) -> AdminAuthEvent {
    AdminAuthEvent {
        id: Uuid::new_v4().to_string(),
        issuer: Some("veilway:local".into()),
        subject: app.owner_user_id.map(|u| u.to_string()),
        session_id: None,
        action: "ssh.inventory.update".into(),
        outcome: "success".into(),
        method: Some("PATCH".into()),
        route: Some(format!("/applications/{}/jump-assets", app.id)),
        request_id: Uuid::new_v4().to_string(),
        occurred_at: OffsetDateTime::now_utc().unix_timestamp(),
        workspace_id: Some(app.workspace_id),
        capability_id: None,
    }
}

fn item() -> JumpAssetInput {
    JumpAssetInput {
        asset_id: Uuid::new_v4(),
        name: "prod-db".into(),
        address: "db.internal".into(),
        account: "ops".into(),
        group: "db".into(),
        org_name: String::new(),
        node_paths: Vec::new(),
    }
}

#[tokio::test]
async fn imports_keep_permissions_per_account_and_never_restore_revoked_generations() {
    let (store, app, user) = fixture().await;
    let mut rows = (0..499).map(|_| item()).collect::<Vec<_>>();
    rows.push(JumpAssetInput {
        account: "deploy".into(),
        ..rows[0].clone()
    });
    store
        .upsert_jump_assets(&app, user, &rows, &audit(&app))
        .await
        .unwrap();
    let all = store.list_jump_assets(&app, user).await.unwrap();
    assert_eq!(all.len(), 500);
    assert!(all.iter().all(|r| !r.agent_allowed && r.grant_id.is_none()));
    assert!(
        store
            .list_agent_jump_assets(&app, user)
            .await
            .unwrap()
            .is_empty()
    );
    let id = all.iter().find(|r| r.account == "deploy").unwrap().id;
    assert!(store.authorized_jump_asset(app.id, user, id).await.is_err());
    store
        .update_jump_assets(&app, user, &[id], AgentAllowed(true), &audit(&app))
        .await
        .unwrap();
    let original = store.authorized_jump_asset(app.id, user, id).await.unwrap();
    assert!(original.grant_id.is_some());
    store
        .update_jump_assets(&app, user, &[id], AgentAllowed(true), &audit(&app))
        .await
        .unwrap();
    assert_eq!(
        store
            .authorized_jump_asset(app.id, user, id)
            .await
            .unwrap()
            .grant_id,
        original.grant_id
    );
    assert!(
        serde_json::to_value(&original)
            .unwrap()
            .get("grant_id")
            .is_none()
    );
    store
        .update_jump_assets(&app, user, &[id], Favorite(true), &audit(&app))
        .await
        .unwrap();
    store.touch_jump_asset(&app, user, id).await.unwrap();
    let reimport = JumpAssetInput {
        name: "renamed".into(),
        group: "qa".into(),
        ..rows.pop().unwrap()
    };
    store
        .upsert_jump_assets(&app, user, &[reimport], &audit(&app))
        .await
        .unwrap();
    let changed = store.jump_asset(&app, user, id).await.unwrap();
    assert_eq!(changed.name, "renamed");
    assert_eq!(changed.group, "qa");
    assert!(changed.favorite && changed.last_used_at.is_some());
    assert_eq!(changed.grant_id, original.grant_id);
    assert_eq!(
        store.list_agent_jump_assets(&app, user).await.unwrap(),
        vec![changed]
    );
    let mut changes = store.watch_connection_changes();
    store
        .update_jump_assets(&app, user, &[id], AgentAllowed(false), &audit(&app))
        .await
        .unwrap();
    assert!(changes.has_changed().unwrap());
    changes.borrow_and_update();
    assert!(store.authorized_jump_asset(app.id, user, id).await.is_err());
    store
        .update_jump_assets(&app, user, &[id], AgentAllowed(true), &audit(&app))
        .await
        .unwrap();
    assert_ne!(
        store
            .authorized_jump_asset(app.id, user, id)
            .await
            .unwrap()
            .grant_id,
        original.grant_id
    );
    let ids = all.iter().map(|r| r.id).collect::<Vec<_>>();
    store
        .update_jump_assets(&app, user, &ids, Group("platform"), &audit(&app))
        .await
        .unwrap();
    assert!(
        store
            .list_jump_assets(&app, user)
            .await
            .unwrap()
            .iter()
            .all(|r| r.group == "platform")
    );
    store
        .update_jump_assets(&app, user, &ids, Delete, &audit(&app))
        .await
        .unwrap();
    assert!(store.jump_asset(&app, user, id).await.is_err());
    let events = store.list_admin_auth_events(None, None, 100).await.unwrap();
    assert_eq!(
        events
            .iter()
            .filter(|e| e.action == "ssh.inventory.update")
            .count(),
        9
    );
    assert!(
        !serde_json::to_string(&events)
            .unwrap()
            .contains("db.internal")
    );
}

#[tokio::test]
async fn malformed_imports_and_failed_audits_roll_back_the_entire_batch() {
    let (store, app, user) = fixture().await;
    let valid = item();
    for bad in [
        valid.clone(),
        JumpAssetInput {
            account: "root#bad".into(),
            ..item()
        },
        JumpAssetInput {
            asset_id: Uuid::nil(),
            ..item()
        },
        JumpAssetInput {
            name: "hidden\u{202e}".into(),
            ..item()
        },
        JumpAssetInput {
            group: "a".repeat(65),
            ..item()
        },
    ] {
        assert!(
            store
                .upsert_jump_assets(&app, user, &[valid.clone(), bad], &audit(&app))
                .await
                .is_err()
        );
    }
    assert!(
        serde_json::from_value::<JumpAssetInput>(json!({
            "asset_id":valid.asset_id,"account":"root","agent_allowed":true
        }))
        .is_err()
    );
    assert!(
        store
            .upsert_jump_assets(&app, user, &vec![item(); 1001], &audit(&app))
            .await
            .is_err()
    );
    assert!(store.list_jump_assets(&app, user).await.unwrap().is_empty());
    let event = audit(&app);
    store
        .upsert_jump_assets(&app, user, &[valid], &event)
        .await
        .unwrap();
    let row = store.list_jump_assets(&app, user).await.unwrap().remove(0);
    assert!(
        store
            .update_jump_assets(&app, user, &[row.id], AgentAllowed(true), &event)
            .await
            .is_err()
    );
    assert_eq!(store.jump_asset(&app, user, row.id).await.unwrap(), row);
}

#[tokio::test]
async fn ownership_and_parent_boundaries_apply_to_every_read_and_write() {
    let (store, app, user) = fixture().await;
    let other = store
        .create_local_user("other", "Other", "$argon2id$fixture", false)
        .await
        .unwrap()
        .id;
    let mut second = app.clone();
    second.name = "Other".into();
    second.id = ConnectorId::new();
    store
        .create_application(&second, Some(user), None)
        .await
        .unwrap();
    for target in [&app, &second] {
        store
            .upsert_jump_assets(target, user, &[item()], &audit(target))
            .await
            .unwrap();
    }
    let id = store.list_jump_assets(&app, user).await.unwrap()[0].id;
    let other_id = store.list_jump_assets(&second, user).await.unwrap()[0].id;
    assert!(
        store
            .update_jump_assets(
                &app,
                user,
                &[id, other_id],
                AgentAllowed(true),
                &audit(&app)
            )
            .await
            .is_err()
    );
    assert!(
        !store
            .jump_asset(&app, user, id)
            .await
            .unwrap()
            .agent_allowed
    );
    store
        .update_jump_assets(&app, user, &[id], AgentAllowed(true), &audit(&app))
        .await
        .unwrap();
    assert!(store.list_jump_assets(&app, other).await.is_err());
    assert!(store.list_agent_jump_assets(&app, other).await.is_err());
    assert!(
        store
            .upsert_jump_assets(&app, other, &[item()], &audit(&app))
            .await
            .is_err()
    );
    for (target, actor) in [(&app, other), (&second, user)] {
        assert!(store.jump_asset(target, actor, id).await.is_err());
        assert!(
            store
                .authorized_jump_asset(target.id, actor, id)
                .await
                .is_err()
        );
        assert!(store.touch_jump_asset(target, actor, id).await.is_err());
        assert!(
            store
                .update_jump_assets(target, actor, &[id], Delete, &audit(target))
                .await
                .is_err()
        );
    }
    store
        .delete_application(app.workspace_id, app.id, None)
        .await
        .unwrap();
    store
        .create_application(&app, Some(user), None)
        .await
        .unwrap();
    assert!(store.list_jump_assets(&app, user).await.unwrap().is_empty());
    assert!(store.jump_asset(&second, user, other_id).await.is_ok());
}

#[tokio::test]
async fn endpoint_changes_revoke_grants_and_stale_selection_cannot_regrant() {
    let (store, mut app, user) = fixture().await;
    store
        .upsert_jump_assets(&app, user, &[item(), item()], &audit(&app))
        .await
        .unwrap();
    for (field, value) in [
        ("host", json!("jump.example.org")),
        ("port", json!(2200)),
        ("route", json!({"jump_hosts":[]})),
        ("host_key_sha256", json!("SHA256:changed")),
        ("user", json!("bob")),
        ("authentication", json!("private_key")),
    ] {
        let old = store.list_jump_assets(&app, user).await.unwrap();
        let id = old[0].id;
        store
            .update_jump_assets(&app, user, &[id], AgentAllowed(true), &audit(&app))
            .await
            .unwrap();
        let mut edit = app.clone();
        edit.config[field] = value;
        let saved = store
            .update_application(&edit, Some(app.config_version), None)
            .await
            .unwrap();
        let current = store.list_jump_assets(&saved, user).await.unwrap();
        assert_eq!(current.len(), 2);
        assert!(current.iter().all(|row| !row.agent_allowed), "{field}");
        if matches!(field, "host" | "port" | "user" | "route") {
            for row in old {
                assert!(store.jump_asset(&saved, user, row.id).await.is_err());
                assert!(
                    store
                        .update_jump_assets(
                            &saved,
                            user,
                            &[row.id],
                            AgentAllowed(true),
                            &audit(&saved)
                        )
                        .await
                        .is_err()
                );
                assert!(
                    current
                        .iter()
                        .any(|r| r.asset_id == row.asset_id && r.account == row.account)
                );
            }
        } else {
            assert!(store.jump_asset(&saved, user, id).await.is_ok());
        }
        assert!(
            store
                .update_jump_assets(&app, user, &[id], AgentAllowed(true), &audit(&app))
                .await
                .is_err()
        );
        app = saved;
    }
    let id = store.list_jump_assets(&app, user).await.unwrap()[0].id;
    store
        .update_jump_assets(&app, user, &[id], AgentAllowed(true), &audit(&app))
        .await
        .unwrap();
    let mut invalid = app.clone();
    invalid.config["user"] = json!("x".repeat(25));
    assert!(
        store
            .update_application(&invalid, Some(app.config_version), None)
            .await
            .is_err()
    );
    app.name = "Renamed".into();
    let saved = store
        .update_application(&app, Some(app.config_version), None)
        .await
        .unwrap();
    assert!(
        store
            .jump_asset(&saved, user, id)
            .await
            .unwrap()
            .agent_allowed
    );
}

#[tokio::test]
async fn simultaneous_retarget_and_grant_cannot_authorize_the_new_server() {
    let (store, app, user) = fixture().await;
    store
        .upsert_jump_assets(&app, user, &[item()], &audit(&app))
        .await
        .unwrap();
    let id = store.list_jump_assets(&app, user).await.unwrap()[0].id;
    let mut edit = app.clone();
    edit.config["host"] = json!("new-koko.example");
    let event = audit(&app);
    let ids = [id];
    let (changed, granted) = tokio::join!(
        store.update_application(&edit, Some(app.config_version), None),
        store.update_jump_assets(&app, user, &ids, AgentAllowed(true), &event),
    );
    let current = changed.unwrap();
    if let Err(reason) = granted {
        assert_eq!(reason.code, ErrorCode::Conflict);
    }
    let rows = store.list_jump_assets(&current, user).await.unwrap();
    assert_eq!(rows.len(), 1);
    assert_ne!(rows[0].id, id);
    assert!(!rows[0].agent_allowed);
}

#[tokio::test]
async fn inventory_writes_and_agent_reads_recheck_the_live_parent_application() {
    let (store, app, user) = fixture().await;
    let mut menu = app.clone();
    menu.id = ConnectorId::new();
    menu.name = "Menu".into();
    menu.config["jumpserver"]["mode"] = json!("menu");
    store
        .create_application(&menu, Some(user), None)
        .await
        .unwrap();
    // Substituting an inventory profile in the caller snapshot cannot turn
    // an existing menu-only application into an inventory.
    menu.config = app.config.clone();
    assert!(
        store
            .upsert_jump_assets(&menu, user, &[item()], &audit(&menu))
            .await
            .is_err()
    );
    store
        .upsert_jump_assets(&app, user, &[item()], &audit(&app))
        .await
        .unwrap();
    let id = store.list_jump_assets(&app, user).await.unwrap()[0].id;
    store
        .update_jump_assets(&app, user, &[id], AgentAllowed(true), &audit(&app))
        .await
        .unwrap();
    let mut disabled = app.policy.clone();
    disabled.enabled = false;
    store
        .set_application_policy(app.workspace_id, app.id, &disabled, None)
        .await
        .unwrap();
    assert!(store.authorized_jump_asset(app.id, user, id).await.is_err());
    assert!(store.list_agent_jump_assets(&app, user).await.is_err());
    assert!(store.jump_asset(&app, user, id).await.is_ok());
    store
        .set_application_policy(app.workspace_id, app.id, &app.policy, None)
        .await
        .unwrap();
    store
        .set_application_connection_state(
            app.workspace_id,
            app.id,
            app.config_version,
            ApplicationConnectionState::Draft,
        )
        .await
        .unwrap();
    assert!(store.authorized_jump_asset(app.id, user, id).await.is_err());
}
