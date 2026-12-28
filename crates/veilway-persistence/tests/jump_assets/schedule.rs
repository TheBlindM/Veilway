use super::*;
use veilway_persistence::{JumpSyncPlan, JumpSyncWrite, MasterKey};

#[tokio::test]
async fn only_the_current_lease_can_publish_and_a_restart_preserves_the_plan() {
    let dir = tempfile::tempdir().unwrap();
    let url = format!("sqlite://{}", dir.path().join("test.db").display());
    let open = async || {
        DatabaseStore::with_master_key(
            connect_and_migrate(&url).await.unwrap(),
            MasterKey::from_bytes([43; 32]),
        )
    };
    let (store, app, user) = setup(open().await).await;
    let org = Uuid::new_v4();
    let at = OffsetDateTime::now_utc();
    let key = Credential {
        id: CredentialId::new(),
        kind: CredentialKind::AccessKey,
        workspace_id: app.workspace_id,
        created_by: format!("user:{user}"),
        name: "Inventory sync".into(),
        enabled: true,
        description: None,
        created_at: at,
        updated_at: at,
    };
    let material = || CredentialData::AccessKey {
        id: Uuid::new_v4().to_string(),
        secret: "signing-canary".into(),
    };
    store.create_credential(&key, &material()).await.unwrap();
    let credential = store
        .jump_sync_credential(&app, user, key.id, key.kind)
        .await
        .unwrap();
    let plan = JumpSyncPlan::Set {
        previous: None,
        base_url: "https://gateway.example",
        ca_pem: None,
        http_consent: false,
        upstream_user: Uuid::new_v4(),
        org_name: "Operations",
        interval_minutes: 15,
    };
    store
        .sync_jump_assets_with_credential(
            &app,
            user,
            org,
            &[item()],
            &audit(&app),
            JumpSyncWrite { credential, plan },
        )
        .await
        .unwrap();
    let old = store.list_jump_assets(&app, user).await.unwrap();
    let id = store
        .jump_sync_schedule(app.id, user)
        .await
        .unwrap()
        .unwrap()
        .id;
    drop(store);

    let store = open().await;
    assert_eq!(
        store
            .jump_sync_schedule(app.id, user)
            .await
            .unwrap()
            .unwrap()
            .id,
        id
    );
    assert!(store.due_jump_syncs().await.unwrap().is_empty());
    assert!(
        store
            .claim_jump_sync(app.id, user, id, false)
            .await
            .is_err()
    );
    let first = store.claim_jump_sync(app.id, user, id, true).await.unwrap();
    assert!(store.claim_jump_sync(app.id, user, id, true).await.is_err());
    store.fail_jump_sync(&first, "upstream").await.unwrap();
    let next = store.claim_jump_sync(app.id, user, id, true).await.unwrap();
    assert_eq!(next.last_error.as_deref(), Some("upstream"));
    assert!(!next.paused);
    let commit = async |task: &veilway_persistence::JumpSyncSchedule| {
        store
            .sync_jump_assets_with_credential(
                &app,
                user,
                org,
                &[],
                &audit(&app),
                JumpSyncWrite {
                    credential,
                    plan: JumpSyncPlan::Complete {
                        schedule: task,
                        org_name: "Operations",
                    },
                },
            )
            .await
    };
    assert!(commit(&first).await.is_err());
    assert!(store.jump_sync_claim_active(&next).await.unwrap());
    store
        .unschedule_jump_sync(&app, user, id, &audit(&app))
        .await
        .unwrap();
    assert!(!store.jump_sync_claim_active(&next).await.unwrap());
    assert!(commit(&next).await.is_err());
    assert_eq!(store.list_jump_assets(&app, user).await.unwrap(), old);
    assert!(
        store
            .jump_sync_schedule(app.id, user)
            .await
            .unwrap()
            .is_none()
    );

    // A stale credential revision must also invalidate an in-progress setup.
    store
        .update_user_credential(&key, Some(&material()), user)
        .await
        .unwrap();
    let configure = async |credential| {
        store
            .sync_jump_assets_with_credential(
                &app,
                user,
                org,
                &[item()],
                &audit(&app),
                JumpSyncWrite {
                    credential,
                    plan: JumpSyncPlan::Set {
                        previous: None,
                        base_url: "https://gateway.example",
                        ca_pem: None,
                        http_consent: false,
                        upstream_user: Uuid::new_v4(),
                        org_name: "Operations",
                        interval_minutes: 15,
                    },
                },
            )
            .await
    };
    assert!(configure(credential).await.is_err());
    let credential = store
        .jump_sync_credential(&app, user, key.id, key.kind)
        .await
        .unwrap();
    configure(credential).await.unwrap();
    let id = store
        .jump_sync_schedule(app.id, user)
        .await
        .unwrap()
        .unwrap()
        .id;
    let running = store.claim_jump_sync(app.id, user, id, true).await.unwrap();
    let mut policy = app.policy.clone();
    policy.enabled = false;
    store
        .set_application_policy(app.workspace_id, app.id, &policy, None)
        .await
        .unwrap();
    assert!(!store.jump_sync_claim_active(&running).await.unwrap());
    let paused = store
        .jump_sync_schedule(app.id, user)
        .await
        .unwrap()
        .unwrap();
    assert!(paused.paused);
    assert_eq!(paused.last_error.as_deref(), Some("configuration"));
    store
        .delete_application(app.workspace_id, app.id, None)
        .await
        .unwrap();
    assert!(
        store
            .jump_sync_schedule(app.id, user)
            .await
            .unwrap()
            .is_none()
    );
    store
        .delete_user_credential(app.workspace_id, key.id, user)
        .await
        .unwrap();
}
