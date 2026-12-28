use super::*;
use veilway_persistence::{JumpAsset, JumpAssetChange, JumpAssetSyncResult};

struct Inventory {
    store: DatabaseStore,
    app: Application,
    user: UserId,
}

impl Inventory {
    async fn new() -> Self {
        let (store, app, user) = fixture().await;
        Self { store, app, user }
    }

    async fn sync(&self, rows: &[JumpAssetInput]) -> Result<JumpAssetSyncResult, DomainError> {
        self.store
            .sync_jump_assets(&self.app, self.user, rows, &audit(&self.app))
            .await
    }

    async fn sync_org(
        &self,
        org_id: Uuid,
        rows: &[JumpAssetInput],
    ) -> Result<JumpAssetSyncResult, DomainError> {
        self.store
            .sync_jump_assets_for_org(&self.app, self.user, org_id, rows, &audit(&self.app))
            .await
    }

    async fn manual(&self, row: &JumpAssetInput) {
        self.store
            .upsert_jump_assets(
                &self.app,
                self.user,
                std::slice::from_ref(row),
                &audit(&self.app),
            )
            .await
            .unwrap();
    }

    async fn change(&self, ids: &[Uuid], op: JumpAssetChange<'_>) -> Result<(), DomainError> {
        self.store
            .update_jump_assets(&self.app, self.user, ids, op, &audit(&self.app))
            .await
    }

    async fn rows(&self) -> Vec<JumpAsset> {
        self.store
            .list_jump_assets(&self.app, self.user)
            .await
            .unwrap()
    }

    async fn grant(&self, id: Uuid) -> Result<JumpAsset, DomainError> {
        self.store
            .authorized_jump_asset(self.app.id, self.user, id)
            .await
    }
}

#[tokio::test]
async fn sync_serializes_grant_removal_with_authorized_sends() {
    let inv = Inventory::new().await;
    inv.sync(&[item()]).await.unwrap();
    let id = inv.rows().await[0].id;
    inv.change(&[id], AgentAllowed(true)).await.unwrap();
    let gate = inv.store.operation_barrier();
    let sending = gate.read().await;
    let mut revoke = std::pin::pin!(inv.sync(&[]));
    // The writer has to queue before touching SQLite. Subsequent commands
    // must wait behind it, even if the first send has not finished yet.
    tokio::select! {
        biased;
        _ = &mut revoke => panic!("grant was removed during a send"),
        _ = std::future::ready(()) => {}
    }
    assert!(gate.try_read().is_err());
    assert!(inv.grant(id).await.is_ok());
    drop(sending);
    assert_eq!(revoke.await.unwrap().unavailable, 1);
    assert!(inv.grant(id).await.is_err());
}

fn result(added: usize, updated: usize, unavailable: usize) -> JumpAssetSyncResult {
    JumpAssetSyncResult {
        added,
        updated,
        unavailable,
    }
}

#[tokio::test]
async fn migration_keeps_legacy_rows_manual_and_preserves_their_grants() {
    sqlx::any::install_default_drivers();
    let pool = sqlx::any::AnyPoolOptions::new()
        .max_connections(1)
        .connect("sqlite::memory:")
        .await
        .unwrap();
    let migrations = sqlx::migrate!("./migrations");
    let boundary = migrations
        .iter()
        .find(|m| m.description == "jump asset sync")
        .unwrap()
        .version;
    for migration in migrations.iter().filter(|m| m.version < boundary) {
        sqlx::raw_sql(&migration.sql).execute(&pool).await.unwrap();
    }
    let (store, app, user) = setup(DatabaseStore::new(pool.clone())).await;
    let (id, grant) = (Uuid::new_v4(), Uuid::new_v4());
    sqlx::query(
        "INSERT INTO jump_assets
         (id, application_id, asset_id, account, display_name, address, group_name, favorite, grant_id, last_used_at)
         VALUES ($1, $2, $3, 'deploy', 'legacy', 'db.internal', 'prod', 1, $4, 100)"
    )
    .bind(id.to_string())
    .bind(app.id.to_string())
    .bind(Uuid::new_v4().to_string())
    .bind(grant.to_string())
    .execute(&pool).await.unwrap();
    for migration in migrations.iter().filter(|m| m.version >= boundary) {
        sqlx::raw_sql(&migration.sql).execute(&pool).await.unwrap();
    }
    let db = Inventory { store, app, user };
    assert_eq!(db.sync(&[]).await.unwrap(), result(0, 0, 0));
    let legacy = db.grant(id).await.unwrap();
    assert!(!legacy.synced && !legacy.unavailable && legacy.favorite);
    assert_eq!(legacy.grant_id, Some(grant));
    assert_eq!(legacy.last_used_at, Some(100));
    assert_eq!(legacy.group, "prod");
    assert!(legacy.org_name.is_empty() && legacy.node_paths.is_empty());
}

#[tokio::test]
async fn migration_only_adopts_legacy_api_rows_after_a_matching_snapshot() {
    sqlx::any::install_default_drivers();
    let pool = sqlx::any::AnyPoolOptions::new()
        .max_connections(1)
        .connect("sqlite::memory:")
        .await
        .unwrap();
    let migrations = sqlx::migrate!("./migrations");
    let boundary = migrations
        .iter()
        .find(|m| m.description == "jump asset sync org")
        .unwrap()
        .version;
    for migration in migrations.iter().filter(|m| m.version < boundary) {
        sqlx::raw_sql(&migration.sql).execute(&pool).await.unwrap();
    }
    let (store, app, user) = setup(DatabaseStore::new(pool.clone())).await;
    let (id, grant) = (Uuid::new_v4(), Uuid::new_v4());
    let asset = item();
    sqlx::query(
        "INSERT INTO jump_assets
         (id, application_id, asset_id, account, display_name, address, group_name, grant_id, synced)
         VALUES ($1, $2, $3, $4, $5, $6, 'local group', $7, 1)",
    )
    .bind(id.to_string())
    .bind(app.id.to_string())
    .bind(asset.asset_id.to_string())
    .bind(&asset.account)
    .bind(&asset.name)
    .bind(&asset.address)
    .bind(grant.to_string())
    .execute(&pool).await.unwrap();
    for migration in migrations.iter().filter(|m| m.version >= boundary) {
        sqlx::raw_sql(&migration.sql).execute(&pool).await.unwrap();
    }
    let db = Inventory { store, app, user };
    let org = Uuid::new_v4();
    assert_eq!(db.sync_org(org, &[]).await.unwrap(), result(0, 0, 0));
    let old = db.grant(id).await.unwrap();
    assert_eq!(old.grant_id, Some(grant));
    assert_eq!(old.group, "local group");
    assert!(old.org_name.is_empty() && old.node_paths.is_empty());
    let rows = [asset];
    assert_eq!(db.sync_org(org, &rows).await.unwrap(), result(0, 1, 0));
    assert_eq!(db.sync_org(org, &rows).await.unwrap(), result(0, 0, 0));
    assert_eq!(db.sync(&[]).await.unwrap(), result(0, 0, 0));
    assert_eq!(db.grant(id).await.unwrap(), old);
    assert_eq!(db.sync_org(org, &[]).await.unwrap(), result(0, 0, 1));
    assert!(db.grant(id).await.is_err());
}

#[tokio::test]
async fn folder_changes_keep_preferences_and_are_only_visible_to_authorized_agents() {
    let db = Inventory::new().await;
    let org = Uuid::new_v4();
    let mut rows = [JumpAssetInput {
        org_name: "业务".into(),
        node_paths: vec![
            "/测试/订单".into(),
            "/生产/订单".into(),
            "/生产/订单".into(),
        ],
        ..item()
    }];
    assert_eq!(db.sync_org(org, &rows).await.unwrap(), result(1, 0, 0));
    let listed = db.rows().await;
    assert_eq!(listed.len(), 1);
    let id = listed[0].id;
    let authorized = || db.store.list_agent_jump_assets(&db.app, db.user);
    assert!(authorized().await.unwrap().is_empty());
    for change in [Favorite(true), Group("local"), AgentAllowed(true)] {
        db.change(&[id], change).await.unwrap();
    }
    db.store
        .touch_jump_asset(&db.app, db.user, id)
        .await
        .unwrap();
    let original = db.grant(id).await.unwrap();
    assert_eq!(original.org_name, "业务");
    assert_eq!(original.node_paths, ["/测试/订单", "/生产/订单"]);
    assert_eq!(authorized().await.unwrap(), std::slice::from_ref(&original));
    rows[0].node_paths.reverse();
    assert_eq!(db.sync_org(org, &rows).await.unwrap(), result(0, 0, 0));

    let mut expected = original;
    rows[0].org_name = "事业部".into();
    expected.org_name = rows[0].org_name.clone();
    assert_eq!(db.sync_org(org, &rows).await.unwrap(), result(0, 1, 0));
    assert_eq!(db.grant(id).await.unwrap(), expected);
    for paths in [vec!["/生产/新订单".into()], Vec::new()] {
        rows[0].node_paths = paths.clone();
        expected.node_paths = paths;
        assert_eq!(db.sync_org(org, &rows).await.unwrap(), result(0, 1, 0));
        assert_eq!(db.grant(id).await.unwrap(), expected);
    }
}

#[tokio::test]
async fn manual_import_cannot_forge_or_overwrite_upstream_folders() {
    let db = Inventory::new().await;
    let org = Uuid::new_v4();
    let synced = JumpAssetInput {
        org_name: "org".into(),
        node_paths: vec!["/production/db".into()],
        ..item()
    };
    let manual = JumpAssetInput {
        org_name: "other".into(),
        node_paths: vec!["/fake".into()],
        ..item()
    };
    let base = json!({"asset_id":manual.asset_id, "account":manual.account});
    assert!(serde_json::from_value::<JumpAssetInput>(base.clone()).is_ok());
    for (key, value) in [
        ("org_name", json!("forged")),
        ("node_paths", json!(["/forged"])),
    ] {
        let mut forged = base.clone();
        forged[key] = value;
        assert!(serde_json::from_value::<JumpAssetInput>(forged).is_err());
    }
    db.manual(&manual).await;
    db.sync_org(org, &[synced.clone(), manual.clone()])
        .await
        .unwrap();
    let manual_row = db.rows().await.into_iter().find(|r| !r.synced).unwrap();
    assert!(manual_row.org_name.is_empty() && manual_row.node_paths.is_empty());
    db.manual(&JumpAssetInput {
        asset_id: synced.asset_id,
        account: synced.account.clone(),
        group: "custom".into(),
        ..manual
    })
    .await;
    let row = db.rows().await.into_iter().find(|r| r.synced).unwrap();
    assert_eq!(row.group, "custom");
    assert_eq!(row.org_name, synced.org_name);
    assert_eq!(row.node_paths, synced.node_paths);
    assert_eq!(
        db.sync_org(Uuid::new_v4(), &[]).await.unwrap(),
        result(0, 0, 0)
    );
    assert_eq!(
        db.store.jump_asset(&db.app, db.user, row.id).await.unwrap(),
        row
    );
}

#[tokio::test]
async fn invalid_folder_snapshots_do_not_replace_the_previous_inventory() {
    let db = Inventory::new().await;
    let org = Uuid::new_v4();
    let mut entry = JumpAssetInput {
        node_paths: vec!["/production/api".into()],
        org_name: "org".into(),
        ..item()
    };
    db.sync_org(org, std::slice::from_ref(&entry))
        .await
        .unwrap();
    let before = db.rows().await;
    for paths in [
        vec!["relative".into()],
        vec!["/bad\npath".into()],
        vec!["/parent//child".into()],
        vec![format!("/{}", "a".repeat(4096))],
        vec!["/ok".into(); 129],
        vec![format!("/{}", "a".repeat(4095)); 17],
    ] {
        entry.node_paths = paths;
        assert!(db.sync_org(org, &[item(), entry.clone()]).await.is_err());
    }
    entry.node_paths.clear();
    entry.org_name = "a".repeat(129);
    assert!(db.sync_org(org, &[entry]).await.is_err());
    assert_eq!(db.rows().await, before);
}

#[tokio::test]
async fn withdrawals_are_scoped_to_the_organization_not_the_editable_group() {
    let db = Inventory::new().await;
    let (org_a, org_b) = (Uuid::new_v4(), Uuid::new_v4());
    let (a, b, manual) = (item(), item(), item());
    db.manual(&manual).await;
    assert_eq!(
        db.sync_org(org_a, &[a.clone(), manual.clone()])
            .await
            .unwrap(),
        result(1, 0, 0)
    );
    assert_eq!(
        db.sync_org(org_b, &[b.clone(), manual]).await.unwrap(),
        result(1, 0, 0)
    );
    let ids: Vec<_> = db.rows().await.iter().map(|r| r.id).collect();
    db.change(&ids, Group("same")).await.unwrap();
    db.change(&ids, AgentAllowed(true)).await.unwrap();
    let before = db.rows().await;
    let a_id = before.iter().find(|r| r.asset_id == a.asset_id).unwrap().id;
    let changes = db.store.watch_connection_changes();
    assert_eq!(db.sync_org(org_a, &[]).await.unwrap(), result(0, 0, 1));
    assert!(changes.has_changed().unwrap());
    assert!(db.grant(a_id).await.is_err());
    assert_eq!(db.sync_org(org_a, &[a]).await.unwrap(), result(0, 1, 0));
    assert!(db.grant(a_id).await.is_err());
    for row in before.into_iter().filter(|r| r.id != a_id) {
        assert_eq!(db.grant(row.id).await.unwrap(), row);
        assert_eq!(row.synced, row.asset_id == b.asset_id);
    }
    assert_eq!(db.sync_org(org_b, &[]).await.unwrap(), result(0, 0, 1));
}

#[tokio::test]
async fn conflicting_organizations_reject_the_whole_snapshot_and_preserve_grants() {
    let db = Inventory::new().await;
    let (org_a, org_b) = (Uuid::new_v4(), Uuid::new_v4());
    let a = item();
    db.sync_org(org_a, std::slice::from_ref(&a)).await.unwrap();
    db.sync_org(org_b, &[item()]).await.unwrap();
    let ids: Vec<_> = db.rows().await.iter().map(|r| r.id).collect();
    db.change(&ids, AgentAllowed(true)).await.unwrap();
    let before = db.rows().await;
    let changes = db.store.watch_connection_changes();
    let rows = [
        item(),
        JumpAssetInput {
            name: "wrong organization".into(),
            ..a
        },
    ];
    assert_eq!(
        db.sync_org(org_b, &rows).await.unwrap_err().code,
        ErrorCode::Conflict
    );
    assert_eq!(db.sync(&rows).await.unwrap_err().code, ErrorCode::Conflict);
    assert!(!changes.has_changed().unwrap());
    assert_eq!(db.rows().await, before);
}

#[tokio::test]
async fn matching_accounts_keep_origin_preferences_and_exact_grants() {
    let db = Inventory::new().await;
    let manual = item();
    db.manual(&manual).await;
    let id = db.rows().await[0].id;
    db.change(&[id], AgentAllowed(true)).await.unwrap();
    let before = db.grant(id).await.unwrap();
    let mut incoming = [
        JumpAssetInput {
            name: "renamed".into(),
            group: "upstream".into(),
            ..manual.clone()
        },
        JumpAssetInput {
            account: "deploy".into(),
            ..manual
        },
    ];
    assert_eq!(db.sync(&incoming).await.unwrap(), result(1, 1, 0));
    let after = db.grant(id).await.unwrap();
    assert!(!after.synced && !after.unavailable);
    assert_eq!(after.name, "renamed");
    assert_eq!(after.group, before.group);
    assert_eq!(after.grant_id, before.grant_id);
    let managed = db.rows().await.into_iter().find(|r| r.synced).unwrap();
    assert!(!managed.agent_allowed && !managed.unavailable);
    assert_eq!(managed.asset_id, after.asset_id);
    assert_ne!(managed.account, after.account);
    db.change(&[managed.id], AgentAllowed(true)).await.unwrap();
    db.change(&[managed.id], Group("local")).await.unwrap();
    let authorized = db.grant(managed.id).await.unwrap();
    assert_eq!(db.sync(&incoming).await.unwrap(), result(0, 0, 0));
    incoming[1].address = "db-02.internal".into();
    assert_eq!(db.sync(&incoming).await.unwrap(), result(0, 1, 0));
    let retained = db.grant(managed.id).await.unwrap();
    assert_eq!(retained.address, "db-02.internal");
    assert_eq!(retained.group, "local");
    assert_eq!(retained.grant_id, authorized.grant_id);
    // Only the API-created pair is affected by a complete empty snapshot.
    assert_eq!(db.sync(&[]).await.unwrap(), result(0, 0, 1));
    assert_eq!(db.grant(id).await.unwrap(), after);
    assert!(db.grant(managed.id).await.is_err());
}

#[tokio::test]
async fn withdrawal_blocks_all_direct_paths_and_returning_pairs_need_a_fresh_grant() {
    let db = Inventory::new().await;
    let incoming = [item()];
    db.sync(&incoming).await.unwrap();
    let id = db.rows().await[0].id;
    for change in [Favorite(true), Group("personal"), AgentAllowed(true)] {
        db.change(&[id], change).await.unwrap();
    }
    db.store
        .touch_jump_asset(&db.app, db.user, id)
        .await
        .unwrap();
    let old = db.grant(id).await.unwrap();
    let changes = db.store.watch_connection_changes();
    assert_eq!(db.sync(&[]).await.unwrap(), result(0, 0, 1));
    assert!(changes.has_changed().unwrap());
    assert_eq!(db.sync(&[]).await.unwrap(), result(0, 0, 0));
    let unavailable = db.rows().await.remove(0);
    assert!(unavailable.synced && unavailable.unavailable);
    assert!(!unavailable.agent_allowed && unavailable.grant_id.is_none());
    assert!(unavailable.favorite);
    assert_eq!(unavailable.group, old.group);
    assert_eq!(unavailable.last_used_at, old.last_used_at);
    assert!(db.grant(id).await.is_err());
    assert!(db.store.jump_asset(&db.app, db.user, id).await.is_err());
    assert!(
        db.store
            .touch_jump_asset(&db.app, db.user, id)
            .await
            .is_err()
    );
    assert!(
        db.store
            .list_agent_jump_assets(&db.app, db.user)
            .await
            .unwrap()
            .is_empty()
    );
    assert!(
        db.store
            .list_applications(db.app.workspace_id)
            .await
            .unwrap()[0]
            .connection_sources
            .is_empty()
    );
    db.manual(&incoming[0]).await;
    assert!(db.rows().await[0].unavailable);
    assert!(db.change(&[id], AgentAllowed(true)).await.is_err());
    assert_eq!(db.sync(&incoming).await.unwrap(), result(0, 1, 0));
    let restored = db.store.jump_asset(&db.app, db.user, id).await.unwrap();
    assert!(restored.synced && !restored.unavailable && restored.favorite);
    assert!(db.grant(id).await.is_err());
    db.change(&[id], AgentAllowed(true)).await.unwrap();
    assert_ne!(db.grant(id).await.unwrap().grant_id, old.grant_id);
}

#[tokio::test]
async fn invalid_or_unaudited_snapshots_leave_every_previous_row_and_grant_untouched() {
    let db = Inventory::new().await;
    let applied = audit(&db.app);
    db.store
        .sync_jump_assets(&db.app, db.user, &[item()], &applied)
        .await
        .unwrap();
    let id = db.rows().await[0].id;
    db.change(&[id], AgentAllowed(true)).await.unwrap();
    let old = db.grant(id).await.unwrap();
    let changes = db.store.watch_connection_changes();
    let valid = item();
    let invalid = JumpAssetInput {
        account: "bad#name".into(),
        ..item()
    };
    assert!(db.sync(&[valid.clone(), invalid]).await.is_err());
    assert!(db.sync(&[valid.clone(), valid]).await.is_err());
    assert!(db.sync(&vec![item(); 10_001]).await.is_err());
    // Reusing an audit ID forces failure after insertion and withdrawal.
    assert!(
        db.store
            .sync_jump_assets(&db.app, db.user, &[item()], &applied)
            .await
            .is_err()
    );
    assert!(
        db.store
            .sync_jump_assets(&db.app, UserId::new(), &[], &audit(&db.app))
            .await
            .is_err()
    );
    assert!(!changes.has_changed().unwrap());
    assert_eq!(db.rows().await, vec![old]);
}

#[tokio::test]
async fn snapshots_are_local_to_the_current_application_and_endpoint() {
    let db = Inventory::new().await;
    let mut other = Inventory {
        store: db.store.clone(),
        user: db.user,
        app: db.app.clone(),
    };
    other.app.id = ConnectorId::new();
    other.app.name = "Other".into();
    other
        .store
        .create_application(&other.app, Some(other.user), None)
        .await
        .unwrap();
    let rows = [JumpAssetInput {
        org_name: "original".into(),
        node_paths: vec!["/prod/orders".into()],
        ..item()
    }];
    let org = Uuid::new_v4();
    db.sync_org(org, &rows).await.unwrap();
    other.sync_org(org, &rows).await.unwrap();
    let id = other.rows().await[0].id;
    other.change(&[id], AgentAllowed(true)).await.unwrap();
    let original = other.grant(id).await.unwrap();
    db.sync_org(org, &[]).await.unwrap();
    assert_eq!(other.grant(id).await.unwrap(), original);
    let mut edit = other.app.clone();
    edit.config["host"] = json!("new.example");
    let saved = other
        .store
        .update_application(&edit, Some(other.app.config_version), None)
        .await
        .unwrap();
    assert_eq!(
        other.sync_org(org, &rows).await.unwrap_err().code,
        ErrorCode::Conflict
    );
    other.app = saved;
    let moved = other.rows().await.remove(0);
    assert_ne!(moved.id, id);
    assert!(moved.unavailable && !moved.agent_allowed);
    assert!(moved.org_name.is_empty() && moved.node_paths.is_empty());
    // The replacement endpoint can independently establish a different scope.
    let new_org = Uuid::new_v4();
    assert_eq!(
        other.sync_org(new_org, &rows).await.unwrap(),
        result(0, 1, 0)
    );
    assert_eq!(other.sync_org(org, &[]).await.unwrap(), result(0, 0, 0));
    assert!(!other.rows().await[0].agent_allowed);
}

#[tokio::test]
async fn concurrent_grant_cannot_override_a_withdrawal() {
    let db = Inventory::new().await;
    db.sync(&[item()]).await.unwrap();
    let ids = [db.rows().await[0].id];
    let (sync, grant) = tokio::join!(db.sync(&[]), db.change(&ids, AgentAllowed(true)));
    assert_eq!(sync.unwrap(), result(0, 0, 1));
    if let Err(error) = grant {
        assert_eq!(error.code, ErrorCode::ResourceNotFound);
    }
    let row = db.rows().await.remove(0);
    assert!(row.unavailable && !row.agent_allowed && row.grant_id.is_none());
}

#[tokio::test]
async fn complete_ten_thousand_row_snapshot_is_idempotent() {
    let db = Inventory::new().await;
    let rows: Vec<_> = (0..10_000).map(|_| item()).collect();
    assert_eq!(db.sync(&rows).await.unwrap(), result(10_000, 0, 0));
    assert_eq!(db.sync(&rows).await.unwrap(), result(0, 0, 0));
}
