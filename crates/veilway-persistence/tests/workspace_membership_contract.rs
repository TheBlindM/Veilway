#[path = "support/postgres.rs"]
mod postgres;
// Public account/workspace membership contracts; no HTTP or private row assertions.
use veilway_domain::{
    JoinSettingsUpdate, JoinStatus, User, UserId, Workspace, WorkspaceId, WorkspaceRole,
};
use veilway_persistence::{DatabaseStore, MasterKey, connect_and_migrate};

/// Join the workspace through the same door a link holder uses, then return the
/// created account. The owner issues a fresh code with the desired role first.
async fn add_member(
    store: &DatabaseStore,
    ws: WorkspaceId,
    owner: UserId,
    username: &str,
    role: WorkspaceRole,
) -> User {
    let current = store.workspace_join_settings(ws, owner).await.unwrap();
    store
        .update_workspace_join_settings(
            ws,
            owner,
            JoinSettingsUpdate {
                require_approval: false,
                discoverable: false,
                member_limit: 0,
                link_ttl_seconds: 3600,
                invite_role: role,
                version: current.version,
            },
        )
        .await
        .unwrap();
    let settings = store
        .rotate_workspace_invite_code(ws, owner, "0123456789abcdef")
        .await
        .unwrap();
    let code = settings.invite_code.expect("a joining code");
    let (user, outcome) = store
        .register_with_join_code(&code, username, username, "$argon2id$fixture")
        .await
        .unwrap();
    assert_eq!(outcome.status, JoinStatus::Member);
    user
}

#[tokio::test]
async fn setup_and_invite_registration_each_create_a_personal_scope() {
    let store = DatabaseStore::with_master_key(
        connect_and_migrate("sqlite::memory:").await.unwrap(),
        MasterKey::from_bytes([42; 32]),
    );
    let owner = store
        .initialize_local_user("owner", "Owner", "$argon2id$fixture")
        .await
        .unwrap();
    let personal = store.user_workspaces(owner.id).await.unwrap();
    assert!(
        personal
            .iter()
            .any(|ws| ws.slug == format!("ws-{}", owner.id)),
        "first account needs its own personal scope before creating any shared space"
    );
    let shared = Workspace {
        id: WorkspaceId::new(),
        slug: "team".into(),
        display_name: "Team".into(),
        created_at: time::OffsetDateTime::now_utc(),
    };
    store
        .create_user_workspace(&shared, owner.id)
        .await
        .unwrap();
    let member = add_member(
        &store,
        shared.id,
        owner.id,
        "invited",
        WorkspaceRole::Member,
    )
    .await;
    let scopes = store.user_workspaces(member.id).await.unwrap();
    assert!(
        scopes
            .iter()
            .any(|ws| ws.slug == format!("ws-{}", member.id)),
        "joining a space during signup must also create an independent personal scope"
    );
    assert!(scopes.iter().any(|ws| ws.id == shared.id));
}

#[tokio::test]
async fn first_account_owns_existing_workspaces_and_initialization_is_single_use() {
    account_initialization_contract("sqlite::memory:").await;
}

async fn account_initialization_contract(url: &str) {
    let pool = connect_and_migrate(url).await.unwrap();
    let store = DatabaseStore::with_master_key(pool, MasterKey::from_bytes([42; 32]));
    let workspace = Workspace {
        id: WorkspaceId::new(),
        slug: "shared".into(),
        display_name: "Shared".into(),
        created_at: time::OffsetDateTime::now_utc(),
    };
    store.create_workspace(&workspace).await.unwrap();
    let account = store
        .initialize_local_user("owner", "Owner", "$argon2id$fixture")
        .await
        .unwrap();
    assert_eq!(
        store
            .workspace_member(workspace.id, account.id)
            .await
            .unwrap()
            .role,
        WorkspaceRole::Owner
    );
    assert_eq!(store.user_workspaces(account.id).await.unwrap().len(), 2);
    assert!(
        store
            .initialize_local_user("intruder", "Other", "$argon2id$fixture")
            .await
            .is_err()
    );
    assert!(
        serde_json::to_string(&account)
            .unwrap()
            .find("argon2")
            .is_none()
    );
}

#[tokio::test]
async fn upgrading_a_pre_username_database_keeps_legacy_handles_and_backfills_settings() {
    sqlx::any::install_default_drivers();
    let pool = sqlx::any::AnyPoolOptions::new()
        .max_connections(1)
        .connect("sqlite::memory:")
        .await
        .unwrap();
    let migrations = sqlx::migrate!("./migrations");
    for migration in migrations.iter().filter(|m| m.version < 33) {
        sqlx::raw_sql(&migration.sql).execute(&pool).await.unwrap();
    }
    let user_id = UserId::new();
    let workspace_id = WorkspaceId::new();
    sqlx::query("INSERT INTO local_users(id,email,display_name,password_hash,active,platform_admin,created_at) VALUES($1,$2,$3,$4,1,1,0)")
        .bind(user_id.to_string())
        .bind("legacy@example.com")
        .bind("Legacy")
        .bind("$argon2id$fixture")
        .execute(&pool)
        .await
        .unwrap();
    sqlx::query("INSERT INTO workspaces(id,slug,display_name,created_at) VALUES($1,$2,$3,$4)")
        .bind(workspace_id.to_string())
        .bind("legacy")
        .bind("Legacy")
        .bind("2026-01-01T00:00:00Z")
        .execute(&pool)
        .await
        .unwrap();
    sqlx::query("INSERT INTO workspace_members(workspace_id,user_id,role,active,version,created_at) VALUES($1,$2,'owner',1,1,0)")
        .bind(workspace_id.to_string())
        .bind(user_id.to_string())
        .execute(&pool)
        .await
        .unwrap();

    for migration in migrations.iter().filter(|m| m.version >= 33) {
        sqlx::raw_sql(&migration.sql).execute(&pool).await.unwrap();
    }

    let store = DatabaseStore::new(pool);
    // The historical handle is preserved verbatim and still signs in.
    let (legacy, _) = store
        .local_password_record("legacy@example.com")
        .await
        .unwrap()
        .unwrap();
    assert_eq!(legacy.username, "legacy@example.com");
    // Existing workspaces receive conservative joining defaults.
    let settings = store
        .workspace_join_settings(workspace_id, legacy.id)
        .await
        .unwrap();
    assert!(settings.invite_code.is_none());
    assert!(!settings.require_approval);
    assert!(!settings.discoverable);
    assert_eq!(settings.member_limit, 0);
    assert_eq!(settings.member_count, 1);
}

#[tokio::test]
async fn a_join_code_creates_membership_and_only_the_owner_rotates_it() {
    let pool = connect_and_migrate("sqlite::memory:").await.unwrap();
    let store = DatabaseStore::with_master_key(pool, MasterKey::from_bytes([42; 32]));
    let ws = Workspace {
        id: WorkspaceId::new(),
        slug: "team".into(),
        display_name: "Team".into(),
        created_at: time::OffsetDateTime::now_utc(),
    };
    store.create_workspace(&ws).await.unwrap();
    let owner = store
        .initialize_local_user("owner", "Owner", "$argon2id$fixture")
        .await
        .unwrap();
    let reader = add_member(&store, ws.id, owner.id, "reader", WorkspaceRole::Member).await;
    assert_eq!(
        store.workspace_member(ws.id, reader.id).await.unwrap().role,
        WorkspaceRole::Member
    );
    let scopes = store.user_workspaces(reader.id).await.unwrap();
    assert_eq!(scopes.len(), 2);
    assert!(
        scopes
            .iter()
            .any(|scope| scope.slug == format!("ws-{}", reader.id))
    );
    assert!(
        store
            .require_workspace_role(ws.id, reader.id, WorkspaceRole::Editor)
            .await
            .is_err()
    );
    assert!(
        store
            .rotate_workspace_invite_code(ws.id, reader.id, "ffffffffffffffff")
            .await
            .is_err()
    );
    // A handle is unique across the installation, so the same person cannot
    // register a second account through the same code.
    assert!(
        store
            .register_with_join_code("0123456789abcdef", "reader", "Again", "$argon2id$fixture")
            .await
            .is_err()
    );
}

#[tokio::test]
async fn approval_gate_queues_requests_until_the_owner_approves_and_limits_capacity() {
    let pool = connect_and_migrate("sqlite::memory:").await.unwrap();
    let store = DatabaseStore::with_master_key(pool, MasterKey::from_bytes([42; 32]));
    let ws = Workspace {
        id: WorkspaceId::new(),
        slug: "gated".into(),
        display_name: "Gated".into(),
        created_at: time::OffsetDateTime::now_utc(),
    };
    store.create_workspace(&ws).await.unwrap();
    let owner = store
        .initialize_local_user("owner", "Owner", "$argon2id$fixture")
        .await
        .unwrap();
    let current = store
        .workspace_join_settings(ws.id, owner.id)
        .await
        .unwrap();
    store
        .update_workspace_join_settings(
            ws.id,
            owner.id,
            JoinSettingsUpdate {
                require_approval: true,
                discoverable: true,
                member_limit: 2,
                link_ttl_seconds: 3600,
                invite_role: WorkspaceRole::Editor,
                version: current.version,
            },
        )
        .await
        .unwrap();
    store
        .rotate_workspace_invite_code(ws.id, owner.id, "0123456789abcdef")
        .await
        .unwrap();

    let (newcomer, outcome) = store
        .register_with_join_code(
            "0123456789abcdef",
            "newcomer",
            "Newcomer",
            "$argon2id$fixture",
        )
        .await
        .unwrap();
    assert_eq!(outcome.status, JoinStatus::Pending);
    assert!(store.workspace_member(ws.id, newcomer.id).await.is_err());

    let requests = store.list_join_requests(ws.id, owner.id).await.unwrap();
    assert_eq!(requests.len(), 1);
    assert_eq!(requests[0].user.username, "newcomer");
    assert_eq!(requests[0].role, WorkspaceRole::Editor);
    // Only the owner may review requests.
    assert!(
        store
            .decide_join_request(ws.id, newcomer.id, &requests[0].id, true)
            .await
            .is_err()
    );
    store
        .decide_join_request(ws.id, owner.id, &requests[0].id, true)
        .await
        .unwrap();
    assert_eq!(
        store
            .workspace_member(ws.id, newcomer.id)
            .await
            .unwrap()
            .role,
        WorkspaceRole::Editor
    );

    // Two members (owner and newcomer) now fill the limit of two.
    assert!(
        store
            .register_with_join_code("0123456789abcdef", "extra", "Extra", "$argon2id$fixture")
            .await
            .is_err()
    );

    store.set_registration_allowed(true).await.unwrap();
    let seeker = store
        .register_open_user("seeker", "Seeker", "$argon2id$fixture")
        .await
        .unwrap();
    let discovered = store.discover_workspaces(seeker.id, "gated").await.unwrap();
    assert_eq!(discovered.len(), 1);
    assert_eq!(discovered[0].slug, "gated");
    assert_eq!(discovered[0].member_count, 2);
    assert!(!discovered[0].requested);
    assert!(!discovered[0].joined);
    // Searching by workspace id and slug works too, and a miss stays empty.
    assert_eq!(
        store
            .discover_workspaces(seeker.id, &ws.id.to_string())
            .await
            .unwrap()
            .len(),
        1
    );
    assert_eq!(
        store
            .discover_workspaces(seeker.id, "gat")
            .await
            .unwrap()
            .len(),
        1
    );
    assert!(
        store
            .discover_workspaces(seeker.id, "unrelated")
            .await
            .unwrap()
            .is_empty()
    );
    // Members keep the workspace visible but marked as already joined, so an
    // owner can verify that discovery is switched on.
    let own = store
        .discover_workspaces(newcomer.id, "gated")
        .await
        .unwrap();
    assert_eq!(own.len(), 1);
    assert!(own[0].joined);
}

#[tokio::test]
async fn only_owner_can_change_roles_and_membership_changes_do_not_grant_another_workspace() {
    let pool = connect_and_migrate("sqlite::memory:").await.unwrap();
    let store = DatabaseStore::with_master_key(pool, MasterKey::from_bytes([42; 32]));
    let make = |slug: &str| Workspace {
        id: WorkspaceId::new(),
        slug: slug.into(),
        display_name: slug.into(),
        created_at: time::OffsetDateTime::now_utc(),
    };
    let a = make("alpha");
    let b = make("beta");
    store.create_workspace(&a).await.unwrap();
    store.create_workspace(&b).await.unwrap();
    let owner = store
        .initialize_local_user("owner", "Owner", "$argon2id$fixture")
        .await
        .unwrap();
    let member = add_member(&store, a.id, owner.id, "member", WorkspaceRole::Member).await;
    assert!(
        store
            .require_workspace_role(b.id, member.id, WorkspaceRole::Member)
            .await
            .is_err()
    );
    assert!(
        store
            .update_workspace_member(a.id, member.id, member.id, 1, WorkspaceRole::Editor, true)
            .await
            .is_err()
    );
    let edited = store
        .update_workspace_member(a.id, owner.id, member.id, 1, WorkspaceRole::Editor, true)
        .await
        .unwrap();
    assert_eq!(edited.version, 2);
    assert!(
        store
            .require_workspace_role(a.id, member.id, WorkspaceRole::Editor)
            .await
            .is_ok()
    );
    assert!(
        store
            .update_workspace_member(a.id, owner.id, member.id, 1, WorkspaceRole::Member, true)
            .await
            .is_err()
    );
    assert!(
        store
            .update_workspace_member(a.id, owner.id, owner.id, 1, WorkspaceRole::Member, false)
            .await
            .is_err()
    );
    store
        .update_workspace_member(a.id, owner.id, member.id, 2, WorkspaceRole::Member, false)
        .await
        .unwrap();
    assert!(store.workspace_member(a.id, member.id).await.is_err());
    let remaining = store.user_workspaces(member.id).await.unwrap();
    assert_eq!(remaining.len(), 1);
    assert_eq!(remaining[0].slug, format!("ws-{}", member.id));
    assert_eq!(
        store.workspace_member(a.id, owner.id).await.unwrap().role,
        WorkspaceRole::Owner
    );
}

#[tokio::test]
async fn ownership_transfer_is_atomic_and_cannot_be_performed_by_an_editor() {
    let pool = connect_and_migrate("sqlite::memory:").await.unwrap();
    let store = DatabaseStore::with_master_key(pool, MasterKey::from_bytes([42; 32]));
    let ws = Workspace {
        id: WorkspaceId::new(),
        slug: "transfer".into(),
        display_name: "Transfer".into(),
        created_at: time::OffsetDateTime::now_utc(),
    };
    store.create_workspace(&ws).await.unwrap();
    let owner = store
        .initialize_local_user("owner", "Owner", "$argon2id$fixture")
        .await
        .unwrap();
    let editor = add_member(&store, ws.id, owner.id, "editor", WorkspaceRole::Editor).await;
    assert!(
        store
            .transfer_workspace_ownership(ws.id, editor.id, 1, owner.id, 1)
            .await
            .is_err()
    );
    store
        .transfer_workspace_ownership(ws.id, owner.id, 1, editor.id, 1)
        .await
        .unwrap();
    assert_eq!(
        store.workspace_member(ws.id, editor.id).await.unwrap().role,
        WorkspaceRole::Owner
    );
    assert_eq!(
        store.workspace_member(ws.id, owner.id).await.unwrap().role,
        WorkspaceRole::Editor
    );
    assert!(
        store
            .transfer_workspace_ownership(ws.id, owner.id, 1, editor.id, 1)
            .await
            .is_err()
    );
}

#[tokio::test]
async fn an_editor_cannot_delete_credential_material_replaced_by_the_owner() {
    material_delete_contract("sqlite::memory:").await;
}

async fn material_delete_contract(url: &str) {
    use veilway_domain::{Credential, CredentialData, CredentialId, CredentialKind};
    let pool = connect_and_migrate(url).await.unwrap();
    let store = DatabaseStore::with_master_key(pool, MasterKey::from_bytes([42; 32]));
    let now = time::OffsetDateTime::now_utc();
    let ws = Workspace {
        id: WorkspaceId::new(),
        slug: "material-owner".into(),
        display_name: "Material".into(),
        created_at: now,
    };
    store.create_workspace(&ws).await.unwrap();
    let owner = store
        .initialize_local_user("owner", "Owner", "$argon2id$fixture")
        .await
        .unwrap();
    let editor = add_member(&store, ws.id, owner.id, "editor", WorkspaceRole::Editor).await;
    let credential = Credential {
        id: CredentialId::new(),
        workspace_id: ws.id,
        name: "editor-secret".into(),
        kind: CredentialKind::Password,
        enabled: true,
        description: None,
        created_by: format!("user:{}", editor.id),
        created_at: now,
        updated_at: now,
    };
    let data = CredentialData::Password {
        username: None,
        password: "public-fixture".into(),
    };
    store.create_credential(&credential, &data).await.unwrap();
    // Capture what an HTTP admission would see, then replace the material before writing.
    assert_eq!(
        store
            .get_credential_summary(ws.id, credential.id)
            .await
            .unwrap()
            .unwrap()
            .material_owner_id,
        Some(editor.id)
    );
    store
        .update_user_credential(&credential, Some(&data), owner.id)
        .await
        .unwrap();
    assert!(
        store
            .delete_user_credential(ws.id, credential.id, editor.id)
            .await
            .is_err()
    );
    assert!(
        store
            .get_credential_summary(ws.id, credential.id)
            .await
            .unwrap()
            .is_some()
    );
    store
        .delete_user_credential(ws.id, credential.id, owner.id)
        .await
        .unwrap();
}

#[tokio::test]
// Obsolete PostgreSQL control-plane contract; see ADR-0023.
#[cfg(any())]
#[ignore = "obsolete: PostgreSQL control-plane storage was retired"]
async fn postgres_account_initialization_and_material_authority() {
    let pg = postgres::Postgres::start().await;
    account_initialization_contract(&pg.url).await;
    let pg = postgres::Postgres::start().await;
    material_delete_contract(&pg.url).await;
}

#[tokio::test]
async fn removing_a_member_keeps_team_credentials_owned_by_the_workspace() {
    use time::OffsetDateTime;
    use veilway_domain::{Credential, CredentialData, CredentialId, CredentialKind};

    let pool = connect_and_migrate("sqlite::memory:").await.unwrap();
    let store = DatabaseStore::with_master_key(pool, MasterKey::from_bytes([31u8; 32]));
    store.set_registration_allowed(true).await.unwrap();
    let owner = store
        .register_open_user("owner", "Owner", "$argon2id$fixture")
        .await
        .unwrap();
    let workspace = store
        .list_workspaces()
        .await
        .unwrap()
        .into_iter()
        .find(|workspace| workspace.slug == format!("ws-{}", owner.id))
        .expect("a personal workspace");
    let editor = add_member(
        &store,
        workspace.id,
        owner.id,
        "editor",
        WorkspaceRole::Editor,
    )
    .await;
    let now = OffsetDateTime::now_utc();
    let credential = Credential {
        id: CredentialId::new(),
        workspace_id: workspace.id,
        name: "team-token".into(),
        kind: CredentialKind::Token,
        enabled: true,
        description: None,
        created_by: format!("user:{}", editor.id),
        created_at: now,
        updated_at: now,
    };
    store
        .create_credential(
            &credential,
            &CredentialData::Token {
                secret: "fixture-team-secret".into(),
            },
        )
        .await
        .unwrap();

    store
        .update_workspace_member(
            workspace.id,
            owner.id,
            editor.id,
            1,
            WorkspaceRole::Editor,
            false,
        )
        .await
        .unwrap();

    // Membership is gone, but the credential's ownership and material belong
    // to the workspace and the remaining owner can still maintain it.
    assert!(
        store
            .require_workspace_role(workspace.id, editor.id, WorkspaceRole::Member)
            .await
            .is_err()
    );
    let summary = store
        .get_credential_summary(workspace.id, credential.id)
        .await
        .unwrap()
        .expect("the team credential remains");
    assert!(summary.enabled);
    store
        .set_credential_enabled(workspace.id, credential.id, Some(owner.id), false)
        .await
        .unwrap();
    let rotated = Credential {
        enabled: false,
        updated_at: OffsetDateTime::now_utc(),
        ..credential.clone()
    };
    store
        .update_user_credential(
            &rotated,
            Some(&CredentialData::Token {
                secret: "fixture-rotated-team-secret".into(),
            }),
            owner.id,
        )
        .await
        .unwrap();
    assert!(
        store
            .resolve_credential_by_id(workspace.id, &format!("cred_{}", credential.id))
            .await
            .is_err()
    );
}
