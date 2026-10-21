#[path = "support/postgres.rs"]
mod postgres;
// Public account/workspace membership contracts; no HTTP or private row assertions.
use veilway_domain::{Workspace, WorkspaceId, WorkspaceRole};
use veilway_persistence::{DatabaseStore, MasterKey, connect_and_migrate};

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
        .initialize_local_user("owner@example.test", "Owner", "$argon2id$fixture")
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
    assert_eq!(store.user_workspaces(account.id).await.unwrap().len(), 1);
    assert!(
        store
            .initialize_local_user("intruder@example.test", "Other", "$argon2id$fixture")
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
async fn a_named_invitation_creates_only_the_invited_membership_and_is_single_use() {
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
        .initialize_local_user("owner@example.test", "Owner", "$argon2id$fixture")
        .await
        .unwrap();
    let hash = veilway_domain::hash_token("public-test-invitation");
    store
        .create_workspace_invitation(
            ws.id,
            owner.id,
            "reader@example.test",
            WorkspaceRole::Viewer,
            &hash,
            3600,
        )
        .await
        .unwrap();
    assert!(
        store
            .register_invited_user(&hash, "other@example.test", "Wrong", "$argon2id$fixture")
            .await
            .is_err()
    );
    let reader = store
        .register_invited_user(&hash, "reader@example.test", "Reader", "$argon2id$fixture")
        .await
        .unwrap();
    assert_eq!(
        store.workspace_member(ws.id, reader.id).await.unwrap().role,
        WorkspaceRole::Viewer
    );
    assert_eq!(store.user_workspaces(reader.id).await.unwrap().len(), 1);
    assert!(
        store
            .require_workspace_role(ws.id, reader.id, WorkspaceRole::Editor)
            .await
            .is_err()
    );
    assert!(
        store
            .create_workspace_invitation(
                ws.id,
                reader.id,
                "next@example.test",
                WorkspaceRole::Editor,
                &veilway_domain::hash_token("other"),
                3600
            )
            .await
            .is_err()
    );
    assert!(
        store
            .register_invited_user(&hash, "reader@example.test", "Again", "$argon2id$fixture")
            .await
            .is_err()
    );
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
        .initialize_local_user("owner@example.test", "Owner", "$argon2id$fixture")
        .await
        .unwrap();
    let token = veilway_domain::hash_token("role-invite");
    store
        .create_workspace_invitation(
            a.id,
            owner.id,
            "member@example.test",
            WorkspaceRole::Viewer,
            &token,
            3600,
        )
        .await
        .unwrap();
    let member = store
        .register_invited_user(&token, "member@example.test", "Member", "$argon2id$fixture")
        .await
        .unwrap();
    assert!(
        store
            .require_workspace_role(b.id, member.id, WorkspaceRole::Viewer)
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
            .update_workspace_member(a.id, owner.id, member.id, 1, WorkspaceRole::Viewer, true)
            .await
            .is_err()
    );
    assert!(
        store
            .update_workspace_member(a.id, owner.id, owner.id, 1, WorkspaceRole::Viewer, false)
            .await
            .is_err()
    );
    store
        .update_workspace_member(a.id, owner.id, member.id, 2, WorkspaceRole::Viewer, false)
        .await
        .unwrap();
    assert!(store.workspace_member(a.id, member.id).await.is_err());
    assert!(store.user_workspaces(member.id).await.unwrap().is_empty());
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
        .initialize_local_user("owner@example.test", "Owner", "$argon2id$fixture")
        .await
        .unwrap();
    let hash = veilway_domain::hash_token("transfer-invite");
    store
        .create_workspace_invitation(
            ws.id,
            owner.id,
            "editor@example.test",
            WorkspaceRole::Editor,
            &hash,
            3600,
        )
        .await
        .unwrap();
    let editor = store
        .register_invited_user(&hash, "editor@example.test", "Editor", "$argon2id$fixture")
        .await
        .unwrap();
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
        .initialize_local_user("owner@example.test", "Owner", "$argon2id$fixture")
        .await
        .unwrap();
    let hash = veilway_domain::hash_token("delete-material-invite");
    store
        .create_workspace_invitation(
            ws.id,
            owner.id,
            "editor@example.test",
            WorkspaceRole::Editor,
            &hash,
            3600,
        )
        .await
        .unwrap();
    let editor = store
        .register_invited_user(&hash, "editor@example.test", "Editor", "$argon2id$fixture")
        .await
        .unwrap();
    let credential = Credential {
        id: CredentialId::new(),
        workspace_id: ws.id,
        name: "editor-secret".into(),
        kind: CredentialKind::Password,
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
#[ignore = "starts an owned pinned PostgreSQL container"]
async fn postgres_account_initialization_and_material_authority() {
    let pg = postgres::Postgres::start().await;
    account_initialization_contract(&pg.url).await;
    let pg = postgres::Postgres::start().await;
    material_delete_contract(&pg.url).await;
}
