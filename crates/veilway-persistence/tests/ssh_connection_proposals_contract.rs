//! SSH connection-change proposal contracts.
//!
//! The transport handler owns role admission; these tests pin the persistence
//! invariants that make an owner decision safe: one pending request per
//! application, exact base matching before application, and an applied change
//! that always leaves the connection paused for review.

use veilway_domain::{
    ConnectionProposalStatus, ConnectionRoute, ConnectorId, CredentialData, CredentialId,
    CredentialKind, ErrorCode, NetworkEndpoint, ProposalId, SshAuthentication, SshConnectionChange,
    SshTarget, UserId, Workspace, WorkspaceId, WorkspaceRole,
};
use veilway_persistence::{AdminMutationContext, DatabaseStore, MasterKey, connect_and_migrate};

fn context() -> AdminMutationContext {
    AdminMutationContext {
        issuer: "veilway:local".into(),
        subject: "owner".into(),
        session_id: Some("session".into()),
        request_id: "request".into(),
        method: "POST".into(),
        route_template: "/api/v1/workspaces/{slug}/ssh-connection-proposals".into(),
    }
}

async fn fixture() -> (DatabaseStore, WorkspaceId, UserId, UserId, SshTarget) {
    let pool = connect_and_migrate("sqlite::memory:").await.unwrap();
    let store = DatabaseStore::with_master_key(pool, MasterKey::from_bytes([42; 32]));
    let ws = Workspace {
        id: WorkspaceId::new(),
        slug: "proposals".into(),
        display_name: "Proposals".into(),
        created_at: time::OffsetDateTime::now_utc(),
    };
    store.create_workspace(&ws).await.unwrap();
    let owner = store
        .initialize_local_user("owner@example.test", "Owner", "$argon2id$fixture")
        .await
        .unwrap();
    let hash = veilway_domain::hash_token("editor-invitation");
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
    let credential = veilway_domain::Credential {
        id: CredentialId::new(),
        workspace_id: ws.id,
        name: "fixture-password".into(),
        kind: CredentialKind::Password,
        description: None,
        created_by: format!("user:{}", owner.id),
        created_at: time::OffsetDateTime::now_utc(),
        updated_at: time::OffsetDateTime::now_utc(),
    };
    store
        .create_credential(
            &credential,
            &CredentialData::Password {
                username: None,
                password: "public-fixture-password".into(),
            },
        )
        .await
        .unwrap();
    let target = SshTarget {
        id: ConnectorId::new(),
        workspace_id: ws.id,
        name: "shared-host".into(),
        host: "127.0.0.1".into(),
        port: 22,
        user: "fixture".into(),
        credential_ref: format!("cred_{}", credential.id),
        authentication: SshAuthentication::Password,
        host_key_sha256: format!("SHA256:{}", "A".repeat(43)),
        connection_route: ConnectionRoute::default(),
        image_repo_allowlist: Vec::new(),
        description: None,
        created_at: time::OffsetDateTime::now_utc(),
    };
    store
        .create_owned_ssh_draft(&target, owner.id)
        .await
        .unwrap();
    // Make the fixture application a checked, ready target so approval has to
    // move it into review rather than remaining a draft.
    let state = store.ssh_console_state(&target).await.unwrap();
    store
        .record_ssh_check(&target, state.version, None, &context())
        .await
        .unwrap();
    (store, ws.id, owner.id, editor.id, target)
}

fn change(host: &str, target: &SshTarget) -> SshConnectionChange {
    SshConnectionChange {
        host: host.into(),
        port: target.port,
        user: target.user.clone(),
        credential_ref: target.credential_ref.clone(),
        authentication: target.authentication,
        connection_route: ConnectionRoute::default(),
    }
}

#[tokio::test]
async fn one_pending_request_and_owner_approval_applies_the_exact_proposed_connection() {
    let (store, ws, owner, editor, target) = fixture().await;
    let proposed = change("127.0.0.2", &target);
    let proposal = store
        .create_ssh_connection_proposal(
            ws,
            target.id,
            editor,
            proposed.clone(),
            Some("move to the maintenance host".into()),
            &context(),
        )
        .await
        .unwrap();
    assert_eq!(proposal.status, ConnectionProposalStatus::Pending);
    assert_eq!(
        proposal.note.as_deref(),
        Some("move to the maintenance host")
    );
    assert_eq!(proposal.base, SshConnectionChange::from_target(&target));
    assert!(
        store
            .create_ssh_connection_proposal(
                ws,
                target.id,
                editor,
                change("127.0.0.3", &target),
                None,
                &context()
            )
            .await
            .is_err()
    );
    // The active application does not move while the request is pending.
    assert_eq!(
        store
            .get_ssh_target(ws, "shared-host")
            .await
            .unwrap()
            .unwrap()
            .host,
        "127.0.0.1"
    );
    let (decided, applied, console) = store
        .approve_ssh_connection_proposal(ws, proposal.id, owner, None, &context())
        .await
        .unwrap();
    assert_eq!(decided.status, ConnectionProposalStatus::Approved);
    assert_eq!(applied.host, "127.0.0.2");
    assert_eq!(console.phase, "review");
    assert_eq!(console.check_status, "never");
    assert!(console.blocks_access());
    assert_eq!(
        store
            .list_ssh_connection_proposals(ws, None, Some(ConnectionProposalStatus::Approved))
            .await
            .unwrap()
            .len(),
        1
    );
}

#[tokio::test]
async fn approval_rejects_a_stale_base_and_reject_cancel_are_single_use() {
    let (store, ws, owner, editor, target) = fixture().await;
    let first = store
        .create_ssh_connection_proposal(
            ws,
            target.id,
            editor,
            change("127.0.0.2", &target),
            None,
            &context(),
        )
        .await
        .unwrap();
    // The owner edits the connection after the request was prepared.
    let mut moved = target.clone();
    moved.host = "127.0.0.9".into();
    store
        .update_ssh_target_checked(ws, "shared-host", &moved, None)
        .await
        .unwrap();
    let stale = store
        .approve_ssh_connection_proposal(ws, first.id, owner, None, &context())
        .await
        .unwrap_err();
    assert_eq!(stale.code, ErrorCode::Conflict);
    // Nothing was applied and the request is still pending.
    assert_eq!(
        store
            .get_ssh_target(ws, "shared-host")
            .await
            .unwrap()
            .unwrap()
            .host,
        "127.0.0.9"
    );
    let rejected = store
        .decide_ssh_connection_proposal(
            ws,
            first.id,
            owner,
            ConnectionProposalStatus::Rejected,
            Some("please re-check the address".into()),
            &context(),
        )
        .await
        .unwrap();
    assert_eq!(rejected.status, ConnectionProposalStatus::Rejected);
    assert!(
        store
            .decide_ssh_connection_proposal(
                ws,
                first.id,
                owner,
                ConnectionProposalStatus::Cancelled,
                None,
                &context(),
            )
            .await
            .is_err()
    );
    let second = store
        .create_ssh_connection_proposal(
            ws,
            target.id,
            editor,
            change("127.0.0.3", &target),
            None,
            &context(),
        )
        .await
        .unwrap();
    let cancelled = store
        .decide_ssh_connection_proposal(
            ws,
            second.id,
            editor,
            ConnectionProposalStatus::Cancelled,
            None,
            &context(),
        )
        .await
        .unwrap();
    assert_eq!(cancelled.status, ConnectionProposalStatus::Cancelled);
}

#[tokio::test]
async fn proposal_validation_rejects_an_unknown_or_unchanged_connection() {
    let (store, ws, _owner, editor, target) = fixture().await;
    let same = SshConnectionChange::from_target(&target);
    assert!(
        store
            .create_ssh_connection_proposal(ws, target.id, editor, same, None, &context())
            .await
            .is_err()
    );
    let mut invalid = SshConnectionChange::from_target(&target);
    invalid.host = "bad host".into();
    assert!(
        store
            .create_ssh_connection_proposal(ws, target.id, editor, invalid, None, &context())
            .await
            .is_err()
    );
    let missing = ProposalId::new();
    assert!(
        store
            .get_ssh_connection_proposal(ws, missing)
            .await
            .is_err()
    );
    let endpoint = NetworkEndpoint {
        host: "127.0.0.1".into(),
        port: 22,
    };
    assert!(endpoint.validate().is_ok());
}
