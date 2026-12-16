//! Human account and per-workspace authority; independent of Agent capabilities.
use crate::{UserId, WorkspaceId};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WorkspaceRole {
    /// Ordinary member: can use applications, but cannot edit their configuration.
    Member,
    Editor,
    Owner,
}
impl WorkspaceRole {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Member => "member",
            Self::Editor => "editor",
            Self::Owner => "owner",
        }
    }
    pub fn can_edit(self) -> bool {
        matches!(self, Self::Editor | Self::Owner)
    }
}
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct User {
    pub id: UserId,
    pub username: String,
    pub display_name: String,
    pub active: bool,
    pub platform_admin: bool,
    pub created_at: i64,
}
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WorkspaceMember {
    pub workspace_id: WorkspaceId,
    pub user: User,
    pub role: WorkspaceRole,
    pub active: bool,
    pub version: i64,
    pub created_at: i64,
}

/// Human-facing workspace identity shown in the settings dialog.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WorkspaceProfile {
    pub id: WorkspaceId,
    pub slug: String,
    pub display_name: String,
    pub description: String,
    pub member_count: i64,
}

/// Owner-controlled joining policy for one shared workspace.
///
/// `invite_code` is only ever returned to the workspace owner. It is a joining
/// credential, not a password: it can be rotated at any time and expires.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WorkspaceJoinSettings {
    pub workspace_id: WorkspaceId,
    pub invite_code: Option<String>,
    pub invite_created_at: Option<i64>,
    pub invite_expires_at: Option<i64>,
    pub invite_role: WorkspaceRole,
    /// Lifetime applied to the next generated link; changing it never alters an
    /// already-issued code. Zero means the next code does not expire.
    pub link_ttl_seconds: i64,
    pub require_approval: bool,
    pub discoverable: bool,
    /// Zero means no ceiling.
    pub member_limit: i64,
    pub member_count: i64,
    pub version: i64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct JoinSettingsUpdate {
    pub require_approval: bool,
    pub discoverable: bool,
    pub member_limit: i64,
    pub link_ttl_seconds: i64,
    pub invite_role: WorkspaceRole,
    pub version: i64,
}

/// What an invite link shows before the visitor has an account.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct JoinPreview {
    pub workspace_slug: String,
    pub display_name: String,
    pub member_count: i64,
    pub member_limit: i64,
    pub require_approval: bool,
    pub role: WorkspaceRole,
    pub expires_at: Option<i64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WorkspaceJoinRequest {
    pub id: String,
    pub workspace_id: WorkspaceId,
    pub workspace_slug: String,
    pub user: User,
    pub role: WorkspaceRole,
    pub source: String,
    pub status: String,
    pub created_at: i64,
}

/// A discoverable workspace as seen by someone who is not a member yet.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WorkspaceDiscovery {
    pub id: WorkspaceId,
    pub slug: String,
    pub display_name: String,
    pub description: String,
    pub member_count: i64,
    pub member_limit: i64,
    pub require_approval: bool,
    pub requested: bool,
    /// The caller is already an active member; the console shows the workspace
    /// so discoverability is observable, but it cannot be joined twice.
    pub joined: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum JoinStatus {
    Member,
    Pending,
}

/// Result of redeeming a code or requesting to join.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct JoinOutcome {
    pub status: JoinStatus,
    pub workspace_slug: String,
    pub role: WorkspaceRole,
}
