//! Human account and per-workspace authority; independent of Agent capabilities.
use crate::{UserId, WorkspaceId};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WorkspaceRole {
    Viewer,
    Editor,
    Owner,
}
impl WorkspaceRole {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Viewer => "viewer",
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
    pub email: String,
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
}
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WorkspaceInvitation {
    pub id: String,
    pub workspace_id: WorkspaceId,
    pub workspace_slug: String,
    pub email: String,
    pub role: WorkspaceRole,
    pub invited_by: UserId,
    pub status: String,
    pub created_at: i64,
    pub expires_at: i64,
    pub accepted_by: Option<UserId>,
}
