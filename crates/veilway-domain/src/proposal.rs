//! Workspace-owned proposals for sensitive SSH connection changes.
//!
//! Editors may prepare a connection change, but only the workspace owner can
//! apply it. The active connection is never altered while the proposal is
//! pending, so a credential is not sent to a new host before that explicit
//! approval.

use crate::{
    ConnectionRoute, ConnectorId, DomainError, NetworkEndpoint, ProposalId, SshAuthentication,
    SshTarget, UserId, WorkspaceId, validate_credential_reference, validate_ssh_user,
};
use serde::{Deserialize, Serialize};

/// The mutable SSH connection material covered by a proposal.
///
/// The host key pin is deliberately absent: an approval detects and records a
/// fresh pin, and an editor cannot pre-author a fingerprint for a new host.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SshConnectionChange {
    pub host: String,
    pub port: u16,
    pub user: String,
    pub credential_ref: String,
    #[serde(default)]
    pub authentication: SshAuthentication,
    #[serde(default)]
    pub connection_route: ConnectionRoute,
}

impl SshConnectionChange {
    pub fn from_target(target: &SshTarget) -> Self {
        Self {
            host: target.host.clone(),
            port: target.port,
            user: target.user.clone(),
            credential_ref: target.credential_ref.clone(),
            authentication: target.authentication,
            connection_route: target.connection_route.clone(),
        }
    }

    pub fn validate(&self) -> Result<(), DomainError> {
        NetworkEndpoint {
            host: self.host.clone(),
            port: self.port,
        }
        .validate()?;
        if self.host.contains([' ', '/', '\t']) || self.host.len() > 253 {
            return Err(DomainError::validation("host must be a hostname or IP"));
        }
        validate_ssh_user(&self.user)?;
        validate_credential_reference(&self.credential_ref)?;
        self.connection_route.validate()
    }

    /// Every opaque credential reference touched by this connection, including
    /// the proxy and jump hosts. Used for workspace and ownership checks.
    pub fn credential_references(&self) -> Vec<&str> {
        let mut references = vec![self.credential_ref.as_str()];
        if let Some(proxy) = &self.connection_route.proxy
            && let Some(reference) = proxy.credential_ref.as_deref()
        {
            references.push(reference);
        }
        references.extend(
            self.connection_route
                .jump_hosts
                .iter()
                .map(|hop| hop.credential_ref.as_str()),
        );
        references
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ConnectionProposalStatus {
    Pending,
    Approved,
    Rejected,
    Cancelled,
}

impl ConnectionProposalStatus {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Pending => "pending",
            Self::Approved => "approved",
            Self::Rejected => "rejected",
            Self::Cancelled => "cancelled",
        }
    }

    pub fn parse(value: &str) -> Result<Self, DomainError> {
        match value {
            "pending" => Ok(Self::Pending),
            "approved" => Ok(Self::Approved),
            "rejected" => Ok(Self::Rejected),
            "cancelled" => Ok(Self::Cancelled),
            _ => Err(DomainError::internal()),
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct SshConnectionProposal {
    pub id: ProposalId,
    pub workspace_id: WorkspaceId,
    pub target_id: ConnectorId,
    /// Snapshot for display even after the application is renamed or deleted.
    pub target_name: String,
    /// Connection state the proposal was prepared against.
    pub base: SshConnectionChange,
    pub proposed: SshConnectionChange,
    /// Optional author explanation for the owner reviewing the request.
    pub note: Option<String>,
    pub status: ConnectionProposalStatus,
    pub created_by: UserId,
    pub created_at: i64,
    pub decided_by: Option<UserId>,
    pub decided_at: Option<i64>,
    pub decision_note: Option<String>,
}
