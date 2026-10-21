//! The authenticated calling subject. A `Principal` never carries upstream
//! credentials — only identity and authorization context.

use crate::ids::{AgentId, SessionId, WorkspaceId};
use serde::{Deserialize, Serialize};
use time::OffsetDateTime;

/// An authenticated caller, produced by session validation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Principal {
    pub session_id: SessionId,
    pub agent_id: AgentId,
    pub workspace_id: WorkspaceId,
    /// Optional run identifier supplied by the agent at bootstrap; groups a
    /// set of related invocations for audit correlation.
    pub run_id: Option<String>,
    pub session_expires_at: OffsetDateTime,
}

impl Principal {
    /// Stable fingerprint for audit, without exposing any token material.
    pub fn audit_fingerprint(&self) -> String {
        format!(
            "agent:{} ws:{} session:{}",
            self.agent_id, self.workspace_id, self.session_id
        )
    }
}
