//! Agent sessions and client keys.
//!
//! Sessions are short-lived authorization contexts. The raw token bytes are
//! only ever shown once at creation; at rest we store only a SHA-256 hash.

use crate::ids::{AgentId, ClientKeyId, SessionId, WorkspaceId};
use crate::{DomainError, Principal};
use serde::{Deserialize, Serialize};
use time::OffsetDateTime;

/// An entry surface, never a replacement for per-invocation Capability checks.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub enum SessionScope {
    #[serde(rename = "mcp:access")]
    McpAccess,
    #[serde(rename = "proxy:access")]
    ProxyAccess,
}

impl SessionScope {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::McpAccess => "mcp:access",
            Self::ProxyAccess => "proxy:access",
        }
    }
}

/// Immutable issuance ceiling inherited during client-key rotation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ClientKeySessionPolicy {
    pub audience: String,
    pub scopes: Vec<SessionScope>,
    pub max_session_ttl_minutes: u32,
}

impl ClientKeySessionPolicy {
    pub fn validate(&self) -> Result<(), DomainError> {
        SessionIssuerPolicy::new(&self.audience, self.max_session_ttl_minutes)?;
        validate_session_scopes(&self.scopes)
    }
}

/// Trusted runtime policy. URL/deployment restrictions belong to the server.
#[derive(Debug, Clone)]
pub struct SessionIssuerPolicy {
    audience: String,
    max_ttl_minutes: u32,
}

impl SessionIssuerPolicy {
    pub fn new(audience: impl Into<String>, max_ttl_minutes: u32) -> Result<Self, DomainError> {
        let audience = audience.into();
        validate_session_audience(&audience)?;
        if !(1..=60).contains(&max_ttl_minutes) {
            return Err(DomainError::validation(
                "session TTL ceiling must be between 1 and 60 minutes",
            ));
        }
        Ok(Self {
            audience,
            max_ttl_minutes,
        })
    }

    pub fn audience(&self) -> &str {
        &self.audience
    }
    pub fn max_ttl_minutes(&self) -> u32 {
        self.max_ttl_minutes
    }
}

pub fn validate_session_audience(audience: &str) -> Result<(), DomainError> {
    if audience.is_empty()
        || audience.len() > 2048
        || !audience.bytes().all(|byte| byte.is_ascii_graphic())
    {
        return Err(DomainError::validation(
            "session audience must be 1 to 2048 visible ASCII bytes",
        ));
    }
    Ok(())
}

pub fn validate_session_scopes(scopes: &[SessionScope]) -> Result<(), DomainError> {
    if scopes.is_empty() || scopes.len() > 2 || (scopes.len() == 2 && scopes[0] == scopes[1]) {
        return Err(DomainError::validation(
            "session scopes must be a nonempty set without duplicates",
        ));
    }
    Ok(())
}

/// Untrusted requested authorization; the repository assigns lifecycle times.
#[derive(Debug, Clone)]
pub struct SessionIssueRequest {
    pub id: SessionId,
    pub agent_id: AgentId,
    pub workspace_id: WorkspaceId,
    pub run_id: Option<String>,
    pub token_hash: String,
    pub audience: String,
    pub scopes: Vec<SessionScope>,
    pub ttl_minutes: Option<i64>,
}

#[derive(Debug, Clone, Copy)]
pub struct SessionRequirement<'a> {
    pub expected_audience: &'a str,
    pub required_scope: SessionScope,
}

#[derive(Debug, Clone)]
pub struct ValidatedSession {
    pub principal: Principal,
    /// Authoritative time used for this successful authorization decision.
    pub observed_at: OffsetDateTime,
    pub audience: String,
    pub scopes: Vec<SessionScope>,
}

/// Lifecycle status of an agent session.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum SessionStatus {
    Active,
    Revoked,
    Expired,
}

impl SessionStatus {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Active => "active",
            Self::Revoked => "revoked",
            Self::Expired => "expired",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "active" => Some(Self::Active),
            "revoked" => Some(Self::Revoked),
            "expired" => Some(Self::Expired),
            _ => None,
        }
    }
}

impl std::fmt::Display for SessionStatus {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Persisted agent session (token material is a hash, never the raw token).
#[derive(Debug, Clone)]
pub struct AgentSession {
    pub id: SessionId,
    pub agent_id: AgentId,
    pub workspace_id: WorkspaceId,
    pub run_id: Option<String>,
    /// SHA-256 hash of the bearer token. Raw token never stored.
    pub token_hash: String,
    pub audience: String,
    pub scopes: Vec<SessionScope>,
    pub status: SessionStatus,
    pub expires_at: OffsetDateTime,
    pub created_at: OffsetDateTime,
    pub revoked_at: Option<OffsetDateTime>,
}

/// A long-lived admin/CLI credential used to bootstrap agent sessions.
/// Only the SHA-256 hash is persisted; plaintext shown once on creation.
#[derive(Debug, Clone)]
pub struct ClientKey {
    pub id: ClientKeyId,
    pub workspace_id: WorkspaceId,
    /// Optional agent binding: a key may only open sessions for one agent.
    pub agent_id: Option<AgentId>,
    pub label: String,
    pub key_hash: String,
    pub created_at: OffsetDateTime,
    pub revoked_at: Option<OffsetDateTime>,
    pub last_used_at: Option<OffsetDateTime>,
    /// None is retained only for revoked records created before policy migration.
    pub session_policy: Option<ClientKeySessionPolicy>,
    /// Trusted administrator binding; None is retained only for historical keys.
    pub dpop_jkt: Option<String>,
}

/// Hash a bearer token or client key for at-rest storage / lookup.
pub fn hash_token(raw: &str) -> String {
    use sha2::{Digest, Sha256};
    let digest = Sha256::digest(raw.as_bytes());
    format!("{:x}", digest)
}
