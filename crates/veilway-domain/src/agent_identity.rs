//! Shared contracts for the controlled JWT / DPoP Agent profile.
//!
//! These data types do not verify signatures. Only the identity verification
//! path may construct a proof receipt for production repository calls.

use crate::{
    AgentId, ClientKeyId, DomainError, SessionId, SessionIssuerPolicy, SessionScope, SessionStatus,
    WorkspaceId, validate_session_audience,
};
use serde::{Deserialize, Serialize};

pub const DPOP_MAX_PROOF_AGE_SECONDS: i64 = 120;
pub const DPOP_FUTURE_SKEW_SECONDS: i64 = 5;
pub const DPOP_NONCE_TTL_SECONDS: i64 = 120;
pub const DPOP_REPLAY_RETENTION_SECONDS: i64 = 130;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AgentJwtConfirmation {
    pub jkt: String,
}

/// Parsed claims are not proof of verification; identity owns that wrapper.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AgentJwtClaims {
    pub iss: String,
    pub aud: String,
    pub sub: AgentId,
    pub client_id: ClientKeyId,
    pub jti: SessionId,
    pub iat: i64,
    pub nbf: i64,
    pub exp: i64,
    pub scope: String,
    pub cnf: AgentJwtConfirmation,
    pub workspace_id: WorkspaceId,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub run_id: Option<String>,
}

impl AgentJwtClaims {
    pub fn scopes(&self) -> Result<Vec<SessionScope>, DomainError> {
        match self.scope.as_str() {
            "mcp:access" => Ok(vec![SessionScope::McpAccess]),
            "proxy:access" => Ok(vec![SessionScope::ProxyAccess]),
            "mcp:access proxy:access" => {
                Ok(vec![SessionScope::McpAccess, SessionScope::ProxyAccess])
            }
            _ => Err(DomainError::auth_required("invalid JWT scope set")),
        }
    }
}

/// Authoritative persisted grant. JWT signing occurs after this is committed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct JwtSessionGrant {
    pub claims: AgentJwtClaims,
    pub status: SessionStatus,
    pub revoked_at: Option<i64>,
}

#[derive(Debug, Clone)]
pub struct DeviceRuntimeRequest {
    pub id: String,
    pub client_type: String,
}

#[derive(Debug, Clone)]
pub struct JwtSessionIssueRequest {
    pub runtime: Option<DeviceRuntimeRequest>,
    pub id: SessionId,
    pub agent_id: AgentId,
    pub workspace_id: WorkspaceId,
    pub run_id: Option<String>,
    pub audience: String,
    pub scopes: Vec<SessionScope>,
    pub ttl_minutes: Option<i64>,
}

/// Cryptographically verified facts from identity; deliberately not serde.
#[derive(Clone)]
pub struct DpopProofReceipt {
    pub jkt: String,
    /// Lowercase hexadecimal SHA-256 of the bounded original proof jti.
    pub jti_hash: String,
    pub issued_at: i64,
    pub nonce: Option<String>,
}

impl std::fmt::Debug for DpopProofReceipt {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DpopProofReceipt")
            .field("jkt", &self.jkt)
            .field("issued_at", &self.issued_at)
            .field("has_nonce", &self.nonce.is_some())
            .finish_non_exhaustive()
    }
}

#[derive(Clone)]
pub struct DpopNonceChallenge {
    pub nonce: String,
    pub expires_at: i64,
}

impl std::fmt::Debug for DpopNonceChallenge {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DpopNonceChallenge")
            .field("expires_at", &self.expires_at)
            .finish_non_exhaustive()
    }
}

#[derive(Debug, Clone)]
pub enum DpopOutcome<T> {
    Granted(T),
    UseNonce(DpopNonceChallenge),
}

#[derive(Debug, Clone)]
pub struct JwtIssuerPolicy {
    issuer: String,
    session_policy: SessionIssuerPolicy,
}

impl JwtIssuerPolicy {
    pub fn new(
        issuer: impl Into<String>,
        audience: impl Into<String>,
        max_ttl_minutes: u32,
    ) -> Result<Self, DomainError> {
        let issuer = issuer.into();
        validate_session_audience(&issuer)?;
        Ok(Self {
            issuer,
            session_policy: SessionIssuerPolicy::new(audience, max_ttl_minutes)?,
        })
    }

    pub fn issuer(&self) -> &str {
        &self.issuer
    }
    pub fn audience(&self) -> &str {
        self.session_policy.audience()
    }
    pub fn max_ttl_minutes(&self) -> u32 {
        self.session_policy.max_ttl_minutes()
    }
}

#[derive(Debug, Clone, Copy)]
pub struct DpopCapacityLimits {
    pub global_proofs: u32,
    pub workspace_proofs: u32,
    pub jkt_proofs: u32,
    pub global_nonces: u32,
    pub workspace_nonces: u32,
    pub jkt_nonces: u32,
}

impl Default for DpopCapacityLimits {
    fn default() -> Self {
        Self {
            global_proofs: 100_000,
            workspace_proofs: 25_000,
            jkt_proofs: 10_000,
            global_nonces: 10_000,
            workspace_nonces: 2_000,
            jkt_nonces: 64,
        }
    }
}

#[derive(Debug, Clone, Default)]
pub struct DpopReplayPolicy {
    limits: DpopCapacityLimits,
}

impl DpopReplayPolicy {
    pub fn new(limits: DpopCapacityLimits) -> Result<Self, DomainError> {
        if limits.jkt_proofs == 0
            || limits.jkt_proofs > limits.workspace_proofs
            || limits.workspace_proofs > limits.global_proofs
            || limits.jkt_nonces == 0
            || limits.jkt_nonces > limits.workspace_nonces
            || limits.workspace_nonces > limits.global_nonces
        {
            return Err(DomainError::validation("invalid DPoP capacity limits"));
        }
        Ok(Self { limits })
    }

    pub fn limits(&self) -> &DpopCapacityLimits {
        &self.limits
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DpopPurgeResult {
    pub proofs: u64,
    pub nonces: u64,
}

/// A canonical RFC 7638 SHA-256 thumbprint encodes a 32-byte digest in 43 base64url characters.
pub fn validate_dpop_jkt(value: &str) -> Result<(), DomainError> {
    if value.len() != 43
        || !value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-' || byte == b'_')
        || !b"AEIMQUYcgkosw048".contains(&value.as_bytes()[42])
    {
        return Err(DomainError::validation(
            "invalid DPoP public key thumbprint",
        ));
    }
    Ok(())
}
