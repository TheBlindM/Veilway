//! Vendor-neutral `ResourceSyncProvider` trait, normalized candidate models,
//! and classified sync errors (`ADR-0033`).

use async_trait::async_trait;
use serde::{Deserialize, Serialize};
use serde_json::json;
use veilway_domain::{DomainError, ErrorCode, WorkspaceId};
use veilway_persistence::resource_sync::{
    ResourceSyncSourceRecord, SourceFolder, SyncedApplicationCandidate,
};

use crate::{AppState, error::ApiError};

use super::ResourceSyncAuthInput;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResourceSyncOrganization {
    pub id: String,
    pub name: String,
}

#[derive(Debug, Clone)]
pub struct SyncedResourceCandidate {
    pub external_id: String,
    pub display_name: String,
    pub target_host: Option<String>,
    pub target_port: Option<u16>,
    pub ssh_user: String,
    pub primary_folder_segments: Vec<String>,
    pub node_ids: Vec<String>,
    pub extra_paths: Vec<String>,
    pub description: Option<String>,
    pub metadata: serde_json::Value,
}

impl From<SyncedResourceCandidate> for SyncedApplicationCandidate {
    fn from(c: SyncedResourceCandidate) -> Self {
        Self {
            external_id: c.external_id,
            display_name: c.display_name,
            target_host: c.target_host,
            target_port: c.target_port,
            ssh_user: c.ssh_user,
            primary_folder_segments: c.primary_folder_segments,
            node_ids: c.node_ids,
            extra_paths: c.extra_paths,
            description: c.description,
            metadata: c.metadata,
        }
    }
}

pub struct ProviderDirectory {
    pub organization: ResourceSyncOrganization,
    pub folders: Vec<SourceFolder>,
    pub continuation_bearer: Option<zeroize::Zeroizing<String>>,
}

pub struct ProviderSnapshot {
    pub directory: ProviderDirectory,
    pub candidates: Vec<SyncedResourceCandidate>,
    pub skipped_count: usize,
}

/// Predefined persisted `last_error_code` categories (`ADR-0033`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SyncErrorCode {
    AuthFailed,
    MfaRequired,
    OrgForbidden,
    CredentialDisabled,
    ConfigChanged,
    UpstreamUnreachable,
    ProtocolError,
    LimitExceeded,
}

impl SyncErrorCode {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::AuthFailed => "auth_failed",
            Self::MfaRequired => "mfa_required",
            Self::OrgForbidden => "org_forbidden",
            Self::CredentialDisabled => "credential_disabled",
            Self::ConfigChanged => "config_changed",
            Self::UpstreamUnreachable => "upstream_unreachable",
            Self::ProtocolError => "protocol_error",
            Self::LimitExceeded => "limit_exceeded",
        }
    }

    /// Whether a scheduled background sync encountering this error must
    /// automatically pause its schedule instead of retrying next interval.
    pub fn auto_pauses_schedule(self) -> bool {
        matches!(
            self,
            Self::CredentialDisabled
                | Self::AuthFailed
                | Self::OrgForbidden
                | Self::MfaRequired
                | Self::ConfigChanged
        )
    }
}

#[derive(Debug, Clone)]
pub enum ResourceSyncError {
    UpstreamMfaRequired {
        mfa_types: Vec<String>,
    },
    OrganizationSelectionRequired {
        organizations: Vec<ResourceSyncOrganization>,
        continuation_bearer: Option<zeroize::Zeroizing<String>>,
        continuation_token: Option<String>,
    },
    Classified {
        code: SyncErrorCode,
        domain: DomainError,
    },
    Validation(DomainError),
}

impl ResourceSyncError {
    pub fn auth_failed(msg: impl Into<String>) -> Self {
        Self::Classified {
            code: SyncErrorCode::AuthFailed,
            domain: DomainError::auth_required(msg),
        }
    }

    pub fn org_forbidden(msg: impl Into<String>) -> Self {
        Self::Classified {
            code: SyncErrorCode::OrgForbidden,
            domain: DomainError::capability_denied(msg),
        }
    }

    pub fn credential_disabled() -> Self {
        Self::Classified {
            code: SyncErrorCode::CredentialDisabled,
            domain: DomainError::credential_disabled(),
        }
    }

    pub fn upstream_unreachable(msg: impl Into<String>) -> Self {
        Self::Classified {
            code: SyncErrorCode::UpstreamUnreachable,
            domain: DomainError::new(ErrorCode::UpstreamUnavailable, msg),
        }
    }

    pub fn protocol_error(msg: impl Into<String>) -> Self {
        Self::Classified {
            code: SyncErrorCode::ProtocolError,
            domain: DomainError::new(ErrorCode::UpstreamUnavailable, msg),
        }
    }

    pub fn limit_exceeded(msg: impl Into<String>) -> Self {
        Self::Classified {
            code: SyncErrorCode::LimitExceeded,
            domain: DomainError::validation(msg),
        }
    }

    pub fn from_domain(err: DomainError) -> Self {
        match err.code {
            ErrorCode::CredentialDisabled => Self::credential_disabled(),
            ErrorCode::AuthRequired => Self::Classified {
                code: SyncErrorCode::AuthFailed,
                domain: err,
            },
            ErrorCode::CapabilityDenied => Self::Classified {
                code: SyncErrorCode::OrgForbidden,
                domain: err,
            },
            ErrorCode::UpstreamUnavailable | ErrorCode::RateLimited | ErrorCode::RetryLater => {
                Self::Classified {
                    code: SyncErrorCode::UpstreamUnreachable,
                    domain: err,
                }
            }
            ErrorCode::Internal => Self::Classified {
                code: SyncErrorCode::ProtocolError,
                domain: err,
            },
            ErrorCode::Conflict if err.message.contains("Resource sync lease") => {
                Self::Classified {
                    code: SyncErrorCode::ProtocolError,
                    domain: err,
                }
            }
            _ => Self::Validation(err),
        }
    }

    pub fn persisted_code_and_message(&self) -> Option<(SyncErrorCode, String)> {
        match self {
            Self::UpstreamMfaRequired { .. } => Some((
                SyncErrorCode::MfaRequired,
                "Upstream multi-factor authentication is required".into(),
            )),
            Self::OrganizationSelectionRequired { .. } => None,
            Self::Classified { code, domain } => Some((*code, domain.message.clone())),
            Self::Validation(_) => None,
        }
    }

    pub fn into_api_error(self, request_id: &str) -> ApiError {
        match self {
            Self::UpstreamMfaRequired { mfa_types } => ApiError::new(
                DomainError::conflict("Upstream multi-factor authentication is required"),
                request_id,
            )
            .with_details(json!({
                "reason": "upstream_mfa_required",
                "mfa_types": mfa_types,
            })),
            Self::OrganizationSelectionRequired {
                organizations,
                continuation_token,
                ..
            } => {
                let mut details = json!({
                    "reason": "organization_selection_required",
                    "organizations": organizations,
                });
                if let Some(tok) = continuation_token
                    && let Some(obj) = details.as_object_mut()
                {
                    obj.insert("continuation_token".into(), json!(tok));
                }
                ApiError::new(
                    DomainError::conflict("Select an upstream organization before syncing"),
                    request_id,
                )
                .with_details(details)
            }
            Self::Classified { domain, .. } | Self::Validation(domain) => {
                ApiError::new(domain, request_id)
            }
        }
    }
}

pub struct ProviderContext<'a> {
    pub state: &'a AppState,
    pub workspace_id: WorkspaceId,
    pub source: &'a ResourceSyncSourceRecord,
    pub auth: &'a ResourceSyncAuthInput,
    pub actor: Option<crate::ssh_challenges::ChallengeActor>,
}

#[async_trait]
pub trait ResourceSyncProvider: Send + Sync {
    fn kind(&self) -> &'static str;

    async fn discover_organizations(
        &self,
        ctx: &ProviderContext<'_>,
    ) -> Result<Vec<ResourceSyncOrganization>, ResourceSyncError>;

    async fn discover_folders(
        &self,
        ctx: &ProviderContext<'_>,
        requested_organization_id: Option<&str>,
    ) -> Result<ProviderDirectory, ResourceSyncError>;

    async fn fetch_snapshot(
        &self,
        ctx: &ProviderContext<'_>,
        requested_organization_id: Option<&str>,
    ) -> Result<ProviderSnapshot, ResourceSyncError>;
}

static JUMPSERVER_PROVIDER: super::jumpserver::JumpServerProvider =
    super::jumpserver::JumpServerProvider;

pub fn provider_for_kind(kind: &str) -> Result<&'static dyn ResourceSyncProvider, DomainError> {
    match kind {
        "jumpserver" => Ok(&JUMPSERVER_PROVIDER),
        _ => Err(DomainError::validation(format!(
            "unsupported resource sync provider '{kind}'"
        ))),
    }
}
