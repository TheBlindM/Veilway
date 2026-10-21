//! Device pairing and independent installation metadata. No access credentials.
use crate::{AgentId, CapabilityId, ClientKeyId, ConnectorId, WorkspaceId};
use serde::{Deserialize, Serialize};

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EnrollmentStatus {
    Pending,
    Approved,
    Rejected,
    Consumed,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct DeviceEnrollment {
    pub id: String,
    pub workspace_id: WorkspaceId,
    pub workspace_slug: String,
    pub registration_id: String,
    pub device_name: String,
    pub client_name: String,
    pub jkt: String,
    pub public_key_jwk: serde_json::Value,
    pub status: EnrollmentStatus,
    pub version: i64,
    pub created_at: i64,
    pub expires_at: i64,
    pub application_ids: Vec<ConnectorId>,
    #[serde(default)]
    pub requested_user_id: Option<crate::UserId>,
    #[serde(default)]
    pub owner_user_id: Option<crate::UserId>,
    pub approved_by: Option<DeviceApprover>,
    pub access_expires_at: Option<i64>,
    pub installation_id: Option<AgentId>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct DeviceApprover {
    pub issuer: String,
    pub subject: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum InstallationStatus {
    Active,
    Revoked,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Installation {
    pub version: i64,
    pub id: AgentId,
    pub workspace_id: WorkspaceId,
    pub workspace_slug: String,
    pub device_name: String,
    pub client_name: String,
    pub jkt: String,
    pub public_key_jwk: serde_json::Value,
    pub application_ids: Vec<ConnectorId>,
    pub status: InstallationStatus,
    #[serde(default)]
    pub owner_user_id: Option<crate::UserId>,
    pub approved_by: DeviceApprover,
    pub created_at: i64,
    pub last_seen_at: Option<i64>,
    pub expires_at: Option<i64>,
    pub revoked_at: Option<i64>,
}

#[derive(Clone, Serialize, Deserialize)]
pub struct InstallationRecord {
    pub installation: Installation,
    pub key_id: ClientKeyId,
    pub capability_id: CapabilityId,
}
