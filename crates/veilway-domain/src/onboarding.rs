//! Domain contracts for zero-leakage Agent-assisted SSH Onboarding Batches (ADR-0030).
//!
//! An `OnboardingBatch` holds short-lived candidate SSH applications and secret
//! envelopes submitted by an enrolled device (`Installation`) over DPoP, isolated
//! from active `Application`, `ApplicationDraft` and `Credential` catalogs until
//! the owning `User` confirms the batch in the browser console.

use crate::{
    AgentId, ConnectionStage, ConnectorId, CredentialData, CredentialKind, DomainError,
    NetworkEndpoint, OnboardingBatchId, SshAuthentication, UserId, WorkspaceId,
    validate_application_group_path, validate_credential_name, validate_host_key_pin,
    validate_ssh_user,
};
use serde::{Deserialize, Serialize};

/// Default time-to-live for an unconfirmed Onboarding Batch (30 minutes).
pub const ONBOARDING_BATCH_TTL_SECONDS: i64 = 1800;

/// Maximum number of candidate SSH hosts in a single Onboarding Batch.
pub const ONBOARDING_MAX_ITEMS: usize = 128;

/// Maximum number of deduplicated credential entries in a single Onboarding Batch.
pub const ONBOARDING_MAX_CREDENTIALS: usize = 160;

/// Maximum active pending batches allowed per user account to prevent flooding.
pub const ONBOARDING_MAX_PENDING_PER_USER: i64 = 10;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OnboardingBatchStatus {
    Pending,
    Committing,
    Committed,
    Discarded,
    Expired,
}

impl OnboardingBatchStatus {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Pending => "pending",
            Self::Committing => "committing",
            Self::Committed => "committed",
            Self::Discarded => "discarded",
            Self::Expired => "expired",
        }
    }
}

impl std::str::FromStr for OnboardingBatchStatus {
    type Err = DomainError;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        match value {
            "pending" => Ok(Self::Pending),
            "committing" => Ok(Self::Committing),
            "committed" => Ok(Self::Committed),
            "discarded" => Ok(Self::Discarded),
            "expired" => Ok(Self::Expired),
            _ => Err(DomainError::validation("invalid onboarding batch status")),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OnboardingRouteWarning {
    LoopbackProxy,
    UnsupportedProxyCommand,
    HardwareKeyUnexportable,
}

/// Device-submitted credential entry. `data` is encrypted immediately at rest
/// under `VEILWAY_MASTER_KEY` and never returned in any query response.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OnboardingStagedCredentialInput {
    pub cred_tag: String,
    pub kind: CredentialKind,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub suggested_name: Option<String>,
    #[serde(default)]
    pub source_named: bool,
    #[serde(default)]
    pub is_default_ssh_key: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub label: Option<String>,
    #[serde(default)]
    pub needs_passphrase: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub data: Option<CredentialData>,
}

impl std::fmt::Debug for OnboardingStagedCredentialInput {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("OnboardingStagedCredentialInput")
            .field("cred_tag", &self.cred_tag)
            .field("kind", &self.kind)
            .field("has_data", &self.data.is_some())
            .field("needs_passphrase", &self.needs_passphrase)
            .finish()
    }
}

impl OnboardingStagedCredentialInput {
    pub fn validate(&self) -> Result<(), DomainError> {
        validate_cred_tag(&self.cred_tag)?;
        if !matches!(
            self.kind,
            CredentialKind::Password | CredentialKind::Keypair
        ) {
            return Err(DomainError::validation(
                "SSH onboarding only accepts password or keypair credentials",
            ));
        }
        if let Some(name) = &self.suggested_name
            && !name.trim().is_empty()
        {
            validate_credential_name(name.trim())?;
        }
        if let Some(label) = &self.label
            && (label.len() > 128 || label.chars().any(char::is_control))
        {
            return Err(DomainError::validation("invalid credential label"));
        }
        if let Some(data) = &self.data {
            data.validate()?;
            if data.kind() != self.kind {
                return Err(DomainError::validation(
                    "staged credential data does not match declared credential kind",
                ));
            }
        }
        Ok(())
    }

    pub fn to_summary(&self) -> OnboardingStagedCredentialSummary {
        OnboardingStagedCredentialSummary {
            cred_tag: self.cred_tag.clone(),
            kind: self.kind,
            suggested_name: self
                .suggested_name
                .as_ref()
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty()),
            source_named: self.source_named,
            is_default_ssh_key: self.is_default_ssh_key,
            label: self
                .label
                .as_ref()
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty()),
            has_secret: self.data.is_some(),
            needs_passphrase: self.needs_passphrase,
        }
    }
}

/// Public, zero-secret summary of a staged credential shown on the confirmation page.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OnboardingStagedCredentialSummary {
    pub cred_tag: String,
    pub kind: CredentialKind,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub suggested_name: Option<String>,
    #[serde(default)]
    pub source_named: bool,
    #[serde(default)]
    pub is_default_ssh_key: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub label: Option<String>,
    pub has_secret: bool,
    #[serde(default)]
    pub needs_passphrase: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OnboardingStagedProxy {
    pub url: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cred_tag: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OnboardingStagedJumpHop {
    pub host: String,
    pub port: u16,
    pub user: String,
    #[serde(default)]
    pub authentication: SshAuthentication,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cred_tag: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub known_host_fingerprints: Vec<String>,
}

impl OnboardingStagedJumpHop {
    pub fn validate(&self) -> Result<(), DomainError> {
        NetworkEndpoint {
            host: self.host.clone(),
            port: self.port,
        }
        .validate()?;
        validate_ssh_user(&self.user)?;
        if !matches!(
            self.authentication,
            SshAuthentication::Password | SshAuthentication::PrivateKey
        ) {
            return Err(DomainError::validation(
                "SSH jump onboarding supports password or private_key authentication",
            ));
        }
        if let Some(tag) = &self.cred_tag {
            validate_cred_tag(tag)?;
        }
        validate_fingerprints(&self.known_host_fingerprints)?;
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OnboardingStagedItem {
    pub item_id: String,
    pub source: String,
    pub source_name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_group: Option<String>,
    pub suggested_name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub suggested_group: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    pub host: String,
    pub port: u16,
    pub user: String,
    #[serde(default)]
    pub authentication: SshAuthentication,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cred_tag: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub auth_inferred: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub known_host_fingerprints: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub proxy: Option<OnboardingStagedProxy>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub jump_hosts: Vec<OnboardingStagedJumpHop>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub route_warnings: Vec<OnboardingRouteWarning>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub proxy_command_hint: Option<String>,
}

impl OnboardingStagedItem {
    pub fn validate(&self) -> Result<(), DomainError> {
        validate_item_id(&self.item_id)?;
        if self.source.is_empty()
            || self.source.len() > 32
            || !self
                .source
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'_')
        {
            return Err(DomainError::validation("invalid onboarding item source"));
        }
        if self.source_name.trim().is_empty()
            || self.source_name.len() > 128
            || self.source_name.chars().any(char::is_control)
        {
            return Err(DomainError::validation("invalid source session name"));
        }
        if let Some(group) = &self.source_group
            && !group.trim().is_empty()
        {
            validate_application_group_path(group.trim())?;
        }
        let suggested = self.suggested_name.trim();
        if suggested.is_empty()
            || suggested.len() > crate::APPLICATION_NAME_MAX
            || suggested.chars().any(char::is_control)
        {
            return Err(DomainError::validation(
                "invalid suggested application name",
            ));
        }
        if let Some(group) = &self.suggested_group
            && !group.trim().is_empty()
        {
            validate_application_group_path(group.trim())?;
        }
        if let Some(desc) = &self.description
            && (desc.len() > 1024 || desc.chars().any(char::is_control))
        {
            return Err(DomainError::validation("invalid application description"));
        }
        NetworkEndpoint {
            host: self.host.clone(),
            port: self.port,
        }
        .validate()?;
        validate_ssh_user(&self.user)?;
        if !matches!(
            self.authentication,
            SshAuthentication::Password | SshAuthentication::PrivateKey
        ) {
            return Err(DomainError::validation(
                "SSH onboarding supports password or private_key authentication",
            ));
        }
        if let Some(tag) = &self.cred_tag {
            validate_cred_tag(tag)?;
        }
        validate_fingerprints(&self.known_host_fingerprints)?;
        if let Some(proxy) = &self.proxy {
            crate::ConnectionProxy {
                url: proxy.url.clone(),
                tls_ca_ref: None,
                credential_ref: None,
            }
            .parse()?;
            if let Some(tag) = &proxy.cred_tag {
                validate_cred_tag(tag)?;
            }
        }
        if self.jump_hosts.len() > 4 {
            return Err(DomainError::validation(
                "SSH onboarding supports at most four jump hosts",
            ));
        }
        let mut seen = std::collections::BTreeSet::new();
        let target_authority = NetworkEndpoint {
            host: self.host.to_ascii_lowercase(),
            port: self.port,
        }
        .authority();
        seen.insert(target_authority);
        for hop in &self.jump_hosts {
            hop.validate()?;
            let hop_authority = NetworkEndpoint {
                host: hop.host.to_ascii_lowercase(),
                port: hop.port,
            }
            .authority();
            if !seen.insert(hop_authority) {
                return Err(DomainError::validation(
                    "SSH jump route repeats a host or loops back to target",
                ));
            }
        }
        if let Some(hint) = &self.proxy_command_hint
            && (hint.len() > 256 || hint.chars().any(char::is_control))
        {
            return Err(DomainError::validation("invalid proxy command hint"));
        }
        Ok(())
    }
}

/// Request payload sent by `@veilway/agent` (`veilway onboard stage`) over DPoP.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CreateOnboardingBatchInput {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub client_type: Option<String>,
    pub items: Vec<OnboardingStagedItem>,
    #[serde(default)]
    pub credentials: Vec<OnboardingStagedCredentialInput>,
}

impl CreateOnboardingBatchInput {
    pub fn validate(&self) -> Result<(), DomainError> {
        if self.items.is_empty() || self.items.len() > ONBOARDING_MAX_ITEMS {
            return Err(DomainError::validation(format!(
                "onboarding batch must contain between 1 and {ONBOARDING_MAX_ITEMS} SSH hosts"
            )));
        }
        if self.credentials.len() > ONBOARDING_MAX_CREDENTIALS {
            return Err(DomainError::validation("too many staged credentials"));
        }
        if let Some(ct) = &self.client_type
            && (ct.is_empty() || ct.len() > 128 || ct.chars().any(char::is_control))
        {
            return Err(DomainError::validation("invalid client_type"));
        }
        let mut cred_tags = std::collections::BTreeSet::new();
        for cred in &self.credentials {
            cred.validate()?;
            if !cred_tags.insert(cred.cred_tag.as_str()) {
                return Err(DomainError::validation(
                    "duplicate cred_tag in onboarding batch",
                ));
            }
        }
        let mut item_ids = std::collections::BTreeSet::new();
        for item in &self.items {
            item.validate()?;
            if !item_ids.insert(item.item_id.as_str()) {
                return Err(DomainError::validation(
                    "duplicate item_id in onboarding batch",
                ));
            }
            if let Some(tag) = &item.cred_tag
                && !cred_tags.contains(tag.as_str())
            {
                return Err(DomainError::validation(
                    "item references an unknown staged cred_tag",
                ));
            }
            if let Some(proxy) = &item.proxy
                && let Some(tag) = &proxy.cred_tag
                && !cred_tags.contains(tag.as_str())
            {
                return Err(DomainError::validation(
                    "proxy references an unknown staged cred_tag",
                ));
            }
            for hop in &item.jump_hosts {
                if let Some(tag) = &hop.cred_tag
                    && !cred_tags.contains(tag.as_str())
                {
                    return Err(DomainError::validation(
                        "jump host references an unknown staged cred_tag",
                    ));
                }
            }
        }
        Ok(())
    }
}

/// Lightweight summary for the Console's pending-onboarding banner.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OnboardingBatchSummary {
    pub id: OnboardingBatchId,
    pub workspace_id: WorkspaceId,
    pub user_id: UserId,
    pub installation_id: AgentId,
    pub device_name: String,
    pub client_type: String,
    pub status: OnboardingBatchStatus,
    pub item_count: usize,
    pub created_at: i64,
    pub expires_at: i64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OnboardingExistingMatch {
    pub application_id: ConnectorId,
    pub application_name: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OnboardingItemOutcome {
    pub item_id: String,
    pub name: String,
    /// `"created_active" | "created_draft" | "updated_active" | "updated_draft" | "skipped"`
    pub action: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub application_id: Option<ConnectorId>,
    /// `"verified_known_hosts" | "tofu_pinned" | "mismatch_blocked" | "discovery_failed"`
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub host_key_status: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub observed_fingerprint: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub expected_fingerprints: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error_stage: Option<ConnectionStage>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
}

/// Stored batch record (zero secrets).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OnboardingBatchRecord {
    pub id: OnboardingBatchId,
    pub workspace_id: WorkspaceId,
    pub user_id: UserId,
    pub installation_id: AgentId,
    pub device_name: String,
    pub client_type: String,
    pub status: OnboardingBatchStatus,
    pub items: Vec<OnboardingStagedItem>,
    pub credentials: Vec<OnboardingStagedCredentialSummary>,
    #[serde(default)]
    pub outcomes: Vec<OnboardingItemOutcome>,
    pub created_at: i64,
    pub expires_at: i64,
    pub decided_at: Option<i64>,
}

pub fn validate_cred_tag(value: &str) -> Result<(), DomainError> {
    if value.len() < 4
        || value.len() > 80
        || !value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
    {
        return Err(DomainError::validation("invalid credential dedup tag"));
    }
    Ok(())
}

pub fn validate_item_id(value: &str) -> Result<(), DomainError> {
    if value.is_empty()
        || value.len() > 64
        || !value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
    {
        return Err(DomainError::validation("invalid onboarding item handle"));
    }
    Ok(())
}

fn validate_fingerprints(pins: &[String]) -> Result<(), DomainError> {
    if pins.len() > 16 {
        return Err(DomainError::validation(
            "too many candidate known_hosts fingerprints",
        ));
    }
    for pin in pins {
        validate_host_key_pin(pin)?;
    }
    Ok(())
}

/// Normalized signature `(host_lower, port, user, proxy_url, [(hop_host_lower, hop_port, hop_user)])`
/// used for incremental duplicate detection against existing Personal Scope SSH applications.
pub fn normalized_ssh_endpoint_key(
    host: &str,
    port: u16,
    user: &str,
    proxy_url: Option<&str>,
    hops: &[(String, u16, String)],
) -> String {
    let mut out = format!(
        "{}:{}:{}|proxy={}|hops=",
        host.trim().to_ascii_lowercase(),
        port,
        user.trim(),
        proxy_url.unwrap_or("").trim().to_ascii_lowercase()
    );
    for (idx, (h, p, u)) in hops.iter().enumerate() {
        if idx > 0 {
            out.push(',');
        }
        out.push_str(&format!(
            "{}:{}:{}",
            h.trim().to_ascii_lowercase(),
            p,
            u.trim()
        ));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_item() -> OnboardingStagedItem {
        OnboardingStagedItem {
            item_id: "cand_01".into(),
            source: "tshell".into(),
            source_name: "prod-bastion".into(),
            source_group: Some("公司".into()),
            suggested_name: "生产跳板机".into(),
            suggested_group: Some("公司".into()),
            description: Some("从 T-Shell 收编".into()),
            host: "192.168.80.161".into(),
            port: 22,
            user: "root".into(),
            authentication: SshAuthentication::Password,
            cred_tag: Some("cred_abc123".into()),
            auth_inferred: None,
            known_host_fingerprints: vec![
                "SHA256:6PIh+aa6kbRXNro/PvhdLLjWT3QCxbiESdvVPpti1t4".into(),
            ],
            proxy: None,
            jump_hosts: vec![],
            route_warnings: vec![],
            proxy_command_hint: None,
        }
    }

    #[test]
    fn validates_onboarding_batch_and_redacts_secret_debug() {
        let cred = OnboardingStagedCredentialInput {
            cred_tag: "cred_abc123".into(),
            kind: CredentialKind::Password,
            suggested_name: Some("运维通用口令".into()),
            source_named: false,
            is_default_ssh_key: false,
            label: Some("root password".into()),
            needs_passphrase: false,
            data: Some(CredentialData::Password {
                username: Some("root".into()),
                password: "top-secret-password-999".into(),
            }),
        };
        let debug_str = format!("{cred:?}");
        assert!(!debug_str.contains("top-secret-password-999"));

        let input = CreateOnboardingBatchInput {
            client_type: Some("antigravity".into()),
            items: vec![sample_item()],
            credentials: vec![cred],
        };
        assert!(input.validate().is_ok());
    }

    #[test]
    fn rejects_unknown_cred_tag_and_jump_loop() {
        let mut item = sample_item();
        item.cred_tag = Some("cred_missing".into());
        let input = CreateOnboardingBatchInput {
            client_type: None,
            items: vec![item],
            credentials: vec![],
        };
        assert!(input.validate().is_err());

        let mut loop_item = sample_item();
        loop_item.cred_tag = None;
        loop_item.jump_hosts.push(OnboardingStagedJumpHop {
            host: "192.168.80.161".into(),
            port: 22,
            user: "jump".into(),
            authentication: SshAuthentication::Password,
            cred_tag: None,
            known_host_fingerprints: vec![],
        });
        assert!(loop_item.validate().is_err());
    }

    #[test]
    fn accepts_termius_hierarchical_group_paths_and_hardware_key_warning() {
        let mut item = sample_item();
        item.source = "termius".into();
        item.source_group = Some("公司/生产环境/华东集群".into());
        item.suggested_group = Some("公司/生产环境/华东集群".into());
        item.cred_tag = None;
        item.route_warnings = vec![OnboardingRouteWarning::HardwareKeyUnexportable];
        assert!(item.validate().is_ok());
        let json = serde_json::to_string(&item).unwrap();
        assert!(json.contains("\"hardware_key_unexportable\""));

        item.suggested_group = Some("公司//华东".into());
        assert!(item.validate().is_err());
    }
}
