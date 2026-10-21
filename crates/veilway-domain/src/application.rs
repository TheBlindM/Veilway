//! Application metadata and per-installation access. No upstream credentials.
use crate::ConnectorId;
use serde::{Deserialize, Serialize};

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct ApplicationPolicy {
    pub enabled: bool,
    pub max_duration_seconds: u32,
}

pub type SshApplicationPolicy = ApplicationPolicy;

impl Default for ApplicationPolicy {
    fn default() -> Self {
        Self {
            enabled: false,
            max_duration_seconds: 30,
        }
    }
}

impl ApplicationPolicy {
    pub fn validate(&self) -> Result<(), crate::DomainError> {
        if !(1..=120).contains(&self.max_duration_seconds) {
            return Err(crate::DomainError::validation(
                "application execution duration must be between 1 and 120 seconds",
            ));
        }
        Ok(())
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ApplicationSummary {
    pub id: ConnectorId,
    pub name: String,
    pub type_id: String,
    pub operations: Vec<String>,
    pub policy: ApplicationPolicy,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn legacy_policy_still_deserializes() {
        let policy: ApplicationPolicy =
            serde_json::from_str(r#"{"enabled":true,"max_duration_seconds":10}"#).unwrap();
        assert!(policy.enabled);
        assert_eq!(policy.max_duration_seconds, 10);
        assert!(policy.validate().is_ok());
    }
}
