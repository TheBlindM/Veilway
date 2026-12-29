//! Strongly-typed identifiers. All ids are UUIDs; the newtypes prevent
//! accidental cross-entity confusion at compile time.

use serde::{Deserialize, Serialize};
use std::fmt;
use uuid::Uuid;

macro_rules! define_id {
    ($name:ident, $doc:literal) => {
        #[doc = $doc]
        #[derive(
            Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize,
        )]
        #[serde(transparent)]
        pub struct $name(pub Uuid);

        impl $name {
            pub fn new() -> Self {
                Self(Uuid::now_v7())
            }

            pub fn from_uuid(uuid: Uuid) -> Self {
                Self(uuid)
            }

            pub fn into_uuid(self) -> Uuid {
                self.0
            }
        }

        impl Default for $name {
            fn default() -> Self {
                Self::new()
            }
        }

        impl fmt::Display for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                write!(f, "{}", self.0)
            }
        }

        impl std::str::FromStr for $name {
            type Err = uuid::Error;

            fn from_str(s: &str) -> Result<Self, Self::Err> {
                Ok(Self(Uuid::parse_str(s)?))
            }
        }
    };
}

define_id!(WorkspaceId, "Unique identifier of a Workspace.");
define_id!(AgentId, "Unique identifier of an Agent.");
define_id!(SessionId, "Unique identifier of an Agent Session.");
define_id!(ClientKeyId, "Unique identifier of a Client Key.");
define_id!(CapabilityId, "Unique identifier of a Capability grant.");
define_id!(ToolContractId, "Unique identifier of a Tool Contract.");
define_id!(
    InvocationId,
    "Unique identifier of an Invocation / audit event."
);
define_id!(
    ConnectorId,
    "Unique identifier of a Connector registration."
);
define_id!(CredentialId, "Unique identifier of a Credential.");
define_id!(
    ApplicationGroupId,
    "Unique identifier of a workspace application group."
);
define_id!(
    ApplicationShareId,
    "Unique identifier of an application share into a shared space."
);

define_id!(UserId, "Unique identifier of a human User.");
define_id!(
    SecretBackendId,
    "Unique identifier of a configured Secret Backend."
);
define_id!(
    OnboardingBatchId,
    "Unique identifier of a staged SSH Onboarding Batch."
);
define_id!(
    ResourceSyncSourceId,
    "Unique identifier of a workspace Resource Sync Source."
);
