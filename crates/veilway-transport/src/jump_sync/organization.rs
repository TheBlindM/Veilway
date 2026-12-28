//! v4.10.16: use the signed-in user's workbench memberships, never the
//! administrative organization directory or the synthetic "all" scope.
use super::{Client, catalog::display, client::Auth, expired, invalid_response, wrong_user};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::collections::HashSet;
use tokio::time::{Duration, Instant};
use uuid::Uuid;
use veilway_domain::{DomainError, SshProfile};

const SYSTEM_ORG: Uuid = Uuid::from_u128(4);
const SELECT_TIMEOUT: Duration = Duration::from_secs(300);

#[derive(Deserialize, Serialize)]
pub(super) struct Organization {
    pub id: Uuid,
    pub name: String,
    #[serde(default, skip_serializing)]
    is_root: bool,
    #[serde(default, skip_serializing)]
    is_system: bool,
}

impl Organization {
    /// Restore an earlier selection. Scope::resolve must still revalidate
    /// the account, membership and effective organization on every run.
    pub(super) fn for_sync(id: Uuid, name: String) -> Self {
        Self {
            id,
            name,
            is_root: false,
            is_system: false,
        }
    }
}

#[derive(Deserialize)]
struct Permissions {
    id: Uuid,
    username: String,
    workbench_orgs: Vec<Organization>,
}

pub(super) enum Scope {
    Initial,
    Choosing {
        user: Uuid,
        options: Vec<Organization>,
        until: Instant,
    },
    Selected {
        user: Uuid,
        organization: Organization,
    },
}

fn denied() -> DomainError {
    DomainError::capability_denied("JumpServer organization is no longer available. Sign in again")
}

fn profile_id(user: &Value, profile: &SshProfile) -> Result<Uuid, DomainError> {
    if !profile.is_inventory()
        || user["username"].as_str() != Some(profile.login_user())
        || user["is_service_account"] == true
        || user["is_active"] == false
        || user["is_valid"] == false
    {
        return Err(wrong_user());
    }
    user["id"]
        .as_str()
        .and_then(|s| s.parse::<Uuid>().ok())
        .filter(|id| !id.is_nil())
        .ok_or_else(invalid_response)
}

fn workbench(user: Uuid, username: &str, data: Value) -> Result<Vec<Organization>, DomainError> {
    if data.get("error").is_some() {
        return Err(invalid_response());
    }
    let permissions: Permissions = serde_json::from_value(data).map_err(|_| invalid_response())?;
    if user != permissions.id || username != permissions.username {
        return Err(wrong_user());
    }
    let mut options = permissions.workbench_orgs;
    options
        .retain(|org| !org.id.is_nil() && org.id != SYSTEM_ORG && !org.is_root && !org.is_system);
    if options.len() > 1000 {
        return Err(invalid_response());
    }
    let mut ids = HashSet::new();
    for org in &mut options {
        org.name = display(&org.name, 128);
        if org.name.is_empty() || !ids.insert(org.id) {
            return Err(invalid_response());
        }
    }
    Ok(options)
}

impl Scope {
    pub(super) fn selected(&self) -> Option<&Organization> {
        match self {
            Self::Selected { organization, .. } => Some(organization),
            _ => None,
        }
    }

    pub(super) fn prompt(&self, challenge_id: Uuid) -> Option<Value> {
        match self {
            Self::Choosing { options, .. } => Some(json!({
                "status":"organization", "challenge_id":challenge_id, "organizations":options,
            })),
            _ => None,
        }
    }

    pub(super) fn expires(&self, token_deadline: Instant) -> Instant {
        match self {
            Self::Choosing { until, .. } => token_deadline.min(*until),
            _ => token_deadline,
        }
    }

    // Check both the original offer and current membership. A stale selection
    // or revoked refresh must never silently pick the new default organization.
    pub(super) async fn resolve(
        &self,
        client: &Client<'_>,
        profile: &SshProfile,
        auth: Auth<'_>,
        choice: Option<Uuid>,
    ) -> Result<Self, DomainError> {
        let expected = match (self, choice) {
            (Self::Initial, None) => None,
            (Self::Choosing { user, options, .. }, Some(id)) => {
                if !options.iter().any(|org| org.id == id) {
                    return Err(denied());
                }
                Some((*user, id))
            }
            (Self::Selected { user, organization }, None) => Some((*user, organization.id)),
            _ => return Err(expired()),
        };
        let profile_data = client.get("/api/v1/users/profile/", auth, None).await?;
        let user = profile_id(&profile_data, profile)?;
        if expected.is_some_and(|(id, _)| id != user) {
            return Err(wrong_user());
        }
        let permissions = client
            .get("/api/v1/users/profile/permissions/", auth, None)
            .await?;
        let mut options = workbench(user, profile.login_user(), permissions)?;
        let organization = match expected {
            Some((_, id)) => options
                .into_iter()
                .find(|org| org.id == id)
                .ok_or_else(denied)?,
            None if options.is_empty() => {
                return Err(DomainError::capability_denied(
                    "No JumpServer workbench organizations available",
                ));
            }
            None if options.len() == 1 => options.remove(0),
            None => {
                return Ok(Self::Choosing {
                    user,
                    options,
                    until: Instant::now() + SELECT_TIMEOUT,
                });
            }
        };
        // An invalid or stripped header can fall back to the default org. Check
        // the effective scope even for an empty page, before revoking any grants.
        let actual = client
            .get("/api/v1/orgs/orgs/current/", auth, Some(organization.id))
            .await?;
        if actual.get("error").is_some()
            || actual["id"].as_str().and_then(|s| s.parse().ok()) != Some(organization.id)
        {
            return Err(invalid_response());
        }
        Ok(Self::Selected { user, organization })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_another_identity_before_requesting_assets() {
        let profile = SshProfile::parse(&json!({
            "profile":"jumpserver","jumpserver":{"mode":"inventory"},"user":"alice"
        }))
        .unwrap();
        for user in [
            json!({"id":Uuid::new_v4(),"username":"other"}),
            json!({"id":Uuid::new_v4(),"username":"alice","is_service_account":true}),
        ] {
            let res = profile_id(&user, &profile);
            assert!(res.is_err());
        }
    }

    #[test]
    fn filters_global_and_system_entries_and_rejects_identity_or_duplicates() {
        let user = Uuid::new_v4();
        let org = Uuid::from_u128(2);
        let mut data = json!({"id": user,"username":"owner","console_orgs":[{"id":Uuid::new_v4()}],
            "workbench_orgs":[{"id":Uuid::nil(),"name":"root"},{"id":SYSTEM_ORG,"name":"system"},
                {"id":org,"name":"default"},{"id":Uuid::new_v4(),"name":"root", "is_root":true}]});
        let options = workbench(user, "owner", data.clone()).unwrap();
        assert_eq!(options.len(), 1);
        assert_eq!(options[0].id, org);
        assert!(workbench(user, "other", data.clone()).is_err());
        assert!(workbench(Uuid::new_v4(), "owner", data.clone()).is_err());
        data["workbench_orgs"][0] = json!({"id":org,"name":"duplicate"});
        assert!(workbench(user, "owner", data).is_err());
    }

    #[test]
    fn choosing_cannot_extend_login_and_does_not_expose_user_id() {
        let now = Instant::now();
        let id = Uuid::new_v4();
        let scope = Scope::Choosing {
            user: Uuid::new_v4(),
            options: vec![],
            until: now,
        };
        assert_eq!(scope.expires(now + SELECT_TIMEOUT), now);
        assert_eq!(
            scope.expires(now - Duration::from_secs(1)),
            now - Duration::from_secs(1)
        );
        assert_eq!(
            scope.prompt(id).unwrap(),
            json!({"status":"organization","challenge_id":id,"organizations":[]})
        );
    }
}
