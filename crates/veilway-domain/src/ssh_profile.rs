//! SSH login parameters derived from an administrator's application snapshot.
//! Neither the local SSH client nor an MCP request supplies the upstream user.

use crate::{DomainError, SshAuthentication, SshInteractionPolicy, validate_ssh_user};
use serde::Deserialize;
use serde_json::Value;

/// A separate policy for a saved authenticator, never a primary SSH identity.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TotpMode {
    #[default]
    Manual,
    Confirm,
    Auto,
}

#[derive(Deserialize)]
#[serde(tag = "mode", rename_all = "snake_case", deny_unknown_fields)]
enum JumpServer {
    Direct { account: String, asset_id: String },
    Menu {},
    Inventory {},
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SshProfile {
    login_user: String,
    mode: Option<&'static str>,
    pub authentication: SshAuthentication,
    pub policy: SshInteractionPolicy,
    pub totp_mode: TotpMode,
    pub timeout_seconds: u64,
    pub ssh_reuse: bool,
}

impl SshProfile {
    pub fn parse(config: &Value) -> Result<Self, DomainError> {
        let is_jumpserver = match config.get("profile") {
            None => false,
            Some(v) if v == "standard" => false,
            Some(v) if v == "jumpserver" => true,
            _ => return Err(DomainError::validation("Unknown SSH profile")),
        };
        let policy = match config.get("interactive_auth") {
            Some(value) => SshInteractionPolicy::deserialize(value)
                .map_err(|_| DomainError::validation("Invalid SSH interaction policy"))?,
            None if is_jumpserver => SshInteractionPolicy::RequireInput,
            None => SshInteractionPolicy::Off,
        };
        let totp_mode = config
            .get("totp_mode")
            .map(TotpMode::deserialize)
            .transpose()
            .map_err(|_| DomainError::validation("Invalid TOTP mode"))?
            .unwrap_or_default();
        if !is_jumpserver && config.get("totp_mode").is_some() {
            return Err(DomainError::validation(
                "TOTP requires a JumpServer profile",
            ));
        }
        if totp_mode == TotpMode::Auto && policy != SshInteractionPolicy::IfRequested {
            return Err(DomainError::validation(
                "Automatic TOTP requires server-requested SSH verification",
            ));
        }
        let timeout_seconds = match config.get("interactive_timeout_seconds") {
            None => 120,
            Some(value) => value
                .as_u64()
                .filter(|v| (15..=300).contains(v))
                .ok_or_else(|| {
                    DomainError::validation("SSH interaction timeout must be 15 to 300 seconds")
                })?,
        };
        let ssh_reuse = match config.get("ssh_reuse") {
            None => false,
            Some(value) => value
                .as_bool()
                .ok_or_else(|| DomainError::validation("Invalid SSH reuse setting"))?,
        };
        let authentication = match config.get("authentication") {
            Some(value) => SshAuthentication::deserialize(value)
                .map_err(|_| DomainError::validation("Invalid SSH authentication method"))?,
            None => SshAuthentication::PrivateKey,
        };
        let user = config["user"].as_str().unwrap_or_default();
        validate_ssh_user(user)?;
        let mut profile = Self {
            login_user: user.into(),
            mode: None,
            authentication,
            policy,
            totp_mode,
            timeout_seconds,
            ssh_reuse,
        };
        if !is_jumpserver {
            if config.get("jumpserver").is_some() {
                return Err(DomainError::validation(
                    "Unexpected JumpServer configuration for standard SSH",
                ));
            }
            return Ok(profile);
        }
        if !profile.is_interactive() || authentication == SshAuthentication::Certificate {
            return Err(DomainError::validation(
                "JumpServer requires interactive authentication with a password or private key",
            ));
        }
        if [
            "allow_tcp_forwarding",
            "allow_remote_tcp_forwarding",
            "allow_streamlocal_forwarding",
            "allow_agent_forwarding",
            "allow_x11_forwarding",
            "allow_sftp",
        ]
        .iter()
        .any(|key| config.get(*key).is_some_and(|v| v != false))
        {
            return Err(DomainError::validation(
                "JumpServer does not support forwarding or SFTP",
            ));
        }
        validate_component(user)?;
        match JumpServer::deserialize(&config["jumpserver"])
            .map_err(|_| DomainError::validation("Invalid JumpServer mode, asset or account"))?
        {
            JumpServer::Inventory {} => {
                profile.mode = Some("inventory");
            }
            JumpServer::Menu {} => {
                if ssh_reuse {
                    return Err(DomainError::validation(
                        "JumpServer menu sessions cannot be reused",
                    ));
                }
                profile.mode = Some("menu");
            }
            JumpServer::Direct { account, asset_id } => {
                let id = uuid::Uuid::try_parse(&asset_id)
                    .ok()
                    .filter(|id| asset_id.len() == 36 && !id.is_nil())
                    .ok_or_else(|| {
                        DomainError::validation("JumpServer requires a hyphenated asset UUID")
                    })?;
                profile.login_user = composite_user(user, id, &account)?;
                profile.mode = Some("direct");
            }
        }
        Ok(profile)
    }

    pub fn is_interactive(&self) -> bool {
        self.policy != SshInteractionPolicy::Off
    }

    pub fn is_menu(&self) -> bool {
        self.mode == Some("menu")
    }

    pub fn is_inventory(&self) -> bool {
        self.mode == Some("inventory")
    }

    /// Build a KoKo login only from an asset already resolved in the owner's inventory.
    pub fn for_asset(&self, asset_id: uuid::Uuid, account: &str) -> Result<String, DomainError> {
        if !self.is_inventory() {
            return Err(DomainError::validation(
                "Application has no JumpServer inventory",
            ));
        }
        composite_user(self.login_user(), asset_id, account)
    }

    pub fn is_direct(&self) -> bool {
        self.mode == Some("direct")
    }

    pub fn jumpserver_mode(&self) -> Option<&'static str> {
        self.mode
    }

    pub fn login_user(&self) -> &str {
        &self.login_user
    }

    /// Changing a menu's scope or dropping an asset binding requires a new application.
    pub fn validate_update(&self, replacement: &Self) -> Result<(), DomainError> {
        if self.mode.is_some() && self.mode != replacement.mode {
            return Err(DomainError::validation(
                "Create a new application to change the JumpServer mode or profile",
            ));
        }
        Ok(())
    }
}

fn composite_user(user: &str, id: uuid::Uuid, account: &str) -> Result<String, DomainError> {
    validate_component(account)?;
    if id.is_nil() {
        return Err(DomainError::validation(
            "JumpServer requires a nonempty asset UUID",
        ));
    }
    let login = format!("{user}#{account}#{id}");
    if login.len() > 64 {
        return Err(DomainError::validation(
            "Combined JumpServer SSH username exceeds 64 bytes",
        ));
    }
    Ok(login)
}

fn validate_component(value: &str) -> Result<(), DomainError> {
    validate_ssh_user(value)?;
    if value.contains(['#', '@']) {
        return Err(DomainError::validation(
            "JumpServer usernames and accounts cannot contain separators",
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn direct() -> Value {
        json!({
            "user":"alice", "profile":"jumpserver", "authentication":"password",
            "jumpserver":{"mode":"direct","asset_id":"4405AE64-2A21-43D6-89DF-A13F35182BB9","account":"deploy"}
        })
    }

    #[test]
    fn default_login_is_unchanged_and_standard_interaction_is_optional() {
        let mut config = json!({"user":"alice@team"});
        let profile = SshProfile::parse(&config).unwrap();
        assert_eq!(profile.login_user(), "alice@team");
        assert_eq!(profile.policy, SshInteractionPolicy::Off);
        assert_eq!(profile.timeout_seconds, 120);
        assert!(!profile.ssh_reuse);
        config["interactive_auth"] = json!("if_requested");
        config["ssh_reuse"] = json!(true);
        config["interactive_timeout_seconds"] = json!(15);
        let profile = SshProfile::parse(&config).unwrap();
        assert!(profile.is_interactive() && profile.ssh_reuse);
        assert_eq!(profile.timeout_seconds, 15);
        for invalid in [json!(14), json!(301), json!(15.5), json!("30"), Value::Null] {
            config["interactive_timeout_seconds"] = invalid;
            assert!(SshProfile::parse(&config).is_err());
        }
    }

    #[test]
    fn jumpserver_binds_the_asset_and_defaults_to_required_input() {
        let direct = SshProfile::parse(&direct()).unwrap();
        assert_eq!(
            direct.login_user(),
            "alice#deploy#4405ae64-2a21-43d6-89df-a13f35182bb9"
        );
        assert!(direct.is_direct());
        assert_eq!(direct.policy, SshInteractionPolicy::RequireInput);
        let menu = SshProfile::parse(
            &json!({"user":"alice","profile":"jumpserver","jumpserver":{"mode":"menu"}}),
        )
        .unwrap();
        assert!(menu.is_menu());
        assert_eq!(menu.login_user(), "alice");
        assert!(menu.validate_update(&direct).is_err());
        assert!(direct.validate_update(&menu).is_err());
        let standard = SshProfile::parse(&json!({"user":"alice"})).unwrap();
        assert!(direct.validate_update(&standard).is_err());
        assert!(menu.validate_update(&standard).is_err());
    }

    #[test]
    fn inventory_never_accepts_a_preselected_target_or_an_ambiguous_account() {
        let mut cfg = direct();
        cfg["jumpserver"] = json!({"mode":"inventory"});
        cfg["ssh_reuse"] = json!(true);
        let profile = SshProfile::parse(&cfg).unwrap();
        let asset = uuid::Uuid::new_v4();
        assert!(profile.is_inventory() && profile.is_interactive());
        assert_eq!(profile.login_user(), "alice");
        assert_eq!(
            profile.for_asset(asset, "deploy").unwrap(),
            format!("alice#deploy#{asset}")
        );
        assert!(profile.for_asset(uuid::Uuid::nil(), "deploy").is_err());
        for account in [
            "",
            "root#other",
            "root@host",
            "this-account-is-far-too-long",
        ] {
            assert!(profile.for_asset(asset, account).is_err());
        }
        let fixed = SshProfile::parse(&direct()).unwrap();
        assert!(fixed.for_asset(asset, "deploy").is_err());
        assert!(fixed.validate_update(&profile).is_err());
        assert!(profile.validate_update(&fixed).is_err());
        cfg["jumpserver"]["account"] = json!("root");
        assert!(SshProfile::parse(&cfg).is_err());
    }

    #[test]
    fn jumpserver_rejects_ambiguous_accounts_and_channel_overrides() {
        for (key, value) in [
            ("profile", json!("standard")),
            ("profile", json!("wrong")),
            ("authentication", json!("certificate")),
            ("interactive_auth", json!("off")),
            ("interactive_auth", json!("auto")),
            ("allow_tcp_forwarding", json!(true)),
            ("allow_sftp", json!(true)),
            ("user", json!("bad#user")),
            ("user", json!("bad@user")),
            ("user", json!("太长了".repeat(3))),
            ("jumpserver", json!({"mode":"menu","account":"root"})),
            ("jumpserver", json!({"mode":"direct","account":"root"})),
        ] {
            let mut invalid = direct();
            invalid[key] = value;
            assert!(SshProfile::parse(&invalid).is_err(), "{key}");
        }
        for (key, value) in [
            ("account", "bad#name"),
            ("account", "bad name"),
            ("account", ""),
            ("asset_id", "127.0.0.1"),
            ("asset_id", "00000000-0000-0000-0000-000000000000"),
            ("mode", "menu"),
            ("unknown", "value"),
        ] {
            let mut invalid = direct();
            invalid["jumpserver"][key] = json!(value);
            assert!(SshProfile::parse(&invalid).is_err(), "{key}");
        }
        let mut menu = direct();
        menu["jumpserver"] = json!({"mode":"menu"});
        menu["ssh_reuse"] = json!(true);
        assert!(SshProfile::parse(&menu).is_err());
    }
}
