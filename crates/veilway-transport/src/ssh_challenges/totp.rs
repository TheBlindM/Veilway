//! Vendor-neutral SSH `keyboard-interactive` OTP prompt & numbered MFA menu
//! matcher (`ADR-0032`).
//!
//! Recognizes standard PAM (`pam_google_authenticator`, `pam_oath`), cloud
//! bastions, and JumpServer/KoKo single-prompt OTP exchanges as well as 1-based
//! numbered MFA selection menus, plus optional per-application literal
//! `totp_prompt_pattern` overrides. Unknown or multi-prompt challenges safely
//! fall back to human interactive verification, and TOTP code submission is
//! consumed at most once per SSH login attempt.

use veilway_connect::SshChallenge;
use veilway_domain::{Application, CredentialId, SshInteractiveSettings, TotpMode};

pub(super) struct TotpBinding {
    mode: TotpMode,
    credential: CredentialId,
    custom_patterns: Vec<String>,
    owner_initiated: bool,
    menu_selected: bool,
    code_consumed: bool,
}

#[derive(Debug, PartialEq, Eq)]
pub(super) enum TotpAction {
    Manual,
    /// Respond to a multi-prompt or single-prompt challenge filling `slot_index`
    /// with the 1-based menu choice (e.g. `"2"`) and empty strings for 0-byte banner slots.
    SelectOption {
        slot_index: usize,
        choice: usize,
    },
    Confirm {
        slot_index: usize,
        credential: CredentialId,
    },
    Generate {
        slot_index: usize,
        credential: CredentialId,
    },
}

impl TotpBinding {
    /// Build a per-login TOTP binding when an `ssh-tunnel` application binds a
    /// `totp` credential:
    /// - `TotpMode::Auto` applies for both the owner and authorized shared-space
    ///   members (since the owner explicitly confirmed automatic TOTP sharing).
    /// - `TotpMode::Confirm` applies only when the application owner themselves
    ///   is the initiating human (`owner_initiated == true`).
    pub(super) fn for_login(app: &Application, owner_initiated: bool) -> Option<Self> {
        let settings = SshInteractiveSettings::from_application(app).ok()?;
        let credential = settings.totp_credential?;
        match settings.totp_mode {
            TotpMode::Manual => None,
            TotpMode::Confirm if !owner_initiated => None,
            mode => Some(Self {
                mode,
                credential,
                custom_patterns: settings.totp_prompt_patterns,
                owner_initiated,
                menu_selected: false,
                code_consumed: false,
            }),
        }
    }

    pub(super) fn next(&mut self, challenge: &SshChallenge) -> TotpAction {
        if self.code_consumed {
            return TotpAction::Manual;
        }
        // Locate the single non-empty prompt slot (ignoring 0-byte RFC 4256 info slots).
        let mut active_slot = None;
        for (idx, prompt) in challenge.prompts.iter().enumerate() {
            if !prompt.text.is_empty() {
                if active_slot.is_some() {
                    // Multiple simultaneous questions in one round always fall back to human.
                    return TotpAction::Manual;
                }
                active_slot = Some((idx, prompt.text.as_str()));
            }
        }
        let Some((slot_index, prompt_text)) = active_slot else {
            return TotpAction::Manual;
        };

        // 1. Numbered MFA option menu (at most once per connection, Auto mode only).
        if !self.menu_selected
            && let Some(choice) = detect_numbered_otp_option(&challenge.instructions, prompt_text)
        {
            self.menu_selected = true;
            if self.mode == TotpMode::Auto {
                return TotpAction::SelectOption { slot_index, choice };
            }
            return TotpAction::Manual;
        }

        // 2. Custom per-application literal prompt patterns (if configured).
        let matched = if !self.custom_patterns.is_empty() {
            matches_custom_patterns(&self.custom_patterns, &challenge.instructions, prompt_text)
        } else {
            is_universal_otp_prompt(&challenge.instructions, prompt_text)
        };
        if !matched {
            return TotpAction::Manual;
        }

        self.code_consumed = true;
        match self.mode {
            TotpMode::Auto => TotpAction::Generate {
                slot_index,
                credential: self.credential,
            },
            TotpMode::Confirm if self.owner_initiated => TotpAction::Confirm {
                slot_index,
                credential: self.credential,
            },
            _ => TotpAction::Manual,
        }
    }
}

fn matches_custom_patterns(patterns: &[String], instructions: &str, prompt: &str) -> bool {
    if has_non_totp_channel_marker(prompt) {
        return false;
    }
    let prompt_lower = prompt.to_lowercase();
    let instr_lower = instructions.to_lowercase();
    patterns.iter().any(|pattern| {
        let needle = pattern.trim().to_lowercase();
        !needle.is_empty() && (prompt_lower.contains(&needle) || instr_lower.contains(&needle))
    })
}

fn has_non_totp_channel_marker(text: &str) -> bool {
    let lower = text.to_lowercase();
    [
        "sms",
        "email",
        "e-mail",
        "mail code",
        "otp_radius",
        "radius",
        "yubikey",
        "fido",
        "webauthn",
        "passphrase",
        "new password",
        "current password",
        "retype",
        "confirm password",
        "短信",
        "邮箱",
        "邮件",
    ]
    .iter()
    .any(|marker| lower.contains(marker))
}

/// Built-in vendor-neutral single-prompt OTP detector covering PAM
/// (`pam_google_authenticator`, `pam_oath`), JumpServer/KoKo, Teleport/cloud
/// bastions, and standard localized prompts while excluding plain passwords and
/// SMS/Email/RADIUS prompts.
pub(crate) fn is_universal_otp_prompt(instructions: &str, prompt: &str) -> bool {
    let trimmed = prompt.trim();
    if trimmed.is_empty() || has_non_totp_channel_marker(trimmed) {
        return false;
    }
    // Never confuse a numbered menu prompt (e.g. `1. SMS\n2. OTP\nOption>`) with an OTP code input.
    if detect_numbered_otp_option(instructions, prompt).is_some() {
        return false;
    }
    let lower = trimmed.to_lowercase();
    let direct_phrases = [
        "verification code",
        "one-time password",
        "one time password",
        "one-time code",
        "one time code",
        "authenticator code",
        "google authenticator",
        "totp",
        "mfa code",
        "2fa code",
        "two-factor code",
        "two factor code",
        "security code",
        "dynamic code",
        "token code",
        "[otp code]",
        "otp code",
        "otp:",
        "otp>",
        "enter otp",
        "动态口令",
        "动态码",
        "验证码",
        "双因素验证码",
        "两步验证码",
    ];
    if direct_phrases.iter().any(|p| lower.contains(p)) {
        return true;
    }
    // Standalone `otp` or `2fa` or `authenticator` word in the prompt itself (excluding plain `password:`):
    if has_ascii_word(&lower, "otp")
        || has_ascii_word(&lower, "2fa")
        || has_ascii_word(&lower, "authenticator")
    {
        return true;
    }
    // Generic short code prompt (`Code:`, `Enter code:`, `MFA:`) paired with explicit MFA/OTP instructions:
    let generic_code_prompt = matches!(
        lower.trim_end_matches([':', '>', ' ', '：']),
        "code" | "enter code" | "mfa" | "input code"
    );
    if generic_code_prompt && !has_non_totp_channel_marker(instructions) {
        let instr_lower = instructions.to_lowercase();
        if [
            "totp",
            "otp",
            "authenticator",
            "mfa",
            "two-factor",
            "2fa",
            "one-time",
            "动态口令",
            "验证码",
        ]
        .iter()
        .any(|m| instr_lower.contains(m))
        {
            return true;
        }
    }
    false
}

fn has_ascii_word(haystack_lower: &str, word: &str) -> bool {
    haystack_lower
        .split(|c: char| !c.is_ascii_alphanumeric() && c != '_')
        .any(|token| token == word)
}

/// Recognize a 1-based ordered MFA option list (e.g. JumpServer KoKo
/// `\n1. SMS\n2. OTP\nOption> ` or generic `1) SMS\n2) Authenticator (TOTP)\nSelect:`)
/// and return the unique 1-based index of the local TOTP/OTP option.
pub(crate) fn detect_numbered_otp_option(instructions: &str, prompt: &str) -> Option<usize> {
    let combined = if prompt.lines().count() >= 2 {
        prompt.to_owned()
    } else if instructions.lines().count() >= 2 {
        format!("{instructions}\n{prompt}")
    } else {
        return None;
    };
    let mut items: Vec<(usize, String)> = Vec::new();
    for raw_line in combined.lines() {
        let line = raw_line.trim();
        if line.is_empty() {
            continue;
        }
        if let Some((num, label)) = parse_numbered_option_line(line) {
            if num != items.len() + 1 {
                return None;
            }
            items.push((num, label));
        }
    }
    if items.len() < 2 || items.len() > 8 {
        return None;
    }
    // Every parsed item must look like an authentication factor label (not arbitrary MOTD text).
    if !items
        .iter()
        .all(|(_, label)| is_known_mfa_menu_label(label))
    {
        return None;
    }
    let mut selected = None;
    for (num, label) in &items {
        if is_totp_menu_label(label) && selected.replace(*num).is_some() {
            // Ambiguous menu with multiple TOTP entries -> let human choose.
            return None;
        }
    }
    selected
}

fn parse_numbered_option_line(line: &str) -> Option<(usize, String)> {
    if let Some(rest) = line.strip_prefix('[') {
        let (digits, label) = rest.split_once(']')?;
        let num = digits.trim().parse::<usize>().ok()?;
        let cleaned = label.trim().to_owned();
        return (!cleaned.is_empty()).then_some((num, cleaned));
    }
    let digit_len = line.bytes().take_while(|b| b.is_ascii_digit()).count();
    if digit_len == 0 {
        return None;
    }
    let num = line[..digit_len].parse::<usize>().ok()?;
    let rest = line[digit_len..].trim_start();
    let label = rest
        .strip_prefix('.')
        .or_else(|| rest.strip_prefix(')'))
        .or_else(|| rest.strip_prefix(':'))?
        .trim();
    (!label.is_empty()).then_some((num, label.to_owned()))
}

fn is_totp_menu_label(label: &str) -> bool {
    let lower = label.trim().to_lowercase();
    if has_non_totp_channel_marker(&lower) {
        return false;
    }
    matches!(
        lower.as_str(),
        "otp"
            | "totp"
            | "mfa_otp"
            | "authenticator"
            | "authenticator app"
            | "google authenticator"
            | "virtual mfa"
            | "动态口令"
            | "手机令牌"
    ) || lower.contains("totp")
        || lower.contains("authenticator")
        || lower == "动态码"
}

fn is_known_mfa_menu_label(label: &str) -> bool {
    if is_totp_menu_label(label) {
        return true;
    }
    let lower = label.trim().to_lowercase();
    [
        "sms",
        "email",
        "e-mail",
        "mail",
        "otp_radius",
        "radius",
        "mfa_custom",
        "wechat",
        "wecom",
        "dingtalk",
        "feishu",
        "lark",
        "u2f",
        "fido",
        "webauthn",
        "passkey",
        "push",
        "duo",
        "hardware",
        "yubikey",
        "短信",
        "邮箱",
        "邮件",
        "微信",
        "企微",
        "钉钉",
        "飞书",
        "硬件",
    ]
    .iter()
    .any(|known| lower.contains(known))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeMap;
    use time::OffsetDateTime;
    use veilway_connect::SshPrompt;
    use veilway_domain::{ApplicationConnectionState, ApplicationPolicy, ConnectorId, WorkspaceId};

    fn test_app(mode: &str, pattern: Option<&str>) -> (Application, CredentialId) {
        let cred = CredentialId::new();
        let now = OffsetDateTime::now_utc();
        let mut cfg = serde_json::json!({
            "host": "10.0.0.5",
            "port": 22,
            "user": "ubuntu",
            "host_key_sha256": "SHA256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
            "authentication": "password",
            "totp_mode": mode,
        });
        if let Some(p) = pattern {
            cfg["totp_prompt_pattern"] = serde_json::Value::String(p.into());
        }
        let app = Application {
            id: ConnectorId::new(),
            workspace_id: WorkspaceId::new(),
            name: "test-ssh".into(),
            type_id: "ssh-tunnel".into(),
            config_schema_version: 1,
            config: cfg,
            credential_bindings: BTreeMap::from([("totp".into(), format!("cred_{cred}"))]),
            network_bindings: BTreeMap::new(),
            operations: vec!["ssh.connect".into()],
            policy: ApplicationPolicy {
                enabled: true,
                max_duration_seconds: 300,
            },
            config_version: 1,
            connection_state: ApplicationConnectionState::Draft,
            legacy_kind: None,
            owner_user_id: None,
            created_by: None,
            created_at: now,
            updated_at: now,
        };
        (app, cred)
    }

    fn challenge(round: usize, instructions: &str, text: &str) -> SshChallenge {
        SshChallenge {
            round,
            name: "SSH".into(),
            instructions: instructions.into(),
            prompts: vec![SshPrompt {
                text: text.into(),
                echo: false,
            }],
        }
    }

    #[test]
    fn matches_pam_bastion_and_numbered_mfa_menus_at_most_once_per_connection() {
        let (app, cred) = test_app("auto", None);
        let mut binding = TotpBinding::for_login(&app, true).unwrap();

        // Round 1: numbered MFA option menu -> selects OTP (option 2), never OTP_RADIUS or SMS.
        let menu = challenge(
            1,
            "Please Select MFA Option",
            "\n1. SMS\n2. OTP\n3. OTP_RADIUS\nOption> ",
        );
        assert_eq!(
            binding.next(&menu),
            TotpAction::SelectOption {
                slot_index: 0,
                choice: 2
            }
        );

        // Round 2: OTP prompt -> generates once.
        let otp = challenge(2, "Please Enter MFA Code.", "[OTP Code]: ");
        assert_eq!(
            binding.next(&otp),
            TotpAction::Generate {
                slot_index: 0,
                credential: cred
            }
        );

        // Round 3 (if rejected and server re-prompts): never auto-submits a second time!
        assert_eq!(
            binding.next(&challenge(3, "", "Verification code: ")),
            TotpAction::Manual
        );

        // Standard PAM google-authenticator, OATH, and Chinese bastion prompts all match.
        for prompt in [
            "Verification code: ",
            "One-time password (OATH) for `ubuntu': ",
            "Authenticator code: ",
            "Enter TOTP: ",
            "请输入动态口令：",
        ] {
            let mut b = TotpBinding::for_login(&app, false).unwrap();
            assert_eq!(
                b.next(&challenge(1, "", prompt)),
                TotpAction::Generate {
                    slot_index: 0,
                    credential: cred
                },
                "failed to match {prompt:?}"
            );
        }

        // Plain passwords, SMS, Email, RADIUS, and multi-prompt challenges safely fall back to Manual.
        for non_totp in [
            challenge(1, "", "Password: "),
            challenge(1, "Please Enter MFA Code.", "[SMS Code]: "),
            challenge(1, "Please Enter MFA Code.", "[OTP_RADIUS Code]: "),
            challenge(1, "", "Enter email verification code: "),
            challenge(1, "", "Enter key passphrase: "),
        ] {
            let mut b = TotpBinding::for_login(&app, true).unwrap();
            assert_eq!(b.next(&non_totp), TotpAction::Manual);
        }
    }

    #[test]
    fn custom_prompt_pattern_and_confirm_mode_enforce_owner_boundary() {
        let (app, cred) = test_app("confirm", Some("CorpToken, SafePassPin"));
        // Shared-space non-owner cannot use Confirm mode on owner's TOTP credential.
        assert!(TotpBinding::for_login(&app, false).is_none());

        let mut owner_binding = TotpBinding::for_login(&app, true).unwrap();
        assert_eq!(
            owner_binding.next(&challenge(1, "", "Enter CorpToken #1: ")),
            TotpAction::Confirm {
                slot_index: 0,
                credential: cred
            }
        );
    }
}
