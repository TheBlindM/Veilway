//! KoKo v4.10.16 pkg/auth/{mfa_option,user_auth}.go. SSH does not provide
//! typed MFA prompts. Recognize only the specific option and OTP exchanges
//! on the pinned JumpServer connection. Unknown and repeated rounds stay human.
use veilway_connect::SshChallenge;
use veilway_domain::{Application, CredentialId, SshProfile, TotpMode, UserId};

pub(super) struct Binding {
    mode: TotpMode,
    credential: CredentialId,
}

pub(super) enum Action {
    Manual,
    Select(usize),
    Confirm(CredentialId),
    Generate(CredentialId),
}

impl Binding {
    pub(super) fn for_login(app: &Application, user: UserId) -> Option<Self> {
        let profile = SshProfile::parse(&app.config).ok()?;
        if app.owner_user_id != Some(user)
            || profile.jumpserver_mode().is_none()
            || profile.totp_mode == TotpMode::Manual
        {
            return None;
        }
        let id = app.credential_bindings.get("totp")?;
        Some(Self {
            mode: profile.totp_mode,
            credential: id.strip_prefix("cred_").unwrap_or(id).parse().ok()?,
        })
    }

    pub(super) fn next(binding: &mut Option<Self>, challenge: &SshChallenge) -> Action {
        let Some(config) = binding.take() else {
            return Action::Manual;
        };
        let [prompt] = challenge.prompts.as_slice() else {
            return Action::Manual;
        };
        match (challenge.instructions.as_str(), prompt.text.trim()) {
            ("Please Enter MFA Code.", "[OTP Code]:") => match config.mode {
                TotpMode::Auto => Action::Generate(config.credential),
                TotpMode::Confirm => Action::Confirm(config.credential),
                TotpMode::Manual => Action::Manual,
            },
            ("Please Select MFA Option", options) if challenge.round == 1 => {
                if let Some(number) = otp_option(options) {
                    let automatic = config.mode == TotpMode::Auto;
                    *binding = Some(config);
                    if automatic {
                        return Action::Select(number);
                    }
                }
                Action::Manual
            }
            _ => Action::Manual,
        }
    }
}

// The wire format is a one-based ordered list ending in "Option> ".
// Do not guess an index from a substring (e.g. OTP_RADIUS).
fn otp_option(options: &str) -> Option<usize> {
    let mut selected = None;
    for (i, line) in options.strip_suffix("\nOption>")?.lines().enumerate() {
        let (number, name) = line.split_once(". ")?;
        if number != (i + 1).to_string()
            || !matches!(name, "OTP" | "SMS" | "EMAIL" | "OTP_RADIUS" | "MFA_CUSTOM")
        {
            return None;
        }
        if name == "OTP" && selected.replace(i + 1).is_some() {
            return None;
        }
    }
    selected
}

#[cfg(test)]
mod tests {
    use super::*;
    use veilway_connect::SshPrompt;
    fn challenge(instructions: &str, text: &str) -> SshChallenge {
        SshChallenge {
            round: 1,
            name: "alice".into(),
            instructions: instructions.into(),
            prompts: vec![SshPrompt {
                text: text.into(),
                echo: true,
            }],
        }
    }

    #[test]
    fn only_exact_koko_otp_can_consume_a_binding_once() {
        let id = CredentialId::new();
        let binding = || {
            Some(Binding {
                mode: TotpMode::Auto,
                credential: id,
            })
        };
        let mut current = binding();
        let select = challenge("Please Select MFA Option", "\n1. SMS\n2. OTP\nOption> ");
        assert!(matches!(
            Binding::next(&mut current, &select),
            Action::Select(2)
        ));
        let mut otp = challenge("Please Enter MFA Code.", "[OTP Code]: ");
        otp.round = 2;
        assert!(matches!(Binding::next(&mut current, &otp), Action::Generate(n) if n == id));
        assert!(matches!(Binding::next(&mut current, &otp), Action::Manual));
        let mut multiple = challenge("Please Enter MFA Code.", "[OTP Code]: ");
        multiple.prompts.push(SshPrompt {
            text: "Password:".into(),
            echo: false,
        });
        for other in [
            multiple,
            challenge("Please Enter MFA Code.", "[SMS Code]: "),
            challenge("Please Enter MFA Code.", "[OTP_RADIUS Code]: "),
            challenge("Please Select MFA Option", "2. OTP\nOption>"),
            challenge("Please Select MFA Option", "1. OTP\n2. OTP\nOption>"),
            challenge("Please wait for your admin to confirm.", "[OTP Code]: "),
        ] {
            let mut current = binding();
            assert!(matches!(
                Binding::next(&mut current, &other),
                Action::Manual
            ));
            assert!(matches!(Binding::next(&mut current, &otp), Action::Manual));
        }
    }
}
