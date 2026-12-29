//! Vendor-neutral RFC 4256 (`keyboard-interactive`) continuation on an already
//! host-key-pinned SSH connection (`ADR-0032`).
//!
//! Supports both standard SSH authentication topologies:
//! 1. Multi-method chaining: primary `password` / `private_key` / `certificate`
//!    returns `partial_success: true` with `keyboard-interactive` in `remaining_methods`.
//! 2. Pure PAM `keyboard-interactive`: primary method is `password`, server has
//!    `PasswordAuthentication no` + `KbdInteractiveAuthentication yes` (returning
//!    `partial_success: false` with `keyboard-interactive` advertised), so the
//!    broker auto-fills the configured primary password at most once on an initial
//!    single no-echo password prompt before forwarding subsequent MFA rounds.

use super::{PendingSshLogin, PinnedHostKey, SshConnection};
use async_trait::async_trait;
use russh::{MethodKind, client, client::KeyboardInteractiveAuthResponse as Reply};
use std::time::Duration;
use tokio::time::{Instant, sleep_until};
use veilway_domain::{
    ConnectionStage, DomainError, ErrorCode, SshAuthentication, SshInteractionPolicy,
};
use zeroize::Zeroizing;

pub const MAX_INTERACTIVE_ROUNDS: usize = 6;
pub const MAX_INTERACTIVE_PROMPTS: usize = 8;
pub const MAX_INTERACTIVE_TEXT_BYTES: usize = 8192;
pub const MAX_INTERACTIVE_ANSWER_BYTES: usize = 1024;

/// Untrusted server prompt text. Never log or render as raw HTML markup.
#[derive(Clone)]
pub struct SshPrompt {
    pub text: String,
    /// Server echo hint only; UI responders mask sensitive answers regardless.
    pub echo: bool,
}

/// One `SSH_MSG_USERAUTH_INFO_REQUEST` round (`1..=MAX_INTERACTIVE_ROUNDS`).
#[derive(Clone)]
pub struct SshChallenge {
    pub round: usize,
    pub name: String,
    pub instructions: String,
    pub prompts: Vec<SshPrompt>,
}

/// Zeroized while buffered in Veilway before handing ownership to `russh` wire encoding;
/// implements neither `Debug` nor `Serialize`.
pub struct SshAnswer(Zeroizing<String>);

impl SshAnswer {
    pub fn new(value: String) -> Self {
        Self(Zeroizing::new(value))
    }

    pub(crate) fn as_str(&self) -> &str {
        self.0.as_str()
    }

    fn into_wire(mut self) -> String {
        std::mem::take(&mut *self.0)
    }
}

/// Structured login failure distinguishing transport/primary errors from interactive stage outcomes.
#[derive(Debug, thiserror::Error)]
pub enum SshLoginError {
    #[error(transparent)]
    Connection(#[from] DomainError),
    #[error(transparent)]
    Interaction(#[from] SshInteractionError),
}

impl From<SshLoginError> for DomainError {
    fn from(error: SshLoginError) -> Self {
        match error {
            SshLoginError::Connection(error) => error,
            SshLoginError::Interaction(error) => error.into(),
        }
    }
}

/// Fixed interactive outcomes so untrusted upstream prompt text never leaks into error strings.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum SshInteractionError {
    #[error("SSH interaction cancelled")]
    Cancelled,
    #[error("SSH interaction timed out")]
    Timeout,
    #[error("SSH interaction required but no input was provided")]
    InputRequired,
    #[error("SSH interaction exceeded challenge limits")]
    ChallengeLimit,
    #[error("Invalid SSH interaction responses")]
    InvalidAnswers,
    #[error("SSH interactive authentication failed")]
    Rejected,
    #[error("Unsupported SSH authentication sequence")]
    UnsupportedMethod,
    #[error("SSH connection closed during authentication")]
    Disconnected,
}

impl From<SshInteractionError> for DomainError {
    fn from(error: SshInteractionError) -> Self {
        use SshInteractionError::*;
        let code = match error {
            Cancelled => ErrorCode::InvocationCancelled,
            InvalidAnswers => ErrorCode::ValidationFailed,
            _ => ErrorCode::UpstreamUnavailable,
        };
        let stage = if error == Timeout {
            ConnectionStage::Timeout
        } else {
            ConnectionStage::Authentication
        };
        DomainError::new(code, error.to_string()).at_connection_stage(stage)
    }
}

/// Scoped to a single SSH login attempt. Returns one answer per prompt in order.
#[async_trait]
pub trait SshChallengeResponder: Send + Sync {
    async fn respond(
        &self,
        challenge: SshChallenge,
        deadline: Instant,
    ) -> Result<Vec<SshAnswer>, SshInteractionError>;
}

pub struct SshInteraction<'a> {
    policy: SshInteractionPolicy,
    responder: &'a dyn SshChallengeResponder,
    pub(super) connect_timeout: Duration,
    pub(super) interactive_timeout: Duration,
}

impl<'a> SshInteraction<'a> {
    pub fn new(policy: SshInteractionPolicy, responder: &'a dyn SshChallengeResponder) -> Self {
        Self {
            policy,
            responder,
            connect_timeout: Duration::from_secs(10),
            interactive_timeout: Duration::from_secs(120),
        }
    }

    pub fn with_timeouts(
        mut self,
        connect: Duration,
        interactive: Duration,
    ) -> Result<Self, DomainError> {
        if connect.is_zero()
            || connect > Duration::from_secs(60)
            || !(Duration::from_secs(15)..=Duration::from_secs(300)).contains(&interactive)
        {
            return Err(DomainError::validation(
                "Invalid SSH authentication timeouts",
            ));
        }
        self.connect_timeout = connect;
        self.interactive_timeout = interactive;
        Ok(self)
    }
}

/// Detect a standard PAM first-factor password prompt (e.g. `Password: `,
/// `UNIX password:`, `user@host's password:`) while strictly excluding any
/// OTP / 2FA / token prompt such as `One-time password` or `Verification code`.
pub(crate) fn is_pam_password_prompt(prompt: &str) -> bool {
    let lower = prompt.trim().to_lowercase();
    if lower.is_empty() {
        return false;
    }
    let has_otp_marker = [
        "one-time",
        "one time",
        "otp",
        "totp",
        "verification",
        "authenticator",
        "2fa",
        "two-factor",
        "mfa",
        "security code",
        "token",
        "passcode",
        "动态",
        "验证码",
    ]
    .iter()
    .any(|marker| lower.contains(marker));
    if has_otp_marker {
        return false;
    }
    lower.contains("password") || lower.contains("口令") || lower.contains("密码")
}

impl PendingSshLogin {
    pub(super) async fn finish(
        mut self,
        user: &str,
        options: SshInteraction<'_>,
    ) -> Result<SshConnection, SshLoginError> {
        if options.policy == SshInteractionPolicy::Off {
            return Ok(self.without_interaction()?);
        }
        let pam_password = match &self.result {
            client::AuthResult::Success if options.policy == SshInteractionPolicy::RequireInput => {
                return Err(SshInteractionError::InputRequired.into());
            }
            client::AuthResult::Success => return Ok(self.connection),
            client::AuthResult::Failure {
                remaining_methods,
                partial_success: true,
            } => {
                if !remaining_methods.contains(&MethodKind::KeyboardInteractive) {
                    return Err(SshInteractionError::UnsupportedMethod.into());
                }
                None
            }
            client::AuthResult::Failure {
                remaining_methods,
                partial_success: false,
            } if self.authentication == SshAuthentication::Password
                && remaining_methods.contains(&MethodKind::KeyboardInteractive)
                && !remaining_methods.contains(&MethodKind::Password) =>
            {
                self.primary_secret.take()
            }
            _ => return Ok(self.without_interaction()?),
        };

        let mut disconnected = self.connection.disconnected.clone();
        let redaction_values = &mut self.connection.redaction_values;
        let handle = self
            .connection
            .handle
            .as_mut()
            .ok_or_else(DomainError::internal)?;
        let deadline = Instant::now() + options.interactive_timeout;
        tokio::select! {
            biased;
            _ = disconnected.changed() => return Err(SshInteractionError::Disconnected.into()),
            _ = sleep_until(deadline) => return Err(SshInteractionError::Timeout.into()),
            result = exchange(handle, user, options, pam_password, redaction_values, deadline) => result?,
        }
        Ok(self.connection)
    }
}

async fn exchange(
    handle: &mut client::Handle<PinnedHostKey>,
    user: &str,
    options: SshInteraction<'_>,
    mut pam_password: Option<Zeroizing<String>>,
    redaction_values: &mut Vec<Zeroizing<String>>,
    deadline: Instant,
) -> Result<(), SshInteractionError> {
    use SshInteractionError::*;
    let mut reply = handle
        .authenticate_keyboard_interactive_start(user, None)
        .await
        .map_err(|_| Disconnected)?;
    let mut round = 0;
    let mut saw_non_empty_round = false;
    let mut had_mfa_input = false;
    loop {
        if Instant::now() >= deadline {
            return Err(Timeout);
        }
        match reply {
            Reply::Success
                if options.policy == SshInteractionPolicy::RequireInput && !had_mfa_input =>
            {
                return Err(InputRequired);
            }
            Reply::Success => return Ok(()),
            Reply::Failure {
                partial_success: true,
                ..
            } => return Err(UnsupportedMethod),
            Reply::Failure { .. } => return Err(Rejected),
            Reply::InfoRequest {
                name,
                instructions,
                prompts,
            } => {
                round += 1;
                let challenge = SshChallenge::from_request(round, name, instructions, prompts)?;
                let all_empty = challenge.prompts.iter().all(|p| p.text.is_empty());
                let answers = if all_empty {
                    challenge
                        .prompts
                        .iter()
                        .map(|_| SshAnswer::new(String::new()))
                        .collect()
                } else if !saw_non_empty_round
                    && challenge.prompts.len() == 1
                    && !challenge.prompts[0].echo
                    && is_pam_password_prompt(&challenge.prompts[0].text)
                    && let Some(mut primary_pw) = pam_password.take()
                {
                    saw_non_empty_round = true;
                    vec![SshAnswer::new(std::mem::take(&mut *primary_pw))]
                } else {
                    saw_non_empty_round = true;
                    // Never allow PAM password auto-fill after any non-password round.
                    pam_password = None;
                    let answered = challenge.answers(options.responder, deadline).await?;
                    for ans in &answered {
                        let trimmed = ans.as_str().trim();
                        if !trimmed.is_empty() {
                            had_mfa_input = true;
                            if trimmed.len() >= 4 {
                                redaction_values.push(Zeroizing::new(ans.as_str().to_owned()));
                            }
                        }
                    }
                    answered
                };
                if Instant::now() >= deadline {
                    return Err(Timeout);
                }
                reply = handle
                    .authenticate_keyboard_interactive_respond(
                        answers.into_iter().map(SshAnswer::into_wire).collect(),
                    )
                    .await
                    .map_err(|_| Disconnected)?;
            }
        }
    }
}

impl SshChallenge {
    fn from_request(
        round: usize,
        name: String,
        instructions: String,
        prompts: Vec<client::Prompt>,
    ) -> Result<Self, SshInteractionError> {
        if round > MAX_INTERACTIVE_ROUNDS
            || prompts.len() > MAX_INTERACTIVE_PROMPTS
            || name.len()
                + instructions.len()
                + prompts.iter().map(|p| p.prompt.len()).sum::<usize>()
                > MAX_INTERACTIVE_TEXT_BYTES
        {
            return Err(SshInteractionError::ChallengeLimit);
        }
        Ok(Self {
            round,
            name,
            instructions,
            prompts: prompts
                .into_iter()
                .map(|p| SshPrompt {
                    text: p.prompt,
                    echo: p.echo,
                })
                .collect(),
        })
    }

    pub fn validate_answers<S: AsRef<str>>(
        &self,
        answers: &[S],
    ) -> Result<(), SshInteractionError> {
        if answers.len() != self.prompts.len()
            || self.prompts.iter().zip(answers).any(|(prompt, answer)| {
                let text = answer.as_ref();
                text.len() > MAX_INTERACTIVE_ANSWER_BYTES
                    || (prompt.text.is_empty() && !text.is_empty())
            })
        {
            return Err(SshInteractionError::InvalidAnswers);
        }
        Ok(())
    }

    async fn answers(
        self,
        responder: &dyn SshChallengeResponder,
        deadline: Instant,
    ) -> Result<Vec<SshAnswer>, SshInteractionError> {
        if self.prompts.iter().all(|p| p.text.is_empty()) {
            return Ok(self
                .prompts
                .iter()
                .map(|_| SshAnswer::new(String::new()))
                .collect());
        }
        let answers = responder.respond(self.clone(), deadline).await?;
        self.validate_answers(&answers)?;
        Ok(answers)
    }
}

impl AsRef<str> for SshAnswer {
    fn as_ref(&self) -> &str {
        self.as_str()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct FixedAnswers(Vec<String>);

    #[async_trait]
    impl SshChallengeResponder for FixedAnswers {
        async fn respond(
            &self,
            _: SshChallenge,
            _: Instant,
        ) -> Result<Vec<SshAnswer>, SshInteractionError> {
            Ok(self.0.iter().cloned().map(SshAnswer::new).collect())
        }
    }

    fn prompt(text: &str) -> client::Prompt {
        client::Prompt {
            prompt: text.to_owned(),
            echo: false,
        }
    }

    #[test]
    fn pam_password_detector_distinguishes_password_from_otp_prompts() {
        assert!(is_pam_password_prompt("Password: "));
        assert!(is_pam_password_prompt("UNIX password:"));
        assert!(is_pam_password_prompt("alice@bastion's password: "));
        assert!(is_pam_password_prompt("请输入密码："));
        assert!(!is_pam_password_prompt("One-time password: "));
        assert!(!is_pam_password_prompt("Verification code: "));
        assert!(!is_pam_password_prompt("Enter OTP password:"));
        assert!(!is_pam_password_prompt("动态口令: "));
    }

    #[test]
    fn challenge_limits_bound_rounds_prompts_and_total_text_bytes() {
        let request = |round, count, len| {
            SshChallenge::from_request(
                round,
                "a".repeat(len),
                "b".into(),
                (0..count).map(|_| prompt("码")).collect(),
            )
        };
        let max_name = MAX_INTERACTIVE_TEXT_BYTES - 1 - MAX_INTERACTIVE_PROMPTS * "码".len();
        assert!(request(MAX_INTERACTIVE_ROUNDS, MAX_INTERACTIVE_PROMPTS, max_name).is_ok());
        for invalid in [
            request(MAX_INTERACTIVE_ROUNDS + 1, 0, 0),
            request(1, MAX_INTERACTIVE_PROMPTS + 1, 0),
            request(1, MAX_INTERACTIVE_PROMPTS, max_name + 1),
        ] {
            assert!(matches!(invalid, Err(SshInteractionError::ChallengeLimit)));
        }
    }

    #[tokio::test]
    async fn answers_enforce_slot_arity_empty_slots_and_byte_cap() {
        let round = || {
            SshChallenge::from_request(
                1,
                String::new(),
                String::new(),
                vec![prompt("Code?"), prompt("")],
            )
            .unwrap()
        };
        let run = |values| async {
            let responder = FixedAnswers(values);
            round()
                .answers(&responder, Instant::now() + Duration::from_secs(1))
                .await
        };
        assert!(
            run(vec![
                "x".repeat(MAX_INTERACTIVE_ANSWER_BYTES),
                String::new()
            ])
            .await
            .is_ok()
        );
        for invalid in [
            vec![String::new()],
            vec![String::new(), String::new(), String::new()],
            vec![String::new(), "not empty".into()],
            vec![
                "码".repeat(MAX_INTERACTIVE_ANSWER_BYTES / 3 + 1),
                String::new(),
            ],
        ] {
            assert!(matches!(
                run(invalid).await,
                Err(SshInteractionError::InvalidAnswers)
            ));
        }
    }

    #[test]
    fn validates_connect_and_interactive_timeout_bounds() {
        let responder = FixedAnswers(vec![]);
        let options = |network, interactive| {
            SshInteraction::new(SshInteractionPolicy::IfRequested, &responder).with_timeouts(
                Duration::from_secs(network),
                Duration::from_secs(interactive),
            )
        };
        assert!(options(1, 15).is_ok());
        assert!(options(60, 300).is_ok());
        for (network, interactive) in [(0, 120), (61, 120), (10, 14), (10, 301)] {
            assert!(options(network, interactive).is_err());
        }
    }
}
