//! RFC 4256 continuation on the already pinned and partially authenticated SSH
//! connection. Only the caller knows which human may answer for that connection.

use super::{PendingSshLogin, PinnedHostKey, SshConnection};
use async_trait::async_trait;
use russh::{MethodKind, client, client::KeyboardInteractiveAuthResponse as Reply};
use std::time::Duration;
use tokio::time::{Instant, sleep_until};
use veilway_domain::{ConnectionStage, DomainError, ErrorCode, SshInteractionPolicy};
use zeroize::Zeroizing;

const MAX_ROUNDS: usize = 8;
const MAX_PROMPTS: usize = 8;
const MAX_TEXT_BYTES: usize = 8192;
const MAX_ANSWER_BYTES: usize = 1024;

/// Untrusted server text. Never log these fields or interpret them as markup.
pub struct SshPrompt {
    pub text: String,
    /// A server hint only. Responders should mask sensitive input regardless.
    pub echo: bool,
}

/// One info request. Round numbers start at one and include empty exchanges.
pub struct SshChallenge {
    pub round: usize,
    pub name: String,
    pub instructions: String,
    pub prompts: Vec<SshPrompt>,
}

/// Deliberately neither printable nor serializable. Erased on drop until
/// ownership must pass to russh, whose API takes plain strings.
pub struct SshAnswer(Zeroizing<String>);

impl SshAnswer {
    pub fn new(value: String) -> Self {
        Self(Zeroizing::new(value))
    }

    fn into_wire(mut self) -> String {
        std::mem::take(&mut *self.0)
    }
}

/// The coordinator can distinguish interaction outcomes without parsing text.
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

/// Fixed outcomes only. A responder cannot forward arbitrary upstream text
/// or secrets into the caller's diagnostics.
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

/// Scoped to one connection attempt. Return one answer per prompt in order,
/// including an empty answer for each empty prompt. An all-empty round needs
/// no user interaction. Drop any pending request when this future is dropped.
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
    interactive_timeout: Duration,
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
        // The caller may have spent part of a one-second budget on admission.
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

impl PendingSshLogin {
    pub(super) async fn finish(
        mut self,
        user: &str,
        options: SshInteraction<'_>,
    ) -> Result<SshConnection, SshLoginError> {
        if options.policy == SshInteractionPolicy::Off {
            return Ok(self.without_interaction()?);
        }
        match &self.result {
            client::AuthResult::Success if options.policy == SshInteractionPolicy::RequireInput => {
                return Err(SshInteractionError::InputRequired.into());
            }
            client::AuthResult::Failure {
                remaining_methods,
                partial_success: true,
            } => {
                if !remaining_methods.contains(&MethodKind::KeyboardInteractive) {
                    return Err(SshInteractionError::UnsupportedMethod.into());
                }
            }
            _ => return Ok(self.without_interaction()?),
        }

        let handle = self
            .connection
            .handle
            .as_mut()
            .ok_or_else(DomainError::internal)?;
        let deadline = Instant::now() + options.interactive_timeout;
        tokio::select! {
            biased;
            _ = self.connection.disconnected.changed() => return Err(SshInteractionError::Disconnected.into()),
            _ = sleep_until(deadline) => return Err(SshInteractionError::Timeout.into()),
            result = exchange(handle, user, options, deadline) => result?,
        }
        Ok(self.connection)
    }
}

async fn exchange(
    handle: &mut client::Handle<PinnedHostKey>,
    user: &str,
    options: SshInteraction<'_>,
    deadline: Instant,
) -> Result<(), SshInteractionError> {
    use SshInteractionError::*;
    let mut reply = handle
        .authenticate_keyboard_interactive_start(user, None)
        .await
        .map_err(|_| Disconnected)?;
    let mut round = 0;
    let mut had_input = false;
    loop {
        if Instant::now() >= deadline {
            return Err(Timeout);
        }
        match reply {
            Reply::Success
                if options.policy == SshInteractionPolicy::RequireInput && !had_input =>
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
                let answers = challenge.answers(options.responder, deadline).await?;
                // Never enqueue a late answer if the responder and timer become
                // ready during the same poll.
                if Instant::now() >= deadline {
                    return Err(Timeout);
                }
                had_input |= answers.iter().any(|answer| !answer.0.trim().is_empty());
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
        if round > MAX_ROUNDS
            || prompts.len() > MAX_PROMPTS
            || name.len()
                + instructions.len()
                + prompts.iter().map(|p| p.prompt.len()).sum::<usize>()
                > MAX_TEXT_BYTES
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

    async fn answers(
        self,
        responder: &dyn SshChallengeResponder,
        deadline: Instant,
    ) -> Result<Vec<SshAnswer>, SshInteractionError> {
        let empty: Vec<_> = self.prompts.iter().map(|p| p.text.is_empty()).collect();
        if empty.iter().all(|&is_empty| is_empty) {
            return Ok(empty
                .iter()
                .map(|_| SshAnswer::new(String::new()))
                .collect());
        }
        let answers = responder.respond(self, deadline).await?;
        if answers.len() != empty.len()
            || answers.iter().zip(empty).any(|(answer, is_empty)| {
                answer.0.len() > MAX_ANSWER_BYTES || (is_empty && !answer.0.is_empty())
            })
        {
            return Err(SshInteractionError::InvalidAnswers);
        }
        Ok(answers)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct Answers(Vec<String>);

    #[async_trait]
    impl SshChallengeResponder for Answers {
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
    fn limits_apply_to_every_round_including_empty_requests_and_all_text_fields() {
        let request = |round, count, len| {
            SshChallenge::from_request(
                round,
                "a".repeat(len),
                "b".into(),
                (0..count).map(|_| prompt("码")).collect(),
            )
        };
        let max_name = MAX_TEXT_BYTES - 1 - MAX_PROMPTS * "码".len();
        assert!(request(MAX_ROUNDS, MAX_PROMPTS, max_name).is_ok());
        for invalid in [
            request(MAX_ROUNDS + 1, 0, 0),
            request(1, MAX_PROMPTS + 1, 0),
            request(1, MAX_PROMPTS, max_name + 1),
        ] {
            assert!(matches!(invalid, Err(SshInteractionError::ChallengeLimit)));
        }
    }

    #[tokio::test]
    async fn answers_preserve_empty_slots_and_are_bounded_in_bytes() {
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
            let responder = Answers(values);
            round()
                .answers(&responder, Instant::now() + Duration::from_secs(1))
                .await
        };
        assert!(
            run(vec!["x".repeat(MAX_ANSWER_BYTES), String::new()])
                .await
                .is_ok()
        );
        for invalid in [
            vec![String::new()],
            vec![String::new(), String::new(), String::new()],
            vec![String::new(), "not empty".into()],
            vec!["码".repeat(MAX_ANSWER_BYTES / 3 + 1), String::new()],
        ] {
            assert!(matches!(
                run(invalid).await,
                Err(SshInteractionError::InvalidAnswers)
            ));
        }
    }

    #[test]
    fn validates_network_and_interaction_budgets_independently() {
        let responder = Answers(vec![]);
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
