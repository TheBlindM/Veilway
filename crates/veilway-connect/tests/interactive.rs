//! Protocol-level `russh::server` tests for vendor-neutral SSH `keyboard-interactive`
//! authentication across multi-method `partial_success` chaining AND pure PAM stacks (`ADR-0032`).

use std::{
    borrow::Cow,
    sync::{
        Arc, Mutex,
        atomic::{AtomicUsize, Ordering},
    },
    time::Duration,
};

use async_trait::async_trait;
use russh::{
    Channel, ChannelId, MethodKind, MethodSet,
    keys::{Algorithm, HashAlg, PrivateKey, PublicKey, ssh_key::rand_core::UnwrapErr},
    server::{self, Auth, Handler, Msg, Response, Session},
};
use tokio::{net::TcpListener, time::Instant};
use veilway_connect::{
    ConnectionDialer, SshAnswer, SshChallenge, SshChallengeResponder, SshInteraction,
    SshInteractionError, SshLoginError,
};
use veilway_domain::{
    ConnectionRoute, ConnectionStage, NetworkEndpoint, SshAuthentication, SshInteractionPolicy,
};

#[derive(Clone)]
enum ServerMode {
    /// Path A: `publickey` returns `partial_success: true`, followed by 1 OTP prompt.
    PublicKeyThenOtp {
        expected_pub: PublicKey,
        expected_otp: String,
    },
    /// Path B (Pure PAM): `PasswordAuthentication no` + `KbdInteractiveAuthentication yes`.
    /// `auth_password` returns `Reject { partial_success: false, remaining_methods: [KeyboardInteractive] }`.
    /// Round 1 asks `Password: ` (echo=false); Round 2 (optional) asks `Verification code: ` (echo=false).
    PurePam {
        expected_password: String,
        expected_otp: Option<String>,
    },
    /// Excessive rounds (`> 6`) to verify `ChallengeLimit` protection.
    EndlessPrompts,
}

#[derive(Clone)]
struct InteractiveFixture {
    mode: ServerMode,
    step: usize,
}

impl Handler for InteractiveFixture {
    type Error = russh::Error;

    async fn auth_publickey(
        &mut self,
        _user: &str,
        public_key: server::VerifiedPublicKey<'_>,
    ) -> Result<Auth, Self::Error> {
        match &self.mode {
            ServerMode::PublicKeyThenOtp { expected_pub, .. }
                if public_key.public_key.key_data() == expected_pub.key_data() =>
            {
                Ok(Auth::Reject {
                    proceed_with_methods: Some(MethodSet::from(
                        &[MethodKind::KeyboardInteractive][..],
                    )),
                    partial_success: true,
                })
            }
            _ => Ok(Auth::Reject {
                proceed_with_methods: Some(MethodSet::from(&[MethodKind::KeyboardInteractive][..])),
                partial_success: false,
            }),
        }
    }

    async fn auth_password(&mut self, _user: &str, _password: &str) -> Result<Auth, Self::Error> {
        match &self.mode {
            ServerMode::PurePam { .. } => Ok(Auth::Reject {
                proceed_with_methods: Some(MethodSet::from(&[MethodKind::KeyboardInteractive][..])),
                partial_success: false,
            }),
            ServerMode::EndlessPrompts => Ok(Auth::Reject {
                proceed_with_methods: Some(MethodSet::from(&[MethodKind::KeyboardInteractive][..])),
                partial_success: true,
            }),
            _ => Ok(Auth::Reject {
                proceed_with_methods: None,
                partial_success: false,
            }),
        }
    }

    async fn auth_keyboard_interactive<'a>(
        &'a mut self,
        _user: &str,
        _submethods: &str,
        response: Option<Response<'a>>,
    ) -> Result<Auth, Self::Error> {
        match &self.mode {
            ServerMode::PublicKeyThenOtp { expected_otp, .. } => match (self.step, response) {
                (0, None) => {
                    self.step = 1;
                    // Start with an empty RFC 4256 preamble round, then send real prompt on round 2.
                    Ok(Auth::Partial {
                        name: Cow::Borrowed("PAM"),
                        instructions: Cow::Borrowed(""),
                        prompts: Cow::Owned(vec![]),
                    })
                }
                (1, Some(_)) => {
                    self.step = 2;
                    Ok(Auth::Partial {
                        name: Cow::Borrowed("Two-Factor"),
                        instructions: Cow::Borrowed("Enter authenticator code"),
                        prompts: Cow::Owned(vec![(Cow::Borrowed("Verification code: "), false)]),
                    })
                }
                (2, Some(mut resp)) => {
                    let code = resp
                        .next()
                        .and_then(|b| std::str::from_utf8(&b).ok().map(str::to_owned))
                        .unwrap_or_default();
                    if &code == expected_otp {
                        Ok(Auth::Accept)
                    } else {
                        Ok(Auth::Reject {
                            proceed_with_methods: None,
                            partial_success: false,
                        })
                    }
                }
                _ => Ok(Auth::Reject {
                    proceed_with_methods: None,
                    partial_success: false,
                }),
            },
            ServerMode::PurePam {
                expected_password,
                expected_otp,
            } => match (self.step, response) {
                (0, None) => {
                    self.step = 1;
                    Ok(Auth::Partial {
                        name: Cow::Borrowed(""),
                        instructions: Cow::Borrowed(""),
                        prompts: Cow::Owned(vec![(Cow::Borrowed("Password: "), false)]),
                    })
                }
                (1, Some(mut resp)) => {
                    let pw = resp
                        .next()
                        .and_then(|b| std::str::from_utf8(&b).ok().map(str::to_owned))
                        .unwrap_or_default();
                    if &pw != expected_password {
                        return Ok(Auth::Reject {
                            proceed_with_methods: None,
                            partial_success: false,
                        });
                    }
                    if expected_otp.is_some() {
                        self.step = 2;
                        Ok(Auth::Partial {
                            name: Cow::Borrowed(""),
                            instructions: Cow::Borrowed(""),
                            prompts: Cow::Owned(vec![(
                                Cow::Borrowed("Verification code: "),
                                false,
                            )]),
                        })
                    } else {
                        Ok(Auth::Accept)
                    }
                }
                (2, Some(mut resp)) => {
                    let code = resp
                        .next()
                        .and_then(|b| std::str::from_utf8(&b).ok().map(str::to_owned))
                        .unwrap_or_default();
                    if Some(code.as_str()) == expected_otp.as_deref() {
                        Ok(Auth::Accept)
                    } else {
                        Ok(Auth::Reject {
                            proceed_with_methods: None,
                            partial_success: false,
                        })
                    }
                }
                _ => Ok(Auth::Reject {
                    proceed_with_methods: None,
                    partial_success: false,
                }),
            },
            ServerMode::EndlessPrompts => {
                self.step += 1;
                Ok(Auth::Partial {
                    name: Cow::Borrowed("Loop"),
                    instructions: Cow::Borrowed(""),
                    prompts: Cow::Owned(vec![(Cow::Borrowed("Code: "), false)]),
                })
            }
        }
    }

    async fn channel_open_session(
        &mut self,
        _channel: Channel<Msg>,
        reply: server::ChannelOpenHandle,
        _session: &mut Session,
    ) -> Result<(), Self::Error> {
        reply.accept().await;
        Ok(())
    }

    async fn exec_request(
        &mut self,
        channel: ChannelId,
        data: &[u8],
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        session.channel_success(channel)?;
        session.data(channel, data.to_vec())?;
        session.exit_status_request(channel, 0)?;
        session.eof(channel)?;
        session.close(channel)?;
        Ok(())
    }
}

async fn spawn_server(mode: ServerMode) -> (NetworkEndpoint, String) {
    let host_key =
        PrivateKey::random(&mut UnwrapErr(getrandom::SysRng), Algorithm::Ed25519).unwrap();
    let pin = host_key
        .public_key()
        .fingerprint(HashAlg::Sha256)
        .to_string();
    let config = Arc::new(server::Config {
        keys: vec![host_key],
        auth_rejection_time: Duration::ZERO,
        auth_rejection_time_initial: Some(Duration::ZERO),
        ..Default::default()
    });
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            let cfg = config.clone();
            let handler = InteractiveFixture {
                mode: mode.clone(),
                step: 0,
            };
            tokio::spawn(async move {
                let _ = server::run_stream(cfg, stream, handler).await;
            });
        }
    });
    (
        NetworkEndpoint {
            host: "127.0.0.1".into(),
            port: addr.port(),
        },
        pin,
    )
}

struct RecordingResponder {
    seen_prompts: Mutex<Vec<Vec<String>>>,
    reply_with: String,
    calls: AtomicUsize,
}

impl RecordingResponder {
    fn new(reply_with: &str) -> Self {
        Self {
            seen_prompts: Mutex::new(Vec::new()),
            reply_with: reply_with.to_owned(),
            calls: AtomicUsize::new(0),
        }
    }
}

#[async_trait]
impl SshChallengeResponder for RecordingResponder {
    async fn respond(
        &self,
        challenge: SshChallenge,
        _deadline: Instant,
    ) -> Result<Vec<SshAnswer>, SshInteractionError> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        let texts: Vec<String> = challenge.prompts.iter().map(|p| p.text.clone()).collect();
        self.seen_prompts.lock().unwrap().push(texts);
        Ok(challenge
            .prompts
            .iter()
            .map(|p| {
                if p.text.is_empty() {
                    SshAnswer::new(String::new())
                } else {
                    SshAnswer::new(self.reply_with.clone())
                }
            })
            .collect())
    }
}

#[tokio::test]
async fn publickey_partial_success_chains_into_keyboard_interactive_and_redacts_echoed_answer() {
    let user_key =
        PrivateKey::random(&mut UnwrapErr(getrandom::SysRng), Algorithm::Ed25519).unwrap();
    let user_pem = user_key.to_openssh(Default::default()).unwrap().to_string();
    let (endpoint, pin) = spawn_server(ServerMode::PublicKeyThenOtp {
        expected_pub: user_key.public_key().clone(),
        expected_otp: "654321".into(),
    })
    .await;

    let responder = RecordingResponder::new("654321");
    let dialer = ConnectionDialer::default();
    let conn = dialer
        .connect_ssh_with_interaction(
            &endpoint,
            &ConnectionRoute::default(),
            &pin,
            "alice",
            SshAuthentication::PrivateKey,
            &user_pem,
            false,
            SshInteraction::new(SshInteractionPolicy::RequireInput, &responder),
        )
        .await
        .unwrap();

    // Empty preamble round was auto-acknowledged; responder only saw the real OTP prompt!
    assert_eq!(responder.calls.load(Ordering::SeqCst), 1);
    assert_eq!(
        *responder.seen_prompts.lock().unwrap(),
        vec![vec!["Verification code: ".to_owned()]]
    );
    // Post-auth output redactor strips accidental OTP echoes as well.
    assert_eq!(conn.redact_output("welcome 654321!"), "welcome [REDACTED]!");
    let _channel = conn.open_session().await.unwrap();
}

#[tokio::test]
async fn pure_pam_keyboard_interactive_autofills_password_once_and_forwards_mfa_challenge() {
    let (endpoint, pin) = spawn_server(ServerMode::PurePam {
        expected_password: "correct-horse-battery".into(),
        expected_otp: Some("112233".into()),
    })
    .await;

    let responder = RecordingResponder::new("112233");
    let dialer = ConnectionDialer::default();
    let conn = dialer
        .connect_ssh_with_interaction(
            &endpoint,
            &ConnectionRoute::default(),
            &pin,
            "ubuntu",
            SshAuthentication::Password,
            "correct-horse-battery",
            true,
            SshInteraction::new(SshInteractionPolicy::RequireInput, &responder),
        )
        .await
        .unwrap();

    // Primary password was filled silently by the broker on Round 1 (`Password: `);
    // the human/TOTP responder was ONLY asked for Round 2 (`Verification code: `)!
    assert_eq!(responder.calls.load(Ordering::SeqCst), 1);
    assert_eq!(
        *responder.seen_prompts.lock().unwrap(),
        vec![vec!["Verification code: ".to_owned()]]
    );
    let _channel = conn.open_session().await.unwrap();
}

#[tokio::test]
async fn pure_pam_password_only_succeeds_under_if_requested_but_fails_require_input() {
    let (endpoint, pin) = spawn_server(ServerMode::PurePam {
        expected_password: "pam-only-password".into(),
        expected_otp: None,
    })
    .await;

    let responder = RecordingResponder::new("unused");
    let dialer = ConnectionDialer::default();

    // Under `IfRequested`, pure-PAM password-only host succeeds with zero responder prompts.
    let conn = dialer
        .connect_ssh_with_interaction(
            &endpoint,
            &ConnectionRoute::default(),
            &pin,
            "ubuntu",
            SshAuthentication::Password,
            "pam-only-password",
            false,
            SshInteraction::new(SshInteractionPolicy::IfRequested, &responder),
        )
        .await
        .unwrap();
    assert_eq!(responder.calls.load(Ordering::SeqCst), 0);
    drop(conn);

    // Under `RequireInput`, auto-filling primary password alone does NOT satisfy the MFA requirement.
    let err = dialer
        .connect_ssh_with_interaction(
            &endpoint,
            &ConnectionRoute::default(),
            &pin,
            "ubuntu",
            SshAuthentication::Password,
            "pam-only-password",
            false,
            SshInteraction::new(SshInteractionPolicy::RequireInput, &responder),
        )
        .await
        .err()
        .unwrap();
    assert!(matches!(
        err,
        SshLoginError::Interaction(SshInteractionError::InputRequired)
    ));
}

#[tokio::test]
async fn wrong_host_key_is_rejected_before_invoking_interactive_responder_and_endless_rounds_cap() {
    let (endpoint, _real_pin) = spawn_server(ServerMode::EndlessPrompts).await;
    let wrong_key =
        PrivateKey::random(&mut UnwrapErr(getrandom::SysRng), Algorithm::Ed25519).unwrap();
    let wrong_pin = wrong_key
        .public_key()
        .fingerprint(HashAlg::Sha256)
        .to_string();

    let responder = RecordingResponder::new("000000");
    let dialer = ConnectionDialer::default();
    let host_err = dialer
        .connect_ssh_with_interaction(
            &endpoint,
            &ConnectionRoute::default(),
            &wrong_pin,
            "root",
            SshAuthentication::Password,
            "pw",
            false,
            SshInteraction::new(SshInteractionPolicy::IfRequested, &responder),
        )
        .await
        .err()
        .unwrap();
    assert_eq!(responder.calls.load(Ordering::SeqCst), 0);
    match host_err {
        SshLoginError::Connection(e) => {
            assert_eq!(
                e.connection.as_ref().map(|c| c.stage),
                Some(ConnectionStage::HostKey)
            );
        }
        other => panic!("expected host key error, got {other:?}"),
    }

    // With the real pin on EndlessPrompts, `ChallengeLimit` terminates after 6 rounds.
    let (loop_ep, loop_pin) = spawn_server(ServerMode::EndlessPrompts).await;
    let loop_resp = RecordingResponder::new("123456");
    let limit_err = dialer
        .connect_ssh_with_interaction(
            &loop_ep,
            &ConnectionRoute::default(),
            &loop_pin,
            "root",
            SshAuthentication::Password,
            "pw",
            false,
            SshInteraction::new(SshInteractionPolicy::IfRequested, &loop_resp),
        )
        .await
        .err()
        .unwrap();
    assert!(matches!(
        limit_err,
        SshLoginError::Interaction(SshInteractionError::ChallengeLimit)
    ));
    assert_eq!(loop_resp.calls.load(Ordering::SeqCst), 6);
}
