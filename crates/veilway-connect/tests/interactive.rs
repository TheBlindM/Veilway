use std::{
    sync::{Arc, OnceLock, mpsc},
    time::Duration,
};

use async_trait::async_trait;
use russh::{
    Channel, MethodKind, MethodSet,
    keys::{Algorithm, HashAlg, PrivateKey as Key, PublicKey, ssh_key::rand_core::UnwrapErr},
    server::{self, Auth},
};
use tokio::{
    net::TcpListener,
    time::{Instant, timeout},
};
use veilway_connect::{
    ConnectionDialer, SshAnswer, SshChallenge, SshChallengeResponder, SshInteraction,
    SshInteractionError, SshLoginError,
};
use veilway_domain::{
    ConnectionRoute, ConnectionStage, DomainError, ErrorCode, NetworkEndpoint,
    SshAuthentication::{self, Certificate, Password, PrivateKey},
    SshInteractionPolicy::{self, IfRequested, Off, RequireInput},
};

#[derive(Clone, Copy, PartialEq)]
enum Flow {
    Direct,
    Reject,
    Unsupported,
    EmptyOnly,
    Whitespace,
    Interactive,
}
use Flow::*;

#[derive(Debug, PartialEq)]
enum Event {
    First(SshAuthentication),
    Started,
    Zero,
    Blank,
    Asked(usize),
    FormAccepted,
    Wrong,
    Confirmed,
}
use Event::*;

struct Upstream {
    flow: Flow,
    client_key: PublicKey,
    events: mpsc::Sender<Event>,
}

impl Upstream {
    fn first(&self, method: SshAuthentication) -> Auth {
        self.events.send(First(method)).unwrap();
        if self.flow == Direct {
            return Auth::Accept;
        }
        // Even an ordinary rejection advertises keyboard-interactive.
        let next = if self.flow == Unsupported {
            MethodKind::PublicKey
        } else {
            MethodKind::KeyboardInteractive
        };
        Auth::Reject {
            proceed_with_methods: Some(MethodSet::from(&[next][..])),
            partial_success: self.flow != Reject,
        }
    }
}

impl server::Handler for Upstream {
    type Error = russh::Error;

    async fn auth_password(&mut self, user: &str, password: &str) -> Result<Auth, Self::Error> {
        Ok(if user == "user" && password == "fixture-password" {
            self.first(Password)
        } else {
            Auth::reject()
        })
    }

    async fn auth_publickey(
        &mut self,
        user: &str,
        key: server::VerifiedPublicKey<'_>,
    ) -> Result<Auth, Self::Error> {
        if user != "user" || key.public_key.key_data() != self.client_key.key_data() {
            return Ok(Auth::reject());
        }
        Ok(self.first(PrivateKey))
    }

    async fn auth_openssh_certificate(
        &mut self,
        user: &str,
        certificate: &russh::keys::Certificate,
    ) -> Result<Auth, Self::Error> {
        if user != "user" || certificate.public_key() != self.client_key.key_data() {
            return Ok(Auth::reject());
        }
        Ok(self.first(Certificate))
    }

    async fn auth_keyboard_interactive(
        &mut self,
        user: &str,
        _: &str,
        response: Option<server::Response<'_>>,
    ) -> Result<Auth, Self::Error> {
        if user != "user" {
            return Ok(Auth::reject());
        }
        let ask = |prompts: Vec<_>| Auth::Partial {
            name: "fixture".into(),
            instructions: "Follow the prompts".into(),
            prompts: prompts.into(),
        };
        let answers = response.map(|items| items.collect::<Vec<_>>());
        let (event, next) = match answers.as_deref() {
            None if self.flow == Whitespace => (Started, ask(vec![("Code?".into(), false)])),
            Some(a) if a == ["  "] && self.flow == Whitespace => (Blank, Auth::Accept),
            None => (Started, ask(vec![])),
            Some([]) => (Zero, ask(vec![("".into(), false)])),
            Some(a) if a == [""] && self.flow == EmptyOnly => (Blank, Auth::Accept),
            Some(a) if a == [""] => (
                Blank,
                ask(vec![
                    ("Method?".into(), true),
                    ("".into(), false),
                    ("Code?".into(), false),
                ]),
            ),
            Some(a) if a == ["app", "", "123456"] => {
                (FormAccepted, ask(vec![("Continue?".into(), true)]))
            }
            Some(a) if a == ["yes"] => (Confirmed, Auth::Accept),
            Some(_) => (Wrong, Auth::reject()),
        };
        self.events.send(event).unwrap();
        Ok(next)
    }

    async fn channel_open_session(
        &mut self,
        _: Channel<server::Msg>,
        reply: server::ChannelOpenHandle,
        _: &mut server::Session,
    ) -> Result<(), Self::Error> {
        reply.accept().await;
        Ok(())
    }
}

struct Responder {
    code: Option<&'static str>,
    deadline: OnceLock<Instant>,
    events: mpsc::Sender<Event>,
}

#[async_trait]
impl SshChallengeResponder for Responder {
    async fn respond(
        &self,
        challenge: SshChallenge,
        deadline: Instant,
    ) -> Result<Vec<SshAnswer>, SshInteractionError> {
        assert_eq!(*self.deadline.get_or_init(|| deadline), deadline);
        self.events.send(Asked(challenge.round)).unwrap();
        assert_eq!(challenge.name, "fixture");
        assert_eq!(challenge.instructions, "Follow the prompts");
        let prompts: Vec<_> = challenge
            .prompts
            .iter()
            .map(|p| (p.text.as_str(), p.echo))
            .collect();
        let answers = match challenge.round {
            1 if prompts == [("Code?", false)] => vec!["  "],
            3 => {
                assert_eq!(prompts, [("Method?", true), ("", false), ("Code?", false)]);
                vec!["app", "", self.code.ok_or(SshInteractionError::Cancelled)?]
            }
            4 => {
                assert_eq!(prompts, [("Continue?", true)]);
                vec!["yes"]
            }
            _ => panic!("Empty rounds must not reach the responder"),
        };
        Ok(answers
            .into_iter()
            .map(|s| SshAnswer::new(s.into()))
            .collect())
    }
}

fn key() -> Key {
    Key::random(&mut UnwrapErr(getrandom::SysRng), Algorithm::Ed25519).unwrap()
}

fn certificate_bundle(client: &Key) -> String {
    use russh::keys::ssh_key::certificate::{Builder, CertType};
    let ca = key();
    let now = std::time::UNIX_EPOCH.elapsed().unwrap().as_secs();
    let mut builder = Builder::new_with_random_nonce(
        &mut UnwrapErr(getrandom::SysRng),
        client.public_key(),
        now - 60,
        now + 300,
    )
    .unwrap();
    builder.cert_type(CertType::User).unwrap();
    builder.valid_principal("user").unwrap();
    let certificate = builder.sign(&ca).unwrap();
    serde_json::json!({
        "private_key_pem": client.to_openssh(Default::default()).unwrap().as_str(),
        "certificate_openssh": certificate.to_openssh().unwrap(),
        "ca_key_sha256": ca.public_key().fingerprint(HashAlg::Sha256).to_string(),
    })
    .to_string()
}

async fn serve(
    flow: Flow,
    client_key: PublicKey,
    events: mpsc::Sender<Event>,
) -> (NetworkEndpoint, String, tokio::task::JoinHandle<()>) {
    let host_key = key();
    let pin = host_key
        .public_key()
        .fingerprint(HashAlg::Sha256)
        .to_string();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let target = NetworkEndpoint {
        host: "127.0.0.1".into(),
        port: listener.local_addr().unwrap().port(),
    };
    let upstream = Upstream {
        flow,
        client_key,
        events,
    };
    let task = tokio::spawn(async move {
        let config = server::Config {
            keys: vec![host_key],
            auth_rejection_time: Duration::ZERO,
            ..Default::default()
        };
        let (socket, _) = listener.accept().await.unwrap();
        let session = server::run_stream(Arc::new(config), socket, upstream)
            .await
            .unwrap();
        let _ = session.await;
    });
    (target, pin, task)
}

async fn login(
    method: SshAuthentication,
    flow: Flow,
    policy: SshInteractionPolicy,
    code: Option<&'static str>,
    expected: &[Event],
) -> Result<(), SshLoginError> {
    timeout(Duration::from_secs(5), async {
        let client_key = key();
        let secret = match method {
            Password => "fixture-password".to_owned(),
            PrivateKey => client_key
                .to_openssh(Default::default())
                .unwrap()
                .to_string(),
            Certificate => certificate_bundle(&client_key),
        };
        let (events, received) = mpsc::channel();
        let responder = Responder {
            code,
            deadline: OnceLock::new(),
            events: events.clone(),
        };
        let (target, pin, task) = serve(flow, client_key.public_key().clone(), events).await;
        let result = ConnectionDialer::default()
            .connect_ssh_with_interaction(
                &target,
                &ConnectionRoute::default(),
                &pin,
                "user",
                method,
                &secret,
                SshInteraction::new(policy, &responder),
            )
            .await;
        if let Ok(connection) = &result {
            connection
                .open_session()
                .await
                .expect("authenticated session channel");
        }
        let result = result.map(drop);
        task.await.unwrap();
        let mut trace = received.try_iter();
        assert_eq!(trace.next(), Some(First(method)));
        assert_eq!(trace.collect::<Vec<_>>(), expected);
        if let Err(error) = &result {
            if let SshLoginError::Connection(error) = error {
                assert_eq!(
                    error.connection.as_ref().map(|c| c.stage),
                    Some(ConnectionStage::Authentication)
                );
            }
            for value in [
                "fixture-password",
                "Follow the prompts",
                "Code?",
                "wrong-code",
            ] {
                assert!(!format!("{error:?} {error}").contains(value));
            }
        }
        result
    })
    .await
    .expect("SSH server and client should both terminate")
}

#[tokio::test]
async fn all_primary_methods_continue_on_the_same_connection() {
    let steps = [
        Started,
        Zero,
        Blank,
        Asked(3),
        FormAccepted,
        Asked(4),
        Confirmed,
    ];
    for method in [Password, PrivateKey, Certificate] {
        login(method, Interactive, RequireInput, Some("123456"), &steps)
            .await
            .unwrap();
    }
}

#[tokio::test]
async fn direct_and_empty_only_success_do_not_satisfy_required_input() {
    login(Password, Direct, Off, None, &[]).await.unwrap();
    for (flow, expected) in [
        (Direct, &[][..]),
        (EmptyOnly, &[Started, Zero, Blank]),
        (Whitespace, &[Started, Asked(1), Blank]),
    ] {
        login(Password, flow, IfRequested, None, expected)
            .await
            .unwrap();
        let error = login(Password, flow, RequireInput, None, expected)
            .await
            .unwrap_err();
        assert!(matches!(
            error,
            SshLoginError::Interaction(SshInteractionError::InputRequired)
        ));
    }
}

#[tokio::test]
async fn only_partial_success_with_an_enabled_and_offered_method_starts_interaction() {
    for (flow, policy) in [
        (Reject, IfRequested),
        (Unsupported, RequireInput),
        (Interactive, Off),
    ] {
        login(Password, flow, policy, None, &[]).await.unwrap_err();
    }
}

#[tokio::test]
async fn wrong_answer_and_cancellation_stop_without_retrying() {
    let steps = [Started, Zero, Blank, Asked(3), Wrong];
    let error = login(
        Password,
        Interactive,
        IfRequested,
        Some("wrong-code"),
        &steps,
    )
    .await
    .unwrap_err();
    assert!(matches!(
        error,
        SshLoginError::Interaction(SshInteractionError::Rejected)
    ));
    let cancelled = login(Password, Interactive, RequireInput, None, &steps[..4])
        .await
        .unwrap_err();
    assert_eq!(
        DomainError::from(cancelled).code,
        ErrorCode::InvocationCancelled
    );
}

struct Waiting(tokio::sync::Notify);

#[async_trait]
impl SshChallengeResponder for Waiting {
    async fn respond(
        &self,
        _: SshChallenge,
        _: Instant,
    ) -> Result<Vec<SshAnswer>, SshInteractionError> {
        self.0.notify_one();
        std::future::pending().await
    }
}

#[tokio::test]
async fn timeout_and_dropping_a_pending_login_close_the_server_session() {
    for expire in [false, true] {
        let (events, received) = mpsc::channel();
        let (target, pin, task) = serve(Interactive, key().public_key().clone(), events).await;
        let waiting = Waiting(tokio::sync::Notify::new());
        let options = SshInteraction::new(RequireInput, &waiting)
            .with_timeouts(Duration::from_secs(5), Duration::from_secs(15))
            .unwrap();
        let dialer = ConnectionDialer::default();
        let route = ConnectionRoute::default();
        let mut attempt = Box::pin(dialer.connect_ssh_with_interaction(
            &target,
            &route,
            &pin,
            "user",
            Password,
            "fixture-password",
            options,
        ));
        tokio::select! {
            _ = waiting.0.notified() => {}
            _ = &mut attempt => panic!("login completed without a response"),
        }
        if expire {
            // Freeze only after the real socket and handshake have completed.
            tokio::time::pause();
            tokio::time::advance(Duration::from_secs(16)).await;
            tokio::time::resume();
            let result = timeout(Duration::from_secs(1), &mut attempt).await.unwrap();
            assert!(matches!(
                result,
                Err(SshLoginError::Interaction(SshInteractionError::Timeout))
            ));
        }
        drop(attempt);
        timeout(Duration::from_secs(2), task)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(
            received.try_iter().collect::<Vec<_>>(),
            [First(Password), Started, Zero, Blank]
        );
    }
}

#[tokio::test]
async fn the_final_targets_responder_is_never_used_for_a_jump() {
    use veilway_credential::{
        CredentialProvider, CredentialRef, OutboundRequest, OutboundResponse,
    };
    use veilway_domain::SshJumpHost;

    struct JumpSecret;
    #[async_trait]
    impl CredentialProvider for JumpSecret {
        async fn execute_with_credential(
            &self,
            _: &CredentialRef,
            _: OutboundRequest,
        ) -> Result<OutboundResponse, DomainError> {
            Ok(OutboundResponse {
                status: 200,
                body: serde_json::json!({"secret": "fixture-password"}),
            })
        }
    }

    let (events, received) = mpsc::channel();
    let (endpoint, pin, task) = serve(Interactive, key().public_key().clone(), events).await;
    let route = ConnectionRoute {
        jump_hosts: vec![SshJumpHost {
            endpoint,
            user: "user".into(),
            credential_ref: "jump".into(),
            authentication: Password,
            host_key_sha256: pin.clone(),
        }],
        proxy: None,
    };
    let target = NetworkEndpoint {
        host: "127.0.0.1".into(),
        port: 1,
    };
    let responder = Waiting(tokio::sync::Notify::new());
    let result = ConnectionDialer::with_provider(Arc::new(JumpSecret))
        .connect_ssh_with_interaction(
            &target,
            &route,
            &pin,
            "user",
            Password,
            "target-password",
            SshInteraction::new(IfRequested, &responder),
        )
        .await;
    let Err(SshLoginError::Connection(error)) = result else {
        panic!("expected the jump to fail without interaction");
    };
    let failure = error.connection.unwrap();
    assert_eq!(failure.stage, ConnectionStage::Authentication);
    assert_eq!(failure.jump, Some(1));
    timeout(Duration::from_secs(2), task)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(received.try_iter().collect::<Vec<_>>(), [First(Password)]);
}
