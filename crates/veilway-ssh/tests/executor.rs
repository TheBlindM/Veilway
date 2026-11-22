use russh::keys::ssh_key::rand_core::UnwrapErr;
use russh::{
    Channel, ChannelId,
    keys::{Algorithm, HashAlg, PrivateKey},
    server,
};
use std::sync::{Arc, Mutex};
use tokio::net::TcpListener;
use veilway_domain::{ConnectionRoute, ConnectorId, SshTarget, WorkspaceId};
use veilway_ssh::RusshExecutor;

#[derive(Default)]
struct Observed {
    command: String,
    stdin: Vec<u8>,
}
struct DeployServer {
    observed: Arc<Mutex<Observed>>,
}

impl server::Handler for DeployServer {
    type Error = russh::Error;
    async fn auth_password(
        &mut self,
        user: &str,
        password: &str,
    ) -> Result<server::Auth, Self::Error> {
        Ok(if user == "deploy" && password == "ssh-password" {
            server::Auth::Accept
        } else {
            server::Auth::reject()
        })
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
    async fn exec_request(
        &mut self,
        channel: ChannelId,
        data: &[u8],
        session: &mut server::Session,
    ) -> Result<(), Self::Error> {
        self.observed.lock().unwrap().command = String::from_utf8_lossy(data).into_owned();
        session.channel_success(channel)?;
        Ok(())
    }
    async fn data(
        &mut self,
        _: ChannelId,
        data: &[u8],
        _: &mut server::Session,
    ) -> Result<(), Self::Error> {
        self.observed.lock().unwrap().stdin.extend_from_slice(data);
        Ok(())
    }
    async fn channel_eof(
        &mut self,
        channel: ChannelId,
        session: &mut server::Session,
    ) -> Result<(), Self::Error> {
        let output = self.observed.lock().unwrap().stdin.clone();
        session.data(channel, output)?;
        // EOF may precede exit status on real servers. The client must wait
        // for status/close, while removing any echoed credential bytes.
        session.eof(channel)?;
        session.exit_status_request(channel, 0)?;
        session.close(channel)?;
        Ok(())
    }
}

#[tokio::test]
async fn deployment_uses_channel_stdin_and_scrubs_echoed_credentials() {
    let key = PrivateKey::random(&mut UnwrapErr(getrandom::SysRng), Algorithm::Ed25519).unwrap();
    let pin = key.public_key().fingerprint(HashAlg::Sha256).to_string();
    let config = Arc::new(server::Config {
        keys: vec![key],
        ..Default::default()
    });
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let observed = Arc::new(Mutex::new(Observed::default()));
    let server_observed = observed.clone();
    let task = tokio::spawn(async move {
        let (socket, _) = listener.accept().await.unwrap();
        let session = server::run_stream(
            config,
            socket,
            DeployServer {
                observed: server_observed,
            },
        )
        .await
        .unwrap();
        let _ = session.await;
    });
    let target = SshTarget {
        id: ConnectorId::new(),
        workspace_id: WorkspaceId::new(),
        name: "local".into(),
        description: None,
        host: "127.0.0.1".into(),
        port,
        user: "deploy".into(),
        credential_ref: "ssh-local".into(),
        authentication: veilway_domain::SshAuthentication::Password,
        host_key_sha256: pin,
        connection_route: ConnectionRoute::default(),
        image_repo_allowlist: vec!["registry.example/app".into()],
        created_at: time::OffsetDateTime::now_utc(),
    };
    let result = tokio::time::timeout(
        std::time::Duration::from_secs(5),
        RusshExecutor::new().run_pull_image(
            &target,
            "ssh-password",
            "registry.example",
            "registry-user:p'ass:$d",
            "registry.example/app:v1",
        ),
    )
    .await
    .unwrap()
    .unwrap();
    assert!(result.exit_ok);
    assert_eq!(result.stdout_tail, "[REDACTED]");
    let seen = observed.lock().unwrap();
    assert_eq!(seen.stdin, b"p'ass:$d");
    assert!(!seen.command.contains("p'ass:$d"));
    assert!(!seen.command.contains("ssh-password"));
    assert!(seen.command.contains("--password-stdin"));
    assert!(seen.command.contains("trap cleanup EXIT"));
    drop(seen);
    task.abort();
}
