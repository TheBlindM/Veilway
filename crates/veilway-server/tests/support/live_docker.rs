//! Explicit opt-in external boundary: actual Docker and an authenticated registry.
//! Every resource is disposable, randomly named and owned by this fixture.
use russh::keys::ssh_key::rand_core::UnwrapErr;
use russh::{
    Channel, ChannelId,
    keys::{Algorithm, HashAlg, PrivateKey},
    server,
};
use std::{
    os::unix::fs::PermissionsExt,
    path::PathBuf,
    process::{Output, Stdio},
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};
use tokio::{io::AsyncWriteExt, net::TcpListener, process::Command, task::JoinHandle};
use veilway_credential::{CredentialProvider, CredentialRef, OutboundRequest, OutboundResponse};
use veilway_domain::{DomainError, NetworkEndpoint};

fn random_secret() -> String {
    let mut bytes = [0; 24];
    getrandom::fill(&mut bytes).expect("fixture entropy");
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

async fn output(mut command: Command, input: Option<&[u8]>) -> Output {
    command
        .stdin(if input.is_some() {
            Stdio::piped()
        } else {
            Stdio::null()
        })
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true);
    let mut child = command
        .spawn()
        .expect("required live Docker test command unavailable");
    tokio::time::timeout(Duration::from_secs(60), async {
        if let Some(input) = input {
            let mut stdin = child.stdin.take().unwrap();
            stdin.write_all(input).await.unwrap();
            stdin.shutdown().await.unwrap();
        }
        child.wait_with_output().await.unwrap()
    })
    .await
    .expect("live Docker command timed out")
}

#[derive(Clone)]
struct Docker {
    binary: PathBuf,
    endpoint: String,
    config: Arc<tempfile::TempDir>,
}
impl Docker {
    fn command(&self) -> Command {
        let mut command = Command::new(&self.binary);
        command
            .env_clear()
            .env("PATH", "/usr/bin:/bin:/usr/local/bin:/opt/homebrew/bin")
            .args(["--host", &self.endpoint, "--config"])
            .arg(self.config.path());
        command
    }
    async fn run(&self, args: &[&str], input: Option<&[u8]>) -> Output {
        let mut command = self.command();
        command.args(args);
        output(command, input).await
    }
    async fn checked(&self, args: &[&str], input: Option<&[u8]>) -> String {
        let result = self.run(args, input).await;
        assert!(
            result.status.success(),
            "Docker {} failed: {}",
            args[0],
            String::from_utf8_lossy(&result.stderr)
        );
        String::from_utf8(result.stdout).unwrap().trim().to_owned()
    }
    fn cleanup(&self, args: &[&str]) {
        // Panic/cancellation fallback, bounded even when the daemon disappears.
        let mut command = std::process::Command::new(&self.binary);
        command
            .env_clear()
            .env("PATH", "/usr/bin:/bin:/usr/local/bin:/opt/homebrew/bin")
            .args(["--host", &self.endpoint, "--config"])
            .arg(self.config.path())
            .args(args)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null());
        if let Ok(mut child) = command.spawn() {
            let deadline = Instant::now() + Duration::from_secs(10);
            loop {
                if child.try_wait().ok().flatten().is_some() {
                    break;
                }
                if Instant::now() >= deadline {
                    let _ = child.kill();
                    let _ = child.wait();
                    break;
                }
                std::thread::sleep(Duration::from_millis(20));
            }
        }
    }
}

pub struct Registry {
    docker: Docker,
    directory: tempfile::TempDir,
    name: String,
    pub authority: String,
    pub image: String,
    pub digest: String,
    pub password: String,
}
impl Registry {
    pub async fn start() -> Self {
        let image = std::env::var("VEILWAY_TEST_REGISTRY_IMAGE")
            .expect("explicit live test requires VEILWAY_TEST_REGISTRY_IMAGE");
        let (repository, digest) = image
            .split_once("@sha256:")
            .expect("registry image must be digest-pinned");
        assert!(matches!(
            repository,
            "registry" | "docker.io/library/registry"
        ));
        assert!(digest.len() == 64 && digest.bytes().all(|byte| byte.is_ascii_hexdigit()));
        let endpoint = std::env::var("VEILWAY_TEST_DOCKER_ENDPOINT")
            .expect("explicit live test requires VEILWAY_TEST_DOCKER_ENDPOINT");
        assert!(
            endpoint.starts_with("unix:///"),
            "live tests require an explicit local Unix Docker endpoint"
        );
        let docker = Docker {
            binary: std::env::var_os("VEILWAY_TEST_DOCKER_RUNTIME")
                .map(PathBuf::from)
                .unwrap_or_else(|| "docker".into()),
            endpoint,
            config: Arc::new(
                tempfile::Builder::new()
                    .prefix("veilway-docker-client-")
                    .tempdir()
                    .unwrap(),
            ),
        };
        let directory = tempfile::Builder::new()
            .prefix("veilway-registry-test-")
            .tempdir()
            .unwrap();
        let name = directory
            .path()
            .file_name()
            .unwrap()
            .to_str()
            .unwrap()
            .to_owned();
        let password = random_secret();
        let mut htpasswd = Command::new(
            std::env::var_os("VEILWAY_TEST_HTPASSWD").unwrap_or_else(|| "htpasswd".into()),
        );
        htpasswd.args(["-niB", "deployer"]);
        let hashed = output(htpasswd, Some(format!("{password}\n").as_bytes())).await;
        assert!(
            hashed.status.success(),
            "htpasswd must support bcrypt and stdin"
        );
        std::fs::write(directory.path().join("htpasswd"), hashed.stdout).unwrap();
        std::fs::set_permissions(directory.path(), std::fs::Permissions::from_mode(0o755)).unwrap();
        std::fs::set_permissions(
            directory.path().join("htpasswd"),
            std::fs::Permissions::from_mode(0o444),
        )
        .unwrap();
        let mount = format!(
            "type=bind,source={},target=/auth,readonly",
            directory.path().display()
        );
        // Guard is established before asking the daemon to create any resource.
        let mut fixture = Self {
            docker,
            directory,
            name,
            authority: String::new(),
            image: String::new(),
            digest: String::new(),
            password,
        };
        let network = std::env::var("VEILWAY_TEST_REGISTRY_NETWORK")
            .unwrap_or_else(|_| "published-loopback".into());
        assert!(matches!(
            network.as_str(),
            "published-loopback" | "daemon-loopback"
        ));
        // Docker Desktop's published host localhost is not daemon localhost.
        // Explicit opt-in keeps the registry inside the daemon's loopback only;
        // the debug listener must also be loopback, never the image's :5001.
        let reservation = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let daemon_authority = format!("127.0.0.1:{}", reservation.local_addr().unwrap().port());
        let listen = format!("REGISTRY_HTTP_ADDR={daemon_authority}");
        drop(reservation);
        let network_args: Vec<&str> = if network == "daemon-loopback" {
            vec![
                "--network",
                "host",
                "--env",
                &listen,
                "--env",
                "REGISTRY_HTTP_DEBUG_ADDR=127.0.0.1:0",
            ]
        } else {
            vec!["--publish", "127.0.0.1::5000"]
        };
        let mut create = vec![
            "create",
            "--pull=never",
            "--name",
            &fixture.name,
            "--label",
            "dev.veilway.test=ssh-docker",
            "--user",
            "65532:65532",
            "--cap-drop",
            "ALL",
            "--security-opt",
            "no-new-privileges",
            "--read-only",
            "--memory",
            "256m",
            "--pids-limit",
            "64",
            "--tmpfs",
            "/var/lib/registry:rw,nosuid,nodev,size=33554432,uid=65532,gid=65532",
            "--mount",
            &mount,
            "--env",
            "REGISTRY_AUTH=htpasswd",
            "--env",
            "REGISTRY_AUTH_HTPASSWD_REALM=Veilway test",
            "--env",
            "REGISTRY_AUTH_HTPASSWD_PATH=/auth/htpasswd",
            "--env",
            "REGISTRY_LOG_LEVEL=info",
            "--env",
            "OTEL_TRACES_EXPORTER=none",
        ];
        create.extend(network_args);
        create.push(&image);
        fixture.docker.checked(&create, None).await;
        fixture
            .docker
            .checked(&["start", &fixture.name], None)
            .await;
        fixture.authority = if network == "daemon-loopback" {
            daemon_authority
        } else {
            fixture
                .docker
                .checked(&["port", &fixture.name, "5000/tcp"], None)
                .await
        };
        assert!(fixture.authority.starts_with("127.0.0.1:") && !fixture.authority.contains('\n'));
        fixture.image = format!(
            "{}/{}:acceptance",
            fixture.authority,
            fixture.name.to_ascii_lowercase()
        );
        let deadline = Instant::now() + Duration::from_secs(20);
        loop {
            let ready = fixture
                .docker
                .run(
                    &[
                        "login",
                        "--username",
                        "deployer",
                        "--password-stdin",
                        &fixture.authority,
                    ],
                    Some(fixture.password.as_bytes()),
                )
                .await;
            if ready.status.success() {
                break;
            }
            if Instant::now() >= deadline {
                let state = fixture
                    .docker
                    .run(
                        &["inspect", "--format", "{{json .State}}", &fixture.name],
                        None,
                    )
                    .await;
                let logs = fixture
                    .docker
                    .run(&["logs", "--tail", "40", &fixture.name], None)
                    .await;
                panic!(
                    "registry login readiness failed: {}\nstate: {}\nlogs: {} {}",
                    String::from_utf8_lossy(&ready.stderr),
                    String::from_utf8_lossy(&state.stdout),
                    String::from_utf8_lossy(&logs.stdout),
                    String::from_utf8_lossy(&logs.stderr)
                );
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        // Build a unique, empty filesystem image; never re-tag a user's image.
        let empty = fixture.directory.path().join("empty");
        std::fs::create_dir(&empty).unwrap();
        let archive = fixture.directory.path().join("rootfs.tar");
        let mut tar = Command::new("tar");
        tar.arg("-cf").arg(&archive).arg("-C").arg(&empty).arg(".");
        assert!(output(tar, None).await.status.success());
        fixture
            .docker
            .checked(&["import", archive.to_str().unwrap(), &fixture.image], None)
            .await;
        fixture
            .docker
            .checked(&["push", &fixture.image], None)
            .await;
        let inspected = fixture
            .docker
            .checked(
                &[
                    "image",
                    "inspect",
                    "--format",
                    "{{json .RepoDigests}}",
                    &fixture.image,
                ],
                None,
            )
            .await;
        let digests: Vec<String> = serde_json::from_str(&inspected).unwrap();
        fixture.digest = digests
            .into_iter()
            .next()
            .expect("pushed image must have a content digest");
        fixture
            .docker
            .checked(&["image", "rm", &fixture.image], None)
            .await;
        assert!(
            !fixture
                .docker
                .run(&["image", "inspect", &fixture.image], None)
                .await
                .status
                .success(),
            "pull must not pass on a pre-existing local tag"
        );
        fixture
            .docker
            .checked(&["logout", &fixture.authority], None)
            .await;
        eprintln!(
            "live registry {} at {} ({image})",
            fixture.name, fixture.authority
        );
        fixture
    }
    pub async fn assert_pulled(&self) {
        let inspected = self
            .docker
            .checked(
                &[
                    "image",
                    "inspect",
                    "--format",
                    "{{json .RepoDigests}}",
                    &self.image,
                ],
                None,
            )
            .await;
        let digests: Vec<String> = serde_json::from_str(&inspected).unwrap();
        assert!(
            digests.contains(&self.digest),
            "Agent must pull the content actually pushed to this registry"
        );
    }
    pub async fn assert_not_pulled(&self) {
        assert!(
            !self
                .docker
                .run(&["image", "inspect", &self.image], None)
                .await
                .status
                .success(),
            "failed invocation must not produce a local image"
        );
    }
}
impl Drop for Registry {
    fn drop(&mut self) {
        if !self.image.is_empty() {
            self.docker
                .cleanup(&["image", "rm", "--force", &self.image]);
        }
        self.docker
            .cleanup(&["rm", "--force", "--volumes", &self.name]);
    }
}

pub struct Secrets {
    pub ssh: String,
    pub registry: String,
}
#[async_trait::async_trait]
impl CredentialProvider for Secrets {
    async fn execute_with_credential(
        &self,
        reference: &CredentialRef,
        request: OutboundRequest,
    ) -> Result<OutboundResponse, DomainError> {
        assert_eq!(request.operation, "resolve_secret");
        let secret = match reference.0.as_str() {
            "live-target" => self.ssh.clone(),
            "live-registry" => format!("deployer:{}", self.registry),
            "ssh-prod-gpu-1" => "ssh-password-abc".into(),
            "route-proxy-e2e" => "user:pass".into(),
            _ => return Err(DomainError::not_found("unknown test credential")),
        };
        Ok(OutboundResponse {
            status: 200,
            body: serde_json::json!({"secret":secret}),
        })
    }
}

#[derive(Default)]
pub struct Observed {
    pub commands: Vec<String>,
    pub inputs: Vec<Vec<u8>>,
}
struct Handler {
    password: String,
    directory: Arc<tempfile::TempDir>,
    docker: Docker,
    observed: Arc<Mutex<Observed>>,
    command: Option<String>,
    input: Vec<u8>,
    opened: bool,
}
impl server::Handler for Handler {
    type Error = russh::Error;
    async fn auth_password(
        &mut self,
        user: &str,
        password: &str,
    ) -> Result<server::Auth, Self::Error> {
        Ok(if user == "deploy" && password == self.password {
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
        if !self.opened {
            self.opened = true;
            reply.accept().await;
        }
        Ok(())
    }
    async fn exec_request(
        &mut self,
        channel: ChannelId,
        data: &[u8],
        session: &mut server::Session,
    ) -> Result<(), Self::Error> {
        if self.command.is_some() || data.len() > 16_384 {
            session.channel_failure(channel)?;
            return Ok(());
        }
        let command = String::from_utf8(data.to_vec()).unwrap();
        self.observed.lock().unwrap().commands.push(command.clone());
        self.command = Some(command);
        session.channel_success(channel)?;
        Ok(())
    }
    async fn data(
        &mut self,
        channel: ChannelId,
        data: &[u8],
        session: &mut server::Session,
    ) -> Result<(), Self::Error> {
        if self.input.len() + data.len() > 16_384 {
            session.close(channel)?;
        } else {
            self.input.extend_from_slice(data);
        }
        Ok(())
    }
    async fn channel_eof(
        &mut self,
        channel: ChannelId,
        session: &mut server::Session,
    ) -> Result<(), Self::Error> {
        let Some(script) = self.command.take() else {
            session.close(channel)?;
            return Ok(());
        };
        self.observed
            .lock()
            .unwrap()
            .inputs
            .push(self.input.clone());
        // This is a real isolated test target, not an emulated Docker response.
        // Its random authentication secret is never written to env/logs/argv.
        let mut shell = Command::new("/bin/sh");
        shell
            .env_clear()
            .env(
                "PATH",
                format!("{}:/usr/bin:/bin", self.directory.path().display()),
            )
            .env("HOME", self.directory.path())
            .env("VEILWAY_TEST_DOCKER_RUNTIME", &self.docker.binary)
            .env("VEILWAY_TEST_DOCKER_ENDPOINT", &self.docker.endpoint)
            .env(
                "VEILWAY_TEST_CONFIG_LOG",
                self.directory.path().join("configs"),
            )
            .args(["-c", &script]);
        let result = output(shell, Some(&self.input)).await;
        session.data(channel, result.stdout)?;
        session.extended_data(channel, 1, result.stderr)?;
        session.exit_status_request(channel, result.status.code().unwrap_or(255) as u32)?;
        session.eof(channel)?;
        session.close(channel)?;
        Ok(())
    }
}

pub struct Target {
    pub endpoint: NetworkEndpoint,
    pub pin: String,
    pub password: String,
    pub observed: Arc<Mutex<Observed>>,
    directory: Arc<tempfile::TempDir>,
    task: JoinHandle<()>,
}
impl Target {
    pub async fn start(registry: &Registry) -> Self {
        let directory = Arc::new(
            tempfile::Builder::new()
                .prefix("veilway-ssh-live-")
                .tempdir()
                .unwrap(),
        );
        let wrapper = directory.path().join("docker");
        std::fs::write(&wrapper, b"#!/bin/sh\nset -eu\n[ \"$1\" = --config ] || exit 98\nprintf '%s\\n' \"$2\" >> \"$VEILWAY_TEST_CONFIG_LOG\"\nexec \"$VEILWAY_TEST_DOCKER_RUNTIME\" --host \"$VEILWAY_TEST_DOCKER_ENDPOINT\" \"$@\"\n").unwrap();
        std::fs::set_permissions(wrapper, std::fs::Permissions::from_mode(0o700)).unwrap();
        let key =
            PrivateKey::random(&mut UnwrapErr(getrandom::SysRng), Algorithm::Ed25519).unwrap();
        let pin = key.public_key().fingerprint(HashAlg::Sha256).to_string();
        let config = Arc::new(server::Config {
            keys: vec![key],
            auth_rejection_time: Duration::ZERO,
            ..Default::default()
        });
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let endpoint = NetworkEndpoint {
            host: "127.0.0.1".into(),
            port: listener.local_addr().unwrap().port(),
        };
        let password = random_secret();
        let observed = Arc::new(Mutex::new(Observed::default()));
        let task = {
            let password = password.clone();
            let directory = directory.clone();
            let docker = registry.docker.clone();
            let observed = observed.clone();
            tokio::spawn(async move {
                let mut sessions = tokio::task::JoinSet::new();
                loop {
                    let (socket, _) = listener.accept().await.unwrap();
                    let handler = Handler {
                        password: password.clone(),
                        directory: directory.clone(),
                        docker: docker.clone(),
                        observed: observed.clone(),
                        command: None,
                        input: vec![],
                        opened: false,
                    };
                    let config = config.clone();
                    sessions.spawn(async move {
                        if let Ok(session) = server::run_stream(config, socket, handler).await {
                            let _ = session.await;
                        }
                    });
                }
            })
        };
        Self {
            endpoint,
            pin,
            password,
            observed,
            directory,
            task,
        }
    }
    pub fn assert_configs_removed(&self) {
        let paths = std::fs::read_to_string(self.directory.path().join("configs"))
            .expect("real Docker wrapper must run");
        assert!(!paths.trim().is_empty());
        for path in paths.lines() {
            assert!(
                path.starts_with("/tmp/veilway-docker."),
                "unexpected Docker config location"
            );
            assert!(
                !std::path::Path::new(path).exists(),
                "temporary Docker credentials survived the invocation"
            );
        }
    }
}
impl Drop for Target {
    fn drop(&mut self) {
        self.task.abort();
    }
}
