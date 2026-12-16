//! Opt-in native OpenSSH target. No system config, user keys or service is changed.
//! The Docker boundary is a controlled blocking executable, not a real daemon.
use russh::keys::ssh_key::rand_core::UnwrapErr;
use russh::keys::{Algorithm, HashAlg, PrivateKey};
use std::{
    os::unix::fs::PermissionsExt,
    path::{Path, PathBuf},
    process::Stdio,
    time::Duration,
};
use tokio::{net::TcpStream, process::Command};
use veilway_domain::NetworkEndpoint;

pub struct Target {
    pub endpoint: NetworkEndpoint,
    pub user: String,
    pub pin: String,
    pub private_key: String,
    directory: tempfile::TempDir,
    child: tokio::process::Child,
}

fn executable(path: &Path, text: &str) {
    std::fs::write(path, text).unwrap();
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o700)).unwrap();
}

fn quote(path: &Path) -> String {
    veilway_ssh::shell_quote_arg(path.to_str().unwrap())
}

impl Target {
    pub async fn start() -> Self {
        let binary = PathBuf::from(
            std::env::var_os("VEILWAY_TEST_SSHD")
                .expect("native SSH test requires an explicit VEILWAY_TEST_SSHD"),
        );
        assert!(binary.is_absolute(), "sshd executable must be absolute");
        let directory = tempfile::Builder::new()
            .prefix("veilway-native-ssh-")
            .tempdir()
            .unwrap();
        let dir = directory.path();
        let id = Command::new("id").arg("-un").output().await.unwrap();
        assert!(id.status.success());
        let user = String::from_utf8(id.stdout).unwrap().trim().to_owned();
        assert!(
            user.bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'))
        );
        let host =
            PrivateKey::random(&mut UnwrapErr(getrandom::SysRng), Algorithm::Ed25519).unwrap();
        let key =
            PrivateKey::random(&mut UnwrapErr(getrandom::SysRng), Algorithm::Ed25519).unwrap();
        let host_path = dir.join("host_key");
        std::fs::write(
            &host_path,
            host.to_openssh(Default::default()).unwrap().as_str(),
        )
        .unwrap();
        std::fs::set_permissions(&host_path, std::fs::Permissions::from_mode(0o600)).unwrap();
        let authorized = dir.join("authorized_keys");
        std::fs::write(
            &authorized,
            format!("restrict {}\n", key.public_key().to_openssh().unwrap()),
        )
        .unwrap();
        std::fs::set_permissions(&authorized, std::fs::Permissions::from_mode(0o600)).unwrap();
        let fifo = dir.join("unreleased");
        assert!(
            Command::new("mkfifo")
                .arg(&fifo)
                .status()
                .await
                .unwrap()
                .success()
        );
        executable(
            &dir.join("docker"),
            &format!(
                "#!/bin/sh\nset -eu\n[ \"$1\" = --config ] || exit 98\nconfig=$2\nshift 2\nprintf '%s\\n' \"$config\" > {config}\ncase \"$1\" in\nlogin) cat > \"$config/config.json\" ;;\npull) printf '%s\\n' \"$$\" > {pid}; read -r unused < {fifo} ;;\nlogout) rm -f -- \"$config/config.json\" ;;\n*) exit 97 ;;\nesac\n",
                config = quote(&dir.join("config_path")),
                pid = quote(&dir.join("pull_pid")),
                fifo = quote(&fifo),
            ),
        );
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let config_path = dir.join("sshd_config");
        // Deliberately no ForceCommand: native OpenSSH rejects signal requests
        // for forced commands. Only this fixture's ephemeral public key is valid.
        let config = format!(
            "ListenAddress 127.0.0.1\nPort {port}\nHostKey \"{}\"\nPidFile \"{}\"\nAuthorizedKeysFile \"{}\"\nStrictModes no\nUsePAM no\nPasswordAuthentication no\nKbdInteractiveAuthentication no\nPubkeyAuthentication yes\nAuthenticationMethods publickey\nAllowUsers {user}\nAllowAgentForwarding no\nAllowTcpForwarding no\nX11Forwarding no\nPermitTTY no\nPermitUserEnvironment no\nSetEnv PATH=\"{}:/usr/bin:/bin\"\nLogLevel VERBOSE\n",
            host_path.display(),
            dir.join("sshd.pid").display(),
            authorized.display(),
            dir.display(),
        );
        std::fs::write(&config_path, config).unwrap();
        let logs = std::fs::File::create(dir.join("sshd.log")).unwrap();
        drop(listener);
        let child = Command::new(&binary)
            .args(["-D", "-e", "-f"])
            .arg(&config_path)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(logs)
            .kill_on_drop(true)
            .spawn()
            .expect("cannot launch explicitly configured sshd");
        let mut target = Self {
            endpoint: NetworkEndpoint {
                host: "127.0.0.1".into(),
                port,
            },
            user,
            pin: host.public_key().fingerprint(HashAlg::Sha256).to_string(),
            private_key: key.to_openssh(Default::default()).unwrap().to_string(),
            directory,
            child,
        };
        tokio::time::timeout(Duration::from_secs(5), async {
            loop {
                assert!(
                    target.child.try_wait().unwrap().is_none(),
                    "sshd exited: {}",
                    target.logs()
                );
                if TcpStream::connect(("127.0.0.1", port)).await.is_ok() {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        })
        .await
        .expect("native sshd did not listen");
        target
    }

    pub fn logs(&self) -> String {
        std::fs::read_to_string(self.directory.path().join("sshd.log")).unwrap_or_default()
    }

    pub fn pull_pid(&self) -> Option<u32> {
        std::fs::read_to_string(self.directory.path().join("pull_pid"))
            .ok()?
            .trim()
            .parse()
            .ok()
    }

    pub fn config_path(&self) -> PathBuf {
        let path = std::fs::read_to_string(self.directory.path().join("config_path")).unwrap();
        let path = PathBuf::from(path.trim());
        assert!(path.to_string_lossy().starts_with("/tmp/veilway-docker."));
        path
    }

    pub async fn process_running(pid: u32) -> bool {
        Command::new("/bin/kill")
            .args(["-0", &pid.to_string()])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .await
            .unwrap()
            .success()
    }
}

impl Drop for Target {
    fn drop(&mut self) {
        // Failure cleanup only: validate the exact randomly named executable
        // before terminating the fixture-owned blocking child. Never kill a group.
        if let Some(pid) = self.pull_pid()
            && let Ok(output) = std::process::Command::new("ps")
                .args(["-p", &pid.to_string(), "-o", "command="])
                .output()
            && String::from_utf8_lossy(&output.stdout)
                .contains(self.directory.path().to_str().unwrap())
        {
            let _ = std::process::Command::new("/bin/kill")
                .args(["-TERM", &pid.to_string()])
                .status();
        }
        let _ = self.child.start_kill();
    }
}
