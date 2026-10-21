//! Opt-in, disposable Redis daemon. Never connects to an existing Redis DB.
use std::{io::Write, path::PathBuf, process::Stdio, time::Duration};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    process::{Child, Command},
};
use veilway_domain::NetworkEndpoint;

pub struct LiveRedis {
    pub endpoint: NetworkEndpoint,
    child: Child,
    _directory: tempfile::TempDir,
}
impl LiveRedis {
    pub async fn start(program: PathBuf) -> Self {
        assert!(
            program.is_absolute() && program.is_file(),
            "VEILWAY_TEST_REDIS_SERVER must name an absolute redis-server executable"
        );
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let endpoint = NetworkEndpoint {
            host: "127.0.0.1".into(),
            port: listener.local_addr().unwrap().port(),
        };
        let directory = tempfile::tempdir().unwrap();
        let config_path = directory.path().join("redis.conf");
        let mut options = std::fs::OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        let mut file = options.open(&config_path).unwrap();
        write!(file, "bind 127.0.0.1\nport {}\nprotected-mode yes\ndaemonize no\nsave \"\"\nappendonly no\nlogfile redis.log\nmaxmemory 32mb\nuser default off\nuser fixture on >fixture-control-pass ~* +@all\nuser user on >redis-pass ~ops:* ~other:* +get\n", endpoint.port).unwrap();
        drop(file);
        drop(listener);
        let child = Command::new(&program)
            .arg(&config_path)
            .current_dir(directory.path())
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .kill_on_drop(true)
            .spawn()
            .unwrap();
        let mut server = Self {
            endpoint,
            child,
            _directory: directory,
        };
        let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
        loop {
            if TcpStream::connect((server.endpoint.host.as_str(), server.endpoint.port))
                .await
                .is_ok()
            {
                break;
            }
            assert!(
                server.child.try_wait().unwrap().is_none(),
                "disposable Redis exited before readiness"
            );
            assert!(
                tokio::time::Instant::now() < deadline,
                "disposable Redis did not become ready"
            );
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        server.control(&["SET", "ops:build", "ready"]).await;
        server.control(&["SET", "other:build", "isolated"]).await;
        eprintln!(
            "Real Redis daemon active: {} on loopback:{}",
            program.display(),
            server.endpoint.port
        );
        server
    }
    pub async fn rotate_reader(&self) {
        self.control(&["ACL", "SETUSER", "user", "resetpass", ">rotated-redis-pass"])
            .await;
    }
    pub async fn revoke_reader(&self) {
        self.control(&["ACL", "SETUSER", "user", "off"]).await;
    }
    async fn control(&self, args: &[&str]) {
        tokio::time::timeout(Duration::from_secs(2), async {
            let mut stream = TcpStream::connect((self.endpoint.host.as_str(), self.endpoint.port))
                .await
                .unwrap();
            command(&mut stream, &["AUTH", "fixture", "fixture-control-pass"]).await;
            command(&mut stream, args).await;
        })
        .await
        .expect("Redis test control request timed out");
    }
}
impl Drop for LiveRedis {
    fn drop(&mut self) {
        let _ = self.child.start_kill();
    }
}
async fn command(stream: &mut TcpStream, args: &[&str]) {
    let mut bytes = format!("*{}\r\n", args.len()).into_bytes();
    for arg in args {
        bytes.extend_from_slice(format!("${}\r\n{arg}\r\n", arg.len()).as_bytes());
    }
    stream.write_all(&bytes).await.unwrap();
    let mut response = [0; 5];
    stream.read_exact(&mut response).await.unwrap();
    assert_eq!(&response, b"+OK\r\n");
}
