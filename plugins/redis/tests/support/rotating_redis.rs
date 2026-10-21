//! A Redis protocol peer whose ACL password can be rotated between calls.
use std::sync::{Arc, Mutex, RwLock};
use tokio::{
    io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader},
    net::{TcpListener, TcpStream},
};
use veilway_domain::NetworkEndpoint;

#[derive(Default)]
pub struct Observed {
    pub connections: usize,
    pub passwords: Vec<String>,
    pub commands: Vec<Vec<String>>,
}

pub struct Redis {
    pub endpoint: NetworkEndpoint,
    pub observed: Arc<Mutex<Observed>>,
    password: Arc<RwLock<&'static str>>,
    task: tokio::task::JoinHandle<()>,
}

impl Redis {
    pub async fn start(initial_password: &'static str) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let endpoint = NetworkEndpoint {
            host: "127.0.0.1".into(),
            port: listener.local_addr().unwrap().port(),
        };
        let observed = Arc::new(Mutex::new(Observed::default()));
        let password = Arc::new(RwLock::new(initial_password));
        let task = tokio::spawn({
            let observed = observed.clone();
            let password = password.clone();
            async move {
                loop {
                    let (stream, _) = listener.accept().await.unwrap();
                    observed.lock().unwrap().connections += 1;
                    let mut stream = BufReader::new(stream);
                    let auth = read_command(&mut stream).await;
                    assert_eq!(auth.len(), 3);
                    assert_eq!(auth[0], "AUTH");
                    assert_eq!(auth[1], "user");
                    observed.lock().unwrap().passwords.push(auth[2].clone());
                    let authorized = auth[2] == *password.read().unwrap();
                    if !authorized {
                        stream
                            .write_all(b"-WRONGPASS invalid password\r\n")
                            .await
                            .unwrap();
                        continue;
                    }
                    stream.write_all(b"+OK\r\n").await.unwrap();
                    let command = read_command(&mut stream).await;
                    assert_eq!(command, vec!["GET", "ops:build"]);
                    observed.lock().unwrap().commands.push(command);
                    stream.write_all(b"$5\r\nready\r\n").await.unwrap();
                }
            }
        });
        Self {
            endpoint,
            observed,
            password,
            task,
        }
    }

    pub fn rotate(&self, password: &'static str) {
        *self.password.write().unwrap() = password;
    }

    pub fn connections(&self) -> usize {
        self.observed.lock().unwrap().connections
    }
}

impl Drop for Redis {
    fn drop(&mut self) {
        self.task.abort();
    }
}

async fn line(stream: &mut BufReader<TcpStream>) -> String {
    let mut value = String::new();
    stream.read_line(&mut value).await.unwrap();
    assert!(value.ends_with("\r\n") && value.len() < 256);
    value.truncate(value.len() - 2);
    value
}

async fn read_command(stream: &mut BufReader<TcpStream>) -> Vec<String> {
    let count: usize = line(stream)
        .await
        .strip_prefix('*')
        .unwrap()
        .parse()
        .unwrap();
    assert!(count <= 3);
    let mut command = Vec::new();
    for _ in 0..count {
        let length: usize = line(stream)
            .await
            .strip_prefix('$')
            .unwrap()
            .parse()
            .unwrap();
        assert!(length < 256);
        let mut bytes = vec![0; length + 2];
        stream.read_exact(&mut bytes).await.unwrap();
        assert_eq!(&bytes[length..], b"\r\n");
        bytes.truncate(length);
        command.push(String::from_utf8(bytes).unwrap());
    }
    command
}
