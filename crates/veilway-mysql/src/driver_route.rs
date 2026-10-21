//! SQLx has no public arbitrary-stream constructor. This private one-shot Unix
//! transport admits only the current process, not arbitrary same-user clients.
//! SQLx still negotiates end-to-end MySQL TLS against the original hostname.
use std::{
    io,
    os::unix::fs::{MetadataExt, PermissionsExt},
    path::{Path, PathBuf},
};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt},
    net::UnixListener,
};
use veilway_connect::RoutedStream;

pub(super) struct DriverRoute {
    task: tokio::task::JoinHandle<()>,
    path: PathBuf,
    _directory: tempfile::TempDir,
}
impl DriverRoute {
    pub(super) fn new(stream: RoutedStream) -> io::Result<Self> {
        let directory = tempfile::Builder::new()
            .prefix("veilway-mysql-")
            .tempdir()?;
        std::fs::set_permissions(directory.path(), std::fs::Permissions::from_mode(0o700))?;
        let owner = directory.path().metadata()?.uid();
        let path = directory.path().join("driver.sock");
        let listener = UnixListener::bind(&path)?;
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600))?;
        let task = tokio::spawn(async move {
            let mut stream = stream;
            // Other processes, including plugins under the same OS user, are
            // never permitted to use this connection or learn upstream bytes.
            let mut local = loop {
                let Ok((candidate, _)) = listener.accept().await else {
                    return;
                };
                let Ok(peer) = candidate.peer_cred() else {
                    continue;
                };
                if peer.uid() == owner
                    && peer.pid().and_then(|pid| u32::try_from(pid).ok())
                        == Some(std::process::id())
                {
                    break candidate;
                }
            };
            drop(listener);
            let (mut lr, mut lw) = local.split();
            let (mut rr, mut rw) = tokio::io::split(&mut stream);
            // Both encrypted and clear traffic are bounded, independently of
            // driver packet lengths; EOF/errors close both sides together.
            let _ = tokio::try_join!(forward(&mut lr, &mut rw), forward(&mut rr, &mut lw));
        });
        Ok(Self {
            task,
            path,
            _directory: directory,
        })
    }
    pub(super) fn path(&self) -> &Path {
        &self.path
    }
}
impl Drop for DriverRoute {
    fn drop(&mut self) {
        self.task.abort();
    }
}
async fn forward(
    reader: &mut (impl AsyncRead + Unpin),
    writer: &mut (impl AsyncWrite + Unpin),
) -> io::Result<()> {
    let mut remaining = 2 * 1024 * 1024;
    let mut buffer = [0u8; 8192];
    loop {
        let count = reader.read(&mut buffer).await?;
        if count == 0 {
            return writer.shutdown().await;
        }
        if count > remaining {
            return Err(io::Error::other("database transport budget exceeded"));
        }
        remaining -= count;
        writer.write_all(&buffer[..count]).await?;
    }
}
