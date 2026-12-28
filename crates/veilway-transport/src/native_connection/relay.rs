//! Half-close-preserving bidirectional stream relay with read-only wire observation
//! and optional `Strict` audit backpressure.
//!
//! Bytes read from either side are forwarded verbatim without modification or rejection.

use std::{
    future::poll_fn,
    io,
    pin::Pin,
    task::{Context, Poll},
};

use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use veilway_domain::BackpressureMode;
use veilway_persistence::session_recording::ActivityEmitter;

const BUF_SIZE: usize = 16 * 1024;

/// Passive, read-only protocol frame observer mounted on a decrypted TCP relay.
pub(super) trait WireObserver: Send {
    fn on_client_bytes(&mut self, bytes: &[u8]);
    fn on_server_bytes(&mut self, bytes: &[u8]);
    fn finish(&mut self);
}

/// Zero-overhead observer used when activity recording is disabled.
pub(super) struct NoopObserver;

impl WireObserver for NoopObserver {
    #[inline]
    fn on_client_bytes(&mut self, _bytes: &[u8]) {}
    #[inline]
    fn on_server_bytes(&mut self, _bytes: &[u8]) {}
    #[inline]
    fn finish(&mut self) {}
}

#[derive(Debug)]
pub(super) enum RelayError {
    Io(io::Error),
    AuditWriteFailed,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum HalfState {
    Reading,
    Writing,
    ShuttingDown,
    Done,
}

struct Half {
    buf: Vec<u8>,
    pos: usize,
    cap: usize,
    state: HalfState,
}

impl Half {
    fn new() -> Self {
        Self {
            buf: vec![0u8; BUF_SIZE],
            pos: 0,
            cap: 0,
            state: HalfState::Reading,
        }
    }

    /// Advance this half-duplex leg. When `single_chunk` is true (used in `Strict` mode),
    /// yields `Ok(true)` after finishing one read+write+flush cycle so the caller can
    /// re-check backpressure capacity without starving the opposite leg.
    fn poll_step<R, W>(
        &mut self,
        cx: &mut Context<'_>,
        mut reader: Pin<&mut R>,
        mut writer: Pin<&mut W>,
        single_chunk: bool,
        mut on_read: impl FnMut(&[u8]),
    ) -> Poll<io::Result<bool>>
    where
        R: AsyncRead + ?Sized,
        W: AsyncWrite + ?Sized,
    {
        loop {
            match self.state {
                HalfState::Reading => {
                    let mut read_buf = ReadBuf::new(&mut self.buf);
                    match reader.as_mut().poll_read(cx, &mut read_buf) {
                        Poll::Ready(Ok(())) => {
                            let n = read_buf.filled().len();
                            if n == 0 {
                                self.state = HalfState::ShuttingDown;
                            } else {
                                on_read(&self.buf[..n]);
                                self.pos = 0;
                                self.cap = n;
                                self.state = HalfState::Writing;
                            }
                        }
                        Poll::Ready(Err(err)) => return Poll::Ready(Err(err)),
                        Poll::Pending => return Poll::Pending,
                    }
                }
                HalfState::Writing => {
                    while self.pos < self.cap {
                        match writer
                            .as_mut()
                            .poll_write(cx, &self.buf[self.pos..self.cap])
                        {
                            Poll::Ready(Ok(0)) => {
                                return Poll::Ready(Err(io::Error::new(
                                    io::ErrorKind::WriteZero,
                                    "write zero bytes during observed relay",
                                )));
                            }
                            Poll::Ready(Ok(n)) => {
                                self.pos += n;
                            }
                            Poll::Ready(Err(err)) => return Poll::Ready(Err(err)),
                            Poll::Pending => return Poll::Pending,
                        }
                    }
                    match writer.as_mut().poll_flush(cx) {
                        Poll::Ready(Ok(())) => {
                            self.pos = 0;
                            self.cap = 0;
                            self.state = HalfState::Reading;
                            if single_chunk {
                                return Poll::Ready(Ok(true));
                            }
                        }
                        Poll::Ready(Err(err)) => return Poll::Ready(Err(err)),
                        Poll::Pending => return Poll::Pending,
                    }
                }
                HalfState::ShuttingDown => match writer.as_mut().poll_shutdown(cx) {
                    Poll::Ready(Ok(())) => {
                        self.state = HalfState::Done;
                        return Poll::Ready(Ok(false));
                    }
                    Poll::Ready(Err(err)) => return Poll::Ready(Err(err)),
                    Poll::Pending => return Poll::Pending,
                },
                HalfState::Done => return Poll::Ready(Ok(false)),
            }
        }
    }
}

/// Relay bytes bidirectionally between `client` and `upstream`, preserving half-close
/// semantics while feeding read-only slices to `observer` and enforcing `Strict`
/// backpressure when enabled on `emitter`.
pub(super) async fn copy_bidirectional_observed<C, U>(
    client: &mut C,
    upstream: &mut U,
    observer: &mut dyn WireObserver,
    emitter: Option<&ActivityEmitter>,
) -> Result<(), RelayError>
where
    C: AsyncRead + AsyncWrite + Unpin + ?Sized,
    U: AsyncRead + AsyncWrite + Unpin + ?Sized,
{
    let strict = emitter.filter(|e| e.is_enabled() && e.mode() == BackpressureMode::Strict);
    let stream = emitter.and_then(ActivityEmitter::server_stream);
    let single_chunk = strict.is_some();
    let mut c2s = Half::new();
    let mut s2c = Half::new();

    let result = loop {
        if let Some(strict_emitter) = strict
            && (c2s.state == HalfState::Reading || s2c.state == HalfState::Reading)
            && strict_emitter.wait_strict_capacity().await.is_err()
        {
            break Err(RelayError::AuditWriteFailed);
        }

        let mut captured = 0;
        let step = poll_fn(|cx| {
            let mut c_pin = Pin::new(&mut *client);
            let mut u_pin = Pin::new(&mut *upstream);
            let mut yielded_for_backpressure = false;

            if c2s.state != HalfState::Done {
                match c2s.poll_step(cx, c_pin.as_mut(), u_pin.as_mut(), single_chunk, |b| {
                    observer.on_client_bytes(b)
                }) {
                    Poll::Ready(Ok(yielded)) => yielded_for_backpressure |= yielded,
                    Poll::Ready(Err(err)) => return Poll::Ready(Err(err)),
                    Poll::Pending => {}
                }
            }

            if s2c.state != HalfState::Done {
                match s2c.poll_step(
                    cx,
                    u_pin.as_mut(),
                    c_pin.as_mut(),
                    single_chunk || stream.is_some(),
                    |b| {
                        if stream.is_some() {
                            captured = b.len();
                        }
                        observer.on_server_bytes(b)
                    },
                ) {
                    Poll::Ready(Ok(yielded)) => yielded_for_backpressure |= yielded,
                    Poll::Ready(Err(err)) => return Poll::Ready(Err(err)),
                    Poll::Pending => {}
                }
            }

            if c2s.state == HalfState::Done && s2c.state == HalfState::Done {
                Poll::Ready(Ok(true))
            } else if yielded_for_backpressure || captured > 0 {
                Poll::Ready(Ok(false))
            } else {
                Poll::Pending
            }
        })
        .await;

        // Archive the post-authentication server leg once per read,
        // even when the write to the client would block.
        if captured > 0
            && let Some(stream) = &stream
            && stream
                .record_server_bytes(&s2c.buf[..captured])
                .await
                .is_err()
        {
            break Err(RelayError::AuditWriteFailed);
        }
        match step {
            Ok(true) => break Ok(()),
            Ok(false) => continue,
            Err(err) => break Err(RelayError::Io(err)),
        }
    };

    observer.finish();
    result
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    #[derive(Default)]
    struct CaptureObserver {
        c2s: Vec<u8>,
        s2c: Vec<u8>,
        finished: bool,
    }

    impl WireObserver for CaptureObserver {
        fn on_client_bytes(&mut self, bytes: &[u8]) {
            self.c2s.extend_from_slice(bytes);
        }
        fn on_server_bytes(&mut self, bytes: &[u8]) {
            self.s2c.extend_from_slice(bytes);
        }
        fn finish(&mut self) {
            self.finished = true;
        }
    }

    #[tokio::test]
    async fn observed_relay_preserves_bytes_and_half_close() {
        let (mut client_ext, mut client_int) = tokio::io::duplex(1024);
        let (mut upstream_int, mut upstream_ext) = tokio::io::duplex(1024);
        let mut obs = CaptureObserver::default();

        let relay_task = tokio::spawn(async move {
            let res =
                copy_bidirectional_observed(&mut client_int, &mut upstream_int, &mut obs, None)
                    .await;
            (res, obs)
        });

        client_ext.write_all(b"SELECT 1;").await.unwrap();
        client_ext.shutdown().await.unwrap();

        let mut got_req = Vec::new();
        upstream_ext.read_to_end(&mut got_req).await.unwrap();
        assert_eq!(got_req, b"SELECT 1;");

        upstream_ext.write_all(b"OK_ROWS").await.unwrap();
        upstream_ext.shutdown().await.unwrap();

        let mut got_resp = Vec::new();
        client_ext.read_to_end(&mut got_resp).await.unwrap();
        assert_eq!(got_resp, b"OK_ROWS");

        let (res, obs) = relay_task.await.unwrap();
        assert!(res.is_ok());
        assert!(obs.finished);
        assert_eq!(obs.c2s, b"SELECT 1;");
        assert_eq!(obs.s2c, b"OK_ROWS");
    }
    #[tokio::test]
    async fn transparent_recording_preserves_server_bytes_under_partial_writes() {
        use base64::{Engine, engine::general_purpose::STANDARD};
        use veilway_domain::{AgentId, ConnectorId, RecordingKind, UserId, WorkspaceId};
        use veilway_persistence::{
            DatabaseStore, Keyring, MasterKey, connect_and_migrate,
            connection_audit::StartConnectionSession, execution_logs::ExecutionLogPolicy,
            session_recording::SessionActivityRecorder,
        };
        let dir = tempfile::tempdir().unwrap();
        let store = DatabaseStore::with_keyring(
            connect_and_migrate("sqlite::memory:").await.unwrap(),
            Keyring::from_single(MasterKey::generate_ephemeral()),
        )
        .with_recording_dir(dir.path().to_owned());
        let session = uuid::Uuid::new_v4();
        let ws = WorkspaceId::new();
        let owner = UserId::new();
        store
            .start_connection_session(&StartConnectionSession {
                id: session,
                workspace_id: ws,
                user_id: Some(owner),
                resource_owner_user_id: owner,
                device_id: AgentId::new(),
                application_id: ConnectorId::new(),
                protocol: "redis".into(),
                source_kind: "personal",
                config_version: 1,
                context: serde_json::from_str("{}").unwrap(),
                started_at: time::OffsetDateTime::now_utc(),
            })
            .await
            .unwrap();
        let recorder = SessionActivityRecorder::start(
            store.clone(),
            ws,
            session,
            "redis",
            &ExecutionLogPolicy {
                record_protocol_content: true,
                ..Default::default()
            },
        );
        let emitter = recorder.emitter();
        let (mut client, mut down) = tokio::io::duplex(137);
        let (mut up, mut server) = tokio::io::duplex(BUF_SIZE * 2);
        let relay = tokio::spawn(async move {
            copy_bidirectional_observed(&mut down, &mut up, &mut NoopObserver, Some(&emitter)).await
        });
        let data: Vec<u8> = (0..=255).cycle().take(50000).collect();
        client.write_all(b"client request").await.unwrap();
        client.shutdown().await.unwrap();
        let mut received = Vec::new();
        let ((), _) = tokio::join!(
            async {
                let mut req = Vec::new();
                server.read_to_end(&mut req).await.unwrap();
                assert_eq!(req, b"client request");
                server.write_all(&data).await.unwrap();
                server.shutdown().await.unwrap();
            },
            client.read_to_end(&mut received)
        );
        relay.await.unwrap().unwrap();
        assert_eq!(received, data);
        let stats = recorder.finish().await;
        assert_eq!(stats.dropped_events, 0);
        let files = store.list_session_recordings(ws, session).await.unwrap();
        assert_eq!(files.len(), 1);
        assert_eq!(files[0].kind, RecordingKind::Content);
        assert_eq!(files[0].channel_label.as_deref(), Some("server"));
        let page = store
            .read_session_content(ws, session, None, files[0].id, 0)
            .await
            .unwrap();
        let raw: Vec<u8> = page
            .chunks
            .into_iter()
            .flat_map(|chunk| STANDARD.decode(chunk.data).unwrap())
            .collect();
        assert_eq!(raw, data);
    }
}
