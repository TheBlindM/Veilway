//! One encrypted content file per session. Chunks from concurrent operations
//! can interleave; their opaque ids and per-operation indexes are inside the AEAD.
use super::*;
use base64::{Engine as _, engine::general_purpose::STANDARD};
use tokio::io::{AsyncSeekExt, SeekFrom};
use veilway_domain::ActivityContent;

const CHUNK: usize = 32 * 1024;
const PAGE: usize = 512 * 1024;

#[derive(Clone)]
pub(super) struct ContentSender {
    pub tx: mpsc::Sender<ContentChunk>,
    pub id: uuid::Uuid,
}

pub(super) struct ContentScope {
    id: uuid::Uuid,
    started: tokio::time::Instant,
    cursor: u64,
    upload_order: tokio::sync::Mutex<()>,
    chunks: AtomicU64,
    bytes: AtomicU64,
    // Combine short row packets and their headers without buffering a result set.
    pending: std::sync::Mutex<Option<(&'static str, Vec<u8>)>>,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct ContentChunk {
    pub id: uuid::Uuid,
    pub index: u64,
    pub stream: String,
    pub elapsed_ms: u64,
    pub data: String,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct ContentPage {
    pub chunks: Vec<ContentChunk>,
    pub next: Option<u64>,
}

impl ContentScope {
    fn chunk(&self, stream: &str, bytes: &[u8]) -> ContentChunk {
        self.bytes.fetch_add(bytes.len() as u64, Ordering::Relaxed);
        ContentChunk {
            id: self.id,
            index: self.chunks.fetch_add(1, Ordering::Relaxed),
            stream: stream.to_owned(),
            elapsed_ms: self.started.elapsed().as_millis() as u64,
            data: STANDARD.encode(bytes),
        }
    }
}

impl ActivityEmitter {
    /// A fresh id per HTTP request, command or SSH channel. Clones of this
    /// emitter share the same id until the event is completed.
    pub fn with_content(&self) -> Self {
        let mut emitter = self.clone();
        emitter.scope = self.content_tx.as_ref().map(|_| {
            Arc::new(ContentScope {
                id: uuid::Uuid::new_v4(),
                started: tokio::time::Instant::now(),
                cursor: self.shared.content_offset.load(Ordering::Acquire),
                upload_order: tokio::sync::Mutex::new(()),
                chunks: AtomicU64::new(0),
                bytes: AtomicU64::new(0),
                pending: std::sync::Mutex::new(None),
            })
        });
        emitter
    }

    /// After authentication a transparent DB relay may have pipelined requests
    /// and unsolicited replies. Keep the exact session stream, without guessing
    /// which request owns a given TCP read.
    pub fn server_stream(&self) -> Option<Self> {
        let tx = self.content_tx.as_ref()?;
        if !matches!(self.protocol.as_ref(), "mysql" | "postgres" | "redis") {
            return None;
        }
        let mut emitter = self.with_content();
        Arc::get_mut(emitter.scope.as_mut()?)?.id = tx.id;
        self.shared.server_stream.store(true, Ordering::Release);
        Some(emitter)
    }

    pub async fn record_server_bytes(&self, bytes: &[u8]) -> Result<(), &'static str> {
        self.record_content(
            match self.protocol.as_ref() {
                "mysql" => "mysql",
                "postgres" => "postgres",
                "redis" => "redis",
                _ => return Ok(()),
            },
            bytes,
        )
        .await
    }

    pub(super) fn content_summary(&self) -> Option<ActivityContent> {
        let scope = self.scope.as_ref()?;
        let chunks = scope.chunks.load(Ordering::Relaxed);
        (chunks != 0).then(|| ActivityContent {
            id: scope.id,
            cursor: scope.cursor,
            chunks,
            bytes: scope.bytes.load(Ordering::Relaxed),
        })
    }

    fn record_loss(&self) -> Result<(), &'static str> {
        self.shared.dropped.fetch_add(1, Ordering::Relaxed);
        self.shared.degraded.store(true, Ordering::Release);
        if self.mode() == BackpressureMode::Strict {
            self.shared.failed.store(true, Ordering::Release);
            return Err("audit_write_failed");
        }
        Ok(())
    }

    fn pending_chunk(&self) -> Option<ContentChunk> {
        let scope = self.scope.as_ref()?;
        let (stream, bytes) = scope.pending.lock().unwrap().take()?;
        Some(scope.chunk(stream, &bytes))
    }

    pub(super) fn flush_content_sync(&self) {
        if let (Some(tx), Some(chunk)) = (&self.content_tx, self.pending_chunk())
            && tx.tx.try_send(chunk).is_err()
        {
            let _ = self.record_loss();
        }
    }

    async fn send_content(&self, chunk: ContentChunk) -> Result<(), &'static str> {
        let Some(tx) = &self.content_tx else {
            return Ok(());
        };
        if !matches!(
            tokio::time::timeout(STRICT_WRITE_TIMEOUT, tx.tx.send(chunk)).await,
            Ok(Ok(()))
        ) {
            return self.record_loss();
        }
        Ok(())
    }

    pub(super) async fn flush_content(&self) -> Result<(), &'static str> {
        if let Some(chunk) = self.pending_chunk() {
            self.send_content(chunk).await?;
        }
        Ok(())
    }

    pub async fn record_content(
        &self,
        stream: &'static str,
        bytes: &[u8],
    ) -> Result<(), &'static str> {
        let Some(scope) = &self.scope else {
            return Ok(());
        };
        // A transparent HTTP server may send a response before the upload
        // ends. Keep index assignment and queue insertion in the same order.
        let _order = if matches!(stream, "http_request" | "http_response") {
            Some(scope.upload_order.lock().await)
        } else {
            None
        };
        if matches!(stream, "mysql" | "postgres")
            && !self.shared.server_stream.load(Ordering::Acquire)
            && bytes.len() < CHUNK
        {
            let ready = {
                let mut pending = scope.pending.lock().unwrap();
                let (tag, buf) = pending.get_or_insert_with(|| (stream, Vec::new()));
                if *tag == stream && buf.len() + bytes.len() <= CHUNK {
                    buf.extend_from_slice(bytes);
                    return Ok(());
                }
                pending.replace((stream, bytes.to_vec()))
            };
            if let Some((tag, buf)) = ready {
                self.send_content(scope.chunk(tag, &buf)).await?;
            }
            return Ok(());
        }
        self.flush_content().await?;
        if bytes.is_empty() {
            return self.send_content(scope.chunk(stream, bytes)).await;
        }
        for part in bytes.chunks(CHUNK) {
            self.send_content(scope.chunk(stream, part)).await?;
        }
        Ok(())
    }
}

impl DatabaseStore {
    /// Only the explicit replay endpoint reads body files. Timeline reads and
    /// live feed projections never decrypt or publish these chunks.
    pub async fn read_session_content(
        &self,
        workspace_id: WorkspaceId,
        session_id: uuid::Uuid,
        actor: Option<UserId>,
        content_id: uuid::Uuid,
        cursor: u64,
    ) -> Result<ContentPage, DomainError> {
        self.authorize_recording_read(workspace_id, actor).await?;
        let row = sqlx::query(
            "SELECT id, storage_rel_path FROM session_recordings
             WHERE workspace_id=$1 AND session_id=$2 AND kind='content' AND expires_at > $3",
        )
        .bind(workspace_id.to_string())
        .bind(session_id.to_string())
        .bind(now_epoch())
        .fetch_optional(&self.pool)
        .await
        .map_err(db)?
        .ok_or_else(|| DomainError::not_found("recording not found or expired"))?;
        let id = row
            .get::<String, _>("id")
            .parse()
            .map_err(|_| DomainError::internal())?;
        let rel: String = row.get("storage_rel_path");
        let path = self.resolve_recording_dir().join(validate_rel_path(&rel)?);
        let mut file = tokio::fs::File::open(path)
            .await
            .map_err(|_| DomainError::not_found("recording unavailable"))?;
        file.seek(SeekFrom::Start(cursor))
            .await
            .map_err(|_| DomainError::validation("invalid recording cursor"))?;
        let ring = self.keyring()?;
        let mut reader = BufReader::new(file);
        let mut pos = cursor;
        let mut prev = (cursor == 0).then_some(0u64);
        let mut chunks = Vec::new();
        let mut size = 0;
        let mut line = String::new();
        loop {
            line.clear();
            let n = reader
                .read_line(&mut line)
                .await
                .map_err(|_| DomainError::internal())?;
            if n == 0 {
                break;
            }
            pos += n as u64;
            let env: EncryptedChunkLine = serde_json::from_str(&line)
                .map_err(|_| DomainError::validation("invalid recording frame"))?;
            if env.v != 1 || prev.is_some_and(|p| p.checked_add(1) != Some(env.seq)) {
                return Err(DomainError::validation("recording sequence mismatch"));
            }
            prev = Some(env.seq);
            let aad = chunk_aad(workspace_id, session_id, id, env.seq);
            let plain = ring.decrypt_recording_chunk(&env.kid, &env.n, &env.c, aad.as_bytes())?;
            let chunk: ContentChunk =
                serde_json::from_slice(&plain).map_err(|_| DomainError::internal())?;
            if chunk.id == content_id {
                size += plain.len();
                chunks.push(chunk);
            }
            if size >= PAGE || pos - cursor >= 4 * 1024 * 1024 {
                return Ok(ContentPage {
                    chunks,
                    next: Some(pos),
                });
            }
        }
        if cursor == 0 && chunks.is_empty() {
            return Err(DomainError::not_found("recording content unavailable"));
        }
        Ok(ContentPage { chunks, next: None })
    }
}
