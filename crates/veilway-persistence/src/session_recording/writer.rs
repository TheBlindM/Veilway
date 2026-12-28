//! A session shares its store, keyring and limits across asynchronous file writers.
use super::*;

pub(super) struct Writer {
    store: DatabaseStore,
    keyring: Keyring,
    workspace_id: WorkspaceId,
    session_id: uuid::Uuid,
    retention_days: u32,
    shared: Arc<SharedSinkState>,
}

impl Writer {
    pub(super) fn new(
        store: DatabaseStore,
        keyring: Keyring,
        workspace_id: WorkspaceId,
        session_id: uuid::Uuid,
        policy: &ExecutionLogPolicy,
        shared: Arc<SharedSinkState>,
    ) -> Self {
        Self {
            store,
            keyring,
            workspace_id,
            session_id,
            retention_days: policy.retention_days,
            shared,
        }
    }

    pub(super) async fn run<T: Serialize>(
        &self,
        recording_id: uuid::Uuid,
        kind: RecordingKind,
        channel_label: Option<String>,
        mut rx: mpsc::Receiver<T>,
    ) -> RecordingFinishStats {
        let store = &self.store;
        let shared = &self.shared;
        let keyring = &self.keyring;
        let workspace_id = self.workspace_id;
        let session_id = self.session_id;
        let retention_days = self.retention_days;
        let root_dir = store.resolve_recording_dir();
        let format = match kind {
            RecordingKind::Content => "content_v1",
            RecordingKind::Activity => ACTIVITY_FORMAT,
            RecordingKind::Terminal => TERMINAL_FORMAT,
        };
        let started_instant = tokio::time::Instant::now();
        let started_at = fmt_time(&time::OffsetDateTime::now_utc());
        let expires_at = now_epoch() + i64::from(retention_days) * 86400;
        let rel_path = format!("{session_id}/{recording_id}.vwrec");
        let full_path = root_dir.join(&rel_path);
        let key_fp = keyring.primary().fingerprint().to_owned();

        let mut file: Option<tokio::fs::File> = None;
        let mut reserved = 0;
        let mut seq: u64 = 0;
        let mut size_bytes: u64 = 0;
        let mut write_failed = false;

        while let Some(item) = rx.recv().await {
            if shared.failed.load(Ordering::Acquire) && shared.mode == BackpressureMode::Strict {
                write_failed = true;
                break;
            }
            let Ok(plain) = serde_json::to_vec(&item) else {
                shared.dropped.fetch_add(1, Ordering::Relaxed);
                continue;
            };
            if file.is_none() {
                if let Some(parent) = full_path.parent()
                    && ensure_secure_dir(parent).await.is_err()
                {
                    shared.failed.store(true, Ordering::Release);
                    write_failed = true;
                    break;
                }
                match open_secure_append_file(&full_path).await {
                    Ok(opened) => {
                        if let Err(err) = insert_recording_row(
                            store,
                            recording_id,
                            session_id,
                            workspace_id,
                            kind,
                            if kind == RecordingKind::Content
                                && shared.server_stream.load(Ordering::Acquire)
                            {
                                Some("server")
                            } else {
                                channel_label.as_deref()
                            },
                            format,
                            &rel_path,
                            &key_fp,
                            &started_at,
                            expires_at,
                        )
                        .await
                        {
                            tracing::warn!(%session_id, %recording_id, error = %err.message, "Failed to insert session recording index row");
                            let _ = tokio::fs::remove_file(&full_path).await;
                            shared.failed.store(true, Ordering::Release);
                            write_failed = true;
                            break;
                        }
                        file = Some(opened);
                    }
                    Err(_) => {
                        shared.failed.store(true, Ordering::Release);
                        write_failed = true;
                        break;
                    }
                }
            }
            let aad = chunk_aad(workspace_id, session_id, recording_id, seq + 1);
            let Ok((kid, n, c)) = keyring.encrypt_recording_chunk(&plain, aad.as_bytes()) else {
                shared.failed.store(true, Ordering::Release);
                write_failed = true;
                break;
            };
            let Ok(mut line) = serde_json::to_vec(&EncryptedChunkLine {
                v: 1,
                kid,
                seq: seq + 1,
                n,
                c,
            }) else {
                shared.failed.store(true, Ordering::Release);
                write_failed = true;
                break;
            };
            line.push(b'\n');
            let next = size_bytes + line.len() as u64;
            let limit = if kind == RecordingKind::Content {
                shared.quota_bytes
            } else {
                shared.quota_bytes.min(MAX_RECORDING_FILE_BYTES)
            };
            if next > reserved {
                match quota::reserve(store, recording_id, next, limit, shared.quota_bytes).await {
                    Ok(Some(bytes)) => reserved = bytes,
                    Ok(None) => {
                        shared.degraded.store(true, Ordering::Release);
                        shared.dropped.fetch_add(1, Ordering::Relaxed);
                        if shared.mode == BackpressureMode::Strict {
                            shared.failed.store(true, Ordering::Release);
                            write_failed = true;
                            break;
                        }
                        // Never resume this stream with a hole in the middle.
                        while rx.recv().await.is_some() {
                            shared.dropped.fetch_add(1, Ordering::Relaxed);
                        }
                        break;
                    }
                    Err(_) => {
                        shared.failed.store(true, Ordering::Release);
                        write_failed = true;
                        break;
                    }
                }
            }
            if let Some(opened) = file.as_mut()
                && opened.write_all(&line).await.is_err()
            {
                shared.failed.store(true, Ordering::Release);
                write_failed = true;
                break;
            }
            seq += 1;
            size_bytes = next;
            if kind == RecordingKind::Content {
                shared.content_offset.store(size_bytes, Ordering::Release);
            }
        }

        if let Some(mut opened) = file {
            if opened.flush().await.is_err() {
                write_failed = true;
            }
            drop(opened);
            let ended_at = fmt_time(&time::OffsetDateTime::now_utc());
            let duration_ms = started_instant.elapsed().as_millis() as u64;
            // Include partial writes. Keep the reservation if the file cannot be inspected.
            if let Ok(metadata) = tokio::fs::metadata(&full_path).await {
                size_bytes = metadata.len();
                write_failed |= update_recording_row(
                    store,
                    recording_id,
                    size_bytes,
                    seq,
                    duration_ms,
                    &ended_at,
                )
                .await
                .is_err();
            } else {
                write_failed = true;
            }
            return RecordingFinishStats {
                recording_id: Some(recording_id),
                item_count: seq,
                dropped_events: shared.dropped.load(Ordering::Relaxed),
                size_bytes,
                degraded: shared.degraded.load(Ordering::Acquire),
                expires_at: Some(expires_at),
                write_failed,
            };
        }

        RecordingFinishStats {
            recording_id: None,
            item_count: 0,
            dropped_events: shared.dropped.load(Ordering::Relaxed),
            size_bytes: 0,
            degraded: shared.degraded.load(Ordering::Acquire),
            expires_at: None,
            write_failed,
        }
    }
}

#[allow(clippy::too_many_arguments)]
async fn insert_recording_row(
    store: &DatabaseStore,
    id: uuid::Uuid,
    session_id: uuid::Uuid,
    workspace_id: WorkspaceId,
    kind: RecordingKind,
    channel_label: Option<&str>,
    format: &str,
    storage_rel_path: &str,
    key_fingerprint: &str,
    started_at: &str,
    expires_at: i64,
) -> Result<(), DomainError> {
    sqlx::query(
        "INSERT INTO session_recordings (
            id, session_id, workspace_id, kind, channel_label, format,
            storage_rel_path, key_fingerprint, size_bytes, item_count, duration_ms,
            started_at, ended_at, expires_at
         ) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,0,0,0,$9,NULL,$10)",
    )
    .bind(id.to_string())
    .bind(session_id.to_string())
    .bind(workspace_id.to_string())
    .bind(kind.as_str())
    .bind(channel_label)
    .bind(format)
    .bind(storage_rel_path)
    .bind(key_fingerprint)
    .bind(started_at)
    .bind(expires_at)
    .execute(&store.pool)
    .await
    .map_err(db)?;
    Ok(())
}

async fn update_recording_row(
    store: &DatabaseStore,
    id: uuid::Uuid,
    size_bytes: u64,
    item_count: u64,
    duration_ms: u64,
    ended_at: &str,
) -> Result<(), DomainError> {
    sqlx::query(
        "UPDATE session_recordings
         SET reserved_bytes = 0, size_bytes = $2, item_count = $3, duration_ms = $4, ended_at = $5
         WHERE id = $1",
    )
    .bind(id.to_string())
    .bind(size_bytes as i64)
    .bind(item_count as i64)
    .bind(duration_ms as i64)
    .bind(ended_at)
    .execute(&store.pool)
    .await
    .map_err(db)?;
    Ok(())
}
