//! Per-scope `.vwrec` block reservation and startup crash reconciliation (ADR-0031).

use tokio::fs::OpenOptions;
use tokio::io::{AsyncBufReadExt, BufReader};
use veilway_domain::DomainError;

use super::{DatabaseStore, EncryptedChunkLine, db, fmt_time, now_epoch, validate_rel_path};

/// Amortize SQLite quota writes across 64 KiB blocks without pre-reserving an
/// entire 64 MiB file per active connection.
const RESERVATION_BLOCK_BYTES: u64 = 64 * 1024;

pub(super) async fn reserve(
    store: &DatabaseStore,
    recording_id: uuid::Uuid,
    needed: u64,
    file_limit: u64,
    default_quota_bytes: u64,
) -> Result<Option<u64>, DomainError> {
    if needed > file_limit {
        return Ok(None);
    }
    let _writer = store.writer.lock().await;
    let block = needed
        .next_multiple_of(RESERVATION_BLOCK_BYTES)
        .min(file_limit);
    for target in [block, needed] {
        let changed = sqlx::query(
            "UPDATE session_recordings
             SET reserved_bytes = $2
             WHERE id = $1
               AND ended_at IS NULL
               AND expires_at > $3
               AND ($2 - reserved_bytes + COALESCE((
                     SELECT bytes FROM recording_usage u
                     WHERE u.workspace_id = session_recordings.workspace_id
                   ), 0))
                   <= COALESCE((
                     SELECT recording_quota_mib * 1048576 FROM workspace_log_policies p
                     WHERE p.workspace_id = session_recordings.workspace_id
                   ), $4)",
        )
        .bind(recording_id.to_string())
        .bind(target as i64)
        .bind(now_epoch())
        .bind(default_quota_bytes as i64)
        .execute(&store.pool)
        .await
        .map_err(db)?
        .rows_affected();
        if changed == 1 {
            return Ok(Some(target));
        }
        if block == needed {
            break;
        }
    }
    Ok(None)
}

async fn scan_and_repair_crashed_vwrec(path: &std::path::Path) -> Result<(u64, u64), DomainError> {
    let file = match tokio::fs::File::open(path).await {
        Ok(file) => file,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok((0, 0)),
        Err(_) => return Err(DomainError::internal()),
    };
    let total_len = file
        .metadata()
        .await
        .map_err(|_| DomainError::internal())?
        .len();
    let mut reader = BufReader::new(file);
    let mut line = String::new();
    let mut valid_bytes = 0u64;
    let mut valid_items = 0u64;
    loop {
        line.clear();
        let read = reader
            .read_line(&mut line)
            .await
            .map_err(|_| DomainError::internal())?;
        if read == 0 {
            break;
        }
        if !line.ends_with('\n') {
            break;
        }
        let trimmed = line.trim();
        if trimmed.is_empty() {
            valid_bytes += read as u64;
            continue;
        }
        let Ok(env) = serde_json::from_str::<EncryptedChunkLine>(trimmed) else {
            break;
        };
        if env.v != 1 || env.seq != valid_items + 1 {
            break;
        }
        valid_items += 1;
        valid_bytes += read as u64;
    }
    drop(reader);
    if total_len > valid_bytes {
        let writable = OpenOptions::new()
            .write(true)
            .open(path)
            .await
            .map_err(|_| DomainError::internal())?;
        writable
            .set_len(valid_bytes)
            .await
            .map_err(|_| DomainError::internal())?;
    }
    Ok((valid_bytes, valid_items))
}

impl DatabaseStore {
    /// Reconcile any unclosed `session_recordings` rows (`ended_at IS NULL`) left by
    /// an unclean prior gateway exit against actual `.vwrec` file sizes on disk,
    /// repairing torn trailing lines, removing empty 0-item ghost rows, and releasing
    /// leftover `reserved_bytes` before admitting new connections.
    pub async fn reconcile_recording_sizes(&self) -> Result<u64, DomainError> {
        use sqlx::Row;

        let rows = sqlx::query(
            "SELECT id, storage_rel_path
             FROM session_recordings
             WHERE ended_at IS NULL",
        )
        .fetch_all(&self.pool)
        .await
        .map_err(db)?;
        if rows.is_empty() {
            return Ok(0);
        }
        let root = self.resolve_recording_dir();
        let mut reconciled = 0u64;
        for row in rows {
            let id: String = row.get("id");
            let rel: String = row.get("storage_rel_path");
            let path = root.join(validate_rel_path(&rel)?);
            let (bytes, items) = scan_and_repair_crashed_vwrec(&path).await?;
            if items == 0 {
                let _ = tokio::fs::remove_file(&path).await;
                if let Some(parent) = path.parent() {
                    let _ = tokio::fs::remove_dir(parent).await;
                }
                let _writer = self.writer.lock().await;
                let changed = sqlx::query(
                    "DELETE FROM session_recordings WHERE id = $1 AND ended_at IS NULL",
                )
                .bind(&id)
                .execute(&self.pool)
                .await
                .map_err(db)?
                .rows_affected();
                reconciled += changed;
                continue;
            }
            let ended_at = fmt_time(&time::OffsetDateTime::now_utc());
            let _writer = self.writer.lock().await;
            let changed = sqlx::query(
                "UPDATE session_recordings
                 SET reserved_bytes = 0,
                     size_bytes = $2,
                     item_count = $3,
                     ended_at = $4
                 WHERE id = $1 AND ended_at IS NULL",
            )
            .bind(&id)
            .bind(bytes as i64)
            .bind(items as i64)
            .bind(&ended_at)
            .execute(&self.pool)
            .await
            .map_err(db)?
            .rows_affected();
            reconciled += changed;
        }
        Ok(reconciled)
    }
}
