//! Reserve encrypted bytes before appending, across every active writer in a scope.
use super::*;

// Amortize SQLite writes without reserving an entire file per active connection.
const BLOCK: u64 = 64 * 1024;

pub(super) async fn reserve(
    store: &DatabaseStore,
    recording: uuid::Uuid,
    needed: u64,
    file_limit: u64,
    quota: u64,
) -> Result<Option<u64>, DomainError> {
    if needed > file_limit {
        return Ok(None);
    }
    let _writer = store.writer.lock().await;
    let block = needed.next_multiple_of(BLOCK).min(file_limit);
    for target in [block, needed] {
        // SQLite serializes this predicate and the usage trigger in one write.
        let changed = sqlx::query(
            "UPDATE session_recordings SET reserved_bytes=$2
             WHERE id=$1 AND ended_at IS NULL AND expires_at>$3 AND
             $2 - reserved_bytes + (SELECT bytes FROM recording_usage u
                 WHERE u.workspace_id=session_recordings.workspace_id)
             <= COALESCE((SELECT recording_quota_mib * 1048576 FROM workspace_log_policies p
                 WHERE p.workspace_id=session_recordings.workspace_id),$4)",
        )
        .bind(recording.to_string())
        .bind(target as i64)
        .bind(now_epoch())
        .bind(quota as i64)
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

impl DatabaseStore {
    /// Called once under the gateway process lock, before admitting any sessions.
    pub async fn reconcile_recording_sizes(&self) -> Result<(), DomainError> {
        let rows = sqlx::query(
            "SELECT id,storage_rel_path FROM session_recordings WHERE ended_at IS NULL",
        )
        .fetch_all(&self.pool)
        .await
        .map_err(db)?;
        let root = self.resolve_recording_dir();
        for row in rows {
            let path = root.join(validate_rel_path(row.get("storage_rel_path"))?);
            let bytes = match tokio::fs::metadata(path).await {
                Ok(meta) => meta.len(),
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => 0,
                Err(_) => return Err(DomainError::internal()),
            };
            sqlx::query("UPDATE session_recordings SET reserved_bytes=0,size_bytes=$2,ended_at=$3 WHERE id=$1 AND ended_at IS NULL")
                .bind(row.get::<String,_>("id")).bind(bytes as i64)
                .bind(fmt_time(&time::OffsetDateTime::now_utc()))
                .execute(&self.pool).await.map_err(db)?;
        }
        Ok(())
    }
}
