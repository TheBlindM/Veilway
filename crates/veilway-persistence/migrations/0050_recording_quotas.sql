-- Per-scope encrypted recording quota (ADR-0031 Decision 3).
-- Preserves `record_protocol_activity = 1` and `record_terminal_output = 1` defaults
-- for new scopes and intentionally omits raw protocol payload capture.
ALTER TABLE workspace_log_policies ADD COLUMN recording_quota_mib INTEGER NOT NULL DEFAULT 1024
    CHECK (recording_quota_mib BETWEEN 1 AND 1048576);

-- Track active 64 KiB writer reservations alongside finalized `.vwrec` file sizes
-- so quota enforcement is O(1) and independent of historical session row count.
ALTER TABLE session_recordings ADD COLUMN reserved_bytes INTEGER NOT NULL DEFAULT 0
    CHECK (reserved_bytes >= 0);

CREATE TABLE IF NOT EXISTS recording_usage (
    workspace_id TEXT PRIMARY KEY,
    bytes INTEGER NOT NULL CHECK (bytes >= 0)
);

INSERT INTO recording_usage (workspace_id, bytes)
SELECT workspace_id, COALESCE(SUM(size_bytes + reserved_bytes), 0)
FROM session_recordings
GROUP BY workspace_id
ON CONFLICT(workspace_id) DO UPDATE SET bytes = excluded.bytes;

CREATE TRIGGER IF NOT EXISTS recording_usage_insert
AFTER INSERT ON session_recordings
BEGIN
    INSERT INTO recording_usage (workspace_id, bytes)
    VALUES (NEW.workspace_id, NEW.size_bytes + NEW.reserved_bytes)
    ON CONFLICT(workspace_id) DO UPDATE SET bytes = bytes + excluded.bytes;
END;

CREATE TRIGGER IF NOT EXISTS recording_usage_update
AFTER UPDATE OF workspace_id, size_bytes, reserved_bytes ON session_recordings
BEGIN
    UPDATE recording_usage
    SET bytes = bytes - OLD.size_bytes - OLD.reserved_bytes
    WHERE workspace_id = OLD.workspace_id;

    INSERT INTO recording_usage (workspace_id, bytes)
    VALUES (NEW.workspace_id, NEW.size_bytes + NEW.reserved_bytes)
    ON CONFLICT(workspace_id) DO UPDATE SET bytes = bytes + excluded.bytes;
END;

CREATE TRIGGER IF NOT EXISTS recording_usage_delete
AFTER DELETE ON session_recordings
BEGIN
    UPDATE recording_usage
    SET bytes = bytes - OLD.size_bytes - OLD.reserved_bytes
    WHERE workspace_id = OLD.workspace_id;
END;
