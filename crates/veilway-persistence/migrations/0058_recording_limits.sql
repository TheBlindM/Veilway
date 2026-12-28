-- Never infer permission to retain payloads from an older summary policy.
ALTER TABLE workspace_log_policies ADD COLUMN record_protocol_content INTEGER NOT NULL DEFAULT 0;
ALTER TABLE workspace_log_policies ADD COLUMN recording_quota_mib INTEGER NOT NULL DEFAULT 1024
    CHECK (recording_quota_mib BETWEEN 1 AND 1048576);

-- Charge the actual encrypted files plus outstanding writer reservations.
-- Keep quota checks independent of the number of historic sessions.
ALTER TABLE session_recordings ADD COLUMN reserved_bytes INTEGER NOT NULL DEFAULT 0;
CREATE TABLE recording_usage (
    workspace_id TEXT PRIMARY KEY,
    bytes INTEGER NOT NULL CHECK (bytes >= 0)
);
INSERT INTO recording_usage SELECT workspace_id, SUM(size_bytes) FROM session_recordings GROUP BY workspace_id;
CREATE TRIGGER recording_usage_insert AFTER INSERT ON session_recordings BEGIN
    INSERT INTO recording_usage VALUES (NEW.workspace_id, NEW.size_bytes + NEW.reserved_bytes)
    ON CONFLICT(workspace_id) DO UPDATE SET bytes = bytes + excluded.bytes;
END;
CREATE TRIGGER recording_usage_update AFTER UPDATE OF size_bytes,reserved_bytes ON session_recordings BEGIN
    UPDATE recording_usage SET bytes = bytes + NEW.size_bytes + NEW.reserved_bytes
        - OLD.size_bytes - OLD.reserved_bytes WHERE workspace_id = NEW.workspace_id;
END;
CREATE TRIGGER recording_usage_delete AFTER DELETE ON session_recordings BEGIN
    UPDATE recording_usage SET bytes = bytes - OLD.size_bytes - OLD.reserved_bytes
        WHERE workspace_id = OLD.workspace_id;
END;
