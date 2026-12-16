-- ADR-0026: First-class connection_sessions, encrypted session_recordings metadata,
-- and extended workspace recording/backpressure policies.

CREATE TABLE IF NOT EXISTS connection_sessions (
    id TEXT PRIMARY KEY,
    workspace_id TEXT NOT NULL,
    user_id TEXT,
    resource_owner_user_id TEXT NOT NULL,
    device_id TEXT NOT NULL,
    application_id TEXT NOT NULL,
    protocol TEXT NOT NULL,
    source_kind TEXT NOT NULL,
    config_version INTEGER NOT NULL DEFAULT 1,
    status TEXT NOT NULL,
    context_json TEXT NOT NULL,
    started_at TEXT NOT NULL,
    established_at TEXT,
    ended_at TEXT,
    close_reason TEXT,
    budget_scope TEXT,
    duration_ms INTEGER,
    bytes_in INTEGER NOT NULL DEFAULT 0,
    bytes_out INTEGER NOT NULL DEFAULT 0,
    activity_count INTEGER NOT NULL DEFAULT 0,
    dropped_events INTEGER NOT NULL DEFAULT 0,
    observer_degraded INTEGER NOT NULL DEFAULT 0,
    has_recording INTEGER NOT NULL DEFAULT 0,
    recording_bytes INTEGER NOT NULL DEFAULT 0,
    recording_expires_at INTEGER
);

CREATE INDEX IF NOT EXISTS idx_connection_sessions_workspace_started
    ON connection_sessions(workspace_id, started_at DESC, id DESC);

CREATE INDEX IF NOT EXISTS idx_connection_sessions_workspace_app
    ON connection_sessions(workspace_id, application_id, started_at DESC);

CREATE INDEX IF NOT EXISTS idx_connection_sessions_status
    ON connection_sessions(status);

CREATE TABLE IF NOT EXISTS session_recordings (
    id TEXT PRIMARY KEY,
    session_id TEXT NOT NULL REFERENCES connection_sessions(id) ON DELETE CASCADE,
    workspace_id TEXT NOT NULL,
    kind TEXT NOT NULL,
    channel_label TEXT,
    format TEXT NOT NULL,
    storage_rel_path TEXT NOT NULL,
    key_fingerprint TEXT NOT NULL,
    size_bytes INTEGER NOT NULL DEFAULT 0,
    item_count INTEGER NOT NULL DEFAULT 0,
    duration_ms INTEGER NOT NULL DEFAULT 0,
    started_at TEXT NOT NULL,
    ended_at TEXT,
    expires_at INTEGER NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_session_recordings_session
    ON session_recordings(session_id, started_at ASC);

CREATE INDEX IF NOT EXISTS idx_session_recordings_expiry
    ON session_recordings(expires_at);

CREATE INDEX IF NOT EXISTS idx_session_recordings_workspace_expiry
    ON session_recordings(workspace_id, expires_at);

-- Extend workspace_log_policies with native protocol activity & recording governance.
ALTER TABLE workspace_log_policies
    ADD COLUMN record_protocol_activity INTEGER NOT NULL DEFAULT 1;
ALTER TABLE workspace_log_policies
    ADD COLUMN record_terminal_output INTEGER NOT NULL DEFAULT 1;
ALTER TABLE workspace_log_policies
    ADD COLUMN backpressure_mode TEXT NOT NULL DEFAULT 'best_effort';
ALTER TABLE workspace_log_policies
    ADD COLUMN max_summary_bytes INTEGER NOT NULL DEFAULT 4096;

-- Backfill historical connection sessions previously stored as split audit_events rows.
INSERT OR IGNORE INTO connection_sessions (
    id,
    workspace_id,
    user_id,
    resource_owner_user_id,
    device_id,
    application_id,
    protocol,
    source_kind,
    config_version,
    status,
    context_json,
    started_at,
    established_at,
    ended_at,
    close_reason,
    budget_scope,
    duration_ms,
    bytes_in,
    bytes_out
)
SELECT
    started.connection_session_id,
    started.workspace_id,
    started.snapshot_user_id,
    COALESCE(json_extract(started.context_json, '$.connection.resource_owner_user_id'), ''),
    started.agent_id,
    COALESCE(started.snapshot_application_id, ''),
    COALESCE(
        CASE
            WHEN instr(started.tool_name, '.') > 1
            THEN substr(started.tool_name, 1, instr(started.tool_name, '.') - 1)
            ELSE 'tcp'
        END,
        'tcp'
    ),
    COALESCE(started.connection_source, 'personal'),
    COALESCE(json_extract(started.context_json, '$.connection.config_version'), 1),
    CASE
        WHEN ended.id IS NULL THEN 'end_unknown'
        WHEN ended.status = 'success' THEN 'closed'
        ELSE 'failed'
    END,
    COALESCE(ended.context_json, started.context_json, '{}'),
    started.occurred_at,
    established.occurred_at,
    ended.occurred_at,
    json_extract(ended.context_json, '$.connection.close_reason'),
    json_extract(ended.context_json, '$.connection.budget_scope'),
    ended.latency_ms,
    COALESCE(ended.bytes_in, 0),
    COALESCE(ended.bytes_out, 0)
FROM audit_events started
LEFT JOIN audit_events established ON (
    established.workspace_id = started.workspace_id
    AND established.connection_session_id = started.connection_session_id
    AND established.connection_phase = 'established'
)
LEFT JOIN audit_events ended ON (
    ended.workspace_id = started.workspace_id
    AND ended.connection_session_id = started.connection_session_id
    AND ended.connection_phase = 'ended'
)
WHERE started.connection_session_id IS NOT NULL
  AND started.connection_phase = 'started';
