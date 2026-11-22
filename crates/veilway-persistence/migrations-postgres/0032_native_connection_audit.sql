ALTER TABLE audit_events ADD COLUMN connection_session_id TEXT;
ALTER TABLE audit_events ADD COLUMN connection_phase TEXT;
ALTER TABLE audit_events ADD COLUMN connection_source TEXT;

CREATE UNIQUE INDEX idx_audit_connection_phase
    ON audit_events(connection_session_id, connection_phase)
    WHERE connection_session_id IS NOT NULL;

CREATE INDEX idx_audit_connection_listing
    ON audit_events(workspace_id, connection_phase, occurred_at)
    WHERE connection_session_id IS NOT NULL;
