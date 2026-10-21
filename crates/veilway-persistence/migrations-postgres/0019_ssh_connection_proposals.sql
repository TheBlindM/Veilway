CREATE TABLE ssh_connection_proposals (
    id TEXT PRIMARY KEY,
    workspace_id TEXT NOT NULL REFERENCES workspaces(id) ON DELETE CASCADE,
    target_id TEXT NOT NULL REFERENCES ssh_targets(id) ON DELETE CASCADE,
    target_name TEXT NOT NULL,
    base TEXT NOT NULL,
    proposed TEXT NOT NULL,
    request_note TEXT,
    status TEXT NOT NULL,
    created_by TEXT NOT NULL,
    created_at BIGINT NOT NULL,
    decided_by TEXT,
    decided_at BIGINT,
    decision_note TEXT
);
CREATE UNIQUE INDEX ssh_connection_proposals_pending
    ON ssh_connection_proposals(target_id) WHERE status = 'pending';
CREATE INDEX ssh_connection_proposals_workspace
    ON ssh_connection_proposals(workspace_id, created_at);
