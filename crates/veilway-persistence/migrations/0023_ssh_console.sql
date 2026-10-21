CREATE TABLE ssh_console_states (
    target_id TEXT PRIMARY KEY REFERENCES ssh_targets(id) ON DELETE CASCADE,
    workspace_id TEXT NOT NULL REFERENCES workspaces(id),
    record TEXT NOT NULL
);
