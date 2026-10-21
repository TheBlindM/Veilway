CREATE TABLE ssh_application_policies (
    target_id TEXT PRIMARY KEY REFERENCES ssh_targets(id),
    workspace_id TEXT NOT NULL REFERENCES workspaces(id),
    policy TEXT NOT NULL
);
CREATE TABLE agent_connections (
    id TEXT PRIMARY KEY,
    workspace_id TEXT NOT NULL REFERENCES workspaces(id),
    agent_id TEXT NOT NULL UNIQUE REFERENCES agents(id),
    record TEXT NOT NULL
);
CREATE INDEX idx_agent_connections_workspace ON agent_connections(workspace_id);
