CREATE TABLE redis_targets (
    id TEXT PRIMARY KEY,
    workspace_id TEXT NOT NULL REFERENCES workspaces(id),
    name TEXT NOT NULL,
    connection TEXT NOT NULL,
    credential_ref TEXT NOT NULL,
    created_at TEXT NOT NULL,
    UNIQUE (workspace_id, name)
);
CREATE INDEX idx_redis_targets_workspace ON redis_targets(workspace_id);

CREATE TABLE redis_application_policies (
    target_id TEXT PRIMARY KEY REFERENCES redis_targets(id),
    workspace_id TEXT NOT NULL REFERENCES workspaces(id),
    policy TEXT NOT NULL
);

CREATE TABLE mysql_targets (
    id TEXT PRIMARY KEY,
    workspace_id TEXT NOT NULL REFERENCES workspaces(id),
    name TEXT NOT NULL,
    connection TEXT NOT NULL,
    credential_ref TEXT NOT NULL,
    created_at TEXT NOT NULL,
    UNIQUE (workspace_id, name)
);
CREATE INDEX idx_mysql_targets_workspace ON mysql_targets(workspace_id);

CREATE TABLE mysql_application_policies (
    target_id TEXT PRIMARY KEY REFERENCES mysql_targets(id),
    workspace_id TEXT NOT NULL REFERENCES workspaces(id),
    policy TEXT NOT NULL
);
