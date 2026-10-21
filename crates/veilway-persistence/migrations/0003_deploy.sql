-- Deployment support (deploy.image.pull): SSH targets and registry
-- credentials. No secret material — both tables hold opaque credential
-- references resolved by the Credential Broker.

CREATE TABLE ssh_targets (
    id                   TEXT PRIMARY KEY,
    workspace_id         TEXT NOT NULL REFERENCES workspaces(id),
    name                 TEXT NOT NULL,
    host                 TEXT NOT NULL,
    port                 INTEGER NOT NULL DEFAULT 22,
    user                 TEXT NOT NULL,
    credential_ref       TEXT NOT NULL,
    image_repo_allowlist TEXT NOT NULL DEFAULT '[]',  -- JSON array
    created_at           TEXT NOT NULL,
    UNIQUE (workspace_id, name)
);

CREATE INDEX idx_ssh_targets_workspace ON ssh_targets(workspace_id);

CREATE TABLE acr_credentials (
    id             TEXT PRIMARY KEY,
    workspace_id   TEXT NOT NULL REFERENCES workspaces(id),
    name           TEXT NOT NULL,
    registry       TEXT NOT NULL,
    credential_ref TEXT NOT NULL,  -- secret format: username:password
    created_at     TEXT NOT NULL,
    UNIQUE (workspace_id, name)
);
