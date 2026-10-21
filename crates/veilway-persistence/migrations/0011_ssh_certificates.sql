-- Extend the authentication CHECK while retaining every existing target,
-- workspace uniqueness, foreign key, route and credential reference.
CREATE TABLE ssh_targets_with_certificates (
    id                   TEXT PRIMARY KEY,
    workspace_id         TEXT NOT NULL REFERENCES workspaces(id),
    name                 TEXT NOT NULL,
    host                 TEXT NOT NULL,
    port                 INTEGER NOT NULL DEFAULT 22,
    user                 TEXT NOT NULL,
    credential_ref       TEXT NOT NULL,
    image_repo_allowlist TEXT NOT NULL DEFAULT '[]',
    created_at           TEXT NOT NULL,
    host_key_sha256      TEXT NOT NULL DEFAULT '',
    connection_route    TEXT NOT NULL DEFAULT '{"proxy":null,"jump_hosts":[]}',
    authentication      TEXT NOT NULL DEFAULT 'password'
        CHECK (authentication IN ('password', 'private_key', 'certificate')),
    UNIQUE (workspace_id, name)
);
INSERT INTO ssh_targets_with_certificates (id, workspace_id, name, host, port, user, credential_ref, image_repo_allowlist, created_at, host_key_sha256, connection_route, authentication)
SELECT id, workspace_id, name, host, port, user, credential_ref, image_repo_allowlist, created_at, host_key_sha256, connection_route, authentication FROM ssh_targets;
DROP TABLE ssh_targets;
ALTER TABLE ssh_targets_with_certificates RENAME TO ssh_targets;
CREATE INDEX idx_ssh_targets_workspace ON ssh_targets(workspace_id);
