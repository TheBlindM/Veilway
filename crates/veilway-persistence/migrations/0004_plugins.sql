-- Durable application-plugin control-plane state.
-- Manifests and bindings contain no credential bytes; bindings store only
-- opaque CredentialReference identifiers selected by an administrator.

CREATE TABLE plugin_installations (
    plugin_id     TEXT PRIMARY KEY,
    manifest_json TEXT NOT NULL,
    lifecycle    TEXT NOT NULL,
    installed_at TEXT NOT NULL,
    updated_at   TEXT NOT NULL
);

CREATE TABLE workspace_plugin_bindings (
    plugin_id       TEXT NOT NULL REFERENCES plugin_installations(plugin_id) ON DELETE CASCADE,
    workspace_id    TEXT NOT NULL REFERENCES workspaces(id) ON DELETE CASCADE,
    packs           TEXT NOT NULL, -- JSON array of selected capability-pack ids
    credential_refs TEXT NOT NULL, -- JSON object of opaque references, never secrets
    created_at      TEXT NOT NULL,
    updated_at      TEXT NOT NULL,
    PRIMARY KEY (plugin_id, workspace_id)
);

CREATE INDEX idx_plugin_bindings_workspace
    ON workspace_plugin_bindings(workspace_id);
