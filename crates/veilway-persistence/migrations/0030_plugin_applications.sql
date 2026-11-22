-- Generic, plugin-owned applications. Legacy SSH/MySQL/Redis target tables
-- stay as a compatibility projection for native entry points; the unified
-- directory, policy and grants below are the single read source.
CREATE TABLE applications (
    id TEXT PRIMARY KEY,
    workspace_id TEXT NOT NULL REFERENCES workspaces(id),
    name TEXT NOT NULL,
    plugin_id TEXT NOT NULL,
    type_id TEXT NOT NULL,
    plugin_revision TEXT NOT NULL,
    config_schema_version BIGINT NOT NULL,
    config TEXT NOT NULL,
    operations TEXT NOT NULL,
    policy TEXT NOT NULL,
    config_version BIGINT NOT NULL,
    connection_state TEXT NOT NULL,
    legacy_kind TEXT,
    created_by TEXT,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    UNIQUE (workspace_id, name)
);
CREATE INDEX idx_applications_workspace ON applications(workspace_id);
CREATE INDEX idx_applications_type ON applications(type_id);

CREATE TABLE application_credential_bindings (
    application_id TEXT NOT NULL REFERENCES applications(id) ON DELETE CASCADE,
    alias TEXT NOT NULL,
    credential_ref TEXT NOT NULL,
    PRIMARY KEY (application_id, alias)
);

CREATE TABLE application_network_bindings (
    application_id TEXT NOT NULL REFERENCES applications(id) ON DELETE CASCADE,
    alias TEXT NOT NULL,
    transport TEXT NOT NULL,
    host TEXT NOT NULL,
    port BIGINT NOT NULL,
    PRIMARY KEY (application_id, alias)
);

-- Idempotent data migration marker. The backfill itself runs in Rust so the
-- same code produces identical SQLite and PostgreSQL results.
CREATE TABLE application_migrations (
    name TEXT PRIMARY KEY,
    completed_at TEXT NOT NULL
);
