-- Veilway control plane, tracer-bullet schema (SQLite).
-- All resource tables carry workspace_id for tenant isolation.
-- No secret material is ever stored: sessions and client keys hold SHA-256
-- hashes only; connectors hold opaque references.

CREATE TABLE workspaces (
    id           TEXT PRIMARY KEY,
    slug         TEXT NOT NULL UNIQUE,
    display_name TEXT NOT NULL,
    created_at   TEXT NOT NULL
);

CREATE TABLE agents (
    id           TEXT PRIMARY KEY,
    workspace_id TEXT NOT NULL REFERENCES workspaces(id),
    name         TEXT NOT NULL,
    created_at   TEXT NOT NULL,
    UNIQUE (workspace_id, name)
);

CREATE INDEX idx_agents_workspace ON agents(workspace_id);

CREATE TABLE client_keys (
    id           TEXT PRIMARY KEY,
    workspace_id TEXT NOT NULL REFERENCES workspaces(id),
    agent_id     TEXT REFERENCES agents(id),
    label        TEXT NOT NULL,
    key_hash     TEXT NOT NULL UNIQUE,
    created_at   TEXT NOT NULL,
    revoked_at   TEXT,
    last_used_at TEXT
);

CREATE TABLE agent_sessions (
    id          TEXT PRIMARY KEY,
    agent_id    TEXT NOT NULL REFERENCES agents(id),
    workspace_id TEXT NOT NULL REFERENCES workspaces(id),
    run_id      TEXT,
    token_hash  TEXT NOT NULL UNIQUE,
    status      TEXT NOT NULL DEFAULT 'active',
    expires_at  TEXT NOT NULL,
    created_at  TEXT NOT NULL,
    revoked_at  TEXT
);

CREATE INDEX idx_sessions_workspace ON agent_sessions(workspace_id);
CREATE INDEX idx_sessions_expiry ON agent_sessions(expires_at);

CREATE TABLE capabilities (
    id                   TEXT PRIMARY KEY,
    workspace_id         TEXT NOT NULL REFERENCES workspaces(id),
    agent_id             TEXT REFERENCES agents(id),
    tool_patterns        TEXT NOT NULL,          -- JSON array of patterns
    resource_constraints TEXT NOT NULL DEFAULT '{}', -- JSON object
    rate_limit_per_minute INTEGER,
    approval_required    TEXT NOT NULL DEFAULT '[]',   -- JSON array
    expires_at           TEXT NOT NULL,
    created_at           TEXT NOT NULL
);

CREATE INDEX idx_capabilities_workspace ON capabilities(workspace_id);

CREATE TABLE tool_contracts (
    id                TEXT PRIMARY KEY,
    name              TEXT NOT NULL,
    pack              TEXT NOT NULL,
    contract_version  INTEGER NOT NULL,
    title             TEXT NOT NULL,
    description       TEXT NOT NULL,
    input_schema      TEXT NOT NULL,             -- JSON
    output_schema     TEXT NOT NULL,             -- JSON
    risk              TEXT NOT NULL,
    side_effect       TEXT NOT NULL,
    idempotency       TEXT NOT NULL,
    timeout_ms        INTEGER NOT NULL,
    max_output_bytes  INTEGER NOT NULL,
    resource_binding  TEXT,
    connector_ref     TEXT NOT NULL,
    output_profile    TEXT,
    status            TEXT NOT NULL DEFAULT 'draft',
    published_at      TEXT NOT NULL,
    UNIQUE (name, contract_version)
);

CREATE TABLE audit_events (
    id                    TEXT PRIMARY KEY,
    workspace_id          TEXT NOT NULL,
    agent_id              TEXT NOT NULL,
    session_id            TEXT NOT NULL,
    run_id                TEXT,
    mcp_request_id        TEXT,
    tool_name             TEXT NOT NULL,
    contract_version      INTEGER,
    capability_id         TEXT,
    normalized_input_hash TEXT NOT NULL,
    decision_allow        INTEGER NOT NULL,
    status                TEXT NOT NULL,
    error_code            TEXT,
    latency_ms            INTEGER NOT NULL,
    bytes_in              INTEGER NOT NULL,
    bytes_out             INTEGER NOT NULL,
    connector_ref         TEXT,
    occurred_at           TEXT NOT NULL
);

CREATE INDEX idx_audit_workspace_time ON audit_events(workspace_id, occurred_at);
CREATE INDEX idx_audit_session ON audit_events(session_id);
