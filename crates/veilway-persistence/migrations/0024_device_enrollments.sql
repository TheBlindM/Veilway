CREATE TABLE agent_device_enrollments (
    id TEXT PRIMARY KEY,
    workspace_id TEXT NOT NULL REFERENCES workspaces(id),
    registration_id TEXT NOT NULL,
    jkt TEXT NOT NULL,
    device_code_hash TEXT NOT NULL UNIQUE,
    user_code_digest TEXT NOT NULL UNIQUE,
    expires_at BIGINT NOT NULL,
    record TEXT NOT NULL,
    UNIQUE (workspace_id, jkt, registration_id)
);
CREATE INDEX idx_device_enrollment_expiry ON agent_device_enrollments(expires_at);
CREATE TABLE agent_installations (
    id TEXT PRIMARY KEY REFERENCES agents(id),
    workspace_id TEXT NOT NULL REFERENCES workspaces(id),
    record TEXT NOT NULL
);
CREATE INDEX idx_installations_workspace ON agent_installations(workspace_id);
CREATE TABLE agent_runtime_sessions (
    id TEXT PRIMARY KEY,
    installation_id TEXT NOT NULL REFERENCES agent_installations(id),
    workspace_id TEXT NOT NULL REFERENCES workspaces(id),
    client_type TEXT NOT NULL,
    started_at BIGINT NOT NULL,
    last_seen_at BIGINT NOT NULL,
    ended_at BIGINT
);
CREATE TABLE agent_runtime_tokens (
    jwt_session_id TEXT PRIMARY KEY REFERENCES agent_sessions(id),
    runtime_session_id TEXT NOT NULL REFERENCES agent_runtime_sessions(id)
);
CREATE TABLE agent_enrollment_limits (
    bucket TEXT PRIMARY KEY,
    window_started_at BIGINT NOT NULL,
    attempts BIGINT NOT NULL
);
