CREATE TABLE workspace_log_policies (
    workspace_id TEXT PRIMARY KEY REFERENCES workspaces(id) ON DELETE CASCADE,
    enabled BIGINT NOT NULL,
    retention_days BIGINT NOT NULL,
    max_body_bytes BIGINT NOT NULL,
    minimum_role TEXT NOT NULL
);
CREATE TABLE execution_logs (
    invocation_id TEXT PRIMARY KEY REFERENCES audit_events(id) ON DELETE CASCADE,
    workspace_id TEXT NOT NULL REFERENCES workspaces(id) ON DELETE CASCADE,
    ciphertext TEXT NOT NULL,
    nonce TEXT NOT NULL,
    created_at BIGINT NOT NULL,
    expires_at BIGINT NOT NULL
);
CREATE INDEX execution_logs_expiry ON execution_logs(expires_at);
CREATE INDEX execution_logs_workspace ON execution_logs(workspace_id, created_at);
