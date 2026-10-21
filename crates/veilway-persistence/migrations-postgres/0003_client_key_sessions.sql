-- Legacy sessions cannot be attributed to a client key safely. Require a new
-- exchange after this one-time migration; stop old gateways before migrating.
ALTER TABLE agent_sessions ADD COLUMN client_key_id TEXT REFERENCES client_keys(id);
CREATE INDEX idx_sessions_client_key ON agent_sessions(client_key_id);
CREATE INDEX idx_client_keys_workspace ON client_keys(workspace_id, created_at, id);
UPDATE agent_sessions
SET status = 'revoked', revoked_at = to_char(CURRENT_TIMESTAMP AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS.US"Z"')
WHERE status = 'active';
