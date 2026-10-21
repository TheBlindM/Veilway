-- Stop old gateways before migration. Missing ceilings cannot be widened safely.
ALTER TABLE client_keys ADD COLUMN session_policy TEXT;
ALTER TABLE agent_sessions ADD COLUMN audience TEXT;
ALTER TABLE agent_sessions ADD COLUMN scopes TEXT;
UPDATE client_keys
SET revoked_at = strftime('%Y-%m-%dT%H:%M:%fZ', 'now')
WHERE revoked_at IS NULL AND session_policy IS NULL;
UPDATE agent_sessions
SET status = 'revoked', revoked_at = COALESCE(revoked_at, strftime('%Y-%m-%dT%H:%M:%fZ', 'now'))
WHERE status = 'active';
