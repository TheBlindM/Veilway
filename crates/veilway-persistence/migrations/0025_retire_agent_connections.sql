-- Development-only protocol replacement. Preserve workspaces, applications,
-- encrypted credentials and audit. Retired managed identities fail closed.
UPDATE client_keys SET revoked_at=COALESCE(revoked_at,strftime('%Y-%m-%dT%H:%M:%fZ','now'))
WHERE agent_id IN (SELECT agent_id FROM agent_connections);
UPDATE agent_sessions SET status='revoked',revoked_at=COALESCE(revoked_at,strftime('%Y-%m-%dT%H:%M:%fZ','now'))
WHERE agent_id IN (SELECT agent_id FROM agent_connections);
UPDATE capabilities SET revoked_at=COALESCE(revoked_at,strftime('%Y-%m-%dT%H:%M:%fZ','now'))
WHERE id IN (SELECT json_extract(record,'$.connection.capability_id') FROM agent_connections);
DROP TABLE agent_connections;
