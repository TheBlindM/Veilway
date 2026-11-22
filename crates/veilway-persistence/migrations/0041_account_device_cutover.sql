-- Retire the pre-account-pairing devices and their outstanding credentials.
DELETE FROM agent_device_enrollments;

UPDATE client_keys
SET revoked_at = COALESCE(revoked_at, strftime('%Y-%m-%dT%H:%M:%SZ', 'now'))
WHERE id IN (SELECT json_extract(record, '$.key_id') FROM agent_installations);

UPDATE capabilities
SET revoked_at = COALESCE(revoked_at, strftime('%Y-%m-%dT%H:%M:%SZ', 'now'))
WHERE id IN (SELECT json_extract(record, '$.capability_id') FROM agent_installations);

UPDATE agent_sessions
SET status = 'revoked', revoked_at = strftime('%Y-%m-%dT%H:%M:%SZ', 'now')
WHERE status = 'active' AND agent_id IN (SELECT id FROM agent_installations);

UPDATE agent_runtime_sessions SET ended_at = unixepoch() WHERE ended_at IS NULL;
UPDATE agent_installation_owners SET revoked_at = unixepoch() WHERE revoked_at IS NULL;

UPDATE agent_installations
SET record = json_set(record, '$.installation.status', 'revoked', '$.installation.revoked_at', unixepoch())
WHERE json_extract(record, '$.installation.status') = 'active';
