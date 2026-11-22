-- Retire the pre-account-pairing devices and their outstanding credentials.
DELETE FROM agent_device_enrollments;

UPDATE client_keys
SET revoked_at = COALESCE(revoked_at, to_char(now() AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS"Z"'))
WHERE id IN (SELECT record::jsonb->>'key_id' FROM agent_installations);

UPDATE capabilities
SET revoked_at = COALESCE(revoked_at, to_char(now() AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS"Z"'))
WHERE id IN (SELECT record::jsonb->>'capability_id' FROM agent_installations);

UPDATE agent_sessions
SET status = 'revoked', revoked_at = to_char(now() AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS"Z"')
WHERE status = 'active' AND agent_id IN (SELECT id FROM agent_installations);

UPDATE agent_runtime_sessions SET ended_at = extract(epoch from now())::bigint WHERE ended_at IS NULL;
UPDATE agent_installation_owners SET revoked_at = extract(epoch from now())::bigint WHERE revoked_at IS NULL;

UPDATE agent_installations
SET record = jsonb_set(
    jsonb_set(record::jsonb, '{installation,status}', '"revoked"'),
    '{installation,revoked_at}', to_jsonb(extract(epoch from now())::bigint)
)::text
WHERE record::jsonb #>> '{installation,status}' = 'active';
