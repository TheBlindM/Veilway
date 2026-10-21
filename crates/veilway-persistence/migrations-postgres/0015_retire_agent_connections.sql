UPDATE client_keys SET revoked_at=COALESCE(revoked_at,to_char(clock_timestamp() AT TIME ZONE 'UTC','YYYY-MM-DD"T"HH24:MI:SS.MS"Z"'))
WHERE agent_id IN (SELECT agent_id FROM agent_connections);
UPDATE agent_sessions SET status='revoked',revoked_at=COALESCE(revoked_at,to_char(clock_timestamp() AT TIME ZONE 'UTC','YYYY-MM-DD"T"HH24:MI:SS.MS"Z"'))
WHERE agent_id IN (SELECT agent_id FROM agent_connections);
UPDATE capabilities SET revoked_at=COALESCE(revoked_at,to_char(clock_timestamp() AT TIME ZONE 'UTC','YYYY-MM-DD"T"HH24:MI:SS.MS"Z"'))
WHERE id IN (SELECT record::jsonb #>> '{connection,capability_id}' FROM agent_connections);
DROP TABLE agent_connections;
