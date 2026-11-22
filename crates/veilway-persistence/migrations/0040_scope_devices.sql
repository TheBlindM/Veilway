-- Device identity is bound to a scope; access follows current scope membership.
UPDATE capabilities SET resource_constraints='{}'
WHERE id IN (SELECT json_extract(record, '$.capability_id') FROM agent_installations);
UPDATE agent_installations SET record=json_remove(record, '$.installation.application_ids');
UPDATE agent_device_enrollments SET record=json_remove(record, '$.enrollment.application_ids');
