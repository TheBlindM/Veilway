-- Device identity is bound to a scope; access follows current scope membership.
UPDATE capabilities SET resource_constraints='{}'
WHERE id IN (SELECT record::jsonb->>'capability_id' FROM agent_installations);
UPDATE agent_installations SET record=(record::jsonb #- '{installation,application_ids}')::text;
UPDATE agent_device_enrollments SET record=(record::jsonb #- '{enrollment,application_ids}')::text;
