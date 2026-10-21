-- Stop old gateways before migration: they do not enforce revoked grants.
-- Preserve every grant and its existing minute usage; revocation is one-way.
ALTER TABLE capabilities ADD COLUMN revoked_at TEXT;
ALTER TABLE admin_auth_events ADD COLUMN workspace_id TEXT;
ALTER TABLE admin_auth_events ADD COLUMN capability_id TEXT
    CHECK (capability_id IS NULL OR workspace_id IS NOT NULL);
-- Audit target IDs deliberately have no cascading foreign keys: historical
-- management evidence must survive future resource retention decisions.
CREATE INDEX idx_admin_auth_events_capability
    ON admin_auth_events(workspace_id, capability_id, occurred_at, id);
