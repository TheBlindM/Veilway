-- Only the owner-approved configuration lives beside the group. Template
-- versions, resolved rules and operation records stay in the approval database.
ALTER TABLE application_groups ADD COLUMN guard_config TEXT;
ALTER TABLE application_groups ADD COLUMN guard_revision INTEGER NOT NULL DEFAULT 0
    CHECK (guard_revision >= 0);
ALTER TABLE resource_sync_sources ADD COLUMN created_by_issuer TEXT;
