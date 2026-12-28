-- Local group names are editable and cannot identify a JumpServer organization.
-- Rows synced before this migration stay unscoped until the same pair is seen.
ALTER TABLE jump_assets ADD COLUMN sync_org_id TEXT
    CHECK (sync_org_id IS NULL OR (synced = 1 AND length(sync_org_id) = 36));
