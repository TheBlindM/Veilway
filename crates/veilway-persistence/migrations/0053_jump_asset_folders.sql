-- A single asset account may appear under several JumpServer nodes. Keep
-- upstream folder paths and the organization label separate from local groups.
ALTER TABLE jump_assets ADD COLUMN org_name TEXT NOT NULL DEFAULT ''
    CHECK (synced = 1 OR org_name = '');
ALTER TABLE jump_assets ADD COLUMN node_paths_json TEXT NOT NULL DEFAULT '[]'
    CHECK (synced = 1 OR node_paths_json = '[]');
