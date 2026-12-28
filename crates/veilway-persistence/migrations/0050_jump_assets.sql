-- The external asset UUID and account are immutable within a row. A grant
-- authorizes exactly that pair on one application. Revocation clears its ID.
CREATE TABLE jump_assets (
    id TEXT PRIMARY KEY,
    application_id TEXT NOT NULL REFERENCES applications(id) ON DELETE CASCADE,
    asset_id TEXT NOT NULL,
    account TEXT NOT NULL,
    display_name TEXT NOT NULL,
    address TEXT NOT NULL,
    group_name TEXT NOT NULL,
    favorite BIGINT NOT NULL DEFAULT 0 CHECK (favorite IN (0, 1)),
    grant_id TEXT,
    last_used_at BIGINT,
    UNIQUE (application_id, asset_id, account)
);
CREATE INDEX idx_jump_assets_granted ON jump_assets(application_id) WHERE grant_id IS NOT NULL;
