-- Existing rows and subsequent manual imports remain owner-managed. Only a
-- complete API snapshot may withdraw or restore an API-created asset.
ALTER TABLE jump_assets ADD COLUMN synced BIGINT NOT NULL DEFAULT 0
    CHECK (synced IN (0, 1));
ALTER TABLE jump_assets ADD COLUMN unavailable BIGINT NOT NULL DEFAULT 0
    CHECK (unavailable IN (0, 1) AND (unavailable = 0 OR (synced = 1 AND grant_id IS NULL)));
