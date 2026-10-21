-- Stop all old gateways before enabling persisted finite execution limits.
-- Invalid historical capability values remain visible and fail closed on read.
ALTER TABLE workspaces ADD COLUMN quota_observed_epoch BIGINT NOT NULL DEFAULT 0
    CHECK (quota_observed_epoch >= 0);
CREATE VIEW capability_quota_clock AS
    SELECT CAST(FLOOR(EXTRACT(EPOCH FROM clock_timestamp())) AS BIGINT) AS epoch_seconds;
CREATE TABLE capability_quota_state (
    capability_id TEXT PRIMARY KEY REFERENCES capabilities(id) ON DELETE CASCADE,
    window_start_epoch BIGINT NOT NULL CHECK (window_start_epoch >= 0 AND window_start_epoch % 60 = 0),
    used BIGINT NOT NULL CHECK (used >= 0 AND used <= 4294967295)
);
