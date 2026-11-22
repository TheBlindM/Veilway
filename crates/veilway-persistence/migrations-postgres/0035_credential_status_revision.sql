-- Match SQLite's credential status generation for in-flight check invalidation.
ALTER TABLE credentials ADD COLUMN revision BIGINT NOT NULL DEFAULT 1;
