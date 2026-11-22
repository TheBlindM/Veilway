-- A disable/enable cycle must invalidate checks that read the earlier state,
-- even when secret material and wall-clock timestamp precision are unchanged.
ALTER TABLE credentials ADD COLUMN revision BIGINT NOT NULL DEFAULT 1;
