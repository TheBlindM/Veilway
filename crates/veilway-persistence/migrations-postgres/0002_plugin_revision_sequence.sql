-- Match SQLite migration 0012 without changing the existing baseline.
ALTER TABLE plugin_revisions ADD COLUMN activation_sequence BIGINT NOT NULL DEFAULT 0;

UPDATE plugin_revisions SET state = 'previous';
UPDATE plugin_revisions SET state = 'active'
FROM plugin_installations AS installation
WHERE installation.plugin_id = plugin_revisions.plugin_id
  AND installation.security_json::jsonb ->> 'status' = 'verified'
  AND installation.security_json::jsonb #>> '{provenance,artifact_digest}' = plugin_revisions.artifact_digest;

-- Preserve artifacts; the authoritative active revision receives the highest
-- sequence. Historical previous ties cannot be reconstructed after the fact.
WITH ordered AS (
    SELECT plugin_id, artifact_digest,
           ROW_NUMBER() OVER (
               PARTITION BY plugin_id
               ORDER BY CASE WHEN state = 'active' THEN 1 ELSE 0 END,
                        activated_at, artifact_digest
           ) AS sequence
    FROM plugin_revisions
)
UPDATE plugin_revisions SET activation_sequence = ordered.sequence
FROM ordered
WHERE ordered.plugin_id = plugin_revisions.plugin_id
  AND ordered.artifact_digest = plugin_revisions.artifact_digest;

CREATE UNIQUE INDEX idx_plugin_revision_sequence
    ON plugin_revisions(plugin_id, activation_sequence);
CREATE UNIQUE INDEX idx_plugin_single_active_revision
    ON plugin_revisions(plugin_id) WHERE state = 'active';
CREATE INDEX idx_plugin_previous_sequence
    ON plugin_revisions(plugin_id, state, activation_sequence DESC);
