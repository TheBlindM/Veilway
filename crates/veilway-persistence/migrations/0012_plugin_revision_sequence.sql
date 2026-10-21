-- Wall-clock timestamps cannot identify the immediate rollback predecessor:
-- repeated rollbacks, equal precision or clock adjustments can create ties.
ALTER TABLE plugin_revisions ADD COLUMN activation_sequence INTEGER NOT NULL DEFAULT 0;

-- Recover the authoritative active digest from the installed package; old
-- concurrent writers may have left more than one revision marked active.
UPDATE plugin_revisions SET state = 'previous';
UPDATE plugin_revisions SET state = 'active'
WHERE EXISTS (
    SELECT 1 FROM plugin_installations AS installation
    WHERE installation.plugin_id = plugin_revisions.plugin_id
      AND json_extract(installation.security_json, '$.status') = 'verified'
      AND json_extract(installation.security_json, '$.provenance.artifact_digest') = plugin_revisions.artifact_digest
);

-- Legacy tied previous timestamps have no recoverable ordering information.
-- Keep all artifacts, order those ties deterministically, and put the known
-- active revision last. Future transitions allocate a sequence under lock.
WITH ordered AS (
    SELECT plugin_id, artifact_digest,
           ROW_NUMBER() OVER (
               PARTITION BY plugin_id
               ORDER BY CASE WHEN state = 'active' THEN 1 ELSE 0 END,
                        activated_at, artifact_digest
           ) AS sequence
    FROM plugin_revisions
)
UPDATE plugin_revisions SET activation_sequence = (
    SELECT sequence FROM ordered
    WHERE ordered.plugin_id = plugin_revisions.plugin_id
      AND ordered.artifact_digest = plugin_revisions.artifact_digest
);

CREATE UNIQUE INDEX idx_plugin_revision_sequence
    ON plugin_revisions(plugin_id, activation_sequence);
CREATE UNIQUE INDEX idx_plugin_single_active_revision
    ON plugin_revisions(plugin_id) WHERE state = 'active';
CREATE INDEX idx_plugin_previous_sequence
    ON plugin_revisions(plugin_id, state, activation_sequence DESC);
