-- Keep verified plugin revisions so an upgrade can be switched back without
-- re-downloading an untrusted or mutable tag. The active installation remains
-- the fast lookup used by the runtime; this table is the rollback history.
CREATE TABLE plugin_revisions (
    plugin_id      TEXT NOT NULL REFERENCES plugin_installations(plugin_id) ON DELETE CASCADE,
    artifact_digest TEXT NOT NULL,
    version        TEXT NOT NULL,
    manifest_json  TEXT NOT NULL,
    security_json  TEXT NOT NULL,
    state          TEXT NOT NULL CHECK (state IN ('active', 'previous')),
    activated_at   TEXT NOT NULL,
    PRIMARY KEY (plugin_id, artifact_digest)
);

CREATE INDEX idx_plugin_revisions_previous
    ON plugin_revisions(plugin_id, state, activated_at DESC);

-- Preserve rollback for verified installations created before this migration.
-- Manifest-only/unverified rows intentionally have no revision until package
-- admission supplies complete cryptographic provenance.
INSERT INTO plugin_revisions
    (plugin_id, artifact_digest, version, manifest_json, security_json, state, activated_at)
SELECT
    plugin_id,
    json_extract(security_json, '$.provenance.artifact_digest'),
    json_extract(manifest_json, '$.version'),
    manifest_json,
    security_json,
    'active',
    updated_at
FROM plugin_installations
WHERE json_extract(security_json, '$.status') = 'verified'
  AND json_extract(security_json, '$.provenance.artifact_digest') IS NOT NULL;
