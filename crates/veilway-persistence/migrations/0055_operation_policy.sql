-- A second, versioned record of the mode prevents missing policy data or
-- legacy full-form updates from silently restoring transparent forwarding.
CREATE TABLE application_policy_versions (
    application_id TEXT NOT NULL,
    revision INTEGER NOT NULL,
    policy_json TEXT NOT NULL,
    fingerprint TEXT,
    checked_credentials TEXT,
    check_id TEXT,
    PRIMARY KEY (application_id, revision)
);
INSERT INTO application_policy_versions(application_id, revision, policy_json)
SELECT id, config_version, '{"kind":"transparent"}' FROM applications WHERE type_id IN ('mysql-tunnel','postgres-tunnel','redis-tunnel','http-tunnel','ssh-tunnel');

CREATE TRIGGER application_policy_insert AFTER INSERT ON applications
WHEN NEW.type_id IN ('mysql-tunnel','postgres-tunnel','redis-tunnel','http-tunnel','ssh-tunnel')
BEGIN
    INSERT INTO application_policy_versions(application_id,revision,policy_json)
    VALUES(NEW.id,NEW.config_version,COALESCE(json_extract(NEW.config,'$.access_policy'),'{"kind":"transparent"}'));
END;

CREATE TRIGGER application_policy_update AFTER UPDATE OF config_version ON applications
WHEN NEW.type_id IN ('mysql-tunnel','postgres-tunnel','redis-tunnel','http-tunnel','ssh-tunnel') AND NEW.config_version <> OLD.config_version
BEGIN
    INSERT INTO application_policy_versions(application_id,revision,policy_json)
    VALUES(NEW.id,NEW.config_version,COALESCE(json_extract(NEW.config,'$.access_policy'),'{"kind":"transparent"}'));
END;

CREATE TRIGGER application_policy_no_downgrade BEFORE UPDATE OF config ON applications
WHEN OLD.type_id IN ('mysql-tunnel','postgres-tunnel','redis-tunnel','http-tunnel','ssh-tunnel')
 AND json_extract(OLD.config, '$.access_policy.kind') IS NOT NULL AND json_extract(OLD.config, '$.access_policy.kind')<>'transparent'
 AND json_extract(NEW.config, '$.access_policy.kind') IS NOT json_extract(OLD.config, '$.access_policy.kind')
BEGIN
    SELECT RAISE(ABORT,'cannot downgrade application access policy');
END;

CREATE TABLE operation_decisions (
    id TEXT PRIMARY KEY,
    workspace_id TEXT NOT NULL,
    session_id TEXT NOT NULL REFERENCES connection_sessions(id) ON DELETE CASCADE,
    sequence INTEGER NOT NULL,
    application_id TEXT NOT NULL,
    policy_revision INTEGER NOT NULL,
    operation TEXT NOT NULL,
    statement_kind TEXT,
    decision TEXT NOT NULL CHECK(decision IN ('allow','deny')),
    reason TEXT NOT NULL,
    occurred_at TEXT NOT NULL,
    expires_at INTEGER NOT NULL,
    UNIQUE (session_id, sequence)
);
CREATE INDEX operation_scope_time ON operation_decisions(workspace_id, occurred_at DESC, id DESC);
CREATE INDEX operation_by_app ON operation_decisions(workspace_id, application_id, occurred_at DESC);
CREATE INDEX operation_by_decision ON operation_decisions(workspace_id, decision, occurred_at DESC);
CREATE INDEX operation_by_revision ON operation_decisions(application_id, policy_revision);
CREATE INDEX operation_expiry ON operation_decisions(expires_at);
-- A removed application can leave immutable audit records behind. Keep
-- referenced snapshots, but release unused revisions immediately.
CREATE TRIGGER application_policy_delete AFTER DELETE ON applications
BEGIN
    DELETE FROM application_policy_versions
    WHERE application_id = OLD.id AND NOT EXISTS (
        SELECT 1 FROM operation_decisions d WHERE d.application_id = OLD.id
            AND d.policy_revision = application_policy_versions.revision
    );
END;

CREATE TABLE operation_outcomes (
    operation_id TEXT PRIMARY KEY REFERENCES operation_decisions(id) ON DELETE CASCADE,
    outcome TEXT NOT NULL,
    row_count INTEGER NOT NULL,
    byte_count INTEGER NOT NULL,
    latency_ms INTEGER NOT NULL,
    delivery_interrupted INTEGER NOT NULL DEFAULT 0
);
