CREATE TABLE permission_templates (
    workspace_id TEXT NOT NULL REFERENCES workspaces(id) ON DELETE CASCADE,
    owner_user_id TEXT NOT NULL REFERENCES local_users(id) ON DELETE CASCADE,
    template_id TEXT NOT NULL,
    version INTEGER NOT NULL,
    document TEXT NOT NULL,
    PRIMARY KEY(workspace_id,owner_user_id,template_id,version)
);
ALTER TABLE operation_decisions ADD COLUMN review_json TEXT;
ALTER TABLE application_policy_versions ADD COLUMN template_json TEXT;
CREATE TRIGGER application_template_snapshot AFTER INSERT ON application_policy_versions
BEGIN
    UPDATE application_policy_versions SET template_json=(
        SELECT json_extract(config,'$.permission_template') FROM applications WHERE id=NEW.application_id
    ) WHERE application_id=NEW.application_id AND revision=NEW.revision;
END;
CREATE TABLE permission_template_changes (
    workspace_id TEXT NOT NULL REFERENCES workspaces(id) ON DELETE CASCADE,
    owner_user_id TEXT NOT NULL,
    application_id TEXT NOT NULL,
    revision INTEGER NOT NULL,
    previous TEXT,
    binding TEXT,
    changed_at TEXT NOT NULL,
    PRIMARY KEY(application_id,revision)
);
CREATE TRIGGER permission_template_assigned AFTER UPDATE OF config ON applications
WHEN json_extract(OLD.config,'$.permission_template') IS NOT json_extract(NEW.config,'$.permission_template')
BEGIN
    INSERT INTO permission_template_changes VALUES (NEW.workspace_id,NEW.owner_user_id,NEW.id,NEW.config_version,
        json_extract(OLD.config,'$.permission_template'),json_extract(NEW.config,'$.permission_template'),NEW.updated_at);
END;
CREATE TRIGGER permission_template_created AFTER INSERT ON applications
WHEN json_extract(NEW.config,'$.permission_template') IS NOT NULL
BEGIN
    INSERT INTO permission_template_changes VALUES (NEW.workspace_id,NEW.owner_user_id,NEW.id,NEW.config_version,
        NULL,json_extract(NEW.config,'$.permission_template'),NEW.created_at);
END;
