-- SS-02 ownership and sharing, staged for compatibility.
--
-- Resources gain an owner independent of their current workspace. The legacy
-- workspace_id columns and their uniqueness constraints remain until the
-- repository/API switch; they must not be treated as final ownership.
ALTER TABLE applications ADD COLUMN owner_user_id TEXT REFERENCES local_users(id);
ALTER TABLE credentials ADD COLUMN owner_user_id TEXT REFERENCES local_users(id);
ALTER TABLE ssh_targets ADD COLUMN owner_user_id TEXT REFERENCES local_users(id);
ALTER TABLE mysql_targets ADD COLUMN owner_user_id TEXT REFERENCES local_users(id);
ALTER TABLE redis_targets ADD COLUMN owner_user_id TEXT REFERENCES local_users(id);
ALTER TABLE application_groups ADD COLUMN owner_user_id TEXT REFERENCES local_users(id);

-- Existing resources are owned by the active owner of their current workspace.
-- Rows without an owner stay NULL and must be resolved explicitly; do not
-- silently assign them to the first registered user.
UPDATE applications
SET owner_user_id = (
  SELECT wm.user_id FROM workspace_members wm
  WHERE wm.workspace_id = applications.workspace_id
    AND wm.role = 'owner' AND wm.active = 1
  LIMIT 1
)
WHERE owner_user_id IS NULL;

UPDATE credentials
SET owner_user_id = (
  SELECT wm.user_id FROM workspace_members wm
  WHERE wm.workspace_id = credentials.workspace_id
    AND wm.role = 'owner' AND wm.active = 1
  LIMIT 1
)
WHERE owner_user_id IS NULL;

UPDATE ssh_targets
SET owner_user_id = (
  SELECT wm.user_id FROM workspace_members wm
  WHERE wm.workspace_id = ssh_targets.workspace_id
    AND wm.role = 'owner' AND wm.active = 1
  LIMIT 1
)
WHERE owner_user_id IS NULL;

UPDATE mysql_targets
SET owner_user_id = (
  SELECT wm.user_id FROM workspace_members wm
  WHERE wm.workspace_id = mysql_targets.workspace_id
    AND wm.role = 'owner' AND wm.active = 1
  LIMIT 1
)
WHERE owner_user_id IS NULL;

UPDATE redis_targets
SET owner_user_id = (
  SELECT wm.user_id FROM workspace_members wm
  WHERE wm.workspace_id = redis_targets.workspace_id
    AND wm.role = 'owner' AND wm.active = 1
  LIMIT 1
)
WHERE owner_user_id IS NULL;

UPDATE application_groups
SET owner_user_id = (
  SELECT wm.user_id FROM workspace_members wm
  WHERE wm.workspace_id = application_groups.workspace_id
    AND wm.role = 'owner' AND wm.active = 1
  LIMIT 1
)
WHERE owner_user_id IS NULL;

-- A resource can enter zero or more shared spaces. Each row is a share, not a
-- copy; operations is the JSON subset exposed to that space.
CREATE TABLE application_shares (
    id TEXT PRIMARY KEY,
    application_id TEXT NOT NULL REFERENCES applications(id) ON DELETE CASCADE,
    workspace_id TEXT NOT NULL REFERENCES workspaces(id) ON DELETE CASCADE,
    shared_by_user_id TEXT NOT NULL REFERENCES local_users(id),
    operations TEXT NOT NULL,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    UNIQUE (application_id, workspace_id)
);
CREATE INDEX idx_application_shares_application ON application_shares(application_id);
CREATE INDEX idx_application_shares_workspace ON application_shares(workspace_id);
