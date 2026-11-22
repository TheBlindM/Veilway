-- Application groups: workspace-scoped folders that organize the console list.
-- Membership is a separate table so an application record never carries
-- console organization, and one application belongs to at most one group.
CREATE TABLE application_groups (
  id TEXT PRIMARY KEY,
  workspace_id TEXT NOT NULL REFERENCES workspaces(id),
  name TEXT NOT NULL,
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL,
  UNIQUE (workspace_id, name)
);
CREATE TABLE application_group_members (
  application_id TEXT PRIMARY KEY REFERENCES applications(id),
  group_id TEXT NOT NULL,
  workspace_id TEXT NOT NULL,
  created_at TEXT NOT NULL
);
CREATE INDEX idx_application_groups_workspace ON application_groups(workspace_id);
CREATE INDEX idx_application_group_members_group ON application_group_members(group_id);
