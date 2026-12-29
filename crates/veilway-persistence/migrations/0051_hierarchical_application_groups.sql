-- Multi-level application groups (ADR-0033 Decision 1):
-- Upgrade flat application_groups into an up-to-8-level folder hierarchy with
-- sibling name uniqueness (partial unique indexes for root vs nested folders)
-- and manual_override tracking on application_group_members.

CREATE TABLE application_groups_hierarchical (
  id TEXT PRIMARY KEY,
  workspace_id TEXT NOT NULL REFERENCES workspaces(id),
  parent_id TEXT REFERENCES application_groups_hierarchical(id),
  name TEXT NOT NULL CHECK (INSTR(name, '/') = 0),
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL,
  owner_user_id TEXT REFERENCES local_users(id),
  CHECK (parent_id IS NULL OR parent_id <> id)
);

INSERT INTO application_groups_hierarchical (
  id, workspace_id, parent_id, name, created_at, updated_at, owner_user_id
)
SELECT
  id,
  workspace_id,
  NULL,
  CASE
    WHEN INSTR(name, '/') > 0 THEN REPLACE(name, '/', '·') || ' (' || SUBSTR(id, 1, 8) || ')'
    ELSE name
  END,
  created_at,
  updated_at,
  owner_user_id
FROM application_groups;

DROP TABLE application_groups;
ALTER TABLE application_groups_hierarchical RENAME TO application_groups;

CREATE INDEX idx_application_groups_workspace ON application_groups(workspace_id);
CREATE INDEX idx_application_groups_parent ON application_groups(workspace_id, parent_id);

CREATE UNIQUE INDEX uq_application_groups_root_name
  ON application_groups(workspace_id, name)
  WHERE parent_id IS NULL;

CREATE UNIQUE INDEX uq_application_groups_child_name
  ON application_groups(workspace_id, parent_id, name)
  WHERE parent_id IS NOT NULL;

ALTER TABLE application_group_members
  ADD COLUMN manual_override INTEGER NOT NULL DEFAULT 0
  CHECK (manual_override IN (0, 1));
