-- Replace operation grants and connection-change approvals with space membership.
DROP TABLE member_application_grants;
DROP TABLE ssh_connection_proposals;
ALTER TABLE application_shares DROP COLUMN operations;

CREATE TABLE workspace_members_simplified (
 workspace_id TEXT NOT NULL REFERENCES workspaces(id), user_id TEXT NOT NULL REFERENCES local_users(id),
 role TEXT NOT NULL CHECK(role IN ('owner','editor','member')), active BIGINT NOT NULL DEFAULT 1,
 version BIGINT NOT NULL DEFAULT 1, created_at BIGINT NOT NULL,
 PRIMARY KEY(workspace_id,user_id)
);
INSERT INTO workspace_members_simplified SELECT workspace_id,user_id,CASE role WHEN 'viewer' THEN 'member' ELSE role END,active,version,created_at FROM workspace_members;
DROP TABLE workspace_members;
ALTER TABLE workspace_members_simplified RENAME TO workspace_members;

CREATE TABLE workspace_join_settings_simplified (
  workspace_id TEXT PRIMARY KEY REFERENCES workspaces(id),
  invite_code TEXT UNIQUE,
  invite_created_at BIGINT,
  invite_expires_at BIGINT,
  invite_role TEXT NOT NULL DEFAULT 'member' CHECK(invite_role IN ('editor','member')),
  link_ttl_seconds BIGINT NOT NULL DEFAULT 604800,
  require_approval BIGINT NOT NULL DEFAULT 0,
  discoverable BIGINT NOT NULL DEFAULT 0,
  member_limit BIGINT NOT NULL DEFAULT 0,
  version BIGINT NOT NULL DEFAULT 1,
  updated_at BIGINT NOT NULL
);
INSERT INTO workspace_join_settings_simplified SELECT workspace_id,invite_code,invite_created_at,invite_expires_at,CASE invite_role WHEN 'viewer' THEN 'member' ELSE invite_role END,link_ttl_seconds,require_approval,discoverable,member_limit,version,updated_at FROM workspace_join_settings;
DROP TABLE workspace_join_settings;
ALTER TABLE workspace_join_settings_simplified RENAME TO workspace_join_settings;

CREATE TABLE workspace_join_requests_simplified (
  id TEXT PRIMARY KEY,
  workspace_id TEXT NOT NULL REFERENCES workspaces(id),
  user_id TEXT NOT NULL REFERENCES local_users(id),
  role TEXT NOT NULL CHECK(role IN ('editor','member')),
  source TEXT NOT NULL CHECK(source IN ('code','search')),
  status TEXT NOT NULL CHECK(status IN ('pending','approved','rejected')),
  created_at BIGINT NOT NULL,
  decided_at BIGINT,
  decided_by TEXT REFERENCES local_users(id)
);
INSERT INTO workspace_join_requests_simplified SELECT id,workspace_id,user_id,CASE role WHEN 'viewer' THEN 'member' ELSE role END,source,status,created_at,decided_at,decided_by FROM workspace_join_requests;
DROP TABLE workspace_join_requests;
ALTER TABLE workspace_join_requests_simplified RENAME TO workspace_join_requests;
CREATE UNIQUE INDEX workspace_single_owner ON workspace_members(workspace_id) WHERE role='owner' AND active=1;
CREATE UNIQUE INDEX workspace_pending_join ON workspace_join_requests(workspace_id,user_id) WHERE status='pending';
CREATE INDEX workspace_join_request_order ON workspace_join_requests(workspace_id,status,created_at);
UPDATE workspace_log_policies SET minimum_role='member' WHERE minimum_role='viewer';

-- Connection changes now require a fresh check, without an approval phase.
UPDATE ssh_console_states SET record=REPLACE(record, '"phase":"review"', '"phase":"draft"');
UPDATE applications SET connection_state='{"state":"draft"}' WHERE connection_state LIKE '%"review_pending"%';
