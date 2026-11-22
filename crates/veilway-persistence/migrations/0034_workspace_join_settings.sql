-- Workspace joining replaces per-address invitations.
--
-- Each workspace owns one rotating invite code, a link lifetime used only when
-- a new code is generated, an optional approval gate, optional discovery in the
-- "join a shared workspace" list, and an optional member ceiling.
--
-- The code is stored as-is because the owner has to be able to re-read and copy
-- the existing link at any time. It is never written to audit, and rotating it
-- invalidates the previous link immediately. Code attempts are rate limited at
-- the transport boundary.
DROP TABLE workspace_invitations;

CREATE TABLE workspace_join_settings (
  workspace_id TEXT PRIMARY KEY REFERENCES workspaces(id),
  invite_code TEXT UNIQUE,
  invite_created_at BIGINT,
  invite_expires_at BIGINT,
  invite_role TEXT NOT NULL DEFAULT 'viewer' CHECK(invite_role IN ('editor','viewer')),
  link_ttl_seconds BIGINT NOT NULL DEFAULT 604800,
  require_approval BIGINT NOT NULL DEFAULT 0,
  discoverable BIGINT NOT NULL DEFAULT 0,
  member_limit BIGINT NOT NULL DEFAULT 0,
  version BIGINT NOT NULL DEFAULT 1,
  updated_at BIGINT NOT NULL
);

CREATE TABLE workspace_join_requests (
  id TEXT PRIMARY KEY,
  workspace_id TEXT NOT NULL REFERENCES workspaces(id),
  user_id TEXT NOT NULL REFERENCES local_users(id),
  role TEXT NOT NULL CHECK(role IN ('editor','viewer')),
  source TEXT NOT NULL CHECK(source IN ('code','search')),
  status TEXT NOT NULL CHECK(status IN ('pending','approved','rejected')),
  created_at BIGINT NOT NULL,
  decided_at BIGINT,
  decided_by TEXT REFERENCES local_users(id)
);

-- Existing workspaces start with the conservative defaults: no public code,
-- viewer role, no approval gate, hidden from discovery and no member ceiling.
INSERT INTO workspace_join_settings(workspace_id, updated_at)
SELECT id, 0 FROM workspaces;

CREATE UNIQUE INDEX workspace_pending_join
  ON workspace_join_requests(workspace_id, user_id) WHERE status='pending';
CREATE INDEX workspace_join_request_order
  ON workspace_join_requests(workspace_id, status, created_at);
