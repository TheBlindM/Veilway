CREATE TABLE local_users (
 id TEXT PRIMARY KEY, email TEXT NOT NULL UNIQUE, display_name TEXT NOT NULL,
 password_hash TEXT NOT NULL, active BIGINT NOT NULL DEFAULT 1,
 platform_admin BIGINT NOT NULL DEFAULT 0, created_at BIGINT NOT NULL
);
CREATE TABLE workspace_members (
 workspace_id TEXT NOT NULL REFERENCES workspaces(id), user_id TEXT NOT NULL REFERENCES local_users(id),
 role TEXT NOT NULL CHECK(role IN ('owner','editor','viewer')), active BIGINT NOT NULL DEFAULT 1,
 version BIGINT NOT NULL DEFAULT 1, created_at BIGINT NOT NULL,
 PRIMARY KEY(workspace_id,user_id)
);
CREATE UNIQUE INDEX workspace_single_owner ON workspace_members(workspace_id) WHERE role='owner' AND active=1;
CREATE TABLE workspace_invitations (
 id TEXT PRIMARY KEY, workspace_id TEXT NOT NULL REFERENCES workspaces(id), email TEXT NOT NULL,
 role TEXT NOT NULL CHECK(role IN ('editor','viewer')), invited_by TEXT NOT NULL REFERENCES local_users(id),
 token_hash TEXT NOT NULL UNIQUE, status TEXT NOT NULL CHECK(status IN ('pending','accepted','cancelled')),
 created_at BIGINT NOT NULL, expires_at BIGINT NOT NULL, accepted_by TEXT NULL REFERENCES local_users(id)
);
CREATE TABLE member_application_grants (
 workspace_id TEXT NOT NULL REFERENCES workspaces(id), user_id TEXT NOT NULL REFERENCES local_users(id),
 application_id TEXT NOT NULL, operations TEXT NOT NULL,
 PRIMARY KEY(workspace_id,user_id,application_id)
);
CREATE TABLE agent_installation_owners (
 installation_id TEXT PRIMARY KEY, user_id TEXT NOT NULL REFERENCES local_users(id),
    revoked_at BIGINT
);
CREATE TABLE local_auth_limits (
 bucket TEXT PRIMARY KEY, window_started_at BIGINT NOT NULL, attempts BIGINT NOT NULL
);

CREATE TABLE workspace_resource_creators(workspace_id TEXT NOT NULL REFERENCES workspaces(id),resource_id TEXT NOT NULL,user_id TEXT NOT NULL REFERENCES local_users(id),PRIMARY KEY(workspace_id,resource_id));

ALTER TABLE audit_events ADD COLUMN context_json TEXT;
ALTER TABLE audit_events ADD COLUMN snapshot_user_id TEXT;
ALTER TABLE audit_events ADD COLUMN snapshot_application_id TEXT;
ALTER TABLE audit_events ADD COLUMN snapshot_client_type TEXT;
CREATE INDEX audit_workspace_order ON audit_events(workspace_id,occurred_at,id);

ALTER TABLE credentials ADD COLUMN material_owner_id TEXT REFERENCES local_users(id);
