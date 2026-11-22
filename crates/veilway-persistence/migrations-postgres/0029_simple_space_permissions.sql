-- Remove the replaced permission models, keeping application and credential data.
DROP TABLE member_application_grants;
DROP TABLE ssh_connection_proposals;
ALTER TABLE application_shares DROP COLUMN operations;
ALTER TABLE workspace_members DROP CONSTRAINT workspace_members_role_check;
UPDATE workspace_members SET role='member' WHERE role='viewer';
ALTER TABLE workspace_members ADD CONSTRAINT workspace_members_role_check CHECK(role IN ('owner','editor','member'));
ALTER TABLE workspace_join_settings DROP CONSTRAINT workspace_join_settings_invite_role_check;
UPDATE workspace_join_settings SET invite_role='member' WHERE invite_role='viewer';
ALTER TABLE workspace_join_settings ADD CONSTRAINT workspace_join_settings_invite_role_check CHECK(invite_role IN ('editor','member'));
ALTER TABLE workspace_join_requests DROP CONSTRAINT workspace_join_requests_role_check;
UPDATE workspace_join_requests SET role='member' WHERE role='viewer';
ALTER TABLE workspace_join_requests ADD CONSTRAINT workspace_join_requests_role_check CHECK(role IN ('editor','member'));
ALTER TABLE workspace_join_settings ALTER COLUMN invite_role SET DEFAULT 'member';
UPDATE workspace_log_policies SET minimum_role='member' WHERE minimum_role='viewer';

-- Connection changes now require a fresh check, without an approval phase.
UPDATE ssh_console_states SET record=REPLACE(record, '"phase":"review"', '"phase":"draft"');
UPDATE applications SET connection_state='{"state":"draft"}' WHERE connection_state LIKE '%"review_pending"%';
