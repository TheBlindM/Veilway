UPDATE applications
SET type_id = 'retired-' || type_id
WHERE plugin_id <> 'com.veilway.connection'
  AND type_id IN ('mysql-tunnel', 'postgres-tunnel', 'redis-tunnel', 'http-tunnel', 'ssh-exec');

ALTER TABLE applications DROP COLUMN plugin_id;
ALTER TABLE applications DROP COLUMN plugin_revision;

DROP TABLE workspace_plugin_bindings;
DROP TABLE plugin_revisions;
DROP TABLE plugin_installations;

UPDATE tool_contracts SET status = 'retired' WHERE name = 'applications.invoke';

UPDATE capabilities
SET tool_patterns = REPLACE(tool_patterns, '"applications.invoke"', '"applications.describe"')
WHERE tool_patterns LIKE '%"applications.invoke"%';
