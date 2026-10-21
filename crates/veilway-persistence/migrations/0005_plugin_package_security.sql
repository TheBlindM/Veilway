-- Package-admission evidence is deliberately separate from the public
-- manifest. Existing manifest-only records become unverified and are
-- prevented from restarting until an administrator installs a signed package.

ALTER TABLE plugin_installations
ADD COLUMN security_json TEXT NOT NULL DEFAULT '{"status":"unverified"}';
