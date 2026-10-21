-- Existing targets must be provisioned with a trusted host-key fingerprint
-- before the SSH runtime will connect. Empty pins never imply trust-on-use.
ALTER TABLE ssh_targets ADD COLUMN host_key_sha256 TEXT NOT NULL DEFAULT '';
ALTER TABLE ssh_targets ADD COLUMN connection_route TEXT NOT NULL DEFAULT '{"proxy":null,"jump_hosts":[]}';
