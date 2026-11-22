-- Deploy image policy belongs to the SSH target (`ssh_targets`), which the
-- `deploy.image.pull` capability reads. An application never carries it, so the
-- legacy backfill value is removed here; the column on the target is untouched.
UPDATE applications
   SET config = json_remove(config, '$.image_repo_allowlist')
 WHERE json_type(config, '$.image_repo_allowlist') IS NOT NULL;
