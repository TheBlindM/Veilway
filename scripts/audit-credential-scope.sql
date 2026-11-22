-- Read-only pre/post-upgrade audit for the team-hosted credential V1.
-- Run against a backup or replica first. It never writes, deletes or rotates.
-- Works on SQLite 3.38+ and PostgreSQL 15+ (uses replace() and CTEs only).

-- 1. Generic application bindings whose credential is missing or belongs to
--    another workspace. The server revalidates these paths, but legacy rows may
--    still exist from before the invariant was enforced.
WITH bindings AS (
    SELECT a.id            AS application_id,
           a.workspace_id  AS application_workspace,
           a.name          AS application_name,
           b.alias         AS slot,
           b.credential_ref,
           replace(b.credential_ref, 'cred_', '') AS credential_id
    FROM application_credential_bindings b
    JOIN applications a ON a.id = b.application_id
)
SELECT b.application_id,
       b.application_name,
       b.application_workspace,
       b.slot,
       b.credential_ref,
       c.id           AS credential_id,
       c.workspace_id AS credential_workspace
FROM bindings b
LEFT JOIN credentials c ON c.id = b.credential_id
WHERE c.id IS NULL
   OR c.workspace_id <> b.application_workspace
ORDER BY b.application_workspace, b.application_name, b.slot;

-- 2. Legacy SSH / Redis / MySQL primary references that no longer resolve in
--    the same workspace. Nested route/TLS references are JSON and are checked
--    by the runtime instead.
SELECT 'ssh' AS kind, t.workspace_id, t.id, t.name, t.credential_ref
FROM ssh_targets t
LEFT JOIN credentials c
       ON c.id = replace(t.credential_ref, 'cred_', '')
      AND c.workspace_id = t.workspace_id
WHERE t.credential_ref LIKE 'cred_%' AND c.id IS NULL
UNION ALL
SELECT 'redis', t.workspace_id, t.id, t.name, t.credential_ref
FROM redis_targets t
LEFT JOIN credentials c
       ON c.id = replace(t.credential_ref, 'cred_', '')
      AND c.workspace_id = t.workspace_id
WHERE t.credential_ref LIKE 'cred_%' AND c.id IS NULL
UNION ALL
SELECT 'mysql', t.workspace_id, t.id, t.name, t.credential_ref
FROM mysql_targets t
LEFT JOIN credentials c
       ON c.id = replace(t.credential_ref, 'cred_', '')
      AND c.workspace_id = t.workspace_id
WHERE t.credential_ref LIKE 'cred_%' AND c.id IS NULL
ORDER BY workspace_id, name;

-- 3. Deploy credentials and proxy rules whose local credential is missing.
SELECT 'acr' AS kind, workspace_id, id, name, credential_ref
FROM acr_credentials a
WHERE a.credential_ref LIKE 'cred_%'
  AND NOT EXISTS (
      SELECT 1 FROM credentials c
      WHERE c.id = replace(a.credential_ref, 'cred_', '')
        AND c.workspace_id = a.workspace_id
  )
UNION ALL
SELECT 'proxy', workspace_id, id, slug, credential_ref
FROM proxy_rules p
WHERE p.credential_ref LIKE 'cred_%'
  AND NOT EXISTS (
      SELECT 1 FROM credentials c
      WHERE c.id = replace(p.credential_ref, 'cred_', '')
        AND c.workspace_id = p.workspace_id
  )
ORDER BY workspace_id, name;

-- 4. Credentials created by an inactive/removed account. This is informational:
--    ownership stays with the workspace, and the owner can rotate or delete.
SELECT c.workspace_id, c.id, c.name, c.created_by, c.enabled
FROM credentials c
JOIN workspace_members m
  ON m.workspace_id = c.workspace_id
 AND ('user:' || m.user_id) = c.created_by
WHERE m.active = 0
ORDER BY c.workspace_id, c.name;
