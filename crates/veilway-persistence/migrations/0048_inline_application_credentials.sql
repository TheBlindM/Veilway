-- Application-owned inline credentials.
--
-- Inline credentials store encrypted secret material for one specific
-- application (`bound_application_id IS NOT NULL`). They stay out of the
-- workspace-wide reusable credential directory until promoted (`bound_application_id = NULL`),
-- and are cleaned up atomically when unbound or when the application is deleted.

ALTER TABLE credentials
    ADD COLUMN bound_application_id TEXT REFERENCES applications(id) ON DELETE CASCADE;

CREATE INDEX IF NOT EXISTS idx_credentials_bound_application
    ON credentials(workspace_id, bound_application_id)
    WHERE bound_application_id IS NOT NULL;
