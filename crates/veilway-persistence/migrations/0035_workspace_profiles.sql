-- A workspace profile is the human-facing name and purpose. Keeping the
-- description beside the workspace (rather than inside the workspace row)
-- avoids widening every existing query that only needs identity and slug.
CREATE TABLE workspace_profiles (
  workspace_id TEXT PRIMARY KEY REFERENCES workspaces(id),
  description TEXT NOT NULL DEFAULT '',
  updated_at BIGINT NOT NULL
);
