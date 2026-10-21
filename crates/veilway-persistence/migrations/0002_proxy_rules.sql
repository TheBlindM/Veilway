-- Restricted HTTPS proxy rules (P3): server-configured upstreams addressable
-- by agents only via slug. No secret material — credential_ref is an opaque
-- reference resolved by the Credential Broker.

CREATE TABLE proxy_rules (
    id                  TEXT PRIMARY KEY,
    workspace_id        TEXT NOT NULL REFERENCES workspaces(id),
    slug                TEXT NOT NULL,
    upstream_base_url   TEXT NOT NULL,
    allowed_methods     TEXT NOT NULL,              -- JSON array
    allowed_path_prefix TEXT NOT NULL,
    allowed_headers     TEXT NOT NULL DEFAULT '[]', -- JSON array
    credential_ref      TEXT NOT NULL,
    injection_mode      TEXT NOT NULL,              -- bearer | header | query_param
    injection_name      TEXT,
    timeout_ms          INTEGER NOT NULL,
    max_response_bytes  INTEGER NOT NULL,
    created_at          TEXT NOT NULL,
    UNIQUE (workspace_id, slug)
);

CREATE INDEX idx_proxy_rules_workspace ON proxy_rules(workspace_id);
