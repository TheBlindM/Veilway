-- PostgreSQL initial schema, equivalent to SQLite migrations 0001–0011.
-- TEXT UUID/JSON/RFC3339 and BIGINT values are the shared repository wire types.
-- Independent migration history: never apply SQLite migrations to this database.

-- Veilway control plane, production schema (PostgreSQL).
-- All resource tables carry workspace_id for tenant isolation.
-- No secret material is ever stored: sessions and client keys hold SHA-256
-- hashes only; connectors hold opaque references.

CREATE TABLE workspaces (
    id           TEXT PRIMARY KEY,
    slug         TEXT NOT NULL UNIQUE,
    display_name TEXT NOT NULL,
    created_at   TEXT NOT NULL
);

CREATE TABLE agents (
    id           TEXT PRIMARY KEY,
    workspace_id TEXT NOT NULL REFERENCES workspaces(id),
    name         TEXT NOT NULL,
    created_at   TEXT NOT NULL,
    UNIQUE (workspace_id, name)
);

CREATE INDEX idx_agents_workspace ON agents(workspace_id);

CREATE TABLE client_keys (
    id           TEXT PRIMARY KEY,
    workspace_id TEXT NOT NULL REFERENCES workspaces(id),
    agent_id     TEXT REFERENCES agents(id),
    label        TEXT NOT NULL,
    key_hash     TEXT NOT NULL UNIQUE,
    created_at   TEXT NOT NULL,
    revoked_at   TEXT,
    last_used_at TEXT
);

CREATE TABLE agent_sessions (
    id          TEXT PRIMARY KEY,
    agent_id    TEXT NOT NULL REFERENCES agents(id),
    workspace_id TEXT NOT NULL REFERENCES workspaces(id),
    run_id      TEXT,
    token_hash  TEXT NOT NULL UNIQUE,
    status      TEXT NOT NULL DEFAULT 'active',
    expires_at  TEXT NOT NULL,
    created_at  TEXT NOT NULL,
    revoked_at  TEXT
);

CREATE INDEX idx_sessions_workspace ON agent_sessions(workspace_id);
CREATE INDEX idx_sessions_expiry ON agent_sessions(expires_at);

CREATE TABLE capabilities (
    id                   TEXT PRIMARY KEY,
    workspace_id         TEXT NOT NULL REFERENCES workspaces(id),
    agent_id             TEXT REFERENCES agents(id),
    tool_patterns        TEXT NOT NULL,          -- JSON array of patterns
    resource_constraints TEXT NOT NULL DEFAULT '{}', -- JSON object
    rate_limit_per_minute BIGINT,
    approval_required    TEXT NOT NULL DEFAULT '[]',   -- JSON array
    expires_at           TEXT NOT NULL,
    created_at           TEXT NOT NULL
);

CREATE INDEX idx_capabilities_workspace ON capabilities(workspace_id);

CREATE TABLE tool_contracts (
    id                TEXT PRIMARY KEY,
    name              TEXT NOT NULL,
    pack              TEXT NOT NULL,
    contract_version  BIGINT NOT NULL,
    title             TEXT NOT NULL,
    description       TEXT NOT NULL,
    input_schema      TEXT NOT NULL,             -- JSON
    output_schema     TEXT NOT NULL,             -- JSON
    risk              TEXT NOT NULL,
    side_effect       TEXT NOT NULL,
    idempotency       TEXT NOT NULL,
    timeout_ms        BIGINT NOT NULL,
    max_output_bytes  BIGINT NOT NULL,
    resource_binding  TEXT,
    connector_ref     TEXT NOT NULL,
    output_profile    TEXT,
    status            TEXT NOT NULL DEFAULT 'draft',
    published_at      TEXT NOT NULL,
    UNIQUE (name, contract_version)
);

CREATE TABLE audit_events (
    id                    TEXT PRIMARY KEY,
    workspace_id          TEXT NOT NULL,
    agent_id              TEXT NOT NULL,
    session_id            TEXT NOT NULL,
    run_id                TEXT,
    mcp_request_id        TEXT,
    tool_name             TEXT NOT NULL,
    contract_version      BIGINT,
    capability_id         TEXT,
    normalized_input_hash TEXT NOT NULL,
    decision_allow        BIGINT NOT NULL CHECK (decision_allow IN (0, 1)),
    status                TEXT NOT NULL,
    error_code            TEXT,
    latency_ms            BIGINT NOT NULL,
    bytes_in              BIGINT NOT NULL,
    bytes_out             BIGINT NOT NULL,
    connector_ref         TEXT,
    occurred_at           TEXT NOT NULL
);

CREATE INDEX idx_audit_workspace_time ON audit_events(workspace_id, occurred_at);
CREATE INDEX idx_audit_session ON audit_events(session_id);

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
    timeout_ms          BIGINT NOT NULL,
    max_response_bytes  BIGINT NOT NULL,
    created_at          TEXT NOT NULL,
    UNIQUE (workspace_id, slug)
);

CREATE INDEX idx_proxy_rules_workspace ON proxy_rules(workspace_id);

-- Deployment support (deploy.image.pull): SSH targets and registry
-- credentials. No secret material — both tables hold opaque credential
-- references resolved by the Credential Broker.

CREATE TABLE ssh_targets (
    id                   TEXT PRIMARY KEY,
    workspace_id         TEXT NOT NULL REFERENCES workspaces(id),
    name                 TEXT NOT NULL,
    host                 TEXT NOT NULL,
    port                 BIGINT NOT NULL DEFAULT 22,
    "user"                 TEXT NOT NULL,
    credential_ref       TEXT NOT NULL,
    image_repo_allowlist TEXT NOT NULL DEFAULT '[]',  -- JSON array
    created_at           TEXT NOT NULL,
    UNIQUE (workspace_id, name)
);

CREATE INDEX idx_ssh_targets_workspace ON ssh_targets(workspace_id);

CREATE TABLE acr_credentials (
    id             TEXT PRIMARY KEY,
    workspace_id   TEXT NOT NULL REFERENCES workspaces(id),
    name           TEXT NOT NULL,
    registry       TEXT NOT NULL,
    credential_ref TEXT NOT NULL,  -- secret format: username:password
    created_at     TEXT NOT NULL,
    UNIQUE (workspace_id, name)
);

-- Durable application-plugin control-plane state.
-- Manifests and bindings contain no credential bytes; bindings store only
-- opaque CredentialReference identifiers selected by an administrator.

CREATE TABLE plugin_installations (
    plugin_id     TEXT PRIMARY KEY,
    manifest_json TEXT NOT NULL,
    lifecycle    TEXT NOT NULL,
    installed_at TEXT NOT NULL,
    updated_at   TEXT NOT NULL
);

CREATE TABLE workspace_plugin_bindings (
    plugin_id       TEXT NOT NULL REFERENCES plugin_installations(plugin_id) ON DELETE CASCADE,
    workspace_id    TEXT NOT NULL REFERENCES workspaces(id) ON DELETE CASCADE,
    packs           TEXT NOT NULL, -- JSON array of selected capability-pack ids
    credential_refs TEXT NOT NULL, -- JSON object of opaque references, never secrets
    created_at      TEXT NOT NULL,
    updated_at      TEXT NOT NULL,
    PRIMARY KEY (plugin_id, workspace_id)
);

CREATE INDEX idx_plugin_bindings_workspace
    ON workspace_plugin_bindings(workspace_id);

-- Package-admission evidence is deliberately separate from the public
-- manifest. Existing manifest-only records become unverified and are
-- prevented from restarting until an administrator installs a signed package.

ALTER TABLE plugin_installations
ADD COLUMN security_json TEXT NOT NULL DEFAULT '{"status":"unverified"}';

-- Preserve the exact plugin/core implementation behind contracts and calls.
-- JSON keeps the domain structure extensible while remaining secret-free.

ALTER TABLE tool_contracts ADD COLUMN implementation_json TEXT;
ALTER TABLE audit_events ADD COLUMN implementation_json TEXT;

-- Keep verified plugin revisions so an upgrade can be switched back without
-- re-downloading an untrusted or mutable tag. The active installation remains
-- the fast lookup used by the runtime; this table is the rollback history.
CREATE TABLE plugin_revisions (
    plugin_id      TEXT NOT NULL REFERENCES plugin_installations(plugin_id) ON DELETE CASCADE,
    artifact_digest TEXT NOT NULL,
    version        TEXT NOT NULL,
    manifest_json  TEXT NOT NULL,
    security_json  TEXT NOT NULL,
    state          TEXT NOT NULL CHECK (state IN ('active', 'previous')),
    activated_at   TEXT NOT NULL,
    PRIMARY KEY (plugin_id, artifact_digest)
);

CREATE INDEX idx_plugin_revisions_previous
    ON plugin_revisions(plugin_id, state, activated_at DESC);

-- Preserve rollback for verified installations created before this migration.
-- Manifest-only/unverified rows intentionally have no revision until package
-- admission supplies complete cryptographic provenance.
INSERT INTO plugin_revisions
    (plugin_id, artifact_digest, version, manifest_json, security_json, state, activated_at)
SELECT
    plugin_id,
    security_json::jsonb #>> '{provenance,artifact_digest}',
    manifest_json::jsonb ->> 'version',
    manifest_json,
    security_json,
    'active',
    updated_at
FROM plugin_installations
WHERE security_json::jsonb ->> 'status' = 'verified'
  AND security_json::jsonb #>> '{provenance,artifact_digest}' IS NOT NULL;

-- Existing targets must be provisioned with a trusted host-key fingerprint
-- before the SSH runtime will connect. Empty pins never imply trust-on-use.
ALTER TABLE ssh_targets ADD COLUMN host_key_sha256 TEXT NOT NULL DEFAULT '';
ALTER TABLE ssh_targets ADD COLUMN connection_route TEXT NOT NULL DEFAULT '{"proxy":null,"jump_hosts":[]}';

ALTER TABLE workspace_plugin_bindings ADD COLUMN connections TEXT NOT NULL DEFAULT '{}';

ALTER TABLE ssh_targets ADD COLUMN authentication TEXT NOT NULL DEFAULT 'password'
    CHECK (authentication IN ('password', 'private_key', 'certificate'));
