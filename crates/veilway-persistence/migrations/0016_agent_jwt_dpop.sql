-- Stop old gateways before this migration. Never invent a sender binding.
ALTER TABLE client_keys ADD COLUMN dpop_jkt TEXT;
UPDATE client_keys
SET revoked_at = strftime('%Y-%m-%dT%H:%M:%fZ', 'now')
WHERE revoked_at IS NULL AND dpop_jkt IS NULL;

-- SQLite cannot drop NOT NULL in place. No table has an incoming session FK;
-- audit history deliberately keeps the original session identifier as text.
CREATE TABLE agent_sessions_dpop_new (
    id TEXT PRIMARY KEY,
    agent_id TEXT NOT NULL REFERENCES agents(id),
    workspace_id TEXT NOT NULL REFERENCES workspaces(id),
    run_id TEXT,
    token_hash TEXT UNIQUE,
    status TEXT NOT NULL DEFAULT 'active',
    expires_at TEXT NOT NULL,
    created_at TEXT NOT NULL,
    revoked_at TEXT,
    client_key_id TEXT REFERENCES client_keys(id),
    audience TEXT,
    scopes TEXT,
    credential_kind TEXT NOT NULL DEFAULT 'opaque',
    issuer TEXT,
    dpop_jkt TEXT,
    CHECK ((credential_kind = 'opaque' AND token_hash IS NOT NULL AND issuer IS NULL AND dpop_jkt IS NULL)
        OR (credential_kind = 'jwt_dpop' AND token_hash IS NULL AND client_key_id IS NOT NULL
            AND issuer IS NOT NULL AND dpop_jkt IS NOT NULL AND audience IS NOT NULL AND scopes IS NOT NULL))
);
INSERT INTO agent_sessions_dpop_new
    (id, agent_id, workspace_id, run_id, token_hash, status, expires_at, created_at, revoked_at, client_key_id, audience, scopes)
SELECT id, agent_id, workspace_id, run_id, token_hash,
    CASE WHEN status = 'active' THEN 'revoked' ELSE status END,
    expires_at, created_at,
    CASE WHEN status = 'active' THEN COALESCE(revoked_at, strftime('%Y-%m-%dT%H:%M:%fZ', 'now')) ELSE revoked_at END,
    client_key_id, audience, scopes
FROM agent_sessions;
DROP TABLE agent_sessions;
ALTER TABLE agent_sessions_dpop_new RENAME TO agent_sessions;
CREATE INDEX idx_sessions_workspace ON agent_sessions(workspace_id);
CREATE INDEX idx_sessions_expiry ON agent_sessions(expires_at);
CREATE INDEX idx_sessions_client_key ON agent_sessions(client_key_id);

CREATE TABLE agent_auth_guard (
    id BIGINT PRIMARY KEY CHECK (id = 1),
    observed_epoch BIGINT NOT NULL CHECK (observed_epoch >= 0)
);
INSERT INTO agent_auth_guard (id, observed_epoch) VALUES (1, 0);
CREATE VIEW agent_auth_clock AS SELECT CAST(strftime('%s', 'now') AS BIGINT) AS epoch_seconds;
CREATE TABLE agent_dpop_proofs (
    jkt TEXT NOT NULL,
    jti_hash TEXT NOT NULL CHECK (length(jti_hash) = 64),
    workspace_id TEXT NOT NULL,
    accepted_at BIGINT NOT NULL,
    retain_until BIGINT NOT NULL CHECK (retain_until > accepted_at),
    PRIMARY KEY (jkt, jti_hash)
);
CREATE INDEX idx_dpop_proof_expiry ON agent_dpop_proofs(retain_until);
CREATE INDEX idx_dpop_proof_workspace ON agent_dpop_proofs(workspace_id);
CREATE TABLE agent_dpop_nonces (
    nonce_hash TEXT PRIMARY KEY CHECK (length(nonce_hash) = 64),
    jkt TEXT NOT NULL,
    workspace_id TEXT NOT NULL,
    context TEXT NOT NULL CHECK (context IN ('bootstrap', 'resource')),
    created_at BIGINT NOT NULL,
    expires_at BIGINT NOT NULL CHECK (expires_at > created_at)
);
CREATE INDEX idx_dpop_nonce_expiry ON agent_dpop_nonces(expires_at);
CREATE INDEX idx_dpop_nonce_workspace ON agent_dpop_nonces(workspace_id);
CREATE INDEX idx_dpop_nonce_jkt ON agent_dpop_nonces(jkt);
