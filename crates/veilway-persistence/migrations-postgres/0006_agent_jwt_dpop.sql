-- Stop old gateways before this migration. Never invent a sender binding.
ALTER TABLE client_keys ADD COLUMN dpop_jkt TEXT;
UPDATE client_keys
SET revoked_at = to_char(CURRENT_TIMESTAMP AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS.US"Z"')
WHERE revoked_at IS NULL AND dpop_jkt IS NULL;
ALTER TABLE agent_sessions ALTER COLUMN token_hash DROP NOT NULL;
ALTER TABLE agent_sessions ADD COLUMN credential_kind TEXT NOT NULL DEFAULT 'opaque';
ALTER TABLE agent_sessions ADD COLUMN issuer TEXT;
ALTER TABLE agent_sessions ADD COLUMN dpop_jkt TEXT;
ALTER TABLE agent_sessions ADD CONSTRAINT agent_session_credential_kind CHECK (
    (credential_kind = 'opaque' AND token_hash IS NOT NULL AND issuer IS NULL AND dpop_jkt IS NULL)
    OR (credential_kind = 'jwt_dpop' AND token_hash IS NULL AND client_key_id IS NOT NULL
        AND issuer IS NOT NULL AND dpop_jkt IS NOT NULL AND audience IS NOT NULL AND scopes IS NOT NULL)
);
UPDATE agent_sessions
SET status = 'revoked', revoked_at = COALESCE(revoked_at, to_char(CURRENT_TIMESTAMP AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS.US"Z"'))
WHERE status = 'active';
CREATE TABLE agent_auth_guard (
    id BIGINT PRIMARY KEY CHECK (id = 1),
    observed_epoch BIGINT NOT NULL CHECK (observed_epoch >= 0)
);
INSERT INTO agent_auth_guard (id, observed_epoch) VALUES (1, 0);
CREATE VIEW agent_auth_clock AS SELECT CAST(FLOOR(EXTRACT(EPOCH FROM clock_timestamp())) AS BIGINT) AS epoch_seconds;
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
