-- Short-lived SSH Onboarding Batches (ADR-0030).
--
-- `onboarding_batches` holds non-secret candidate topology metadata and commit
-- outcomes scoped to `(user_id, workspace_id, installation_id)`.
-- `onboarding_batch_secrets` holds `VEILWAY_MASTER_KEY` AEAD-encrypted staged
-- credential payloads and is physically wiped immediately upon commit, discard,
-- or TTL expiration.

CREATE TABLE onboarding_batches (
    id              TEXT PRIMARY KEY,
    workspace_id    TEXT NOT NULL REFERENCES workspaces(id) ON DELETE CASCADE,
    user_id         TEXT NOT NULL REFERENCES local_users(id) ON DELETE CASCADE,
    installation_id TEXT NOT NULL,
    device_name     TEXT NOT NULL,
    client_type     TEXT NOT NULL,
    status          TEXT NOT NULL DEFAULT 'pending',
    items_json      TEXT NOT NULL,
    outcomes_json   TEXT NOT NULL DEFAULT '[]',
    created_at      INTEGER NOT NULL,
    expires_at      INTEGER NOT NULL,
    decided_at      INTEGER
);

CREATE INDEX idx_onboarding_batches_user_pending
    ON onboarding_batches(user_id, status, expires_at);

CREATE INDEX idx_onboarding_batches_installation
    ON onboarding_batches(installation_id, created_at DESC);

CREATE TABLE onboarding_batch_secrets (
    batch_id          TEXT NOT NULL REFERENCES onboarding_batches(id) ON DELETE CASCADE,
    cred_tag          TEXT NOT NULL,
    kind              TEXT NOT NULL,
    meta_json         TEXT NOT NULL,
    encrypted_payload TEXT,
    nonce             TEXT,
    PRIMARY KEY (batch_id, cred_tag)
);
