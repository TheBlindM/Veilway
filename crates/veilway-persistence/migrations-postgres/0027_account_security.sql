-- Per-account login security for local human accounts. TOTP secrets are
-- sealed with the credential master key; recovery codes are stored as
-- one-way hashes. Passkeys store only the public key and signature counter.
CREATE TABLE account_totp (
  user_id TEXT PRIMARY KEY REFERENCES local_users(id),
  secret_ciphertext BYTEA NOT NULL,
  secret_nonce BYTEA NOT NULL,
  enabled BIGINT NOT NULL DEFAULT 0,
  confirmed_at BIGINT,
  last_used_step BIGINT,
  created_at BIGINT NOT NULL
);

CREATE TABLE account_recovery_codes (
  user_id TEXT NOT NULL REFERENCES local_users(id),
  code_hash TEXT NOT NULL,
  created_at BIGINT NOT NULL,
  used_at BIGINT,
  PRIMARY KEY (user_id, code_hash)
);

CREATE TABLE account_passkeys (
  id TEXT PRIMARY KEY,
  user_id TEXT NOT NULL REFERENCES local_users(id),
  credential_id TEXT NOT NULL UNIQUE,
  public_key TEXT NOT NULL,
  sign_count BIGINT NOT NULL,
  transports TEXT NOT NULL DEFAULT '',
  name TEXT NOT NULL,
  created_at BIGINT NOT NULL,
  last_used_at BIGINT
);
CREATE INDEX idx_account_passkeys_user ON account_passkeys(user_id, created_at);

-- A ceremony is single-use. Only the SHA-256 of the challenge is retained, so
-- a database read cannot replay a WebAuthn signature.
CREATE TABLE account_auth_challenges (
  id TEXT PRIMARY KEY,
  kind TEXT NOT NULL CHECK (kind IN ('passkey-register', 'passkey-login')),
  user_id TEXT,
  challenge_hash TEXT NOT NULL,
  created_at BIGINT NOT NULL,
  expires_at BIGINT NOT NULL,
  consumed_at BIGINT
);
CREATE INDEX idx_account_auth_challenges_expiry ON account_auth_challenges(expires_at);
