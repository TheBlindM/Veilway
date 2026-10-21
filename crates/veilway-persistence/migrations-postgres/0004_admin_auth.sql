-- Management authentication is isolated from agent sessions and client keys.
-- One durable row serializes admission before reads on SQLite and PostgreSQL.
CREATE TABLE admin_auth_guard (id BIGINT PRIMARY KEY CHECK (id = 1));
INSERT INTO admin_auth_guard (id) VALUES (1);

CREATE TABLE admin_logins (
    state_hash TEXT PRIMARY KEY,
    browser_binding_hash TEXT NOT NULL UNIQUE,
    redirect_path TEXT NOT NULL,
    created_at BIGINT NOT NULL,
    expires_at BIGINT NOT NULL,
    CHECK (length(state_hash) = 64 AND length(browser_binding_hash) = 64),
    CHECK (expires_at > created_at AND expires_at - created_at <= 300)
);
CREATE INDEX idx_admin_logins_expiry ON admin_logins(expires_at);

CREATE TABLE admin_sessions (
    id TEXT PRIMARY KEY,
    token_hash TEXT NOT NULL UNIQUE CHECK (length(token_hash) = 64),
    issuer TEXT NOT NULL,
    subject TEXT NOT NULL,
    display_name TEXT,
    created_at BIGINT NOT NULL,
    expires_at BIGINT NOT NULL,
    revoked_at BIGINT,
    CHECK (expires_at > created_at AND expires_at - created_at <= 28800)
);
CREATE INDEX idx_admin_sessions_subject ON admin_sessions(issuer, subject);
CREATE INDEX idx_admin_sessions_expiry ON admin_sessions(expires_at);

-- Audit has no credential, authorization code, request body, or query column.
CREATE TABLE admin_auth_events (
    id TEXT PRIMARY KEY,
    issuer TEXT,
    subject TEXT,
    session_id TEXT,
    action TEXT NOT NULL,
    outcome TEXT NOT NULL CHECK (outcome IN ('success', 'denied', 'failure')),
    method TEXT,
    route TEXT,
    request_id TEXT NOT NULL,
    occurred_at BIGINT NOT NULL
);
CREATE INDEX idx_admin_auth_events_time ON admin_auth_events(occurred_at, id);
CREATE INDEX idx_admin_auth_events_subject ON admin_auth_events(issuer, subject, occurred_at, id);
