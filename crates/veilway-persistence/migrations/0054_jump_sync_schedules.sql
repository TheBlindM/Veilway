-- Only a credential reference and verified scope are durable. Never store a
-- password, API secret, session cookie, OTP or bearer token in a schedule.
CREATE TABLE jump_sync_schedules (
    application_id TEXT PRIMARY KEY REFERENCES applications(id) ON DELETE CASCADE,
    id TEXT NOT NULL UNIQUE,
    config_version BIGINT NOT NULL,
    user_id TEXT NOT NULL REFERENCES local_users(id) ON DELETE CASCADE,
    credential_id TEXT NOT NULL REFERENCES credentials(id) ON DELETE RESTRICT,
    base_url TEXT NOT NULL,
    ca_pem TEXT,
    http_consent BIGINT NOT NULL CHECK (http_consent IN (0, 1)),
    upstream_user TEXT NOT NULL,
    org_id TEXT NOT NULL,
    org_name TEXT NOT NULL,
    interval_minutes BIGINT NOT NULL CHECK (interval_minutes BETWEEN 5 AND 1440),
    last_synced_at BIGINT NOT NULL,
    next_run_at BIGINT NOT NULL,
    last_error TEXT CHECK (last_error IN ('credential','configuration','authentication','permission','upstream')),
    paused BIGINT NOT NULL DEFAULT 0 CHECK (paused IN (0, 1)),
    lease_id TEXT,
    lease_until BIGINT NOT NULL DEFAULT 0,
    CHECK ((http_consent = 0 AND base_url LIKE 'https://%')
        OR (http_consent = 1 AND ca_pem IS NULL AND base_url LIKE 'http://%'))
);
CREATE INDEX jump_sync_due ON jump_sync_schedules(paused, next_run_at);
CREATE INDEX jump_sync_credential ON jump_sync_schedules(credential_id);
