-- Generic Resource Sync Sources & Flat Application Sync Bindings (ADR-0033 Decision 2 & 3).
-- Never stores web passwords, session cookies, bearer tokens, or one-time OTP codes.
-- `owner_user_id` is nullable without a hard FK to `local_users` so both `local`
-- and `oidc` administrator identities are supported seamlessly.

CREATE TABLE resource_sync_sources (
    id                        TEXT PRIMARY KEY,
    workspace_id              TEXT NOT NULL REFERENCES workspaces(id) ON DELETE CASCADE,
    owner_user_id             TEXT,
    created_by                TEXT NOT NULL,
    name                      TEXT NOT NULL,
    provider_kind             TEXT NOT NULL,
    api_base_url              TEXT NOT NULL,
    allow_insecure_http       INTEGER NOT NULL DEFAULT 0 CHECK (allow_insecure_http IN (0, 1)),
    tls_ca_pem                TEXT,
    gateway_host              TEXT NOT NULL,
    gateway_port              INTEGER NOT NULL CHECK (gateway_port BETWEEN 1 AND 65535),
    gateway_host_key_sha256   TEXT NOT NULL,
    ssh_credential_id         TEXT NOT NULL REFERENCES credentials(id),
    totp_credential_id        TEXT REFERENCES credentials(id),
    access_key_credential_id  TEXT REFERENCES credentials(id),
    organization_id           TEXT,
    organization_name         TEXT,
    root_group_name           TEXT,
    default_enabled           INTEGER NOT NULL DEFAULT 0 CHECK (default_enabled IN (0, 1)),
    schedule_enabled          INTEGER NOT NULL DEFAULT 0 CHECK (schedule_enabled IN (0, 1)),
    schedule_interval_minutes INTEGER CHECK (
        schedule_interval_minutes IS NULL OR (schedule_interval_minutes BETWEEN 5 AND 1440)
    ),
    last_synced_at            INTEGER,
    next_run_at               INTEGER,
    lease_token               TEXT,
    lease_expires_at          INTEGER,
    last_error_code           TEXT,
    last_error_message        TEXT,
    created_at                INTEGER NOT NULL,
    updated_at                INTEGER NOT NULL,
    UNIQUE (workspace_id, name)
);

CREATE INDEX idx_resource_sync_sources_workspace
    ON resource_sync_sources(workspace_id);

CREATE INDEX idx_resource_sync_sources_schedule_due
    ON resource_sync_sources(schedule_enabled, next_run_at);

CREATE INDEX idx_resource_sync_sources_ssh_cred
    ON resource_sync_sources(ssh_credential_id);

CREATE INDEX idx_resource_sync_sources_totp_cred
    ON resource_sync_sources(totp_credential_id);

CREATE INDEX idx_resource_sync_sources_ak_cred
    ON resource_sync_sources(access_key_credential_id);

CREATE TABLE application_sync_bindings (
    application_id        TEXT PRIMARY KEY REFERENCES applications(id) ON DELETE CASCADE,
    source_id             TEXT NOT NULL REFERENCES resource_sync_sources(id) ON DELETE CASCADE,
    external_id           TEXT NOT NULL,
    upstream_unavailable  INTEGER NOT NULL DEFAULT 0 CHECK (upstream_unavailable IN (0, 1)),
    group_manual_override INTEGER NOT NULL DEFAULT 0 CHECK (group_manual_override IN (0, 1)),
    extra_paths_json      TEXT NOT NULL DEFAULT '[]',
    created_at            INTEGER NOT NULL,
    updated_at            INTEGER NOT NULL,
    UNIQUE (source_id, external_id)
);

CREATE INDEX idx_application_sync_bindings_source
    ON application_sync_bindings(source_id);
