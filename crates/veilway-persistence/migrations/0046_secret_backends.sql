-- External Vault / OpenBao secret backends for `secret://` resolution and dynamic SSH CA signing.
-- Auth tokens and AppRole secret_ids are sealed with the process Keyring and backend-id AAD.

CREATE TABLE secret_backends (
    id TEXT PRIMARY KEY,
    name TEXT NOT NULL UNIQUE,
    backend_type TEXT NOT NULL CHECK (backend_type IN ('vault', 'openbao')),
    address TEXT NOT NULL,
    namespace TEXT,
    auth_method TEXT NOT NULL CHECK (auth_method IN ('token', 'approle', 'kubernetes')),
    auth_config_json TEXT NOT NULL,
    encrypted_secret TEXT,
    secret_nonce TEXT,
    ca_cert_pem TEXT,
    tls_skip_verify INTEGER NOT NULL DEFAULT 0,
    allowed_paths_json TEXT NOT NULL DEFAULT '[]',
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);
