ALTER TABLE ssh_targets ADD COLUMN authentication TEXT NOT NULL DEFAULT 'password'
    CHECK (authentication IN ('password', 'private_key'));
