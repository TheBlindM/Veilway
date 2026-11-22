-- Credential status is separate from binding. A disabled credential keeps its
-- bindings and references, but no new authentication may resolve its material.
ALTER TABLE credentials ADD COLUMN enabled BIGINT NOT NULL DEFAULT 1;
