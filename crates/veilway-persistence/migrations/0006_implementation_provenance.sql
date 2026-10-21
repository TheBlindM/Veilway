-- Preserve the exact plugin/core implementation behind contracts and calls.
-- JSON keeps the domain structure extensible while remaining secret-free.

ALTER TABLE tool_contracts ADD COLUMN implementation_json TEXT;
ALTER TABLE audit_events ADD COLUMN implementation_json TEXT;
