-- A local account is identified by a handle, not by an email address.
-- Existing values are preserved verbatim: operators keep signing in with the
-- string they already know. New accounts validate the handle format instead.
ALTER TABLE local_users RENAME COLUMN email TO username;
