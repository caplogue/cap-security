-- CAP SECURITY v0.28: open sign-up proves the email address (src/emailcheck.ts).
-- With EMAIL_VERIFY=1 a new account gets a one-time link by mail; until the button
-- on that page is pressed it cannot share, use aliases, emergency access, family or
-- billing, and it is removed after 7 days (so nobody holds someone else's address).
-- Accounts that already exist, and those made with an invite or company sign-in,
-- count as proven. Times are milliseconds since the Unix epoch.

ALTER TABLE account ADD COLUMN email_verified_at INTEGER;   -- NULL = not proven (yet)
ALTER TABLE account ADD COLUMN email_token_hash TEXT;      -- hex SHA-256 of the pending link's token
ALTER TABLE account ADD COLUMN email_sent_at INTEGER;      -- when that link was mailed

UPDATE account SET email_verified_at = created_at;

CREATE INDEX account_email_token ON account(email_token_hash) WHERE email_token_hash IS NOT NULL;
CREATE INDEX account_unverified ON account(created_at) WHERE email_verified_at IS NULL;
