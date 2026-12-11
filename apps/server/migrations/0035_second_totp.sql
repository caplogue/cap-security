-- v0.40: an authenticator app (TOTP, RFC 6238) as another second step of a master-password
-- sign-in, next to security keys, and 10 one-time backup codes for when both are out of reach.
-- Nothing here takes part in encryption: the TOTP secret only proves "this person has the app".
-- totp_enc      the TOTP secret, AES-GCM sealed with a key derived from PEPPER (src/second.ts)
-- totp_pending  the secret being set up (sealed), until the first code from the app confirms it
-- totp_step     the last 30-second step accepted (a code is never accepted twice)
-- backup_codes  JSON list of SHA-256 of the unused backup codes (a used code is removed)
-- New columns only: account is referenced by other tables and is never rebuilt.
ALTER TABLE account ADD COLUMN totp_enc TEXT;
ALTER TABLE account ADD COLUMN totp_at INTEGER;
ALTER TABLE account ADD COLUMN totp_step INTEGER;
ALTER TABLE account ADD COLUMN totp_pending TEXT;
ALTER TABLE account ADD COLUMN totp_pending_at INTEGER;
ALTER TABLE account ADD COLUMN backup_codes TEXT;
