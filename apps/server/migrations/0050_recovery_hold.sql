-- ASVS V6.4.3 (#1472): the recovery-code reset must not get round an enabled second step.
-- An account with an authenticator app or a security key resets with the recovery code AND
-- a code from the app or a backup code. Without one, the first attempt starts a hold: the
-- account's address is mailed a link to cancel, and only after the hold (72 h) does the
-- recovery code work alone, for 7 days. A right second step (or the end of the hold) gives
-- the device a short-lived grant that /api/recovery/stage and /api/recovery/reset ask for
-- (a TOTP code is good once, and one recovery is several requests).
CREATE TABLE recovery_hold (
  account_id    TEXT PRIMARY KEY REFERENCES account(id) ON DELETE CASCADE,
  requested_at  INTEGER,           -- the hold began (NULL: only a grant, no hold)
  ready_at      INTEGER,           -- the recovery code works alone from here
  cancel_hash   TEXT,              -- SHA-256 (hex) of the cancel link's token
  grant_hash    TEXT,              -- SHA-256 (hex) of the grant handed to the device
  grant_expires INTEGER
);
CREATE INDEX recovery_hold_cancel ON recovery_hold (cancel_hash);
