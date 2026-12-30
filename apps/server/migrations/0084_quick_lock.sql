-- #5169: an app that stays open on its device, and a 4-digit passcode to come back from its lock.
-- session.keep = 1: this session has the long lifetime (POLICY.keepIdleMs / keepAbsoluteMs). Only a session bound
-- to a device key (bound = 1) can get it: a copied token without that key answers nothing.
-- device_pin: the server's half of a device's passcode lock. The device keeps the vault key sealed under a key made
-- from `secret`, which is handed over only for the right passcode; `verifier` is SHA-256 of a value the device makes
-- from the passcode and a random salt of its own, so this row says nothing about the four digits. After
-- POLICY.pinMaxTries wrong tries in a row the row is gone and the master password is the only way in.
ALTER TABLE session ADD COLUMN keep INTEGER NOT NULL DEFAULT 0;
CREATE TABLE device_pin (
  id          TEXT PRIMARY KEY,                    -- random, base64url (43)
  account_id  TEXT NOT NULL REFERENCES account(id) ON DELETE CASCADE,
  verifier    TEXT NOT NULL,                       -- SHA-256 (hex) of the device's verifier
  secret      TEXT NOT NULL,                       -- 32 random bytes, base64url: the server's half
  tries       INTEGER NOT NULL DEFAULT 0,          -- wrong tries in a row
  created_at  INTEGER NOT NULL,
  last_used_at INTEGER
);
CREATE INDEX device_pin_account ON device_pin(account_id);
