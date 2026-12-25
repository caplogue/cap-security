-- #3506 (#3261): the security key's PIN may be left out on a device that was opened with the PIN once.
-- key_pin_optional = 0 (the default) keeps every passkey sign-in with user verification (the PIN), as before.
-- With 1, a device opened with a security key and its PIN keeps the vault key wrapped twice: under a key of its
-- own that the page cannot read out (IndexedDB, non-extractable) and under `secret` below, which the server hands
-- over only after a verified touch of one of the account's security keys (no PIN). Either half alone opens nothing.
-- Turning the setting back to 0, removing the device, a recovery reset or the account's removal drops the rows.
ALTER TABLE account ADD COLUMN key_pin_optional INTEGER NOT NULL DEFAULT 0;
CREATE TABLE key_pin_wrap (
  id          TEXT PRIMARY KEY,                    -- random, base64url (43): names the device's wrap
  account_id  TEXT NOT NULL REFERENCES account(id) ON DELETE CASCADE,
  secret      TEXT NOT NULL,                       -- 32 random bytes, base64url: the server's half
  label       TEXT NOT NULL DEFAULT '',            -- the device's browser (user agent, cut short) for the list
  created_at  INTEGER NOT NULL,
  last_used_at INTEGER
);
CREATE INDEX key_pin_wrap_account ON key_pin_wrap(account_id);
