-- #2704: Web Push subscriptions of the phones that turned on "notify me when a computer asks" (docs/PHONE_APPROVAL.md).
-- The endpoint and keys are the browser's push subscription (no vault secret). One row per browser (the same
-- endpoint saved again replaces its row); turning it off removes it; the account's deletion removes all.
CREATE TABLE push_sub (
  id          TEXT PRIMARY KEY,        -- random, 128 bit
  account_id  TEXT NOT NULL REFERENCES account(id) ON DELETE CASCADE,
  token_hash  TEXT NOT NULL,           -- the session that turned it on
  endpoint    TEXT NOT NULL UNIQUE,    -- https on a known push service (webpush.ts endpointOk)
  p256dh      TEXT NOT NULL,           -- the browser's P-256 key (base64url, 65 bytes)
  auth        TEXT NOT NULL,           -- the browser's auth secret (base64url, 16 bytes)
  created_at  INTEGER NOT NULL,
  last_ok_at  INTEGER
);
CREATE INDEX push_sub_account ON push_sub (account_id);
