-- #3646: the Android app's notifications (its WebView has no Web Push). The app gives its FCM registration token and,
-- like a browser, a P-256 public key and an auth secret of its own: the server encrypts the same payload as Web Push
-- (RFC 8291) to them and hands FCM only the ciphertext. No vault secret. One row per app install (the same token
-- saved again replaces its row); turning it off removes it; the account's deletion removes all.
CREATE TABLE push_app (
  id          TEXT PRIMARY KEY,        -- random, 128 bit
  account_id  TEXT NOT NULL REFERENCES account(id) ON DELETE CASCADE,
  token_hash  TEXT NOT NULL,           -- the session that turned it on
  fcm_token   TEXT NOT NULL UNIQUE,    -- the app's FCM registration token
  p256dh      TEXT NOT NULL,           -- the app's P-256 key, from the Android Keystore (base64url, 65 bytes)
  auth        TEXT NOT NULL,           -- the app's auth secret (base64url, 16 bytes)
  created_at  INTEGER NOT NULL,
  last_ok_at  INTEGER
);
CREATE INDEX push_app_account ON push_app (account_id);
