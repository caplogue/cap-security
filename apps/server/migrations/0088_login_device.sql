-- #5584: a phone the owner registered signs in with the master password and its fingerprint, without the
-- security key. The app keeps a signing key in the phone's secure hardware (Android Keystore: usable only
-- after the fingerprint or the phone's PIN) and the server keeps the public half here. A master-password
-- sign-in whose second step is pending may be finished by a signature over that sign-in's one-time challenge
-- (src/logindevice.ts). A row is written only by a sign-in that passed a real second step (key, code, World ID)
-- and is removed by its owner (Security screen), by the recovery reset and with the account.
CREATE TABLE login_device (
  id           TEXT PRIMARY KEY,                   -- base64url, random
  account_id   TEXT NOT NULL,
  public_key   TEXT NOT NULL,                      -- base64url SPKI, ECDSA P-256
  name         TEXT NOT NULL,                      -- what the device called itself ("Pixel 10")
  created_at   INTEGER NOT NULL,                   -- ms
  last_used_at INTEGER
);
CREATE INDEX login_device_account ON login_device(account_id);
