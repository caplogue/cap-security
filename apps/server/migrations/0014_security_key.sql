-- v0.19: a security key as the second step of signing in with the master password.
-- The key only signs; it never takes part in encryption, so a key row cannot
-- open anything. Signing in with a passkey (user verification + PRF) skips the
-- second step: that is already two factors.

CREATE TABLE security_key (
  credential_id TEXT PRIMARY KEY,                  -- base64url
  account_id    TEXT NOT NULL,
  public_key    TEXT NOT NULL,                     -- base64url COSE key
  sign_count    INTEGER NOT NULL DEFAULT 0,
  name          TEXT NOT NULL,
  created_at    INTEGER NOT NULL,
  last_used_at  INTEGER
);
CREATE INDEX security_key_account ON security_key(account_id);

-- A sign-in whose master password was right and that waits for the key (5 minutes).
-- Finished either here (web vault) or by touching the key in a browser for the
-- CLI or the extension, which then collect the session by polling.
CREATE TABLE login_pending (
  id           TEXT PRIMARY KEY,                   -- random, base64url (43)
  account_id   TEXT NOT NULL,
  challenge    TEXT NOT NULL,                      -- base64url
  ip           TEXT,
  ua           TEXT,
  created_at   INTEGER NOT NULL,
  expires_at   INTEGER NOT NULL,
  approved_at  INTEGER,                            -- set when the key was touched in a browser
  fails        INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX login_pending_exp ON login_pending(expires_at);
CREATE INDEX login_pending_account ON login_pending(account_id);
