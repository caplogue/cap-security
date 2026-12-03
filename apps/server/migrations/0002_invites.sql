-- CAP SECURITY: invite codes for SIGNUP=invite.
-- Codes are 256-bit random values shown once to the admin; only SHA-256 is stored.
-- Times are milliseconds since the Unix epoch.

CREATE TABLE invite (
  id          TEXT PRIMARY KEY,                    -- random 128-bit base64url, safe to show and list
  code_hash   TEXT NOT NULL UNIQUE,                -- hex SHA-256(code)
  note        TEXT,                                -- optional admin label (who it was for)
  created_at  INTEGER NOT NULL,
  expires_at  INTEGER,                             -- NULL = no expiry
  used_at     INTEGER,                             -- NULL = unused; set once, atomically with account creation
  used_by     TEXT                                 -- account id created with this code
);
CREATE INDEX invite_created ON invite(created_at);
