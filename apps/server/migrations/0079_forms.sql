-- #4442: the forms of the hosted edition follow _shared/form-kit (src/cloud/forms.ts).
-- The kind of a support request (null on requests opened before; the open edition writes it too).
ALTER TABLE support_ticket ADD COLUMN kind TEXT;
-- The questions right after sign-up, all optional (one row per account; skipped = a row with every answer null).
CREATE TABLE signup_profile (
  account_id TEXT PRIMARY KEY REFERENCES account(id) ON DELETE CASCADE,
  company    TEXT,
  goal       TEXT,
  employees  TEXT,
  heard      TEXT,
  skipped    INTEGER NOT NULL DEFAULT 0,
  created_at INTEGER NOT NULL
);
-- Why a paid plan was cancelled (optional; written only when the cancel went through). Not linked to the account,
-- so deleting the account leaves only the reason and the date.
CREATE TABLE cancel_reason (
  id         TEXT PRIMARY KEY,
  reason     TEXT,
  note       TEXT,
  created_at INTEGER NOT NULL
);
CREATE INDEX cancel_reason_created ON cancel_reason (created_at);
