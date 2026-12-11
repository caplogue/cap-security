-- Audit T-06: sign-in from a device the account has not used lately mails the owner.
-- One row per (account, device); fp = SHA-256 of "<ip>\n<user agent>" (neither is kept here in the clear).
-- A device not seen for 90 days counts as new again; older rows are dropped at the next sign-in.
CREATE TABLE device_seen (
  account_id  TEXT NOT NULL REFERENCES account(id) ON DELETE CASCADE,
  fp          TEXT NOT NULL,
  first_at    INTEGER NOT NULL,
  last_at     INTEGER NOT NULL,
  PRIMARY KEY (account_id, fp)
);
