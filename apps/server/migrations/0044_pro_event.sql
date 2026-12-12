-- Audit T-48 (#1426): the owner's status page of a CAP SECURITY PRO site (src/cloud/pro.ts proStatusPage).
-- view_token: the random token in the owner's link (/pro/status?d=&t=). pro_event: each change of state.
ALTER TABLE pro_site ADD COLUMN view_token TEXT;
UPDATE pro_site SET view_token = lower(hex(randomblob(16))) WHERE view_token IS NULL;
CREATE TABLE IF NOT EXISTS pro_event (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  domain TEXT NOT NULL,
  at INTEGER NOT NULL,
  state TEXT NOT NULL,
  text TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS pro_event_domain_at ON pro_event (domain, at);
