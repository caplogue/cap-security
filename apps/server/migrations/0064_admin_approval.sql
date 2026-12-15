-- #1639 (ASVS V2.3.5, SEC-003-isms/06-access.md 2.4): with ADMIN_TWO_PERSON=1 the high-value admin calls
-- (account delete, review-plan, PRO site add and accept, backup run) wait here until an ADMIN_TOKENS key with
-- another name approves. The request is good for 24 hours and runs once.
CREATE TABLE admin_approval (
  id            TEXT PRIMARY KEY,           -- random, given back to the caller with the 403
  op            TEXT NOT NULL,              -- account_delete | review_plan | pro_site_add | pro_site_accept | backup_run
  target        TEXT NOT NULL,              -- what it acts on (account id, "email days", domain, "" for the backup)
  requested_by  TEXT NOT NULL,              -- the ADMIN_TOKENS name of the caller ("(ADMIN_TOKEN)" for the all-scope token)
  created_at    INTEGER NOT NULL,
  expires_at    INTEGER NOT NULL,
  approved_by   TEXT,
  approved_at   INTEGER,
  status        TEXT NOT NULL DEFAULT 'pending'  -- pending | approved | used
);
CREATE INDEX admin_approval_status ON admin_approval (status, expires_at);
