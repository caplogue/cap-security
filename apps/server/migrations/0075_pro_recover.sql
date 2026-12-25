-- #3533 柱C C-o1: the automatic restore of our own sites (src/cloud/prorecover.ts).
-- recover: off|dry|on (NULL = the default: dry for our own sites, off for the rest — OWN_RECOVER_DOMAINS).
-- recover_worker: the Worker script to put back. streak/since/ok_at: two tampered checks in a row, and the last ok check.
ALTER TABLE pro_site ADD COLUMN recover TEXT;
ALTER TABLE pro_site ADD COLUMN recover_worker TEXT;
ALTER TABLE pro_site ADD COLUMN recover_streak INTEGER NOT NULL DEFAULT 0;
ALTER TABLE pro_site ADD COLUMN recover_since INTEGER;
ALTER TABLE pro_site ADD COLUMN recover_ok_at INTEGER;
