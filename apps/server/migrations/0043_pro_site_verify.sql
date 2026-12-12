-- Audit T-48 (#1425): CAP SECURITY PRO sites need the owner's proof before they are watched (src/cloud/pro.ts).
-- pro_site was made by the code (ensureProTable); make it here too so a new database has it before the ALTERs.
CREATE TABLE IF NOT EXISTS pro_site (
  domain TEXT PRIMARY KEY,
  last_seen_at INTEGER,
  last_hash TEXT,
  state TEXT NOT NULL DEFAULT 'new',
  last_error TEXT,
  created_at INTEGER NOT NULL
);
ALTER TABLE pro_site ADD COLUMN owner_email TEXT;
ALTER TABLE pro_site ADD COLUMN verify_token TEXT;
ALTER TABLE pro_site ADD COLUMN verified_at INTEGER;
-- The sites registered before this were added by the operator for our own sites: keep watching them.
UPDATE pro_site SET verified_at = created_at WHERE verified_at IS NULL;
