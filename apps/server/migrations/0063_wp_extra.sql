-- #1853 CAP SECURITY PRO for WordPress: the paid features beside the watch (staff plan SEC-003-wp-plugin-plan.md §2 paid 3-5, §4-5).
-- 1. The audit log kept outside the site, as a hash chain per site: hash = SHA-256(prev | seq | at | kind | user | ip | ua | country | detail).
--    A row cannot be changed, removed or reordered without verify naming the first row that no longer fits. Kept 1 year:
--    older rows are deleted from the start and the hash of the last deleted row is kept in wp_audit_anchor.
CREATE TABLE wp_audit (
  site_id  TEXT NOT NULL,
  seq      INTEGER NOT NULL,
  at       INTEGER NOT NULL,            -- when the server received it (the chain's time)
  wp_at    INTEGER,                     -- when the site says it happened
  kind     TEXT NOT NULL,
  user     TEXT,
  ip       TEXT,
  ua       TEXT,
  country  TEXT,
  detail   TEXT,
  prev     TEXT NOT NULL,
  hash     TEXT NOT NULL,
  PRIMARY KEY (site_id, seq)
);
CREATE INDEX wp_audit_at ON wp_audit (at);
CREATE TABLE wp_audit_anchor (
  site_id TEXT PRIMARY KEY,
  seq     INTEGER NOT NULL,
  hash    TEXT NOT NULL
);
-- 2. The country each user last signed in from (our own country table, looked up on the server): a change is told to the owner.
CREATE TABLE wp_geo_last (
  site_id TEXT NOT NULL,
  user    TEXT NOT NULL,
  country TEXT NOT NULL,
  at      INTEGER NOT NULL,
  PRIMARY KEY (site_id, user)
);
-- 3. CSP violation reports per site, counted by (directive, what was blocked, page). The report address carries
--    a per-site key (public by design: it is in the site's response headers), not the site token.
CREATE TABLE wp_csp_key (
  site_id TEXT PRIMARY KEY,
  key     TEXT NOT NULL UNIQUE
);
CREATE TABLE wp_csp (
  site_id   TEXT NOT NULL,
  directive TEXT NOT NULL,
  blocked   TEXT NOT NULL,
  doc       TEXT NOT NULL,
  n         INTEGER NOT NULL,
  first_at  INTEGER NOT NULL,
  last_at   INTEGER NOT NULL,
  PRIMARY KEY (site_id, directive, blocked, doc)
);
