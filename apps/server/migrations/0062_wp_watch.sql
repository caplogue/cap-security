-- #1851 CAP SECURITY PRO for WordPress: how the reference skeleton (手本) of a WordPress site is decided
-- (staff plan SEC-003-wp-plugin-plan.md §4-3, audit H-14). WordPress never sends a reference: the first screens the
-- server itself fetched after the owner's proof are the reference. A change is let in only by the owner on
-- the vault with a second factor (TOTP or a backup code), or automatically when sites of other accounts with the
-- same versions (WordPress, theme, plugins) agree by majority — and that is recorded and told to the customer.
CREATE TABLE wp_baseline (
  site_id  TEXT NOT NULL,
  page     TEXT NOT NULL,            -- login | myaccount | checkout
  path     TEXT NOT NULL,
  sha256   TEXT NOT NULL,
  source   TEXT NOT NULL CHECK (source IN ('server', 'approved', 'consensus')),
  at       INTEGER NOT NULL,
  PRIMARY KEY (site_id, page)
);
-- The latest skeleton the server saw on each page, and the versions it was seen with (the consensus reads it).
CREATE TABLE wp_seen (
  site_id       TEXT NOT NULL,
  page          TEXT NOT NULL,
  sha256        TEXT NOT NULL,
  versions_hash TEXT,
  at            INTEGER NOT NULL,
  PRIMARY KEY (site_id, page)
);
CREATE INDEX wp_seen_group ON wp_seen (versions_hash, page);
CREATE TABLE wp_watch_event (
  id       INTEGER PRIMARY KEY AUTOINCREMENT,
  site_id  TEXT NOT NULL,
  page     TEXT NOT NULL,
  kind     TEXT NOT NULL CHECK (kind IN ('baseline', 'changed', 'auto_accept', 'approved', 'back')),
  old_sha  TEXT,
  new_sha  TEXT,
  detail   TEXT,
  at       INTEGER NOT NULL
);
CREATE INDEX wp_watch_event_site ON wp_watch_event (site_id, at);
