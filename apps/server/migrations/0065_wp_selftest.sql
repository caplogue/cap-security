-- #1928 CAP SECURITY PRO for WordPress: our own test install (自社の試験) as one absolute vote (?597, 2026-12-13).
-- When a site's versions (WordPress, PHP, theme, plugins, locale) changed since its reference and its skeleton
-- changed too, the mail is held and a job is queued: the cloud worker (every :05/:25/:45) builds the old and the new
-- versions in WordPress Playground and sends both screens; after 1 hour without a vote the job goes to Cloudflare
-- Containers; by 1.5 hours a pass lets the new skeleton in (source 'selftest'), anything else sends the mail.
-- Same versions but another skeleton: the mail goes at once (the strongest sign of tampering).
--
-- wp_baseline gets the versions the reference was taken with (hash and the list itself, to rebuild the old install)
-- and the skeleton items (JSON) to compare the site's own change with the change of a clean install; the source
-- 'selftest' is added (SQLite cannot change a CHECK: the table is rebuilt). wp_watch_event gets 'held',
-- 'selftest_accept' and 'selftest_fail'.
CREATE TABLE wp_baseline_new (
  site_id        TEXT NOT NULL,
  page           TEXT NOT NULL,            -- login | myaccount | checkout
  path           TEXT NOT NULL,
  sha256         TEXT NOT NULL,
  source         TEXT NOT NULL CHECK (source IN ('server', 'approved', 'consensus', 'selftest')),
  at             INTEGER NOT NULL,
  versions_hash  TEXT,                     -- versionsHash() of the versions this reference was seen with (NULL = before #1928)
  versions       TEXT,                     -- that versions list (JSON), for the old install of the test
  skeleton       TEXT,                     -- loginSkeleton() items (JSON) of the reference
  PRIMARY KEY (site_id, page)
);
INSERT INTO wp_baseline_new (site_id, page, path, sha256, source, at) SELECT site_id, page, path, sha256, source, at FROM wp_baseline;
DROP TABLE wp_baseline;
ALTER TABLE wp_baseline_new RENAME TO wp_baseline;

CREATE TABLE wp_watch_event_new (
  id       INTEGER PRIMARY KEY AUTOINCREMENT,
  site_id  TEXT NOT NULL,
  page     TEXT NOT NULL,
  kind     TEXT NOT NULL CHECK (kind IN ('baseline', 'changed', 'auto_accept', 'approved', 'back', 'held', 'selftest_accept', 'selftest_fail')),
  old_sha  TEXT,
  new_sha  TEXT,
  detail   TEXT,
  at       INTEGER NOT NULL
);
INSERT INTO wp_watch_event_new (id, site_id, page, kind, old_sha, new_sha, detail, at) SELECT id, site_id, page, kind, old_sha, new_sha, detail, at FROM wp_watch_event;
DROP TABLE wp_watch_event;
ALTER TABLE wp_watch_event_new RENAME TO wp_watch_event;
CREATE INDEX wp_watch_event_site ON wp_watch_event (site_id, at);

-- One job per site, page and new skeleton. state: queued → claimed (a worker took it) → container (1 hour, no vote)
-- → pass | fail | unreproducible | timeout (1.5 hours) | stale (the site moved on to yet another skeleton).
CREATE TABLE wp_selftest_job (
  id            TEXT PRIMARY KEY,
  site_id       TEXT NOT NULL,
  page          TEXT NOT NULL,
  path          TEXT NOT NULL,
  base_sha      TEXT NOT NULL,
  seen_sha      TEXT NOT NULL,
  base_skeleton TEXT,                      -- JSON items of the reference (NULL = before #1928: only an exact match passes)
  seen_skeleton TEXT NOT NULL,             -- JSON items seen now
  from_vh       TEXT NOT NULL,
  to_vh         TEXT NOT NULL,
  from_versions TEXT NOT NULL,
  to_versions   TEXT NOT NULL,
  state         TEXT NOT NULL DEFAULT 'queued' CHECK (state IN ('queued', 'claimed', 'container', 'pass', 'fail', 'unreproducible', 'timeout', 'stale')),
  runner        TEXT,                      -- worker | container
  detail        TEXT,
  created_at    INTEGER NOT NULL,
  claimed_at    INTEGER,
  done_at       INTEGER,
  UNIQUE (site_id, page, seen_sha)
);
CREATE INDEX wp_selftest_job_open ON wp_selftest_job (state, created_at);

-- What our own test install showed, kept per versions change and page (the record of the absolute vote).
CREATE TABLE wp_selftest (
  id         INTEGER PRIMARY KEY AUTOINCREMENT,
  job_id     TEXT NOT NULL,
  from_vh    TEXT NOT NULL,
  to_vh      TEXT NOT NULL,
  page       TEXT NOT NULL,
  verdict    TEXT NOT NULL CHECK (verdict IN ('pass', 'fail', 'unreproducible')),
  lab_old    TEXT,                         -- sha256 of the clean old install's skeleton
  lab_new    TEXT,                         -- sha256 of the clean new install's skeleton
  runner     TEXT NOT NULL,                -- worker | container
  detail     TEXT,
  at         INTEGER NOT NULL
);
CREATE INDEX wp_selftest_vh ON wp_selftest (from_vh, to_vh, page);
