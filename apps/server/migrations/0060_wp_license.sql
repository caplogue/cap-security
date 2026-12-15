-- #1849 CAP SECURITY PRO for WordPress: the paid key and the sites it is used on (staff plan SEC-003-wp-plugin-plan.md §4-1).
-- A key is the right to use the server (the watching), not a lock in the plugin. Only the SHA-256 of the key and of
-- each site's token is kept; both are shown once (the key when it is issued, the token when a site is activated).
CREATE TABLE wp_license (
  id          TEXT PRIMARY KEY,
  key_hash    TEXT NOT NULL UNIQUE,
  account_id  TEXT NOT NULL,
  interval    TEXT NOT NULL CHECK (interval IN ('month', 'year')),
  -- 'active' renews, 'canceled' runs to expires_at, 'revoked' stops now. Past expires_at the watching stops; the plugin keeps the free features.
  status      TEXT NOT NULL DEFAULT 'active' CHECK (status IN ('active', 'canceled', 'revoked')),
  expires_at  INTEGER NOT NULL,
  created_at  INTEGER NOT NULL,
  updated_at  INTEGER NOT NULL
);
CREATE INDEX wp_license_account ON wp_license (account_id);
-- One row per (key, domain). counted = 1 is the production site (one per key, the partial unique index), 0 a staging
-- or local copy (localhost, *.local, *.test, staging.* …) that is not counted and not watched.
CREATE TABLE wp_site (
  id           TEXT PRIMARY KEY,
  license_id   TEXT NOT NULL,
  domain       TEXT NOT NULL,
  token_hash   TEXT NOT NULL UNIQUE,
  counted      INTEGER NOT NULL,
  -- the owner's proof (T-48): the plugin serves it at /.well-known/capsec-pro-verify.txt. Public by design.
  verify_token TEXT NOT NULL,
  verified_at  INTEGER,
  -- what the plugin sent with consent: {"wp":"6.9","php":"8.3","theme":"…","plugins":{"slug":"1.2"}} (capped)
  versions     TEXT,
  created_at   INTEGER NOT NULL,
  last_seen_at INTEGER NOT NULL,
  UNIQUE (license_id, domain)
);
CREATE UNIQUE INDEX wp_site_one_production ON wp_site (license_id) WHERE counted = 1;
