-- Hosted edition only: a user's own domain for aliases (unused by the open edition).
-- The user points the domain's name servers at the zone we create in the
-- operator's Cloudflare account; once the zone is active the server enables
-- Email Routing and a catch-all to this Worker, and the owner may create
-- aliases on it. Nobody else can (aliases on a user domain are owner-only).
--
-- status: pending  = zone created, waiting for the name servers to change
--         active   = zone active, Email Routing + catch-all set
--         removed  = the user removed it (row kept so the domain cannot be re-taken silently)
-- source: delegated = the user's own registration (renewal is theirs)
--         purchased = bought through us (expires_at; renewal handled by a later version)
CREATE TABLE user_domain (
  domain TEXT PRIMARY KEY,
  account_id TEXT NOT NULL REFERENCES account(id) ON DELETE CASCADE,
  zone_id TEXT NOT NULL,
  name_servers TEXT NOT NULL,
  status TEXT NOT NULL CHECK (status IN ('pending', 'active', 'removed')),
  source TEXT NOT NULL DEFAULT 'delegated' CHECK (source IN ('delegated', 'purchased')),
  expires_at INTEGER,
  last_error TEXT,
  created_at INTEGER NOT NULL,
  checked_at INTEGER,
  activated_at INTEGER
);
CREATE INDEX user_domain_account ON user_domain(account_id);
CREATE INDEX user_domain_pending ON user_domain(status, checked_at);
