-- v0.3 per-site email aliases, v0.4 leak monitoring, v0.2 remote MCP tokens.
-- The alias table itself was created in 0001 (address + commitment only).

-- Where an account's aliases forward to. Email Routing only forwards to
-- destination addresses verified in the Cloudflare dashboard (or API).
ALTER TABLE account ADD COLUMN alias_destination TEXT;

-- 0 = created without a site commitment (e.g. by the remote MCP); the client
-- may bind it once. 1 = commitment is SHA-256(alias || site || nonce).
ALTER TABLE alias ADD COLUMN bound INTEGER NOT NULL DEFAULT 1;
CREATE INDEX alias_account ON alias(account_id, created_at);

-- Per alias, per From-header domain. No local parts, subjects or bodies.
CREATE TABLE alias_sender (
  alias_id    TEXT NOT NULL REFERENCES alias(id) ON DELETE CASCADE,
  domain      TEXT NOT NULL,                       -- lower-cased From domain; "(other)" past the per-alias cap
  count       INTEGER NOT NULL,
  verified    INTEGER NOT NULL,                    -- From domain authenticated (DMARC / aligned DKIM or SPF)
  esp         INTEGER NOT NULL,                    -- authenticated only by a known ESP's DKIM
  via         TEXT,                                -- comma-separated ESP names
  first_seen  INTEGER NOT NULL,
  last_seen   INTEGER NOT NULL,
  PRIMARY KEY (alias_id, domain)
);

-- One row per delivered or rejected message, newest kept (pruned per alias).
CREATE TABLE alias_message (
  id        INTEGER PRIMARY KEY AUTOINCREMENT,
  alias_id  TEXT NOT NULL REFERENCES alias(id) ON DELETE CASCADE,
  at        INTEGER NOT NULL,
  domain    TEXT,                                  -- From domain, NULL if unparseable
  auth      TEXT NOT NULL,                         -- verified | esp | none
  spf       TEXT,                                  -- results from the trusted Authentication-Results header
  dkim      TEXT,
  dmarc     TEXT,
  action    TEXT NOT NULL                          -- forwarded | rejected | failed
);
CREATE INDEX alias_message_alias ON alias_message(alias_id, id);

-- Remote MCP bearer tokens. Only SHA-256(token) is stored.
CREATE TABLE mcp_token (
  id            TEXT PRIMARY KEY,                  -- random, shown in the UI for revoking
  token_hash    TEXT NOT NULL UNIQUE,              -- hex SHA-256(token)
  account_id    TEXT NOT NULL REFERENCES account(id) ON DELETE CASCADE,
  name          TEXT NOT NULL,
  created_at    INTEGER NOT NULL,
  last_used_at  INTEGER
);
CREATE INDEX mcp_token_account ON mcp_token(account_id);
