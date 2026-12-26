-- #4379: remote MCP through OAuth 2.1 (claude.ai / ChatGPT "Add connector"), the hosted edition only (src/cloud/oauth-mcp.ts).
-- A self-hosted server gets the tables too but never writes to them (its /mcp takes capmcp_ tokens only).
-- Values (codes, access and refresh tokens) are kept as SHA-256 only. Times are ms, as everywhere in this schema.
-- The column for whose vault it is is account_id (the auth-kit sample names it org_id).
-- The connection table is mcp_oauth_token: mcp_token is the capmcp_ tokens' table since v0.2.

-- clients registered by RFC 7591 dynamic registration (public clients only, PKCE)
CREATE TABLE mcp_client (
  id            TEXT PRIMARY KEY,
  name          TEXT,
  redirect_uris TEXT NOT NULL,
  created_at    INTEGER NOT NULL
);
CREATE INDEX mcp_client_created ON mcp_client (created_at);

-- an authorization request waiting for the signed-in person's approval (10 minutes)
CREATE TABLE mcp_req (
  id         TEXT PRIMARY KEY,
  client_id  TEXT NOT NULL,
  redirect   TEXT NOT NULL,
  state      TEXT,
  challenge  TEXT NOT NULL,
  scope      TEXT NOT NULL,
  expires_at INTEGER NOT NULL
);

-- authorization codes (one use, 5 minutes)
CREATE TABLE mcp_code (
  code_hash  TEXT PRIMARY KEY,
  client_id  TEXT NOT NULL,
  redirect   TEXT NOT NULL,
  challenge  TEXT NOT NULL,
  account_id TEXT NOT NULL,
  scope      TEXT NOT NULL,
  expires_at INTEGER NOT NULL,
  used_at    INTEGER
);
CREATE INDEX mcp_code_account ON mcp_code (account_id);

-- one row = one connected app; both tokens are replaced on every refresh
CREATE TABLE mcp_oauth_token (
  id                 TEXT PRIMARY KEY,
  account_id         TEXT NOT NULL,
  client_id          TEXT NOT NULL,
  client_name        TEXT,
  scope              TEXT NOT NULL CHECK (scope IN ('read', 'alias')),
  access_hash        TEXT NOT NULL UNIQUE,
  access_expires_at  INTEGER NOT NULL,
  refresh_hash       TEXT NOT NULL UNIQUE,
  refresh_expires_at INTEGER NOT NULL,
  created_at         INTEGER NOT NULL,
  last_used_at       INTEGER
);
CREATE INDEX mcp_oauth_token_account ON mcp_oauth_token (account_id);
CREATE INDEX mcp_oauth_token_client ON mcp_oauth_token (client_id);
