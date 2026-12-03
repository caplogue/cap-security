-- CAP SECURITY v0.25: company sign-in (OpenID Connect SSO) and user provisioning (SCIM 2.0).
-- Both are off unless the server is configured for them (src/config.ts: SSO_*, SCIM_TOKEN).
-- SSO proves who someone is; the vault is still opened with their own master password.
-- Times are milliseconds since the Unix epoch.

-- A sign-in sent to the company's identity provider and not back yet.
-- Only hashes of the state value are stored; the PKCE verifier and nonce are random per flow.
CREATE TABLE sso_flow (
  state_hash  TEXT PRIMARY KEY,        -- hex SHA-256(state)
  nonce       TEXT NOT NULL,
  verifier    TEXT NOT NULL,           -- PKCE code_verifier (S256)
  mode        TEXT NOT NULL,           -- 'web' (back to the web vault) or 'code' (show a code to paste into the CLI / extension)
  created_at  INTEGER NOT NULL
);

-- The proof that the identity provider said "this is <email>". Single use, short-lived;
-- spent by a sign-in or a sign-up for the same email.
CREATE TABLE sso_ticket (
  ticket_hash TEXT PRIMARY KEY,        -- hex SHA-256(ticket)
  email       TEXT NOT NULL,
  created_at  INTEGER NOT NULL,
  used_at     INTEGER,
  used_by     TEXT
);
CREATE INDEX sso_ticket_created ON sso_ticket(created_at);

-- People the company's directory says may use this server (SCIM /Users).
-- Linked to an account by email; the account itself is created by the person, with their own master password.
CREATE TABLE scim_user (
  id           TEXT PRIMARY KEY,       -- random, the SCIM resource id
  user_name    TEXT NOT NULL UNIQUE,   -- normalized email
  external_id  TEXT,
  display_name TEXT,
  active       INTEGER NOT NULL DEFAULT 1,
  created_at   INTEGER NOT NULL,
  updated_at   INTEGER NOT NULL
);
CREATE INDEX scim_user_external ON scim_user(external_id);

-- Set while the directory has turned the person off: no sign-in, every session ends. Nothing is deleted.
ALTER TABLE account ADD COLUMN disabled_at INTEGER;
