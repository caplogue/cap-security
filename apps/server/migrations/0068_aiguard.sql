-- #2906 AI guard for companies (src/cloud/routes/aiguard.ts). Only kinds and counts: the text the
-- person pasted never reaches the server, and these tables have no column that could hold it.

-- The rules a Business payer sets: one action per kind ({"phone":"redact","apikey":"block",…}).
CREATE TABLE aiguard_policy (
  owner_id   TEXT PRIMARY KEY REFERENCES account(id) ON DELETE CASCADE,
  rules      TEXT NOT NULL,
  updated_at INTEGER NOT NULL
);

-- How many findings of each kind each person met on each AI site each day.
CREATE TABLE aiguard_count (
  owner_id  TEXT NOT NULL REFERENCES account(id) ON DELETE CASCADE,
  member_id TEXT NOT NULL REFERENCES account(id) ON DELETE CASCADE,
  day       TEXT NOT NULL,   -- YYYY-MM-DD (UTC)
  site      TEXT NOT NULL,   -- chatgpt | gemini | claude | copilot
  kind      TEXT NOT NULL,   -- a REDACT_KINDS value
  n         INTEGER NOT NULL,
  PRIMARY KEY (owner_id, day, site, kind, member_id)
);
