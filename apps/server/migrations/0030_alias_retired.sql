-- Retired alias addresses (2026-12-05 owner). When an account is deleted, its relayed aliases on the
-- server's shared domains are never handed out again: someone else holding the same address would
-- receive the old owner's password resets. Only the SHA-256 of the lowercased address is kept, so
-- the deleted account's addresses cannot be read back from this table.
CREATE TABLE IF NOT EXISTS alias_retired (
  hash TEXT PRIMARY KEY,
  retired_at INTEGER NOT NULL
);

-- Relayed aliases of an account whose paid plan has ended (2026-12-05 owner): for one year after the
-- end, mail is still forwarded, but only from sender domains that had already written to the alias
-- before the end, and at most LAPSED_RELAY.perMonth messages per account per month; then it stops.
-- since = when the plan ended, when no plan row tells it (a member who left a family);
-- noticed_month = the last month ('YYYY-MM', UTC) the "please change your addresses" mail went out.
CREATE TABLE IF NOT EXISTS alias_lapse (
  account_id TEXT PRIMARY KEY,
  since INTEGER,
  noticed_month TEXT
);
-- Messages forwarded for a lapsed account, per month (a slot is taken before sending).
CREATE TABLE IF NOT EXISTS alias_lapsed_use (
  account_id TEXT NOT NULL,
  month TEXT NOT NULL,
  n INTEGER NOT NULL,
  PRIMARY KEY (account_id, month)
);
