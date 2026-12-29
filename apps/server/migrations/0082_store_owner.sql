-- #665 Which account a store token belongs to. The token (storeToken in src/cloud/store.ts) is a hash of the account
-- id, so it cannot be turned back; the row is written when the app asks for it (GET /api/store), always before it can
-- buy. With it, a store's notification about a purchase whose first report never arrived (the app's call failed or the
-- app was closed) still gives the buyer the plan. Goes away with the account.
CREATE TABLE store_owner (
  token      TEXT PRIMARY KEY,
  account_id TEXT NOT NULL REFERENCES account(id) ON DELETE CASCADE,
  created_at INTEGER NOT NULL
);
CREATE INDEX store_owner_account ON store_owner(account_id);
