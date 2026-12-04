-- v0.30 (cloud edition, 2026-12-04): monthly plans, the Business plan and app store purchases.
-- interval: how often the plan renews ('year' | 'month'); next_interval: from the next renewal.
-- seats: Business seats paid for (1 for every other plan); next_seats: from the next renewal.
-- store: NULL = paid on the web (card), 'apple' / 'google' = the app store renews it and
-- store_ref names the store subscription (store_sub). The web never charges a store row.
ALTER TABLE account_plan ADD COLUMN interval TEXT NOT NULL DEFAULT 'year';
ALTER TABLE account_plan ADD COLUMN next_interval TEXT;
ALTER TABLE account_plan ADD COLUMN seats INTEGER NOT NULL DEFAULT 1;
ALTER TABLE account_plan ADD COLUMN next_seats INTEGER;
ALTER TABLE account_plan ADD COLUMN store TEXT;
ALTER TABLE account_plan ADD COLUMN store_ref TEXT;

-- One row per app store subscription, as last read back from the store (never as the app said).
-- ref = Apple originalTransactionId / Google purchaseToken. The first account that claims it keeps it.
CREATE TABLE store_sub (
  ref TEXT PRIMARY KEY,
  store TEXT NOT NULL CHECK (store IN ('apple', 'google')),
  account_id TEXT NOT NULL REFERENCES account(id) ON DELETE CASCADE,
  product TEXT NOT NULL,
  plan TEXT NOT NULL,
  interval TEXT NOT NULL,
  expires_at INTEGER NOT NULL,
  state TEXT NOT NULL,
  created_at INTEGER NOT NULL,
  updated_at INTEGER NOT NULL
);
CREATE INDEX store_sub_account ON store_sub(account_id);
