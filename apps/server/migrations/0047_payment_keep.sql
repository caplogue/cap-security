-- #1449 (cloud edition): the privacy policy keeps payment records for 7 years (tax law), but deleting an
-- account removed them (and ON DELETE CASCADE would remove them anyway). From now on a deleted account's
-- payment rows stay with account_id = NULL (amount, dates, the payment provider's numbers; no card digits,
-- no customer id) and the daily cron removes rows older than 7 years (src/cloud/retention.ts).
-- account_id becomes nullable and the foreign key ON DELETE SET NULL, so the four tables are rebuilt
-- (nothing references them). Columns, checks and indexes as they are after 0046.
PRAGMA defer_foreign_keys = true;

CREATE TABLE plan_payment_new (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  account_id TEXT REFERENCES account(id) ON DELETE SET NULL,
  plan TEXT NOT NULL,
  amount INTEGER NOT NULL,
  external_order_num TEXT NOT NULL UNIQUE,
  komoju_payment_id TEXT,
  status TEXT NOT NULL,
  period_end INTEGER,
  created_at INTEGER NOT NULL
);
INSERT INTO plan_payment_new (id, account_id, plan, amount, external_order_num, komoju_payment_id, status, period_end, created_at)
  SELECT id, account_id, plan, amount, external_order_num, komoju_payment_id, status, period_end, created_at FROM plan_payment;
DROP TABLE plan_payment;
ALTER TABLE plan_payment_new RENAME TO plan_payment;
CREATE INDEX plan_payment_account ON plan_payment(account_id, created_at);

CREATE TABLE domain_purchase_new (
  id TEXT PRIMARY KEY,
  account_id TEXT REFERENCES account(id) ON DELETE SET NULL,
  domain TEXT NOT NULL,
  kind TEXT NOT NULL CHECK (kind IN ('register', 'renew')),
  amount INTEGER NOT NULL,
  cost INTEGER NOT NULL,
  status TEXT NOT NULL CHECK (status IN ('charging', 'failed', 'paid', 'done', 'error')),
  order_num TEXT NOT NULL UNIQUE,
  komoju_payment_id TEXT,
  zone_id TEXT,
  name_servers TEXT,
  tries INTEGER NOT NULL DEFAULT 0,
  last_error TEXT,
  created_at INTEGER NOT NULL,
  done_at INTEGER,
  lease_until INTEGER
);
INSERT INTO domain_purchase_new (id, account_id, domain, kind, amount, cost, status, order_num, komoju_payment_id, zone_id, name_servers, tries, last_error, created_at, done_at, lease_until)
  SELECT id, account_id, domain, kind, amount, cost, status, order_num, komoju_payment_id, zone_id, name_servers, tries, last_error, created_at, done_at, lease_until FROM domain_purchase;
DROP TABLE domain_purchase;
ALTER TABLE domain_purchase_new RENAME TO domain_purchase;
CREATE INDEX domain_purchase_account ON domain_purchase(account_id, created_at);
CREATE INDEX domain_purchase_open ON domain_purchase(status);
CREATE UNIQUE INDEX domain_purchase_one_open ON domain_purchase(domain, kind) WHERE status IN ('charging', 'paid', 'error');

CREATE TABLE store_sub_new (
  ref TEXT PRIMARY KEY,
  store TEXT NOT NULL CHECK (store IN ('apple', 'google')),
  account_id TEXT REFERENCES account(id) ON DELETE SET NULL,
  product TEXT NOT NULL,
  plan TEXT NOT NULL,
  interval TEXT NOT NULL,
  expires_at INTEGER NOT NULL,
  state TEXT NOT NULL,
  created_at INTEGER NOT NULL,
  updated_at INTEGER NOT NULL
);
INSERT INTO store_sub_new (ref, store, account_id, product, plan, interval, expires_at, state, created_at, updated_at)
  SELECT ref, store, account_id, product, plan, interval, expires_at, state, created_at, updated_at FROM store_sub;
DROP TABLE store_sub;
ALTER TABLE store_sub_new RENAME TO store_sub;
CREATE INDEX store_sub_account ON store_sub(account_id);

CREATE TABLE crypto_invoice_new (
  id TEXT PRIMARY KEY,
  account_id TEXT,
  plan TEXT NOT NULL,
  interval TEXT NOT NULL,
  asset TEXT NOT NULL DEFAULT 'btc',
  jpy INTEGER NOT NULL,
  amount_sat INTEGER NOT NULL,
  address TEXT NOT NULL,
  addr_index INTEGER NOT NULL,
  rate REAL NOT NULL,
  expires_at INTEGER NOT NULL,
  status TEXT NOT NULL CHECK (status IN ('open', 'paid', 'underpaid', 'expired', 'late', 'reverted')),
  received_sat INTEGER NOT NULL DEFAULT 0,
  seen_at INTEGER,
  txid TEXT,
  confirmed_at INTEGER,
  applied_at INTEGER,
  checked_at INTEGER,
  noticed_at INTEGER,
  created_at INTEGER NOT NULL,
  applied_from INTEGER,
  applied_to INTEGER,
  prev_plan TEXT,
  missing_at INTEGER,
  reverted_at INTEGER,
  address2 TEXT
);
INSERT INTO crypto_invoice_new (id, account_id, plan, interval, asset, jpy, amount_sat, address, addr_index, rate, expires_at, status, received_sat, seen_at, txid, confirmed_at, applied_at, checked_at, noticed_at, created_at, applied_from, applied_to, prev_plan, missing_at, reverted_at, address2)
  SELECT id, account_id, plan, interval, asset, jpy, amount_sat, address, addr_index, rate, expires_at, status, received_sat, seen_at, txid, confirmed_at, applied_at, checked_at, noticed_at, created_at, applied_from, applied_to, prev_plan, missing_at, reverted_at, address2 FROM crypto_invoice;
DROP TABLE crypto_invoice;
ALTER TABLE crypto_invoice_new RENAME TO crypto_invoice;
CREATE UNIQUE INDEX crypto_invoice_addr ON crypto_invoice(asset, addr_index);
CREATE INDEX crypto_invoice_account ON crypto_invoice(account_id, created_at);
CREATE INDEX crypto_invoice_watch ON crypto_invoice(status, expires_at);
CREATE UNIQUE INDEX crypto_invoice_wld_tx ON crypto_invoice(txid) WHERE asset = 'wld' AND txid IS NOT NULL;
