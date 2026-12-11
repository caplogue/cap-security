-- v0.33 (cloud edition, 2026-12-05 owner): a bitcoin payment counts as soon as it is SEEN (0
-- confirmations). The plan is extended at once; if the payment then disappears (dropped from the
-- mempool, replaced) or never confirms, the extension is taken back, the invoice becomes 'reverted'
-- and the customer is mailed to pay again. A reverted payment that confirms later is applied again.
--
-- New columns: applied_from / applied_to = the period the invoice added (to take it back exactly);
-- prev_plan = the plan before it; missing_at = the first read that no longer saw the payment;
-- reverted_at = when the extension was taken back. The status list gains 'reverted', so the table is
-- rebuilt (nothing references it).
CREATE TABLE crypto_invoice_new (
  id TEXT PRIMARY KEY,
  account_id TEXT NOT NULL,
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
  reverted_at INTEGER
);
INSERT INTO crypto_invoice_new (id, account_id, plan, interval, asset, jpy, amount_sat, address, addr_index, rate, expires_at, status,
  received_sat, seen_at, txid, confirmed_at, applied_at, checked_at, noticed_at, created_at)
SELECT id, account_id, plan, interval, asset, jpy, amount_sat, address, addr_index, rate, expires_at, status,
  received_sat, seen_at, txid, confirmed_at, applied_at, checked_at, noticed_at, created_at FROM crypto_invoice;
DROP TABLE crypto_invoice;
ALTER TABLE crypto_invoice_new RENAME TO crypto_invoice;
CREATE UNIQUE INDEX crypto_invoice_addr ON crypto_invoice(asset, addr_index);
CREATE INDEX crypto_invoice_account ON crypto_invoice(account_id, created_at);
CREATE INDEX crypto_invoice_watch ON crypto_invoice(status, expires_at);
