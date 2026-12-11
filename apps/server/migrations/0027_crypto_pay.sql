-- v0.31 (cloud edition, 2026-12-05): paying in cryptocurrency. Prepaid:
-- one invoice buys one period of a plan; nothing renews by itself.
-- asset: 'btc' now ('xmr' later, same table). address / addr_index: the receive address made from
-- the operator's account public key (a Worker secret) for this invoice only. rate: yen per coin when it was made;
-- amount_sat: what to send (smallest unit). received_sat: what arrived (confirmed; for 'late',
-- also what is still waiting). seen_at: when the money was first noticed. applied_at: when the plan
-- was extended (once). noticed_at: when the operator was told (late, or underpaid past the top-up).
-- No foreign key to account: the rows are the accounting record and outlive a deleted account.
CREATE TABLE crypto_invoice (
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
  status TEXT NOT NULL CHECK (status IN ('open', 'paid', 'underpaid', 'expired', 'late')),
  received_sat INTEGER NOT NULL DEFAULT 0,
  seen_at INTEGER,
  txid TEXT,
  confirmed_at INTEGER,
  applied_at INTEGER,
  checked_at INTEGER,
  noticed_at INTEGER,
  created_at INTEGER NOT NULL
);
CREATE UNIQUE INDEX crypto_invoice_addr ON crypto_invoice(asset, addr_index);
CREATE INDEX crypto_invoice_account ON crypto_invoice(account_id, created_at);
CREATE INDEX crypto_invoice_watch ON crypto_invoice(status, expires_at);
