-- v0.33 (cloud edition, 2026-12-05): paying in Zcash (src/cloud/zcash.ts). The invoices are the same
-- crypto_invoice rows with asset = 'zec' (amount_sat / received_sat hold zatoshi). address holds the
-- unified address (Orchard + transparent receivers), address2 the transparent address of the same
-- index, for wallets that cannot send to a unified address. The Worker never holds a viewing key: the
-- onion relay scans with the wallet's UIVK and PUSHES (POST /api/internal/zec, HMAC) the addresses it
-- derived and the incoming notes and outputs it sees.
ALTER TABLE crypto_invoice ADD COLUMN address2 TEXT;
-- zec_addr: the stock of receive addresses (diversifier index `idx`), made ahead by the relay. One is
-- given to one invoice and never again (invoice_id set once). Index 0 is the wallet's own: never stored.
CREATE TABLE zec_addr (
  idx INTEGER PRIMARY KEY CHECK (idx > 0),
  ua TEXT NOT NULL UNIQUE,
  taddr TEXT NOT NULL UNIQUE,
  invoice_id TEXT UNIQUE,
  given_at INTEGER,
  created_at INTEGER NOT NULL
);
CREATE INDEX zec_addr_free ON zec_addr(invoice_id, idx);
-- zec_transfer: incoming money as the relay last reported it, one row per transaction, address index
-- and pool ('ironwood', 'orchard' or 'transparent': one transaction may pay both receivers of the same
-- address. Since NU6.3 (2026-07-28) notes sent to an Orchard receiver land in the Ironwood pool).
CREATE TABLE zec_transfer (
  txid TEXT NOT NULL,
  idx INTEGER NOT NULL,
  pool TEXT NOT NULL CHECK (pool IN ('ironwood', 'orchard', 'transparent')),
  amount INTEGER NOT NULL,
  height INTEGER,
  confirmations INTEGER NOT NULL DEFAULT 0,
  block_time INTEGER,
  first_seen_at INTEGER NOT NULL,
  confirmed_at INTEGER,
  updated_at INTEGER NOT NULL,
  PRIMARY KEY (txid, idx, pool)
);
CREATE INDEX zec_transfer_idx ON zec_transfer(idx);
-- zec_state: one row (id = 1). synced_at = the last push made by a scanner that had caught up with
-- the chain tip (open invoices expire only once the relay has reported past their deadline).
CREATE TABLE zec_state (
  id INTEGER PRIMARY KEY CHECK (id = 1),
  net TEXT NOT NULL,
  height INTEGER,
  pushed_at INTEGER,
  synced_at INTEGER
);
