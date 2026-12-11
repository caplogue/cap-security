-- v0.32 (cloud edition, 2026-12-05): paying in Monero (src/cloud/monero.ts). The invoices are the
-- same crypto_invoice rows with asset = 'xmr' (amount_sat / received_sat hold piconero, addr_index
-- the subaddress minor index of account 0). The Worker never holds a view key: the onion relay runs
-- monero-wallet-rpc view-only and PUSHES (POST /api/internal/xmr, HMAC) the subaddresses it made and
-- the incoming transfers it sees.
--
-- xmr_subaddr: the stock of receive subaddresses (0/minor) made ahead by the relay. One is given to
-- one invoice and never again (invoice_id set once). Minor 0 is the main address: never stored.
CREATE TABLE xmr_subaddr (
  minor INTEGER PRIMARY KEY CHECK (minor > 0),
  address TEXT NOT NULL UNIQUE,
  invoice_id TEXT UNIQUE,
  given_at INTEGER,
  created_at INTEGER NOT NULL
);
CREATE INDEX xmr_subaddr_free ON xmr_subaddr(invoice_id, minor);
-- xmr_transfer: incoming transfers as the relay last reported them. first_seen_at: when the Worker
-- first heard of it; confirmed_at: when it first had XMR.confirmations confirmations.
CREATE TABLE xmr_transfer (
  txid TEXT NOT NULL,
  minor INTEGER NOT NULL,
  amount INTEGER NOT NULL,
  height INTEGER,
  confirmations INTEGER NOT NULL DEFAULT 0,
  block_time INTEGER,
  first_seen_at INTEGER NOT NULL,
  confirmed_at INTEGER,
  updated_at INTEGER NOT NULL,
  PRIMARY KEY (txid, minor)
);
CREATE INDEX xmr_transfer_minor ON xmr_transfer(minor);
-- xmr_state: one row (id = 1). synced_at = the last push made by a wallet that had just refreshed
-- (open invoices expire only once the relay has reported past their deadline).
CREATE TABLE xmr_state (
  id INTEGER PRIMARY KEY CHECK (id = 1),
  net TEXT NOT NULL,
  height INTEGER,
  pushed_at INTEGER,
  synced_at INTEGER
);
