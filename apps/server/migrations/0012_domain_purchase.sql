-- Hosted edition only: alias domains bought through the operator's registrar,
-- paid with the card stored for the plan. Unused by the open edition.
--
-- One row per charge: a first registration or a one-year renewal.
-- status: charging  = the payment request is being sent
--         failed    = the payment provider did not capture it; nothing was registered
--         paid      = captured (re-read from the payment provider by id); registration/renewal not done yet
--         done      = registered (or renewed) at the registrar
--         error     = paid but the registrar refused; the cron retries, the operator is told (refund if it never works)
-- Nothing is ever registered before the row is `paid`.
CREATE TABLE domain_purchase (
  id TEXT PRIMARY KEY,
  account_id TEXT NOT NULL REFERENCES account(id) ON DELETE CASCADE,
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
  done_at INTEGER
);
CREATE INDEX domain_purchase_account ON domain_purchase(account_id, created_at);
CREATE INDEX domain_purchase_open ON domain_purchase(status);

-- Expiry reminders already given (30 and 7 days before expires_at), so each is sent once.
-- Shown on the screen while the domain is not renewed; mailed when a mail API is configured.
CREATE TABLE domain_notice (
  domain TEXT NOT NULL,
  expires_at INTEGER NOT NULL,
  days INTEGER NOT NULL,
  account_id TEXT NOT NULL REFERENCES account(id) ON DELETE CASCADE,
  mailed INTEGER NOT NULL DEFAULT 0,
  created_at INTEGER NOT NULL,
  PRIMARY KEY (domain, expires_at, days)
);
