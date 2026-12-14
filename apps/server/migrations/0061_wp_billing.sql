-- #1854 Paying for a CAP SECURITY PRO for WordPress key by card (KOMOJU, src/cloud/wpbilling.ts). The card is stored at
-- KOMOJU; only its customer id, brand and last four digits are here (like account_plan). Removed with the account.
ALTER TABLE wp_license ADD COLUMN customer_id TEXT;
ALTER TABLE wp_license ADD COLUMN card_brand TEXT;
ALTER TABLE wp_license ADD COLUMN card_last4 TEXT;
ALTER TABLE wp_license ADD COLUMN tries INTEGER NOT NULL DEFAULT 0;
ALTER TABLE wp_license ADD COLUMN next_try_at INTEGER;
ALTER TABLE wp_license ADD COLUMN charge_lock INTEGER;
-- the last failed renewal ('card_declined' …); NULL after a paid one. status 'canceled' + last_error = stopped by failures.
ALTER TABLE wp_license ADD COLUMN last_error TEXT;
-- A KOMOJU card page opened for a purchase: consumed once by the confirm (used_at).
CREATE TABLE wp_checkout (
  session_id  TEXT PRIMARY KEY,
  account_id  TEXT NOT NULL,
  interval    TEXT NOT NULL CHECK (interval IN ('month', 'year')),
  expires_at  INTEGER NOT NULL,
  used_at     INTEGER,
  created_at  INTEGER NOT NULL
);
CREATE INDEX wp_checkout_account ON wp_checkout (account_id);
-- The charges of the keys (kept 7 years like plan_payment: tax law; account_id set to NULL with the account).
CREATE TABLE wp_payment (
  id                  INTEGER PRIMARY KEY AUTOINCREMENT,
  license_id          TEXT NOT NULL,
  account_id          TEXT,
  interval            TEXT NOT NULL,
  amount              INTEGER NOT NULL,
  external_order_num  TEXT NOT NULL UNIQUE,
  komoju_payment_id   TEXT,
  status              TEXT NOT NULL,
  period_end          INTEGER NOT NULL,
  created_at          INTEGER NOT NULL
);
CREATE INDEX wp_payment_account ON wp_payment (account_id);
