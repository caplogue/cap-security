-- Cloud edition only (CLOUD=1). Self-hosted
-- instances get the table too but never write to it.
--
-- One row per account that ever started a paid plan. No row = free.
-- period_end: the paid plan holds until then (+ GRACE while renewals retry).
-- status: active   = renews automatically before period_end
--         canceled = the user stopped renewal; paid until period_end, then free
--         stopped  = renewal failed RETRY_DAYS times; free after period_end + grace
-- Downgrading never deletes anything: over-limit data stays readable, only adding is refused.
CREATE TABLE account_plan (
  account_id TEXT PRIMARY KEY REFERENCES account(id) ON DELETE CASCADE,
  plan TEXT NOT NULL,
  status TEXT NOT NULL CHECK (status IN ('active', 'canceled', 'stopped')),
  period_end INTEGER NOT NULL,
  customer_id TEXT,
  card_brand TEXT,
  card_last4 TEXT,
  tries INTEGER NOT NULL DEFAULT 0,
  next_try_at INTEGER,
  last_error TEXT,
  pending_session TEXT,
  pending_session_expires INTEGER,
  created_at INTEGER NOT NULL,
  updated_at INTEGER NOT NULL
);
CREATE INDEX account_plan_due ON account_plan(status, period_end);

-- Every charge attempt (receipts, support, reconciliation with the payment provider by external_order_num).
CREATE TABLE plan_payment (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  account_id TEXT NOT NULL REFERENCES account(id) ON DELETE CASCADE,
  plan TEXT NOT NULL,
  amount INTEGER NOT NULL,
  external_order_num TEXT NOT NULL UNIQUE,
  komoju_payment_id TEXT,
  status TEXT NOT NULL,
  period_end INTEGER,
  created_at INTEGER NOT NULL
);
CREATE INDEX plan_payment_account ON plan_payment(account_id, created_at);
