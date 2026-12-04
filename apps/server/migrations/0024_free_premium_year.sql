-- Opening offer (2026-12-03): every account that has no plan row gets one year of Premium,
-- with no card (billing never charges a row without customer_id). Self-hosted instances
-- never read account_plan, so the rows are inert there.
INSERT INTO account_plan (account_id, plan, status, period_end, created_at, updated_at)
SELECT id, 'plus', 'canceled', CAST(strftime('%s','now') AS INTEGER) * 1000 + 365 * 86400000,
       CAST(strftime('%s','now') AS INTEGER) * 1000, CAST(strftime('%s','now') AS INTEGER) * 1000
FROM account WHERE id NOT IN (SELECT account_id FROM account_plan);
