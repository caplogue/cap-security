-- Renewal reminders (src/cloud/remind.ts, 2026-12-08): 7 days and 3 days before, and on the day
-- the period ends. remind_mark = the last one sent, "<end date in JST>@<days>" (pay-kit remind.ts).
-- A new column only: account_plan is referenced by other tables and is never rebuilt.
ALTER TABLE account_plan ADD COLUMN remind_mark TEXT;
