-- Concurrency guards for money-moving operations (hosted edition).
--
-- account_plan.charge_lock: while set and in the future, one charge of the plan is in flight
-- (the first-month charge on confirm, or the cron renewal); a second one is refused or skipped.
ALTER TABLE account_plan ADD COLUMN charge_lock INTEGER;

-- domain_purchase.lease_until: one worker (a request or a cron run) registers/renews a paid row at a time.
ALTER TABLE domain_purchase ADD COLUMN lease_until INTEGER;

-- At most one open purchase per domain and kind, whatever the code above it does.
CREATE UNIQUE INDEX domain_purchase_one_open ON domain_purchase(domain, kind) WHERE status IN ('charging', 'paid', 'error');
