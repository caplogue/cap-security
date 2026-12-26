-- Relayed aliases after the plan ends: 90 days and 4 "change your addresses" notices (2026-12-25 owner, #3960; cloud/lapse.ts).
-- notice_for   = the lapse (its start, ms) the stages below belong to; a new lapse starts again from stage 0
-- notice_stage = the last of the 4 stages sent for that lapse (1 at the end — the cancellation mail —, 2 a month after,
--                3 a month before forwarding stops, 4 a week before)
-- notice_day   = the Japan-time day the daily tick last looked at the account (looked at once a day)
-- noticed_month (0030) is no longer written; a lapse that has it was already sent its first notice.
ALTER TABLE alias_lapse ADD COLUMN notice_for INTEGER;
ALTER TABLE alias_lapse ADD COLUMN notice_stage INTEGER NOT NULL DEFAULT 0;
ALTER TABLE alias_lapse ADD COLUMN notice_day TEXT;
