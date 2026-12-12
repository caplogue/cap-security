-- Audit T-29: number matching on the approve page (src/routes/seckeys.ts).
-- match: the 2-digit number the device that started the sign-in shows; the approve page
-- must pick it among `choices` (it and two others, "12,47,83") or the answer counts as wrong.
-- place: "city, country" of the starting device (from Cloudflare), shown instead of the full address.
ALTER TABLE login_pending ADD COLUMN match INTEGER;
ALTER TABLE login_pending ADD COLUMN choices TEXT;
ALTER TABLE login_pending ADD COLUMN place TEXT;
