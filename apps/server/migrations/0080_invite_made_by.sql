-- Which admin key made the invite (its name from the config, never its value; NULL = made before this column).
-- An account made from a test- key's invite and then deleted by a test- key is the production run-throughs
-- cleaning up after themselves: the ops mail counts it in the daily summary, not as an hourly warning (src/cloud/alert.ts).
ALTER TABLE invite ADD COLUMN made_by TEXT;
