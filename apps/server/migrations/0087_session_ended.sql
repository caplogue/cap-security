-- #5601: a 401 for a token that was a session until lately is not someone guessing. session_ended keeps the hash of
-- every session row that goes away (signed out, expired, ended from another device, over the limit, password
-- changed, account deleted) for 7 days, with no account in it: requireSession looks here when a token finds no
-- session, and such a 401 is counted into refused_hour under "<route>#ended" (src/http.ts ENDED_SUFFIX), which has
-- its own bar in the operator's alert (src/cloud/alert.ts REFUSAL_SPIKE_ENDED_MIN). The answer to the caller is the
-- same 401 either way. A trigger, so no place that deletes a session can be forgotten. Rows past 7 days go with the
-- hourly clean-up (src/index.ts). D1 counts the trigger's row into meta.changes of the DELETE: a place that reports
-- how many sessions it ended counts with RETURNING (src/routes/sessions.ts).
CREATE TABLE session_ended (
  token_hash  TEXT PRIMARY KEY,                    -- hex SHA-256(token), as session.token_hash was
  ended_at    INTEGER NOT NULL                     -- ms
);
CREATE INDEX session_ended_at ON session_ended(ended_at);
CREATE TRIGGER session_ended_keep AFTER DELETE ON session
BEGIN
  INSERT OR REPLACE INTO session_ended (token_hash, ended_at) VALUES (old.token_hash, CAST(unixepoch('subsec') * 1000 AS INTEGER));
END;
