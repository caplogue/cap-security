-- #3723: the audit log forwarded to a log watch (src/logwatch.ts). One row: the id of the last audit row handed over.
-- Only used when the secret LOGWATCH_KEY is set.
CREATE TABLE logwatch_cursor (
  id INTEGER PRIMARY KEY CHECK (id = 1),
  last_id INTEGER NOT NULL,
  at INTEGER NOT NULL
);
