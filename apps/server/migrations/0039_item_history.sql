-- Audit T-09: earlier versions of an item. Before a PUT overwrites a body, the row as it was
-- (revision, wrapped_ik, body: still ciphertext, bound to that revision) is copied here.
-- Up to ITEM_HISTORY_MAX (10) per item, newest first; the daily cron drops rows older than
-- ITEM_HISTORY_MS (30 days) (src/routes/items.ts). Deleting an item for good drops its rows;
-- a key rotation of a shared vault drops the rows wrapped under the old key (key_gen).
-- Times are milliseconds since the Unix epoch.
CREATE TABLE item_history (
  vault_id    TEXT NOT NULL REFERENCES vault(id) ON DELETE CASCADE,
  id          TEXT NOT NULL,
  revision    INTEGER NOT NULL,
  key_gen     INTEGER NOT NULL,
  wrapped_ik  TEXT NOT NULL,
  body        TEXT NOT NULL,
  saved_at    INTEGER NOT NULL,
  PRIMARY KEY (vault_id, id, revision)
);

CREATE INDEX item_history_saved ON item_history(saved_at);
