-- v0.13: file attachments (src/attachments.ts).
-- The file itself is ciphertext in R2 (binding FILES) under "a/<id>"; its key,
-- name and type live only inside the encrypted item body.
--
-- No foreign keys on purpose: when an item is deleted, or a vault or account
-- goes away, the row must survive long enough for the sweep (cron and item
-- delete) to remove the R2 object as well, then the row.
CREATE TABLE attachment (
  id          TEXT PRIMARY KEY,                    -- client-generated; R2 key "a/<id>"
  vault_id    TEXT NOT NULL,
  item_id     TEXT NOT NULL,
  account_id  TEXT NOT NULL,                       -- who uploaded it = whose plan counts it
  size        INTEGER NOT NULL,                    -- ciphertext bytes
  created_at  INTEGER NOT NULL
);
CREATE INDEX attachment_item ON attachment(vault_id, item_id);
CREATE INDEX attachment_account ON attachment(account_id);
