-- CAP SECURITY v0.29: the trash. Deleting an item moves it to the trash first;
-- the row keeps its ciphertext so it can be restored for 30 days (TRASH_MS in
-- src/routes/items.ts). After that the daily cron wipes it like a delete does.
-- Sync hides trashed rows (as tombstones) unless the client asks with ?trash=1.
-- Times are milliseconds since the Unix epoch.

ALTER TABLE item ADD COLUMN trashed_at INTEGER;   -- NULL = not in the trash

CREATE INDEX item_trashed ON item(trashed_at) WHERE trashed_at IS NOT NULL;
