-- 監査 T-10: rollback and withholding detection. One manifest per vault, written by a client
-- after each write: the vault's max seq, the key generation, a SHA-256 over the live (id, revision)
-- list and an HMAC over all of it under a key derived from the vault key (packages/core/src/manifest.ts).
-- The server only stores it; it is accepted only for the vault's current max seq and key_gen and
-- never moves to a lower seq, so it always names one exact state.
CREATE TABLE vault_manifest (
  vault_id    TEXT PRIMARY KEY REFERENCES vault(id) ON DELETE CASCADE,
  seq         INTEGER NOT NULL,
  key_gen     INTEGER NOT NULL,
  hash        TEXT NOT NULL,
  mac         TEXT NOT NULL,
  updated_at  INTEGER NOT NULL
);
