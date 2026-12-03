-- v0.6: items belong to a vault, not to an account (docs/DESIGN.md §2, §4).
--
-- Every account gets a personal vault whose id is the account id and whose key
-- is the account's existing VK, so existing items move over without being
-- re-encrypted (their AAD never named the account). Shared vaults get a random
-- id and a random key, sealed to each member's X25519 public key.
PRAGMA defer_foreign_keys = true;

CREATE TABLE vault (
  id          TEXT PRIMARY KEY,                    -- personal: = account.id; shared: client-generated
  kind        TEXT NOT NULL CHECK (kind IN ('personal', 'shared')),
  created_at  INTEGER NOT NULL
);

CREATE TABLE vault_member (
  vault_id           TEXT NOT NULL REFERENCES vault(id) ON DELETE CASCADE,
  account_id         TEXT NOT NULL REFERENCES account(id) ON DELETE CASCADE,
  role               TEXT NOT NULL CHECK (role IN ('owner', 'write', 'read')),
  -- shared: sealed to the member's public key, AAD "cap/v1/vault-key|<vault>|<account>".
  -- personal: NULL — the key is the account's VK (account.wrapped_vk and the passkey/recovery wraps).
  wrapped_vault_key  TEXT,
  created_at         INTEGER NOT NULL,
  PRIMARY KEY (vault_id, account_id)
);
CREATE INDEX vault_member_account ON vault_member(account_id);

INSERT INTO vault (id, kind, created_at) SELECT id, 'personal', created_at FROM account;
INSERT INTO vault_member (vault_id, account_id, role, wrapped_vault_key, created_at)
  SELECT id, id, 'owner', NULL, created_at FROM account;

-- item: the key becomes (vault_id, id); seq becomes a per-vault change counter.
-- account_id stays as the last writer.
CREATE TABLE item_v6 (
  vault_id    TEXT NOT NULL REFERENCES vault(id) ON DELETE CASCADE,
  id          TEXT NOT NULL,                       -- client-generated
  account_id  TEXT,                                -- last writer
  revision    INTEGER NOT NULL,                    -- bound into the body AAD
  seq         INTEGER NOT NULL,                    -- per-vault change counter, sync cursor
  wrapped_ik  TEXT,                                -- NULL for tombstones
  body        TEXT,                                -- NULL for tombstones
  updated_at  INTEGER NOT NULL,
  deleted_at  INTEGER,
  PRIMARY KEY (vault_id, id)
);
INSERT INTO item_v6 (vault_id, id, account_id, revision, seq, wrapped_ik, body, updated_at, deleted_at)
  SELECT account_id, id, account_id, revision, seq, wrapped_ik, body, updated_at, deleted_at FROM item;
DROP TABLE item;
ALTER TABLE item_v6 RENAME TO item;
CREATE INDEX item_sync ON item(vault_id, seq);
