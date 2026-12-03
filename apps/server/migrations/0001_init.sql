-- CAP SECURITY v0.1 schema. The server stores ciphertext only.
-- Times are milliseconds since the Unix epoch.

CREATE TABLE account (
  id                   TEXT PRIMARY KEY,           -- client-generated, 128-bit base64url
  email                TEXT NOT NULL UNIQUE,       -- lower-cased
  kdf_m                INTEGER NOT NULL,           -- Argon2id memory (KiB)
  kdf_t                INTEGER NOT NULL,           -- Argon2id iterations
  kdf_p                INTEGER NOT NULL,           -- Argon2id parallelism
  salt                 TEXT NOT NULL,              -- base64url
  auth_hash            TEXT NOT NULL,              -- hex SHA-256(AK || pepper)
  wrapped_vk           TEXT NOT NULL,              -- AES-GCM(KEK, VK, "cap/v1/vk|<id>")
  recovery_wrapped_vk  TEXT,                       -- AES-GCM(RK, VK, "cap/v1/vk|<id>")
  public_key           TEXT,                       -- X25519 (v0.7+)
  wrapped_private_key  TEXT,                       -- (v0.7+)
  created_at           INTEGER NOT NULL
);

CREATE TABLE session (
  token_hash    TEXT PRIMARY KEY,                  -- hex SHA-256(token)
  account_id    TEXT NOT NULL REFERENCES account(id) ON DELETE CASCADE,
  created_at    INTEGER NOT NULL,
  last_seen_at  INTEGER NOT NULL,
  ip            TEXT,
  ua            TEXT
);
CREATE INDEX session_account ON session(account_id);

CREATE TABLE item (
  account_id  TEXT NOT NULL REFERENCES account(id) ON DELETE CASCADE,
  id          TEXT NOT NULL,                       -- client-generated
  revision    INTEGER NOT NULL,                    -- bound into the body AAD
  seq         INTEGER NOT NULL,                    -- per-account change counter, sync cursor
  wrapped_ik  TEXT,                                -- NULL for tombstones
  body        TEXT,                                -- NULL for tombstones
  updated_at  INTEGER NOT NULL,
  deleted_at  INTEGER,                             -- tombstone for sync
  PRIMARY KEY (account_id, id)
);
CREATE INDEX item_sync ON item(account_id, seq);

CREATE TABLE passkey (
  credential_id  TEXT PRIMARY KEY,
  account_id     TEXT NOT NULL REFERENCES account(id) ON DELETE CASCADE,
  public_key     TEXT NOT NULL,
  sign_count     INTEGER NOT NULL DEFAULT 0,
  prf_salt       TEXT NOT NULL,
  wrapped_vk     TEXT NOT NULL,                    -- AES-GCM(PK, VK)
  created_at     INTEGER NOT NULL
);

CREATE TABLE alias (
  id           TEXT PRIMARY KEY,
  account_id   TEXT NOT NULL REFERENCES account(id) ON DELETE CASCADE,
  address      TEXT NOT NULL UNIQUE,
  commitment   TEXT NOT NULL,                      -- SHA-256(alias || site || nonce)
  created_at   INTEGER NOT NULL,
  disabled_at  INTEGER
);

-- No secrets and no item ids in this table.
CREATE TABLE audit (
  id          INTEGER PRIMARY KEY AUTOINCREMENT,
  account_id  TEXT,
  at          INTEGER NOT NULL,
  kind        TEXT NOT NULL,
  ip          TEXT
);
CREATE INDEX audit_account ON audit(account_id, at);

-- Failed-login counters for rate limiting (key = "e:<sha256(email)>|<ip>" or "ip:<ip>").
CREATE TABLE login_limit (
  key           TEXT PRIMARY KEY,
  window_start  INTEGER NOT NULL,
  failures      INTEGER NOT NULL
);
