-- #1671: the list of sites that accept passkeys (2factorauth/passkeys, CC BY 4.0), fetched once a day.
-- One row; the whole list is handed to clients, which match their items' URLs on the device.
CREATE TABLE IF NOT EXISTS passkey_sites (
  id INTEGER PRIMARY KEY CHECK (id = 1),
  -- SHA-256 (hex) of `body`: the same upstream content is not written again
  sha TEXT NOT NULL,
  -- when `body` last changed (ms)
  updated_at INTEGER NOT NULL,
  -- JSON: { "<domain>": { "login": bool, "mfa": bool, "doc"?: "https://…" } }
  body TEXT NOT NULL
);
