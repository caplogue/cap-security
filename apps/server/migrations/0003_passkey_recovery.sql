-- v0.1: passkey unlock (WebAuthn PRF) and recovery-code reset.

-- hex SHA-256(RAK || pepper); RAK = HKDF(recovery code, "cap/v1/recovery-auth").
-- NULL = this account cannot use the recovery reset.
ALTER TABLE account ADD COLUMN recovery_auth_hash TEXT;

-- One-time WebAuthn challenges (5 minutes).
CREATE TABLE webauthn_challenge (
  id          TEXT PRIMARY KEY,                    -- random, base64url
  kind        TEXT NOT NULL,                       -- 'register' | 'login'
  account_id  TEXT,                                -- register: the signed-in account; login: NULL until verified
  email       TEXT,                                -- login: the email the options were asked for
  challenge   TEXT NOT NULL,                       -- base64url
  prf_salts   TEXT NOT NULL,                       -- JSON {credential_id: salt}
  expires_at  INTEGER NOT NULL
);
CREATE INDEX webauthn_challenge_exp ON webauthn_challenge(expires_at);
