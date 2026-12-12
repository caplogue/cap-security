-- Audit T-11 (v0.x): the recovery reset makes a new VK for the personal vault.
--
-- recovery_stage: re-wrapped item keys sent ahead of the reset by an account with too many items
-- for one request (POST /api/recovery/stage, checked by the recovery code). Nothing in the vault
-- changes until /api/recovery/reset applies them together with the rest, in one batch.
-- emergency_access.stale: the sealed VK a trusted contact holds is the old one; the grantor has to
-- name the contact again (the server cannot re-seal). The grantee is not handed the old key.
CREATE TABLE recovery_stage (
  account_id  TEXT NOT NULL REFERENCES account(id) ON DELETE CASCADE,
  id          TEXT NOT NULL,
  key_gen     INTEGER NOT NULL,                    -- the personal vault's key_gen the stage was made against
  revision    INTEGER NOT NULL,
  wrapped_ik  TEXT NOT NULL,                       -- the item key wrapped under the NEW VK
  created_at  INTEGER NOT NULL,
  PRIMARY KEY (account_id, id)
);

ALTER TABLE emergency_access ADD COLUMN stale INTEGER NOT NULL DEFAULT 0;
