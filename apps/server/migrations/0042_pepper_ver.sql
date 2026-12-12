-- Audit T-15: PEPPER can be replaced (src/config.ts PEPPER_NEXT, docs/THREAT_MODEL.md "Replacing PEPPER").
--
-- pepper_ver: the pepper version auth_hash was made with. A sign-in with the right password moves it to the
-- newest version. recovery_pepper_ver: the same for recovery_auth_hash, moved when the recovery code is used
-- (a sign-in has the AK but not the RAK, so the two move separately).
-- Every hash made before this migration is version 1 (PEPPER with PEPPER_VER unset).
ALTER TABLE account ADD COLUMN pepper_ver INTEGER NOT NULL DEFAULT 1;
ALTER TABLE account ADD COLUMN recovery_pepper_ver INTEGER NOT NULL DEFAULT 1;
