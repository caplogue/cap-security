-- #1762 (audit T-60, docs/PQ_SHARING.md §3.4): authenticated key upgrade for emergency access.
-- grantee_pin: the grantee's v1 public key the grantor sealed to (from the contact code), wrapped by
--   the grantor's VK with AAD "cap/v2/emergency-pin|<grantor>|<grantee>". The server cannot read or
--   swap it unnoticed; the grantor's device checks the upgrade tag against it. NULL for rows made
--   before this (their grantor is asked for a new code instead).
ALTER TABLE emergency_access ADD COLUMN grantee_pin TEXT;
-- upgrade_pk2 / upgrade_tag: the grantee's X-Wing public key and its tag
--   HMAC(HKDF(X25519(sk1_grantee, pk1_grantor) ∥ pk1_grantee ∥ pk1_grantor, "cap/v2/upgrade"), ...)
--   written by the grantee; the grantor re-seals the VK to upgrade_pk2 once the tag verifies.
ALTER TABLE emergency_access ADD COLUMN upgrade_pk2 TEXT;
ALTER TABLE emergency_access ADD COLUMN upgrade_tag TEXT;
