-- #568: World ID as one more second step of a master-password sign-in (src/worldid.ts).
-- Only next to a security key (an account with no key cannot turn it on; the last key cannot go while it is on).

-- The nullifier World ID gave for this account and the action (cap-security-2fa): a 256-bit number kept as
-- a decimal string. The same person and action give the same value every time; a sign-in passes only when
-- it matches. NULL = World ID is off. Nothing else about the person is kept.
ALTER TABLE account ADD COLUMN worldid_nullifier TEXT;
-- which credential it was enabled with ('orb' | 'proof_of_human' | 'selfie'), for the settings screen
ALTER TABLE account ADD COLUMN worldid_kind TEXT;
ALTER TABLE account ADD COLUMN worldid_at INTEGER;

-- The nonce of the signed request (rp_context) handed out for this pending sign-in; used once.
ALTER TABLE login_pending ADD COLUMN wid_nonce TEXT;
