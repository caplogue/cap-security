-- #1759 (audit T-60, docs/PQ_SHARING.md §2.1 / §4 task 3): the account's second key pair, X-Wing
-- (ML-KEM-768 + X25519). Both NULL until the account's device uploads them once
-- (PUT /api/account/keys/v2; 409 afterwards). The v1 X25519 pair stays: old seals need it.
-- X-Wing public key, 1,216 bytes in base64url (1,622 characters), in clear: others seal to it
ALTER TABLE account ADD COLUMN public_key_v2 TEXT;
-- the 32-byte X-Wing seed wrapped by the personal vault key, AAD "cap/v2/sk|<account id>"
ALTER TABLE account ADD COLUMN wrapped_private_key_v2 TEXT;
