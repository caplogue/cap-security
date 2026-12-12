-- #1765 (audit T-60, docs/PQ_SHARING.md §3.5 phase 3): v1 off for shared vaults whose people all hold a v2 seal.
-- v1_off = 1 once a vault has at least two people and every member that is a person (account.service_owner IS NULL) holds an X-Wing seal
-- ("x2.") of the current vault key. It is set by the server after a vault create, member add, removal
-- or rotation (routes/members.ts flipV1Off) and never cleared: from then on the server refuses a v1
-- (X25519) seal for a person in that vault. Service accounts have no X-Wing key yet, so their seals
-- stay v1 and do not count (stated in THREAT_MODEL C12). A vault with only its owner stays open to
-- members on older apps: otherwise every vault an updated owner makes would refuse them from the start.
-- There is one seal per member (vault_member.wrapped_vault_key), so "deleting the v1 seals" of a vault is
-- the phase-2 rotation itself (it replaces them, key_gen + 1); what is left here is to mark the vaults
-- already there and to stop new v1 seals coming back.
ALTER TABLE vault ADD COLUMN v1_off INTEGER NOT NULL DEFAULT 0;

UPDATE vault SET v1_off = 1
WHERE kind = 'shared'
  AND (SELECT COUNT(*) FROM vault_member m JOIN account a ON a.id = m.account_id WHERE m.vault_id = vault.id AND a.service_owner IS NULL) >= 2
  AND NOT EXISTS (
    SELECT 1 FROM vault_member m JOIN account a ON a.id = m.account_id
    WHERE m.vault_id = vault.id AND a.service_owner IS NULL
      AND (m.wrapped_vault_key IS NULL OR substr(m.wrapped_vault_key, 1, 3) <> 'x2.')
  );
