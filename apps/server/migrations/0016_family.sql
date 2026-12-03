-- v0.24 (cloud edition): the family plan. The account that pays (owner) adds up
-- to FAMILY.seats - 1 other accounts; while the owner's family plan holds, each of
-- them gets the family plan's limits on its own account. Vaults stay separate:
-- nothing is shared by being in a family (shared vaults do that).
-- A member's own row in account_plan, if any, is not touched.
CREATE TABLE family_member (
  member_id TEXT PRIMARY KEY REFERENCES account(id) ON DELETE CASCADE,
  owner_id TEXT NOT NULL REFERENCES account(id) ON DELETE CASCADE,
  joined_at INTEGER NOT NULL
);
CREATE INDEX family_member_owner ON family_member(owner_id);

-- One-time codes the owner hands out (only the SHA-256 is stored).
CREATE TABLE family_invite (
  id TEXT PRIMARY KEY,
  code_hash TEXT NOT NULL UNIQUE,
  owner_id TEXT NOT NULL REFERENCES account(id) ON DELETE CASCADE,
  created_at INTEGER NOT NULL,
  expires_at INTEGER NOT NULL
);
CREATE INDEX family_invite_owner ON family_invite(owner_id);

-- The plan the next renewal charges (a move to a cheaper plan waits for it).
ALTER TABLE account_plan ADD COLUMN next_plan TEXT;
