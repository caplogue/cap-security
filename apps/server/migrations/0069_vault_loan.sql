-- #3101 lending a privileged account (src/cloud/routes/loans.ts, plan-cloud-w02-w03.md §1.2).
-- The crypto does not change: a loan is the existing "add a read member" with an end and a record.

-- Vaults their owner marked as lendable. label is plain text (the vault's own name is encrypted and the
-- server cannot read it): the screen says "a name the operator can see".
CREATE TABLE vault_lend (
  vault_id    TEXT PRIMARY KEY REFERENCES vault(id) ON DELETE CASCADE,
  label       TEXT NOT NULL,
  max_minutes INTEGER NOT NULL,
  created_by  TEXT NOT NULL REFERENCES account(id) ON DELETE CASCADE,
  created_at  INTEGER NOT NULL
);

-- One request and what became of it. While state = 'active' the borrower has a read row in vault_member.
CREATE TABLE vault_loan (
  id            TEXT PRIMARY KEY,
  vault_id      TEXT NOT NULL REFERENCES vault(id) ON DELETE CASCADE,
  borrower_id   TEXT NOT NULL REFERENCES account(id) ON DELETE CASCADE,
  reason        TEXT NOT NULL,
  minutes       INTEGER NOT NULL,
  state         TEXT NOT NULL CHECK (state IN ('requested', 'active', 'returned', 'expired', 'denied', 'cancelled')),
  requested_at  INTEGER NOT NULL,
  decided_by    TEXT,
  decided_at    INTEGER,
  expires_at    INTEGER,
  ended_at      INTEGER,
  rotated_at    INTEGER,
  pw_changed_at INTEGER
);
CREATE INDEX vault_loan_vault ON vault_loan(vault_id, state);
CREATE INDEX vault_loan_borrower ON vault_loan(borrower_id, state);
CREATE INDEX vault_loan_due ON vault_loan(state, expires_at);
-- one open (requested or active) loan per person and vault
CREATE UNIQUE INDEX vault_loan_open ON vault_loan(vault_id, borrower_id) WHERE state IN ('requested', 'active');

-- 1 = a loan ended: the owner's device should rotate the vault key (members.ts /rotate clears it).
ALTER TABLE vault ADD COLUMN rotate_due INTEGER NOT NULL DEFAULT 0;
