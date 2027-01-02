-- #5728 (EU CRA Annex I (2)(l)): the person turned the audit log of their own account off (Security > Signed-in
-- devices). 1 = only the kinds in src/http.ts AUDIT_ALWAYS are written for this account (failures and refusals,
-- payments, the operator's actions, recovery, the switch itself, what other people rely on); see docs/LOGGING.md.
ALTER TABLE account ADD COLUMN audit_off INTEGER NOT NULL DEFAULT 0;
