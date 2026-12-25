-- #3103 AI guard: what the person did with a paste that had findings (src/cloud/routes/aiguard.ts).
-- Next to aiguard_count (0068): per company, person, day, AI site, kind and outcome, a number only.
-- outcome: redacted (pasted with placeholders) | pasted (as it was) | cancelled (gave up) | blocked (the
-- company's rule took "paste as is" away and the person did not paste). No column can hold the text.
-- (0069 is #3101's vault_loan.)
CREATE TABLE aiguard_outcome (
  owner_id  TEXT NOT NULL REFERENCES account(id) ON DELETE CASCADE,
  member_id TEXT NOT NULL REFERENCES account(id) ON DELETE CASCADE,
  day       TEXT NOT NULL,   -- YYYY-MM-DD (UTC)
  site      TEXT NOT NULL,   -- chatgpt | gemini | claude | copilot
  kind      TEXT NOT NULL,   -- a REDACT_KINDS value
  outcome   TEXT NOT NULL,   -- AIGUARD.outcomes
  n         INTEGER NOT NULL,
  PRIMARY KEY (owner_id, member_id, day, site, kind, outcome)
);
