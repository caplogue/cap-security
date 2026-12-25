-- #3493: the support desk's first answer by AI (src/cloud/support-ai.ts). The default mode is "draft": the AI's answer
-- waits on the ticket for the operator (admin API) and is never shown to the user. Only "auto" writes it as staff.
-- support_ai_log keeps what was decided and why (never the text): it also counts the day's AI calls (capGuard).
ALTER TABLE support_ticket ADD COLUMN ai_draft TEXT;      -- the AI's answer, for the operator (null: none)
ALTER TABLE support_ticket ADD COLUMN ai_cites TEXT;      -- JSON array: the sources / contract fields it used
ALTER TABLE support_ticket ADD COLUMN ai_decision TEXT;   -- 'auto' | 'draft' | 'handoff' | 'blocked'
CREATE TABLE support_ai_log (
  id          TEXT PRIMARY KEY,
  ticket_id   TEXT NOT NULL REFERENCES support_ticket(id) ON DELETE CASCADE,
  decision    TEXT NOT NULL,
  route       TEXT,                   -- provider ('wai', 'claude') or null when the AI was not called
  model       TEXT,
  reasons     TEXT,                   -- JSON array of codes (block:card, unknown_amount:500, intent:refund…)
  at          INTEGER NOT NULL
);
CREATE INDEX support_ai_log_at ON support_ai_log (at);
