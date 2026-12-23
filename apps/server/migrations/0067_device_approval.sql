-- #2697: the local MCP (cap-mcp) asks the owner's phone to approve an unlock or a fill
-- (docs/PHONE_APPROVAL.md). The server only relays: `request` is signed by the computer and holds no secret;
-- `answer` is sealed to the computer (unlock) or an HMAC under a vault-key-derived key (fill).
CREATE TABLE device_approval (
  id          TEXT PRIMARY KEY,        -- random, 128 bit
  account_id  TEXT NOT NULL REFERENCES account(id) ON DELETE CASCADE,
  token_hash  TEXT NOT NULL,           -- the asking session: only it reads the answer or takes the request back
  request     TEXT NOT NULL,           -- JSON (approve.ts ApprovalRequest)
  created_at  INTEGER NOT NULL,
  expires_at  INTEGER NOT NULL,
  status      TEXT NOT NULL DEFAULT 'pending',  -- pending | approved | denied
  answer      TEXT                     -- JSON (approve.ts ApprovalAnswer)
);
CREATE INDEX device_approval_account ON device_approval (account_id, expires_at);
