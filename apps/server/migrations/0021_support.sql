-- CAP SECURITY v0.41: the support desk. A signed-in user writes to the operator
-- from the app; the operator answers through the admin API (bearer ADMIN_TOKEN);
-- the thread is read in the app. Messages are plain text the user typed, not
-- vault data: the app warns not to paste passwords. Deleting the account deletes
-- its requests. Times are milliseconds since the Unix epoch.

CREATE TABLE support_ticket (
  id          TEXT PRIMARY KEY,
  account_id  TEXT NOT NULL,
  subject     TEXT NOT NULL,
  status      TEXT NOT NULL,          -- 'open' (waiting for the operator) | 'answered' | 'closed'
  created_at  INTEGER NOT NULL,
  updated_at  INTEGER NOT NULL
);
CREATE INDEX support_ticket_account ON support_ticket(account_id, updated_at);
CREATE INDEX support_ticket_status ON support_ticket(status, updated_at);

CREATE TABLE support_msg (
  id          TEXT PRIMARY KEY,
  ticket_id   TEXT NOT NULL,
  account_id  TEXT NOT NULL,          -- the ticket's owner, so the account removal can delete by it
  author      TEXT NOT NULL,          -- 'user' | 'staff'
  body        TEXT NOT NULL,
  created_at  INTEGER NOT NULL
);
CREATE INDEX support_msg_ticket ON support_msg(ticket_id, created_at);
CREATE INDEX support_msg_account ON support_msg(account_id);
