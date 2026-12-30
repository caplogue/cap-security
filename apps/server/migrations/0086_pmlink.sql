-- #5396: an operator's own task list (src/cloud/pmlink.ts). Used only when PM, PM_SVC_KEY and PM_ACCOUNTS are set;
-- a self-hosted server without them never writes here.
-- pmlink_item: what was handed to the task list (never twice), and when it was closed again.
CREATE TABLE pmlink_item (
  kind       TEXT NOT NULL,      -- approval | loan | notice
  ref        TEXT NOT NULL,      -- admin_approval.id | vault_loan.id | pm_notice.id
  task_id    INTEGER,
  created_at INTEGER NOT NULL,
  closed_at  INTEGER,
  PRIMARY KEY (kind, ref)
);
-- pm_notice: a "new way into the account" mail (src/notify.ts) of an account in PM_ACCOUNTS, kept so that it can
-- become a task and be closed with "it was me" (ack_at; the link's token is an HMAC of the id under PM_SVC_KEY, nothing stored). No address or device: only what kind and when.
CREATE TABLE pm_notice (
  id         INTEGER PRIMARY KEY AUTOINCREMENT,
  account_id TEXT NOT NULL REFERENCES account(id) ON DELETE CASCADE,
  kind       TEXT NOT NULL,
  created_at INTEGER NOT NULL,
  ack_at     INTEGER
);
CREATE INDEX pm_notice_open ON pm_notice (ack_at, id);
