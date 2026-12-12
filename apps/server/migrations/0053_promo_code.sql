-- #1576: codes that open Premium for a number of days, for anyone who has one (a campaign, a partner, a support group).
-- Only the SHA-256 of a code is kept; the code itself is shown once when it is made (POST /api/admin/promo-codes).
-- On purpose there is no column for a country, a group, a note or anything about who the code was given to: the
-- operator keeps that outside the server, so the server cannot say which group or country a user came through.
CREATE TABLE promo_code (
  id          TEXT PRIMARY KEY,
  code_hash   TEXT NOT NULL UNIQUE,
  days        INTEGER NOT NULL,
  max_uses    INTEGER NOT NULL,
  used_count  INTEGER NOT NULL DEFAULT 0,
  expires_at  INTEGER NOT NULL,
  created_at  INTEGER NOT NULL,
  revoked_at  INTEGER
);
-- One account uses one code once (the primary key). Removed with the account (src/routes/account.ts removeAccount).
CREATE TABLE promo_use (
  code_id     TEXT NOT NULL,
  account_id  TEXT NOT NULL,
  used_at     INTEGER NOT NULL,
  PRIMARY KEY (code_id, account_id)
);
CREATE INDEX promo_use_account ON promo_use (account_id);
