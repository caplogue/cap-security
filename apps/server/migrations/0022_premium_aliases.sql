-- CAP SECURITY v0.42: yearly Premium (2026-12-03). Two additions for email aliases.
--
-- alias.kind: 'relay' = mail reaches this server and is forwarded (Premium on the hosted
-- service; leak detection). 'own' = an address the app generated on the user's own mail
-- (plus-addressing or their own catch-all); mail never reaches this server, the row only
-- remembers that the address is taken and which item it belongs to (free, everyone).
--
-- forward_domain: the second way to bring a domain. MX stays with the user's own mail
-- provider; they prove the domain with a TXT record and forward its catch-all to the intake
-- address fwd-<token>@<ALIAS_DOMAIN>. Mail arriving there is matched to an alias by its
-- To/Cc headers. Times are milliseconds since the Unix epoch.

ALTER TABLE alias ADD COLUMN kind TEXT NOT NULL DEFAULT 'relay';

CREATE TABLE forward_domain (
  domain        TEXT PRIMARY KEY,
  account_id    TEXT NOT NULL,
  token         TEXT NOT NULL UNIQUE,   -- 16 hex; in the TXT value and the intake address
  status        TEXT NOT NULL,          -- 'pending' | 'active'
  created_at    INTEGER NOT NULL,
  verified_at   INTEGER,
  checked_at    INTEGER,
  last_mail_at  INTEGER,
  last_error    TEXT
);
CREATE INDEX forward_domain_account ON forward_domain(account_id);
