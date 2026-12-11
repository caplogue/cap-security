-- The audit log as a keyed chain (src/auditchain.ts). Used only when the secret AUDIT_KEY is set.
-- prev_mac / mac chain the rows; a_mac / i_mac cover the account id and the address so that
-- those two can be erased later (retention, account deletion) without breaking the chain.
ALTER TABLE audit ADD COLUMN prev_mac TEXT;
ALTER TABLE audit ADD COLUMN mac TEXT;
ALTER TABLE audit ADD COLUMN a_mac TEXT;
ALTER TABLE audit ADD COLUMN i_mac TEXT;

-- Where verification starts: the last row deleted by retention (or, at first, the last row
-- written before the chain existed: older rows are not checked). One row.
CREATE TABLE audit_anchor (
  id       INTEGER PRIMARY KEY CHECK (id = 1),
  last_id  INTEGER NOT NULL,
  mac      TEXT NOT NULL
);
INSERT INTO audit_anchor (id, last_id, mac) SELECT 1, COALESCE(MAX(id), 0), '' FROM audit;
