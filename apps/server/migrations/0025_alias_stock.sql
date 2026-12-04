-- CAP SECURITY: ready-made relayed aliases (src/aliasstock.ts).
-- alias_stock: addresses on the alias pool whose Email Routing rule already exists, owned by nobody.
-- A new alias takes one, so it does not wait for the Cloudflare API. Times are milliseconds since the Unix epoch.

CREATE TABLE alias_stock (
  address        TEXT PRIMARY KEY,
  route_rule_id  TEXT NOT NULL,
  created_at     INTEGER NOT NULL
);
