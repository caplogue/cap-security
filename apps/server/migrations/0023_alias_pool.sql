-- CAP SECURITY v0.43: the alias-domain pool (src/aliaspool.ts) and routed intake addresses.
--
-- alias_pool: letter subdomains of ALIAS_DOMAIN already turned on in Email Routing.
-- forward_domain.intake / route_rule_id: with per-address routing rules the intake address of a
-- forward domain needs its own rule, on a pool subdomain. NULL intake = the old fixed form
-- fwd-<token>@<ALIAS_DOMAIN> (a catch-all routes it). Times are milliseconds since the Unix epoch.

CREATE TABLE alias_pool (
  domain      TEXT PRIMARY KEY,
  created_at  INTEGER NOT NULL
);

ALTER TABLE forward_domain ADD COLUMN intake TEXT;
ALTER TABLE forward_domain ADD COLUMN route_rule_id TEXT;
CREATE UNIQUE INDEX forward_domain_intake ON forward_domain(intake);
