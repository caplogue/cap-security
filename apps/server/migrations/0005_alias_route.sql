-- Id of the per-alias Email Routing rule, when the server creates one
-- (ALIAS_ROUTE_* set: a subdomain alias domain has no catch-all).
-- NULL = no rule yet, or the domain is served by an apex catch-all.
ALTER TABLE alias ADD COLUMN route_rule_id TEXT;
