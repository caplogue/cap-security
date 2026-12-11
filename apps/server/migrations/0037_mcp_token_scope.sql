-- Audit T-05: remote MCP tokens get a lifetime and a scope.
-- expires_at NULL = no end (tokens made before this migration keep working as they did).
-- scope 'alias' = every tool (what a token could do before); 'read' = no create_alias.
ALTER TABLE mcp_token ADD COLUMN expires_at INTEGER;
ALTER TABLE mcp_token ADD COLUMN scope TEXT NOT NULL DEFAULT 'alias' CHECK (scope IN ('read', 'alias'));
