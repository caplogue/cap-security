-- v1.1 service accounts (1Password-style): a token for the command line, the local MCP or CI that opens only the
-- shared vaults its owner gave it. A service account is an account row with no password and no personal vault:
-- email = sa.<id>@service.invalid, wrapped_vk = '', wrapped_private_key = '-' (never set: the private key is
-- derived from the token on the machine that runs it). It is a member of the vaults it was given, so removing it
-- rotates the vault key like any member. service_key_seal: its public key wrapped by the owner's VK, which the
-- owner's device checks before giving it another vault (the server cannot swap the key).
ALTER TABLE account ADD COLUMN service_owner TEXT;          -- NULL = a person
ALTER TABLE account ADD COLUMN service_name TEXT;
ALTER TABLE account ADD COLUMN service_key_seal TEXT;
ALTER TABLE account ADD COLUMN service_expires_at INTEGER;  -- NULL = no end
ALTER TABLE account ADD COLUMN service_last_used_at INTEGER;
CREATE INDEX account_service_owner ON account(service_owner) WHERE service_owner IS NOT NULL;
