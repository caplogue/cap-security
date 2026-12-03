-- CAP SECURITY v0.27: alias mail relayed through Email Sending (src/relay.ts).
-- With a relay the server can deliver to any inbox, so it first proves the user owns
-- the destination: a one-time link is mailed there and the user presses a button.
-- Self-hosted servers without a relay keep forward() and do not need this.
-- Times are milliseconds since the Unix epoch.

ALTER TABLE account ADD COLUMN alias_destination_verified_at INTEGER;  -- NULL = not proven (yet)
ALTER TABLE account ADD COLUMN alias_dest_token_hash TEXT;             -- hex SHA-256 of the pending link's token
ALTER TABLE account ADD COLUMN alias_dest_sent_at INTEGER;             -- when that link was mailed

CREATE INDEX account_alias_dest_token ON account(alias_dest_token_hash) WHERE alias_dest_token_hash IS NOT NULL;
