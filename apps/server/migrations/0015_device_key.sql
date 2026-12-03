-- v0.22: the account mixes a device key (kept only on the user's devices) into
-- the master key. The server only stores that it does, to tell prelogin.
ALTER TABLE account ADD COLUMN device_key INTEGER NOT NULL DEFAULT 0;
