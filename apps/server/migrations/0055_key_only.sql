-- #1656: key-only mode. With key_only = 1 the account's password-wrapped vault key (account.wrapped_vk) is
-- emptied: the master password alone cannot open the vault, even with a copy of the server's data. What
-- opens it is a passkey whose PRF wraps the vault key (in practice two security keys, kind 'security_key')
-- or the paper recovery code (recovery_wrapped_vk). Turned on and off in src/routes/keyonly.ts.
ALTER TABLE account ADD COLUMN key_only INTEGER NOT NULL DEFAULT 0;
