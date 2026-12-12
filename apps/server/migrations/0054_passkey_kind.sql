-- #1655: a passkey that unlocks the vault is either this device's own authenticator (Windows Hello,
-- Touch ID, a phone's screen lock: 'platform') or a removable security key such as a YubiKey over
-- USB or NFC ('security_key'). Decided at registration from the response's authenticatorAttachment
-- and transports (src/routes/passkeys.ts passkeyKind). Rows from before are all 'platform'.
-- transports: the JSON array the authenticator reported (usb, nfc, ble, hybrid, internal), or ''.
ALTER TABLE passkey ADD COLUMN kind TEXT NOT NULL DEFAULT 'platform';
ALTER TABLE passkey ADD COLUMN transports TEXT NOT NULL DEFAULT '';
