-- #1628 machine keys (1Password service accounts for one computer): a service account of kind 'machine'
-- opens one shared vault, read only. Its session may only read (GET /api/vaults, /api/sync, attachments) and
-- sign out; every write is 403 (MACHINE_PATHS in src/http.ts). service_last_ip: where it last signed in,
-- shown to its owner next to service_last_used_at so a key used from an unexpected place is noticed.
ALTER TABLE account ADD COLUMN service_kind TEXT CHECK (service_kind IS NULL OR service_kind = 'machine');
ALTER TABLE account ADD COLUMN service_last_ip TEXT;
