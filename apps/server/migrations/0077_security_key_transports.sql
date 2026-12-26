-- How a second-step security key is reached (JSON array, '' = not known: added before this column).
-- Sent back as allowCredentials[].transports: without it Chrome on Android never gets to the key (src/transports.ts).
ALTER TABLE security_key ADD COLUMN transports TEXT NOT NULL DEFAULT '';
