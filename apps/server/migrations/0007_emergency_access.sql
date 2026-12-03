-- v0.7: emergency access (docs/DESIGN.md §2, §4; THREAT_MODEL.md C11, A21).
--
-- The grantor's device seals the grantor's VK to the grantee's X25519 public key
-- (AAD "cap/v1/emergency-vk|<grantor>|<grantee>") and stores it here. The server
-- returns wrapped_vk to the grantee only once access is granted: the grantor
-- approved, or the grantee requested and wait_days passed by the server's clock
-- without the grantor rejecting. The server never sees the VK.
CREATE TABLE emergency_access (
  id            TEXT PRIMARY KEY,                    -- client-generated
  grantor_id    TEXT NOT NULL REFERENCES account(id) ON DELETE CASCADE,
  grantee_id    TEXT NOT NULL REFERENCES account(id) ON DELETE CASCADE,
  access        TEXT NOT NULL CHECK (access IN ('view', 'takeover')),
  wait_days     INTEGER NOT NULL CHECK (wait_days BETWEEN 1 AND 90),
  wrapped_vk    TEXT NOT NULL,                       -- sealed to the grantee; never the VK itself
  status        TEXT NOT NULL CHECK (status IN ('idle', 'requested', 'approved')),
  requested_at  INTEGER,                             -- server time of the grantee's request
  created_at    INTEGER NOT NULL,
  UNIQUE (grantor_id, grantee_id),
  CHECK (grantor_id <> grantee_id)
);
CREATE INDEX emergency_access_grantee ON emergency_access(grantee_id);
