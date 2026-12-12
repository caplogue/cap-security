-- ASVS V12.3.5 (#1487): a relay push (POST /api/internal/xmr and /zec) is signed with a shared key and a time, but the
-- same signed request could be sent again inside the time window. Each accepted signature is kept here until it is
-- older than the window, and the same signature again is refused (401 "replayed"). src/cloud/pushed.ts claimPush.
CREATE TABLE push_seen (
  sig  TEXT PRIMARY KEY,
  at   INTEGER NOT NULL
);
CREATE INDEX push_seen_at ON push_seen (at);
