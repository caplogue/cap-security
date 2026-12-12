-- ASVS V6.3.3 (#1470): REQUIRE_SECOND_FACTOR. enroll_only = 1: the master password was right but the account has
-- no second step the server asks for; the session can only set one up (src/http.ts ENROLL_PATHS), then the
-- owner signs in again through the second step.
ALTER TABLE session ADD COLUMN enroll_only INTEGER NOT NULL DEFAULT 0;
