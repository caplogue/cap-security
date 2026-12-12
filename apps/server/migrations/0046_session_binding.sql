-- Audit T-59 (#1384): sessions bound to the device. pub_jwk: the client's ECDSA P-256 public key (JWK) sent at
-- sign-in; bound = 1: every request of the session must carry x-cap-proof signed with its private half.
-- login_pending.pub_jwk: the key given with the password, used when the second step finishes (a poll by
-- anyone holding the challenge id still gets a session only the first device can use).
ALTER TABLE session ADD COLUMN pub_jwk TEXT;
ALTER TABLE session ADD COLUMN bound INTEGER NOT NULL DEFAULT 0;
ALTER TABLE login_pending ADD COLUMN pub_jwk TEXT;
