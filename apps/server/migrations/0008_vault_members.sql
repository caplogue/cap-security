-- v0.8: shared vault members (docs/DESIGN.md §2, §4; THREAT_MODEL.md "Sharing").
--
-- key_gen counts the shared vault key (SVK) rotations. Removing a member makes
-- the owner's device pick a new SVK, seal it to every remaining member and
-- re-wrap every item key; the server applies that in one transaction and bumps
-- key_gen. An item write must name the key_gen its IK was wrapped under, so a
-- write made with the old key after a rotation is refused (409) instead of
-- leaving an item the remaining members could open but the removed one could too.
ALTER TABLE vault ADD COLUMN key_gen INTEGER NOT NULL DEFAULT 0;
