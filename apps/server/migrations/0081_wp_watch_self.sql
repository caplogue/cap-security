-- #4766 The hourly look at watched WordPress sites runs through the Worker's own fetch side (placement: Osaka),
-- because a scheduled handler runs anywhere in the world and Japanese hosts (XServer by default) refuse
-- /wp-login.php from abroad with a 403.
-- internal_ticket: a one-time ticket the scheduled handler writes just before it calls the internal route through
--   the SELF binding. Only its SHA-256 is stored; the route deletes it when it is used. Nobody outside can make one.
CREATE TABLE internal_ticket (
  hash       TEXT PRIMARY KEY,
  purpose    TEXT NOT NULL,
  expires_at INTEGER NOT NULL
);
-- wp_geo_block: how many looks in a row a page was refused by the host's foreign-IP rule (not a change, not an
--   outage of the site). The row goes away with the next look that gets the page. told_at: the owner was told once.
CREATE TABLE wp_geo_block (
  site_id  TEXT NOT NULL,
  page     TEXT NOT NULL,
  host     TEXT NOT NULL,
  n        INTEGER NOT NULL DEFAULT 0,
  first_at INTEGER NOT NULL,
  last_at  INTEGER NOT NULL,
  told_at  INTEGER,
  PRIMARY KEY (site_id, page)
);
