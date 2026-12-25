-- #3369 (点検 E-4): refused requests (401 and 403) per hour, status and route, a number only, so the hourly cron
-- can tell when one route is refused far more often than in the 7 days before (src/cloud/alert.ts refusalSpikeTick).
-- hour = floor(ms / 3 600 000). route = refusedRoute() of http.ts: ids, addresses and emails folded away. No column
-- holds an address or an account. Rows older than 8 days are deleted by the cron.
CREATE TABLE refused_hour (
  hour   INTEGER NOT NULL,
  status INTEGER NOT NULL,
  route  TEXT NOT NULL,
  n      INTEGER NOT NULL,
  PRIMARY KEY (hour, status, route)
);
