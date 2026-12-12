-- ASVS V8.2.4 (#1483): the country the session signed in from (cf-ipcountry; "onion" through the relay). A sensitive
-- call from another country or another User-Agent than the session's asks for the master password again
-- (src/http.ts stepUp). NULL for sessions made before this: only the User-Agent is compared for them.
ALTER TABLE session ADD COLUMN country TEXT;
