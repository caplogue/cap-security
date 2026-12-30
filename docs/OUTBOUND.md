# Outbound connections and heavy work

This page is the configuration the server follows for every service it talks to (OWASP ASVS 5.0
V13.1.2, V13.1.3, V13.2.6) and the list of its time-consuming work with how each is kept from
hurting availability (V15.1.3).

The numbers in the first table are `OUTBOUND` in `apps/server/src/outbound.ts`. Every HTTP call the
server makes goes through `outFetch()` / `out()` there; `apps/server/test/outbound.unit.test.ts`
fails when a raw `fetch()` appears anywhere else in `apps/server/src`, when this table and the code
disagree, or when the timeout and retry behaviour below does not hold.

## Rules for every HTTP service

- **Timeout**: each try is cut with `AbortSignal.timeout(timeoutMs)` (a caller's own signal still
  applies). A cut try throws `"<service>: no answer within N ms"`; the caller's failure path runs
  (see "When it fails").
- **Retries**: only for `GET`/`HEAD`, at most `retries` extra tries, only after a network error, a
  timeout, or HTTP 429/502/503/504. The wait before try *n* is `backoff × 2^(n-1)` plus 0–50 % random
  jitter. `POST`/`PUT`/`PATCH`/`DELETE` are never retried here: a charge, a mail, a route rule must
  not be done twice. The cron that made them tries again on its next run (5 minutes or a day later).
- **Release**: a response that is retried has its body cancelled first, so the connection is
  returned before the next try. Callers read or cancel every body they get.
- **Allowlist** (V13.2.5): a call goes only to a host in the service's "hosts in the code" column, or to a
  host the operator put in an environment variable (every `http(s)://host` in the Worker's vars and
  secrets is added by `loadConfig`), or, for `sso` only, the token and key endpoints the configured
  issuer publishes in its discovery document. The code's hosts must be `https`. Anything else throws
  `OutboundRefused` before a connection is made (so an address read from a request or a database row
  cannot make the server call an internal or unexpected host).
- **No redirects** (V15.3.2): every call is `redirect: "manual"`; a 3xx comes back as a not-ok answer
  and the caller's failure path runs. No service here needs a redirect followed.
- **Body cap**: an answer longer than "max body" (Content-Length first, then counted while reading)
  is refused with `"<service>: answer larger than N bytes"`.
- **Pause after failures** (V16.5.2, circuit breaker): after 5 failures in a row (network error,
  timeout, HTTP 5xx) to one host of one service, calls to that host throw at once for 30 s
  (`"<service>: paused after 5 failures in a row"`), then one call is let through again; any answer
  below 500 resets the count. The state is per Worker isolate (in memory), which is enough to keep
  one isolate's requests from each waiting out the timeout of a dead service.
- **Parallel connections**: a Worker invocation may hold 6 outbound connections open at once
  (Cloudflare Workers limit). Over 6, the runtime queues the next connection until one closes: no
  error, only waiting, still bounded by each call's timeout. The server keeps no pool of its own and
  calls outside services one after another; the only place two run at once is the backup copy of an
  attachment (read R2 + write Exoscale). The daily cron starts several jobs together
  (`ctx.waitUntil`: backup, alias stock, domains, forwards, domain sale, mails), which can briefly
  reach the 6 and queue.

## Services

| service | what | timeoutMs | retries | backoffMs | max body MB | hosts in the code | when it fails |
|---|---|---|---|---|---|---|---|
| `turnstile` | Cloudflare Turnstile siteverify (sign-up) | 5000 | 0 | 0 | 1 | `challenges.cloudflare.com` | sign-up refused (fail closed); the user tries again |
| `mail` | the mail API (sign-up codes, operator alerts, domain mails) | 10000 | 0 | 0 | 1 | `api.resend.com` | the request answers an error / the alert is logged; next cron run tries again |
| `relay` | the mail-sending API used by the alias relay (when `apiBase` is set; else the `send_email` binding) | 15000 | 0 | 0 | 1 | configured only | the send throws; the incoming message is rejected with a temporary failure and the sending server retries |
| `sso` | the company IdP (OIDC discovery and token) | 5000 | 1 | 200 | 1 | configured only | sign-in through SSO answers an error; password sign-in is unaffected |
| `access` | Cloudflare Access certificates (admin) | 5000 | 1 | 200 | 1 | `*.cloudflareaccess.com` | the admin request is refused (fail closed) |
| `cloudflare` | Cloudflare API (Email Routing rules, zones) | 10000 | 1 | 500 | 1 | `api.cloudflare.com` | alias / domain not turned on now; the 5-minute or daily cron tries again |
| `doh` | Cloudflare DNS over HTTPS (TXT, NS) | 5000 | 1 | 200 | 1 | `cloudflare-dns.com` | treated as "not found yet"; checked again on the next cron |
| `notify` | the support notification hook | 5000 | 0 | 0 | 1 | configured only | logged only; the ticket is still saved |
| `legal` | the legal pages fetched from the operator's site | 5000 | 1 | 200 | 2 | configured only | a redirect to the operator's site |
| `pro` | PRO: the customer's own site (watch and verify) | 10000 | 0 | 0 | 2 | configured only | the site is marked `error` and checked again next hour |
| `passkeys` | the list of sites that accept passkeys (2factorauth/passkeys, CC BY 4.0; daily, #1671) | 10000 | 1 | 500 | 4 | `passkeys-api.2fa.directory` | the stored list is kept; the next day's cron fetches again |
| `worldid` | World ID 4.0 proof verification (the World ID second step, #568) | 10000 | 0 | 0 | 1 | `developer.world.org` | that answer is refused (fail closed); the owner tries again or uses the security key |
| `push` | Web Push to the browser's push service, at the endpoint the browser gave when the owner turned on notifications (a computer asks to unlock or copy, #2704; the payload is encrypted to the browser and names only the computer) | 5000 | 0 | 0 | 1 | `fcm.googleapis.com`, `updates.push.services.mozilla.com`, `*.push.services.mozilla.com`, `*.notify.windows.com`, `web.push.apple.com` (a subscription to any other host is refused when it is saved) | no notification; the request still waits and shows when the vault is opened. 404/410 removes that subscription |
| `fcm` | the Android app's notifications (its WebView has no Web Push, #3646): an OAuth token for the Firebase project's service account (`FCM_SA`), then FCM HTTP v1 `messages:send`. The data holds only the payload encrypted to the app as for Web Push | 5000 | 0 | 0 | 1 | `oauth2.googleapis.com`, `fcm.googleapis.com` | no notification; the request still waits and shows when the vault is opened. An unregistered token removes that app's row |
| `logwatch` | the log watch the audit rows are forwarded to (`LOGWATCH_URL`, only with the secret `LOGWATCH_KEY`; the time, the kind, the address and an opaque account id of each row, never an e-mail address or anything from a vault) | 5000 | 0 | 0 | 1 | configured only | logged only; the audit row is already written, the cursor goes back and the next request or the daily cron sends the rows again |

`pro` fetches go through `watchFetch` (10 s, `redirect: "manual"`,
body capped at 2 MB). Its hosts are customers' own sites: intended functionality, limited to domains
whose owner proved control (DNS TXT or a well-known file) and checked once an hour.

Bindings (no HTTP connection of ours, the runtime manages them): D1 (`DB`), R2 (`FILES`), Email
(`send_email`). Their calls are awaited one at a time per request; a failure throws and the request
answers 500 (or the cron logs it and runs again).

## Time-consuming work

| work | where | why it is heavy | how it is kept bounded |
|---|---|---|---|
| vault sync | `GET /api/sync?since=` | every item changed since a cursor | pages of 500 (`SYNC_PAGE`); the client asks for the next page |
| first sync in a sign-in's answer (#3352) | the sign-in routes with `include` | the first page of every vault at once | at most `firstSyncRows` (2,000) item rows and `firstSyncVaults` (20) vaults; the rest get only `next` and are read page by page as above |
| attachments | `PUT/GET /api/attachments/:id` | encrypted file bodies | streamed to/from R2 (not held in memory); size and count limits per edition, reserved in one statement so parallel uploads cannot pass them; JSON bodies elsewhere ≤ 2 MB (`maxBodyBytes`) |
| audit chain verification | `GET /api/admin/audit/verify` (admins only) | reads the whole chain | pages of 1000 rows; sealing in the cron 200 at a time; admins only |
| PRO watch | 5-minute cron, `proTick` | fetches customers' pages | each site once an hour at a random minute; 10 s and 2 MB per fetch; only sites whose owner proved ownership |

A response is never built from more than one outside service in a row without a timeout, so a slow
service cannot keep a request open past the client's own timeout: no call a user can wait on takes
longer than 31 s with its retry (`test/outbound.unit.test.ts`). A hosted service lists its own longer
cron-only calls beside its code.
