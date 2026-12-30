# Logging inventory

Every place the server records or sends what happened (OWASP ASVS 5.0 V16.1.1), and the rule that
it logs nowhere else (V16.2.3). `apps/server/test/logging-doc.unit.test.ts` fails when the code
writes audit rows from a file not listed here, uses a console method not listed here, or sends to a
log destination that is not in this table.

No log holds a master password, a vault key, an item, a token or a session id: the audit row is
`(account, time, kind, address)` and console lines carry error messages and counts.

| layer | what is recorded | format | where it is stored | used for | who can read it | kept |
|---|---|---|---|---|---|---|
| audit log | security events: sign-in and its failures, password and key changes, sessions ended, shares, admin actions, deletions (`kind`, over 120 kinds) | D1 table `audit` (`id, account_id, at, kind, ip`) with an HMAC chain (`prev_mac, mac, a_mac, i_mac`, `src/auditchain.ts`) | D1 `DB` of this Worker | incident review, operator alerts (counts), tamper check | the operator (Cloudflare account); `GET /api/admin/audit/verify` (admin `accounts`) shows only whether the chain holds | rows `AUDIT_RETENTION_DAYS` (default 396), the address `AUDIT_IP_DAYS` (default 90); a deleted account's rows lose `account_id` and `ip` |
| security events by count | ASVS V16.3.1–V16.3.3: refused requests on `/api/*` and `/mcp` by kind (`input_rejected` 400/413/415/422, `auth_rejected` 401, `access_denied` 403, `rate_limited` 429) per address and route; reads of vault contents (`data_read`: sync, item history, attachment, emergency) per account and route; MCP token sign-ins (`mcp_auth`, and every `mcp_auth_fail` / `mcp_auth_expired`). Never the request body or the data | audit rows written at the 1st, 10th, 100th, … event of one key in 15 minutes (counter `log:<kind>:<key>` in `login_limit`), so a flood is a few rows (`src/http.ts` `securityEvents`, `auditCounted`) | D1 `DB` | the same as the audit log | the same | the audit log's; counters a day |
| backup runs | each backup run: status, sizes, errors | D1 table `backup_run` (`detail` JSON) | D1 `DB` | backup health (`GET /api/ops/backup-health` signed with `BACKUP_WATCH_KEY`, admin `GET /api/admin/backup`) | the operator; admin `pro`; the backup watcher (status only) | no automatic deletion (one small row a day) |
| Worker console | errors (`console.error`), warnings (`console.warn`), cron summaries (`console.log`: counts only), and one request line per request (`console.log`: method, host, path, status, milliseconds; never the query string, headers, body or the address; `src/index.ts`), and one line per World ID check (`console.log`: which check refused or passed it, the names of the fields that came, the credential's name, the verify API's HTTP status and its code / detail text; never the proof, a nullifier, the nonce, the signal or the account; `src/worldid.ts`, `test/worldid-log.unit.test.ts`) | text lines (the request line is JSON) | Cloudflare Workers Logs of this Worker (`observability` in `wrangler.jsonc`, `invocation_logs` off so Cloudflare's own line with the full URL is not kept, and `redact_query_string` on so the request URL Cloudflare attaches to each line has no query); also live with `wrangler tail` | incident review: tracing what happened afterwards; debugging a failure | the Cloudflare account (Workers permission) | 7 days (Workers Logs) |
| operator alerts | failed sign-in spikes, admin API calls, new entries (counts per kind), backup failures, PRO and payment notices | plain-text mail | the `send_email` binding or `OPS_ALERT_API` (`mail` in OUTBOUND.md) to `OPS_ALERT_TO` | the operator notices an attack or a failure | the mailbox of `OPS_ALERT_TO` | the mailbox's own policy |
| support notice | "a request is waiting" and the ticket id (never the text) | JSON POST | `SUPPORT_NOTIFY_URL` (`notify` in OUTBOUND.md) | the operator answers support | that endpoint's owner | that endpoint's policy |
| CSP reports | violations of the web vault's Content-Security-Policy, sent by browsers | CSP report JSON | `report-uri` in `src/index.ts` (the operator's watchdog) | finding injected scripts | the watchdog's operator | the watchdog's policy |
| rate-limit windows | counts per key and window (not events) | D1 table `login_limit` | D1 `DB` | sign-in and request limits | the operator | 24 hours (daily cron) |

Not logged by this server: query strings (the confirmation links carry one-time tokens in them), response bodies, request headers, request bodies. Cloudflare keeps its own
edge analytics and NEL reports for the zone (aggregates, Cloudflare's policy).

## Allowed destinations

The only places a log line leaves the Worker for:

- `send_email` binding and the `mail` service (operator alerts)
- the `notify` service (support notice)
- the `logwatch` service (only with `LOGWATCH_KEY` and `LOGWATCH_URL`: audit rows of sign-ins, second steps removed, sharing, keys made, exports and admin actions go to the operator's log watch as time, kind, address and `acct:<id>`; `src/logwatch.ts`)
- Cloudflare Workers Logs of this Worker (`observability` in `wrangler.jsonc`; no Logpush, no tail consumer)
- the browser-side `report-uri` in `src/index.ts` (CSP reports; the browser sends them, not the server)
