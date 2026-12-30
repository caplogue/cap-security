# Input validation rules and business limits

This is the written form of the checks the server makes on what it receives (OWASP ASVS 5.0
V2.1.1–V2.1.3). The code is the authority; every row names where the rule lives, by file and
symbol, so the line can be found after edits. `apps/server/test/validation-doc.unit.test.ts`
fails when a key of `POLICY` (apps/server/src/config.ts) is not listed in section 3.

The server stores ciphertext it cannot read, so most "content" checks are about shape and size:
the vault's items are validated by the client that decrypts them, not here.

What a failed check returns: `400 invalid request` (or a named error) for a value of the wrong
shape, `413` for a body or file over its size, `402 plan limit` for a plan's limit, `429` for a
rate limit. A rejected value is never stored and never echoed into HTML unescaped
(`escHtml` in apps/server/src/destcheck.ts, ASVS V1.2.1).

## 1. Single values (V2.1.1)

| Value | Rule | Where |
|---|---|---|
| Ids (account, vault, item, alias …) | base64url, 16–64 characters (`ID_RE`); a path id of another shape is 400 before any query | packages/core/src/encoding.ts `ID_RE`; apps/server/src/http.ts `idParam` |
| Email address | trimmed and lower-cased; at most 254 characters; one `@`, a dot in the domain, no white space | apps/server/src/util.ts `normEmail` |
| Fixed-length binary (salt, keys, MAC) | base64url that decodes to exactly the expected number of bytes (salt: `SALT_BYTES` = 16) | apps/server/src/util.ts `b64Bytes`; packages/core/src/params.ts `SALT_BYTES` |
| Ciphertext (item body, wrapped keys) | base64url, version byte 1, at least nonce + tag, at most the size given (item body `POLICY.maxItemBytes`, wrapped item key 128 bytes) | apps/server/src/util.ts `isBlob`; apps/server/src/routes/items.ts |
| Public key of a vault member | base64url, 43 characters (`PUBLIC_KEY_RE`) | apps/server/src/routes/vaults.ts `PUBLIC_KEY_RE` |
| KDF parameters (Argon2id m, t, p) | each a positive safe integer, within `MIN_KDF`–`MAX_KDF` (m ≤ 1 GiB, t ≤ 20, p ≤ 16) and on the public ladder `KDF_LADDER` | packages/core/src/params.ts `isKdfParams`, `isKdfAcceptable`, `KDF_LADDER`; apps/server/src/http.ts `parseKdf` |
| Session token | `Bearer` + 43 base64url characters | apps/server/src/http.ts `requireSession` |
| Remote MCP token | `capmcp_` + 43 base64url characters | apps/server/src/mcp.ts `MCP_TOKEN_RE` |
| `If-Match` revision | digits only, 1–15 of them (an optional `W/` and quotes are dropped) | apps/server/src/http.ts `parseIfMatch` |
| Domain (own / bought) | lower case, 4–253 characters, labels of 1–63 letters, digits and inner hyphens, a TLD of 2–63 letters | apps/server/src/userdomain.ts `DOMAIN_RE` |
| Attachment upload | the item id passes `ID_RE`; a `Content-Length` of 1–15 digits is required (411 without it); the size within the plan's `attachmentBytes` (413) | apps/server/src/routes/attachments.ts; apps/server/src/cloud/edition.ts |
| Support subject / message | control and format characters removed, trimmed (a subject on one line); at most `POLICY.supportSubjectMax` / `POLICY.supportBodyMax` characters (counted as code points) | apps/server/src/routes/support.ts |
| Invite note | a string of at most 200 characters | apps/server/src/routes/invites.ts |
| Emergency-access wait | a whole number of days from `POLICY.emergencyMinWaitDays` to `POLICY.emergencyMaxWaitDays` | apps/server/src/routes/emergency.ts |
| Review plan (operator grant) | 0–`REVIEW_PLAN_MAX_DAYS` (90) days and a valid email | apps/server/src/cloud/edition.ts `REVIEW_PLAN_MAX_DAYS` |
| Any JSON request body | at most `POLICY.maxBodyBytes` (413 above it) | apps/server/src/index.ts `jsonBodyLimit` |

Deployment settings are validated once per request by `loadConfig` (apps/server/src/config.ts);
a wrong value stops the Worker with a `ConfigError` instead of running half set up. Single-value
rules there: secrets of at least 32 characters (`ADMIN_TOKEN`, `SCIM_TOKEN`, `PEPPER`,
`PEPPER_NEXT`, `TOTP_SEAL_KEY`, `ONION_RELAY_KEY`), `SIGNUP` one of open / invite / closed / sso,
`SESSION_BINDING` optional / required, `REQUIRE_SECOND_FACTOR` 0 / 1 / hardware, `ALIAS_DOMAIN` a host name, `ALIAS_POOL_SIZE` 1–190,
`PEPPER_VER` 1–1000, `TURNSTILE_SITE_KEY` 10–64 of `[0-9A-Za-z_-]`, `ONION_ORIGIN`
(`ONION_ORIGIN_RE`), `ONION_RELAY_CERT` SHA-256 fingerprints (64 hex each, comma separated), `ALIAS_SENDER` a plain address, `SSO_ISSUER` an https URL, and each
`ADMIN_TOKENS` entry (a unique name, a SHA-256 hex hash, known scopes, a date; at most 50).

## 2. Values that must agree with each other (V2.1.2)

| Combination | Rule | Where |
|---|---|---|
| KDF on password change and account recovery | the new m, t and p are each on the ladder and none is lower than the account's current value (no downgrade) | packages/core/src/params.ts `isKdfDowngrade`; apps/server/src/routes/account.ts; apps/server/src/routes/recovery.ts |
| Company sign-in (SSO) | `SSO_ISSUER`, `SSO_CLIENT_ID` and the secret `SSO_CLIENT_SECRET` are set together or not at all; `SIGNUP=sso` and `SSO_REQUIRED=1` need all three | apps/server/src/config.ts `parseSso` / `loadConfig` |
| SSO identity | the token's email is used only with `email_verified`, unless `SSO_TRUST_EMAIL=1`; the flow must come back within `POLICY.ssoFlowMs` and its ticket is used once within `POLICY.ssoTicketMs` | apps/server/src/sso.ts `emailOf` |
| Emergency access | the wait is chosen by the grantor within the bounds above; the grantee gets access when the grantor approves, or when the wait passes by the server's clock without a rejection | apps/server/src/routes/emergency.ts |
| Alias routing | `ALIAS_ROUTE_ZONE_ID`, `ALIAS_ROUTE_WORKER` and the secret `ALIAS_ROUTE_TOKEN` together; with several `ALIAS_DOMAIN`, one zone id per domain in the same order; `ALIAS_POOL_SIZE` needs `ALIAS_DOMAIN` and the route settings | apps/server/src/config.ts `loadConfig` |
| Email proof | `EMAIL_VERIFY=1` needs a way to send mail (`ALIAS_SENDER` with `SEND`, or `MAIL_API_KEY` and `MAIL_FROM`) | apps/server/src/config.ts `loadConfig` |
| Turnstile | `TURNSTILE_SITE_KEY` and the secret `TURNSTILE_SECRET` together | apps/server/src/config.ts `loadConfig` |
| Onion entrance | `ONION_ORIGIN` and `ONION_RELAY_CERT` need the secret `ONION_RELAY_KEY` | apps/server/src/config.ts `loadConfig` |
| Pepper rotation | `PEPPER_NEXT` differs from `PEPPER`; at least one is set | apps/server/src/config.ts |
| Item update | the `If-Match` revision equals the stored one (else 409), so two devices cannot overwrite each other blind | apps/server/src/routes/items.ts |
| Unverified account | an address not yet proven keeps a personal vault only: no sharing, aliases, domains, plans or emergency grants | apps/server/src/http.ts `needsVerified` |

## 3. Limits per user and for the whole service (V2.1.3)

"Per account" limits stop one user from using more than their share; "per IP" and "per server"
limits hold for everyone at once (the whole application). Windows are `POLICY.loginWindowMs`
(15 minutes) unless the name says otherwise. All values: apps/server/src/config.ts `POLICY`.

### Per account

| Key | Value | Meaning |
|---|---|---|
| `sessionIdleMs` | 12 hours | a session unused this long ends |
| `sessionAbsoluteMs` | 7 days | a session ends this long after sign-in, used or not |
| `keepIdleMs` | 90 days | the idle limit of a session its device asked to keep (only one bound to a device key) |
| `keepAbsoluteMs` | 365 days | the absolute limit of such a session |
| `pinMaxTries` | 5 | wrong passcodes in a row before the device's passcode is gone |
| `sessionTouchMs` | 1 minute | last use is written at most this often |
| `maxSessions` | 20 | sessions one account may have at once; a new sign-in past it ends the least recently used (ASVS V7.1.2) |
| `firstSyncRows` | 2,000 | item rows a sign-in's answer may carry (`include: ["sync"]`, `first.sync`), over all vaults; a vault that does not fit gets only `next` |
| `firstSyncVaults` | 20 | vaults a sign-in's answer reads for `first.sync`; the ones after get only `next` |
| `loginMaxPerEmailIp` | 10 | failed sign-ins per (email, IP) per window |
| `loginMaxPerEmail` | 30 | failed sign-ins per email from every address; with `loginEmailSteps` |
| `loginEmailSteps` | 10th → 1 min, 20th → 5 min, 30th → 15 min | wait before the next try (no hard lock) |
| `deleteMaxPerMinute` | 60 | moves to the trash and permanent deletes per minute |
| `challengeMs` | 5 minutes | a WebAuthn challenge is valid this long |
| `maxPasskeysPerAccount` | 20 | passkeys an account may register |
| `maxItemBytes` | 1 MiB | one encrypted item |
| `maxAliasesPerAccount` | 1,000 | aliases (active + disabled) |
| `aliasCreateMaxPerWindow` | 50 | aliases created per window |
| `maxServiceAccountsPerAccount` | 20 | service accounts one account may have |
| `serviceAccountDefaultDays` | 90 | service account lifetime when none is asked for |
| `serviceAccountMaxDays` | 365 | the longest service account lifetime one may ask for |
| `maxMcpTokensPerAccount` | 10 | remote MCP tokens |
| `mcpTokenDefaultDays` / `mcpTokenMaxDays` | 90 / 365 days | MCP token lifetime: default and longest |
| `mcpMaxPerToken` | 600 | /mcp requests per token per window |
| `emergencyMinWaitDays` / `emergencyMaxWaitDays` | 1 / 90 days | the wait a grantor may choose |
| `maxEmergencyContacts` | 10 | trusted contacts |
| `maxVaultMembers` | 50 | members of one shared vault, owner included (lower on the Free plan, below) |
| `maxSharedVaultItems` | 5,000 | live items in one shared vault |
| `recoveryChunkItems` | 5,000 | re-wrapped keys in one recovery request |
| `recoveryStageMax` | 200,000 | re-wrapped keys staged ahead of one recovery reset |
| `recoveryHoldMs` | 72 hours | without a second step, the recovery code works alone only after this hold (ASVS V6.4.3) |
| `recoveryHoldOpenMs` | 7 days | how long the recovery stays open after the hold ends (then a new hold) |
| `recoveryGrantMs` | 30 minutes | the grant a passed second step (or an ended hold) gives the recovering device |
| `ssoFlowMs` / `ssoTicketMs` | 10 / 10 minutes | company sign-in round trip and its one-time ticket |
| `supportSubjectMax` / `supportBodyMax` | 120 / 4,000 characters | support subject and message |
| `supportMaxPerWindow` | 10 | support requests and follow-ups per window |
| `supportMaxOpen` | 5 | support requests open at once |
| `supportMaxMessages` | 100 | messages in one support request |
| `humanGapMs` | 1 second | the window of the "faster than a person" check (ASVS V2.4.2): `tooFast` in apps/server/src/http.ts |
| `humanBurstMax` | 5 | aliases, shared-vault members or trusted contacts created within `humanGapMs` (a support request or follow-up: 1) |

Email links (apps/server/src/emailcheck.ts, apps/server/src/destcheck.ts): a link lives 24 hours,
one mail per minute, at most 5 per window.

### Per IP and per server (whole application)

| Key | Value | Meaning |
|---|---|---|
| `loginWindowMs` | 15 minutes | the window of every rate limit here |
| `loginMaxPerIp` | 50 | failed sign-ins per IP, across all emails |
| `preloginMaxPerIp` | 100 | prelogin / passkey-options requests per IP |
| `registerMaxPerIp` | 10 | sign-up attempts per IP |
| `adminMaxPerIp` | 10 | failed admin-token attempts per IP |
| `mcpAuthFailMaxPerIp` | 20 | failed /mcp authentications per IP |
| `ssoStartMaxPerIp` | 30 | company sign-ins started per IP |
| `scimMaxPerIp` | 10 | failed SCIM-token attempts per IP |
| `scimMaxPage` | 200 | SCIM list page size |
| `maxBodyBytes` | 2 MiB | any JSON request body |
| `inviteDefaultTtlSeconds` | 7 days | an invite made without ttl_seconds expires after this (ASVS V6.4.1) |
| `inviteMaxTtlSeconds` | 30 days | the longest invite an admin can make; also caps old codes stored without an expiry |
| `promoMaxPerCall` | 100 | promo codes made by one `POST /api/admin/promo-codes` (`count`) |
| `promoMaxDays` | 366 | days of Premium one promo code gives (`days`, 1 or more) |
| `promoMaxUses` | 1000 | accounts one promo code can be used by (`max_uses`, 1 or more) |
| `promoMaxTtlDays` | 366 | the longest a promo code stays usable (`ttl_days`; default 90) |
| `promoFailMaxPerIp` | 10 | wrong promo codes per IP per window (`POST /api/plan/redeem`) |
| `promoFailMaxPerAccount` | 10 | wrong promo codes per account per window |

Through the onion relay, per-IP keys become per (email, onion) so one Tor user cannot lock the
others out (apps/server/src/http.ts `loginKeys`). Server-wide settings: `ALIAS_POOL_SIZE` (1–190
shared alias names), `ADMIN_TOKENS` (at most 50).

### Plan limits (hosted edition)

apps/server/src/cloud/plan.ts `PLANS`, `ATTACH`, `FAMILY`; enforced by `overLimit` and
apps/server/src/cloud/edition.ts (402 `plan limit`).

| Plan | Shared-vault members | Own domains | Attachments | File size | Relayed aliases |
|---|---|---|---|---|---|
| Free | 2 | 0 | 0 | — | 0 |
| Premium / Family / Business | `maxVaultMembers` (50) | 3 | 200 (`ATTACH.maxPerAccount`) | 25 MB (`ATTACH.maxBytes`) | `maxAliasesPerAccount` (1,000) |
| Self-hosted | 50 | 0 | no limit | no limit | no limit |

Family: 6 seats, an invite code valid 7 days, at most 10 open codes per owner (`FAMILY`).
Business: per seat, at least 5 seats.
