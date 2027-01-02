# CAP SECURITY — Threat model (v0.7)

This expands `DESIGN.md` §9. It has two views of the same system:

- **Part I — components.** STRIDE for each component: what can go wrong
  there, what stops it, and where.
- **Part II — attackers.** For each attacker: what they can reach, what they
  get, the mitigations (with the file and function that implement them), and
  the risk that remains.

STRIDE: **S**poofing, **T**ampering, **R**epudiation, **I**nformation
disclosure, **D**enial of service, **E**levation of privilege.

Code pointers are `path` → `function / constant` (relative to the repository
root). Function names are used instead of line numbers so the pointers survive
edits. **"planned (vX.Y)"** marks a protection that is designed but not yet
in the code, with the version that adds it. Anything not marked planned is
implemented and, where noted, tested.

## 0. Assets and trust boundaries

| asset | where it exists | must never reach |
|---|---|---|
| master password | user's head; client memory during key derivation | server, disk, logs, AI |
| MK, KEK, VK, IK | client memory only | server, disk, AI (except `apps/mcp-local` while unlocked) |
| AK | client memory; sent to the server at login, register and password change | disk, logs |
| item plaintext (title, username, URL, password, notes, TOTP) | client memory | server, logs, remote MCP |
| recovery code | shown once, kept offline by the user | server, disk |
| `PEPPER` | Worker secret | D1, code, logs |
| `ADMIN_TOKEN` | Worker secret; the admin's own shell | D1, code, logs, end users |
| invite codes | shown once to the admin, passed to one invitee | D1 (only SHA-256 is stored), logs |
| session token | client memory; CLI and local MCP: the OS credential store (audit T-32; `~/.cap/session.json` holds only server, email, tor) | logs; the server keeps only SHA-256 |
| metadata (email, item count/sizes/timestamps, IPs, user agents) | D1 | anyone but the instance owner |

Trust boundaries:

1. **Client ↔ server.** Everything crossing this line is ciphertext, AK, a
   session token, or an invite / admin token. The server is treated as
   honest-but-curious at best and hostile at worst.
2. **Server ↔ D1.** D1 is assumed to leak (export, backup, stolen API token,
   hosting-provider insider).
3. **Client ↔ AI agent.** The AI is hostile input (prompt injection). Only
   `apps/mcp-local` crosses this line, with metadata by default.
4. **Browser ↔ other code in the browser.** Extensions and other origins are
   untrusted; the web vault isolates itself with CSP, Trusted Types and
   framing rules. Web pages are untrusted input to the extension (C10):
   they cannot message it, and it writes into them only on a click or, since
   #5169 (2026-12-30), by itself into a plain sign-in form of the saved
   login's own site (C10; a setting turns it off).
5. **Instance ↔ outside mail** (v0.3). Mail arriving at an alias is
   untrusted: only the Authentication-Results header Cloudflare prepends is
   believed (C8, A14). Agents with a remote MCP token reach only alias data
   and counts (C7, A16).

---

# Part I — Components

## C1. `packages/core` (crypto and vault model)

Runs in the browser, the CLI and the local MCP. Uses only WebCrypto and
`hash-wasm` (Argon2id). No hand-rolled primitives.

| STRIDE | threat | mitigation | code |
|---|---|---|---|
| S | server returns weak KDF parameters at prelogin so the password is cheap to crack | client refuses parameters below the floor or above the ceiling | `packages/core/src/params.ts` → `isKdfAcceptable`, `MIN_KDF`, `MAX_KDF`; `packages/core/src/crypto.ts` → `deriveMasterKey` |
| T | blob swapped between items, accounts or revisions | AES-256-GCM with AAD binding VK to the account, IK to the item, body to item + revision | `packages/core/src/crypto.ts` → `wrap`, `unwrap`, `encryptItem`, `decryptItem` |
| T | KDF lowered on password change | client refuses a downgrade | `packages/core/src/params.ts` → `assertKdfUpgradeOnly`; `packages/core/src/client.ts` → `CapClient.changePassword` |
| R | — | core keeps no log; repudiation is handled by the server audit and the local MCP audit | — |
| I | key material left in memory | MK zeroed after deriving AK/KEK; `lock()` / `logout()` overwrite AK and VK | `packages/core/src/client.ts` → `CapClient.lock`, `CapClient.logout` |
| I | weak randomness in generated passwords / recovery codes | `crypto.getRandomValues` with rejection sampling | `packages/core/src/generate.ts` → `generatePassword`, `newRecoveryCode` |
| D | huge Argon2id parameters from a hostile server freeze the client | ceiling `MAX_KDF` | `packages/core/src/params.ts` → `isKdfAcceptable` |
| T | an item moved into another vault, or a sealed vault key replayed to another member or vault | each vault has its own random key, so a moved IK does not unwrap; a sealed vault key's AAD names vault and member | `packages/core/src/keys.ts` → `sealVaultKey`, `openVaultKey`, `VAULT_LABEL` |
| S | server substitutes the account's own public key (so vault keys get sealed to the attacker) | the client recomputes the public key from its private key at every unlock and refuses a mismatch | `packages/core/src/client.ts` → `CapClient.openVaults`; test `apps/server/test/vaults.test.ts` |
| I | export file read by someone else | encrypted by default (Argon2id + AES-GCM, `cap/v1/export`); plaintext JSON/CSV only after a warning and a confirmation; CLI writes the file 0600 and never overwrites | `packages/core/src/export.ts`; `apps/cli/src/cap.ts` → `export`; `apps/web/src/main.ts` → `exportSection` |
| S | someone at an unlocked screen exports everything | the master password is asked again and checked on the device for every export | `packages/core/src/client.ts` → `verifyMasterPassword`, `exportItems`; e2e "export refuses a wrong master password" |
| D | crafted export file with huge or tiny KDF parameters | the same floor and ceiling as login | `readExport` → `deriveMasterKey` |
| I | a Credential Exchange (CXF) export holds passkeys' private keys, not just passwords (#1670) | `cxf` is in `PLAINTEXT_EXPORTS`: the same warning and confirmation as json/csv, worded for the passkeys (web `export-warn-cxf`, CLI `plaintextWarning`), and the master password again; CLI writes 0600 and never overwrites | `packages/core/src/cxf.ts` → `exportCxf`; `packages/core/src/export.ts`; `apps/cli/src/transfer.ts`; tests `packages/core/test/cxf.test.ts`, `apps/cli/test/transfer.test.ts`, web e2e "CXF export" |
| T | a crafted CXF / Bitwarden file plants a passkey for another site or a key the vault cannot use | an imported passkey is only data in the person's own vault: the extension still signs only for the rpId the tab's origin allows (`allowedRpId`); the key must import as ECDSA P-256 or the passkey is left out with the reason; base64url fields are checked; a largeBlob over 2 KB is left out | `packages/core/src/cxf.ts` → `toStoredPasskey`, `readCxf`; `packages/core/src/importers.ts` → `bitwardenPasskey` |
| I | low-order X25519 point makes the shared secret predictable | all-zero shared secret refused | `packages/core/src/keys.ts` → `sharedKey` |
| E | — | core has no privileges of its own | — |

## C2. `apps/server` (Cloudflare Worker, Hono)

| STRIDE | threat | mitigation | code |
|---|---|---|---|
| S | password guessing via `/api/login` | server takes AK, not the password (each guess costs the attacker one Argon2id); failures limited per (email, IP) and per IP | `apps/server/src/index.ts` → `loginKeys`, `isLimited`, `recordFailure`, `POST /api/login`; `apps/server/src/config.ts` → `POLICY` |
| S | forged admin requests | `ADMIN_TOKEN` (≥ 32 chars) compared as SHA-256 digests in constant time; failures rate-limited per IP and audited; admin API answers 404 when the secret is unset. Audit T-14: scoped tokens `ADMIN_TOKENS` (only their SHA-256 stored, a scope per route — `invites`, `support`, `accounts`, `pro` — 403 outside it, 401 past `expires`) and, with `ADMIN_ACCESS_AUD`, a Cloudflare Access assertion (RS256, aud/iss/exp checked against the team's certs) before the token (403 without) | `apps/server/src/http.ts` → `requireAdmin(scope)`; `apps/server/src/access.ts` → `checkAccessJwt`; `apps/server/src/util.ts` → `constantTimeEqual`; `apps/server/src/config.ts` → `loadConfig` |
| S | registering without permission | `SIGNUP=closed` → 403; `SIGNUP=invite` needs a one-time 256-bit code, consumed atomically with account creation | `apps/server/src/index.ts` → `POST /api/register`, `inviteCodeOf`; `apps/server/migrations/0002_invites.sql` |
| T | accepting KDF parameters off the public ladder (would let a real account be told apart from a fake prelogin answer) or a downgrade | `parseKdf` accepts only ladder values; password change rejects downgrades | `apps/server/src/index.ts` → `parseKdf`, `POST /api/account/password`; `packages/core/src/params.ts` → `isKdfOnLadder`, `isKdfDowngrade` |
| T | lost update on concurrent edits | `If-Match` revision required; mismatch returns 409 with the current row | `apps/server/src/index.ts` → `parseIfMatch`, `conflict`, `PUT /api/items/:id` |
| E | reading or writing another account's vault (v0.6) | every `/api/sync` and `/api/items/:id` call checks `vault_member`; non-members get 404 (same as a missing vault) and `vault_denied` is audited; `read` members cannot write | `apps/server/src/index.ts` → `vaultAccess`, `roleIn`; test `apps/server/test/vaults.test.ts` ("refuses reads and writes …") |
| E | taking over a shared vault by registering an account with its id, or creating a shared vault with an account's id | register refuses an id that names a vault; `POST /api/vaults` refuses an account id; a personal membership is only written into a personal vault created in the same batch | `POST /api/register` → `personalVault`; `POST /api/vaults` |
| T | replacing an account's public key with a stolen session | `PUT /api/account/keys` sets the pair once (409 afterwards) | `PUT /api/account/keys` |
| R | denying an action | `register`, `register_invite_fail`, `login`, `login_fail`, `logout`, `password_change(_fail)`, `item_put`, `item_delete` (no item ids), `admin_auth_fail`, `invite_create`, `invite_revoke` audited with IP; with the secret `AUDIT_KEY` the rows form an HMAC chain, so a database writer without the key cannot add, remove, reorder or change a row unnoticed (`GET /api/admin/audit/verify`) | `apps/server/src/http.ts` → `audit`; `apps/server/src/auditchain.ts`; test `apps/server/test/auditchain.test.ts` |
| I | account enumeration through prelogin | identical-shape answers; unknown emails get a deterministic fake salt **and** fake KDF parameters from the same ladder real accounts use (see A9) | `apps/server/src/prelogin.ts` → `fakePrelogin`, `fakeKdf`, `preloginAnswer` |
| I | timing on hash comparison | `crypto.subtle.timingSafeEqual`; also run for unknown emails at login | `apps/server/src/util.ts` → `constantTimeEqual`; `POST /api/login` |
| I | error details leak | generic error bodies; details only in the Worker log | `apps/server/src/index.ts` → `app.onError` |
| I | responses cached or framed | `Cache-Control: no-store` (pages and the API; `/app.js` and `/app.css`, which hold no data and are pinned by SRI, are `no-cache` and revalidated by ETag), `Referrer-Policy: no-referrer`, `X-Frame-Options: DENY`, CSP `frame-ancestors 'none'`, COOP/CORP same-origin, `Permissions-Policy` | `apps/server/src/index.ts` → security-header middleware, `CSP_API`, `CSP_WEB` |
| D | prelogin / register / passkey-options floods | per-IP counters: prelogin and passkey options 100, register 10 per 15 min → 429 | `apps/server/src/index.ts` → `overLimit`; `apps/server/src/config.ts` → `POLICY.preloginMaxPerIp`, `POLICY.registerMaxPerIp` |
| D | oversized bodies | `bodyLimit` on `/api/*` | `apps/server/src/index.ts` → `bodyLimit(POLICY.maxBodyBytes)` |
| D | lock-out of the owner by guessers | the per-(email, IP) counter does not block other IPs; a successful login clears the caller's counter | `POST /api/login` |
| E | missing / short pepper or admin token | Worker refuses to serve (500 "server misconfigured") | `apps/server/src/config.ts` → `loadConfig`, `ConfigError` |
| S / E | a stolen session token deletes the account | deletion needs the AK (master password again, also after a passkey unlock) and the account email typed; a wrong AK is audited as `account_delete_fail` and answers 403 | `apps/server/src/index.ts` → `POST /api/account/delete`; `packages/core/src/client.ts` → `deleteAccount`; test `apps/server/test/account-delete.test.ts` |
| T / D | deleting an account breaks other people's shared vault or loses something paid for | refused (409) while the account is the only owner of a shared vault with other members, or has a purchased domain still running / a purchase in progress; otherwise only the caller's membership is removed and items they wrote stay with the vault | `POST /api/account/delete` (`shared_vaults`, `domains` in the 409 body) |
| I | data left behind after "delete account" | one D1 batch removes the personal vault and its items, shared vaults with no other member, memberships, aliases with their senders and messages, passkeys, sessions, MCP tokens, emergency access both ways, plan rows and domains; the account's own audit rows stay without the account id and the IP (so a chained log keeps its order); the invite keeps no link to it; R2 files of removed vaults follow (the daily sweep removes any that remain); per-alias routing rules are deleted best-effort. One audit row `account_delete` without account id or IP remains | `POST /api/account/delete`; `apps/server/src/attachments.ts` → `sweep`; `apps/server/src/routing.ts` → `removeAliasRoute` |

## C3. D1 (database)

| STRIDE | threat | mitigation | code |
|---|---|---|---|
| S | replay a stored session token or invite code | only `SHA-256(token)` and `SHA-256(code)` are stored | `apps/server/src/index.ts` → `requireSession`, `POST /api/admin/invites`; `apps/server/migrations/0001_init.sql`, `0002_invites.sql` |
| T | direct row edits (attacker with D1 write access) | ciphertext is authenticated (AES-GCM + AAD), so edits fail to decrypt; KDF floor in the client stops parameter downgrades | `packages/core/src/crypto.ts` → `unwrap`; `packages/core/src/params.ts` → `isKdfAcceptable` |
| R | rows altered without trace | audit table exists, but an attacker with write access can rewrite it | residual; append-only export planned (v0.6) |
| I | dump reveals secrets | items, VK, IK are ciphertext; `auth_hash = SHA-256(AK ∥ pepper)` needs the Worker secret to test; `wrapped_vk` does not (one Argon2id per guess, see A1) | `apps/server/src/util.ts` → `authHash` |
| D | data deleted | no in-band protection | client encrypted export planned (v0.2) |
| I | attachments (R2) reveal files | each file is AES-256-GCM under its own key, which lives only in the encrypted item body; the R2 key is a random id. Residual: ciphertext size, the item it belongs to and the uploader are visible | `packages/core/src/attach.ts`; `apps/server/src/attachments.ts`; test `apps/server/test/attachments.test.ts` |
| E | invite reused | `UPDATE … WHERE used_at IS NULL AND not expired` and the account `INSERT … WHERE EXISTS(claim)` in one batch (one transaction) | `apps/server/src/index.ts` → `POST /api/register`; test `apps/server/test/invite.test.ts` ("concurrent use of one code …") |

## C4. Web app (`apps/web`, served by the Worker)

| STRIDE | threat | mitigation | code |
|---|---|---|---|
| S | phishing page imitating the vault | out of scope for the app; the instance owner controls the domain; HSTS | `apps/server/src/index.ts` → HSTS header |
| T | injected script (XSS, hostile CDN) | strict CSP without inline code, `require-trusted-types-for 'script'`, no third-party code; `connect-src` names this origin, the breach check's range API and, only on a server with World ID, World's bridge (IDKit's encrypted request and poll; it gets no vault data, and the server still checks the proof); DOM built with `textContent` only | `apps/server/src/cspweb.ts` → `cspWeb`; `apps/server/test/csp-worldid.test.ts`; `apps/web/src/main.ts` → `h` |
| T | modified script / stylesheet | SRI hashes in `index.html`; deterministic build with SHA-256 of each file in `dist/build.json` for comparison | `apps/web/scripts/build.mjs` → `sri`, `sha256` |
| R | — | server audit covers logins; the web app keeps no log | — |
| I | keys or plaintext persisted | decrypted items only in memory; `no-store`; the opt-in offline copy is ciphertext only (C13). **Changed by #5169 (2026-12-30):** the open session (token and vault keys, never the master password or the key made from it) is kept in this origin's IndexedDB so that a reload, a new tab and a restart find the vault open; it is sealed with AES-GCM under a key generated `extractable: false`, and after a lock it is sealed under the 4-digit passcode plus a secret only the server holds, or dropped when no passcode is set. `localStorage` holds settings and marks only (`cap.autoLock`, `cap.quick`, `cap.passcodeAsked`), no secret. An account that opens only with a security key keeps nothing. What this does not stop is in A7 | `packages/core/src/quicklock.ts`; `apps/web/src/ui/quick.ts`, `keeper.ts`; `apps/web/src/ui/autolock.ts` → `lockVault`, `signOut` |
| I | unattended unlocked tab | **weaker since #5169 (2026-12-30).** Before: auto-lock after 15 min without activity, always. Now the vault locks by itself only after the time the person chose on this device (`cap.autoLock`: never, the default, or 5 / 15 / 30 / 60 / 240 min without a key press, click, touch or scroll in the vault's pages; a warning shows one minute before), and a reload or a restart of the browser no longer closes it. With "never", whoever can use the signed-in browser can open the vault until someone locks it. A key-only account keeps its fixed 15 minutes. A lock or a sign-out in one tab closes the other tabs (BroadcastChannel) | `apps/web/src/ui/keeper.ts` → `LOCK_MINUTES`, `KEY_ONLY_MINUTES`; `apps/web/src/ui/autolock.ts` → `armAutoLock`, `lockVault` |
| I | clickjacking of the vault | `frame-ancestors 'none'`, `X-Frame-Options: DENY` | `apps/server/src/cspweb.ts` → `cspWeb`; `apps/server/src/index.ts` (headers) |
| D | — | same as C2 | — |
| E | a malicious server serves different JavaScript | not preventable from inside the page (see A5); users who need this use the CLI, or compare `build.json` with the Sigstore-signed one of a release (`apps/web/scripts/verify-release.mjs`, `.github/workflows/release.yml`, 監査 T-13; the browser extension hashes the instance's `index.html` and `app.js` when its tab opens and shows a red badge when no signed release matches, `apps/extension/src/integrity.ts`; the desktop app refuses to start when its `build.json` signature does not verify, `apps/desktop/src/sigstore.mjs`); or the browser extension, which ships its own code (C10) | `apps/extension/scripts/build.mjs` |

Gap: the web register form has no invite field yet, so on a `SIGNUP=invite`
instance invitees register with the CLI. Planned (v0.2).

## C5. CLI (`apps/cli`)

| STRIDE | threat | mitigation | code |
|---|---|---|---|
| S | talking to the wrong server | server URL is explicit (`--server` / `CAP_SERVER` / saved session); `http://` refused except loopback | `apps/cli/src/cap.ts` → `serverFrom`; `packages/core/src/client.ts` → `checkServerUrl` |
| T | code delivered by the server | none is: the CLI runs from the user's own checkout | `apps/cli/src/cap.ts` |
| R | — | server audit | — |
| I | keys on disk | the session token and device keys are kept in the OS credential store (Credential Manager / Keychain / Secret Service, pinned — no kernel-keyring or file fallback; saving is refused without one); `session.json` holds only `{server, email, tor}`, mode 0600 in a 0700 directory; old plaintext tokens and `devicekeys.json` are moved to the store and removed after a read-back (audit T-32); master password asked on every decrypting command | `packages/core/src/securestore.ts`; `apps/cli/src/cap.ts` → `save`, `load`, `migrateLegacy`, `askHidden`; `apps/cli/test/securestore.test.ts` |
| I | shoulder-surfing | masked prompt; `get` hides the password unless `--show` | `apps/cli/src/cap.ts` → `get` command |
| I | `CAP_PASSWORD` / `CAP_INVITE` in the environment | documented as scripting-only; `cap run` passes no `CAP_…` variable on to the program (audit T-33) | `README.md` → CLI; `apps/cli/src/envcmd.ts` → `runEnvironment` |
| I | secrets typed as command-line values (shell history, process list) | `cap add --password`, `cap totp set`, `cap env set NAME` take no value: typed without echo or read from standard input (`-`); a value is refused (audit T-33) | `apps/cli/src/secretarg.ts`; `apps/cli/src/envcmd.ts` → `envCommand` |
| S | a process that reaches the SSH agent's socket signs as the user | every signature is confirmed on the agent's terminal ("Sign with <key>? [y/N/a]", 30 s then refused, "a" = that key for 5 minutes, no terminal = refused, one at a time); RSA signs only rsa-sha2-256/512, a SHA-1 (ssh-rsa) request is refused (audit T-34) | `apps/cli/src/sshagent.ts` → `answer`, `terminalConfirm`, `signFor`; `apps/cli/test/sshagent.test.ts` |
| E | `cap run` arguments read by cmd.exe (Windows) | no `shell: true`; a `.cmd`/`.bat` found through PATH × PATHEXT runs as `cmd.exe /d /s /c` with every part quoted, refused when an argument holds `& \| < > ^ % "` (audit T-33) | `apps/cli/src/envcmd.ts` → `windowsLaunch` |
| D | — | — | — |
| E | — | runs with the user's privileges only | — |

## C6. Local MCP (`apps/mcp-local`)

The only component that lets an AI touch decrypted data. Runs on the user's
machine over stdio.

| STRIDE | threat | mitigation | code |
|---|---|---|---|
| S | the AI approves its own unlock / reveal / fill | the master password is typed by the user on a one-time page on `127.0.0.1` with a random 256-bit path and a `Host` check; tools never accept the master password; the test hook has no env var or tool argument | `apps/mcp-local/src/confirm.ts` → `ConfirmBroker`; `apps/mcp-local/src/server.ts` → `unlock`, `reveal`, `fill` tools |
| T | AI writes misleading items | `add_item` creates an item only after the user approves its title, username and URL on the local page with the master password (audit T-31; approvals and denials audited as `add` / `add_denied`); `update_item` and `delete_item` (v1.1) likewise need the master password on a page that names the item and the fields that change; a changed password is kept in the item's password history | `apps/mcp-local/src/server.ts` → `add_item`, `update_item`, `delete_item` tools |
| T | prompt injection through item titles, usernames or URLs (written by people or saved from web pages) | `search` and `get_meta` wrap their results as `{ untrusted_data: true, note, … }` and cut those strings at 200 characters; `reveal` returns `{ value }` only (audit T-31) | `apps/mcp-local/src/server.ts` → `untrusted`, `cut` |
| R | silent disclosure | every approved reveal and fill, and every denied one (`reveal_denied`, `fill_denied`), appended to `~/.cap/audit.log` (item id and field, no value); each line carries the SHA-256 of the line before (`prev`, `hash`), so changing, removing or reordering a line in the middle is found by `cap-mcp --verify-audit` (audit T-31; cutting lines off the end is not) | `apps/mcp-local/src/auditlog.ts` → `append`, `verify` |
| I | AI asks for secrets | default output is metadata only (`search`, `get_meta`; for a payment card only the brand, last four digits and expiry, never the number or CVC — v0.16); `fill` needs the master password on the local page for that exact item and field (audit T-30), puts the value on the clipboard (cleared after 30 s, and at once on `lock` and when the server closes) and returns only "copied"; `reveal` is off unless the person starts cap-mcp with `--allow-reveal` (not listed, and `add_item` then never returns a generated password; #4298), and when on needs the master password again for that exact item and field | `apps/mcp-local/src/vault.ts` → `metaOf`; `apps/mcp-local/src/server.ts` → `fill`, `reveal`; `apps/mcp-local/src/policy.ts` |
| I | AI enumerates sensitive items | items tagged `ai: never` are invisible to every tool | `apps/mcp-local/src/vault.ts` → `isAiNever` |
| I | vault left unlocked | auto-lock after 15 min without vault use, and on `lock`; a sync or a confirmation-page unlock still in flight when the vault locks brings nothing back and does not reopen it (v0.16) | `apps/mcp-local/src/server.ts` → `idleMs`; `apps/mcp-local/src/vault.ts` → `epoch`; test `apps/mcp-local/test/lock-race.test.ts` |
| D | AI spams confirmation pages | confirmations expire; one pending entry per request key | `apps/mcp-local/src/confirm.ts` → `ConfirmBroker` |
| E | another local process uses the confirmation page | bound to `127.0.0.1`, unguessable path, `Host` must match | `apps/mcp-local/src/confirm.ts` → `listen`, `byToken` |

## C7. Remote MCP (in the Worker) (v0.2)

`POST /mcp` (Streamable HTTP, JSON responses only) with a per-account bearer
token. Tools: `create_alias`, `list_aliases`, `leak_report`, `vault_health`.
Tests: `apps/server/test/aliases.test.ts` (describe "remote MCP").

| STRIDE | threat | mitigation | code |
|---|---|---|---|
| S | stolen MCP token | 256-bit random `capmcp_...` token, shown once; only SHA-256 stored; revoke from the web Security screen takes effect on the next request; at most 10 per account | `apps/server/src/index.ts` → `/api/mcp-tokens`, `POST /mcp`; `apps/web/src/main.ts` → `mcpSection` |
| S | a web page drives `/mcp` through the user's browser (DNS rebinding) | `Origin`, if present, must equal the instance origin; no cookies are accepted, only `Authorization: Bearer` | `POST /mcp` |
| S | token guessing | malformed tokens never reach D1; failures limited per IP (`mcpAuthFailMaxPerIp`) | `MCP_TOKEN_RE`; `POLICY` in `apps/server/src/config.ts` |
| T | AI creates aliases for arbitrary sites | aliases are cheap and disposable; created unbound (`bound = 0`), the vault app binds a site once; per-account caps | `apps/server/src/mcp.ts` → `TOOLS.create_alias`; `apps/server/src/aliases.ts` → `insertAlias` |
| R | - | every `tools/call` writes an `mcp_tool_call` audit row; token creation and revocation are audited; `last_used_at` shown in the UI | `POST /mcp`, `/api/mcp-tokens` |
| I | AI reads vault contents | the tools query only `alias`, `alias_sender`, `alias_message` and `COUNT(*)`; the Worker has no key material by construction; output tested for absence of item data | `apps/server/src/aliases.ts` → `vaultHealth`; `apps/server/src/mcp.ts` → `handleRpc` |
| D | tool flood | per-token request limit (`mcpMaxPerToken`) | `POST /mcp` → `overLimit` |
| E | remote MCP decrypts | impossible: no MK/KEK/VK ever reaches the Worker (C2, A5) | - |

## C8. Email aliases and leak monitoring (v0.3-v0.4)

Off unless `ALIAS_DOMAIN` is set (alias endpoints 404). Email Routing
catch-all (or one literal rule per alias on a subdomain; the routing token
can edit only that zone's routing rules) -> the Worker's `email` handler -> `message.forward()` to the
account's verified destination. Tests: `apps/server/test/email.test.ts`
(pure decisions), `apps/server/test/aliases.test.ts` (end to end through
wrangler's local email endpoint), `packages/core/test/leak.test.ts`
(classifier).

| STRIDE | threat | mitigation | code |
|---|---|---|---|
| S | forged sender fakes a leak | only the first `Authentication-Results` header with authserv-id `mx.cloudflare.net` is read; the From-header domain must be authenticated (DMARC, or aligned DKIM/SPF) to count as a leak; unauthenticated senders are listed as "unverified", never flagged | `apps/server/src/email.ts` → `parseAuthResults`, `assessSender`; `packages/core/src/leak.ts` → `classifySenders` |
| S | sender hides behind an ESP | ESP-only authentication gives `possible_leak`, not `expected` | `packages/core/src/leak.ts` → `classifySenders` |
| T | alias linked back to the user or site | the server stores only the address and `SHA-256(alias || site || nonce)`; the site and nonce live in the encrypted item | `packages/core/src/alias.ts` → `aliasCommitment`; `apps/web/src/main.ts` → `attachAlias` |
| R | - | per-alias sender counters and message log (action, auth results) | `apps/server/src/email.ts` → `recordMessage` |
| I | mail content stored | only From domain, SPF/DKIM/DMARC results and the action; never local parts, subject or body | `apps/server/migrations/0004_aliases.sql` |
| I | alias enumeration via bounces | unknown, disabled and destination-less aliases get the same `setReject` text; unknown aliases store nothing | `apps/server/src/email.ts` → `planEmail`, `REJECT_REASON` |
| D | spam or domain-churn flood to an alias | disable the alias (`setReject`); per-alias caps: 200 sender domains (rest folded into `(other)`), 200 message rows | `MAX_SENDER_DOMAINS`, `MAX_MESSAGES_PER_ALIAS` |
| E | mail forwarded to an address the user does not own | Email Routing forwards only to destinations verified in the Cloudflare account; the destination may not be on the alias domain (no loops) | `PUT /api/aliases/settings`; operator setup in `README.md` |

## C9. Passkey unlock and recovery-code reset (v0.1)

Passkeys use WebAuthn PRF to wrap VK on the device; the recovery code can
reset the master password through `/api/recovery/reset`.

| threat | protection | code |
|---|---|---|
| I: server learns the PRF output | the browser sends `clientExtensionResults: {}`; only the PRF-wrapped VK is uploaded | `apps/web/src/webauthn.ts` (`toJSON`), `packages/core/src/crypto.ts` (`wrapVaultKeyForPasskey`) |
| S: replayed or forged assertion | one-time challenges (5 min, deleted on read), signature and counter checked by `@simplewebauthn/server`, user verification required | `apps/server/src/index.ts` (`takeChallenge`, `/api/passkey/login`), `apps/server/migrations/0003_passkey_recovery.sql` |
| R: the person turned the audit log of their own account off (#5728, EU CRA Annex I (2)(l), opt-in) and a takeover of that account leaves no trace of its sign-ins and reads | default on. Off needs the master password, is itself audited (`audit_off`, kept) and mailed; from then on only the `AUDIT_ALWAYS` kinds are written for the account (every failure and refusal, payments, the operator's actions, recovery, the switch, sharing, groups, loans, emergency access, service accounts, SSO, SCIM), so guessing and abuse are still stopped and seen, and what other people rely on is still recorded. New-device and key-change mails still go. Residual risk, written next to the switch: neither the person nor support can reconstruct a takeover's sign-ins and reads, and the operator's log watch no longer sees them | `apps/server/src/http.ts` (`AUDIT_ALWAYS`, `auditStatement`), `apps/server/src/routes/auditoff.ts`, `apps/server/migrations/0089_audit_off.sql`, `apps/web/src/ui/auditlog.ts`; `docs/LOGGING.md` "When a person turns the audit log off"; test `apps/server/test/audit-off.test.ts` |
| S: someone holding the owner's security key opens the vault without its PIN (#3506, opt-in "security key PIN not required") | default off: every assertion needs user verification. On (master password + a touch with the PIN + a touch without it to turn on; audited and mailed), a touch without the PIN is accepted only for a `security_key` passkey of that account AND a live `key_pin_wrap` named by the device; the vault key then opens only from the device's copy (sealed under a non-extractable IndexedDB key) unwrapped with the server's half (HKDF, AAD bound to account and wrap id): the key alone, the device's copy alone or a D1 dump alone opens nothing. Residual risk, written next to the switch: key + one such device = no PIN. Back to required, removing the device, a recovery reset and the account's removal drop the wraps | `apps/server/src/routes/keypin.ts`, `routes/passkeys.ts` (`/api/passkey/login`), `apps/server/migrations/0074_key_pin.sql`, `packages/core/src/crypto.ts` (`wrapVaultKeyForPinWrap`), `apps/web/src/ui/dkstore.ts` (`pinWraps`); tests `apps/server/test/keypin.test.ts`, `apps/web/test/keypin.mjs` |
| I: passkey options reveal accounts | unknown emails and accounts without passkeys get a stable fake credential id and salt from `HMAC(pepper, email)` | `apps/server/src/index.ts` (`/api/passkey/login/options`) |
| S: guess the recovery code online | 256-bit code; attempts share the login rate limit | `apps/server/src/index.ts` (`checkRecovery`) |
| I: D1 thief uses `recovery_auth_hash` | RAK is HKDF(code, "cap/v1/recovery-auth"), a different label from the key that wraps VK; it cannot decrypt | `packages/core/src/generate.ts` (`deriveRecoveryAuthKey`) |
| S: an old recovery code is reused | reset stores a new wrapped VK and a new RAK hash, and signs out every session | `apps/server/src/index.ts` (`/api/recovery/reset`) |
| S/E: a stolen session makes its own recovery code (#5864) | the code can be made again while signed in only with the master password (AK) and, on an account with a second step, that step (a key touch over a fresh challenge, the app's code or a backup code); wrong answers count against `recode:<account>` (429). Only `recovery_wrapped_vk`, `recovery_auth_hash` and `recovery_pepper_ver` change (the device wraps the VK it holds; the code never reaches the server), so the VK, passkeys, keys and sessions stay; a pending recovery hold or stage is dropped, and the owner is mailed (`recovery_code_replaced`) | `apps/server/src/routes/recovery.ts` (`/api/account/recovery-code`), `packages/core/src/client.ts` (`replaceRecoveryCode`); tests `apps/server/test/recovery-code-again.test.ts`, `apps/web/test/recovery-code.mjs` |
| I: whoever took the account over read the VK and keeps reading after the owner recovers it (audit T-11) | the reset makes a **new VK** on the device: every live item's IK (trash included) and the private key are re-wrapped under it and the manifest is signed under it; the server applies it in one batch only if every live item is covered at its current revision (in the request or staged ahead of it with `/api/recovery/stage` for large vaults) and the personal vault's `key_gen` is the one the device started from, otherwise 409 and nothing changes. `key_gen` then goes up, so writes made under the old VK are refused; earlier versions (`item_history`, old VK) are dropped; passkeys, security keys, MCP tokens and every session are removed; trusted contacts are marked `stale` and no longer get the old sealed VK | `apps/server/src/routes/recovery.ts`, `apps/server/migrations/0041_recovery_rekey.sql`; `packages/core/src/client.ts` (`recover`, `rewrapItemKeys`); tests `apps/server/test/recovery-rekey.test.ts`, `recovery-revoke.test.ts` |
| I: a D1 thief (with or without PEPPER — the pepper is not used for `wrapped_vk`) guesses the master password offline against `wrapped_vk` (#1656) | key-only mode, opt-in: `account.wrapped_vk` is emptied, so no guess of the password opens the VK; only a passkey PRF wrap (two or more security keys) or the 256-bit recovery wrap remain. Turning it on needs the AK, the recovery code and two security keys; while on, a right password gets 403 `key_only` (no session), the device key cannot be turned on, no offline copy is kept, and the last-but-one security key cannot be removed (409). A recovery reset ends it and mails the owner | `apps/server/src/routes/keyonly.ts`, `routes/account.ts`, `routes/seckeys.ts` (`finish`), `routes/passkeys.ts` (DELETE), `routes/recovery.ts`; `packages/core/src/client.ts` (`enableKeyOnly`, `disableKeyOnly`, `KeyOnlyRequired`); test `apps/server/test/keyonly.test.ts` |
| S / E: a stolen session token adds its own passkey or removes the owner's | adding (`register/options` and `register/verify`) and removing a passkey need the AK (master password again, also after a passkey unlock); no AK answers 400, a wrong AK 403 and is audited as `passkey_add_fail` / `passkey_remove_fail` | `apps/server/src/routes/passkeys.ts` (`needPassword`); `packages/core/src/client.ts` (`passkeyRegistrationOptions`, `deletePasskey`); test `apps/server/test/passkeys-reauth.test.ts` |
| R: a new way in appears unnoticed (passkey, MCP token, second step changed, sign-in from a new device) | the owner gets one mail per event (English and Japanese: what, when, IP, short device name, what to do, the vault URL). A new device = no session and no sign-in in the last 90 days from the same IP and User-Agent (`device_seen` keeps only SHA-256 of the pair); the first device of an account is only recorded. A failed send never stops the operation and is audited as `notice_fail`; without mail configured nothing is sent | `apps/server/src/notify.ts` (`notifyAccount`, `noteSignIn`), `apps/server/migrations/0038_device_seen.sql`; test `apps/server/test/notify.test.ts` (audit T-06) |
| S: the owner is talked into approving a sign-in someone else started (approve link of the CLI / extension, audit T-29) | number matching: the device that started the sign-in shows a 2-digit number (`second_factor.match`); the approve page shows three numbers and the approval must carry the right one, else it is refused and counts as a wrong answer (5 drop the pending sign-in). The page first asks "Did you start this sign-in yourself?" and warns not to approve on request; it shows only a coarse place (Cloudflare city, country), the network (/24 or /48) and the browser and OS. The CLI prints the number with the link; the extension puts it on its toolbar button and in the popup | `apps/server/src/routes/seckeys.ts`, `apps/server/migrations/0045_login_match.sql`, `apps/web/src/ui/seckeys.ts` (`renderApprove`, `matchBox`), `apps/cli/src/approve.ts`, `apps/extension/src/background.ts` (`approveInTab`); tests `apps/server/test/seckeys.test.ts`, `apps/extension/test/approve.test.ts`, `apps/cli/test/approve.test.ts`, web e2e "approve:" |
| S: another extension, or a site, signs in with an assertion made outside the vault's page (#3396: the extension may ask for the vault's passkey from its own window) | the browser, not the page, writes the origin into what the passkey signs, and lets an extension name the vault as relying party only with the vault's host permission. The server accepts an extension origin on `POST /api/passkey/login` alone and only for the ids in `EXTENSION_ORIGINS` (default: the project's extension id in the Chrome Web Store); any other extension id, a look-alike, Firefox's per-install origin and every site get 401 and count as a failed sign-in. Registration and the second step accept the vault's origin only. The PRF output stays in the extension: the window hands it to the background, which sends the assertion rebuilt field by field; the window itself may ask the background for three things only (state, the options, the unlock) | `apps/server/src/config.ts` (`OWN_EXTENSION_ORIGINS`, `extensionOriginsOf`), `apps/server/src/routes/passkeys.ts` (`/api/passkey/login`), `apps/extension/src/unlock-support.ts` (`assertionOf`, `passkeyUnlockSupported`), `apps/extension/src/protocol.ts` (`UNLOCK_WINDOW_OPS`), `apps/extension/src/background.ts` (`unlockWithPasskey`) |

**Residual risk:**

- A passkey sign-in without PRF still creates a session (so the user can type
  the master password); A3 applies to that session.
- The extension ids the server lists are trusted to start a passkey sign-in
  (#3396). Whoever can publish under such an id (its store account, its build)
  could ask a person for the vault's passkey from the extension; that copy
  already holds the vault key whenever its user unlocks, so the trust is the
  one the extension has. A server that does not want it sets
  `EXTENSION_ORIGINS` to empty.
- Removing a passkey does not rotate VK; someone who once held VK (e.g. a lost
  device while unlocked) still can decrypt old ciphertext.
- A recovery reset rotates VK (audit T-11), but ciphertext the other party
  copied before the reset still opens with the old VK: the reset protects what
  is written afterwards and stops further reads through the server, it cannot
  take back what was already downloaded. Changing what the items say (the
  passwords themselves) is the user's step after a recovery.
- **A master-password change keeps the VK (decided, audit T-11).** Changing VK
  there would remove every passkey (they wrap the VK) and the trusted contacts'
  sealed keys, for a step users take routinely; a password change is not the
  answer to "someone else had my vault open" — the recovery reset is, and it
  rotates. The password change re-wraps the same VK under the new KEK, ends
  every other session and removes the MCP tokens.
- `GET /api/passkeys` needs only a session (A3); adding and removing a passkey ask for the master password again (2026-12, audit T-04).

## C10. Browser extension (`apps/extension`) (v0.5)

| STRIDE | threat | mitigation | code |
|---|---|---|---|
| S | a web page or another extension sends commands to the background | no `externally_connectable` and no external listeners; the background accepts one port name, only from its own `popup.html` (same extension id, no tab, top frame, extension origin); requests are parsed against an allowlist | `apps/extension/src/manifest.ts` → `buildManifest`; `apps/extension/src/protocol.ts` → `isTrustedUiSender`, `parseEnvelope`; `apps/extension/src/background.ts` → `onConnect` listener |
| S | phishing look-alike domain receives a fill | an item fills only where the tab's registrable domain equals the item's (public-suffix aware, so `example.com.evil.test`, `examp1e.com`, punycode look-alikes and shared-host tenants do not match); popup lists only matching items | `apps/extension/src/site.ts` → `siteKey`, `siteMatches`, `itemsForPage` |
| T | a page tricks the filler into writing into a hidden or attacker-controlled field | fill on explicit user action, or by itself under the rules of the row "a login is filled with no click" below; one frame chosen by the background from the browser's own frame URLs; that frame re-checks its origin; only visible, enabled, uncovered fields are written | `apps/extension/src/site.ts` → `chooseFillFrame`; `apps/extension/src/fields.ts` → `isVisibleField`, `pickFillTargets`; `apps/extension/src/content.ts` → `fill` |
| I | credentials sent into a cross-site iframe (ad, widget) | frames whose registrable domain differs from the item are never chosen; `activeTab` does not reach other origins anyway | `chooseFillFrame` |
| I | credentials sent over plain http | fill refused unless https or loopback | `apps/extension/src/site.ts` → `isFillableOrigin` |
| I | card number, CVC or address written into a page that collects them silently (v0.17) | only on a click in the popup; https pages only; only the tab's **top frame** (never a third-party iframe, so a payment provider's frame is not filled either); only visible, enabled, uncovered fields of one form; a card needs a visible card-number field (never a password box) and an address at least two address parts, so a lone name / email box gets nothing; the frame re-checks its origin and visibility right before each write; the popup sends only the item reference, and gets back only brand, last four digits and city | `apps/extension/src/fields.ts` → `planCardFill`, `planAddressFill`; `apps/extension/src/content.ts` → `fillForm`; `apps/extension/src/background.ts` → `fillForm`, `formMeta`; tests `apps/extension/test/fields-forms.test.ts`, `apps/extension/test/forms-browser.mjs` |
| I | a card or address filled on a phishing shop | cards and addresses are not bound to a site (one card is used on many shops), so the domain match that protects logins does not apply: the person decides on which page to click Fill. The popup shows the page's origin above the list | `apps/extension/src/popup.ts` → `formRow` |
| I | a login is filled with no click (#5169, 2026-12-30; before, nothing was written without a click) | only while the setting is on (default on; it rides on the field icon and its website access) and the vault is open; only an https (or loopback) tab and a frame of the tab's own site, so a frame of another site gets nothing; only a login whose host matches (its domain only where the person widened that item); only when exactly one login fits, or the one the person picked last on this device; only a plain sign-in form (not more than one password box, none that looks like a new or repeated password, a card code, a PIN or a one-time code: no sign-up or change-password form); only visible, enabled, uncovered, **empty** fields, and nothing when another username is already typed; the frame re-checks its origin right before writing; `inline.js` sends only "a form is here" and gets back only `{ ok }`; cards, addresses and one-time codes never fill by themselves. **Not stopped:** see the residual risk below | `apps/extension/src/background.ts` → `autofill`, `fill` (kind `auto`); `apps/extension/src/inline-setup.ts` → `autofillSetting`, `autofillChoice`; `apps/extension/src/fields.ts` → `pickAutofillTargets`; `apps/extension/src/content.ts` → `fillEmpty`; `apps/extension/src/site.ts` → `inlineFrameAllowed` |
| I | keys or plaintext persisted | decrypted items stay in the background's memory. **Changed by #5169 (2026-12-30; before, token and VK were in memory only):** the open session (token, vault keys; never the master password or the key made from it) is kept in the extension's IndexedDB, sealed with AES-GCM under a key generated `extractable: false`, with the session's signing key pair (private half not extractable); after a lock it is sealed under the 4-digit passcode plus a secret only the server holds, or dropped when no passcode is set. `storage.local` keeps the instance URL, the email, the settings and the ids of the logins picked last (no site, no name); changing instance or email forgets the kept session, drops the passcode's half on the server and signs out. An account that opens only with a security key keeps nothing | `packages/core/src/quicklock.ts`; `apps/extension/src/background.ts` → `keep`, `bringBack`, `lock`, `storage.onChanged` listener; tests `packages/core/test/quicklock.test.ts`, `apps/extension/test/quick-lock.test.ts` |
| I | unattended unlocked browser | **weaker since #5169 (2026-12-30).** Before: a 15-minute idle alarm, and a lock as soon as the system went `idle` or `locked`. Now the vault locks by itself only after the time the person chose on this device (`lockAfter`: never, the default, or 5 / 15 / 30 / 60 / 240 min without input anywhere on the computer; checked once a minute, time asleep counts as away). The screen lock by itself no longer locks the vault, and a restart of the browser or the computer finds it open. With "never", whoever can use the signed-in browser profile can use the vault until someone locks it. Unchanged: the clipboard is emptied after 30 s; an unlock, sync or save still on the network when the vault locks neither reopens it nor puts decrypted items back in memory (v0.16) | `apps/extension/src/config.ts` → `LOCK_AFTER_CHOICES`; `apps/extension/src/background.ts` → `autoLock`, `clearClipboard`, `epoch` / `stillOpen`; test `apps/extension/test/lock.test.ts` |
| S | someone at the device guesses the 4-digit passcode (#5169) | the digits open nothing on the device: the locked session is sealed under a key made from the digits **and** 32 bytes the server hands over only for the right verifier; the try is counted first, in one statement (parallel tries cannot all pass), and the fifth wrong one in a row deletes the row, after which only the master password opens the vault; every passcode route needs a session bound to the device's key, so a copied token cannot use up the tries; the digits are never sent (HKDF with a random salt of the device) and the row keeps only SHA-256 of that. **#5221:** the right passcode makes the server replace the row's id and its 32 bytes in the statement that hands the old ones over (`next`), and the device seals under the new half from then on: a copy of the device's storage taken before opens nothing with the right digits, its guesses hit an id that is gone, and its tries do not come back each time the owner opens (before: four new tries per opening). The device asks for the replacement (`next: true`); an app from before #5221 keeps its row and this weakness | `apps/server/src/routes/devicepin.ts`; `apps/server/src/config.ts` → `POLICY.pinMaxTries`; `apps/server/migrations/0084_quick_lock.sql`; test `apps/server/test/device-pin.test.ts` |
| I | instance host permission widened to the web | only an optional host permission for the exact instance host, requested in the options page's click | `apps/extension/src/site.ts` → `hostPattern`; `apps/extension/src/options.ts` |
| E | remote or injected code in extension pages | CSP `script-src 'self' 'wasm-unsafe-eval'`, `object-src 'none'`, Trusted Types; no remote code; the build fails if a bundle contains `eval` or `new Function` | `apps/extension/src/manifest.ts` → `CSP`; `apps/extension/scripts/build.mjs` |
| D | the browser stops the background | since #5169 the kept session is brought back before anything looks at the vault (`ready()`), so the person does not unlock again; if it cannot be opened (the session ended, no storage) the master password is asked as before; with no network the vault waits and tries again | `apps/extension/src/background.ts` → `ready`, `bringBack` |
| S | a page asks for a passkey of another site (rpId spoofing) | origin from the browser's sender URL (frame 0, same origin as the tab, https); rpId only the host or a parent no wider than the registrable domain; both are signed | `apps/extension/src/protocol.ts` → `passkeySenderOrigin`, `parsePasskeyMessage`; `packages/core/src/passkey.ts` → `allowedRpId`, `getAssertion`; tests `apps/extension/test/passkey.test.ts`, `packages/core/test/passkey.test.ts` |
| E | a page creates or uses a passkey silently | every create / get waits for a click in the extension's own window; the page cannot reach that window's port | `apps/extension/src/background.ts` → `startPasskey`, `decide`; `apps/extension/src/passkey.ts` |
| I | the passkey private key leaves the vault | stored only inside the encrypted item body; signed in the background; the popup `secret` request has no passkey field; the page gets only the public WebAuthn response | `packages/core/src/passkey.ts`; `apps/extension/src/protocol.ts` → `parseEnvelope` |
| I | the PRF secret or a largeBlob leaves the vault (#1667) | `prfSecret` and `largeBlob` live inside the encrypted item body next to the private key (the server sees ciphertext); the background computes PRF there and the page gets only the HMAC results for the salts it sent, for the passkey the person chose in the window; the vault screens (`passkeyView`) never show them. A PRF secret made for an older passkey is saved before the answer leaves, so the same salt always gives the same value (data a site encrypted with it stays readable) | `packages/core/src/passkey.ts` → `getAssertionWith`, `prfEval`; `apps/extension/src/background.ts` → `approve`; tests `packages/core/test/passkey-ext.test.ts`, `apps/extension/test/passkey-conditional.test.ts`, `apps/extension/test/passkey-ext-browser.mjs` |
| T | a page uses the Signal API to delete or rename another site's passkeys, or to make the person lose a passkey (#1668) | only on the sites the person added; the background checks the signal's rpId against the tab's origin (`allowedRpId`, same rule as get/create) and drops another site's; a passkey the site no longer accepts is only **marked** (`unknown_at`) and the vault screen suggests removing it, nothing is deleted; "current user details" renames only the passkey's user; the page gets the same `ok` whatever happened (it learns nothing about the vault) | `apps/extension/src/protocol.ts` → `parsePasskeySignal`; `apps/extension/src/passkey-signal.ts`; `packages/core/src/passkeyitem.ts` → `applyPasskeySignal`; tests `packages/core/test/passkey-signal.test.ts`, `apps/extension/test/passkey-conditional.test.ts` |
| E | a passkey is saved to, or its marks written into, a shared vault the person may only read (or another account's vault opened through emergency access) (#1669) | the approval window lists only vaults with role owner/write (`writableVaults`); `pkDecide`'s vault id is checked again in the background (`saveTarget`) and a read-only or unknown vault is refused; last-used, Signal API marks and a new PRF secret are written only where `canWrite` (a passkey in a read-only vault still signs in) | `apps/extension/src/passkey-vaults.ts`; `apps/extension/src/background.ts` → `approve`; test `apps/extension/test/passkey-vaults.test.ts` |
| S | a site sees "platform authenticator available" and offers passkeys the vault cannot serve | the shim says so only on the sites the person turned vault passkeys on for (the script is registered nowhere else); conditional create stays with the browser | `apps/extension/src/passkey-page.ts`; `apps/extension/src/passkey-setup.ts` |
| E | the passkey opt-in widens host access | host access to https pages is requested only when the person turns passkeys on; scripts run in top frames only and the MAIN-world shim holds no secrets | `apps/extension/src/passkey-setup.ts` |

**Residual risk:**

- Same-site subdomains share credentials by design: a compromised or
  user-content subdomain of the item's registrable domain can receive a fill.
  Shared hosts on the Public Suffix List (bundled in full since v0.16) are
  separate sites; hosts not yet on the list are not, until the list is
  regenerated (`packages/core/scripts/psl.mjs`).
- A page with the item's registrable domain that has been compromised (XSS)
  gets the credentials on fill, as with any password manager. **Since #5169
  this needs no click:** with fill-on-open on (the default), a script on a
  compromised page of the saved login's host can show a plain sign-in form
  and read the username and password the extension writes into it, as soon
  as the person opens that page with the vault open. The visible-field and
  empty-field rules do not help against a script that reads the field it
  drew itself. What limits it: the host must match (not merely the domain,
  unless the person widened the item), a frame of another site is never
  filled, the page must be https, and with several logins for the site only
  the one picked before. Turning the setting off (options page) brings back
  "nothing without a click"; accounts with high-value logins should.
- **An open vault on a signed-in computer (#5169).** With the default ("never
  lock") the vault stays open across the screen lock, sleep, a browser
  restart and a reboot. Anyone who can use the person's OS session (a
  colleague at an unlocked PC, a family member, a thief of a laptop without
  a login password, remote-control software) can fill, copy and see every
  login without knowing anything. The OS login and its screen lock are now
  the only barrier on such a device; choosing a lock time and setting a
  passcode brings a barrier back (four digits, five tries, counted by the
  server). The longer session (90 days without use, 365 days at most,
  instead of 12 hours / 7 days) also means a lost device stays signed in
  far longer unless its session is ended from another device (Security →
  signed-in devices) or the master password is changed.
- **A copy of the browser profile (#5169).** "Not extractable" stops script
  from reading the sealing key and the session's private key, not a copy of
  the profile folder: malware running as the user, or someone with the disk
  of a computer without disk encryption, can take the profile and run it
  elsewhere. Taken while the vault was open, that copy opens the vault
  (before #5169 the profile held no token and no key). Taken while it was
  locked with a passcode, it still needs the server's half: five guesses,
  and only until the owner next opens the vault with the digits (#5221: the
  server's half and the passcode's id are replaced with every right
  passcode, so the copy is then sealed under a half that exists nowhere).
  Ending the session on the server makes the token in the copy useless, but
  the vault key inside an *open* copy still decrypts any ciphertext the
  thief also holds, until the items are re-encrypted under a new key.
- Firefox's event page may be suspended despite the keepalive; since #5169
  the kept session is brought back, so this no longer locks the vault early
  (a key-only account, which keeps nothing, still has to unlock again).
- The extension's update channel is a trust root (see A17).
- Cards and addresses fill on any https page the person chooses (v0.17): a
  convincing fake shop gets them on a click, as with any browser autofill.
  Payment forms inside a provider's iframe are not filled (copy by hand).

## C11. Emergency access (v0.7)

A grantor names a trusted contact by the contact's code `<account id>.<public
key>`; the grantor's device seals VK to that key
(`cap/v1/emergency-vk|<grantor>|<grantee>`) and the server keeps it in
`emergency_access`. The contact gets the sealed VK and the grantor's personal
vault only after the grantor approves, or after `wait_days` by the server's
clock without a rejection.

| STRIDE | threat | mitigation | code |
|---|---|---|---|
| I | the server learns VK | only the sealed form is uploaded; the server checks its shape (`isSealed`) and refuses anything else | `packages/core/src/keys.ts` → `sealEmergencyKey`; `apps/server/src/index.ts` → `POST /api/emergency`; tested in `apps/server/test/emergency.test.ts` |
| S | the server substitutes its own key for the contact's | the grantor seals to the key in the contact code, never to one the server returns; the server only confirms the code matches an account (404 otherwise) | `packages/core/src/client.ts` → `addTrustedContact`; `parseContactCode` |
| T | the sealed VK is replayed for another pair of accounts | the AAD names grantor and grantee; opening with another id or another private key fails | `VAULT_LABEL.emergencyAad`; tested |
| E | the contact gets access before the wait ends | the wait is computed from `requested_at` (server time, set by the server) and `wait_days`; the sealed VK and vault access are both gated on it | `apps/server/src/index.ts` → `emergencyGranted`, `roleIn`; tested |
| E | access survives a rejection or removal | reject sets `idle` and clears `requested_at`; removal deletes the row and the sealed VK; both gates read the row on every request | `/api/emergency/:id/reject`, `DELETE /api/emergency/:id`; tested |
| E | a third account acts on someone else's row | every action checks the caller is the grantor (approve, reject) or grantee (request), else 404 | `emergencyRow` and its callers; tested |
| E | a view-only contact writes | view maps to role `read`; writes answer 403 | `roleIn`, `vaultAccess`; tested |
| I | a sealed VK copied today is opened by a future quantum computer (harvest now, audit T-60) | a v2 contact code names the grantee's X-Wing key by its hash and the VK is sealed with X-Wing (`x2.`); a grant made with a v1 code is re-sealed once the grantee's app offers its v2 key with an upgrade tag that verifies against the v1 key the grantor pinned under its VK (`grantee_pin`); a forged key or tag is refused and nothing is sealed | `addTrustedContact`, `offerEmergencyUpgrades`, `resealEmergencyContacts`; `POST /api/emergency/:id/upgrade`, `PUT /api/emergency/:id/seal`; `apps/server/test/upgrade-v2.test.ts` |
| R | the grantor never notices a request | `emergency_requested` in the grantor's audit log; the Security screen shows the request and the days left. Email to the grantor is planned | `apps/web/src/main.ts` → `emergencySection` |

**Residual risk:**

- Once the contact has opened the vault, rejecting or removing them stops
  further reads, but what they already decrypted (and VK itself) stays known.
  VK rotation is a later version (same as C9).
- Changing the master password does not change VK, so the sealed VK stays
  valid; this is intended (it is what makes emergency access work when the
  grantor cannot act) and is ended only by removing the contact. A recovery
  reset does change VK (audit T-11): the contact is marked `stale`, is no longer
  handed the old sealed VK, and the grantor names them again to seal the new one.
- A grantor who does not look at the screen or audit log for the whole wait
  will not notice a request until email notices exist.
- `takeover` gives read/write to the personal vault only; it does not yet
  reset the grantor's master password.
- A grant whose VK is still sealed with X25519 (a v1 code, a grantee who has not
  opened an updated app, or a row from before `grantee_pin` that needs a new code)
  can be opened by whoever copied that seal and later has a quantum computer. The
  Emergency access screen tags such rows "Old key". Re-sealing does not change VK,
  so a v1 seal copied before the re-seal stays as good as VK itself: only a recovery
  reset (new VK) ends that.

## C12. Shared vault members (v0.8)

An owner adds a member by the member's contact code after both compare the
key fingerprint; the owner's device seals SVK to the key in the code. Removing
a member rotates SVK and re-wraps every item key in one transaction.

| STRIDE | threat | mitigation | code |
|---|---|---|---|
| S | the server gives the owner its own key instead of the member's | the key comes from the contact code, and the fingerprint (computed on the owner's device from that key) must match what the member reads from their own screen; *Add member* is disabled until the owner confirms it | `keyFingerprint`, `previewContact`, `addVaultMember`; web `renderSharing`; `apps/web/test/e2e.mjs` |
| I | a removed member reads what is written after removal | SVK is replaced and sealed only to the remaining members; every live IK is re-wrapped under it; new writes make a fresh IK under the new SVK | `removeVaultMember`; `DELETE /api/vaults/:id/members/:account`; `apps/server/test/members.test.ts` |
| T | a rotation leaves some item or member on the old key (an item written meanwhile, a member added meanwhile) | the batch's first statement checks key_gen, the exact member set and every live item's revision, and raises otherwise, so nothing is applied; item writes and member additions name the key_gen they used and are refused after a rotation | `rotationOf`, the guard statement, `KEY_GEN_IS`; tested |
| S | a co-member writes an item with the id of one of yours to replace it in your list | clients key lists by (vault, id); bare ids in the MCP and CLI name the personal vault only; extension messages carry `<vault>/<id>` | `packages/core/src/items.ts`; `apps/extension/src/protocol.ts`; `apps/mcp-local/src/vault.ts`; tested in core, extension and MCP tests |
| E | a non-owner adds or removes members, or a non-member lists them | owner check on every change (403), membership check on listing (404, audited `vault_denied`) | `sharedVaultOwned`; tested |
| E | a read-only member writes | role `read` → 403 | `vaultAccess`; tested |
| D | the last owner steps down and nobody can manage the vault | the role change refuses it (409) | `PATCH /api/vaults/:id/members/:account`; tested |
| I | a sealed SVK copied today is opened by a future quantum computer (harvest now, audit T-60) | X-Wing (X25519 + ML-KEM-768) seals to the v2 key pinned in the roster; the owner rotates SVK once when members upgrade (phase 2), so items written afterwards are under a key never sealed with X25519 alone; once a vault has two or more people and all hold v2 seals, devices write no v1 seal for a person and the server refuses one (`vault.v1_off`, 409 `v1_off`), and the device decides from the roster, so clearing the flag does not bring v1 back (phase 3, #1765) | `sealToMembers`, `upgradeVault`, `allV2`, `OldKeyMembers`; `V1_OFF_SQL`, `v1SealRefused`; `apps/server/test/upgrade-v2.test.ts`, `apps/server/test/v1-off.test.ts` |
| S | the server swaps a member's public key after it was checked, then waits for a rotation (audit T-60) | the key checked at addition (or confirmed later by fingerprint) is pinned in the vault's roster item under SVK, covered by the manifest; the member list shows ⚠ when the listed key differs; a rotation seals SVK′ only to pinned keys and refuses, before sending anything, when a listed key differs from its pin; members without a pin need an explicit "continue without checking" | `packages/core/src/roster.ts`, `vaultMembers`, `confirmVaultMember`, `removeVaultMember` (`MemberKeyChanged`, `UncheckedMembers`); web `vaults.ts`; `apps/server/test/roster.test.ts`, `apps/web/test/e2e.mjs` |

**Residual risk:**

- A removed member keeps whatever they already decrypted (and the IKs of the
  bodies they could read). Rotation protects what is written afterwards;
  passwords they saw should be changed.
- Members of vaults made before the roster (v1.x, audit T-60) are "not checked"
  until an owner compares their fingerprint again and confirms it; a rotation
  that goes on with "continue without checking" seals to the listed key for
  them, as before.
- Any member with write rights holds SVK and can rewrite another member's pin
  (PQ_SHARING.md §3.3 H): such a member already reads the vault. Pins of the
  pinning owner's own key are taken from its private key, so other members can
  rotate to it without having compared it themselves.
- A member cannot leave on their own yet; an owner removes them (with rotation).
- **Post-quantum (audit T-60, phase 3).** Item bodies written before a vault's
  phase-2 rotation stay under an SVK that was once sealed with X25519: whoever
  copied that seal and later has a quantum computer reads them (re-encrypting old
  bodies is a separate, explicit action). A vault with only its owner, or with
  any person not yet on v2, still takes v1 seals (so people on older apps can be
  added); only vaults that are all-v2 are closed to them. Service accounts made
  since #1818 have an X-Wing key (derived from the token, `cap/v2/sa-xwing`; the
  owner keeps both public keys under its VK and seals only to those) and are
  sealed with v2; a v1-off vault refuses a v1 seal for them too. A service
  account made before #1818 still holds a v1 seal (harvest-exposed) and keeps any
  vault it is in open to v1 until it is made again — `cap service ls` and the
  list (`pq: false`) say so.

## C13. Offline copy and the installable web vault (v0.17)

The web vault can be added to a phone's home screen (web app manifest) and a
service worker keeps the page itself (`/`, `app.js`, `app.css`, icons) so it
opens with no connection. **Opt-in, per device** (Security → "Offline copy on
this device"): the device then keeps an **encrypted copy** of the vault and
can open it read-only while offline. Writing needs a connection.

What the copy holds (IndexedDB database `cap-offline`, one record per
instance origin) — exactly what the server already holds for this account,
nothing more:

| field | what it is | protected by |
|---|---|---|
| `email`, `account_id`, `saved_at` | to show whose copy it is and when it was taken | nothing (metadata, as in D1) |
| `salt`, `kdf` | Argon2id input, as `/api/prelogin` gives it | public by design |
| `wrapped_vk` | `AES-GCM(KEK, VK)`, as `/api/login` gives it | the master password through Argon2id (`kdf` must pass `isKdfAcceptable`) |
| `public_key`, `wrapped_private_key`, shared `wrapped_vault_key`s | as `/api/vaults` gives them | VK; the X25519 private key |
| item rows (`wrapped_ik`, `body`, `revision`) | as `/api/sync` gives them | VK / shared vault keys, AAD bound to item id and revision |

Never stored: the master password, MK, KEK, AK, VK, IK, the session token,
any decrypted field, attachments, emergency-access vaults. A passkey (PRF)
unlock cannot open the copy: offline, only the master password does.

| STRIDE | threat | mitigation | code |
|---|---|---|---|
| I | device thief reads the copy | ciphertext only; opening it costs one Argon2id (64 MiB, t=3) per guess, the same work as cracking a D1 leak (A1) without the pepper; weak `kdf` values in the record are refused | `packages/core/src/client.ts` → `CapClient.offlineSnapshot`, `CapClient.unlockOffline`; `apps/web/src/offline.ts` |
| I | the copy outlives the wish to keep it | off by default; turning it off deletes the record; the offline unlock screen has "Delete the offline copy"; a different account signing in never overwrites or reads another account's copy | `apps/web/src/main.ts` → `offlineSection`, `renderOffline`; `apps/web/src/offline.ts` → `clearSnapshot` |
| T | a tampered record (swapped rows, old revisions) | every row is AEAD with id + revision in the AAD; a changed row does not decrypt and is listed as unreadable. Rolling the whole record back to an older copy is not detected (same as A5 rollback) | `packages/core/src/crypto.ts` → `decryptItem` |
| T | a tampered record with a weak KDF to make the password cheap to test later | nothing leaves the device offline; a weaker `kdf` gives a different KEK and the unwrap fails; values below `MIN_KDF` are refused before deriving | `CapClient.unlockOffline` |
| E | a write made while offline | the offline client refuses every network call (`call()` throws before `fetch`); every vault is opened with role `read`, so the editor has no Save / Delete | `CapClient.call`, `CapClient.unlockOffline` |
| T | a stale page from the service worker after a fix is deployed | network first: the cached page is used only when the network fails; `sw.js` is fetched with `updateViaCache: 'none'` and its cache name is the build hash, so a new build replaces the old cache; `/api/*` and `/mcp` never touch the cache | `apps/web/src/sw.js`; `apps/web/scripts/build.mjs` |
| E | a hostile `sw.js` persists after a server compromise | the worker can only be registered from this origin's own `/sw.js` (Trusted Types policy allows that one URL); the browser re-checks `sw.js` on every navigation, so a fixed server replaces it at the next online visit. While it is installed it has the same power as hostile page code (A5) | `apps/web/src/main.ts` → `registerServiceWorker` |

**Residual risk:**

- A thief with the device gets an offline guessing target for the master
  password. A long master password is the protection, as for A1; the copy
  adds nothing a D1 leak would not give, minus the pepper (the pepper only
  guards the AK hash, not the wrapped VK).
- The copy may be older than the server. The list says when it was taken.
- On a shared computer the copy stays after "Sign out" (the next start offers
  it again) until it is turned off or deleted from the offline screen.

## C14. The onion entrance (docs/onion.md)

A relay (tor + Caddy, `deploy/onion/`) serves the web vault as a Tor onion service and passes every
request to the Worker over HTTPS, adding the secret header `X-Cap-Relay`.

| STRIDE | threat | mitigation | code |
|---|---|---|---|
| T | the relay (or whoever takes it over) rewrites `app.js` to steal master passwords | the relay is a plain pass-through with no body rewriting; `scripts/onion-check.py` compares every page and script over Tor with the clearnet copy; the relay has no inbound port but SSH | `deploy/onion/Caddyfile`; `scripts/onion-check.py` |
| S | anyone sends `X-Cap-Relay` to get the onion client's raised limits | the header counts only when it equals the secret `ONION_RELAY_KEY` (32+ characters, constant-time compare) and, with `ONION_RELAY_CERT` set, only on a TLS connection made with the relay's pinned client certificate (mTLS, docs/onion.md); otherwise the caller's own address is used | `apps/server/src/http.ts` → `viaRelay`, `relayCertOk`, `ipOf` |
| D | one Tor user uses up the limits every Tor user shares | the onion client's per-address limits are 10× (`ONION_LIMIT_FACTOR`); per-email sign-in limits are not raised; Tor's proof-of-work and introduction-point defences are on | `apps/server/src/http.ts` → `limitFor`; `deploy/onion/torrc` |
| I | the relay's or the visitor's address ends up in sessions and the audit log | relayed requests are stored as `onion`; the relay strips forwarding headers, Origin and Referer and keeps no access log | `ipOf`; `deploy/onion/Caddyfile` |
| S | a fake onion address is passed around | the published address is announced only by the clearnet vault itself (`Onion-Location`, set from `ONION_ORIGIN`) | `apps/server/src/index.ts` |

**Residual risk:** the relay operator holds the onion's private key; whoever takes it over can serve
another page under the same address until it is noticed. The hosting provider of the relay sees when
relayed traffic flows, not who sent it.

---

## C15. File attachments: content checks (v0.13, ASVS V5.2.2・V5.4.3)

| STRIDE | threat | mitigation | code |
|---|---|---|---|
| E | a malicious attachment (HTML, SVG, script) runs code in the vault's origin | files are only ever saved as downloads from a `blob:` URL, never rendered in the page; strict CSP and Trusted Types | `apps/web/src/ui/attachments.ts` → Download; `apps/web/src/ui/dom.ts` → `download` |
| D | huge or many uploads fill storage | hosted edition: 25 MB per file, 200 files per account; exact-size check; rate limit | `apps/server/src/cloud/plan.ts` → `ATTACH`; `apps/server/src/routes/attachments.ts` |

**Accepted risk:**

- The server cannot check that a file's content matches its extension, re-write
  images, or scan for malware, because it holds only ciphertext (zero
  knowledge). A member of a shared vault (or an emergency contact with write
  access) can therefore hand another member a malicious file. Accepted: the
  alternative would give the server the plaintext. The web vault warns on
  shared items, and the receiving device's own antivirus checks the file when
  it is saved.

## C17. Service accounts (v1.1)

A token (`capsa_…`) that opens chosen shared vaults without a person, for
`cap`, the local MCP and CI. Made in Security → Service accounts.

| STRIDE | threat | mitigation | code |
|---|---|---|---|
| I | the server reads what a service account opens | the token carries a 256-bit secret the server never receives: it derives the login key (`cap/v1/sa-auth`) and an X25519 key pair (`cap/v1/sa-x25519`); vault keys are sealed to that public key like any member's, and opened on the machine holding the token | `packages/core/src/service.ts` → `serviceKeys`; `packages/core/src/client.ts` → `CapClient.loginService` |
| S | the server swaps the service account's public key to receive vault keys | the owner's VK wraps the public key when the account is made (`key_seal`); every later grant checks it before sealing a vault key | `packages/core/src/client.ts` → `CapClient.grantServiceAccount` |
| E | the token opens more than it was given | it has no personal vault; it is a member only of the shared vaults its owner chose, with `read` or `write`; the server allows a service session only the sync, item and vault paths it needs (no account, member, emergency, alias or billing routes) | `apps/server/src/http.ts` → `SERVICE_PATHS`, `serviceAllowed`; `apps/server/src/routes/members.ts` |
| E | a copy of the token keeps working after it is taken away | removing a vault from it, or deleting it, gives the vault a new key (sealed to the remaining members only); its sessions end with its lifetime (30 / 90 / 365 days), its deletion, and its owner being deleted or turned off | `packages/core/src/client.ts` → `revokeServiceVault`, `deleteServiceAccount`, `removeVaultMember`; `apps/server/src/http.ts` → `requireSession` |
| R | silent use | sign-ins (`service_login`, `service_login_fail`) and the owner's changes are in the server's audit log; the local MCP appends every fill, change and delete to `~/.cap/audit.log` as for a person (a service account cannot `reveal`, and its `delete_item` waits on the local page for the token and only moves the item to the trash; #4298, `apps/mcp-local/src/policy.ts`); the list shows when each token was last used | `apps/server/src/routes/service-accounts.ts`; `apps/mcp-local/src/auditlog.ts` |
| D | guessing a token online | the same per-account and per-IP limits as a password sign-in; a 256-bit secret | `apps/server/src/routes/service-accounts.ts` → `/api/service-accounts/login` |

**Accepted risk:** the token is a bearer secret: anyone holding it opens the
vaults it was given, with no page to approve (the local MCP shows none for a
service account — the owner's grant is the approval — except for a delete, and
it never returns a secret to the assistant; #4298). Keep it like a password,
give it only the vaults a job needs, and read-only where it can be.

## C17b. Machine keys (#1628)

A service account (C17) of kind `machine`: one shared vault, read only, for one
computer (`cap machine add`) or one cloud job (`CAP_MACHINE_TOKEN`). Everything
in C17 holds; these rows are what it adds.

| STRIDE | threat | mitigation | code |
|---|---|---|---|
| E | a stolen machine key changes or deletes secrets | its session passes `MACHINE_PATHS` only (read its vault, sign out): every write is 403 at `requireSession`, whatever its membership role; it cannot be given `write` or a second vault | `apps/server/src/http.ts` → `MACHINE_PATHS`, `machineAllowed`; `apps/server/src/routes/members.ts` |
| I | a machine key sees other vaults | it is a member of one shared vault only; it has no personal vault; `GET /api/vaults` and `/api/sync` answer by membership | `apps/server/test/machine.test.ts` |
| I | the token lies on disk in plain text | `cap machine add` keeps it in the OS credential store; `~/.cap/machine.json` holds only the vault and machine ids; `cap run` never passes `CAP_*` variables to the program | `apps/cli/src/machine.ts`; `packages/core/src/securestore.ts` → `machineTokens`; `apps/cli/src/envcmd.ts` → `isOwnVar` |
| E | a lost or retired computer keeps reading | `cap machine rm` / the web list revokes it: the vault key is rotated, its sessions end, the next request is 401; lifetime 365 days by default | `apps/cli/src/cap.ts` → `machineCommand`; `apps/server/src/routes/service-accounts.ts` |
| R | use from an unexpected place goes unnoticed | each sign-in stores when and from which IP; the owner sees both in `cap machine ls` and the web list | `apps/server/src/routes/service-accounts.ts` → `/api/service-accounts/login` |

**Accepted risk:** whoever can run programs as the computer's user can read the
vault through the machine key (as with any credential-store secret). Give a machine
key only the vault that machine needs.

## C18. Authentication pathways (ASVS V6.1.3)

Every way in, side by side, so a control added to one pathway can be checked
against the others. "Window" is `POLICY.loginWindowMs` (15 minutes); limits
are failures (or requests where noted) per window. "New-device mail" is
`noteSignIn` (audit T-06), sent by `newSession` for people, never for service
accounts (the password sign-in sends the same statements in fewer round trips:
`apps/server/src/signin.ts`, test `apps/server/test/login-roundtrips.test.ts`). All rows are refused without a client address (`requireClientIp`,
audit T-27) and their outcome is in the audit log.

### A. Pathways that create a session or act for an account

| pathway | route(s) | factors and strength | attempt limits | lifetime | owner notified |
|---|---|---|---|---|---|
| Master password | `POST /api/prelogin`, `POST /api/login` | 1: Argon2id-derived auth key (256 bit) peppered on the server; the password itself never leaves the device (C16 policy at sign-up) | per (email, IP) 10, per IP 50, per email 30 with 1 / 5 / 15 min waits (`loginKeys`, `loginEmailSteps`); prelogin 100 per IP | session: `POLICY` idle / absolute limits (A3) | new-device mail |
| Password + second step | `POST /api/login` → `GET /api/login/2fa/:id`, `POST /api/login/2fa/:id/approve`, `POST /api/login/2fa` (poll / finish), `POST /api/login/2fa/world-id` (the World ID request for a pending sign-in: signal = its id; per-IP limit) | 2: password plus a security key (WebAuthn), an authenticator code (TOTP), World ID (when turned on, not under `hardware`) or a backup code; the approve page also needs the 2-digit match number. `REQUIRE_SECOND_FACTOR=hardware` drops TOTP (A4). #5584: a phone registered to the account answers instead with a signature (ECDSA P-256) over this sign-in's one-time challenge, made by a key in the Android Keystore that works only after the fingerprint or the device's own lock and never leaves the phone; the server checks it against the public key it stored (`login_device`). The phone is registered only in a sign-in that passed a real second step in that app, never by a device answer, an approval from another device or a claim of the app; the owner is told and can remove it (`/api/login-devices`). A wrong, unknown or removed device counts as a wrong answer and the second step stays. Not offered under `hardware` | the login limits above for the approval; the pending sign-in is dropped after 5 wrong answers (`MAX_FAILS`); poll 400 per IP | pending sign-in `POLICY.challengeMs` (5 min) | new-device mail; adding / removing a key or TOTP and new backup codes mail the owner |
| Passkey | `POST /api/passkey/login/options`, `POST /api/passkey/login` | 2 in one: a WebAuthn credential with user verification; its PRF output unwraps the vault key (C9). Skips the second step. #3506: with the account's "security key PIN not required" on, a security key (never this device's own authenticator) may answer without user verification when the device names a live wrap; the server then gives its half of that wrap, and the vault key opens only with the device's sealed half too (`routes/keypin.ts`) | the login limits for the email; options 100 per IP | challenge 5 min | new-device mail; adding / removing a passkey mails the owner |
| Company sign-in (SSO, OIDC) | `GET /api/sso/start`, `GET /api/sso/callback`, `POST /api/sso/ticket` | the identity provider's sign-in **and** the master password: the ticket is not a session, it is spent by `/api/login` or `/api/register` for the same email. With `sso.required`, passkey sign-in is refused | 30 starts per IP | flow 10 min (`ssoFlowMs`), ticket 10 min single use (`ssoTicketMs`), state bound to the browser by cookie | through the password sign-in it completes |
| Recovery code | `POST /api/recovery/start`, `/stage`, `/reset`; `GET`/`POST /cancel-recovery` | the recovery code's auth key (256 bit). With a second step on the account, that step too; without one, a 72 h hold first (ASVS V6.4.3, C9) | the login limits (`checkRecovery`) | grant 30 min; hold 72 h, then open 7 days | hold: mail with a cancel link. The reset mails the owner at once (`recovery_reset`, #1694) and ends every session; the next sign-in sends the new-device mail |
| Recovery code made again (#5864) | `POST /api/account/recovery-code/options`, `POST /api/account/recovery-code` | a session, the master password (AK) again, and on an account with a second step that step (security key touch, authenticator app or backup code) | `recode:<account>` at the sign-in's per-address allowance | key challenge 5 min | the owner is mailed (`recovery_code_replaced`); audit `recovery_code_replaced`, `recovery_code_replace_fail`, `recovery_code_replace_second_fail` |
| Service account token | `POST /api/service-accounts/login` | 1: a 256-bit token secret (C17); no second step by design | the login limits | 30 / 90 / 365 days; ends with the owner | none (made by the owner while signed in) |
| Remote MCP token | `POST /mcp` | 1: a random bearer token, stored as a hash; scope `read` or `write` (C7, A16) | 20 failures per IP; 600 requests per token | default 90, at most 365 days | the owner is mailed when a token is made |
| Remote MCP by OAuth (hosted edition, #4379) | `GET /.well-known/oauth-protected-resource/mcp`, `GET /.well-known/oauth-protected-resource`, `GET /.well-known/oauth-authorization-server` (metadata), `POST /api/oauth/mcp/register` (RFC 7591, public clients only), `GET /api/oauth/mcp/authorize` (keeps the request, opens the vault's approval screen), `POST /api/oauth/mcp/token`, `POST /api/oauth/mcp/revoke`, then `POST /mcp` with the access token (`src/cloud/oauth-mcp.ts`) | the app gets nothing until the signed-in person approves on the vault's own page **with the master password again** (`POST /api/oauth/mcp/approve`, session); the code is one-use (5 min), bound to the app, its return address and PKCE S256. Scope `read` or `alias` as the token above, never more than the app asked for; no new tools (the server has no key to the vault). Values stored as SHA-256 only | registrations 30 per IP per window; `/mcp` as the token above | request 10 min, code 5 min, access 1 hour, refresh 30 days (each refresh replaces both, except for a client registered with Google's account-linking return addresses only: see "Refresh tokens that are not replaced" below); a master password change, the recovery code and deleting the account remove every connection | the owner is mailed when an app is connected (`mcp_oauth_connect`); the connected apps are listed and can be cut on the AI agent access screen |
| Sign-up | `POST /api/register` | creates the account; open sign-up or a one-use invite, optionally Turnstile and an SSO ticket. With `EMAIL_VERIFY=1`, a taken address gets the same 201, and an account whose address is not confirmed yet is refused by every pathway above (password, recovery code, passkey) with the wrong password's 401, so nothing tells a taken address from a new one (audit T-08, #1547) | 10 per IP | invite 7 days (at most 30) | address check mail (below) |
| "It was me" link of an operator task (hosted edition, #5396) | `GET`/`POST /api/pmlink/notice/:id/:token` (`src/cloud/pmlink.ts`) | not a way into the account: it only marks one kept notice of the operator's own accounts (`PM_ACCOUNTS`) as seen, so the task on the operator's task list closes. The token is HMAC-SHA-256 of the notice id under `PM_SVC_KEY` (compared in constant time); GET shows the button only, POST marks it. Gives no session, reads no vault data. 404 without `PM`, `PM_SVC_KEY` and `PM_ACCOUNTS` | none needed (256-bit token, nothing to learn from a try) | as long as the notice row | none (it closes a task) |

#### Refresh tokens that are not replaced (Google Connected Apps, #5151)

Google's Connected Apps require "Persistent Linking": a refresh must return the
same refresh token and only move its expiry on (Google may fail to store a new
value and would then unlink the account;
https://developers.google.com/connected-apps/mcp/oauth). The exception is as
narrow as the server can tell: it applies only to a client whose **every**
registered return address is one of Google's account-linking addresses
(`https://oauth-redirect[-sandbox|-test].googleusercontent.com/r/…` or `/a/…`,
`keepsRefresh` in `src/cloud/oauth-mcp.ts`). A code of such a client can only
be delivered to Google, so nobody else can obtain a refresh token of this kind
by registering a look-alike client. Every other client (claude.ai, ChatGPT,
loopback apps) keeps the replacement on each refresh.

What this gives up, and what still holds:

- **Added risk.** With replacement, a stolen refresh token is good until the
  app's next refresh, and its use shows (the app's own next refresh fails).
  Without it, a refresh token taken from Google's side works for as long as the
  link lives: 30 days from the last refresh, moved on by each use, and the theft
  does not break the app's own refreshes. The access token is still replaced on
  every refresh (the old one stops at once) and lives 1 hour.
- **What limits it.** The connection can do no more than its scope (`read`:
  counts and alias addresses; `alias`: also create one alias); the server holds
  no key to the vault, so no token returns a secret. The value is stored as
  SHA-256 only and is never in a URL or a log.
- **How it ends.** The person cuts the app on the AI agent access screen
  (`DELETE /api/oauth/mcp/apps/:id`); Google calls `POST /api/oauth/mcp/revoke`
  when the person unlinks there; a master password change, the recovery code
  and deleting the account remove every connection; a disabled account's
  tokens are refused. Each ends the refresh token at once, whoever holds it.
- **Seen by the owner.** The mail when an app is connected, and the app's
  last use and expiry on the AI agent access screen.

Test: `apps/server/test/cloud/mcp-oauth.test.ts` ("Google's account linking
keeps the refresh token; other clients get a new one").

### B. Operator and machine pathways (no person's session)

| pathway | route(s) | credential | attempt limits | lifetime | notified |
|---|---|---|---|---|---|
| Admin API | `/api/admin/*` | `ADMIN_TOKEN` or a scoped `ADMIN_TOKENS` entry, compared in constant time; with `ADMIN_ACCESS_AUD`, a Cloudflare Access assertion first (A13) | 10 failures per IP | scoped tokens expire | audit log (`admin_auth_fail`, `admin_scope_denied`) |
| SCIM provisioning | `/api/scim/v2/*` | `SCIM_TOKEN` bearer, constant-time | 10 failures per IP | until replaced | audit log (`scim_auth_fail`) |
| Monitoring hooks | `POST /api/ops/web-alert`, `GET /api/ops/backup-health` | HMAC-SHA256 with `BACKUP_WATCH_KEY` over method, path, time and body (`x-watch-ts`, `x-watch-sig`; the key itself is never sent), ±5 min, each signature once (`push_seen`); 401 otherwise, 404 without the key (`src/cloud/watchsig.ts`) | — | per call (5 min) | the alert itself |
| FIDO2 conformance test API (#5715, test servers only) | `POST /fido2/attestation/options`, `/fido2/attestation/result`, `/fido2/assertion/options`, `/fido2/assertion/result` | none: it is the FIDO conformance tool's fixed transport binding. Open only where `FIDO_CONFORMANCE=1` (never set on the production servers; 404 everywhere else, as an unknown path). Its own users and credentials (`fido_conf_*`, created on first use on that server's database): no account, vault, passkey or session is reached, and it creates no session. Attestation checked per format, authenticators looked up in the FIDO MDS (`src/fido/conformance.ts`) | — (a test server) | challenge 5 min, one-time | — |
| Pro baseline | `POST /api/pro/baseline` | Ed25519 signature by CI over the bundle (T-41) | — | per bundle | — |
| Payment push | `POST /api/internal/xmr`, `POST /api/internal/zec` | HMAC-SHA256 over timestamp and body | timestamp window | — | — |
| Store notices | `POST /api/store/apple/notify`, `POST /api/store/google/notify` | Apple: signed JWS chained to Apple's root (and re-read from Apple); Google: Pub/Sub push OIDC token in `Authorization` (RS256 from Google's keys, `aud`, `email` = `STORE_NOTIFY_SA`; no key in the URL, ASVS V14.2.1) | 300 per IP | — | — |
| World App payment | `GET`/`POST /api/crypto/wld/pay/:id` | the invoice id (random UUID); the payment is believed only from the World Developer Portal | — | the invoice's | — |
| WordPress plugin (CAP SECURITY PRO) | `POST /api/wp/activate`, `GET /api/wp/status`, `POST /api/wp/verify`, `POST /api/wp/rotate`, `POST /api/wp/deactivate`, `POST /api/wp/events` | the key (`wpk_`, 256-bit, shown once) to activate, then the site token (`wps_`, 256-bit, bearer); only SHA-256 of both is stored. A token is bound to one host (409 for a copy on another address). Events are taken only from a watched site (live key, production seat, owner's proof) | 30 wrong keys/tokens per IP / 15 min; events 50 per call, 5,000 per site per day | until rotated or the seat is freed | audit log (`wp_activate`, `wp_rotate`, `wp_deactivate`); events go to the site's own hash chain (`wp_audit`) |
| The Worker calling itself (hosted, #4766) | `POST /internal/wp-watch-tick` | called only by the scheduled handler through the Service Binding to this same Worker (`SELF`), so the hourly look at watched WordPress sites runs where the placement says. It answers only when the request's host is `self.internal` (no route or custom domain of the Worker has that name, so a request from the internet never carries it) and with a one-time ticket the scheduled handler wrote to D1 seconds before (256-bit, only SHA-256 stored). Anything else gets the same 404 as an unknown path; nothing is read from the body (`src/cloud/wpself.ts`) | none needed: a wrong try is a 404 and does not use up a ticket | one use, 2 minutes | Workers Logs (`wp watch` with the way it ran: self, direct, direct-fallback) |
| CSP reports (WordPress) | `POST /api/wp/csp/:key` | nothing: the per-site report key is public (it is in the site's headers). Counted only for a watched site, aggregated by (directive, blocked origin, page); always 204 | 64 KiB per call, 2,000 reports per site / 15 min, 300 rows per site | rows 90 days | — |
| Pro status page | `GET /pro/status` | site + token from the owner's mail; 404 when wrong | — | — | — |
| Site contact form (hosted edition, #4669) | `POST /api/intake/support` | the shared secret `SUPPORT_INTAKE_KEY` (≥ 32 chars) in the header `x-cap-intake`, constant-time; 404 without it or with a wrong one. Opens a support request for the account that owns a proven address, marked as sent without signing in; tells only the caller whether there was one | the account's support limits (10 per window, 5 open) | per call | audit log (`support_open_site`); the operator gets the number only |
| Onion relay | header `x-cap-relay` on any path | TLS client certificate pinned by `ONION_RELAY_CERT` (Cloudflare mTLS) plus `ONION_RELAY_KEY` (≥ 32 chars), constant-time; only changes the counted address to "onion" (C14). Not a sign-in | — | certificate 397 days | — |

### C. Links and public pages (no sign-in)

| route(s) | what it proves | limits |
|---|---|---|
| `GET`/`POST /verify-email` | the single-use emailed token (24 h); a GET only shows the button | 5 mails per window, 60 s between |
| `POST /api/email/resend` | nothing: asks for a new address-check link for an email, before any sign-in (an unconfirmed account cannot sign in, audit T-08 #1547). Always 202 `{ok:true}`, whatever the address; a link goes only to an unconfirmed account's own address | 10 per IP, and the account's 5 mails per window, 60 s between |
| `GET`/`POST /verify-destination` | the same for an alias destination (24 h) | 5 mails per window, 60 s between |
| `POST /api/email/resend` | nothing: a new address-check link from the sign-in screen (audit T-08). Always 202 whether the address has an account, is proven or not; the link goes only to that address. 404 without `EMAIL_VERIFY` | 10 requests per IP per window; the per-account mail limits above, 60 s between |
| `GET /turnstile` | nothing: the Turnstile frame for sign-up | — |
| `GET /api/health`, `GET /api/passkey-sites` (the public list of sites that accept passkeys, #1671), `GET /launch.json`, `GET /robots.txt`, `GET /sitemap.xml`, `/.well-known/*`, legal pages, the web vault files | nothing: public | — |

Every other route goes through `requireSession` (bound sessions also need the
device's signature, audit T-59). `apps/server/test/authn-doc.unit.test.ts`
fails when a route without `requireSession` is missing from this section.

## C19. Desktop on Windows 11: passkey provider (#1672)

Windows asks CAP SECURITY for a site's passkey through the plugin-authenticator
API: it starts `cap-passkey-plugin.exe` (a COM server whose package identity
comes from a sparse package), which passes the request as one JSON line over
the named pipe `\\.\pipe\cap-security-passkey-<user>` to the running app. The
app shows the vault at `/passkey`; the person saves a new passkey or picks one,
and the app signs with it. DANGEROUS.md D9.

| STRIDE | threat | control | code / test |
|---|---|---|---|
| S | a program posing as Windows sends requests to the exe | each request's signature is checked against the operation-signing key Windows returned at registration (kept in HKCU) | `plugin.cpp` → `verifyOp`; `apps/desktop/test/plugin-pipe.test.mjs` |
| S | a program posing as CAP SECURITY answers the exe on the pipe | the exe checks the pipe server's process path equals the registered app path | `plugin.cpp` → `GetNamedPipeServerProcessId` |
| E | a passkey is used without the person | the app answers only after the person saves or picks it in the vault window; one request at a time; cancel answers `NotAllowedError` | `apps/desktop/src/ospasskey.mjs` → `passkeyBroker`; `apps/web/src/ui/apppasskey.ts`; e2e `apps/desktop/test/desktop.mjs` |
| T | a request names a strange relying party | the rpId must be a plain domain name; the page shows the site and the asking program | `ospasskey.mjs` → `parseRequest` |
| I | the private key leaves the vault | the exe holds no key; keys are signed in the app, the pipe carries only the signature and public data | `ospasskey.mjs` → `getAssertion` |

**Residual risk:** another process of the same Windows user can open the pipe
(its name is fixed and Node cannot see who the client is) and send a request
that claims any rpId or caller. It still needs the person's choice in the CAP
SECURITY window, which shows the site and the asking program; malware running
as the same user is outside this model (A-level local compromise).

# Part II — Attackers

## C16. Master password policy at sign-up and recovery (ASVS V6.1.2・V6.2.4・V6.2.11・V6.2.12)

The master password never reaches the server, so the server cannot check it: the client does, before
`register()` / `recover()` / `changePassword()` (web `apps/web/src/ui/screens.ts` sign-up and "Recover
your vault", the Security → Master password page `apps/web/src/ui/masterpw.ts`, CLI `cap register` and
`cap passwd`). Changing it (ASVS V6.2.2) needs a password unlock and the current password typed again
(checked on the device by unwrapping the vault key); the server then signs out every other session and
removes the remote MCP tokens. The rules live in one place, `packages/core/src/pwpolicy.ts`:

1. **Length** – at least 12 characters (`MIN_MASTER_LENGTH`).
2. **Common passwords** – refused when the password, or its core (leading/trailing digits and symbols
   cut, leetspeak such as `@`→a `0`→o `3`→e undone), is one of the 5,000 most common passwords bundled in
   `packages/core/src/common-passwords.ts` (SecLists 10k-most-common, first 5,000 distinct). So
   `password123456` and `P@ssw0rd2024!` are refused.
3. **Context-specific words** – refused when, after removing the words below (as typed and with
   leetspeak undone), fewer than 4 letters are left besides digits, spaces and symbols, or what is left
   is a common password.
   So `capsecurity2026`, `CapLogue!2026!` and `my-vault-password-1` are refused, while a passphrase that
   merely contains one of them (`my security cap is blue tonight`) is not.
4. **Breached passwords** – HIBP Pwned Passwords by k-anonymity (`checkPwned` in `audit.ts`: only the first
   5 hex characters of the SHA-1 leave the device, with `Add-Padding`). A hit is refused. **A failed lookup
   does not block** (offline, Tor, HIBP down): sign-up and recovery must keep working, and rules 1–3 still
   apply. The CLI prints a warning; over `--tor` it skips the lookup rather than send it outside Tor.

### Context-specific words (V6.1.2)

The list is `CONTEXT_WORDS` in `pwpolicy.ts`; a test checks every entry appears here. Add to both.

- Product and organisation: `capsecurity`, `cap`, `security`, `caplogue`, `caplog`, `capvault`
- System and role words: `vault`, `master`, `masterpassword`, `password`, `passwd`, `recovery`, `login`,
  `signin`, `account`, `admin`
- Per account: the part of the email before `@` (and each piece split at `.` `_` `+` `-`) and each label
  of the email's domain except the last, 3 letters or more.

## Summary

| # | attacker | gets | main protection | biggest remaining risk |
|---|---|---|---|---|
| A1 | D1 thief | ciphertext, salts, `wrapped_vk`, peppered hashes, metadata | Argon2id + password strength (`wrapped_vk`; the pepper does not apply), 256-bit AK + pepper (`auth_hash`), device key / key-only mode | offline guessing of weak master passwords via `wrapped_vk`; metadata in clear |
| A2 | network attacker | TLS metadata | TLS + HSTS, AEAD with AAD | HSTS first-visit gap |
| A3 | stolen session token | ciphertext; can delete / overwrite items | token hashed at rest, expiry, AK needed for password change | can tombstone every item |
| A4 | online password guesser | nothing unless the password is weak | client-side Argon2id per guess, rate limits | distributed guessing from many IPs |
| A5 | malicious / compromised server operator or code | can serve bad web code, collect AK, withhold or roll back data | client KDF floor, AAD, CLI ships its own code | AK is an offline oracle; web app trust |
| A6 | malicious AI agent / prompt injection | metadata | local MCP: out-of-band approval, `ai: never`, clipboard fill | `fill` into the wrong window; metadata visible |
| A22 | device thief vs. the offline copy (v0.17) | wrapped VK + item ciphertext, if the copy is on | Argon2id per guess, off by default, delete from the device | weak master password |
| A7 | compromised device / malicious browser extension | everything while unlocked | short unlock windows, no keys on disk, CSP | out of scope to fully defend |
| A17 | malicious web page (vs. the extension) | (aimed at) credentials for another site | no page-to-extension channel, same-site and visible-field rules; fill on a click, or by itself only into a plain sign-in form of the login's own host (#5169, a setting turns it off) | compromised same-site page (since #5169 it needs no click on the login's host, C10) |
| A18 | phishing look-alike domain | (aimed at) a fill or a copy-paste | registrable-domain match; no match means no item is offered | the user copying a password by hand |
| A19 | compromised extension update | code with the extension's permissions | minimal permissions, no host access beyond the instance, deterministic zips | a malicious update reads the vault while unlocked |
| A20 | browser stops the extension background | (a risk of) keys persisted to survive | memory-only state; vault locks | early lock (usability only) |
| A8 | hosting-provider insider | D1 data, Worker secrets, ability to change code | same as A1 + A5 | same as A5 |
| A9 | account enumerator | (aimed at) whether an email has an account | ladder + deterministic fake prelogin | statistical prior; register 409 with `SIGNUP=open` |
| A10 | unauthorised registrant / invite abuser | an account on someone else's instance | `SIGNUP` modes, one-time invites | a leaked unused invite |
| A11 | alias abuser | a forwarding address | per-site aliases, same reject for unknown/disabled | addresses are guessable at scale |
| A14 | spoofed sender faking a leak | a false "unverified" entry | only Cloudflare-authenticated senders flag | a compromised third-party mail domain |
| A15 | alias enumerator | whether an address exists | identical rejects, about 2^36 addresses per domain | timing; brute force at mail volume |
| A16 | remote MCP token thief | alias list, sender domains, counts; can create aliases | no decrypt path; SHA-256 at rest; revocable | access until revoked |
| A23 | service account token thief (v1.1) | the shared vaults that token was given (read or write) | only chosen vaults, read-only roles, lifetime, rotation on removal | access until deleted or expired |
| A24 | relay (the server) or a stolen session vs. phone approval of the local MCP (#2697) | that a computer asked, its name, an item title and field | vault key sealed to a per-request ECDH key, and since #3638 also to a per-request X-Wing key (cap-approval-v2: a copy kept today does not open with a quantum computer; old devices fall back to v1); fill answers are a vault-key HMAC; requests signed by the computer's identity key; 6-digit code compared on first use, then the key is remembered (PHONE_APPROVAL.md) | an owner who approves a first request without comparing the code, under a server that swapped the keys |
| A21 | trusted contact / operator vs. emergency access | the grantor's personal vault, after the wait | wait by server time, reject/remove, VK sealed to the key in the contact code | colluding operator + contact skip the wait |
| A12 | supply chain | code execution in client or server | few deps, lockfile, WebCrypto only | no signed releases |
| A13 | operator mistake / lost secrets | lock-out or exposure | recovery code, config in one file | losing `PEPPER` |

## A1. D1 thief

Someone obtains a copy of the D1 database (export, backup, leaked API token).

**Gets:** `account` rows (email, KDF params, salt, `auth_hash`, `wrapped_vk`,
`recovery_wrapped_vk`), `item` rows (ciphertext, sizes, revisions,
timestamps, tombstones), `session` rows (token hashes, IP, UA), `audit` rows,
`login_limit` rows, `invite` rows (code hashes, notes, used_by).

| threat | mitigation | code |
|---|---|---|
| read item contents | AES-256-GCM per item with a fresh IK on every write; IK wrapped by VK; VK wrapped by KEK derived from the master password | `packages/core/src/crypto.ts` → `encryptItem`, `wrap`; `packages/core/src/client.ts` → `CapClient.register` |
| test password guesses against `auth_hash` | `auth_hash = SHA-256(AK ∥ pepper)`; AK is HKDF(Argon2id(password)), 256 bits; the pepper is a Worker secret, not in D1 | `apps/server/src/util.ts` → `authHash`; `packages/core/src/crypto.ts` → `deriveMasterKey`, `hkdf` |
| guess the password from `wrapped_vk` | each guess costs one Argon2id (≥ 64 MiB, t=3, p=4); the pepper plays no part here, so a D1 dump **alone** is enough to try — only Argon2id and the password's strength slow it (device key / key-only mode remove the target) | `packages/core/src/params.ts` → `DEFAULT_KDF`, `MIN_KDF` |
| guess the recovery code | 256 random bits | `packages/core/src/generate.ts` → `newRecoveryCode` |
| guess the password at all (with the pepper too) | device key (audit T-12): MK' = HKDF(MK ∥ 128-bit DK), DK never leaves the user's devices, so without it every guess gives a wrong AK and KEK. **On by default for new web accounts** (sign-up checkbox, the key goes into the emergency kit and Continue waits for "I saved it"); off by default in the CLI (`cap register --device-key`); existing accounts turn it on in Security | `packages/core/src/devicekey.ts`; `packages/core/src/client.ts` → `register({ deviceKey })`; `apps/server/src/routes/auth.ts` (`device_key` on `POST /api/register`); `apps/web/src/ui/screens.ts` (`renderAuth`, `renderRecovery`); test `apps/server/test/devicekey.test.ts` |
| test backup codes (second step) offline | stored as HMAC-SHA256 keyed with a key derived from the pepper (`h2:<ver>:…`, audit T-25); 50 bits each, used once; older unkeyed SHA-256 entries are accepted once and never written again | `apps/server/src/second.ts` → `codeHash`, `useBackup` |
| replay sessions or invites | only SHA-256 of tokens and codes stored | `requireSession`, `POST /api/admin/invites` |
| read titles / URLs | inside the encrypted body; search is client-side | `packages/core/src/client.ts` → `ItemBody` |

**Residual risk:** metadata is in clear (emails, item counts and sizes,
change times, IPs, user agents, invite notes). A thief with the D1 dump
**alone** — the pepper is not needed — can run an offline dictionary attack at
Argon2id cost per guess against `wrapped_vk` of accounts without a device key;
a weak master password falls. The pepper only guards `auth_hash`.
Accounts in **key-only mode** (#1656) have no `wrapped_vk` at all: the password guess has nothing to open
(the thief still learns whether a guess matches `auth_hash` when holding the pepper, which only proves the password). Old sessions and audit rows are never
purged — retention job planned (v0.2).

## A2. Network attacker

Passive or active on the path between client and Worker.

| threat | mitigation | code |
|---|---|---|
| read or alter traffic | TLS (Cloudflare); HSTS 2 years, includeSubDomains | `apps/server/src/index.ts` → security-header middleware |
| alter a blob even with TLS broken | AES-GCM tag + AAD | `packages/core/src/crypto.ts` → `unwrap`; tests in `packages/core/test/core.test.ts` |
| downgrade KDF in transit | client floor | `packages/core/src/params.ts` → `isKdfAcceptable` |
| learn whether an email is registered from prelogin traffic | same as A9 | `apps/server/src/prelogin.ts` |

**Residual risk:** HSTS does not protect the very first visit unless the
domain is preloaded. (Fixed in v0.1: the client refuses `http://` servers
except loopback — `packages/core/src/client.ts` → `checkServerUrl`, used by
`CapClient` and the CLI.)

## A3. Stolen session token

The bearer token leaks (CLI session file copied, log, debug dump).

**Gets:** everything the API serves to a session (ciphertext, `wrapped_vk`,
email, KDF params) and every write a session can do.

| threat | mitigation | code |
|---|---|---|
| decrypt the vault | the token unlocks nothing; KEK still needs the master password (or recovery code) | `packages/core/src/client.ts` → `CapClient.unlock` |
| use the token forever | 12 h idle, 7 d absolute (a bound session its device asked to keep, #5169: 90 d idle, 365 d absolute; an unbound session, which is what a copied token without the device's key amounts to, cannot get this); expired rows deleted on use; at most 20 sessions per account (see "Session lifetime and concurrent sessions" below) | `apps/server/src/config.ts` → `POLICY`; `apps/server/src/http.ts` → `requireSession`, `newSession` |
| take over the account | password change needs the current AK; on success every other session is signed out | `POST /api/account/password` |
| inject an item that decrypts | impossible without VK (or the shared vault's key) | `apps/server/src/util.ts` → `isBlob` (shape only) |
| read or write a vault the account is not in | membership checked on every call | `vaultAccess` |
| token at rest | 0600 file, no keys stored | `apps/cli/src/cap.ts` → `save` |
| use a copied token on another device (audit T-59) | a client that signs in with `session_key` (an ECDSA P-256 public JWK; the private half made with `extractable: false`) gets a **bound** session: every request must carry `x-cap-proof` = time and a signature over method, path with query, time and SHA-256 of the body; a missing or wrong signature, or a time more than 60 s off the server's clock, answers 401. With a second step the key given with the password is kept in `login_pending` and the finished session is bound to it, whoever finishes. The web vault (and the desktop app, which runs it) binds every session and keeps the key pair in IndexedDB with the kept session (`packages/core/src/quicklock.ts`, #5169; before, `keepopen.ts`); the extension binds every sign-in and, since #5169, keeps the key pair in its IndexedDB with the kept session too (before: only in the background's memory); the command line and the local MCP bind `cap login` and keep the private key in the OS credential store next to the token (`securestore.ts`, `proof.ts` `sessionKeyToStore` / `sessionKeyFromStore`: exportable only once at creation, loaded back as `extractable: false`), so a token copied to another home answers 401 (test `apps/server/test/bound-session-stored.test.ts`); clients that send no key get an unbound session while `SESSION_BINDING` is `optional` (default); `required` refuses a sign-in without a key and every unbound session | `packages/core/src/proof.ts`; `apps/server/src/http.ts` → `requireSession`, `sessionKeyOf`, `newSession`; `apps/server/migrations/0046_session_binding.sql`; test `apps/server/test/bound-session.test.ts` |

**Residual risk:** with the token alone an attacker can **delete (tombstone)
or overwrite every item** (`PUT` / `DELETE /api/items/:id` need only a session
and the current revision, which `/api/sync` reveals). Data is lost, not
disclosed. Encrypted client export planned (v0.2); keeping tombstoned
ciphertext for N days planned (v0.2).

Implemented in v0.1: item writes and deletes are audited as `item_put` /
`item_delete` without item ids; `GET /api/sessions` lists signed-in devices and
`POST /api/sessions/revoke` (`{ ak, id? }`) revokes one or every other one, and the web
vault's Security screen shows them with revoke buttons
(`apps/server/src/routes/sessions.ts`; `apps/web/src/ui/security.ts`). Since ASVS V7.5.2
(#1478) revoking asks for the master password (its AK, checked like turning a second
step off; wrong is 403): a stolen session cannot sign the owner out everywhere. The old
`DELETE /api/sessions[/:id]` answer 400.

### Session lifetime and concurrent sessions (ASVS V7.1.1, V7.1.2)

**Lifetime.** A server session ends after **12 hours without a request** or **7 days** after sign-in, whichever
comes first (`POLICY.sessionIdleMs`, `POLICY.sessionAbsoluteMs`; checked on every request, the row is deleted).
**Kept sessions (#5169, 2026-12-30).** A session **bound to a device key** whose device asked to keep it
(`POST /api/session/keep`, `session.keep = 1`; the web vault and the extension ask after every unlock unless the
account opens only with a security key) ends after **90 days without a request** or **365 days** after sign-in
(`POLICY.keepIdleMs`, `POLICY.keepAbsoluteMs`). An unbound session is refused (403) and stays at 12 h / 7 d.

**Locking the vault.** Until 2026-12-30 every client locked the vault after 15 minutes without use, and opening
it again needed the master password (or a passkey with PRF). Since #5169:

- the **web vault** and the **extension** lock only when the person locks them or after the time chosen on that
  device (never, the default; or 5 / 15 / 30 / 60 / 240 minutes), and stay open across a reload and a restart;
- after a lock, a **4-digit passcode** set on that device opens the vault again; the server counts the tries and
  the fifth wrong one in a row leaves only the master password (`POLICY.pinMaxTries`, `routes/devicepin.ts`);
  without a passcode a lock asks for the master password as before;
- an account that opens **only with a security key** keeps nothing on the device and cannot set a passcode
  (in the web vault it also keeps the fixed 15-minute lock);
- the **local MCP** is unchanged: 15 minutes without vault use (`idleMs`), then the master password.

**Hardened by #5221 (2026-12-30), `packages/core/src/quicklock.ts`, `apps/server/src/routes/devicepin.ts`:**

- *The time it locks.* The kept record holds the latest time it was written or read (`seen`): a device clock set
  back before that does not bring a copy past its deadline back to life, `touch()` does not move a deadline that
  has passed, and `expire()` seals (or drops) the copy while the app runs instead of at the next start. The
  clock is still the device's: set back *before* the deadline and kept there, it delays the lock (see below).
- *Two pages on one storage.* Every lock is counted beside the record (`gen`). A page whose open session is from
  before a lock made in another page cannot write the open copy back: `save()` answers false, the web vault and
  the extension then lock that page too; a write that was already under way is sealed again.
- *Signing out.* `QuickLock.signOut()` (and the web vault's sign-out, the "sign in again" of the second-step
  screen and the extension's sign-out) drops the copy and the server's half of the passcode before the session
  ends. `client.logout()` alone is not used where a session is kept.
- *Sessions the server keeps.* A new sign-in on a device names the session that device kept before
  (`POST /api/session/keep {old}`); the server ends it if it is a kept session of the same account. A lock that
  keeps nothing (no passcode) gives the session its usual lifetime back (`keep: false`). Before, both lived on
  unused for up to 90 days.
- *After the master password changes.* The server drops every device's passcode with the change (#5169); the web
  vault now removes this device's at once (`keeper.passwordChanged`) and offers to set one again, instead of
  saying "set" until the next lock failed.

**The iPhone's Password AutoFill extension (#5218, 2026-12-31).** Before: the extension's web view kept nothing
(`WKWebsiteDataStore.nonPersistent()`), so the master password was typed each time a password was filled. Now, on
iOS only (the Mac's extension is unchanged): the extension's web view keeps its storage, so the page keeps the open
session there as the app does (`quicklock.ts`: sealed under a key that cannot be taken out of the web view; the
storage is the extension's own container, marked "do not back up" like the app's). The extension opens from it
without the master password only while **the app's** vault is kept open: the app's page tells the app (`capVaultState`:
open or closed, and the lock time), the app writes that to the keychain group the two share (no secret in it;
this device only), and the extension reads it before it loads its page. Open and the lock time not passed: Face ID,
Touch ID or the iPhone's passcode first, then the picker. Anything else (locked, signed out, the time passed,
nothing written, an iPhone without a passcode): the page is loaded with `?caplock=1`, which locks or drops what the
extension kept, and the master password is asked as before. A key-only account never says "open".
The device's check is asked once the extension's sheet is on the screen (`viewDidAppear`; asked earlier it failed at
once and the extension closed with nothing, 2026-12-31). Cancelled, not matched or locked out: the extension closes.
Any other error of the check: the master password. No path reaches the kept session without the check having passed.
*What this adds:* a second kept session on the iPhone (the extension's own sign-in), with the residual risk of any
kept session (a copy of the device's storage taken while it is open); and whoever passes the iPhone's own check
(Face ID or its passcode) while the app's vault is open gets logins filled without the master password, which was
already true of the app itself since #5169. *Not added:* nothing decrypted is written, no list of logins leaves the
page, and the state in the keychain cannot open anything by itself (it only decides whether the extension's own
sealed session may be used). Code: `apps/ios/Sources/CapBundle/VaultState.swift`, `apps/ios/Shared/VaultStateBridge.swift`,
`apps/ios/AutoFill/CredentialProviderViewController.swift` → `openVault`, `apps/web/src/ui/quick.ts` → `tellApp`,
`apps/web/src/ui/keeper.ts` → `state`; tests `apps/ios/Tests/CapBundleTests/VaultStateTests.swift`,
`apps/ios/test/webkit.mjs` ("#5218").

**What #5221 leaves open (known, accepted for now):**

- *Locked is not signed out.* While the vault is locked with a passcode the token and the device key are still on
  the device and usable: what needs no vault key (reading ciphertext, overwriting or deleting items) works for
  whoever can run code as the person, for as long as the session is kept (90 days without use).
- *Another session of the same account can use up a passcode's tries* if it knows the passcode's id. The id is in
  that device's storage only and changes with every right passcode; using the tries up costs the owner the
  digits, never the vault (the master password still opens it).
- *A copy of an open profile opens the vault* (see the residual risk under the extension): nothing on the device
  can stop a copy that includes the non-extractable keys' storage. Read from the code; not tried on a real
  profile yet.
- *The device's clock before the deadline.* A person who sets the clock back while the copy is still inside its
  time, and keeps it there, is not locked out by the kept record (the app's own timer still locks a running app).
- *A device that stops between the server's answer and its own write* after a right passcode holds a passcode
  sealed under the old half: the digits then open nothing and the master password is asked for once.

*Difference from NIST SP 800-63B and why.* For AAL2, 800-63B asks for re-authentication after a fixed time
(12 h in revision 3, 24 h in revision 4) and after inactivity (30 min in revision 3, 1 h in revision 4). Until
2026-12-30 the vault met the inactivity part with the 15-minute lock. **With the defaults of #5169 it no longer
does:** a kept session on a device in use is not asked for the master password for up to 365 days, and for
inactivity only after 90 days, and where a lock time and a passcode are set the re-authentication is four digits
(limited to five tries by the server; not the memorized secret). This is a decision for
everyday use (the owner, 2026-12-30: opening the vault 20 times a day with the master password cost more than
the browser's own password store), and it moves the barrier to the device: the OS login and its screen lock.
What remains: a copied token alone is useless without the device's key (audit T-59) and cannot get the long
lifetime; items, the vault key and every shared key stay end-to-end encrypted on the server; what a session can
do without the vault key (read ciphertext, overwrite or delete items, see A3 residual risk) is bounded by the
sessions list and by ending sessions. Changing the master password, the recovery reset and an administrator
turning the account off end every other session at once. A person or a company that needs the 800-63B
behaviour chooses a lock time of 15 or 30 minutes and sets no passcode on that device (there is no setting yet
that an administrator can enforce for every member).

**Concurrent sessions.** One account may have **at most 20 sessions** at once (`POLICY.maxSessions`; every
browser, extension, phone, CLI login and enroll-only session counts). A new sign-in past 20 **ends the sessions
used least recently** (by `last_seen_at`) and is audited as `session_limit_end`; the new sign-in itself always
succeeds, so the owner can never be locked out by sessions an attacker made. The Security › Sessions screen lists
every session and ends one or all others (`GET` / `DELETE /api/sessions`). Remote MCP tokens are not sessions and
are limited separately. Test `apps/server/test/session-limit.test.ts`.

**A session that has ended, asked again (#5601).** A page or an app left open after its sign-in ended (expired,
ended from another device, over the limit of 20) asks once more and gets a 401, the same answer a made-up token
gets. The operator's count of refusals (`refused_hour`) used to put both on one route, so a handful of the owner's
own devices read as someone guessing (12/30 and 12/31 2026: 5 to 8 an hour on `/api/approvals`). The server now
keeps the SHA-256 of the token of every session row that goes away for 7 days (`session_ended`: the hash and the
time, no account, no address; a trigger on `session`, so no place that ends a session is left out) and counts
such a 401 under `<route>#ended`. That count alerts only from 60 an hour (a page asking in a loop, or an old token
replayed many times); a token that never was a session, a failed device proof and every 403 stay on the route
and keep the bar of 5. Nothing is opened by this: the token of an ended session is refused as before, the answer
does not say which of the two it was, and the hash kept is of a 256-bit random token that no longer works
anywhere. What it does not tell: which device asked (the count has no address by design; the audit's
`auth_rejected` rows have it). Tests `apps/server/test/session-ended.test.ts`,
`test/cloud/refusal-spike.unit.test.ts`.

## A4. Online password guesser

| threat | mitigation | code |
|---|---|---|
| brute force a known email | each guess costs one Argon2id on the attacker's side; 10 failures per (email, IP) and 50 per IP per 15 min; per email across every address (also through the onion relay) the 10th failure makes the next try wait 1 min, the 20th 5 min, the 30th and later 15 min (429 with `retry_after`) | `loginKeys`, `limitWait`, `recordFailure`, `POLICY.loginEmailSteps`; tests `apps/server/test/flow.test.ts` ("rate limits failed logins"), `apps/server/test/login-email-limit.test.ts` |
| timing on the hash | constant-time compare, also for unknown emails | `apps/server/src/util.ts` → `constantTimeEqual` |
| brute force the admin token | ≥ 32 chars, 10 failures per IP per window, audited | `requireAdmin` |
| brute force invite codes | 256-bit codes; guessing is infeasible | `POST /api/admin/invites` (`randomToken`) |

**Residual risk:** an attacker with many IPs gets about 30 guesses per email
per 20 minutes (監査 T-07); the same waits also hold the owner back while the
attack goes on (at most 15 minutes at a time, never a lock). Outside Cloudflare (local dev)
a missing `cf-connecting-ip` puts all clients under the key `unknown`
(`ipOf`).

### Second step required (`REQUIRE_SECOND_FACTOR`, ASVS V6.3.3)

A guessed or phished master password alone must not open the vault. The server can ask every
master-password sign-in for a second step:

| value | sign-in needs | for |
|---|---|---|
| unset / `0` (default of the open edition) | the second step only if the owner turned one on | a self-hosted server for one person |
| `1` | a security key **or** the authenticator app | a company server |
| `hardware` (ASVS L3) | a security key (FIDO / WebAuthn, touch to approve); the app's codes are not taken | the hosted service, high-assurance servers |

- **Passkey sign-in** (user verification required) is already two factors, one of them hardware and
  phishing-resistant (bound to the site), and is not affected.
- **An account without the step it needs** gets, after the right master password, an **enroll-only
  session** (`second_factor_setup` instead of `wrapped_vk`; `session.enroll_only = 1`). It can only see
  and add a security key, set up the app, get backup codes, read its account row and sign out
  (`ENROLL_PATHS` in `apps/server/src/http.ts`); everything else answers 403 `second factor setup required`.
  It never becomes a vault session: the owner signs in again, and that sign-in asks for the new step.

**Relaxations and why (V6.3.3 asks for the rationale):**

1. *Enrolment at the next sign-in trusts the master password once (trust on first use).* Someone who
   already knows the password could add their own key first. Mitigations: the enroll-only session
   reaches no vault data (items are end-to-end encrypted anyway); adding a key or the app mails the
   owner at once (`notifyAccount`, audit T-06) and is audited; a key or the app can be removed only
   with the master password; the recovery-code reset removes every key. New accounts on a server with
   the setting meet it on their first sign-in, before any item is stored.
2. *Backup codes are still taken under `hardware`.* They are the way back when the key is lost (the
   alternative is the recovery-code reset, which re-keys the vault). Each works once, is stored as a
   keyed HMAC (audit T-25), is shown once, and using one is audited and counts toward the sign-in limits.
3. *The CLI, the extension and the apps cannot touch a key for this site*; they finish the sign-in
   through the approve page in a browser (number matching, audit T-29), which is the same key.
4. *The open edition leaves it off by default:* a self-hosted server run by one person for themselves
   would otherwise lock its owner out on an upgrade. The operator turns it on in `wrangler.jsonc`.

Code: `apps/server/src/config.ts` (`REQUIRE_SECOND_FACTOR`), `apps/server/src/routes/account.ts`
(`/api/login`), `apps/server/src/routes/seckeys.ts` (`kindsOf`), `apps/server/src/http.ts`
(`requireSession`, `ENROLL_PATHS`), `apps/server/migrations/0048_session_enroll_only.sql`,
`packages/core/src/client.ts` (`SecondFactorSetupRequired`), `apps/web/src/ui/second.ts` (`renderEnroll`);
test `apps/server/test/require-second.test.ts`.

### Authenticator app codes (ASVS V6.5.5)

A 6-digit code is taken for its own 30-second step and the one before it, never for a future step, and each step
only once per account (`totp_step`: a code that signed in, or a later one, is not taken again). So a code is good
for at most 60 seconds from when the app first shows it. The step before is kept on purpose: a code typed in as
the window turns would otherwise fail, and a code seen over a shoulder is still dead once used. Clocks running
ahead are not helped (the app's phone sets its clock from the network). Out-of-band sign-in approvals (the
approve page for the CLI and the extension) live 5 minutes (`POLICY.challengeMs`), set-up of the app 10 minutes.
Code: `apps/server/src/second.ts` → `totpStep`; test `apps/server/test/second-totp.test.ts` (a code of the next
window is refused).

## A5. Malicious or compromised server operator or code

The Worker code, its deploy pipeline, or the account it runs in is under the
attacker's control — including the instance owner turning hostile toward
other users of their instance. This is the strongest attacker the design aims
to resist for data **already stored**; it cannot be fully resisted for a user
who keeps using the instance.

| threat | mitigation | code |
|---|---|---|
| serve weak KDF params so the password is cheap to crack | client floor / ceiling | `packages/core/src/params.ts` → `isKdfAcceptable` |
| lower KDF params on password change | rejected client-side and server-side | `assertKdfUpgradeOnly`; `POST /api/account/password` |
| swap ciphertext between items, accounts or revisions | AAD | `packages/core/src/crypto.ts` → `wrap`, `encryptItem` |
| read the vault | server never receives MK, KEK or VK | `packages/core/src/client.ts` → `CapClient.register`, `CapClient.login` |
| serve a malicious client | CLI and local MCP run from the user's own checkout; web app has SRI and a reproducible `build.json` | `apps/web/scripts/build.mjs` |
| roll a vault back to an older consistent copy, or leave rows out of `/api/sync` (監査 T-10) | after each write the client signs the vault state — max seq, key_gen and SHA-256 over the live `(id, revision)` list — with HMAC under `HKDF(vault key, "cap/v1/manifest")` and stores it; the server keeps it only for the current max seq and key_gen and never lowers it. `sync()` throws `RollbackDetected` when the MAC fails, the seq is below the highest this device verified (`ManifestSeqStore`), the manifest signs rows the server did not send or the rows hash differently, or the manifest is gone after this device saw one | `packages/core/src/manifest.ts`; `packages/core/src/client.ts` → `checkManifest`, `updateManifest`; `apps/server/src/routes/items.ts` → `PUT /api/manifest`, `GET /api/sync` |

**Residual risk:**

- **Key swaps (audit T-60).** The server lists members' public keys (v1 and v2);
  devices seal only to the keys in contact codes and in the roster pins, so a
  swapped key shows ⚠ and a rotation refuses. A member added without checking
  ("continue without checking") is sealed to the key the server lists — in an
  all-v2 vault its listed v2 key (#1765).
- **AK is an offline oracle.** A hostile server sees AK at every login and
  can test password guesses offline at Argon2id cost each. Only a strong
  master password helps. OPAQUE-style login planned (v1.0).
- **Rollback and withholding (監査 T-10, partly closed).** The vault manifest
  (above) catches an older copy or missing rows once a device has verified a
  manifest. The web vault (IndexedDB `cap-manifests`), the extension
  (`storage.local`) and the CLI (`~/.cap/manifests.json`) keep the store on
  disk. When `RollbackDetected` is thrown the client refuses every item write
  and offline copy until it is locked (`CapClient.rollback`); the web vault
  shows a red band at the top and shows nothing from that copy, the extension
  locks and says why, the CLI prints a warning. Left open: (1) a device that
  has never seen a manifest for a vault (first sign-in on a new device) can be
  shown any correctly signed older state; (2) rows written after the latest manifest (an older
  client, a manifest write that failed, the daily trash purge) are not covered
  until the next write signs again; (3) right after a shared vault's key is
  rotated, a manifest under the old key_gen is not checked until the member who
  rotated signs again (done in the same `removeVaultMember` call); (4) the
  offline copy keeps the last verified manifest and its live list per vault
  (`OfflineSnapshot.manifests`) and `unlockOffline` checks the MAC, the seq
  and every kept row against it, but a copy taken before manifests existed
  opens unchecked, and the seq is not compared with the device's store (a
  copy can lawfully lag behind it).
- **Web app trust.** A hostile server can serve JavaScript that exfiltrates
  the password; SRI only helps if the HTML is trusted. The browser extension
  (C10) and the CLI ship their own code and do not load JavaScript from the
  server.
- Denial of service and data deletion at will (see A3).

## A6. Malicious AI agent / prompt injection

An AI connected through MCP, or one following instructions planted in a web
page, email or item note.

| threat | mitigation | code |
|---|---|---|
| obtain the master password | `unlock` never takes it; the user types it on a local page the AI cannot reach | `apps/mcp-local/src/confirm.ts` → `ConfirmBroker`; `apps/mcp-local/src/server.ts` → `unlock` tool |
| read secrets | metadata-only tools; `fill` copies to the clipboard and returns nothing (cleared after 30 s); `reveal` is off by default (`--allow-reveal`), never available to a service account, and needs the master password again for that exact item and field | `apps/mcp-local/src/server.ts` → `fill`, `reveal`; `apps/mcp-local/src/policy.ts`; `apps/mcp-local/src/vault.ts` → `metaOf` |
| enumerate sensitive items | `ai: never` items are invisible | `apps/mcp-local/src/vault.ts` → `isAiNever` |
| approve its own request through a tool argument or env var | none exists; the in-process test hook is a constructor option only | `apps/mcp-local/src/server.ts` → `testOnlyConfirm` |
| silent disclosure | audit line per reveal / fill | `apps/mcp-local/src/server.ts` (`~/.cap/audit.log`) |
| vault left open | 15-minute idle lock | `apps/mcp-local/src/server.ts` → `idleMs` |
| use the remote MCP to decrypt | no key material in the Worker; tools return alias data and counts only | C7, A16 |

**Residual risk:** a user who approves a reveal without reading the page
discloses that one value. The clipboard is readable by every local app for
up to 30 s. Titles, usernames and sites are visible to the AI by default.
Typing into the focused window (instead of the clipboard) with site matching
planned (v0.3).

## A7. Compromised device / malicious browser extension

Malware running as the user, or an extension with access to the vault's page.

| threat | mitigation | code |
|---|---|---|
| read keys from disk | no password, and no key made from the master password, is ever written to disk. **Weaker since #5169 (2026-12-30).** Before: the web vault kept an unlocked session only for the 15-minute window, in the tab's `sessionStorage`, and the extension kept nothing. Now the web vault and the extension keep the open session (token and vault keys) in IndexedDB until the vault is locked or signed out, sealed with AES-GCM under a key generated `extractable: false`. That stops a script and a copy of the sealed bytes alone; it does **not** stop malware running as the user, or a copy of the whole browser profile, from using the key where it lies: taken while the vault is open, such a copy opens the vault. After a lock with a passcode the copy needs the server's half as well (five guesses, then the master password); after a lock without one nothing is left. A key-only account keeps nothing | `apps/cli/src/cap.ts` → `save`; `packages/core/src/quicklock.ts`; `apps/web/src/ui/quick.ts`; `apps/extension/src/background.ts` → `keep` |
| read keys from memory later | `lock()` / `logout()` overwrite AK and VK. Since #5169 the web vault and the extension lock by themselves only after the time the person chose (never by default), so the keys stay in memory, and in the kept session, for as long as the vault is open; the local MCP still locks after 15 min | `packages/core/src/client.ts` → `CapClient.lock`; `apps/web/src/ui/autolock.ts` → `armAutoLock`; `apps/extension/src/background.ts` → `autoLock` |
| inject script into the page | strict CSP and Trusted Types stop page-level injection (not extensions with host permissions) | `apps/server/src/cspweb.ts` → `cspWeb` |
| frame the vault | `frame-ancestors 'none'` | `CSP_WEB` |

**Residual risk:** an extension with host permission on the vault's origin,
a keylogger, or a memory reader during an unlocked session gets everything.
No password manager can prevent this; the mitigations only shorten the
window. JavaScript strings (the password, decrypted JSON) cannot be zeroed.
Passkey (WebAuthn PRF) unlock keeps the master password out of the keyboard
path in the web vault (C9); the extension cannot use it (C10) and asks for
the master password. The extension itself has no host permission on other
sites and is reached by pages only through a click (A17).

## A22. Device thief vs. the offline copy (v0.17)

Someone holding a phone or computer on which the offline copy was turned on
(C13), locked vault, no master password.

| threat | mitigation | code |
|---|---|---|
| read passwords from the copy | ciphertext only; the VK is wrapped by the KEK from Argon2id | `apps/web/src/offline.ts`; `packages/core/src/client.ts` → `CapClient.unlockOffline` |
| guess the master password offline | one Argon2id (≥ `MIN_KDF`) per guess | `packages/core/src/params.ts` → `isKdfAcceptable` |
| use the copy to change the vault | the offline client has no session and makes no network call | `CapClient.call` |

**Residual risk:** a weak master password falls to offline guessing, as in A1.

## A23. Service account token thief (v1.1)

Someone who copied a `capsa_…` token (from a CI secret, an MCP settings file
or a shell history).

| threat | mitigation | code |
|---|---|---|
| open the personal vault | a service account has none; its key pair is not the owner's | `packages/core/src/service.ts` |
| open other shared vaults | it is a member only of the vaults it was given | `apps/server/src/routes/members.ts` |
| keep reading after the owner notices | delete it (or take the vault away): the vault gets a new key and the token's sessions end | `packages/core/src/client.ts` → `deleteServiceAccount` |

**Residual risk:** until the owner deletes it or it expires, the thief reads
(and, with `write`, changes) what the token was given, as C17 says.

## A8. Insider at the hosting provider

An employee or system at the hosting provider (Cloudflare) with access to
storage, secrets and the runtime.

**Gets:** what A1 gets, plus Worker secrets (`PEPPER`, `ADMIN_TOKEN`), plus
the ability to change code or observe requests in memory — i.e. A1 + A5.

| threat | mitigation | code |
|---|---|---|
| read the vault from storage | end-to-end encryption; no decrypting key ever reaches the provider | C1, `packages/core/src/client.ts` |
| crack passwords with the pepper | Argon2id cost per guess; AK is 256 bits | `packages/core/src/crypto.ts` → `deriveMasterKey` |
| mint invites with the admin token | invites only grant a new, empty account; they never grant access to existing vaults | `POST /api/admin/invites` |
| observe AK in transit inside the Worker | none beyond A5 | — |

**Residual risk:** same as A5 (AK oracle, malicious web code, rollback),
plus full metadata. Users who want to exclude the provider should use the CLI
or local MCP and a strong master password; OPAQUE planned (v1.0).

## A9. Account enumerator

Someone wants to learn whether an email has an account on an instance.

**The problem.** Prelogin must return an account's real salt and KDF
parameters. Accounts may raise their parameters, so if unknown emails always
got `DEFAULT_KDF`, any raised answer would prove the account exists.

**The fix** (`apps/server/src/prelogin.ts`):

1. Real accounts may only hold KDF parameters from a finite public ladder
   (`KDF_LADDER` in `packages/core/src/params.ts`); `parseKdf` enforces it on
   register and password change.
2. An unknown email is answered from `r = HMAC-SHA-256(PEPPER, "prelogin|" ∥
   email)`: salt = `r[0..16)`; KDF = `DEFAULT_KDF` with probability
   218/256, otherwise one ladder rung per axis chosen from `r[16..20)`
   (`fakeKdf`, `ladderIndex`). Every value a real account can hold is
   reachable, and the same email always gets the same answer.
3. Both branches go through `preloginAnswer`, so the JSON shape, key order and
   types are identical; the HMAC is computed on every request.

| threat | mitigation | code / test |
|---|---|---|
| distinguish by response shape or types | single response builder | `preloginAnswer`; test `apps/server/test/prelogin.test.ts` ("identical shape") |
| distinguish by raised KDF | fake answers cover the whole ladder | `fakeKdf`; tests "every fake output is on the ladder …", "unknown emails sometimes get raised parameters" |
| ask twice and compare | deterministic, normalised email | `fakePrelogin`, `normEmail`; test "stable across calls" |
| login timing | hash compare runs for unknown emails | `POST /api/login` |
| register 409 | with `SIGNUP=invite`, a request without a valid code is rejected (403) before the email is looked at | `POST /api/register` |

**Residual risk:**

- **Statistical prior.** If almost no real users raise parameters, a raised
  answer is slightly more likely to be fake than real, and vice versa; the
  attacker learns a probability, not a fact.
- **Salt change over time.** A real account's salt changes when the master
  password changes; a fake answer never changes. An attacker who polls an
  email for months can tell.
- **Pre-ladder accounts.** An account created with off-ladder parameters
  before this change still answers them; such parameters only exist on
  instances that ran an earlier build.
- **`SIGNUP=open`** answers 409 for an existing email; so does
  `SIGNUP=invite` to someone holding a valid code. Instances should run
  `invite` or `closed`.
- Polling is slowed by per-IP limits (implemented in v0.1): `/api/prelogin`
  and `/api/passkey/login/options` 100 per IP per 15 min, `/api/register` 10
  per IP per 15 min (`overLimit` in `apps/server/src/index.ts`, `POLICY` in
  `apps/server/src/config.ts`). Many IPs still get many tries.

## A10. Unauthorised registrant / invite abuser

Someone wants an account on an instance that is not meant for them, or wants
to reuse an invite.

| threat | mitigation | code / test |
|---|---|---|
| register without permission | `SIGNUP=closed` → 403; `SIGNUP=invite` → 403 without a valid code; `SIGNUP` defaults to `closed` when unset | `POST /api/register`; `apps/server/src/config.ts` → `loadConfig`; tests `apps/server/test/invite.test.ts` |
| reuse a code | consumed in the same transaction as account creation; second use → 403; five parallel uses → exactly one account | `POST /api/register` (D1 batch); tests "used code → 403", "concurrent use …" |
| use an expired / revoked code | `expires_at` checked in the claiming `UPDATE`; `DELETE /api/admin/invites/:id` removes unused codes | tests "expired → 403", "a revoked code → 403" |
| burn a code with a failing request | a duplicate email aborts the batch and leaves the code unused | test "a duplicate email does not burn the code" |
| read codes from the admin list or D1 | only SHA-256 stored; the list never returns codes | `GET /api/admin/invites`; test "returns the code once and never lists it" |
| steal the admin token | secret only, ≥ 32 chars, constant-time compare, rate-limited, audited | `requireAdmin` |

**Residual risk:** an unused code that leaks can be used by whoever has it
first (set `ttl_seconds`, revoke unused codes). The admin token is a single
static secret with no rotation or scoping — rotation by `wrangler secret put`;
scoped admin sessions planned (v0.6).

## A11. Alias abuser (v0.3-v0.4)

A business that leaks or sells an alias, or a spammer who got it. The user
sees which alias (and so, in the vault app, which site) started receiving
authenticated mail from another registrable domain, and disables it. See C8.

**Residual risk:** forwarded mail passes through the Worker in clear (it is
email, not vault data). A user can link at most one alias per item.

## A14. Spoofed sender faking a leak

Goal: make a site look like it leaked (or hide a real leak) by forging the
`From:` header or adding a fake `Authentication-Results` header.

| attack | mitigation | code |
|---|---|---|
| forged `From:` from another company | not authenticated -> `unverified`, shown but never a leak | `assessSender`, `classifySenders`; tests "a forged From is forwarded but marked unauthenticated" |
| own `Authentication-Results: ...dmarc=pass` header | ignored: only the first header (prepended by Email Routing) with authserv-id `mx.cloudflare.net` is read; `Headers.get` joins duplicates, so only the part before the first `, mx.cloudflare.net;` counts | `parseAuthResults`; test "reads only the first of several joined headers" |
| fake display name `"support@example.com" <x@example.net>` | the domain is taken from the angle-bracket address | `fromDomain` |
| signature from an unrelated domain | must align with the From domain; ESP-only gives `possible_leak` | `assessSender` |

**Residual risk:** an attacker who controls a real, authenticated mail domain
can make an alias show a leak from *that* domain, which is accurate (they do
have the address). An unauthenticated-only leak is not flagged. The list of
ESPs is static.

## A15. Alias enumerator

Goal: find which alias addresses exist (to spam them or link them to a user).

| attack | mitigation | code |
|---|---|---|
| send mail to guessed addresses | unknown, disabled and destination-less aliases get the same reject reason; unknown ones leave no row | `planEmail`, `REJECT_REASON`; test "unknown, disabled and destination-less aliases are rejected alike" |
| guess the address space | two words from 256 plus four base-36 characters: about 2^36 per domain | `packages/core/src/alias.ts` → `generateAliasLocal` |
| probe the API | `/api/aliases*` needs a session and returns only the caller's aliases; off entirely when `ALIAS_DOMAIN` is empty | `requireSession`; test "are private to their account" |

**Residual risk:** response timing may differ between unknown and known
aliases; brute force at mail volume is limited only by Cloudflare's email
limits.

## A16. Remote MCP token thief

Goal: use a stolen `capmcp_...` token (from an agent's config file, logs or
a compromised machine).

| gets | does not get | code |
|---|---|---|
| alias addresses, sender domains, message counts, leak guesses, vault counts; can create and list aliases | any item, title, URL, username, password, note, key or session | `apps/server/src/mcp.ts` → `handleRpc`; test "speaks JSON-RPC and never returns secrets" |

Mitigations: the token is shown once and stored as SHA-256 only (a D1 thief
cannot use it); revoke in the Security screen ends access on the next
request; `last_used_at` and the audit log show use; per-token rate limit.

**Residual risk:** access lasts until the user notices and revokes; tokens do
not expire. Alias addresses and sender domains are personal data. Token
expiry and scoped tokens are a later version.

## A17. Malicious web page (vs. the extension)

Any page the user visits, including one with injected script, trying to get
credentials out of the extension.

| threat | mitigation | code |
|---|---|---|
| message the background to list or fill items | no `externally_connectable`; content code sends no messages; background accepts only its own popup | `apps/extension/src/protocol.ts` → `isTrustedUiSender` |
| trigger a fill on load | no content scripts in the manifest; nothing is injected until the user clicks the popup or presses the shortcut | `apps/extension/src/manifest.ts` → `buildManifest` |
| hidden honeypot field or invisible overlay | only visible, enabled fields that are on top at their centre are written | `apps/extension/src/fields.ts` → `isVisibleField`; `apps/extension/src/content.ts` → `collect` |
| embed a site's login page in an iframe to harvest it | a frame is chosen only if its registrable domain equals the item's and the top page's does too | `apps/extension/src/site.ts` → `chooseFillFrame` |
| navigate between probe and fill | top frame URL re-checked against the tab, and the filler re-checks its own origin | `chooseFillFrame`; `apps/extension/src/content.ts` → `fill` |
| lie in its probe answer (claim to be the top frame) | the background uses frame ids and URLs from the browser, and only frame 0 is treated as the top | `chooseFillFrame` |

| (passkeys) forge or replay a request for another site | the origin and rpId come from the browser, not the page; requests carry only fixed fields | `passkeySenderOrigin`, `allowedRpId`, `parsePasskeyMessage` |
| (passkeys) pop approval windows to annoy or trick | windows show the rpId from the tab URL; conditional requests do not open one (they only show a suggestion under the username field, in a closed shadow root, that a page script cannot click: isTrusted only); nothing happens without a click | `apps/extension/src/passkey-page.ts`, `apps/extension/src/passkey-bridge.ts`, `apps/extension/src/passkey.ts` |
| (passkeys) read another tab's answer | answers go back over the port of the tab that asked, then `postMessage` to that same window only | `apps/extension/src/passkey-bridge.ts` |

**Residual risk:** script on a page of the item's own site (XSS there) reads
filled values. Same-site subdomains receive fills. With passkeys on, script on
the passkey's own site can start a sign-in request (the person still has to
approve it in the extension window); a person who approves without reading
the shown site can be fooled the same way as with any passkey prompt. A page
script could also wrap the shim before it runs and show fake prompts, but it
cannot produce a valid signature without the person's click.

## A18. Phishing look-alike domain

A site such as `examp1e.com`, `example.com.evil.test`, a punycode homograph
or a tenant on a shared host, made to look like the real login page.

| threat | mitigation | code |
|---|---|---|
| get a fill | registrable domain must equal the item's; suffix tricks, `user@host` URLs and shared-host tenants are separate sites | `apps/extension/src/site.ts` → `siteMatches`; `packages/core` → `registrableDomain` |
| get the user to pick the item | the popup lists only matching items for the page; a look-alike shows none | `apps/extension/src/site.ts` → `itemsForPage` |
| harvest via an alias | aliases are per site, so mail from a phished site arrives at the alias of the site you created it for and shows as a leak there | C8 |

**Residual risk:** the user can still search, copy a password and paste it
into the phishing page. The absence of a match is the only signal.

## A19. Compromised extension update

The extension's code is replaced by a malicious version (stolen store
credentials, a hostile maintainer, or a compromised build machine).

| threat | mitigation | code |
|---|---|---|
| read the vault | not preventable while unlocked: the extension holds VK by design | — |
| reach every site | no host permissions except the optional instance host; pages only via `activeTab` (a click) | `apps/extension/src/manifest.ts` → `BASE_PERMISSIONS`, `OPTIONAL_HOSTS` |
| hide the change | deterministic zips with SHA-256 in `dist/build.json`, so a store package can be compared with a local build | `apps/extension/scripts/build.mjs` |
| load code at runtime | CSP without remote origins or `unsafe-eval`; build rejects `eval` | `apps/extension/src/manifest.ts` → `CSP` |

**Residual risk:** an update can add permissions (the browser prompts for new
host permissions but not for every change) and read whatever is unlocked.
Users who do not want this trust can load a build of their own checkout
unpacked and skip store updates. Signed releases planned (v0.6).

## A20. Browser stops the extension background

Chrome suspends an idle MV3 service worker and restarts it on updates or
crashes; Firefox suspends event pages.

| threat | mitigation | code |
|---|---|---|
| keys written somewhere so they survive | **by design since #5169 (2026-12-30; before, nothing was persisted):** the open session is kept in IndexedDB, sealed under a non-extractable key, so the restarted background opens the vault again without the person (C10 "keys or plaintext persisted"). A key-only account keeps nothing | `apps/extension/src/background.ts` → `keep`, `ready`, `bringBack`; `packages/core/src/quicklock.ts` |
| an unlocked vault outlives the time the person chose | the deadline is stored with the kept session (`until`) and moved once a minute while there is input; a background that comes back past it finds the session locked (sealed under the passcode, or dropped), never open; a lock while the session is being brought back locks what is kept too (`epoch`). **#5221:** a deadline that has passed is not moved by later input, and a clock set back before the record's last use does not reopen it (`seen`) | `apps/extension/src/background.ts` → `autoLock`, `lockAt`, `bringBack`; `packages/core/src/quicklock.ts` → `restore`, `touch` |
| a half-finished fill after restart | every fill starts with a fresh probe (from the popup, the icon's list, or the page's "a form is here" for the fill with no click) | `apps/extension/src/background.ts` → `fill` |

**Residual risk:** since #5169 a restart no longer protects anything: with
"never lock" (the default) the vault is open again after every restart of
the background, the browser and the computer, for whoever uses that browser
profile (C10 residual risk). Before 2026-12-30 a restart meant a full login.

## A21. Trusted contact and operator vs. emergency access (v0.7)

**Trusted contact acting early or after being dropped.** The contact holds a
session and their own private key, and wants the grantor's vault without the
grantor's consent.

| threat | mitigation | code |
|---|---|---|
| request and read at once | the sealed VK is not returned and `vaultAccess` refuses the vault until approved or `wait_days` have passed by server time | `emergencyGranted`; `apps/server/test/emergency.test.ts` |
| keep access after a rejection | `idle` resets the wait; a new request starts it over and is shown again | `/api/emergency/:id/reject` |
| write with view access | role `read` → 403 on writes | `roleIn` |

**Operator or compromised server code.** Holds D1 and can change the Worker.

| threat | mitigation | code |
|---|---|---|
| read VK from `emergency_access` | the row has VK sealed to the contact's X25519 key only; same as A1 for ciphertext | `sealEmergencyKey` |
| make the grantor seal VK to the operator's key | the key comes from the contact code (out of band), not from the server | `addTrustedContact`, `parseContactCode` |
| skip the wait or hide a request | **not prevented**: the server enforces the wait and serves the sealed VK. An operator can hand it to the contact early, but that only helps the chosen contact, who already was going to get it; the operator still cannot open it | — |

**Residual risk:** emergency access trusts the server's clock and honesty for
*when* the contact gets the sealed VK, never for *who* can open it. A colluding
operator and contact can skip the wait.

## A12. Supply chain

| threat | mitigation | code |
|---|---|---|
| hand-rolled crypto bugs | only WebCrypto and `hash-wasm` | `packages/core/src/crypto.ts`, `apps/server/src/util.ts` |
| dependency drift | exact versions in `package-lock.json` | `package-lock.json` |
| config leaking into code | every deployment value read in one file | `apps/server/src/config.ts` → `loadConfig` |
| modified web bundle | SRI + deterministic build hashes | `apps/web/scripts/build.mjs` |
| modified extension package | deterministic zips with SHA-256 in `dist/build.json` | `apps/extension/scripts/build.mjs` (A19) |
| a risky component or dangerous function without its guard | listed with its guard in `docs/DANGEROUS.md` (R1–R5, D1–D8); `npm run lint:danger` fails on an unlisted dangerous API or a lost guard | `scripts/danger-inventory.mjs`, `docs/danger-inventory.json` |

**Residual risk:** no signed releases — planned (v0.6). `hono`, `wrangler`
and the MCP SDK run with full privileges in their process; the isolation
around each (Workers isolate, stdio only, loopback confirmation) is in
`docs/DANGEROUS.md`.

## A13. Operator mistakes and lost secrets

| threat | mitigation | code |
|---|---|---|
| missing / short pepper or admin token | Worker refuses to serve | `apps/server/src/config.ts` → `loadConfig` |
| signup left open | `SIGNUP` defaults to `closed`; README says to close or switch to `invite` | `loadConfig`; `README.md` |
| forgotten master password | the recovery code unwraps VK; `/api/recovery/reset` sets a new master password, moves the vault to a new VK (audit T-11) and signs out every session | `packages/core/src/generate.ts` → `newRecoveryCode`; `apps/server/src/index.ts` → `/api/recovery/reset` |
| internal errors leak details | generic error bodies | `app.onError` |
| `PEPPER` leaked or must be replaced (audit T-15) | `PEPPER_NEXT`: every hash carries its pepper version and moves to the new one at the next sign-in; TOTP seals have their own key `TOTP_SEAL_KEY` and name the key they were made with | `apps/server/src/config.ts` → `parsePeppers`; `apps/server/src/util.ts` → `matchesAuth`; `apps/server/src/second.ts` → `seal` / `unseal` |

### Admin tokens: scopes, expiry and rotation (operations, audit T-14)

`ADMIN_TOKEN` keeps working as before (every scope, no expiry) — a self-hosted server with only that secret
needs nothing new. For the hosted service, give each tool its own token in `ADMIN_TOKENS`:

```json
[{ "name": "helpdesk", "scope": ["support"], "hash": "<sha256 hex of the token>", "expires": "2027-03-31T00:00:00Z" },
 { "name": "prod-check", "scope": ["invites", "accounts"], "hash": "…", "expires": "2027-03-31T00:00:00Z" }]
```

Scopes: `invites` (/api/admin/invites), `support` (/api/admin/support), `accounts` (/api/admin/accounts,
/api/admin/aliases, /api/admin/audit/verify), `pro` (the hosted edition's backup, pro-sites, alert test,
review-plan, crypto). The secret holds only `hash` — make a token with `openssl rand -base64 32`, hash it with
`printf %s "$T" | sha256sum`, and keep the token itself only in the tool that uses it. With
`ADMIN_ACCESS_AUD` (var) and `ADMIN_ACCESS_TEAM`, every admin call must also pass Cloudflare Access (an
Access application over `/api/admin/*`; tools use an Access service token, `CF_ACCESS_CLIENT_ID` /
`CF_ACCESS_CLIENT_SECRET` in `prod-check.mjs`).

Rotating a token (no moment without a working one):

1. **Add the new one.** Make a new token, add an entry with a new `name`, its `hash`, the same scope and a
   new `expires` to `ADMIN_TOKENS` beside the old entry, and `npx wrangler secret put ADMIN_TOKENS`.
2. **Switch the tool.** Put the new token where the tool reads it (the operator's token store, a CI
   secret) and run it once (for prod-check: one run; `/api/admin/invites` answers 201).
3. **Remove the old one.** Delete the old entry from `ADMIN_TOKENS` and put the secret again. Its calls are
   now 401 (`admin_auth_fail` in the audit log shows anything still using it).

An entry past `expires` is already refused (401, `admin_token_expired`); remove it at the next rotation.
Rotate at least every 90 days and at once when a device or a person with a token goes. `ADMIN_TOKEN` itself
is rotated the same way: add a scoped entry with every scope, move the tools to it, then
`npx wrangler secret delete ADMIN_TOKEN`.

### Replacing PEPPER (operations, audit T-15)

`auth_hash = SHA-256(AK ∥ pepper)` and `recovery_auth_hash = SHA-256(RAK ∥ pepper)` are stored with the
pepper version they were made with (`account.pepper_ver`, `account.recovery_pepper_ver`; every hash from
before migration 0042 is version 1). The server only sees AK / RAK when someone signs in / uses the
recovery code, so a hash can move to a new pepper only then. The steps:

1. **TOTP seals first (once, any time).** Put a new random secret in `TOTP_SEAL_KEY`
   (`openssl rand -hex 32 | npx wrangler secret put TOTP_SEAL_KEY`). New seals start `v2.`; old ones
   (`v1-<n>.` or no head = made with the pepper of version n / 1) still open, and each moves to `v2.` the
   next time its code is used. Without `TOTP_SEAL_KEY` (a self-hosted server that never set it) the seal key
   stays derived from the newest pepper, as before.
2. **Put the new pepper in `PEPPER_NEXT`** (`openssl rand -hex 32 | npx wrangler secret put PEPPER_NEXT`).
   Leave `PEPPER` as it is. From now on new accounts, password changes and recovery resets use version
   `PEPPER_VER + 1`; a right password at sign-in moves `auth_hash` there, a right recovery code moves
   `recovery_auth_hash`.
3. **Wait, and watch who is left:**
   `SELECT COUNT(*) FROM account WHERE pepper_ver < <new> OR recovery_pepper_ver < <new>;`
   and the seals: `SELECT COUNT(*) FROM account WHERE totp_enc IS NOT NULL AND totp_enc NOT LIKE 'v2.%';`.
   Recovery hashes move only when the recovery code is used, so most will stay behind: they are the reason
   to keep `PEPPER` until the end.
4. **Finish** once the remaining accounts are acceptable (or after a deadline announced to users): move the
   new value into `PEPPER`, set `PEPPER_VER` to the new version and delete `PEPPER_NEXT` — or simply delete
   `PEPPER` and keep `PEPPER_NEXT` alone (the same thing). An account still on the old version can then no
   longer sign in with its password (401) or use its recovery code; if the old pepper leaked, that is the point.
   Give them a way back before removing it (they sign in once during step 3).

What does not move: the made-up answers for unknown emails (`/api/prelogin`, passkey options) are keyed
with the **oldest** pepper the server has (`PEPPER` while it is set). Changing them while real accounts keep
their answers would tell the two apart, so they change only once, when `PEPPER` itself is removed in step 4.
Do not do step 2 and step 4 at once; never put the same value in both (the Worker refuses to start).

Backup codes (second step, audit T-25) are stored as `h2:<pepper version>:` + HMAC-SHA256(HMAC(pepper,
"cap-security backup codes v1"), "rc:" + code), so a D1 copy alone cannot test the 31^10 codes offline.
Codes kept in the older unkeyed SHA-256 form still work once each (the server never sees them in plain, so
they cannot be rewritten); new codes and every "new backup codes" use the keyed form with the newest pepper.
Codes made with a pepper stop working when that pepper is removed in step 4: ask users who still have them
to make new codes during step 3 (`SELECT COUNT(*) FROM account WHERE backup_codes LIKE '%"h2:<old>:%' OR (backup_codes IS NOT NULL AND backup_codes NOT LIKE '%h2:%');`).

**Residual risk:** **losing `PEPPER` locks every account out** (no data is
lost; the recovery code still unwraps VK from a D1 export, and
`/api/recovery/reset` needs the pepper to check `recovery_auth_hash`, so it
cannot help either). The shipped
`wrangler.jsonc` has `"SIGNUP": "open"` so the first account can be created.
`SIGNUP=invite` without `ADMIN_TOKEN` means nobody can register.

---

## Open items

| item | attacker | plan |
|---|---|---|
| token alone can delete every item | A3, A5 | client export exists (v0.6, needs the master password); keeping tombstoned ciphertext N days — planned |
| a plaintext CSV opened in a spreadsheet can run formulas from item fields | C1 | choosable (audit T-28): the CSV export has an "Open in a spreadsheet" option (web checkbox, `exportCsv(items, { spreadsheetSafe: true })`) that puts `'` before values starting with `= + - @`, tab or CR; it is off by default so other managers import the values unchanged |
| web register form has no invite field | A10 | invite field — planned (v0.2) |
| AK is an offline oracle | A5, A8 | OPAQUE — planned (v1.0); design and steps in [OPAQUE.md](OPAQUE.md) |
| rollback / withholding | A5 | VK-keyed manifest MAC in core and server (監査 T-10); writes refused after a detection; red band in the web vault, lock and warning in the extension, warning in the CLI; seq store on disk in all three; offline copy checked. Residual gaps listed under A5 |
| no session / audit retention | A1 | sessions: daily purge. Audit: `AUDIT_RETENTION_DAYS` / `AUDIT_IP_DAYS` (daily cron, `apps/server/src/auditchain.ts`) |
| passkey removal does not rotate VK | C9 | a "rotate VK now" step without the recovery code — planned (later version) |
| admin token has no rotation or scope | A10 | scoped admin sessions — planned (v0.6) |
| MCP tokens do not expire and have one scope | A16 | expiry + read-only tokens — planned (later version) |
| ESP list and public-suffix list are static | A14, C8 | refresh from upstream lists — planned (later version) |
| ~~rotation seals the new shared key to member keys as the server lists them (not pinned per device)~~ — **closed (audit T-60)** | A5, C12 | the roster item pins each checked key under SVK ([PQ_SHARING.md](PQ_SHARING.md) §3); the member list shows ✔ / ⚠ changed / not checked; rotation seals only to the pins and refuses on a mismatch before sending anything; unpinned members need an explicit confirmation (residual risk under C12) |
| ~~sealed vault keys use X25519 only: D1 copied today could be opened by a future quantum computer~~ — **closed for new data (audit T-60, 2026-12-12)** | A1, A5, A8 | X25519 + ML-KEM-768 (X-Wing) seals, hash-committed contact codes, roster pins, authenticated key upgrade, phase-2 rotation and phase-3 v1 off ([PQ_SHARING.md](PQ_SHARING.md)). Left open: bodies written before a vault's phase-2 rotation; vaults with a person still on v1; service accounts made before #1818 (v1 only, until made again); emergency grants not yet re-sealed (C11, C12) |
| ~~service accounts have only an X25519 key, so their vault-key seals stay v1~~ — **closed for new service accounts (#1818, 2026-12-12)** | A1, A5, A8, C12 | the token derives an X-Wing key too (`packages/core/src/service.ts`; the seed is never stored — the token is the only thing that opens anything, so nobody else needs it); the owner seals vault keys with v2 at creation and on every grant, to the keys it kept under its VK (`key_seal` v2 = X25519 ∥ X-Wing); rotations seal to the roster's v2 pin; the server refuses v1 seals for service accounts in v1-off vaults. Left open: service accounts made before — make them again (C12) |
| a member cannot leave a shared vault on their own | C12 | leave + rotation by the next owner action — later version |
| shared vaults have no names | C12 | a name encrypted under SVK — later version |
| emergency access: no email to the grantor on a request | A21, C11 | notice by email — planned (later version) |
| emergency access: takeover does not reset the grantor's master password | C11 | takeover flow — planned (later version) |
| alias reject timing | A15 | constant-time lookup path — planned (later version) |
| extension not in any store; Firefox add-on id is a placeholder | A19 | real store listings, signing and add-on id — needs a human decision |
| no passkey unlock in the extension | A7, C10 | not feasible with WebAuthn's origin binding; would need native messaging or a companion page — later version |
| a deleted account's membership is removed without a key rotation | C12, A5 | the person knew the shared vault key; with the account gone the server serves them nothing, so it matters only against a hostile operator (as for "leave"). An owner can remove and re-add to rotate — rotation on a member's departure, together with "leave" — later version |
| a delegated domain's Cloudflare zone stays in the operator's account after the account is deleted | — | the row is removed, mail to it is rejected; the operator removes the zone by hand — later version |
| Firefox event-page suspension while unlocked | A20 | verify keepalive on Firefox 128+; early lock is the failure mode |
| site passkeys not yet tried on real sites (Chrome and Firefox) | A17, C10 | real-browser check on webauthn.io and similar — tracked as a separate task |
| offline copy can be rolled back to an older record by someone with the device | C13 | same VK-keyed manifest MAC as the server rollback item |
| passkey sign count is always 0 | A17 | sites that require an increasing counter would refuse; keep 0 (as synced passkeys do) unless a site needs it |

Resolved in this version: distributed guessing per email (A4, 監査 T-07: a
per-email key across every address with stepped waits, `limitWait`); prelogin KDF parameters revealed raised-KDF
accounts (A9, fixed by the ladder + fake parameters); open registration
without invites (A10, `SIGNUP=invite`); CLI / client accepted `http://`
servers (A2, `checkServerUrl`); item writes not audited and no session list /
revoke (A3, `item_put` / `item_delete`, `/api/sessions`, web Security
screen); prelogin / register not rate-limited (A9, `overLimit`); no
recovery-code reset (A13, `/api/recovery/reset`); passkey unlock (C9);
remote MCP (C7, A16, v0.2); email aliases and leak monitoring (C8, A11,
A14, A15, v0.3-v0.4); v0.8 (C12): member keys are checked by fingerprint
before a vault key is sealed to them, client item lists are keyed by
(vault, id), and removing a member rotates the shared vault key. Audit T-11
(was "passkey removal / recovery reset do not rotate VK"): the recovery reset
moves the personal vault to a new VK — every item key and the private key are
re-wrapped, a reset that leaves anything under the old VK is refused (409),
writes under the old key generation are refused, passkeys and trusted
contacts' sealed keys are invalidated (C9, C11).
