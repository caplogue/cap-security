# CAP SECURITY — Design (v0.8 draft)

CAP SECURITY is a self-hosted, open-source password manager that runs on your own
Cloudflare account. Every user deploys their own instance. The server only ever
stores ciphertext.

Goals, in order:

1. **Zero knowledge.** The server (and anyone who steals its database) learns
   nothing but ciphertext, sizes and timestamps.
2. **AI without leaking secrets.** An AI assistant can help (find an item, fill a
   login, create an alias) through MCP, but never sees a plaintext secret unless
   the user approves that single disclosure.
3. **Leak detection by design.** Every site gets its own email alias. When spam
   arrives at an alias, you know exactly which business leaked it.
4. **Owned by the user.** One-click deploy, no central account, no lock-in.
   Everything that names a host, domain or account lives in one config file.

Non-goals for v0.6: sharing screens and member management (v0.6 lays the vault
layer and the account key pairs they will use), central leak feed, passkey
unlock inside the browser extension (see §1).

---

## 1. Components

```
packages/core     TypeScript crypto + vault model. Runs in browser, Worker-free.
                  WebCrypto (AES-256-GCM, HKDF-SHA-256, X25519) + Argon2id (WASM).
apps/server       Cloudflare Worker (Hono) + D1. Stores ciphertext, sessions,
                  audit log. Never receives the master password or any key
                  that can decrypt.
apps/web          Static web vault served by the same Worker (Static Assets).
apps/cli          Node CLI using packages/core (`cap login / ls / get / add`).
apps/mcp-local    Local MCP server (stdio). Holds the unlocked vault in memory.
                  The ONLY place an AI can touch decrypted data.
apps/mcp-remote   (in server, `POST /mcp`) Remote MCP: alias + leak + health
                  tools only. Sees no plaintext, cannot decrypt. (v0.2)
email handler     (in server, `email` export) Receives alias mail from an
                  Email Routing catch-all, records sender domain + auth
                  result, forwards to the verified destination. (v0.3-v0.4)
apps/extension    Browser extension, Manifest V3, one codebase built for
                  Chrome and Firefox by esbuild (deterministic zips). (v0.5)
```

### Browser extension (v0.5)

- **Where state lives.** Only the background (Chrome service worker, Firefox
  event page) holds the `CapClient`, the session token and decrypted items,
  in memory. `storage.local` holds the instance URL and email only. If the
  browser stops the background, the vault is locked again; keys are never
  persisted to survive a restart. While unlocked, a cheap extension API call
  every 20 s keeps the worker alive, so the 15-minute idle lock (alarm) and
  `chrome.idle` (idle / screen locked) decide when to lock.
- **Who can talk to the background.** Only the popup, through a named port
  that the background accepts after `isTrustedUiSender` (own extension id, no
  tab, top frame, exact `popup.html` URL, extension origin). Requests are
  parsed against an allowlist (`parseEnvelope`). There is no
  `externally_connectable`, no `onMessageExternal`, and content code never
  sends messages. The options page writes to storage only and has no port.
- **Fill.** Only on a click in the popup or the keyboard command. The tab URL
  from the browser decides the site; the item must have the same registrable
  domain (`siteMatches`, built on `registrableDomain` from `packages/core`,
  which applies the full Public Suffix List bundled as `src/psl-data.ts`
  since v0.16 — both sections, wildcards and exceptions; regenerate with
  `node packages/core/scripts/psl.mjs`)
  and the page must be https (or loopback). The content script is injected
  into reachable frames with `activeTab`, each frame reports only counts of
  visible login fields, `chooseFillFrame` picks one frame of the item's site,
  and the credentials are sent to that frame alone, which re-checks its own
  origin before writing. Only visible, enabled, non-covered fields are
  written (`isVisibleField`).
- **Clipboard.** Copy writes from the popup; a 30-second alarm empties the
  clipboard (an offscreen document on Chrome, the background page on
  Firefox). Without `clipboardRead` it cannot check whether the content is
  still ours, so it always empties it.
- **Aliases.** "New login" can create a per-site alias (`createAlias`) and
  stores `alias` and `alias_nonce` in the item body, then `putItem`, the same
  shape the web app writes.
- **Permissions.** `activeTab`, `scripting`, `storage`, `idle`,
  `clipboardWrite`, `alarms` (+ `offscreen` on Chrome). The instance host is
  an optional host permission requested at runtime from the options page,
  for that host only.
- **Site passkeys (v0.6, opt-in).** The extension can create and use the
  passkeys websites ask for, kept in the vault:
  1. *Off by default.* The options page turns it on: it asks for the optional
     host permissions `https://*/*` and `http://localhost/*` and registers two
     content scripts for **top frames only** (`passkey-setup.ts`): a MAIN-world
     shim (`passkey-page.ts`) that wraps `navigator.credentials.create/get`
     for `publicKey` requests, and an isolated bridge (`passkey-bridge.ts`).
     Conditional (autofill) requests stay with the browser.
  2. *Fixed shapes only.* The shim hands the bridge a serialisable request
     (challenge, rp id, user, algorithms, exclude / allow lists) through
     `window.postMessage` on the same window; the bridge forwards it over a
     separate port `cap-passkey`. The background parses exactly two shapes
     (`parsePasskeyMessage`) and drops anything else, including any origin
     the page might add.
  3. *The extension decides the site.* The origin is taken from the sender's
     URL as the browser reports it, only for frame 0 of a tab whose URL has
     the same origin, https or `http://localhost` (`passkeySenderOrigin`).
     The rpId is the page's requested one only if it is that host or a parent
     domain no wider than the registrable domain (`allowedRpId`); otherwise
     `SecurityError`. Both go into the signed client data and authenticator
     data, so a passkey made for one site is useless on another.
  4. *Nothing without a click.* Every create and every sign-in opens the
     extension's own window (`passkey.html`, a trusted UI page like the
     popup) showing the rpId and page origin from step 3. The vault is
     unlocked there if needed; the person saves, picks the passkey to use,
     cancels (`NotAllowedError`) or hands the request back to the browser
     ("use another passkey"). Closing the window, navigating the tab away
     or 3 minutes without an answer cancels.
  5. *Keys.* ES256 (WebCrypto ECDSA P-256), credential id 32 random bytes,
     attestation `none`, flags UP+UV+BE+BS, sign count 0
     (`packages/core/src/passkey.ts`, checked against
     `@simplewebauthn/server` in `packages/core/test/passkey.test.ts`). The
     item body holds `passkey: {credentialId, rpId, userHandle, userName,
     userDisplayName, privateKey (PKCS#8), alg, created_at}`, encrypted like
     every item; the server sees ciphertext. The popup's `secret` request
     cannot return it. Encrypted export carries it; plaintext JSON export
     carries it in clear (behind the same warning); CSV leaves it out.
- **Not in the extension.** Passkey unlock: WebAuthn binds a credential to the
  instance's RP ID, and an extension page's origin
  (`chrome-extension://<id>`) is not that domain, so the browser refuses to
  use it there. Autofill on page load, saving logins captured from forms and
  filling cross-site iframes are deliberately absent.

## 2. Key hierarchy

```
master password ──Argon2id(salt_acct, m=64MiB, t=3, p=4)──► MK (32 B, never leaves client)
MK ──HKDF("cap/v1/auth")──► AK   (sent to server at login, server stores SHA-256(AK ∥ pepper))
MK ──HKDF("cap/v1/kek") ──► KEK  (wraps the vault key)

VK  vault key, 32 B random          stored as  AES-GCM(KEK, VK, aad="cap/v1/vk|<acct>")
IK  item key, 32 B random per item  stored as  AES-GCM(VK,  IK, aad="cap/v1/ik|<item>")
item body (JSON)                    stored as  AES-GCM(IK, body, aad="cap/v1/item|<item>|<rev>")

Alternative unlocks (each a separate wrap of the same VK):
  passkey   WebAuthn PRF output ──HKDF("cap/v1/prf")──► PK  → AES-GCM(PK, VK)
  recovery  256-bit random code shown once         ──► RK  → AES-GCM(RK, VK)

Vault layer (v0.6) — items belong to a vault, not to an account:
  personal vault   id = account id, key = VK (nothing new to wrap or unlock)
  account key pair X25519, made on the device at the first unlock after v0.6
                   public key  stored in clear (others seal vault keys to it)
                   private key stored as AES-GCM(VK, PKCS#8, aad="cap/v1/sk|<acct>")
  shared vault     SVK random 32 B, one wrap per member:
                   ECDH(ephemeral, member public key) ─HKDF("cap/v1/seal", ikm = shared ∥ epk ∥ member pk)─► SK
                   stored as base64url(epk) "." AES-GCM(SK, SVK, aad="cap/v1/vault-key|<vault>|<member>")
  item key         IK wrapped by the key of the item's vault (VK or SVK), same AAD as before

Emergency access (v0.7) — a trusted contact may later open the personal vault:
  contact code     "<grantee account id>.<grantee public key>", handed to the grantor out of band
  sealed VK        the grantor's device seals VK to the public key IN THE CODE:
                   base64url(epk) "." AES-GCM(SK, VK, aad="cap/v1/emergency-vk|<grantor>|<grantee>")
                   (SK from the same X25519 → HKDF("cap/v1/seal") as a shared vault key)
```

Emergency access, step by step (`apps/server/src/index.ts` → `/api/emergency*`,
`packages/core/src/client.ts` → `addTrustedContact`, `openEmergencyVault`):

1. The grantee copies their contact code (web: Security → Emergency access).
2. The grantor pastes it, chooses `view` (read only) or `takeover` (read and
   write) and a waiting period of 1–90 days (`POLICY.emergency*WaitDays`). The
   device seals VK to the key in the code. The server stores the row only if
   the code's key is the one that account holds (a typo or stale code is
   refused, 404) — but the key the VK is sealed to never comes from the server.
3. The grantee requests access (`requested_at` = server time). Both audit logs
   record it (`emergency_request`, and `emergency_requested` on the grantor),
   and the grantor's screen shows the request and the days left.
4. The grantor may approve at once, reject (back to idle; a later wait starts
   over), or remove the contact (the sealed VK is deleted). The grantee may
   leave.
5. Once approved, or once `requested_at + wait_days` has passed by the server's
   clock with no rejection, `GET /api/emergency` includes the sealed VK for the
   grantee, and `vaultAccess` lets the grantee open the grantor's personal
   vault (role `read` for view, `write` for takeover). The grantee's device
   opens VK with its private key; the vault syncs like any other (kind
   `emergency`). Rejecting or removing later stops the server serving both.

Not in v0.7: email to the grantor on a request (audit log and screen only for
now), takeover resetting the grantor's master password, shared vaults in
emergency access.

Shared vault members (v0.8) — `apps/server/src/index.ts` → `/api/vaults/:id/members*`,
`packages/core/src/client.ts` → `previewContact`, `addVaultMember`,
`removeVaultMember`; web: Sharing screen:

```
fingerprint   SHA-256("cap/v1/fingerprint|" ∥ public key) → six groups of five digits
              (five bytes per group, mod 100000; about 100 bits)
add           owner pastes the member's contact code; the device computes the
              fingerprint from the key IN THE CODE and shows it; both people compare it
              out of band; only then the device seals SVK to that key (AAD as above)
remove        owner's device: SVK' = random; seal SVK' to every remaining member;
              for every live item IK = unwrap(SVK), wrapped_ik' = wrap(SVK', IK);
              DELETE /api/vaults/:id/members/:account {key_gen, members, items}
key_gen       vault.key_gen counts rotations; item writes send ?key_gen=; a write
              wrapped under an older SVK is refused (409 "vault key changed") and the
              client reloads the key and writes again
```

1. The member opens Sharing and gives the owner their contact code
   (`<account id>.<public key>`), then reads their fingerprint aloud.
2. The owner pastes the code and presses *Check code*. The server only
   confirms that the account holds exactly this key and returns its email
   (`GET /api/contacts/:id?public_key=`, 404 otherwise); the fingerprint is
   computed on the owner's device from the key in the code. *Add member*
   stays disabled until the owner ticks "<email> read me the same
   fingerprint". Roles: `owner`, `write` (can edit), `read` (read only).
3. Every member sees the member list with each member's fingerprint
   (`GET /api/vaults/:id/members`), so anyone can re-check a key later.
   Owners change roles (`PATCH`); the last owner cannot step down.
4. Removing a member rotates SVK in one D1 batch. Its first statement checks
   that the request covers the vault exactly as it is now — the current
   `key_gen`, every remaining member and no one else, every live item with
   its current revision — and otherwise evaluates `json('vault changed')`,
   which raises, so D1 rolls the whole batch back and the client gets 409,
   reloads and tries again (up to three times). Item bodies are not
   re-encrypted: every write already makes a fresh IK, so the removed member
   cannot read anything written after the rotation, and the IKs they could
   have kept only open the bodies they could already read.

Not in v0.8: leaving a vault yourself (an owner removes you, which rotates
the key), vault names (vaults show the first characters of their id), and
pinning member keys between devices (rotation seals to the keys the server
lists, which were checked by fingerprint when each member was added).

Why the item AAD does not name the vault: the vault key already binds an item
to its vault. Every vault has its own random key, so an IK moved into another
vault does not unwrap there — AES-GCM fails exactly as a wrong AAD would.
Keeping `cap/v1/ik|<item>` and `cap/v1/item|<item>|<rev>` unchanged is what
lets migration `0006_vaults.sql` move existing items into the personal vault
without re-encrypting a single blob. The vault id *is* bound where a key could
otherwise be replayed: a sealed vault key names both the vault and the member,
so the server cannot hand one member's wrap to another member or to another
vault.

The client checks that the public key the server returns for its own account
is the one that belongs to its private key (`publicKeyOf`), and refuses to
unlock otherwise; the server accepts the key pair once (`PUT
/api/account/keys` answers 409 when one is set), so a stolen session cannot
replace it.

Rules:

- Every ciphertext is `version(1) ∥ nonce(12) ∥ ciphertext+tag`, base64url.
- AAD binds each blob to its owner and slot, so the server cannot swap blobs
  between items or roll an item back to a revision with a different number.
- Changing the master password re-wraps VK only. Items are untouched.
- KDF parameters are stored per account and can only be raised by the client.
  The server rejects lowering them (downgrade protection).
- The pepper is a Worker secret. A stolen D1 dump alone is not enough to test
  AK guesses (AK is already 256-bit, the pepper is defence in depth).

## 3. Login and sessions

1. `POST /api/prelogin {email}` → KDF params + salt. Unknown emails get a
   deterministic fake salt **and** fake KDF params, both from HMAC(pepper, email);
   accounts may only hold params from a public ladder (`KDF_LADDER`) and the
   fake params cover that whole ladder, so neither a raised KDF nor the response
   shape reveals that an account exists (`apps/server/src/prelogin.ts`).
   With `SIGNUP=invite`, `POST /api/register` also needs a one-time invite code
   created by the admin (`POST /api/admin/invites`, bearer `ADMIN_TOKEN`).
2. Client derives MK → AK, `POST /api/login {email, ak}`.
3. Server checks `SHA-256(AK ∥ pepper)` in constant time, rate-limits per email
   and per IP, issues a 256-bit session token (stored as SHA-256), 12 h idle,
   7 d absolute.
4. Response carries the wrapped VK; the client unwraps it with KEK locally.

Passkey unlock uses the same session flow with a WebAuthn assertion instead of
AK, and returns the PRF-wrapped VK.

## 4. Data model (D1)

| table | holds |
|---|---|
| `account` | id, email, kdf params, salt, auth_hash, wrapped_vk, recovery_wrapped_vk, public_key, wrapped_private_key, created_at |
| `session` | token_hash, account_id, created_at, last_seen_at, ip, ua |
| `item` | vault_id, id (key: vault_id + id), account_id (last writer), revision, seq (per vault), wrapped_ik, body, updated_at, deleted_at (tombstone for sync) (v0.6) |
| `vault` | id (personal: = account id), kind `personal` \| `shared`, created_at (v0.6), key_gen (rotations of the shared key, v0.8) |
| `vault_member` | vault_id, account_id, role `owner` \| `write` \| `read`, wrapped_vault_key (shared: sealed to the member; personal: NULL = the VK), created_at (v0.6) |
| `passkey` | credential_id, account_id, public_key, sign_count, prf_salt, wrapped_vk |
| `alias` | id, account_id, address, commitment, bound, created_at, disabled_at (v0.3) |
| `alias_sender` | alias_id, From domain, count, verified, esp, via, first/last seen (v0.4). No local parts, subjects or bodies |
| `alias_message` | alias_id, at, From domain, auth, spf, dkim, dmarc, action; last 200 per alias (v0.4) |
| `mcp_token` | id, token_hash (SHA-256), account_id, name, created_at, last_used_at (v0.2) |
| `emergency_access` | id, grantor_id, grantee_id, access `view` \| `takeover`, wait_days (1–90), wrapped_vk (VK sealed to the grantee), status `idle` \| `requested` \| `approved`, requested_at (server time), created_at (v0.7, migration `0007_emergency_access.sql`) |

`account.alias_destination` holds the forwarding address. Migration
`0004_aliases.sql` adds the last three tables, `alias.bound` and
`account.alias_destination`. Migration `0006_vaults.sql` adds `vault` and
`vault_member`, gives every account its personal vault and rebuilds `item`
around `vault_id` (existing rows copied as they are). `account.public_key` and
`account.wrapped_private_key` (reserved since v0.1) are filled by the client.

The server checks membership on every item read and write (`vaultAccess` in
`apps/server/src/index.ts`): a vault the caller is not a member of answers 404,
the same as one that does not exist, and is audited as `vault_denied`; a
`read` member gets 403 on writes. `GET /api/vaults` returns the caller's key
pair and memberships, `POST /api/vaults` creates a shared vault owned by the
caller. Members (v0.8): `GET /api/vaults/:id/members` (any member),
`POST` / `PATCH` / `DELETE /api/vaults/:id/members[/:account]` (owners only;
DELETE carries the key rotation); `GET /api/contacts/:id?public_key=` checks a
contact code. Migration `0008_vault_members.sql` adds `vault.key_gen`.

Clients key their item lists by (vault id, item id) — `itemKey()` in
`packages/core/src/items.ts` — in the web vault, the extension (its messages
name items as `<vault>/<id>`), the local MCP and the CLI (bare ids name the
personal vault only; items elsewhere are shown as `<vault>/<id>`). Item ids are
chosen by the writer, so a co-member could reuse one of yours; keyed by id
alone, their item would replace yours in the list.
| `audit` | id, account_id, at, kind, ip — no secrets, no item ids in clear for reads |

Item titles and URLs are inside the encrypted body. Search happens on the client.

## 5. Sync

Items carry a revision. `GET /api/sync?vault=<id>&since=<cursor>` returns
changed rows and tombstones of one vault; the cursor is per vault, and the
client keeps one per vault (`SyncCursors`). Without `vault` the personal vault
is meant, so clients from before v0.6 keep working. `PUT /api/items/:id?vault=`
requires `If-Match: <revision>`; a mismatch returns 409 and the client merges.
Last-writer-wins is never silent.

### Export and import (v0.6)

Export is always available (web Security screen, `cap export`). It runs only on
the device: the client asks for the master password again and checks it
locally (`CapClient.verifyMasterPassword` re-derives KEK and unwraps the VK —
nothing derived from it is sent), syncs every vault, and builds the file.
Formats (`packages/core/src/export.ts`):

- **encrypted** (default): `{format:"cap-export", version:1, encrypted:true, kdf, salt, data}`;
  key = HKDF(Argon2id(export password, salt, kdf), "cap/v1/export"),
  data = AES-GCM(key, JSON items, aad="cap/v1/export|1"). Import refuses KDF
  parameters outside the client's allowed range.
- **json**: the same item list in clear.
- **csv**: Bitwarden's column order (`folder,favorite,type,name,notes,fields,reprompt,login_uri,login_username,login_password,login_totp`)
  so other password managers can read it; fields without a column go to `fields`.

Plaintext formats show a warning and need a confirmation (web: `confirm`,
CLI: `--yes-plaintext` or typing "plaintext"). Import reads a CAP SECURITY export
(encrypted or json) and adds the items as new items in the personal vault.

Other managers (`packages/core/src/importers.ts`: Bitwarden JSON/CSV, 1Password
1PUX/CSV, Chrome/Edge, Firefox, Safari) are read on the device too. What an item
carries that has no field of its own here goes into its notes: custom fields
(Bitwarden linked fields as "(linked to Username)"; 1PUX dates, month/year,
addresses, card numbers, extra login form fields), every URL after the first
(Bitwarden CSV's comma-joined `login_uri` is split), folders, collections,
tags and — when a 1PUX file holds several — the 1Password vault name. A
one-time code that cannot be generated here (Steam, HOTP, malformed) is not
set as the TOTP but kept in the notes. Rows not imported are listed in
`skipped`; things left out of an imported item (passkeys, files attached in
1Password, links to other items, such codes) in `partial` (v0.15). The web
screen and `cap import` show both counts and each reason.

## 6. AI / MCP — two layers

| | local MCP (`apps/mcp-local`) | remote MCP (Worker) |
|---|---|---|
| runs on | the user's machine | the user's Worker |
| can decrypt | yes, while unlocked (auto-lock 15 min) | never |
| tools | `search`, `get_meta`, `generate_password`, `fill` (types into the focused app, returns nothing), `reveal` (needs approval) | `create_alias`, `list_aliases`, `leak_report`, `vault_health` (counts only) |
| auth | the unlocked vault | per-account bearer token `capmcp_...` (256 bits), created in the web Security screen, shown once, stored as SHA-256 only, revocable |

Remote MCP (v0.2) is Streamable HTTP at `POST /mcp` with JSON responses only
(no server-initiated stream, so `GET` and `DELETE /mcp` answer 405). The handler
checks, in order: `Origin` (if present it must be the instance's own origin,
the DNS-rebinding guard from the MCP spec), the per-IP failure limit, the
bearer token's hash, a per-token request limit, and `MCP-Protocol-Version`.
Every `tools/call` writes an `mcp_tool_call` audit row. The tools read and
write only the `alias*` tables and `COUNT(*)`s. There is no code path from
`/mcp` to `item`, `passkey` or any wrapped key, and the Worker never holds a
key that could decrypt them. An alias created over MCP is *unbound* (random
commitment, `bound = 0`); the vault app binds it to a site once, inside the
encrypted item.

Rules for AI tools:

- Default output is metadata only: title, username, site, last change.
- `reveal` returns a secret only after the user approves this exact item in a
  prompt the AI cannot answer for itself (OS dialog / terminal confirm).
- Every reveal is written to the audit log.
- Items can be marked `ai: never` — they do not appear in any tool result.

## 7. Email aliases (v0.3) and leak monitoring (v0.4)

**Off unless `ALIAS_DOMAIN` is set.** With it empty, every `/api/aliases*`
endpoint answers 404 and `/api/health` reports `"aliases": false`.

Setup (operator, once): put the alias domain on Cloudflare, enable Email
Routing on it, add a **catch-all rule -> Send to a Worker -> this Worker**
(apex only: on a subdomain, set `ALIAS_ROUTE_*` and the server creates one
literal rule per alias, `routing.ts`; an alias whose rule cannot be created
is not handed out), and
add each user's forwarding address as a **destination address** and verify it.
Cloudflare Email Routing only forwards to verified destination addresses: mail
to an alias whose destination is not verified is rejected (`setReject`) and
logged as `failed`, never silently dropped.

Address and commitment:

- Address: `<word>.<word>.<4 random>@ALIAS_DOMAIN` (256-word list, base-36
  suffix: about 2^36 addresses per domain). The client generates it.
- The client computes `commitment = SHA-256(alias || site || nonce)` (site =
  registrable domain, nonce = 128 random bits) and sends only the address and
  the commitment. The server never learns the site. The address and the nonce
  are stored inside the encrypted item (`alias`, `alias_nonce`), the only
  place where the alias-site link exists. The commitment is what an optional
  central leak feed (v0.9) would receive, never the alias.

API (session auth):

| method | path | |
|---|---|---|
| `GET` / `PUT` | `/api/aliases/settings` | domain + forwarding destination (must not be on the alias domain) |
| `GET` | `/api/aliases` | all aliases with per-domain sender stats and message counts |
| `POST` | `/api/aliases` | `{local, commitment}` -> create (1000 per account, 50 per window) |
| `PUT` | `/api/aliases/:id/commitment` | bind an unbound alias once (409 if already bound) |
| `POST` | `/api/aliases/:id/disable`, `/api/aliases/:id/enable` | |
| `GET` / `POST` / `DELETE` | `/api/mcp-tokens[/:id]` | remote MCP tokens (v0.2) |

Email handler (`apps/server/src/email.ts`; the decision is the pure `planEmail`):

1. Look up the alias by the envelope recipient. Unknown, disabled, or no
   destination -> `setReject` with **the same reason text** in all three cases
   (bounces do not reveal which addresses exist).
2. Read **only the first** `Authentication-Results` header, and only if its
   authserv-id is `mx.cloudflare.net`. Email Routing prepends its own; a
   header the sender wrote further down is ignored.
3. Take the domain from the **`From:` header** address (not the envelope
   sender, not the display name). It is *verified* if DMARC passed for it, or
   a DKIM signature or the SPF domain aligns with it (same registrable
   domain); *esp* if only a known email service provider (SendGrid, Amazon
   SES, Mailchimp, ...) signed; otherwise *none*.
4. Record per alias: a per-domain counter (`alias_sender`; 200 distinct
   domains, later ones folded into `(other)`) and a message row
   (`alias_message`; the last 200). No local part, subject or body is stored.
5. `message.forward(destination)` with `X-CAP-Alias` and `X-CAP-Sender-Auth`
   headers. A forward that throws (e.g. destination not verified) is logged
   `failed` and the message is rejected.

Leak classifier (`packages/core/src/leak.ts`, pure, runs in the browser): for
each sender domain of an alias, compare its registrable domain with the
site's. Same registrable domain (any subdomain counts as the site) ->
`expected`. Sent through a known ESP -> treated as "sent on behalf of": judged
by the From domain, so an ESP itself is never a leak. A different,
*authenticated* domain -> `leak`; authenticated only by an ESP -> `possible_leak`;
a different, unauthenticated domain -> `unverified` (shown, never flagged:
anyone can forge a From header). The web app's **Aliases** screen runs it
against the real, decrypted site. The remote MCP `leak_report` has no site and
uses the first authenticated sender as its guess.

## 8. Configuration (one place)

All deployment-specific values live in `apps/server/wrangler.jsonc` `vars` and
`config.ts` reads only those. Nothing in code names a domain, account or person.

| var | meaning |
|---|---|
| `APP_NAME` | display name, default `CAP SECURITY` |
| `PUBLIC_ORIGIN` | the instance URL, e.g. `https://vault.example.com` |
| `ALIAS_DOMAIN` | domain used for aliases, e.g. `alias.example.com` (empty = feature off, alias endpoints 404) |
| `ALIAS_ROUTE_ZONE_ID`, `ALIAS_ROUTE_WORKER`, secret `ALIAS_ROUTE_TOKEN` | per-alias Email Routing rules for a subdomain alias domain (all three or none; token scope: Email Routing Rules: Edit on that zone) |
| `CENTER_URL` | optional central leak feed (empty = off) |
| `SIGNUP` | `open` / `invite` / `closed` |
| secret `PEPPER` | random 32 B, set once at deploy |
| secret `ADMIN_TOKEN` | optional, ≥ 32 chars; enables `/api/admin/invites` (needed for `SIGNUP=invite`) |

## 9. Threat model (summary — full version in [THREAT_MODEL.md](THREAT_MODEL.md))

STRIDE per component, and every attacker with code pointers and residual risk,
are in [THREAT_MODEL.md](THREAT_MODEL.md).

| attacker | gets | protection |
|---|---|---|
| D1 dump thief | ciphertext, salts, auth hashes | Argon2id + pepper; AK is 256-bit |
| malicious/compromised server code | can serve a bad web app | CLI and extension ship their own code; web app has SRI + reproducible build hash |
| network | nothing (TLS) | HSTS, strict CSP |
| AI agent / prompt injection | metadata only | reveal needs out-of-band approval; `ai: never` |
| remote MCP token thief | alias list, sender domains, counts; can create and list aliases | no decrypt path from `/mcp`; SHA-256 at rest; revocable; per-token limit; audit |
| spoofed sender faking a leak | an "unverified" entry, never a leak flag | only authenticated senders raise a leak; only Cloudflare's own Authentication-Results is read |
| alias enumerator | nothing useful | about 2^36 addresses per domain; identical rejects for unknown and disabled |
| stolen session token | ciphertext only | still needs MK/passkey to decrypt; idle timeout |
| lost master password | — | recovery code, passkey unlock |
| online guesser / account enumerator | nothing / a probability | per-(email, IP) and per-IP limits; ladder + fake prelogin params |
| unauthorised registrant | an account (if signup is open) | `SIGNUP=invite`: one-time 256-bit codes, consumed atomically |
| hosting-provider insider | D1 + secrets + code | as D1 thief + malicious server: end-to-end encryption; residual AK oracle |
| compromised device / extension | everything while unlocked | short unlock windows, no keys on disk; cannot be fully defended |
| trusted contact (emergency access) | the grantor's personal vault, after the wait | grantor can reject during the wait; wait counted by the server; VK sealed to the contact only |

## Editions

`apps/server/src/edition.ts` chooses the edition a build runs. The open edition
(`apps/server/src/self.ts`, and `apps/web/src/self.ts` for the screens) has no
plans, no limits beyond `POLICY` and no billing: `GET /api/plan` answers plan
`"self"`. A hosted service plugs its own edition in at the same seams (the
`Edition` interface: limits where data is added, the attachment rule, users'
own alias domains, extra routes and its daily cron work) without changing the
vault, the key hierarchy or the wire format.

## Item kinds (v0.16)

`packages/core/src/kinds.ts`. An item is a login (the default: no `kind`, so
every older item stays a login), a payment card, an address or a secure note.
The kind only decides which fields the apps show. All fields are flat strings
inside the item body and are encrypted with the item's own key like a
password: the key hierarchy, the wire format and the server are unchanged.

- card: `card_holder`, `card_number` (Luhn-checked on save), `card_expiry`
  (MM/YY), `card_cvc`. The number and the CVC are secret fields: hidden in the
  form until shown, never in AI metadata (`get_meta` gives `kind` and a summary
  such as `Visa •••• 4242 08/29`), scrubbed from AI answers, and masked by
  `cap get` without `--show`.
- address: `full_name`, `address1`, `address2`, `city`, `region`,
  `postal_code`, `country`, `phone`, `email`. The list shows city and country.
- note: title and `notes` only; the list never shows the text.
- Bitwarden CSV export writes notes as type `note`; card and address fields go
  to its `fields` column. The extension still fills logins only (cards and
  addresses have no website, so they never match a page).

## File attachments (v0.13)

`packages/core/src/attach.ts` (crypto), `apps/server/src/attachments.ts`
(storage and rules), R2 binding `FILES` (unbound = attachments off, 404).

- Each file gets a random 256-bit key FK and is encrypted on the device:
  `version ∥ nonce(12) ∥ AES-256-GCM(FK, file, AAD "cap/v1/file|<attachment id>")`.
  Only that ciphertext is uploaded (`PUT /api/attachments/:id?vault=&item=`,
  raw body), stored in R2 under `a/<id>`.
- FK, the file name, the media type and the plaintext size go into the item
  body (`attachments: [{id, name, type, size, key}]`), which is encrypted under
  the item key IK like the rest of the body. So FK is wrapped by the item key,
  and a vault key rotation (re-wrapping IKs) needs no change to any file. The
  server learns the ciphertext size, the item and vault a file hangs on, and
  who uploaded it — not the content, the name or the type.
- The AAD binds the attachment id: a ciphertext served under another id does
  not open. An id is taken once (409 on reuse, never an overwrite).
- Reading needs read access to the vault, adding and removing need write access
  (same roles as items, including emergency access).
- Removal: `DELETE /api/items/:id` removes the item's files at once (R2 object,
  then row). The daily cron sweeps files whose item is a tombstone, uploads
  whose item was never saved within 24 h, and files of vaults that no longer
  exist. The `attachment` table has no foreign keys on purpose, so a vault or
  account deletion leaves the rows for the sweep to clean R2 with.
- Limits: the open edition has no count and no size limit (only the
  platform's request size). An edition may add its own rule
  (`Edition.attachRule`: 402 `{error:"attachment charge"}` unless the client
  sends `x-cap-accept-charge: 1` after the user agreed, or 413 for a file that
  is too large). It is counted per uploader, where files are added, so files
  already kept stay readable. `GET /api/plan` reports
  `attachments: {count, included, extra_jpy_per_month}` (`null` = no limit).
- Concurrency (v0.15): the count and the row are one conditional `INSERT`
  (`attachments.ts` `reserve`), so uploads sent at once cannot go past an
  edition's ceiling.

## Password audit (leaked, reused, weak)

`packages/core/src/audit.ts` (`auditPasswords`, `auditLabel`), used by `cap audit`
(and the web vault next). Leak checks use Have I Been Pwned's range API with
k-anonymity: only the first 5 hex characters of each password's SHA-1 leave the
device, with `Add-Padding: true`; suffixes are matched locally, one request per
distinct prefix. The query runs on the client and the server never relays it. A
lookup that fails is reported as "leak check: unknown", never as safe. Reuse is
an exact match across all vaults the user can open; weakness is a rough length /
character-kind rule.
