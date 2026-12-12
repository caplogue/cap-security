# CAP SECURITY — moving sign-in to OPAQUE (design, audit T-12)

Status: design only (no code yet). Written 2026-12-11.
Closes the open item "AK is an offline oracle" in [THREAT_MODEL.md](THREAT_MODEL.md) (A5, A8) once built.

## 0. Where we are today

```
master password ─Argon2id(salt, ladder params)─► MK ─(device key on)─► MK' = HKDF(MK ∥ DK, "cap/v1/device-key")
MK' ─HKDF("cap/v1/auth")─► AK   → sent to the server at login / register / password change / every "type your password again"
MK' ─HKDF("cap/v1/kek") ─► KEK  → wraps VK (wrapped_vk in D1)
server stores auth_hash = SHA-256(AK ∥ pepper), compares in constant time
```

What is wrong with it (THREAT_MODEL.md, A5 residual risk):

1. **AK is a bearer secret.** Whoever sees one request body (a hostile operator, a logging bug, a
   compromised Worker version, a TLS-terminating middlebox) can replay AK: sign in, add a passkey,
   create an MCP token, delete the account (`needPassword` in `second.ts`, `passkeys.ts`, `seckeys.ts`,
   `mcp-tokens.ts`, `routes/account.ts` all take AK).
2. **AK is an offline oracle.** With one AK the holder tests password guesses at one Argon2id each.
3. **The pepper is the only thing between a D1 copy and `auth_hash`** (a D1 copy can already test guesses
   against `wrapped_vk` at Argon2id cost — see §4 for what OPAQUE can and cannot change there).

OPAQUE (RFC 9807, an augmented PAKE) replaces AK: the client proves it knows the password without sending
anything a listener can replay or test offline, and the server stores a record that is useless without the
server's OPRF key.

## 1. Choosing the library (Workers + Web Crypto)

Requirements: RFC 9807 wire format (not an old draft), the same suite on the server (Workers) and every
client (web, extension MV3, CLI/MCP on Node, desktop, Android/iOS WebView), maintained, permissive licence,
small enough for the Worker bundle, and no runtime `WebAssembly.compile` of bytes on the Worker
(Workers refuse to compile Wasm from a buffer at runtime; a `.wasm` file must be imported as a module so
wrangler uploads it pre-compiled).

| candidate | what it is | spec | size (npm, 2026-12) | maintenance | licence | fits Workers? |
|---|---|---|---|---|---|---|
| **@serenity-kit/opaque 1.1.0** | wasm-bindgen build of Meta's **opaque-ke** (Rust), ristretto255 + Argon2id KSF | opaque-ke (RFC 9807 line) | 435 KB JS with the Wasm inlined as base64 (159 KB gzip) | releases 2024-01 → 1.0.0 2025-11 → 1.1.0 2026-02; opaque-ke itself is audited (NCC) and maintained by Meta | MIT | **client: yes. Worker: not as shipped** — it calls `WebAssembly.compile/instantiate` on the inlined bytes. Needs the same opaque-ke built with `wasm-pack --target web` and the `.wasm` imported as a module (step 1 in §6) |
| opaque-ke built by us | the same Rust crate, `wasm-pack` for the Worker (and optionally for clients) | RFC 9807 | ≈ 300 KB Wasm (estimate; measured in step 1) | as above; we own the build and its pinning | MIT / Apache-2.0 | yes (Wasm module import) |
| @cloudflare/opaque-ts 0.7.5 | pure TypeScript on Web Crypto (P-256) | **draft-irtf-cfrg-opaque-07** | 142 KB + voprf-ts | last release 2022-02 | BSD-3 | runs anywhere, but **old draft, unmaintained** — not compatible with RFC 9807 peers; rejected |
| libopaque (npm `libopaque`) | C library compiled to JS | draft era | 622 KB | npm 0.0.0-alpha.2, 2023-10 | **GPL-3.0** | licence does not fit the public MIT repo; rejected |
| our own on @noble/curves | hand-written RFC 9807 on ristretto255 | RFC 9807 | small | ours to audit | MIT | possible, but a new PAKE implementation needs its own audit; rejected |

**Choice (provisional, confirmed by the step-1 spike):** opaque-ke, one pinned version, in two builds —
`@serenity-kit/opaque` on every client (it already handles browsers, Node and React Native) and a
`wasm-pack --target web` build of the **same opaque-ke version and the same cipher suite** in
`apps/server` imported as a Wasm module. The spike's pass condition is an interop test: a serenity client
registers and logs in against the Worker build, and the server's CPU time per login finish stays under
10 ms (Workers paid limit is far above; the free plan's 10 ms CPU is the tight one for self-hosters).

Suite: OPRF ristretto255-SHA512, KE 3DH ristretto255, **KSF = Identity** (see §3: Argon2id already runs
before OPAQUE, with the ladder parameters and the device key; running it twice would double the unlock time
and break the KDF ladder). The extension already allows Wasm (`hash-wasm` in `packages/core`), so its CSP
needs no change.

## 2. Moving from AK to OPAQUE (both methods side by side)

### Data

Migration `00xx_opaque.sql`:

- `account.auth_method TEXT NOT NULL DEFAULT 'ak'` — `'ak'` or `'opaque'`.
- `account.opaque_record TEXT` — the registration record (base64url), NULL while `'ak'`.
- `account.opaque_ver INTEGER` — which server setup (OPRF seed + server key pair) made the record.
- `opaque_login (id TEXT PRIMARY KEY, account_id TEXT, state TEXT, purpose TEXT, expires_at INTEGER)` —
  the server's login state between start and finish (60 s, deleted on finish, swept by the daily cron).
- Worker secret `OPAQUE_SETUP` (the serialized server setup). It plays the pepper's role; it is versioned
  like `PEPPER` / `PEPPER_NEXT` (THREAT_MODEL.md "Replacing PEPPER") so it can be rotated the same way:
  a record moves to the new setup only when its owner signs in (re-registration in the background).

### Endpoints

| route | body | answer |
|---|---|---|
| `POST /api/prelogin` | `{email}` | as now, plus `auth: "ak" \| "opaque"` (fake answers for unknown emails, see below) |
| `POST /api/opaque/login/start` | `{email, ke1, purpose}` | `{login_id, ke2}` — for unknown emails a fake `ke2` from `OPAQUE_SETUP` + HMAC(pepper, email) (opaque-ke's built-in dummy record) so the shape and timing match |
| `POST /api/opaque/login/finish` | `{login_id, ke3, sso_ticket?, second?}` | same as `/api/login` today (session, wrapped VK, second step) |
| `POST /api/opaque/register/start` | `{email or session, request}` | `{response}` |
| `POST /api/opaque/register/finish` | `{record, …}` | 201 / 204 |

`purpose` is `login` or one of the re-auth names now passed to `needPassword` (`passkey_add`,
`mcp_token_create`, `account_delete`, …). A finished re-auth login does not make a new session: it returns a
one-use **re-auth ticket** (60 s, bound to the session and the purpose); the sensitive route takes
`reauth: <ticket>` where it takes `ak` today. `needPassword` keeps its name and audit events and checks
either form during the overlap.

### Steps for an account

1. **Server ready, nobody moved.** Deploy the routes and the migration. `/api/prelogin` answers
   `auth:"ak"` for everyone (fakes too). Nothing changes for users.
2. **New accounts on OPAQUE.** `POST /api/register` accepts `opaque_record` in place of `ak`
   (`auth_method='opaque'`, `auth_hash` NULL). Clients that know OPAQUE register that way; old clients still
   send `ak` and get an `'ak'` account.
3. **Move on next sign-in.** An `'ak'` account signs in the old way; the login answer carries
   `upgrade:"opaque"`. The client (it holds MK' right now) runs register start/finish under the new session
   and the AK it just sent; the server checks the AK once more, stores the record, sets `auth_method='opaque'`
   and **sets `auth_hash` to NULL in the same statement** (no window where both work). From then on AK is
   refused for that account.
4. **Prelogin during the overlap.** Real accounts answer their own `auth`. Unknown emails answer
   `opaque` with a probability that follows the share of moved accounts (`FAKE_OPAQUE_PER_256`, updated by the
   daily cron from `SELECT auth_method, COUNT(*)`), the same trick as `FAKE_DK_PER_256` — so the answer is
   never proof that an account exists.
5. **End of the overlap** (announced date): the AK login routes answer 401 for `'ak'` accounts with
   "use your recovery code"; `/api/recovery/reset` registers an OPAQUE record. Then fakes are always
   `opaque`, `auth_hash` and the AK code paths are removed, and THREAT_MODEL.md loses the open item.

Self-hosted servers keep `AUTH_METHODS=ak,opaque` (default) until they choose to finish step 5.

## 3. Device key, passkey PRF, recovery code, SSO

- **Device key (MK').** OPAQUE's password input is `pw = HKDF(MK', "cap/v2/opaque-pw")`, so the device key
  stays where it is: without DK the client cannot produce `pw`, and a guess without DK is wrong both against
  the OPAQUE record and against `wrapped_vk`. Turning the device key on or off is a password change (new
  OPAQUE registration under the new MK'), as today it is a new AK. `prelogin.device_key` and its fakes are
  unchanged.
- **KEK.** Phase 1 keeps `KEK = HKDF(MK', "cap/v1/kek")`: no VK re-wrap, offline copies
  (`unlockOffline`, `verifyMasterPassword`, `cap export`) keep working without the server.
  Phase 2 (optional, §6 step 9) may wrap the **server copy** of VK under `HKDF(export_key, "cap/v2/kek")`,
  which makes a D1 copy useless for guessing unless the OPRF seed leaks too; the offline copy then keeps its
  own device-local wrap. Phase 2 is a separate decision because it changes the offline and export paths.
- **Passkey (WebAuthn PRF).** Unchanged: passkey unlock never used AK and does not use OPAQUE. Adding or
  removing a passkey needs a re-auth ticket (purpose `passkey_add` / `passkey_remove`) instead of AK. A user
  who unlocked with a passkey and must re-auth types the master password, as today.
- **Recovery code.** Unchanged in kind: the code is 256 random bits, so `recovery_auth_hash =
  SHA-256(RAK ∥ pepper)` is not a guessing target and does not need a PAKE. `/api/recovery/reset` takes an
  OPAQUE registration record for the new password (in place of `new_ak`) and turns the device key off as now.
- **SSO (`sso_ticket`, `SIGNUP=sso`, `cfg.sso.required`).** The ticket moves from `/api/login` to
  `/api/opaque/login/finish` and is claimed there, after `ke3` checks out, exactly where it is claimed now
  after the AK check. Sign-up through SSO sends the record with the ticket. SCIM is unchanged.
- **Second step (TOTP, security keys, email code).** Unchanged: it runs after `login/finish` the same way it
  runs after the AK check today.

## 4. Why a copy of the server cannot be used to guess

| what the attacker has | today (AK) | with OPAQUE |
|---|---|---|
| one login request (log, middlebox, bad Worker version) | AK: replayable, and an offline oracle at one Argon2id per guess | `ke1`/`ke3`: an ephemeral 3DH transcript; nothing replays (the server's `ke2` nonce and ephemeral key differ each time) and nothing can be tested offline without the server's OPRF key |
| D1 copy | `auth_hash` needs the pepper; **`wrapped_vk` can be guessed at one Argon2id each** (unless device key) | `opaque_record` needs the OPRF key in `OPAQUE_SETUP` (a Worker secret, not in D1); `wrapped_vk` unchanged in phase 1, closed in phase 2 |
| D1 copy + Worker secrets | pepper → test guesses against `auth_hash` at one Argon2id each | OPRF key → test guesses against the record at one Argon2id each (OPAQUE cannot do better once the server key leaks, but there is still no precomputation: every record has its own OPRF output) |
| a live hostile server (A5) | sees every AK as users sign in | never sees `pw`, MK or anything derived from them; it can still serve bad web code (A5 residual, unchanged) |

The OPRF makes the password's contribution blind to the server: the client sends `blind(pw)`, the server
applies its key, the client unblinds. The server learns nothing about `pw`, and the result depends on a key
only the server has, so neither side alone can run a dictionary.

## 5. Testing that AK never reaches the server

1. **Wire test (core, Vitest).** Wrap `fetch` in the `CapClient` tests; register, sign in, change the
   password, add a passkey, create an MCP token and delete the account with a known password. Compute
   AK, MK, MK' and `pw` locally from that password and assert that **no request body, header or URL**
   contains any of them in raw, base64url, base64 or hex form. The same test with the device key on.
2. **Server test.** After the move (§2 step 3) the account row has `auth_hash IS NULL`,
   `auth_method='opaque'`; `/api/login` and every route that took `ak` answer 401/403 for it even with the
   correct AK; a re-auth ticket works once, for its purpose and session only, and not after 60 s.
3. **Enumeration test.** `/api/prelogin` and `/api/opaque/login/start` for unknown emails give the same
   JSON shape, key order and types as for real ones, are stable per email, and the `auth` share follows
   `FAKE_OPAQUE_PER_256` (extends `apps/server/test/prelogin*.test.ts`).
4. **e2e (web, Playwright).** `page.route('**/api/**')` records every request while the web vault signs
   up, signs in, adds a passkey and changes the password; the same "no AK in any request" check.
5. **Code guard.** A test in `packages/core` fails if `deriveAuthKey` is called outside the legacy login and
   the upgrade step (grep of the source), so a new feature cannot quietly reintroduce AK.

## 6. Implementation in steps of two days or less

| # | step | days | done when |
|---|---|---|---|
| 1 | Spike: build opaque-ke with `wasm-pack --target web` for the Worker, import the `.wasm` as a module, interop test against `@serenity-kit/opaque` on Node; measure bundle size and CPU per finish | 1.5 | a serenity client registers and logs in against the Worker build in `vitest-pool-workers`; size and CPU written into this file |
| 2 | `packages/core/src/opaque.ts`: `pw` from MK' (KSF Identity), register / login / re-auth wrappers, wire-test helper | 1 | core unit tests pass, including with the device key |
| 3 | Server: migration, `OPAQUE_SETUP` (+ `_NEXT`) in `config.ts`, `opaque_login` table and cron sweep, login start/finish with the dummy record for unknown emails | 2 | server tests: login, wrong password, unknown email, expired `login_id` |
| 4 | Prelogin `auth` field and `FAKE_OPAQUE_PER_256` with the daily recount | 1 | enumeration test (§5.3) passes |
| 5 | Register with a record (new accounts) and the upgrade on next sign-in (record stored, `auth_hash` NULL in one statement) | 1.5 | server + core tests for both paths; old clients still register with AK |
| 6 | Re-auth tickets: `needPassword` takes `reauth`; switch every call site in core that sends `ak` (`passkey*`, `securityKey*`, `totp*`, `backupCodes`, `mcp-tokens`, `deleteAccount`) | 2 | `passkeys-reauth.test.ts`, `account-delete.test.ts` and friends pass with tickets |
| 7 | Password change and recovery reset with OPAQUE records; SSO ticket on `login/finish` | 2 | password-change, recovery and SSO tests pass for both methods |
| 8 | Clients: web screens, extension, CLI / MCP local, desktop, Android/iOS wrappers use the new core path | 2 | every client's existing e2e passes; wire test (§5.1) and Playwright check (§5.4) pass |
| 9 | (Phase 2, separate decision) server copy of VK under `HKDF(export_key)`, device-local wrap for offline copies and export | 2 | offline unlock and `cap export` still work; a D1 copy cannot unwrap VK with the password alone |
| 10 | Docs and rollout: THREAT_MODEL.md / DESIGN.md §2–3, `AUTH_METHODS`, the overlap deadline, a count of `'ak'` accounts in the admin view | 1 | docs updated, admin shows the count |
| 11 | End of overlap: remove the AK routes and `auth_hash`, fakes always `opaque` | 1 | the code guard (§5.5) finds no `deriveAuthKey` outside recovery; open item closed |

Steps 1–8 and 10 are needed; 9 is optional; 11 waits for the announced date.
