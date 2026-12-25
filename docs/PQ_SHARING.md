# CAP SECURITY — Post-quantum key sharing and key-swap defence (design, audit T-60)

Status: **design; tasks 5–6 (roster, rotation to pins) implemented** —
`packages/core/src/roster.ts`, `CapClient.vaultMembers` / `addVaultMember` /
`confirmVaultMember` / `removeVaultMember` (`MemberKeyChanged`,
`UncheckedMembers`), the member list in `apps/web/src/ui/vaults.ts`; tests
`apps/server/test/roster.test.ts` and the shared-vault part of
`apps/web/test/e2e.mjs`. **Tasks 1–2 implemented** (2026-12-11):
`packages/core/src/xwing.ts` and the v2 half of `keys.ts` (seal `x2.`,
`cap/v2/*` labels, contact code v2, fingerprint v2). **Task 3 implemented**
(2026-12-12, server only: migration 0057, `PUT /api/account/keys/v2`,
`GET /api/contacts/:id?key_hash=`, `isSealed` for both shapes); no client
calls them yet. **Task 4 implemented** (2026-12-12): every unlock makes or
checks the account's X-Wing pair. **Tasks 7, 8 and 10 implemented** (2026-12-12, #1762–#1765: upgrade and
phase-2 rotation, screens, phase 3 v1 off); task 9 (the other clients) has no entry
of its own — the extension, CLI, MCP and desktop import `@cap/core`, the Android and
iOS apps wrap the same web vault (see "Done so far" in §4). The whole post-quantum
map is [PQ_MIGRATION.md](PQ_MIGRATION.md). Reads from
`packages/core/src/keys.ts`, `packages/core/src/client.ts` (shared vault
members, emergency access), `docs/DESIGN.md` §2 and `docs/THREAT_MODEL.md`
(C11, C12, A5, Open items).

Two problems are handled together because they touch the same keys:

- **Harvest now, decrypt later.** Every sealed vault key (a shared vault key
  SVK sealed to a member, or a VK sealed to a trusted contact) sits in D1 as
  `epk "." AES-GCM(SK, key)` with `SK` from X25519 only. Someone who copies D1
  today (A1, A5, A8) and has a quantum computer later recovers SVK / VK and
  with it every item. AES-256-GCM and HKDF-SHA-256 are not the weak part; the
  X25519 step is.
- **Public-key swap by the server (A5).** A key that the server hands out can
  be its own. Today that is stopped at *add* time by the contact code and the
  fingerprint, but not at *rotation* time.

日本語の要約：共有の鍵の受け渡し（X25519）に ML-KEM-768 を足した X-Wing を使い、
連絡先コードは「鍵そのもの」から「鍵の SHA-256」に替えて短いまま保つ。
加えて、メンバーを足したときに確かめた鍵を保管庫の中（SVK の下）の
「名簿」に控え、鍵の入れ替えではその控えの鍵にだけ封じ、違えば拒んで知らせる。
実装は 2 日以内の 10 タスクに分けた（§4）。

---

## 1. Today: how keys are handed over, and where a server key swap is stopped

### 1.1 What exists (v0.8 – current)

| piece | how | code |
|---|---|---|
| account key pair | X25519, made on the device; public key stored in clear on the server, private key (PKCS#8) wrapped by VK with AAD `cap/v1/sk|<acct>` | `generateAccountKeyPair`, `wrapPrivateKey` |
| seal | ephemeral-static X25519 → `HKDF(shared ∥ epk ∥ rpk, "cap/v1/seal")` → AES-GCM wrap; all-zero secret refused | `sealKey`, `openSealedKey` |
| AAD binding | `cap/v1/vault-key|<vault>|<member>`, `cap/v1/emergency-vk|<grantor>|<grantee>` — a sealed key cannot be replayed to another vault or member | `VAULT_LABEL` |
| contact code | `<account id>.<base64url 32-byte public key>`, handed over out of band | `contactCode`, `parseContactCode` |
| fingerprint | `SHA-256("cap/v1/fingerprint|" ∥ pk)` → 6 groups of 5 digits (~100 bits), read aloud by both people | `keyFingerprint` |
| own key check | at unlock the device checks the server's copy of its own public key equals `publicKeyOf(sk)`; the server accepts the key pair once (`PUT /api/account/keys` → 409 afterwards) | `client.ts` unlock path |
| member list | `GET /api/vaults/:id/members` returns `public_key`; the fingerprint is computed on the device | `vaultMembers` |
| rotation | on removal, SVK′ is sealed to **every remaining member's key as the server lists it now** | `removeVaultMember` (client.ts ~916–960) |

### 1.2 What a key-swapping server can and cannot do — by scene

| scene | today | stopped? |
|---|---|---|
| **A. Contact code → add member / name trusted contact** | the key comes from the code, not from the server. The server only confirms the account holds that key (`GET /api/contacts/:id?public_key=`, 404 otherwise). The fingerprint is computed from the code's key and *Add member* stays disabled until the owner ticks "read me the same fingerprint". | **Yes**, as long as the code or the fingerprint really travelled out of band. If the owner skips the read-aloud and the code was relayed through a channel the attacker controls (e.g. a chat the operator also runs), the swap succeeds. |
| **B. Own key on the account's own device** | the device refuses to unlock when the server's copy differs from `publicKeyOf(sk)`; the key pair cannot be replaced once set. | **Yes.** The code a person shows ("my contact code", "my fingerprint") is built from the private key on the device, not from the server. |
| **C. Member list (display)** | the server can show any member any key; each device shows a fingerprint computed from what it got. | **Only if someone re-checks** the fingerprints by voice. Nothing remembers what was checked. Display alone leaks nothing, but it is what C-D rely on. |
| **D. Rotation (remove a member)** | SVK′ is sealed to the keys from scene C. A server that swapped member M's key between the addition and the rotation receives SVK′ sealed to *its* key, re-wraps for M itself, and reads everything written afterwards. | **No.** This is the Open item "rotation seals the new shared key to member keys as the server lists them". |
| **E. Emergency access after a recovery reset** | the reset changes VK, contacts are marked `stale`; the grantor must name the contact again **by a new code**. | **Yes** (same as A). |
| **F. Future: key upgrade to post-quantum** | (does not exist yet) a server could claim "M upgraded" and hand out its own hybrid key. | — must be designed in (§3.4). |

Conclusion: A, B and E are sound. D is the gap that matters, and C is where
it should be closed: the device needs a record of *which* key was checked for
each member, stored where the server cannot change it.

---

## 2. Hybrid X25519 + ML-KEM-768

### 2.1 Choice: X-Wing, used as a KEM inside the existing wrap

- **KEM:** X-Wing (`draft-connolly-cfrg-xwing-kem`): ML-KEM-768 + X25519 with a
  fixed SHA3-256 combiner over both shared secrets, the X25519 ciphertext and
  public key. It is IND-CCA if either half holds, has one fixed parameter set
  (no options to get wrong), a 32-byte private seed, and is the KEM the HPKE
  PQ drafts register (so it can later be moved to HPKE without new keys).
- **Not full HPKE:** we keep the one wrap that every other key in the system
  uses (HKDF-SHA-256 → AES-256-GCM with our AAD strings). HPKE would add a
  second AEAD path, a second key schedule and a second set of labels for no
  gain here: we only ever seal one 32-byte key per recipient.
- **Why not ML-KEM alone:** ML-KEM is young; X25519 keeps today's guarantee if
  ML-KEM breaks. **Why not two separate seals (X25519 then ML-KEM):** an ad hoc
  combiner is exactly what X-Wing standardises and tests.

Seal format v2 (one string, as today, so `wrapped_vault_key` / `wrapped_vk`
columns stay TEXT):

```
"x2." base64url(ct)  "."  AES-GCM(SK, key, aad)            ct = X-Wing ciphertext, 1120 B
ss = XWing.Encaps(pk_recipient)                            32 B
SK = HKDF(ikm = ss ∥ SHA-256(pk_recipient), info = "cap/v2/seal")
aad = cap/v2/vault-key|<vault>|<member>   or   cap/v2/emergency-vk|<grantor>|<grantee>
```

- The `x2.` prefix cannot start a v1 seal (v1 starts with a 43-char base64url
  `epk`), so `openSealedKey` dispatches on it; v1 stays readable forever.
- The AAD label moves to `v2` so a v2 wrap can never be opened as a v1 wrap
  (and the reverse).
- Size: ~1,500 base64url characters per sealed key (v1: ~110). A 50-member
  vault's rotation body grows by ~70 KB — inside the Worker's request limit,
  but the server's `isSealed` shape check and any body-size limits must allow it.

Account keys v2:

| part | size | stored |
|---|---|---|
| X-Wing private key (seed) | 32 B | `AES-GCM(VK, seed, aad="cap/v2/sk|<acct>")` — new column `wrapped_private_key_v2` |
| X-Wing public key (ML-KEM-768 pk ∥ X25519 pk) | 1,216 B | clear — new column `public_key_v2` |
| X25519 key pair (v1) | as now | kept until §3.5 step 3; still needed to open old seals |

The device checks `public_key_v2 == XWing.publicKeyFromSeed(seed)` at unlock,
exactly as it does for v1, and the server accepts the v2 key once.

### 2.2 Libraries

Every client runs the same TypeScript core: web, extension, CLI, MCP and the
Worker directly; Android (WebView), iOS (WKWebView) and desktop (Electron)
load the web build. So one JavaScript implementation covers all six targets;
native libraries matter only as a second, independent implementation for tests.

| library | X-Wing | ML-KEM-768 | Web | Workers | Node | Android | iOS | notes |
|---|---|---|---|---|---|---|---|---|
| **`@noble/post-quantum`** (pure TS, same author as `@noble/hashes` already used by the server) | yes (hybrid module) | yes | ✓ | ✓ | ✓ | ✓ (WebView) | ✓ (WKWebView) | no WASM, no native code; constant-time effort but JS gives no hard guarantee; check the README's audit status at implementation time and pin an exact version (A12) |
| `@hpke/ml-kem`, `@hpke/hybridkem-x-wing` (hpke-js) | yes, as an HPKE KEM | yes | ✓ | ✓ | ✓ | ✓ | ✓ | pulls the whole HPKE stack; use as the **cross-check oracle** in tests |
| WebCrypto `ML-KEM-768` (WICG "modern algorithms") | no | Node only (recent 24.x, experimental) | ✗ | ✗ | partial | ✗ | ✗ | not available where we need it; revisit when browsers and Workers ship it |
| Apple CryptoKit (`XWingMLKEM768X25519`, `MLKEM768`) | yes | yes | — | — | — | — | iOS 26+ | native; only useful if iOS ever stops using the web core. Good second oracle for the iOS test |
| Bouncy Castle (Java) | no (ML-KEM only) | yes | — | — | — | ✓ | — | not needed while Android uses the WebView |
| liboqs / oqs-provider (C) | no (ML-KEM) | yes | — | — | via bindings | via JNI | via bridge | heavyweight; no reason to ship it |

**Decision:** `@noble/post-quantum` X-Wing in `packages/core`, version pinned
exactly, with (1) the X-Wing draft's test vectors and (2) a round-trip test
against `@hpke/hybridkem-x-wing` as a dev-dependency. Bundle-size impact is
measured in task 1 and reported in the PR. If WebCrypto ML-KEM ships in all
our runtimes later, only `xwing.ts` changes.

### 2.3 Effect on the contact code and the fingerprint

A 1,216-byte key is ~1,622 base64url characters — too long to read, awkward in
a chat, and a QR code at the edge of what a phone camera reads well. So the
code stops carrying the key:

```
contact code v2   "c2." <account id> "." base64url( SHA-256("cap/v2/contact|" ∥ public_key_v2) )      (43 chars)
fingerprint v2    SHA-256("cap/v2/fingerprint|" ∥ public_key_v2) → 6 groups of 5 digits (as v1)
```

- The device fetches the full key from the server
  (`GET /api/contacts/:id?key_hash=`) and **refuses it unless its hash equals
  the one in the code**. The server can only answer with the key the code
  commits to, so scene A keeps its property: the key never effectively comes
  from the server.
- The code's commitment is 256 bits; finding a second key with the same hash
  costs 2^256 classically and ~2^128 with Grover — stronger than today's
  32-byte key in the code.
- The fingerprint stays 6×5 digits (~100 bits) so people can still read it
  aloud. A server that wanted a key with the same fingerprint must find a
  second preimage of a 100-bit target: 2^100 classically; Grover's ~2^50 is a
  sequential quantum computation far beyond anything plausible, and the
  check happens once, live, between two people. Lengthening it would cost
  usability for a theoretical margin, so it is not lengthened. The label
  changes (`cap/v2/…`) so v1 and v2 fingerprints never look alike.
- During the transition a v1 code (`<id>.<43 chars>`) is still accepted; the
  screen says "this contact uses an old key — ask them to update the app".

---

## 3. Pinning checked fingerprints inside the vault (under SVK)

### 3.1 The roster item

Each shared vault gets one reserved item, id `roster` (kind `roster`, hidden
from item lists), encrypted like every item (IK under SVK, body AAD bound to id
and revision). Its body:

```json
{
  "v": 1,
  "members": {
    "<account id>": {
      "pk1": "<base64url X25519 key or null>",
      "pk2": "<base64url X-Wing key or null>",
      "checked_by": "<account id of the owner who compared the fingerprint>",
      "checked_at": 1765400000,
      "how": "code+voice" | "code" | "upgrade"
    }
  }
}
```

- Only devices that hold SVK can write or read it; the server sees ciphertext.
  The vault manifest (audit T-10) already signs every live row with
  `HMAC(HKDF(SVK))`, so the server cannot roll the roster back to an older
  revision or withhold it without `RollbackDetected`.
- `addVaultMember` writes the new entry **in the same flow** as the sealed key
  (sealed key first, then the roster write; if the roster write fails the
  owner's screen offers "retry" and rotation refuses that member until it is
  there).
- Existing vaults: the first owner device that opens a vault without a roster
  shows each member's fingerprint and asks the owner to re-confirm them
  ("compare once more to protect future key changes"); confirmed entries are
  written with `how: "code+voice"`, unconfirmed ones are written with
  `checked_by: null` and are treated as unpinned (see 3.3).

Implementation notes (task 5):

- The reserved id is `cap-vault-roster` (item ids must match `ID_RE`, 16–64
  characters, so the bare word `roster` cannot be used; `newId()` never makes
  an id with dashes of this length).
- The roster item is created by the first pin, not up front. A member without
  an entry (or with `checked_by: null`) is "not checked"; the owner's screen
  says so above the list and offers *Compare fingerprint* → *Confirm key* for
  each such member. The same flow accepts a key that changed, after the new
  fingerprint was compared.
- `confirmVaultMember` pins only the key that was shown; if the server lists
  another one by then, it refuses.
- Service accounts are pinned with `how: "service"` when they are made or given
  a vault (their key is made on the owner's device and checked against the
  owner's sealed copy).
- The roster is read with the vault's heads (`pullHeads`), so it is covered by
  the manifest check; it is left out of `sync()` items, the offline list,
  exports and item counts.
- When an owner pins a member it also pins its own key, taken from its private
  key (never from the server), so other members can rotate to it.
- Rotation (task 6): `removeVaultMember` seals SVK′ to the pin of each
  remaining member (own key from the private key), throws `MemberKeyChanged`
  before sending anything when a listed key differs from its pin (also with
  `allowUnchecked`), and `UncheckedMembers` for members without a pin unless
  `allowUnchecked` (the web asks "continue without checking?"). After a
  rotation the removed member's pin is dropped.
- A vault at the item limit cannot take the roster item: the pin then fails
  with `PinNotSaved` and the member stays "not checked".

### 3.2 What a device does with it

| action | rule |
|---|---|
| show members | each row shows "✔ checked by <owner> on <date>" when the server's key equals the roster key; **"⚠ key changed since it was checked"** in red when it differs; "not checked" when there is no pin |
| rotation (`removeVaultMember`) and re-seal after upgrade | seal **only to the roster key**, never to the listed key. If the listed key differs from the pin for a remaining member: stop, do not send the batch, show "<email>'s key changed on the server — compare fingerprints again before continuing" |
| add member | as today (code + fingerprint), plus write the pin |
| role change | no key involved; unchanged |

### 3.3 Answers to "what happens if the server swaps a public key" — after this design

| scene | server swaps M's public key | result |
|---|---|---|
| A. contact code (add member / trusted contact) | returns a key that does not match the code | v1: the key is taken from the code itself; v2: the hash in the code does not match → **refused before anything is sealed**. The fingerprint check remains as the second, human check. |
| B. own key | returns a different key for the device's own account | **unlock refused** (key ≠ the one derived from the private key / seed); unchanged. |
| C. member list (display) | lists a different key for M | every member's screen shows **"⚠ key changed since it was checked"** for M (key ≠ roster pin). |
| D. rotation | lists a different key for M at removal time | the device seals to the **roster pin**, not to the listed key; it notices the mismatch and **refuses the rotation** with the warning above. The server gets nothing it can open. |
| D′. rotation when M was never pinned (old vault, owner skipped the re-check) | same | the device seals to the listed key, as today, but the screen first shows "M's key has not been checked — check it before removing someone"; the rotation proceeds only after an explicit tick. Residual risk stated in THREAT_MODEL. |
| E. emergency access after recovery | — | unchanged: a new code is required. |
| F. upgrade to the hybrid key | announces a v2 key for M that M never made | refused unless M's own upgrade entry is in the roster (§3.4); for emergency access, unless M's upgrade tag verifies (§3.4). |
| G. server replays M's old roster | — | manifest MAC / seq check → `RollbackDetected`. |
| H. a co-member (with the server) rewrites M's pin in the roster | — | possible: any member with SVK and write rights can write the roster. That member already reads everything in the vault, so it gains nothing while a member; once removed it no longer holds SVK and cannot write the roster. Restricting roster writes to owners would rely on the server's role check, which A5 does not trust. Documented as residual risk. |

### 3.4 Authenticated key upgrade (v1 X25519 → v2 X-Wing)

The new key must be bound to the old, already-checked key, or the server
could invent it (scene F).

- **Shared vaults:** M's own device, which holds SVK, writes M's `pk2` into the
  roster (`how: "upgrade"`, `checked_by: M`). Only an SVK holder can write the
  roster, and the device writes only its own entry. Other devices accept a
  `pk2` that appears this way and seal to it from then on.
- **Emergency access (no shared key between grantor and grantee):** the
  grantee's device computes an upgrade tag with a static-static X25519
  exchange against the grantor's v1 key:
  `tag = HMAC(HKDF(X25519(sk1_M, pk1_G) ∥ pk1_M ∥ pk1_G, "cap/v2/upgrade"), "cap/v2/upgrade|<M>|<G>|" ∥ SHA-256(pk2_M))`.
  The grantor's device recomputes it with `X25519(sk1_G, pk1_M)` where `pk1_M`
  is the key it sealed to (taken from the original code and kept under the grantor's VK as
  `grantee_pin` — #1762; a sealed box does not reveal its recipient, so it is not pinned in
  the `emergency_access` row's seal). A valid tag → re-seal VK to `pk2_M` and
  delete the v1 seal. Authentication only has to hold **now**, so a classical
  X25519 MAC is enough here; the confidentiality of what follows is
  post-quantum. Without a valid tag the grantor's screen asks for a new v2
  contact code instead.

### 3.5 Migration

1. **Phase 1 — dual keys (no change visible to users).** Each device, at
   unlock, makes the X-Wing seed if missing, wraps it under VK, uploads
   `public_key_v2` once. Old clients ignore the new columns. Contact codes and
   fingerprints stay v1 on screen. Roster items are created and the owners
   are asked to re-confirm fingerprints.
2. **Phase 2 — seal v2 when possible.** New seals (add member, rotation,
   naming a trusted contact) use v2 for every recipient whose v2 key is pinned
   (roster or upgrade tag); v1 otherwise. Each owner device re-seals SVK to
   newly pinned v2 keys and replaces the v1 seal in one call (with `key_gen`
   check, like rotation). Screens show v2 codes and fingerprints. Because the
   old SVK was sealed with X25519 and may already be harvested, phase 2
   **rotates** SVK once per vault (a normal rotation with no one removed) so
   that items written afterwards are protected; items written before stay
   readable by a future quantum attacker who harvested the v1 seal — stated in
   THREAT_MODEL as residual risk; re-encrypting old bodies is offered as an
   explicit "re-protect all items" action, not done silently.
3. **Phase 3 — v1 off.** When every member of a vault has a pinned v2 key, the
   device stops writing v1 seals for it; the server deletes v1 seals once a
   vault's members are all on v2 (`key_gen` unchanged, sealed-by-v2 everywhere).
   v1 parsing stays in the code to open old exports and offline copies.

Server-side compatibility: `isSealed` accepts both shapes; `/api/contacts`
accepts `public_key=` (v1) and `key_hash=` (v2); the minimum client version
gate (if any) is raised only at phase 3.

---

## 4. Implementation, split into tasks of 2 days or less

| # | task | size | depends on | done when |
|---|---|---|---|---|
| 1 | `packages/core/src/xwing.ts`: keygen from seed, encaps, decaps, public-from-seed over `@noble/post-quantum` (exact version); X-Wing draft vectors; cross-check against `@hpke/hybridkem-x-wing` (dev-dep); measure bundle size | 1 d | — | core tests pass incl. vectors and cross-check; size noted |
| 2 | `keys.ts` v2: `sealKey`/`openSealedKey` with the `x2.` prefix, `cap/v2/*` labels, `contactCodeV2` / `parseContactCode` (both forms), `keyFingerprintV2`; v1 untouched | 1.5 d | 1 | round-trip, cross-version refusal and malformed-input tests pass |
| 3 | server: migration (`public_key_v2`, `wrapped_private_key_v2`), `PUT /api/account/keys/v2` (once, 409 after), `GET /api/contacts/:id?key_hash=`, `isSealed` and body limits for v2 seals | 1.5 d | 2 | server tests incl. "set once" and size limits pass; deployed to dev |
| 4 | client: make and self-check the v2 key pair at unlock (refuse on mismatch, as v1); offline copy carries the wrapped seed | 1 d | 3 | unlock tests on fresh and existing accounts; offline copy opens |
| 5 | client: roster item (`kind: roster`, hidden), written by `addVaultMember`, re-confirm flow for existing vaults, member list states (✔ / ⚠ changed / not checked) | 2 d | 4 | core tests for each state; web e2e shows the warning when the server swaps a key |
| 6 | client: rotation seals to roster pins only; refuse on mismatch; explicit confirm for unpinned members | 1 d | 5 | test: server swaps a key → rotation refused, nothing sent |
| 7 | client: upgrade — own `pk2` into the roster; owners re-seal SVK to v2 and rotate once (phase 2); emergency upgrade tag and re-seal | 2 d | 6 | tests: forged `pk2` from the server refused; valid upgrade re-seals; emergency tag verified |
| 8 | web UI: v2 contact code (copy + QR), fingerprint v2, "old key" notice, roster warnings; Japanese strings | 1.5 d | 7 | PC and phone width screenshots checked; e2e green |
| 9 | other clients: extension, CLI, MCP local, desktop, Android, iOS run the new core (WebView / WKWebView test suites, Electron) | 1 d | 8 | each app's test suite passes on the new core |
| 10 | phase 3 switch and docs: stop v1 seals for all-v2 vaults, server clean-up of v1 seals; DESIGN.md §2, THREAT_MODEL C11/C12/A5 and Open items updated | 1 d | 9, and all live clients updated | v1 seals gone in dev for all-v2 vaults; docs merged |

### Done so far

- **Task 1 (2026-12-11).** `xwing.ts` over `@noble/post-quantum` **0.7.1**
  (exact; the 0.8.0 of 2026-12-08 was too new to take; 0.7.1 uses the same
  `@noble/curves` / `@noble/hashes` 2.4.0 the lockfile already had). Its
  `ml_kem768_x25519` export is X-Wing. `test/xwing.test.ts` passes the 3 vectors
  of the draft (`test/vectors/xwing-draft.json`, from the draft repository's
  `spec/test-vectors.json`) and a both-ways round trip against
  `@hpke/hybridkem-x-wing` 0.7.1 (dev only). Bundle: the web build grows by
  114 bytes today (nothing imports it yet, tree-shaken); X-Wing itself is
  **48.4 KB minified / 18.1 KB gzip** once a screen uses it (esbuild, browser,
  ESM). Listed as risky component R6 in `docs/DANGEROUS.md` and in
  `docs/crypto-inventory.json`.
- **Task 2 (2026-12-11).** `keys.ts`: `sealKeyV2` / `openSealedKeyV2`
  (`"x2." ct "." wrap`, SK = HKDF(ss ∥ SHA-256(pk), "cap/v2/seal")),
  `sealVersion`, `seal/openVaultKeyV2`, `seal/openEmergencyKeyV2`,
  `openVaultKeyAny` / `openEmergencyKeyAny` (dispatch on the prefix, with the
  matching label), `wrap/unwrapPrivateKeyV2` (`cap/v2/sk|<acct>`),
  `contactCodeV2` (`c2.<id>.<hash>`), `parseAnyContactCode` (v1 and v2),
  `contactKeyMatches`, `keyFingerprintV2`. v1 functions unchanged.
  `test/keys-v2.test.ts`: round trip, wrong member / vault / AAD, tampering,
  malformed seals, v1↔v2 refusal both ways, contact-code swap refusal, pinned
  fingerprint and code for a fixed seed.

- **Task 3 (2026-12-12, #1759).** Migration `0057_account_keys_v2.sql` adds
  `account.public_key_v2` / `wrapped_private_key_v2` (both NULL until set).
  `PUT /api/account/keys/v2` (`routes/vaults.ts`) takes a canonical base64url
  key of exactly 1,216 bytes and a wrap of at most 128 bytes, sets them once
  (201, then 409) and only after the v1 pair (409 "set up the account key pair
  first"); audit event `account_keys_v2`. `GET /api/vaults` returns both v2
  columns; `GET /api/vaults/:id/members` lists `public_key_v2`.
  `GET /api/contacts/:id?key_hash=<43>` (`routes/members.ts`) answers with
  `public_key` and `public_key_v2` only when
  `SHA-256("cap/v2/contact|" ∥ public_key_v2)` equals the hash, otherwise 404;
  passing both or neither of `public_key` / `key_hash` is 400. `isSealed`
  accepts v1 (`<43>.<≤128>`) and v2 (`x2.<1494>.<≤128>`, ≤ 1,626 chars), so
  every route that takes a sealed key (vault create, add member, rotation,
  emergency access, service accounts) takes either. The rotation body of a
  50-member vault with v2 seals is ~80 KB, under the 2 MB JSON limit
  (`POLICY.maxBodyBytes`), so no limit changed. Tests:
  `apps/server/test/keys-v2-server.test.ts` (shapes, set once, the v1-first
  rule, key-hash match / mismatch / malformed, member list, add + rotate with
  v2 seals, 50-member body accepted and 51 refused).

- **Task 4 (2026-12-12, #1761).** `CapClient.openVaults` → `openKeysV2`: against a
  server that sends the v2 fields, an account without a pair gets one made on the
  device (`xwingKeyPair`), the seed wrapped under the VK (`wrapPrivateKeyV2`) and
  uploaded once; a 409 (another device was first) re-reads `/api/vaults` and uses
  that pair. With a pair on file the seed is unwrapped and unlock is refused when
  `xwingPublicKey(seed)` is not the server's `public_key_v2` (also when only half a
  pair is on file); a server before #1759 (no fields) leaves the seed null. The
  seed is kept in `Keys.seed2` (zeroed by `lock`), carried by `exportSession` /
  `restoreSession` as `sk2`, and exposed only as `myPublicKeyV2()` (derived from
  the seed, never from the server). The offline copy carries `public_key_v2` /
  `wrapped_private_key_v2`; `offlineSnapshot` refuses when the server's pair is not
  the one in memory and `unlockOffline` checks the copy's pair (older copies open
  without a seed). **Recovery:** a reset makes a new VK, so `/api/recovery/start`
  now returns `wrapped_private_key_v2` and `/api/recovery/reset` takes
  `new_wrapped_private_key_v2` (guarded like the v1 key: present exactly when the
  account has one); a reset without it on an account that has one gets 409
  "update the app" and changes nothing. Service accounts get no v2 pair yet.
  Tests: `apps/server/test/unlock-v2.test.ts` (new account once, existing account
  upgraded, swapped key / forged seed / half pair refused, offline copy, recovery
  keeps the key, old-app reset refused).

- **Task 7 (2026-12-12, #1762).** Shared vaults: `upgradeMyRosterKeys()` — the
  member's own device writes `{pk1, pk2, checked_by: itself, how: "upgrade"}` into
  the roster of every vault it can write (keys from its private keys, never the
  server). `upgradeVault(vaultId)` (owner) rotates SVK once with nobody removed
  (`POST /api/vaults/:id/rotate`: same all-or-nothing guard as a removal — key_gen,
  every member, every live item — and drops `item_history`), sealing with
  `sealVaultKeyV2` to the roster's `pk2` of each checked member and to its own
  X-Wing key, v1 to the pin otherwise. The roster records `sealed2` (who holds a v2
  seal of the current key), so a second call does nothing until another member
  upgrades. `removeVaultMember` seals the same way (shared `sealToMembers`). The
  `public_key_v2` the server lists is never sealed to. Vault and emergency keys
  are opened with `openVaultKeyAny` / `openEmergencyKeyAny`.
  Emergency access: the grantor's device now keeps the grantee's v1 key from the
  code under its VK (`emergency_access.grantee_pin`, AAD
  `cap/v2/emergency-pin|<grantor>|<grantee>`; migration `0058`) — the row's seal
  does not reveal the recipient key, so without this pin the grantor would have to
  take pk1 from the server, which could then forge the tag with a key of its own.
  `offerEmergencyUpgrades()` (grantee) posts `{public_key_v2, tag}` for each v1
  grant (`POST /api/emergency/:id/upgrade`; the server only checks it is the
  account's own v2 key). `resealEmergencyContacts()` (grantor) verifies the tag
  against the pin and only then sends `sealEmergencyKeyV2` (`PUT
  /api/emergency/:id/seal`, step-up, only to the offered key); a bad tag is
  `refused`, a grant from before the pin is `needCode`. Tests:
  `packages/core/test/upgrade-tag.test.ts` (tag binds ids, key and pk2; forged
  pk1; pin) and `apps/server/test/upgrade-v2.test.ts` (upgrade and one rotation,
  forged server pk2 not sealed to, removal seals v2, owner only, emergency
  re-seal and open, made-up tag / key refused, no pin → needCode). Screens call
  these in task 8; production D1 needs `0058` before the deploy.

- **Task 8 (2026-12-12, #1763).** Screens. `myContactCode()` gives the v2 code
  (`c2.<id>.<hash>`) once the account has an X-Wing key (`myContactCode(1)` = the
  old code, for tests of older apps) and `myFingerprint()` the v2 fingerprint;
  the Sharing page and Security → Emergency access show the code with *Copy* and
  *Show QR code* (`ui/qr.ts`). `previewContact` / `addVaultMember` /
  `addTrustedContact` take either code: a v2 code fetches the key with
  `?key_hash=` and throws `ContactKeyMismatch` unless `contactKeyMatches` — before
  anything is sealed; the vault key / VK is then sealed with v2 to that key, the
  roster pin records it as `pk2`, and a v2 emergency grant sends no `grantee_pin`
  (its v1 key came from the server; a v2 seal needs no upgrade). A v1 code still
  works and the screen says "This contact uses an old key. Ask them to update the
  app." The member list shows fingerprint v2 when the server lists a v2 key (else
  v1 with an "Old key" tag), and `memberCheck` compares a pin that has `pk2` with
  the listed v2 key only (the key the fingerprint covers and a rotation seals to);
  a v1 pin with the listed v1 key, as before. Re-confirming pins the listed v2
  key with the v1 key. Web e2e: a server that answers a v2 code with another key
  (Playwright rewrites `/api/contacts`) → refused, no `POST …/members`; a swapped
  `public_key_v2` after adding → ⚠ on the owner's and the member's screens; QR
  modules equal the code's. Japanese / Russian / Persian strings.
- **Upgrade in the screens (2026-12-12, #1811).** After unlock (and when the
  Sharing pages open) the device runs `upgradeMyRosterKeys` and
  `offerEmergencyUpgrades` in the background (the Emergency access screen also
  offers when it opens). A new shared vault seals the owner's own copy with v2
  when it has an X-Wing key, and a member added by a v2 code is recorded in
  `sealed2`, so `vaultUpgradePending(vaultId)` (owner) is true only while some
  checked v2 key still holds a v1 seal; the vault screen then shows *Re-protect
  with the new keys* (`upgradeVault` through `rotateChecked`). The Emergency
  access screen tags v1 seals "Old key" and offered keys "New key offered", and
  *Seal to their new keys* runs `resealEmergencyContacts` with a message for
  resealed / refused / need a new code. Web e2e: a member added by an old code
  upgrades → the owner re-protects → its seal is `x2.`; a contact named by an old
  code offers → a tag changed in D1 is refused (nothing sealed) → the real tag
  re-seals to `x2.`.

- **Task 10 (2026-12-12, #1765).** Phase 3. A vault is *all-v2* when it has at
  least two people (`V1_OFF_MIN_PEOPLE`; a vault with only its owner stays open
  to people on older apps, or every vault an updated owner makes would refuse
  them) and each holds a v2 seal of the current key — by the roster's `sealed2`
  (this account by its own seal), not by anything the server says. In such a
  vault `sealToMembers` refuses (`OldKeyMembers`, nothing sent) a person who would
  get a v1 seal, an unchecked member allowed by the caller is sealed to the listed
  v2 key, and `addVaultMember` refuses a v1 code before sealing. The server keeps
  `vault.v1_off` (migration `0059`, sticky; set by `V1_OFF_SQL` after a create,
  add, removal or rotation, and once for the vaults already there) and refuses a
  v1 seal for a person in a v1-off vault with 409 `{code: "v1_off"}` (checked
  before and inside the rotation batch). There is one seal per member, so the
  "clean-up of v1 seals" is the phase-2 rotation itself (it replaces them);
  phase 3 does not change `key_gen`. Service accounts do not count towards the
  two people; since #1818 (below) they must hold a v2 seal like everyone else. Screens: an old code into an all-v2 vault says "This
  vault takes only new keys…". `vaultV1Off(vaultId)` is there for the screens.
  Tests: `apps/server/test/v1-off.test.ts`.
- **Service accounts (2026-12-12, #1818).** The token's secret derives an X-Wing
  seed too (HKDF `cap/v2/sa-xwing`; never stored — the token is what opens
  anything). The owner's device sends `public_key_v2` at creation, keeps both
  public keys under its VK (`key_seal` v2, AAD `cap/v2/sa-pub|<id>`, X25519 ∥
  X-Wing), seals every grant with v2 to the kept key and pins it in the roster
  (`how: "service"`, `sealed2`), so rotations seal it with v2 too. Sign-in
  (`loginService`, used by the CLI and the local MCP) refuses a `public_key_v2`
  that is not the token's. The server refuses an `x2.` grant for a service
  account with no X-Wing key, and a v1 seal for any member of a v1-off vault;
  `V1_OFF_SQL` needs every member (service accounts included) on `x2.`. One made
  before #1818 (v1 only) keeps a vault open to v1; a grant into a v1-off vault
  refuses it (`OldKeyMembers`), and `cap service ls` / the list (`pq: false`) say
  to make it again. Tests: `service-accounts.test.ts`, `v1-off.test.ts`, the
  local MCP's `service.test.ts`.

Total ≈ 13.5 days. Tasks 5–6 (pinning) do **not** need tasks 1–4 and can be
built first against the v1 keys: they close the rotation gap (scene D) on
their own, so they are the first to ship.

---

## 5. What this does not cover

- Item bodies written before a vault's phase-2 rotation remain protected only
  by an SVK that was once sealed with X25519 (harvest-now risk for old data).
- The password-derived layer (Argon2id → MK → KEK) and AES-256-GCM are already
  quantum-acceptable at 256-bit keys; no change.
- Login (AK, sessions, TLS) is the server's transport problem; TLS PQ key
  exchange is Cloudflare's side (already hybrid at the edge for modern clients).
- Signatures: the design uses no signature keys; nothing here needs ML-DSA.
