# Approving the local MCP from a phone (#2697)

`cap-mcp` (apps/mcp-local) is the only place an AI assistant touches decrypted vault data. Until now, unlocking
it and approving a `fill` (copy one field to the clipboard) needed the master password on a one-time page on
`127.0.0.1` — so the owner had to sit at that computer. This adds a second way: **approve on the phone**, in the
CAP SECURITY app or the web vault (`vault.caplogue.com`), signed in to the same account and unlocked there.

The 127.0.0.1 page still works exactly as before; whichever answers first wins.

## The rule this design keeps

**The master password never reaches the computer or the server.** It is typed on the phone only, to open the
phone's own vault (as it always is). What crosses the network is:

| What | Who can read it |
|---|---|
| the request (computer name, account, item title, field name; never a secret value) | server and phone — signed by the computer |
| an unlock answer: `{account id, vault key, KDF params}` sealed with AES-256-GCM | the asking computer only |
| a fill answer: HMAC-SHA-256 under a key derived from the vault key | anyone, but only a holder of the vault key can make one |

The computer ends up with the **vault key** for this session (it would have derived the same key from the
password before). It never gets the password, nor the auth key (`ak`): the session is not renewed, and nothing
that needs the password again (changing it, making MCP tokens, deleting the account) can be done with an approval.

## Protocol (packages/core/src/approve.ts)

Keys:

- **Device identity** — ECDSA P-256, made on first use and kept in `~/.cap/approval-id.json` (mode 0600).
  It signs every request.
- **Request key** — ECDH P-256, new for every request, private half in memory only.

Steps:

1. `unlock` or `fill` is called. cap-mcp opens the local page as before and also builds
   `request = {v:1, detail, pc_pub, id_pub, nonce, sig}`, where `sig` = ECDSA over
   `["cap-approval-v1", 1, [kind, device, email, item_id, title, field], pc_pub, id_pub, nonce]`.
   It sends it with its own session (`POST /api/approvals`) and gets back a random `id`.
2. The tool result shows the **6-digit code** = SHA-256("cap-approval-v1" ∥ id_pub ∥ pc_pub) mod 10⁶. The assistant
   tells the user; it reaches them through the assistant, not through the vault server.
3. The phone (web vault, `ui/approvals.ts`) polls `GET /api/approvals` every 4 s while unlocked, drops any request
   whose signature does not verify, and shows a card: what is asked, the computer's name, the item and field, the code.
   - A computer seen for the first time: "approve only if the code is the same as the one your AI assistant shows",
     with "Remember this computer" (keeps `SHA-256(id_pub)` → name in localStorage).
   - A remembered computer: says so. A remembered *name* with a *different* key: a warning.
4. Approve:
   - **unlock** — the phone makes its own ECDH key, `K = HKDF-SHA-256(ECDH(phone, pc_pub) ∥ phone_pub ∥ pc_pub,
     "cap-approval-v1 seal")`, and sends `wrap(K, {account_id, vk, kdf}, AAD = "cap-approval-v1|" + id + "|" +
     hex(SHA-256(signed bytes ∥ sig)))`. The AAD binds the answer to this request id and this exact signed request.
   - **fill** — `tag = HMAC(HKDF(vk, "cap-approval-v1 tag"), AAD + "|approve")`.
   - Deny sends `{approve:false}`.
5. cap-mcp polls `GET /api/approvals/:id` (only the asking session may; the answer is handed out once and the row
   deleted). Unlock: opens the seal, checks the account id against `GET /api/account`, checks the KDF params are
   not below the minimum, and opens the vaults with the vault key — a wrong key fails when the account's private
   key does not unwrap. Fill: checks the HMAC against its own vault key. Anything that fails is a denial and is
   logged on stderr.

**v2 — post-quantum seal (#3638, `cap-approval-v2`, docs/PQ_MIGRATION.md).** A current cap-mcp also makes an
X-Wing (ML-KEM-768 + X25519) key pair for the request, adds `pq_pub` (1,216 bytes) and `sig2` = ECDSA over
`["cap-approval-v2", 1, detail, pc_pub, id_pub, nonce, pq_pub]` (the v1 `sig` stays as it was). A current phone
checks both signatures (a request with only one of `pq_pub` / `sig2`, or a bad one, is dropped) and answers
`{approve, v:2, phone_pub, ct, sealed}`: `ct` = X-Wing encapsulation to `pq_pub`,
`K = HKDF-SHA-256(ECDH(phone, pc_pub) ∥ X-Wing secret ∥ phone_pub ∥ pc_pub ∥ SHA-256(pq_pub), "cap-approval-v2 seal")`,
AAD `"cap-approval-v2|" + id + "|" + hex(SHA-256(v2 signed bytes ∥ sig2))`. Opening needs both the ECDH key and the
X-Wing seed. An old phone ignores the new fields, checks `sig` and answers v1, which a current cap-mcp still opens; an
old cap-mcp sends no `pq_pub` and gets v1. A server that strips `pq_pub` and `sig2` gets only a v1 answer (the v1
strength); `APPROVAL_V1_OFF` (core, not set) is the switch to refuse v1 answers once every device speaks v2. The
server only checks the sizes (`pq_pub` ≤ 1,622 and `ct` ≤ 1,494 base64url characters). Fill answers are unchanged
(an HMAC, not a seal).

Requests lapse after 5 minutes; at most 5 can wait per account. A lock (`lock`, idle lock) takes the request back.

## Notifications (#2704)

While the vault is closed the phone does not poll. A phone can turn on **"Notify me on this device"**
(Security → Signed-in devices, `ui/approvalpush.ts`); the browser then keeps a Web Push subscription and the server
sends one push when a computer asks (`POST /api/approvals`).

- **What a notification holds**: `{t:"approval", kind:"unlock"|"fill", device:<the computer's name, 64 chars>}`,
  encrypted to that browser (RFC 8291, aes128gcm, `apps/server/src/webpush.ts`). The service worker (`sw.js`)
  shows "The computer "<name>" asks to unlock your vault / to copy from your vault. Open to check." (Japanese when
  the phone is in Japanese). No item title, field, code, account or secret is in it; the push service sees only
  that a push of that size went to that browser, and when.
- **Opening it** brings the vault page forward (or opens it). After the unlock the card shows exactly as before:
  the approval itself still happens on the card, with the code compared and the vault key on the phone.
- **Server**: `GET /api/push/key` (the public VAPID key, or null), `POST /api/push/subscribe`,
  `POST /api/push/unsubscribe` (all with the session); table `push_sub` (migration `0072_push_sub.sql`:
  endpoint, the browser's p256dh and auth — no vault secret), 10 browsers per account, the same endpoint saved
  again replaces its row (also from another account). The endpoint must be https on a known push service
  (FCM, Mozilla, Windows, Apple; `endpointOk` and the `push` rule of OUTBOUND.md), so a subscription cannot make
  the server call anywhere else. A 404/410 from the push service removes the row. TTL 300 s (the request lapses
  after 5 minutes anyway), urgency high.
- **VAPID** (RFC 8292): the operator secret `VAPID_KEY` (a P-256 private JWK). Without it the switch is not shown
  and nothing is sent; the phone still finds the request when the vault is opened.
- Where Web Push works: Chrome and Firefox on Android and desktop; Safari on iPhone and iPad only for the web vault
  added to the Home Screen (iOS 16.4 and later). The Android app's WebView has no Web Push (the switch is hidden).
- What a notification adds for an attacker: someone who can see the phone's lock screen learns that a computer of
  that name asked. Someone who controls the server could send a push that looks like one (it can already create a
  request); it still cannot make the phone approve without the card, the code and the vault key.
- Tests: `apps/server/test/webpush.unit.test.ts` (decrypted as a browser does, the VAPID JWT verifies, unknown
  push services refused, a gone subscription removed, nothing sent without the key), `apps/web/test/push-notify.mjs`
  (Chromium at 1280 and 390: the switch on Signed-in devices, the server refuses other hosts and malformed keys,
  a push delivered to the service worker shows one notification naming the computer only, another kind shows
  nothing). Subscribing to a real push service and tapping the notification are checked on a phone.

## What an attacker can and cannot do

| Attacker | Can | Cannot |
|---|---|---|
| The server (or someone who controls it) | see that a computer asked, its name, the item title and field; deny or drop requests | read the vault key (sealed to `pc_pub`); approve a fill (needs the vault key); change what the phone shows (signed) |
| The server swapping in its own `pc_pub`/`id_pub` and re-signing | make the phone show a request | get the owner to approve it unnoticed: the code differs from the one the assistant shows, and a remembered computer's key no longer matches |
| A stolen session token of the account | create requests, answer them | make an answer that works (needs the vault key) |
| The AI assistant | ask; see the code | approve: the approval happens on the phone, out of its reach |
| Someone with the phone, unlocked | approve | — this is the same as having the unlocked vault |

Limits accepted for now:

- The web vault's own JavaScript is served by the server. A server that serves malicious JavaScript can read
  any vault opened in that page; this is the existing web-vault trust (THREAT_MODEL, and the signed-release check
  of the extension and the apps). The apps carry the web vault bundled and checked (Android `Bundle.java`).
- The first approval from a computer depends on the owner comparing the code. After "Remember this computer",
  a key change is flagged.
- While the vault is open the phone learns about a request by polling. While it is closed, only a phone that turned
  notifications on hears of it (below); the Android app (a WebView, no Web Push) does not yet — its own
  notification is a follow-up task.

## Where it is

- Protocol: `packages/core/src/approve.ts`; client calls: `CapClient.createApproval / approvalStatus /
  cancelApproval / pendingApprovals / answerApproval / unlockWithApproval / checkApprovalTag`
- Server: `apps/server/src/routes/approvals.ts`, migration `0067_device_approval.sql` (DESIGN.md authorization rows)
- Computer: `apps/mcp-local/src/phone.ts` (on by default; `cap-mcp --no-phone` turns it off). Results that are
  pending carry `phone_code` and a sentence for the user; `status` lists `phone_code` per pending confirmation.
- Phone: `apps/web/src/ui/approvals.ts` (cards; started in `afterUnlock`, stopped on lock and sign-out)
- Tests: `packages/core/test/approve.test.ts` (signature, code, seal binding, HMAC), `apps/mcp-local/test/phone.test.ts`
  (real Worker: unlock and fill approved from a second signed-in client, forged fill tag refused, deny, forged
  vault key refused, answer only to the asking session and only once), `apps/web/test/phone-approval.mjs`
  (Chromium at 1280 and 390: the card, the code, approve → the computer opens the vault, fill, Japanese, lock)
