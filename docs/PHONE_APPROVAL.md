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

Requests lapse after 5 minutes; at most 5 can wait per account. A lock (`lock`, idle lock) takes the request back.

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
- The phone learns about a request by polling while the vault is open; there is no push notification yet
  (follow-up task).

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
