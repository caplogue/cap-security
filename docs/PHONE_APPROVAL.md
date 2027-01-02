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
  shows the kind and the name with no sentence around them (#5134, below): in Japanese the title
  "CAP SECURITY：保管庫を開く" / "CAP SECURITY：コピー" and the body `<name>`; otherwise the title "CAP SECURITY" and
  the body `<name>: unlock` / `<name>: copy`. No item title, field, code, account or secret is in it; the push service sees only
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
  added to the Home Screen (iOS 16.4 and later). The Android app's WebView has no Web Push: the app has its own way
  (below, #3646).
- **The Android app (#3646)**. Two ways were compared (first-party documents):

  | | FCM (Firebase Cloud Messaging) | the app checks by itself (WorkManager) |
  |---|---|---|
  | delay | seconds: a high-priority message is delivered at once, also in Doze ([FCM message priority](https://firebase.google.com/docs/cloud-messaging/android/message-priority)) | at least 15 minutes between runs (`PeriodicWorkRequest.MIN_PERIODIC_INTERVAL_MILLIS`, [WorkManager](https://developer.android.com/reference/androidx/work/PeriodicWorkRequest)); Doze pushes runs further to its maintenance windows ([Doze](https://developer.android.com/training/monitoring-device-state/doze-standby)) |
  | battery | none of its own: Google Play services keeps one connection for every app | wakes the phone and the network every run, also when nothing waits |
  | outside account | a Firebase project (no charge for FCM) and its service account | none |

  A request lapses after **5 minutes**, so a check every 15 minutes or more misses almost every request: the app
  uses **FCM only** (no setting to switch; a build without a Firebase project simply has no switch).
  - **What FCM sees**: as with Web Push, nothing readable. The app makes its own P-256 key (Android Keystore,
    ECDH only, `Push.java`) and 16-byte auth secret, the server encrypts the same payload to them (RFC 8291,
    `webpush.ts encrypt`) and sends FCM a data message with one field `p` = the ciphertext (`apps/server/src/fcm.ts`,
    priority high, TTL 300 s). The app opens it (`PushCrypto.java`) and shows its own words
    (`push_title`, `push_unlock`, `push_fill`: the kind and the computer's name; an app's notification is not
    judged by Chrome, so #5134 did not change them). On the lock screen only the title
    shows (`VISIBILITY_PRIVATE`). Tapping it opens the app; after the unlock the card shows as before.
  - **Turning it on**: the same switch (Security → Signed-in devices) talks to `window.CAPPush` (`PushBridge.java`,
    the vault's origin, top frame only) in place of the browser's PushManager. "On" asks Android 13's notification
    permission, gets the FCM token, and the page saves `{token, keys}` at `POST /api/push/app/subscribe` (table
    `push_app`, migration `0083_push_app.sql`, 10 per account, the same token saved again replaces its row). "Off"
    removes the row, deletes the token and forgets the key and the secret. No token is made before the owner turns it
    on (`firebase_messaging_auto_init_enabled` false); analytics off. A new token reaches the server the next time
    the vault is opened (the page saves it again on every load).
  - **Server**: `GET /api/push/app` (`{on}` = the operator secret `FCM_SA` is set), `POST /api/push/app/subscribe`,
    `POST /api/push/app/unsubscribe`. `FCM_SA` is the Firebase project's service account JSON; the server mints an
    OAuth token from it (RFC 7523, kept for under an hour) and calls FCM HTTP v1 `messages:send` (`fcm` rule of
    OUTBOUND.md). An unregistered token removes its row. Without `FCM_SA` nothing is sent and the switch is hidden.
  - **Build**: the Firebase project's `google-services.json`, outside the repository (`CAP_ANDROID_FCM` or
    `~/.config/cap-security/android-fcm.json`), read by `app/build.gradle` in place of the google-services plugin.
    Without it `BuildConfig.CAP_FCM` is false and the app has no `CAPPush`.
  - Tests: `apps/server/test/fcm.unit.test.ts` (FCM gets only the ciphertext, which the app's key opens and another
    does not; the OAuth assertion verifies; an unregistered app removed; the token reused; nothing without
    `FCM_SA`), `apps/android/test/bundle-test.mjs` (`PushCrypto.java` with the JDK opens what `webpush.ts` encrypts,
    another install's key does not). Through the real FCM: `python3 apps/android/scripts/fcm-live.py`
    (`apps/android/test/fcm-live.mjs`) builds the debug app with the Firebase project for the production server
    and runs it on the emulator (Android 16, a Google APIs image with Google Play services) with a throwaway
    account that it deletes at the end. Passed on 2026-12-31 (app 0.40.0): signed in, `GET /api/push/app`
    answered `{"on":true}`; the switch turned on after Android's permission prompt; with the app closed (no
    process), an unlock request from a computer brought the notification in 2.7 s; its title was
    "CAP SECURITY: please confirm" and its text "The computer "office-pc" asks to unlock your vault. Open to
    check.", and what the system held of it had no email, code or request id; tapping it opened the app and
    the card showed the same computer name and code as the computer. The request was left unanswered.
- What a notification adds for an attacker: someone who can see the phone's lock screen learns that a computer of
  that name asked. Someone who controls the server could send a push that looks like one (it can already create a
  request); it still cannot make the phone approve without the card, the code and the vault key.
- Tests: `apps/server/test/webpush.unit.test.ts` (decrypted as a browser does, the VAPID JWT verifies, unknown
  push services refused, a gone subscription removed, nothing sent without the key), `apps/web/test/push-notify.mjs`
  (Chromium at 1280 and 390: the switch on Signed-in devices, the server refuses other hosts and malformed keys,
  a push delivered to the service worker shows one notification naming the computer only, another kind shows
  nothing). Subscribing to a real push service and tapping the notification are checked on a phone.
- Checked on a phone in production (2026-12-30, #3645; Chrome on Android, Japanese): with the web vault locked,
  `unlock` on the computer → the notification arrived, naming the computer only (no email, item or code) → tapping it
  opened the lock screen → after the unlock the card showed the same 6-digit code as the assistant → Approve →
  cap-mcp was unlocked. `prod-suite --only check`: ALL PASSED the same day.
- **Chrome's "suspicious notification" warning (#5134, measured 2026-12-30).** Chrome on Android judges the title
  and body of every web notification with an on-device model
  (https://blog.google/chromium/fighting-unwanted-notifications-wi/) and shows 「不正な疑いのある通知」
  ("vault.caplogue.com から不正な疑いのある通知が送信されました。", buttons 登録解除 / 通知を表示) in its place. The
  site gets no signal. Seen on the owner's phone in the #3645 check, then reproduced and counted on the test phone
  (Pixel 8 Pro, Android 17, Chrome 159.0.8154.112, Japanese, no account, production origin) with
  `apps/web/test/push-warn-device.mjs`: each wording is shown through the page's service worker registration with
  the options of `sw.js`, and the notification shade is read back (`dumpsys notification`).
  - The verdict is decided by the text alone and is the same every time for the same text. It is not the site
    (harmless Japanese such as 「明日は晴れです」 is shown) and not the language (English is replaced too). It is the
    meaning (approval, unlock, vault, "open to check") **together with the computer's name**: the same sentence
    passes with one name and is replaced with another.
  - The task's count, 5 shows each with the name CAPLANETES-TWO (unlock, copy alternating), shown as written:
    the old Japanese 0/5, the old English 5/5; candidate a (「<name> から、金庫を開く承認待ちが 1 件あります」) ja 3/5 en
    5/5; b (「承認待ち 1 件」/「<name>：金庫を開く」) ja 3/5 en 5/5; c (「CAP SECURITY：承認待ち」/「金庫を開く（<name>）」)
    ja 3/5 en 5/5 — every miss was the copy wording 「項目をコピーする」.
  - With eight names (CAPLANETES-TWO, office-pc, DESKTOP-7F3K2A, MacBook-Pro, <surname>のPC, My Laptop, LAPTOP-QK2M81,
    <surname>-mac) × unlock and copy = 16 shows: the old Japanese **0/16**, the old English 3/16, candidate a 2/12
    (six names); title "CAP SECURITY" with body 「<name>：開く」 12/16, with 「<name> から 1 件（金庫を開く）」 11/16;
    English title "CAP SECURITY: unlock the vault" with the name as body 2/16, "1 request from <name> (unlock the
    vault)" 7/16. **Shipped: Japanese 13/16, English 10/16** (the words above). A name in Windows' default form
    (DESKTOP-7F3K2A) was replaced with every wording tried, also with only the name in the body: **no wording is
    safe for every name**, so rewording lowers the rate and cannot end it.
  - The way through for the owner: 通知を表示 shows our notification with a button 常に許可; after 常に許可 the
    old wording too was shown 8/8. "Signed-in devices" says so under the switch, in a browser on Android only
    (`approvalpush.ts`, `push-warn-help`).
  - In production (2026-12-30, version 9e847192, `prod-suite` ALL PASSED): `--push` delivered 16 pushes to the
    deployed service worker on the test phone: 13/16 shown as written, the same three replaced (both kinds with
    DESKTOP-7F3K2A, copy with MacBook-Pro).
  - Measuring again: `node apps/web/test/push-warn-device.mjs --adb <port> --n 16 --only new-ja,new-en --device
    <names>`; `--push` delivers a push to the deployed service worker (what production shows). A fresh Chrome
    profile shows everything for about a minute (no model yet): wait until the old Japanese wording with office-pc
    is replaced. After the measurement the test phone's Chrome was reset (`pm clear`), so 常に許可 is not left on.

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
