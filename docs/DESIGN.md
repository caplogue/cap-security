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
  in memory. `storage.local` holds the instance URL, the email and the
  settings (no secret). While unlocked, a cheap extension API call every
  20 s keeps the worker alive.
- **Staying open, and the four-digit passcode (#5169, 2026-12-30).** Before:
  the vault locked after 15 minutes without use, when the screen locked and
  whenever the browser stopped the background, and nothing was kept. Now:
  - *When it locks.* Only when the person locks it, or after the time away
    they chose on this device (`lockAfter` in `storage.local`: 0 = never,
    the default, or 5 / 15 / 30 / 60 / 240 minutes; `config.ts`). "Away" is
    measured on the whole computer: once a minute the `autolock` alarm asks
    `chrome.idle.queryState(60)`, and input anywhere counts as "still here"
    (Safari has no idle API: there, use of the extension counts). Time the
    computer slept counts as away. The screen lock and the `idle` state by
    themselves no longer lock (there is no `idle.onStateChanged` listener).
  - *What is kept.* So that a stopped background, a browser restart or a
    reboot find the vault open, the open session (token, vault keys; never
    the master password or the authentication key made from it) is kept in
    the extension's IndexedDB by `QuickLock` (`packages/core/src/quicklock.ts`),
    sealed with AES-GCM under a key generated `extractable: false`, next to
    the session's signing key pair (private half not extractable either).
    `ready()` brings it back before anything looks at the vault. The server
    gives such a session the long lifetime (`POST /api/session/keep`, only
    for a session bound to a device key: 90 days without a request, 365
    days at most, `POLICY.keepIdleMs` / `keepAbsoluteMs`; other sessions
    stay at 12 h / 7 d).
  - *Locked.* With a passcode set, the lock seals the session a second time
    under a key made from the four digits **and** 32 bytes only the server
    holds (`device_pin.secret`), and drops the open copy. Opening sends
    HKDF(digits, the device's random salt) to `POST /api/device-pin/open`;
    the server counts the try first, in one statement, hands the secret over
    only for the right value, and deletes the row at the fifth wrong try in a
    row (`POLICY.pinMaxTries`), after which only the master password opens
    the vault. The digits are never sent or stored; a copy of the device's
    storage does not let anyone try the 10,000 passcodes offline. Without a
    passcode a lock drops everything kept (master password next time). The
    passcode needs the network and a live session; at most 20 devices per
    account have one (`DEVICE_PIN_MAX`).
  - *Never kept.* An account that opens only with a security key keeps
    nothing (`accountStatus().keyOnly` → `forget(true)`) and cannot set a
    passcode. A vault that met a rolled-back copy (audit T-10) is dropped
    instead of sealed. Changing the instance or the email forgets the kept
    session here and the passcode's half on the server, then signs out.
  - *The master password, once more (web vault, #5431, 2026-12-30).* A
    vault that came back from the kept session has no authentication key
    (it is never kept), and the pages that change the master password or
    the device key need it. Before: they said to lock the vault and open it
    with the master password. Now: the page shows one master password field
    (`apps/web/src/ui/pwagain.ts`); `CapClient.passwordAgain` checks the
    password on the device (it must unwrap the same vault key; nothing made
    from it is sent), puts the authentication key and the device key in use
    into memory, and the page goes on. The kept copy still has no such key.
    A vault opened with a passkey gets the same field. An account that
    opens only with a security key keeps the old line.
  - *What this costs* is written in `docs/THREAT_MODEL.md` (C10, A7, A20,
    "Session lifetime"): whoever can use the signed-in computer can use the
    vault until it is locked.
- **Who can talk to the background.** Only the popup, through a named port
  that the background accepts after `isTrustedUiSender` (own extension id, no
  tab, top frame, exact `popup.html` URL, extension origin). Requests are
  parsed against an allowlist (`parseEnvelope`). There is no
  `externally_connectable`, no `onMessageExternal`, and content code never
  sends messages. The options page writes to storage only and has no port.
- **Fill.** On a click in the popup, the keyboard command, a login picked
  from the field icon's list, or by itself when a sign-in page opens (#5169,
  see "Fill when a sign-in page opens" below). The tab URL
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
     Conditional (autofill) requests: the browser's own conditional request
     keeps running; side by side the background answers only an *offer*
     (passkeys for this rpId exist, or the vault is locked) and the bridge
     shows one suggestion under the field whose `autocomplete` has `webauthn`
     (closed shadow root; only a trusted click counts). No window opens on page
     load; picking the suggestion opens the usual approval window. Whichever
     answers first wins and the other is aborted / cancelled (`{seq, pick}` /
     `{seq, cancel}` on the port, `passkey-offer.ts`).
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
     userDisplayName, privateKey (PKCS#8), alg, created_at, last_used_at?,
     prfSecret?, largeBlob?}`, encrypted like
     every item; the server sees ciphertext. The popup's `secret` request
     cannot return it. Encrypted export carries it; plaintext JSON export
     carries it in clear (behind the same warning); CSV leaves it out.
  7. *WebAuthn extensions (#1667).* `credProps` answers `rk: true` (the vault
     keeps the credential). `prf`: each passkey gets a 32-byte `prfSecret`
     when it is made (an older one gets it the first time a site asks, and the
     item is saved **before** the site gets the value); the result is
     HMAC-SHA256(prfSecret, SHA-256("WebAuthn PRF" ∥ 0x00 ∥ salt)) for `first`
     and `second`, `evalByCredential` picks this credential's salts.
     `largeBlob`: `support` answers `supported: true`; `read` / `write` use the
     item's `largeBlob` (at most 2 KB; read and write together are refused).
     On the sites the person turned vault passkeys on for, the shim answers
     `isUserVerifyingPlatformAuthenticatorAvailable()` with true and adds
     `passkeyPlatformAuthenticator`, `userVerifyingPlatformAuthenticator`,
     `conditionalGet` and `extension:{prf,credProps,largeBlob}` to the
     browser's `getClientCapabilities()`. `conditionalCreate` stays the
     browser's own answer, and a conditional create goes to the browser: the
     vault's create always asks in its window.
  8. *Signal API (#1668).* `signalUnknownCredential`,
     `signalAllAcceptedCredentials` and `signalCurrentUserDetails` still call
     the browser's own; the vault hears them too. The background checks the
     rpId against the tab, then marks a passkey the site no longer accepts
     (`unknown_at`, cleared again when "all accepted" lists it) or renames its
     user. Never deletes: the vault screen shows the mark and suggests
     "Remove passkey only".
  9. *Which vault (#1669).* The approval window asks where a new passkey
     goes: the personal vault (default) or a shared vault this account may
     write to (owner / write); read-only shared vaults and emergency access
     are never listed, and the background checks the choice again. At sign-in
     passkeys from every open vault are offered with the vault's name; a
     passkey in a read-only vault signs in, but nothing is written there
     (no last-used mark, no Signal API mark, and a PRF secret it would have
     to create is refused).
- **The icon in login fields (#2176, the Keeper shape).** With the setting
  on (default) and the browser's access to websites granted in the options
  page (`https://*/*`, plus `http://localhost` / `127.0.0.1` for development;
  an optional host permission, never in the manifest), the background
  registers `inline.js` (`inline-setup.ts`) for every frame. It puts a small
  CAP SECURITY icon at the right end of the ID and password fields that a fill
  would write. **The icon fills nothing by itself.** A click on it (a trusted
  click, on the icon where it is on top, fully opaque and, where the browser
  reports it, not covered: IntersectionObserver v2) opens a small list; only
  then does the frame ask the background for titles and usernames, and only
  picking one fills it, through the same `fill()` as the popup (probe every
  frame, `chooseFillFrame`, origin re-checked in `content.js` right before
  writing; the frame the icon was clicked in is preferred when it is a
  candidate). The icon and the list live in closed shadow roots styled through
  the CSSOM: the page's script gets the host element only, never the names.
  The background answers from what the browser says about the sender
  (`inlineSender`: tab URL, frame URL), not from the message: a frame of
  another site than the tab, or a plain-http page, gets `{ show: false }`; a
  page with no matching login gets no icon; while the vault is locked the list
  offers only "Unlock", which opens the popup. Passwords never reach
  `inline.js`. Turning the setting off unregisters the script.
- **Fill when a sign-in page opens (#5169, 2026-12-30).** Before: nothing
  was written without a click. Now, with the setting "Fill in the username
  and password when a sign-in page opens" on (`autofill` in `storage.local`,
  default on; it rides on the field icon, so with the icon off or website
  access not granted nothing looks at the page), `inline.js` tells the
  background once per field that a sign-in form is there (`{ op: "auto" }`,
  no value in either direction but `{ ok }`), only while the vault is open.
  The background alone decides (`autofill()` in `background.ts`):
  - the tab and the frame are https (or loopback) and the frame belongs to
    the tab's own site (`inlineFrameAllowed`); a frame of another site gets
    nothing;
  - the candidates are the logins the icon would list for that frame: the
    exact host of the item unless the item was widened to its domain
    (`matchModeOf`, audit T-35);
  - exactly one candidate, or of several the one the person picked last on
    this device (`picked` in `storage.local`: item ids only); several and
    none ever picked: nothing is filled, the icon's list is the way;
  - the fill goes through the same `fill()` (probe every frame,
    `chooseFillFrame`, origin re-checked right before writing), and only if
    the chosen frame is the one that reported the form;
  - `fillEmpty` in `content.ts` writes only what `pickAutofillTargets`
    (`fields.ts`) allows: visible fields, a page that is plainly a sign-in
    (not more than one password box, none that looks like a new or repeated
    password, a card code, a PIN or a one-time code, so sign-up and
    change-password forms get nothing; with no password box only a field
    that says it takes the user name), only **empty** boxes, nothing when
    another username is already typed there, and the focus stays where it is.
  Right after the browser starts, Chrome loads the first pages before the
  registered `inline.js` is in force (no frame of them reaches the
  background), so for one minute after `runtime.onStartup` the background
  also puts `inline.js` into every open tab and each tab that finishes
  loading, when its URL is one the registered script covers
  (`injectInline` in `inline-setup.ts`; `inline.ts` runs once per frame).
  A page that opens is not a sign that the person is there: an automatic fill
  does not move the lock timer. Cards, addresses and one-time codes are never
  filled by themselves. The cost (a compromised page of the same site can
  read what was filled without any click) is in `docs/THREAT_MODEL.md` C10.
- **Save after signing in (#2175).** A second setting ("Offer to save a login
  after you send a sign-in form", default on) rides on the same `inline.js`
  and the same grant; the script stays registered while either setting is on.
  On a trusted submit, Enter in a field, or click on a button of a frame
  whose password field holds a value, `inline.js` sends that frame's username
  and password (the fields a fill would write) to the background, and nothing
  comes back. The background keeps it **in memory for that tab only** (never in
  storage, dropped after 5 minutes or when the tab closes), only for a frame of
  the tab's own site over https (`inlineFrameAllowed`, from what the browser
  says about the sender), and only when it is not already saved with that
  password and the site is not on the "never" list (`save-offer.ts`). It puts
  "+" on that tab's toolbar button; the popup shows "Save this login?" (or
  "Update the saved password?" for the same site and username) with the
  username, never the password. **Nothing is saved without a click** on Save /
  Update there; "Never for this site" adds the site to `askSaveNever` in
  storage. Update changes only a login in a vault this account may write; a
  read-only one is left alone and a new login goes to the personal vault.
  A page cannot fake it (untrusted events are ignored) and learns nothing
  (no answer, no DOM).
  **Android (#2187).** The phone's autofill service (`CapAutofillService`)
  adds a `SaveInfo` (password fields required, username fields optional,
  saved when the fields go away) to every sign-in form it offers to fill, so
  after the form is sent Android itself asks "Save to CAP SECURITY?". Only a
  tap on Save there runs `onSaveRequest`, which reads the sent username and
  password from the form and starts `AutofillSaveActivity` with them **in the
  Intent only** (never on disk or in the log; the password extra is removed as
  the screen starts and both values are dropped when it closes). That screen
  is the vault's lock screen at `/save` (`apps/web/src/ui/appsave.ts`,
  bridge `CAPSave`, top frame of the vault origin only): after unlocking it
  asks "Save this login?" or, for the same site and username in a vault this
  account may change, "Update the saved password?", and writes only on a tap
  of Save / Update; the same password asks nothing. A new login is
  `https://<host>` (an app: `androidapp://<package>`, titled with the app's
  name) in the personal vault. Plain http pages (other than the phone itself)
  and CAP SECURITY's own screens get neither the fill nor the save offer.
  There is no "never for this site" list on Android: Android's own prompt has
  its "Not now".
  **iOS (#2188).** iOS 26.2 added a save request for third-party password
  managers: `ASSavePasswordRequest`, handed to the AutoFill extension through
  `ASCredentialProviderViewController.prepareInterface(for:)` and
  `performWithoutUserInteractionIfPossible(savePasswordRequest:)`, finished with
  `ASCredentialProviderExtensionContext.completeSavePasswordRequest`, and
  switched on with `SupportsSavePasswordCredentials` under
  `ASCredentialProviderExtensionCapabilities` in the extension's Info.plist
  (Apple: <https://developer.apple.com/documentation/authenticationservices/assavepasswordrequest>,
  <https://developer.apple.com/documentation/authenticationservices/ascredentialproviderviewcontroller/prepareinterface(for:)-69elg>,
  <https://developer.apple.com/documentation/authenticationservices/ascredentialproviderextensioncontext/completesavepasswordrequest(completionhandler:)>;
  the key name as Bitwarden's iOS app uses it, Apple's page for it lists no
  key: <https://community.bitwarden.com/t/support-ios-26-2-password-generation-and-save-password-apis/96773>).
  Before iOS 26.2 there was no such request (an extension could only fill),
  and the app (iOS 18 and later) keeps working there without it. The
  extension (`AutoFill/CredentialProviderViewController.swift`) **never saves
  without the person**: the no-interface call always answers
  `userInteractionRequired`; the interface call opens the same checked vault
  page, which after unlocking asks "Save this login?" / "Update the saved
  password?" (`apps/web/src/ui/savelogin.ts`, the same rule as Android) and
  writes only on a tap; then the extension completes the request. A plain http
  page (other than the device itself) and the vault's own host are refused
  (`AutoFillMatch.saveTarget`); the values stay in the extension's memory and
  go with it. Safari on iOS also gets the browser extension's own offer (the
  Safari build of `apps/extension`, same `inline.js` and popup).
  **iOS, no master password each time (#5218, 2026-12-31).** Before: the
  AutoFill extension kept nothing and asked for the master password at every
  fill. Now its web view keeps its storage and the page keeps the open session
  there (the same `QuickLock` as the app, in the extension's own container).
  The extension may use it only while the app's vault is kept open: the app's
  page reports open / closed and the lock time through `capVaultState`
  (`apps/web/src/ui/quick.ts` `tellApp`), the app stores that in the shared
  keychain group (`Shared/VaultStateBridge.swift`), and `openVault` reads it:
  open → Face ID / Touch ID / the iPhone's passcode, then the page as it is;
  otherwise the page is loaded with `?caplock=1` and asks for the master
  password. So the first fill after installing, and the first after any lock
  or sign-out in the app, asks for the master password once; the app's lock
  time and a key-only account's rule (nothing kept) apply to the extension
  too. The rule itself is `CapBundle/VaultState.swift` (`staysOpen`). The Mac's
  extension still keeps nothing.
  *When the check is asked (2026-12-31, same task, found by the simulator's UI
  test).* Before: `openVault` asked for Face ID as soon as iOS called the
  extension, before its sheet was on the screen; the check failed at once
  (27 ms) and the extension closed with nothing handed over, every time the
  app's vault was open. Now the check waits for `viewDidAppear`. The owner
  saying no, a failed match or a biometry lockout still closes the extension;
  any other error (the check itself cannot be shown) goes to the master
  password, never to the kept session.
- **Not in the extension.** Passkey unlock: WebAuthn binds a credential to the
  instance's RP ID, and an extension page's origin
  (`chrome-extension://<id>`) is not that domain, so the browser refuses to
  use it there. Saving a login from a form without the person's click (#2175
  only asks), filling cross-site iframes (no icon there either), and filling
  a card, an address or a one-time code without a click are deliberately
  absent. (Until 2026-12-30 autofill on page load was absent too; #5169 added
  it for plain sign-in forms, see above.)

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

Key-only mode (#1656, opt-in) — the KEK wrap above is DELETED (account.wrapped_vk = "", key_only = 1):
  only the passkey wraps (two or more security keys, passkey.kind = 'security_key') and the recovery wrap
  remain, so the master password alone opens nothing for a D1 thief, with or without PEPPER. The password
  (AK) still proves who is asking: adding or removing a key, and turning the mode on or off.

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

Post-quantum keys (v2, audit T-60, docs/PQ_SHARING.md) — next to the X25519 pair, not instead of it:
  v2 key pair      X-Wing (X25519 + ML-KEM-768), made on the device at unlock; seed stored as
                   AES-GCM(VK, seed, aad="cap/v2/sk|<acct>"); public key in account.public_key_v2 (set once)
  v2 seal          "x2." base64url(X-Wing ct) "." AES-GCM(SK, key, aad as v1), SK = HKDF(ss ∥ SHA-256(pk), "cap/v2/seal")
                   used for SVK (vault members) and VK (emergency access) alike
  contact code v2  "c2.<account id>.<SHA-256("cap/v2/contact|" ∥ pk2)>": the device fetches pk2 by its hash
                   (?key_hash=) and refuses it unless it hashes to the code; fingerprint v2 covers pk2
  roster pin       {pk1, pk2, checked_by, how} per member under SVK; a member's own device writes its pk2
                   ("upgrade"); rotations seal to roster pins only, never to keys the server lists
  phase 2          owner rotates SVK once (nobody removed) so that each pinned pk2 gets a v2 seal; roster
                   records sealed2 (who holds a v2 seal of the current key)
  phase 3 (#1765)  v1 off: once a vault has at least two people (V1_OFF_MIN_PEOPLE) and every one holds a v2
                   seal of the current key, no device writes a v1 seal for a person in it — an old contact code
                   is refused (OldKeyMembers) before anything is sealed — and the server marks it
                   (vault.v1_off, sticky, migration 0059) and answers 409 {code: "v1_off"} to a v1 seal for a
                   person in an add, removal or rotation. The device decides from the roster (under SVK), so
                   a server that clears the flag does not bring v1 seals back. There is one seal per member,
                   so the phase-2 rotation is what replaced the v1 seals; key_gen is not changed by phase 3.
                   Service accounts made since #1818 derive an X-Wing key (packages/core/src/service.ts, label
                   cap/v2/sa-xwing) and get v2 seals; ones made before keep v1 seals until made again (THREAT_MODEL
                   C12; counted by #3640, docs/PQ_MIGRATION.md).
                   v1 opening stays in the code for old exports and offline copies.
```

Recovery reset (audit T-11) — the recovery code takes the account back and moves it to a NEW VK:
`/api/recovery/start` (checked by the RAK) returns the recovery-wrapped VK, the
personal vault's `key_gen`, every live item's `wrapped_ik` (trash included),
the latest `seq` and the wrapped private key. The device makes VK′, re-wraps each
IK and the private key under it, signs the manifest under VK′ with `key_gen + 1`
and sends it all with the new password wraps to `/api/recovery/reset` (a vault
with more than 4,000 items sends the rest ahead to `/api/recovery/stage` in
parts; nothing changes until the reset). The server applies everything in one
batch only when every live item is covered at its current revision and
`key_gen` is unchanged (else 409, and the client starts over). Then `key_gen`
goes up — a write under the old VK is refused like a write after a shared-vault
rotation — `item_history` is dropped, every passkey / security key / MCP token /
session is removed and trusted contacts are marked `stale`. A master-password
change keeps VK (see THREAT_MODEL C9).

Second step on recovery (ASVS V6.4.3) — an account with an authenticator app or a
security key cannot be reset with the recovery code alone. `/api/recovery/start`
also wants `totp` (a code from the app) or `backup_code`; a right one gives the
device a `grant` (30 minutes) that `/stage` and `/reset` ask for (a TOTP code is
good once). Without either, `hold: true` starts a 72-hour hold
(`recovery_hold`, migration `0050_recovery_hold.sql`): the account's address is
mailed a link to `/cancel-recovery` (a button, so a mail scanner cancels nothing),
and only after the hold — for 7 days — does the recovery code work alone. Until
then every attempt is 403 `second factor required` with `totp`, `backup` and
`hold_ready_at`.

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
lists, which were checked by fingerprint when each member was added). Pinning
came with audit T-60 (the roster item), together with the v2 (X-Wing) keys
above.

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
- The pepper is a Worker secret. It is mixed only into `auth_hash`: a stolen D1
  dump alone is not enough to test AK guesses there (AK is already 256-bit, the
  pepper is defence in depth). The pepper does **not** protect `wrapped_vk`:
  a D1 thief **without** the pepper can still guess the master password offline
  (Argon2id → HKDF → KEK → AES-GCM; a right guess passes the GCM tag). What slows
  that guess is Argon2id and the strength of the password only. A device key
  (audit T-12) or key-only mode (#1656) takes the account out of reach.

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
   7 d absolute (a session bound to a device key that its device asked to
   keep, #5169: 90 d idle, 365 d absolute).
4. Response carries the wrapped VK; the client unwraps it with KEK locally.

Passkey unlock uses the same session flow with a WebAuthn assertion instead of
AK, and returns the PRF-wrapped VK.

**From the browser extension (#3396).** The extension's locked screen offers
"Unlock with a passkey" next to the master password. It opens a small window
of the extension (`apps/extension/src/unlock.ts`; the browser's passkey sheet
would close the toolbar popup), which asks the browser for the vault's passkey
with the vault as the relying party. Chrome 122 and later allows that from an
extension page that holds the host permission of the vault; the browser then
writes the extension's origin (`chrome-extension://<id>`) into what the
passkey signs. `POST /api/passkey/login`, and only it, accepts that origin
next to the vault's own, and only for the ids the server lists:
`EXTENSION_ORIGINS` (comma-separated; unset = the project's extension in the
Chrome Web Store, `OWN_EXTENSION_ORIGINS` in `apps/server/src/config.ts`;
empty = none; a self-built copy needs its own id listed). Registration and the
second step keep the vault's origin alone. The PRF output goes from the window
to the extension's background over its internal port and opens the vault key
there; the request to the server carries the assertion and nothing else
(`assertionOf` in `apps/extension/src/unlock-support.ts` rebuilds it field by
field). Company sign-in required (`sso required`), the rate limit and user
verification are the route's own, the same as from the vault's page. The
button is not shown where it cannot work: Chrome before 122, Firefox (each
install has its own random origin, which no server can list) and Safari
(`passkeyUnlockSupported`). Tests: `apps/server/test/passkey-extension.test.ts`,
`apps/extension/test/unlock-support.test.ts`, and with a real Chromium and a
virtual authenticator `apps/extension/test/unlock-passkey-browser.mjs`.

### World ID as a second step (#568)

World ID 4.0 (IDKit) is one more answer to the second step of a master-password sign-in, next to a
security key and never instead of one: it cannot be turned on without a key, and the last key cannot be
removed while it is on. Turning it on and off needs the master password (AK) again. The server signs a
request context for the action `cap-security-2fa` with the relying party's signing key (the secret
`WORLDID_SIGNING_KEY`, never sent to a browser); World App returns a proof (Orb, Proof of Human or Selfie
Check) for a signal that names what it is for (the account id when turning it on, the challenge id when
signing in); the server sends the result unchanged to `developer.world.org/api/v4/verify/{rp_id}` and
accepts it only with success, environment production, our action, our nonce (used once, also when the
answer is wrong), the signal hash of our signal, and an accepted credential. Kept: the action's nullifier
(decimal string) only; a sign-in passes when the returned nullifier equals it. Not offered under
`REQUIRE_SECOND_FACTOR=hardware` (the proof is not bound to this site's origin). It never opens the vault:
the VK stays wrapped by the master password. The recovery reset turns it off with the keys.

In the browser IDKit reaches one place: World's bridge (`https://bridge.worldcoin.org`). It posts the
request there, encrypted with a key that stays in the page and in the QR code, and polls it for World
App's answer; the `world.org/verify` address is only the QR code and the link the person opens. The web
vault's Content-Security-Policy therefore names the bridge in `connect-src`, and only on a server where
World ID is set up (`apps/server/src/cspweb.ts`; `/api/health` says `worldid: true`). Without it the
browser stops the first request and no QR code appears (#2473). The apps carry the same policy for the
vault inside them and name the bridge when built for such a server (`CAP_WORLDID=1`; the desktop build
reads `/api/health`). `apps/server/test/csp-worldid.test.ts` reads the installed IDKit and fails when it
names another place to call or another way to call out, so an update cannot break this silently.

### Key-only mode (#1656)

`POST /api/account/key-only` turns it on from a signed-in device: it needs the AK (master password),
the RAK (the recovery code, as proof it is written down) and at least two passkeys of kind
`security_key`; then `account.wrapped_vk` is emptied and `key_only = 1` in one guarded UPDATE.
While it is on, `/api/login`, the end of a second step and `/api/session/renew` answer 403
`{ error, key_only: true }` after a right password (a wrong one is still 401), so no session comes from the
password; a passkey sign-in (PRF) is the way in. A password change replaces `auth_hash` only (the
`new_wrapped_vk` sent is dropped), the device key cannot be turned on (409), the offline copy is not made
and is deleted from the device (core `offlineSnapshot` throws `KeyOnlyRequired`), and removing a security
key that would leave fewer than two is 409 (add the new key first, then remove the old one).
`POST /api/account/key-only/off` turns it off: the device, unlocked with a key, wraps its VK under the
password's KEK again and sends it with the AK. A recovery-code reset makes a new password-wrapped VK and
sets `key_only = 0`; the owner is mailed (`key_only_on`, `key_only_off`, `key_only_reset`).
Code: `apps/server/src/routes/keyonly.ts`, migration `0055_key_only.sql`; core `enableKeyOnly`,
`disableKeyOnly`, `KeyOnlyRequired`; test `apps/server/test/keyonly.test.ts`.

## 4. Data model (D1)

| table | holds |
|---|---|
| `account` | id, email, kdf params, salt, auth_hash, wrapped_vk, recovery_wrapped_vk, public_key, wrapped_private_key, created_at |
| `session` | token_hash, account_id, created_at, last_seen_at, ip, ua, keep (1 = the long lifetime of a session kept on its device; only with bound = 1; #5169, migration `0084_quick_lock.sql`) |
| `device_pin` | id (random), account_id, verifier (SHA-256 of the value the device makes from the passcode and its own salt: says nothing about the four digits), secret (32 random bytes: the server's half of the key that seals the locked session), tries (wrong ones in a row), created_at, last_used_at (#5169, migration `0084_quick_lock.sql`) |
| `item` | vault_id, id (key: vault_id + id), account_id (last writer), revision, seq (per vault), wrapped_ik, body, updated_at, deleted_at (tombstone for sync) (v0.6) |
| `vault` | id (personal: = account id), kind `personal` \| `shared`, created_at (v0.6), key_gen (rotations of the shared key, v0.8; of the personal VK by a recovery reset, audit T-11) |
| `vault_member` | vault_id, account_id, role `owner` \| `write` \| `read`, wrapped_vault_key (shared: sealed to the member; personal: NULL = the VK), created_at (v0.6) |
| `passkey` | credential_id, account_id, public_key, sign_count, prf_salt, wrapped_vk, kind ('platform' / 'security_key', #1655), transports |
| `alias` | id, account_id, address, commitment, bound, created_at, disabled_at (v0.3) |
| `alias_sender` | alias_id, From domain, count, verified, esp, via, first/last seen (v0.4). No local parts, subjects or bodies |
| `alias_message` | alias_id, at, From domain, auth, spf, dkim, dmarc, action; last 200 per alias (v0.4) |
| `mcp_token` | id, token_hash (SHA-256), account_id, name, created_at, last_used_at (v0.2) |
| `mcp_client`, `mcp_req`, `mcp_code`, `mcp_oauth_token` | the remote MCP through OAuth 2.1, hosted edition only (#4379, migration `0078_mcp_oauth.sql`, `src/cloud/oauth-mcp.ts`): registered public clients, requests waiting for approval (10 min), one-use codes (5 min, SHA-256), and one row per connected app (account_id, client, scope `read` \| `alias`, SHA-256 of the access and refresh tokens and their ends, last_used_at) |
| `emergency_access` | id, grantor_id, grantee_id, access `view` \| `takeover`, wait_days (1–90), wrapped_vk (VK sealed to the grantee), status `idle` \| `requested` \| `approved`, requested_at (server time), created_at (v0.7, migration `0007_emergency_access.sql`), stale (1 = the grantor recovered the account since; the sealed VK is the old one, migration `0041_recovery_rekey.sql`) |
| `recovery_stage` | account_id, id, key_gen, revision, wrapped_ik (under the new VK): item keys a large vault sends ahead of `/api/recovery/reset`, applied by it in one batch (audit T-11) |
| `recovery_hold` | account_id, requested_at, ready_at, cancel_hash, grant_hash, grant_expires: the 72-hour hold of a recovery without the second step and the grant a passed second step gives (ASVS V6.4.3, migration `0050_recovery_hold.sql`) |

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

### The first sync in the sign-in's answer (#3352)

After a sign-in the app reads its vaults, its account and each vault's first
page: one request after the other. A sign-in may ask for them in its own
answer with the optional body field `include`, a list of any of `"vaults"`,
`"sync"`, `"status"`:

| route | when |
|---|---|
| `POST /api/login` | when it ends with a session (not while a second step is open, not for an enroll-only session) |
| `POST /api/login/2fa` | when the second step is done |
| `POST /api/passkey/login` | when the passkey is right |
| `POST /api/session/renew` | when the password is right (the unlock after a lock) |
| `POST /api/service-accounts/login` | when the token is right; only what its kind may read |

The answer then has `first`:

- `first.vaults`: the body of `GET /api/vaults`
- `first.status`: the body of `GET /api/account`
- `first.sync[<vault id>]`: the body of `GET /api/sync?vault=<id>&since=0&trash=1`
  (the first page: `has_more` and `cursor` say how to go on), or
  `{ "vault_id": <id>, "next": 0 }` when the vault did not fit: at most
  `POLICY.firstSyncRows` item rows over all vaults and `POLICY.firstSyncVaults`
  vaults are read. Such a vault is read the usual way, from cursor 0.

Without `include` the answer is what it was, and a server from before this
ignores the field: the app must go on with the three GETs when `first` (or a
part of it) is missing. Nothing more is readable than before: each part is
made by the function its GET uses, for the account that signed in, only if
that kind of session may call that GET (`refusedFor` in `apps/server/src/http.ts`,
what `requireSession` asks on every request) and, per vault, through the
vault's own access check. A failure and an open second step carry nothing.
Code: `apps/server/src/first.ts`; test `apps/server/test/first-include.test.ts`.

The client (`packages/core`, #3353) sends `include: ["vaults","sync","status"]`
on each of the first four routes and uses each part once, through the same
checks as a fetched answer (public keys, manifest, rollback): the vault list
when it opens the vaults, a vault's page when a sync reads it from cursor 0,
the status for `accountStatus()`. The parts are dropped after 60 seconds, at
`lock()`, and as soon as the client sends anything that is not a GET (a write
may have moved a vault past them). The unlock after a lock renews first and
opens the vault key from `first.status`: a sign-in to 3 vaults and an unlock
are 2 round trips each (prelogin, then the sign-in). Without `first` the
client reads as before. A due rotation of a shared vault key (`rotate_due`) is
no longer run inside the unlock: the apps call `rotateDue()` once the list is
shown.

The service account sign-in of the core (`loginService` in
`packages/core/src/client.ts`, #3408: the command line, the local MCP, CI)
sends `include: ["vaults"]` and opens the vault keys from `first.vaults`.
The list goes through the same checks as the one from `GET /api/vaults` (the
public key and the X-Wing key on file must be the token's). When `first.vaults`
is missing or is not a vault list, it sends `GET /api/vaults` as before. `cap read`
with a machine key is then login, sync, logout: one round trip less. Test:
`apps/server/test/machine.test.ts`.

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

**Credential Exchange (CXF 1.0, #1670).** `packages/core/src/cxf.ts` reads and
writes the FIDO Alliance Credential Exchange Format (1.0 Proposed Standard with
the 2026-03-09 errata): `basic-auth` → username / password, `passkey` →
`body.passkey` (the PKCS#8 `key` must be ES256 / P-256, checked by importing it;
`fido2Extensions.hmacCredentials.credWithUV` → the PRF secret, `largeBlob` is
inflated (raw DEFLATE) into `largeBlob` up to 2 KB), `totp` → an otpauth URI
(unknown algorithms ignored), `note` → notes, `scope.urls` → url + "Other
URLs". A second passkey in one item becomes its own item. Anything else (cards,
addresses, SSH keys…, credBlob, a non-ES256 key) is listed in `partial`; a file
of another major version is refused. Export `cxf` writes login and note items
(cards and addresses are left out) with the passkeys' private keys in clear:
it is a plaintext export (warning, confirmation, master password asked again).
An unencrypted Bitwarden JSON whose `fido2Credentials` carry `keyValue` brings
the passkey along too (the GUID `credentialId` becomes its 16 bytes, `b64.` ids
the rest); without `keyValue` it stays behind with the reason.

## 6. AI / MCP — two layers

| | local MCP (`apps/mcp-local`) | remote MCP (Worker) |
|---|---|---|
| runs on | the user's machine | the user's Worker |
| can decrypt | yes, while unlocked (auto-lock 15 min; the local MCP keeps this fixed time and no passcode, #5169 did not change it) | never |
| tools | `search`, `get_meta`, `generate_password`, `fill` (clipboard, needs approval like `reveal` — audit T-30, returns only "copied"), `reveal` (needs approval) | `create_alias`, `list_aliases`, `leak_report`, `vault_health` (counts only) |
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

The hosted edition also lets an app connect from its "Add connector" box
(claude.ai, ChatGPT; #4379, `src/cloud/oauth-mcp.ts`): OAuth 2.1 with RFC 9728
and RFC 8414 metadata, RFC 7591 dynamic registration of public clients and PKCE
S256. `POST /mcp` without a token answers 401 with
`WWW-Authenticate: Bearer resource_metadata=".../.well-known/oauth-protected-resource/mcp"`.
The app's browser lands on the vault's own approval screen, where the
signed-in person sees the app and its return host, may lower `alias` to
`read`, and enters the master password again (as for a `capmcp_` token). The
access token (1 hour) and refresh token (30 days, both replaced on each
refresh) reach the same tools with the same scope rule; nothing more. A master
password change, the recovery code and deleting the account remove every
connection; the Security screen lists them and cuts one. The open edition's
`/mcp` takes `capmcp_` tokens only.

Rules for AI tools:

- Default output is metadata only: title, username, site, last change.
- `reveal` returns a secret only after the user approves this exact item in a
  prompt the AI cannot answer for itself (OS dialog / terminal confirm).
- Every reveal is written to the audit log.
- Since #4298 `reveal` is off unless the person starts cap-mcp with `--allow-reveal`, a service
  account can never use it, and `delete_item` only moves an item to the trash, always after a
  confirmation on the local page (`apps/mcp-local/src/policy.ts`).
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
| `GET` / `POST` / `DELETE` | `/api/approvals[/:id[/answer]]` | phone approval for the local MCP (#2697, PHONE_APPROVAL.md) |
| `GET` / `POST` | `/api/push/key`, `/api/push/subscribe`, `/api/push/unsubscribe`, `/api/push/app`, `/api/push/app/subscribe`, `/api/push/app/unsubscribe` | notifications of those approvals on the phone (Web Push, #2704; the Android app through FCM, #3646) |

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

## 8b. Machine keys (#1628)

A machine key is how one computer, or one cloud job, reads one shared vault with
no person present (1Password: a service account for one machine). It reuses the
service account (v1.1) end to end — the token's secret derives the login key and
the X25519 pair; the owner's device seals the vault key to that public key — and
narrows it:

- `account.service_kind = 'machine'` (migration 0054). `POST /api/service-accounts`
  with `kind: "machine"` takes exactly one grant with role `read`.
- Its session passes `MACHINE_PATHS` only: list its vault, sync, download an
  attachment, sign out. Every other path — every write included — is 403 before
  any route runs, whatever its membership says. `POST /api/vaults/:id/members`
  refuses a machine (409) and `PATCH …/members/:account` will not give it
  `write` or `owner`.
- Sign-in records `service_last_used_at` and `service_last_ip`; the owner's list
  (`GET /api/service-accounts`, web Security → Service accounts, `cap machine ls`)
  shows `kind`, when and from where it last signed in.
- Revoking = deleting the service account: the owner's device rotates the vault
  key first, then the row, its sessions and its membership go, so its next request
  is 401.
- CLI: `cap machine add <vault> <name>` makes it (owner, password asked again),
  keeps the token in the OS credential store under `machine-token|<id>` and writes
  `~/.cap/machine.json` = `{vault, machine, name}`. With that file, `cap read`,
  `cap run`, `cap inject` sign in with the machine key; `CAP_MACHINE_TOKEN`
  (`cap machine export <id>`) does the same for every command where there is no
  credential store. `cap machine ls|rm` manage them. Default lifetime 365 days.

## 9. Threat model (summary — full version in [THREAT_MODEL.md](THREAT_MODEL.md))

STRIDE per component, and every attacker with code pointers and residual risk,
are in [THREAT_MODEL.md](THREAT_MODEL.md).

| attacker | gets | protection |
|---|---|---|
| D1 dump thief | ciphertext, salts, `wrapped_vk`, auth hashes | `wrapped_vk`: Argon2id + password strength only (the pepper does not help; device key / key-only mode remove the target); `auth_hash`: AK is 256-bit + pepper |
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

### File policy (ASVS V5.1.1, V5.2.2, V5.4.3)

1. **Types and extensions accepted: all.** An attachment is any file the user
   keeps next to a password (scans of ID cards, recovery-key PDFs, key files,
   certificates, archives). The device encrypts it before upload, so the server
   cannot tell the type and every upload is stored as `application/octet-stream`.
   Nothing is unpacked: an archive stays one opaque file, so there is no
   "unpacked size" to bound.
2. **Size and count.** Open edition: no count and no size limit beyond the
   platform's request size. The hosted edition (vault.caplogue.com): Premium and
   Family only, **25 MB per file and 200 files per account**
   (`apps/server/src/cloud/plan.ts` → `ATTACH`; 413 `file too large`, 402 over
   the count). The server also checks that the stored object has exactly the
   announced size and rate-limits uploads (120 per window per account).
3. **No content checks on the server, by design.** Matching the extension to
   the content (magic bytes), image re-writing and virus scanning all need the
   plaintext, which only the members' devices hold (zero knowledge). The server
   therefore never inspects, converts or serves a file for display: it returns
   ciphertext, the device decrypts it and **saves it as a download** (the
   original name and type, through an `<a download>` link on a `blob:` URL). A
   file is never rendered inside the vault's origin, so a hostile HTML or SVG
   attachment cannot run script in the vault; the strict CSP and Trusted Types
   apply on top. This is an accepted risk, recorded in
   `docs/THREAT_MODEL.md` (C15).
4. **Files from others (shared vaults, emergency access).** A member with write
   access can attach a file that another member downloads. Opening it is the
   same as opening an email attachment: the user's own operating system and
   antivirus check it when it is saved or opened. The web vault says so above
   the list of a shared item's files ("Files shared with you are not scanned…
   open them only if you trust who added them").

## Password audit (leaked, reused, weak)

`packages/core/src/audit.ts` (`auditPasswords`, `auditLabel`), used by `cap audit`
(and the web vault next). Leak checks use Have I Been Pwned's range API with
k-anonymity: only the first 5 hex characters of each password's SHA-1 leave the
device, with `Add-Padding: true`; suffixes are matched locally, one request per
distinct prefix. The query runs on the client and the server never relays it. A
lookup that fails is reported as "leak check: unknown", never as safe. Reuse is
an exact match across all vaults the user can open; weakness is a rough length /
character-kind rule.

**Can switch to a passkey (#1671).** The server's daily cron (18:00 UTC) fetches
2factorauth/passkeys (`passkeys-api.2fa.directory`, CC BY 4.0) through `outFetch("passkeys")`,
keeps only the sites that accept passkeys (`normalizePasskeySites`: domain, passkey
sign-in / second step, an https help link) and stores it in `passkey_sites` only when
its SHA-256 changed; a failed fetch keeps the stored list. `GET /api/passkey-sites` is
public and hands out the whole list (ETag). The web check matches items on the device
(`passkeyOffers`: an item with a password and no passkey whose registrable domain is
in the list) and shows the data's credit and licence; no item URL is sent.

## Authorization rules (ASVS V8.1.2, V8.1.3, V8.1.4)

The written form of who may read and write what, down to single fields, and of
which context (time, place, address, device) is used in a security decision.
`apps/server/test/authz-doc.unit.test.ts` fails when a route in
`apps/server/src/routes/*.ts` is missing from table A below, so a new route
cannot be added without its rule.

### Principals

| Principal | How it is proven | Where |
|---|---|---|
| Anonymous | nothing; only sign-in, sign-up, recovery and public pages | — |
| Person (session) | `Authorization: Bearer <session token>`, bound to the device key when `bound = 1` (x-cap-proof, 監査 T-59) | `http.ts` `requireSession` |
| Enroll-only session | password-only sign-in under `REQUIRE_SECOND_FACTOR`: only the `ENROLL_PATHS` (add a second step, read own account, sign out) | `http.ts` `ENROLL_PATHS` |
| Unverified person | session of an account whose address is not proven: no change (non-GET) under `NEEDS_VERIFIED` | `http.ts` `NEEDS_VERIFIED` |
| Service account (v1.1) | its own session; only `SERVICE_PATHS` (its vaults' items, attachments, manifest, sign out); ends with its owner, its lifetime or its owner turned off | `http.ts` `SERVICE_PATHS` |
| Machine key (#1628) | a service account with `service_kind = 'machine'`: one shared vault, role `read`; its session only `MACHINE_PATHS` (`GET /api/vaults`, `GET /api/sync`, `GET /api/attachments/:id`, sign out) — every write is 403; it cannot be added to another vault or given `write` (409) | `http.ts` `MACHINE_PATHS`; `routes/members.ts` |
| Vault member | row in `vault_member` with role `owner` / `write` / `read` | `routes/vaults.ts` `vaultAccess`, `routes/members.ts` `sharedVaultOwned` |
| Operator (admin API) | `ADMIN_TOKEN` (every scope) or an unexpired `ADMIN_TOKENS` entry with the scope `invites` / `accounts` / `support` / `pro`; Cloudflare Access first when `ADMIN_ACCESS_AUD` is set | `http.ts` `requireAdmin` |
| Directory (SCIM) | `SCIM_TOKEN` | `routes/scim.ts` `requireScim` |
| Remote MCP client | MCP token, scope `read` or `alias`, optional expiry | `routes/mcp-remote.ts`, `routes/mcp-tokens.ts` |

The server never sees item contents, names, URLs or vault keys in clear
(section 2): every "read" below hands out ciphertext, and the field-level rule
for item contents is enforced by the keys, not by the server. The server-side
rules decide who gets which ciphertext and who may replace it.

### A. Route table (function and data level)

"Own" means the row's `account_id` is the caller's; any other id answers 404 as
if it did not exist (no hint that it exists).

| Route | Who | Data and rule |
|---|---|---|
| `GET /api/health` | anonymous | version and switches only |
| `POST /api/prelogin` | anonymous | KDF parameters; a made-up answer for an unknown email |
| `POST /api/register` | anonymous (invite / SCIM-listed / open sign-up) | creates own account and personal vault |
| `POST /api/login` | anonymous | password proof; rate-limited per email+IP, IP, email |
| `POST /api/login/2fa` | anonymous with the first step passed | second step of that sign-in only; `kind: "device"` = the signature of a phone registered to that account over this sign-in's one-time challenge (#5584); `enroll_device` registers the phone only together with a real second step (key, code, World ID) |
| `GET /api/login/2fa/:id` | anyone holding the challenge id | shows coarse place, browser, OS of the pending sign-in |
| `POST /api/login/2fa/:id/approve` | holder of a registered security key of that account | approves that one challenge |
| `POST /api/login/2fa/world-id` | anyone holding the challenge id of an account with World ID on | a signed World ID request for that challenge (signal = challenge id); no secret in it |
| `GET /api/world-id` | session | own World ID state |
| `POST /api/world-id/options` | session + password (AK), a security key registered | a signed World ID request for turning it on (signal = own account id) |
| `POST /api/world-id` | session with that request | keeps the nullifier of a verified proof (own account only) |
| `POST /api/world-id/remove` | session + password (AK) | turns own World ID off |
| `POST /api/passkey/login/options` | anonymous | challenge |
| `POST /api/passkey/login` | anonymous with a registered passkey | own session |
| `POST /api/recovery/start` | anonymous with the recovery code | own account only |
| `POST /api/recovery/stage` | same | own account only |
| `POST /api/recovery/reset` | same | replaces own password wrap; ends other sessions |
| `GET /api/sso/start` | anonymous | redirect to the configured IdP |
| `GET /api/sso/callback` | IdP response | ticket for the matching account |
| `POST /api/sso/ticket` | ticket holder | own session |
| `POST /api/service-accounts/login` | service-account token | that service account's session |
| `POST /api/logout` | person, service account | own session |
| `POST /api/session/renew` | person + password | own session |
| `POST /api/session/keep` | person, session bound to a device key | own session: the long lifetime on or off (#5169) |
| `POST /api/device-pin` | person, session bound to a device key | own row: the server's half of this device's passcode lock (#5169) |
| `POST /api/device-pin/open` | person, session bound to a device key + the passcode's verifier | own row; 5 wrong tries in a row delete it (#5169) |
| `DELETE /api/device-pin/:id` | person | own row (#5169) |
| `GET /api/account` | person | own row: see table B |
| `POST /api/account/password` | person + current password | own password wrap |
| `POST /api/account/key-only` | person + password + recovery code (two security keys) | own key-only mode on: password wrap removed (#1656) |
| `POST /api/account/key-only/off` | person + password | own key-only mode off: password wrap stored again (#1656) |
| `GET /api/account/key-pin` | person | own "security key PIN" setting and the devices that open without it (#3506) |
| `POST /api/account/key-pin/options` | person + password | two challenges for own security keys: with the PIN, and the try without it (#3506) |
| `POST /api/account/key-pin` | person + password (+ a touch of an own security key with the PIN and one without, to turn the PIN off) | own setting; back to required drops every device's wrap (#3506) |
| `DELETE /api/account/key-pin/devices/:id` | person + password | one own device's wrap (#3506) |
| `GET /api/account/audit-log` | person | whether own audit log is on (#5728) |
| `POST /api/account/audit-log` | person + password | own audit log off or back on; off keeps only `AUDIT_ALWAYS` kinds for the account (#5728) |
| `POST /api/account/delete` | person + password | own account; refused while the caller is the only owner of a shared vault with other people |
| `PUT /api/account/keys` | person | own key pair, set once |
| `PUT /api/account/keys/v2` | person | own X-Wing key pair (PQ_SHARING.md §2.1), set once, only after the v1 pair (#1759) |
| `GET /api/vaults` | person, service account | own memberships only |
| `POST /api/vaults` | person (verified) | new shared vault; caller becomes its only owner |
| `GET /api/vaults/:id/members` | any member of that vault | see table B |
| `POST /api/vaults/:id/members` | owner of that shared vault | adds a member; service accounts only by their own owner and never as owner |
| `PATCH /api/vaults/:id/members/:account` | owner | role change; the last owner cannot step down; a service account cannot become owner |
| `DELETE /api/vaults/:id/members/:account` | owner (not themself) | removal only together with a full key rotation |
| `POST /api/vaults/:id/rotate` | owner | key rotation with nobody removed (post-quantum re-seal, PQ_SHARING.md §3.5 phase 2, #1762); must cover every member and every live item at the current `key_gen`, or 409 |
| `GET /api/contacts/:id` | person | email of the account only when the given public key matches (v1 contact code), or with `?key_hash=` its X-Wing key only when it hashes to that value (v2 contact code, #1759) |
| `GET /api/sync` | member (read, write, owner), service account with a grant | that vault's ciphertext rows and signed manifest |
| `PUT /api/items/:id` | member with `write` or `owner` | that vault's item; `If-Match` revision and `key_gen` must match |
| `POST /api/items/batch` | `write` / `owner` | up to 100 new items of that vault in one transaction (an import, #2321); `key_gen` must match |
| `GET /api/items/:id/history` | any member | that item's earlier ciphertexts |
| `POST /api/items/:id/trash` | `write` / `owner` | that vault's item |
| `POST /api/items/:id/restore` | `write` / `owner` | that vault's item |
| `DELETE /api/items/:id` | `write` / `owner` | that vault's item |
| `PUT /api/manifest` | `write` / `owner` | that vault's signed manifest |
| `PUT /api/attachments/:id` | `write` / `owner` of `?vault=` | new attachment id only (no overwrite) |
| `GET /api/attachments/:id` | any member of `?vault=` | that attachment's ciphertext |
| `DELETE /api/attachments/:id` | `write` / `owner` | that vault's attachment |
| `GET /api/aliases/settings` | person | own forwarding settings |
| `PUT /api/aliases/settings` | person (verified) | own destination; never an alias domain of this server |
| `POST /api/aliases/settings/resend` | person | own destination check mail |
| `GET /api/aliases` | person | own aliases |
| `POST /api/aliases` | person (verified) | new own alias, within the plan's limit |
| `POST /api/aliases/own` | person (verified) | own alias on the user's own domain |
| `PUT /api/aliases/:id/commitment` | person | own alias, once (unbound to bound) |
| `POST /api/aliases/:id/disable` | person | own alias |
| `POST /api/aliases/:id/enable` | person | own alias |
| `GET /api/emergency` | person | rows where the caller is grantor or grantee |
| `POST /api/emergency` | person (verified) | new row with the caller as grantor; grantee must be a person |
| `POST /api/emergency/:id/request` | grantee of that row | starts the wait |
| `POST /api/emergency/:id/reject` | grantor of that row | ends a request |
| `POST /api/emergency/:id/approve` | grantor of that row | opens access now |
| `POST /api/emergency/:id/upgrade` | grantee of that row | offers the account's own X-Wing key and the upgrade tag (PQ_SHARING.md §3.4, #1762); refused unless it is the account's `public_key_v2` and the seal is still v1 |
| `PUT /api/emergency/:id/seal` | grantor of that row | replaces the v1 seal with a v2 seal, only to the key the grantee offered, after the grantor's device checked the tag (#1762) |
| `DELETE /api/emergency/:id` | grantor or grantee of that row | removes the row |
| `GET /api/passkeys` | person | own passkeys |
| `POST /api/passkeys/register/options` | person + password | own new passkey |
| `POST /api/passkeys/register/verify` | person + password | own new passkey |
| `DELETE /api/passkeys/:id` | person + password | own passkey |
| `GET /api/security-keys` | person (also enroll-only) | own keys |
| `POST /api/security-keys/options` | person + password | own new key |
| `POST /api/security-keys` | person + password | own new key |
| `POST /api/security-keys/:id/remove` | person + password | own key |
| `GET /api/login-devices` | person | own registered phones (id, name, dates; never the public key) |
| `POST /api/login-devices/:id/remove` | person | own registered phone (removing only takes a shortcut away: that phone is asked for the second step again) |
| `GET /api/mcp-tokens` | person | own tokens (hash never returned) |
| `POST /api/mcp-tokens` | person + password | new own token, scope `read` or `alias` |
| `DELETE /api/mcp-tokens/:id` | person | own token |
| `POST /api/approvals` | person | ask the account's phone to approve a local MCP unlock or fill (#2697, PHONE_APPROVAL.md; the optional v2 half `pq_pub` + `sig2` and the answer's `ct` of cap-approval-v2, #3638); 5 pending at most, 5 min |
| `GET /api/approvals` | person | the account's pending requests (signed by the asking computer; no secret) |
| `GET /api/approvals/:id` | person, the asking session only | state of its own request; the answer is handed out once |
| `DELETE /api/approvals/:id` | person, the asking session only | take its own request back |
| `POST /api/approvals/:id/answer` | person | approve (sealed vault key / vault-key HMAC: only a device holding the vault key makes one that works) or deny |
| `GET /api/push/key` | person | the server's public VAPID key for Web Push, or null when notifications are off (#2704, PHONE_APPROVAL.md) |
| `POST /api/push/subscribe` | person | save this browser's push subscription (https endpoint on a known push service; 10 per account) |
| `POST /api/push/unsubscribe` | person | remove this account's subscription with that endpoint |
| `GET /api/push/app` | person | whether the server sends notifications to the Android app (FCM_SA set, #3646) |
| `POST /api/push/app/subscribe` | person | save this app install's FCM token and its own P-256 key and auth secret (10 per account) |
| `POST /api/push/app/unsubscribe` | person | remove this account's app install with that token |
| `POST /mcp` | MCP token, or (hosted edition, #4379) an OAuth access token | tools of the token's scope on its account |
| `GET /api/service-accounts` | person | service accounts the caller made |
| `GET /api/account/pq` | session | the post-quantum steps (keys · rotated · v1_off) of shared vaults the caller owns (ids only), and how many of their service accounts predate #1818; counts only, rotates nothing (#3640) |
| `POST /api/service-accounts` | person + password (not a service account) | grants only to vaults the caller owns; `kind: "machine"` = exactly one grant, role `read` (else 400) |
| `PATCH /api/service-accounts/:id` | its owner | name, lifetime |
| `DELETE /api/service-accounts/:id` | its owner | it and its memberships |
| `GET /api/sessions` | person | own sessions |
| `POST /api/sessions/revoke` | person + master password (AK) | own other sessions, or one by `id` (ASVS V7.5.2) |
| `DELETE /api/sessions` | person | none: 400 (replaced by `POST /api/sessions/revoke`) |
| `DELETE /api/sessions/:id` | person | none: 400 (replaced by `POST /api/sessions/revoke`) |
| `GET /api/support` | person | own tickets |
| `POST /api/support` | person | new own ticket |
| `GET /api/support/:id` | person | own ticket |
| `POST /api/support/:id` | person | reply on own ticket |
| `POST /api/support/:id/close` | person | own ticket |
| `POST /api/admin/invites` | operator `invites` | new invite |
| `GET /api/admin/invites` | operator `invites` | invites (code hash only) |
| `DELETE /api/admin/invites/:id` | operator `invites` | that invite |
| `POST /api/admin/aliases/routes` | operator `accounts` | alias routing table |
| `POST /api/admin/aliases/stock` | operator `accounts` | alias stock |
| `DELETE /api/admin/accounts/:id` | operator `accounts` | that account |
| `GET /api/admin/pq` | operator `accounts` | totals only: shared vaults by post-quantum step, pre-#1818 service accounts, people without an X-Wing key; no vault id, account, name or content (#3640) |
| `DELETE /api/admin/accounts/:id/sessions` | operator `accounts` | that account's sessions |
| `DELETE /api/admin/sessions` | operator `accounts` | every session |
| `GET /api/admin/support` | operator `support` | tickets (subject, status) |
| `GET /api/admin/support/:id` | operator `support` | that ticket |
| `POST /api/admin/support/:id` | operator `support` | reply on that ticket |
| `GET /api/scim/v2/ServiceProviderConfig` | directory | static |
| `GET /api/scim/v2/ResourceTypes` | directory | static |
| `GET /api/scim/v2/Schemas` | directory | static |
| `GET /api/scim/v2/Users` | directory | see table B |
| `POST /api/scim/v2/Users` | directory | see table B |
| `GET /api/scim/v2/Users/:id` | directory | see table B |
| `PUT /api/scim/v2/Users/:id` | directory | see table B |
| `PATCH /api/scim/v2/Users/:id` | directory | see table B |
| `DELETE /api/scim/v2/Users/:id` | directory | see table B |

Pages and files from `routes/web.ts` (`/.well-known/*`, `/legal`, the web
vault) are public and read-only. Other modules follow the same rules:
`second.ts` (own second step, person + password), `emailcheck.ts` /
`destcheck.ts` (link holder, one-time), `self.ts` (own plan),
`auditchain.ts` (operator `accounts`), and the cloud edition
(`src/cloud/routes/*`: billing, family, domains, store, crypto = own rows of
the session; `/api/admin/*` = operator `pro`; store and payment webhooks =
the provider's signature).

### B. Field-level rules (read and write)

| Data | Field | Read | Write | Depends on state |
|---|---|---|---|---|
| account (`GET /api/account`) | email, KDF, wrapped VK, public key, wrapped private key, verified | self only | email: SCIM or recovery only; KDF and wrapped VK: self + current password; public key and wrapped private key: self, **once** (`vaults.ts` `PUT /api/account/keys`, `WHERE public_key IS NULL`) | `email_verify_by` shown only while unproven |
| account | auth hash, pepper version, recovery hash | never returned | self through password change / recovery | — |
| vault member list (`GET /api/vaults/:id/members`) | account id, role, joined at, public key | every member of that vault | owner (role, add, remove) | — |
| vault member list | email | every member, people only (service accounts show `''`) | — | `service_owner` set: hidden |
| vault member list | service name | every member | the service account's owner | — |
| vault member | role | the member and the vault's members | owner; never the last owner down; a service account never `owner` | last-owner rule |
| vault member | wrapped vault key | that member only (`GET /api/vaults`) | owner when adding; every row replaced on removal (rotation) | `key_gen` must match |
| contact (`GET /api/contacts/:id`) | email (+ public keys with `key_hash=`) | any person, only with the matching public key or key hash | — | service accounts never |
| item | id, revision, seq, updated, trashed, deleted | members | write / owner | revision (`If-Match`) and `key_gen` must match |
| item | body, wrapped item key (ciphertext) | members (keys decide who can open) | write / owner | — |
| item history | earlier ciphertexts | members | — (kept on write) | — |
| manifest | seq, key_gen, hash, MAC | members | write / owner | seq never behind the rows |
| attachment | ciphertext, size | members | write / owner, new id only | plan's count and size limits |
| alias | address, destination, commitment, disabled | owner of the alias | owner; commitment once (`bound = 0` to `1`) | destination must be proven |
| emergency access | grantee email, status, wait | grantor and grantee | grantor (create, approve, reject); grantee (request); both (delete) | sealed VK handed to the grantee only when `granted`, or `requested` and the wait has passed |
| MCP token | name, created, last used, expiry, scope | owner | owner (create with password, delete) | expired: refused |
| service account | name, expiry, grants | its owner | its owner; grants only to vaults the owner owns, role `read` / `write` | owner disabled or deleted: refused |
| session | created, last seen, IP, user agent | self | self (end) and operator `accounts` (end) | idle 12 h, absolute 7 d (kept on its device, #5169: idle 90 d, absolute 365 d), 20 at most |
| support ticket | subject, messages, status | the person who opened it; operator `support` | the same two | closed: no reply from the person |
| SCIM user | userName (email), externalId, displayName, active | directory | directory; other attributes are accepted and ignored | `active = false` turns the account off and ends its sessions |
| audit row | kind, time, account, IP | operator `accounts` (verify) | server only | IP removed after 90 days, row after 13 months |

### C. Context (environment) attributes

ASVS V8.1.3 / V8.1.4: what is used, the threshold, and the action.

| Attribute | Used for | Threshold | Action |
|---|---|---|---|
| Country (cf-ipcountry; `onion` through the relay) and User-Agent | sensitive calls: `POST` / `PATCH` / `DELETE /api/vaults/:id/members…`, `POST /api/emergency`, `POST /api/emergency/:id/approve`, `PUT /api/emergency/:id/seal`, `POST /api/vaults/:id/rotate`, `PUT /api/aliases/settings`, `PATCH /api/service-accounts/:id` (`http.ts` `stepUp`, ASVS V8.2.4) | a country other than the session's (both known), or another User-Agent | step-up: 403 `reauth required` until the master password's auth key comes in `x-cap-reauth`; a wrong one 403 and counted (`reauth:<account>`, `loginMaxPerEmailIp` per window); a right one moves the session to the new country and User-Agent |
| Time (server clock) | session lifetime | idle 12 h (`sessionIdleMs`), absolute 7 d (`sessionAbsoluteMs`); a bound session with `keep = 1` (#5169): idle 90 d (`keepIdleMs`), absolute 365 d (`keepAbsoluteMs`) | deny (401), session deleted |
| Time | service account lifetime, MCP token expiry, admin token expiry | `service_expires_at`, `expires_at`, `ADMIN_TOKENS` expiry | deny (401) |
| Time | emergency access wait | `wait_days` from the request | allow after the wait unless the grantor rejected |
| Time | proof freshness of a bound session | x-cap-proof time window | deny (401 with `server_time`); the client corrects its clock and signs again |
| Device key | bound session (監査 T-59) | the request signed by the device that signed in | deny (401) without a good proof |
| Device (IP + user agent) | new-device notice (audit T-06) | no session and no sign-in in 90 days from the same IP + UA | allow, and mail the owner |
| IP address | sign-in and admin failure limits | `POLICY.loginMaxPerEmailIp`, `loginMaxPerIp`, `loginMaxPerEmail` steps, `adminMaxPerIp`, `scimMaxPerIp` | deny (429 with `Retry-After`) |
| IP address | missing client address | no `cf-connecting-ip` and not the onion relay | deny (400) |
| Onion relay | all Tor users share one address | per-address limits ×10, per-email limits unchanged | as above |
| Place (city, country from Cloudflare) | shown on the 2FA approve page only | — | shown to the person; not used to decide |
| Account state | unverified address, enroll-only, disabled by SCIM, service account | flags on the account and session | deny (403) outside the allowed paths |

**Not used to decide, and why.** Time of day and IP reputation do not change
the allow / deny answer, and a changed country or browser only asks for the
password again on the sensitive calls above (it never blocks). The vault is end-to-end
encrypted: a sign-in needs the master password (or a passkey) and the second
step, and the server cannot open anything on its own, so a context rule would
add friction without protecting the contents. People travel and use Tor (the
onion relay), and a country block would lock them out of their own passwords.
What context does instead: a new device mails the owner (detect), failure
counts slow guessing (limit), and a bound session cannot be replayed from
another device (bind). Re-entering the password before changing a sign-in
method (passkeys, security keys, MCP tokens, service accounts, password,
account delete) is required on every call, independent of context; the
calls in the step-up row ask for it only when the country or browser changed
(ASVS V8.2.4, #1483). The web vault asks in a dialog and sends the call again
(`packages/core` `CapClient.reauthPrompt`, `apps/web/src/ui/reauth.ts`).
