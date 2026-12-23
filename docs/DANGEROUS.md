# Risky components and dangerous functionality

OWASP ASVS 5.0 V15.1.4 (risky third-party components), V15.1.5 (dangerous functionality) and
V15.2.5 (extra protection around both). The same list, in a form a machine checks, is
`docs/danger-inventory.json`; `npm run lint:danger` (part of `npm run typecheck`) fails when

- shipped source uses a dangerous API — a child process, a JavaScript bridge, a script in a page's
  MAIN world or evaluated in a web view, `eval` / `new Function`, a local listener, raw HTML — in a
  file this list does not name, or
- a guard below is no longer in the code (the check looks for each guard's code), or
- a listed file or package is gone.

So a new dangerous use cannot land without its row and its guard. Threat model: `THREAT_MODEL.md` (A12).

## Risky components

A component is "risky" here when it parses attacker-reachable input or runs with the full rights of
its process. Every one is pinned to an exact version in its `package.json` / `build.gradle` and in
`package-lock.json`.

| id | component | why risky | guard (extra protection) | code |
|---|---|---|---|---|
| R1 | `hono` (server router) | parses every HTTP request | runs in a Cloudflare Workers V8 isolate (no file system, no process); the Worker reaches only allowlisted hosts; the server holds ciphertext only (zero-knowledge) | `apps/server/src/outbound.ts` (`OUTBOUND.hosts`), `docs/OUTBOUND.md` |
| R2 | `@modelcontextprotocol/sdk` (local MCP) | parses requests an AI assistant writes | stdio transport only (no network port for MCP); metadata by default; secrets leave only after the person types the master password on a one-time 127.0.0.1 page | `apps/mcp-local/src/index.ts` (`StdioServerTransport`), `apps/mcp-local/src/confirm.ts` |
| R3 | `electron` (desktop) | a browser plus Node.js | renderer `sandbox: true`, `contextIsolation: true`, `nodeIntegration: false`; no `<webview>`; the window never leaves the vault origin; only clipboard write is granted, only to that origin | `apps/desktop/src/main.mjs` |
| R4 | `hash-wasm` (Argon2id) | WebAssembly that sees the master password | WASM has no I/O of its own; parameters checked (`isKdfAcceptable`); output is only a key-wrapping input | `packages/core/src/crypto.ts`, `packages/core/src/params.ts` |
| R5 | Google Play Billing | Google's code in the app process | reached only from the vault origin's top frame; the server re-reads each purchase from Google and checks the account token | `apps/android/.../StoreBridge.java`, `apps/server/src/cloud/store.ts` |
| R6 | `@noble/post-quantum` (X-Wing = ML-KEM-768 + X25519) | pure JavaScript that sees the X-Wing private seed; self-audited only, and JS gives no hard constant-time guarantee | exact version; every test run checks it against the X-Wing draft's vectors and against `@hpke/hybridkem-x-wing`; its output only feeds HKDF → AES-256-GCM under `cap/v2/*` AAD (`docs/PQ_SHARING.md` §2) | `packages/core/src/xwing.ts`, `packages/core/src/keys.ts` |

## Dangerous functionality

| id | function | guard (extra protection) | code |
|---|---|---|---|
| D1 | `cap run` / `cap env`: starts a program with secrets in its environment | never through a shell (`spawn` without `shell`, audit T-33); a `.cmd`/`.bat` with cmd.exe metacharacters is refused; secrets never on the command line | `apps/cli/src/envcmd.ts` (`windowsLaunch`, `CMD_SPECIAL`), `apps/cli/src/secretarg.ts` |
| D2 | SSH agent: signs with vault keys for local processes | socket `0600` / random pipe name; every signature confirmed (`[y/N/a]`, audit T-34) | `apps/cli/src/sshagent.ts` |
| D3 | MCP `fill` / `reveal`: secrets toward an AI assistant or the clipboard | master password on a loopback page with a 256-bit one-time path and a pinned Host header; clipboard tool started without a shell, value on stdin, cleared after 30 s | `apps/mcp-local/src/confirm.ts`, `apps/mcp-local/src/clipboard.ts`, `apps/mcp-local/src/server.ts` |
| D4 | Android JavaScript bridges (`CAPStore`, `CAPKeys`, `CAPFill`, `CAPClip`, `CAPYubiKey`, `CAPPasskey`, `CAPSave`) | `WebMessageListener` for the vault origin only, never `addJavascriptInterface` (audit T-37); each message checked for top frame + origin; no file/content access. `CAPClip` (#1512): takes only the text to copy; the app marks the clip sensitive and clears it after a fixed 30 s set in the app (the page cannot change the time), leaving it only when it can see that something else was copied after it. `CAPYubiKey` (#1659): the app builds the clientDataJSON itself for the vault's origin (the page gives only a base64url challenge), the rp must be the vault's host, the PIN is typed on the app's own screen and never reaches the page, the PRF output goes to the page only (never in the credential sent to the server); the fake key of the e2e only in the debug build started by the test. `CAPPasskey` (#1660, the phone's passkey provider): the origin and rpId come from the caller check (`Caller.java`: a browser on Credential Manager's privileged list by signing key, or an app linked by the site's Digital Asset Links `get_login_creds`), never from the page; the app signs only with a passkey of that rpId that the site listed; the private key passes through as a local value and the screen closes on leaving. `CAPSave` (#2187, save after signing in): started only by a tap on Save in Android's own save prompt; the sent user name and password come in the Intent only (never on disk or in the log), go to the vault page after the fingerprint, and are saved only on a tap of Save / Update there; plain http pages (other than the phone) and the app's own screens are never offered | `apps/android/.../MainActivity.java`, `StoreBridge.java`, `DeviceKeyBridge.java`, `AutofillPickActivity.java`, `ClipBridge.java`, `YubiKeyBridge.java`, `PasskeyActivity.java`, `AutofillSaveActivity.java`; page side `apps/web/src/cloud/appstore.ts`, `apps/web/src/ui/appfill.ts`, `apps/web/src/appkey.ts`, `apps/web/src/ui/apppasskey.ts`, `apps/web/src/ui/appsave.ts` |
| D5 | iOS script handlers (`capStore`, `capKeys`, `capAutoFill`, `capClip`, `capYubiKey`) | each message checked for `isMainFrame` + vault origin. `capClip` (#1512): takes only the text to copy, kept on this device (not Universal Clipboard) and expired by iOS after a fixed 30 s set in the app. `capYubiKey` (#1663): one request at a time, refused unless it is for the vault's own rpId; the key's PIN is typed on the app's own alert and never reaches the page | `apps/ios/App/Sources/StoreBridge.swift`, `ClipBridge.swift`, `YubiKeyBridge.swift`, `apps/ios/Shared/DeviceKeyBridge.swift`, `apps/ios/AutoFill/CredentialProviderViewController.swift` |
| D6 | Extension script in a page's MAIN world (site passkeys) | off by default; only on hosts the person adds one by one (https, no wildcard, no IP) and the browser grants; top frame only; the MAIN-world script holds no secret and decides nothing — approval is in the extension's own window | `apps/extension/src/passkey-setup.ts`, `apps/extension/src/passkey-page.ts`, `apps/extension/src/ext.ts` |
| D7 | Desktop: scripts run in the window, links opened outside | the only scripts are fixed strings (the `desktop` class, and the `/passkey` route for D9); only `https:` / `mailto:` open outside; navigation off the vault origin is stopped | `apps/desktop/src/main.mjs` |
| D8 | iOS: script evaluated in the vault page | a fixed string (layout measure), no page data in | `apps/ios/App/Sources/VaultViewController.swift` |
| D9 | Desktop on Windows 11: passkey provider (#1672) | Windows starts `cap-passkey-plugin.exe` (COM server; package identity from a sparse package); each request is checked against the operation-signing key Windows returned at registration; the exe passes one JSON line over `\\.\pipe\cap-security-passkey-<user>` only to the registered CAP SECURITY exe (`GetNamedPipeServerProcessId`) and holds no key; the app keeps one request at a time (a new request ends the older one with NotAllowedError, #2468) and answers only after the person saves or picks the passkey in the vault window (the page answers through `window.CAPPasskey`, accepted only from the vault page); the rpId must be a plain domain name. Left: another process of the same Windows user can open the pipe too; it still needs the person's choice in the CAP SECURITY window, which shows the site and the asking program | `apps/desktop/native/passkey-plugin/plugin.cpp`, `apps/desktop/src/ospasskey.mjs`, `apps/desktop/src/main.mjs`, `apps/desktop/src/preload.cjs`, `apps/web/src/ui/apppasskey.ts` |

`eval`, `new Function`, `dangerouslySetInnerHTML`, `outerHTML =` and `document.write` are not used
in shipped source; the check fails if one appears.
