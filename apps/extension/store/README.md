# Store submission kit (Chrome Web Store, Firefox Add-ons)

Everything a store form asks for, in one place. Build first:

```sh
npm run build -w @cap/extension        # dist/cap-security-{chrome,firefox}-<version>.zip
node apps/extension/scripts/store-shots.mjs   # store/screenshots/*.png (1280×800)
node apps/extension/scripts/icons.mjs         # only when the mark changes
```

Upload `dist/cap-security-chrome-<version>.zip` to the Chrome Web Store and
`dist/cap-security-firefox-<version>.zip` to addons.mozilla.org (AMO). The build
is deterministic: the same source gives the same zip, so a reviewer (or
anyone) can rebuild it from this repository and compare the SHA-256 that
`scripts/build.mjs` prints. For AMO, the source code upload is this
repository at the tag of the version: `scripts/build.mjs` bundles and
minifies with esbuild, so AMO needs the source and the build steps above.

- Firefox add-on id: `{120743af-1421-42f0-8b26-e0dce75caac5}`
  (`src/manifest.ts` → `GECKO_ID`). Never change it after the first upload:
  every later version must carry the same id.
- Icons: `src/icons/icon-{16,32,48,128}.png`, rendered from the CAPLOGUE panda
  (`store/icon-source-panda.webp`; whole head for 48/128, tighter on the face for 16/32). Chrome also wants a 440×280 promo tile (optional).

## Listing

**Name**: CAP SECURITY

**Summary** (≤ 132 characters, same as the manifest):
Fill and save logins and passkeys from your CAP SECURITY vault. End-to-end encrypted; open source.

**Description**:

> CAP SECURITY is an open-source, zero-knowledge password manager. This
> extension connects to your own vault — the hosted one at
> https://vault.caplogue.com or one you run on your own Cloudflare account —
> and fills logins on the site they belong to.
>
> - Fills only where the tab's registrable domain is the item's (the full
>   Public Suffix List decides), never on look-alike domains, never into a
>   cross-site iframe, never over plain http. Nothing is filled on page load:
>   only when you click Fill or press Alt+Shift+L.
> - Saves new logins, creates a per-site email alias, shows two-step codes.
> - Optional: stores website passkeys in your vault (asks every time).
> - The master password is never stored. Decrypted items live only in
>   memory; the vault locks after 15 minutes, when the computer is idle or
>   locked, and whenever the browser stops the background.
> - Copied passwords are cleared from the clipboard after 30 seconds.
> - Source code and threat model: https://github.com/caplogue/cap-security

**Category**: Productivity (Chrome) / Privacy & Security (Firefox)
**Language**: English (the extension's UI is English)
**Homepage**: https://caplogue.com/ · **Support**: https://github.com/caplogue/cap-security/issues
**Privacy policy URL**: https://caplogue.com/privacy/ (text below; keep the two in step)

## Single purpose (Chrome)

Fill and save the user's own logins and passkeys from the user's own
end-to-end-encrypted CAP SECURITY vault.

## Permission justifications

| Permission | Why |
|---|---|
| `activeTab` | Read the current tab's URL and fill its login form, only after the user clicks the toolbar button or presses the shortcut. No access to other tabs. |
| `scripting` | Inject the fill script into the active tab (after the click) and, if the user turns site passkeys on, register the passkey bridge scripts. |
| `storage` | Remember the vault URL and the email address. Nothing decrypted is ever stored. |
| `idle` | Lock the vault when the computer is idle or locked. |
| `alarms` | The 15-minute auto-lock and clearing the clipboard 30 s after a copy. |
| `clipboardWrite` | "Copy password / code" buttons. |
| `offscreen` (Chrome only) | Clearing the clipboard from a service worker needs an offscreen document. |
| optional host: the vault URL | Asked once, for the one origin the user typed in the options, to talk to the vault's API. |
| optional host: `https://*/*`, `http://localhost/*` | Asked only if the user turns on "site passkeys" in the options: the extension then answers websites' passkey requests (a window asks before anything is created or used). |

No remote code: every script is in the package; the CSP allows
`'self'` and `'wasm-unsafe-eval'` (Argon2id in WebAssembly) only.

## Data disclosures

Chrome "Privacy practices":

- Collected: **Authentication information** (logins and passkeys the user
  saves). It is encrypted on the device with keys derived from the master
  password and sent only to the vault server the user configured. The
  developer cannot read it.
- Not collected: personally identifiable information beyond the email address
  the user types to sign in to their own vault, health, financial, personal
  communications, location, web history, user activity, website content.
- Certify: not sold to third parties; not used or transferred for purposes
  unrelated to the single purpose; not used for creditworthiness or lending.

Firefox: `data_collection_permissions.required = ["authenticationInfo"]` in
the manifest (same reason).

## Privacy policy (published at https://caplogue.com/privacy/)

> **CAP SECURITY browser extension — privacy policy**
>
> The extension stores its settings in the browser: the address of your
> vault, your email address, and whether site passkeys are turned on. Your
> master password is never stored.
>
> Logins, passkeys and notes are encrypted on your device before they leave
> it, with keys only you can derive, and are sent only to the vault server you
> chose. When that is the hosted service (vault.caplogue.com), we store the
> encrypted data and cannot read it. We do not use analytics, ads or
> third-party trackers in the extension, and we do not sell or share data.
>
> The extension reads the address and login form of a page only when you ask
> it to fill or save, and only on that page. If you turn on site passkeys, it
> answers passkey requests of the websites you visit, asking you each time.
>
> You can delete any item at any time. You can delete your account and all
> its data yourself in the vault (Security → Delete account): the items,
> attached files, email aliases, passkeys and sessions are removed from the
> server at once, and shared vaults that other people use stay with them.
> Questions: see https://github.com/caplogue/cap-security/security
> or the contact on https://caplogue.com/.

## Screenshots

`store/screenshots/1-popup.png` (the popup on a site with two logins) and
`2-options.png`, 1280×800. The popup picture is the real `popup.html` with
demo data answered to its channel (`scripts/store-shots.mjs`): the background
refuses a popup opened as a page.
