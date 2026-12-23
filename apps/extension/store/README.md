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
Fills and saves your logins and passkeys from your own CAP SECURITY vault, on the site each login belongs to.

**Description** (plain paragraphs, no feature list; Chrome refused 0.8.0 on 2026-12-08 for
"spam and placement" — keep it free of repeated claims and extra links: the vault and the source only):

> CAP SECURITY is a password manager. This extension connects to your CAP
> SECURITY vault — the hosted vault at https://vault.caplogue.com or a copy you
> run yourself — and fills your saved logins on the website each one belongs to.
>
> You unlock the vault in the extension's window with your email address and
> master password. Nothing is filled when a page loads: a login is filled only
> after you click Fill, press Alt+Shift+L or pick it from the CAP SECURITY icon
> in a login field, and only when the page's domain matches the saved login. The extension can also save a new login after you
> sign in somewhere, show a two-step code, make an email alias for a site and,
> if you turn it on, keep website passkeys in your vault. With the AI guard on, it
> checks text you paste into ChatGPT, Gemini, Claude or Copilot for phone numbers,
> email addresses and keys on your device, and asks before pasting.
>
> Your items are encrypted on your device before they are sent to the vault,
> and the master password is never stored. Unlocked items stay in memory only,
> and the vault locks after 15 minutes or when the computer is idle. A copied
> password is cleared from the clipboard after 30 seconds.
>
> The source code and the security notes are at
> https://github.com/caplogue/cap-security.

**Category**: Productivity (Chrome) / Privacy & Security (Firefox)
**Language**: English (the extension's UI is English)
**Homepage**: https://caplogue.com/ · **Support**: https://github.com/caplogue/cap-security/issues
**Privacy policy URL**: https://caplogue.com/privacy/ (text below; keep the two in step)

## Single purpose (Chrome)

Keep the user's own credentials and secrets safe: fill and save the user's own logins and
passkeys from the user's own end-to-end-encrypted CAP SECURITY vault, and (opt-in, AI guard)
stop the user's personal data and keys from being pasted into AI chats by mistake.

## Permission justifications

| Permission | Why |
|---|---|
| `activeTab` | Read the current tab's URL and fill its login form, only after the user clicks the toolbar button or presses the shortcut. No access to other tabs. |
| `scripting` | Inject the fill script into the active tab (after the click) and, if the user turns site passkeys on, register the passkey bridge scripts. |
| `storage` | Remember the vault URL, the email address, the settings and the sites where the user chose "never" for saving. Nothing decrypted is ever stored. |
| `idle` | Lock the vault when the computer is idle or locked. |
| `alarms` | The 15-minute auto-lock and clearing the clipboard 30 s after a copy. |
| `clipboardWrite` | "Copy password / code" buttons. |
| `offscreen` (Chrome only) | Clearing the clipboard from a service worker needs an offscreen document. |
| optional host: the vault URL | Asked once, for the one origin the user typed in the options, to talk to the vault's API. |
| optional host: `https://*/*`, `http://localhost/*` | Asked only if the user turns on "site passkeys" (one site at a time) or "icon in login fields" in the options. Passkeys: the extension answers that site's passkey requests (a window asks before anything is created or used). Icon: a script finds the login fields of the pages the user opens and puts a small icon in them; the list of matching logins appears only after a click on it, and a login is filled only when the user picks one. Nothing is filled on page load, and frames of another site get no icon. Save after signing in (same access): when the user sends a sign-in form on such a page, the username and password are kept in the extension's memory for that tab for 5 minutes and the toolbar button shows "+"; they are saved to the vault only if the user clicks Save in the popup. |

| optional host: `https://chatgpt.com/*`, `https://gemini.google.com/*`, `https://claude.ai/*`, `https://copilot.microsoft.com/*` | Asked only if the user turns on the AI guard in the options (0.11.0). The watcher reads text the user pastes or drops into the prompt box, checks it on the device and asks before pasting; the text is never sent. |
| `storage` (managed, Chrome) | A company may set the AI guard's rules by browser policy (`managed-schema.json`); read only. |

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
> CAP SECURITY is operated by <operator name>, <operator address>.
>
> The extension stores its settings in the browser: the address of your
> vault, your email address, the sites you turned passkeys on for, whether
> the icon in login fields and saving after signing in are on, and the sites
> where you chose not to be asked to save. Your
> master password is never stored.
>
> Logins, passkeys and notes are encrypted on your device before they leave
> it, with keys only you can derive, and are sent only to the vault server you
> chose. When that is the hosted service (vault.caplogue.com), we store the
> encrypted data and cannot read it. We do not use analytics, ads or
> third-party trackers in the extension, and we do not sell or share data.
>
> The extension reads the address and login form of a page only when you ask
> it to fill or save, and only on that page. If you allow the icon in login
> fields, it looks at the login fields of the pages you open to place the
> icon there; nothing about the page is sent anywhere, the names of your
> logins appear only after you click the icon, and a login is filled only when
> you pick it. With saving after signing in on, when you send a sign-in form
> the extension keeps that username and password in its memory for that tab
> for five minutes and asks you in its window; they are saved to your vault
> only if you click Save. If you turn on site passkeys, it answers passkey requests of
> the websites you added, asking you each time.
>
> If you turn on the AI guard, the extension watches the prompt box of ChatGPT, Gemini, Claude and Copilot only: when you paste or drop text there, it looks for phone numbers, email addresses, keys and similar data on your device and asks before pasting. The text is never sent anywhere. If your account belongs to a company on the Business plan, only the number of findings of each kind per site and day is sent to your vault server for the company's admin; never the text.
>
> You can delete any item at any time. You can delete your account and all
> its data yourself in the vault (Account → Delete account, https://vault.caplogue.com/account/delete): the items,
> attached files, email aliases, passkeys and sessions are removed from the
> server at once, and shared vaults that other people use stay with them.
> For the whole service: data is held on Cloudflare, and a daily backup is
> kept for 30 days at Exoscale (Akenes SA, Switzerland) in its Vienna, Austria
> data centre. The database copy is encrypted again with a key held offline,
> and attached files are copied in the end-to-end encrypted form they already
> have. Deleted data leaves the backups within 30 days.
> Questions: security@caplogue.com, see https://github.com/caplogue/cap-security/security
> or the contact on https://caplogue.com/.

## Screenshots

`store/screenshots/1-popup.png` (the popup on a site with two logins) and
`2-options.png`, 1280×800. The popup picture is the real `popup.html` with
demo data answered to its channel (`scripts/store-shots.mjs`): the background
refuses a popup opened as a page.

## Re-review request (Chrome Web Store, 0.8.1)

Sent with 0.8.1 after the 2026-12-08 refusal (Yellow Nickel, spam and placement), in the form's text box:

> We rewrote the listing for 0.8.1: the description is now four plain paragraphs that say what the extension does,
> where it fills, and how data is handled, with no feature list, no repeated claims and only two links (the vault and the source).
> The summary now matches the manifest description word for word.
> The screenshots are the real popup and options page only, with no added text.
> Permissions and functionality are unchanged from 0.8.0.

### Note to reviewers, 0.11.0

> 0.11.0 adds the AI guard, off by default. Turning it on in the options asks for access to
> chatgpt.com, gemini.google.com, claude.ai and copilot.microsoft.com only (optional host
> permissions, granted at run time; the manifest's permissions are unchanged except the
> managed-storage schema for company policies). When text is pasted or dropped into the
> prompt box of those sites, it is checked on the device for phone numbers, email addresses,
> keys and similar data, and the user is asked before pasting. The text is never sent. For a
> company account, only counts per kind, site and day go to the user's own vault server.
