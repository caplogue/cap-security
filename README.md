# CAP SECURITY

A password manager service by CAPLOGUE: https://caplogue.com/en/
(sign up with an email address). Your vault is encrypted on your device; the server only
ever stores ciphertext.

The source code of the service is public in this repository under AGPL-3.0.
Engineers are free to read it, check how it handles their data, and run their
own instance on a Cloudflare account (Workers + D1) — see "Deploy to your own
Cloudflare account" below.

Status: **v1.0.** Crypto library, API server, web vault with passkey unlock and
recovery-code reset, CLI, local MCP, **per-site email aliases with leak
monitoring**, a **remote MCP** endpoint for alias tools, **emergency access**
(v0.7), **shared vaults** (v0.8), **encrypted file attachments** (v0.13),
**payment cards, addresses and secure notes** (v0.16), a
**browser extension** for Chrome, Firefox and Safari (v0.38; not yet published in any store)
an **installable web vault with an opt-in offline copy** (v0.17), SSH keys and
environment variables, **company sign-in (OpenID Connect) and SCIM
provisioning** (v0.25), and a `/.well-known/security.txt` for reporting
vulnerabilities (v0.26), and **guarded open sign-up** (Turnstile and email
confirmation, v0.28), and a **trash** that keeps deleted items for 30 days
(v0.29), and a **desktop app** (Electron; built for Windows and, since v0.39, for Linux as AppImage and .deb;
not yet distributed) whose vault code ships inside the app (v0.33) and that stays in the tray
with a shortcut to open it (v0.35) and that opens with Windows Hello or
Touch ID (v0.36), and an **Android app** (built, not yet in Google Play) whose vault
code also ships inside the app (v0.37), and the source of an **iOS app** (v0.40; built and
tested on CI, not yet signed or in the App Store), and an in-app **support desk** (v0.41). v1.0 is the first stable
release of everything above.

What changed in each release: [CHANGELOG.md](CHANGELOG.md) (also on each GitHub release).

```
packages/core   TypeScript crypto + vault model (WebCrypto + Argon2id via hash-wasm)
apps/server     Cloudflare Worker (Hono + D1) — stores ciphertext, sessions, audit log;
                email handler for aliases; remote MCP at /mcp (alias tools only)
apps/web        Static web vault served by the Worker (register, unlock, search, add/edit/delete, generator, stays open on the device, lock time and 4-digit passcode)
apps/cli        Node CLI: cap register | login | ls | add | get | logout
apps/mcp-local  Local MCP server (stdio) for AI assistants — metadata by default,
                secrets only via clipboard or a per-item approval
apps/extension  Browser extension (Manifest V3, one codebase for Chrome, Firefox and Safari):
                site matching, fill on click or when a sign-in page opens, copy, generate, per-site alias
apps/desktop    Desktop app (Electron) for Windows, macOS and Linux: the web vault's
                code is bundled and hash-checked; only the API goes to the server
apps/android    Android app (Java, WebView, no extra libraries): the same bundled,
                hash-checked vault code; screenshots blocked; stays open like the web vault (lock time, passcode)
apps/ios        iOS app (Swift, WKWebView, no extra libraries): the vault's page with its code
                written into it, hash-checked at start; Face ID on the way back, the vault stays open behind it
docs/DESIGN.md  Design
docs/THREAT_MODEL.md  Threat model (attackers, protections with code locations, remaining risks)
```

## Compared with other password managers

TOTP codes free on every plan · zero knowledge (import, export and codes run on
your device) · open source · self-host with no per-member fee · per-site email
aliases that show who leaked your address · a local MCP that keeps secrets
from AI assistants unless you approve · export always free.

Full table with each vendor's official source and the date checked:
[docs/COMPARISON.md](docs/COMPARISON.md) (also served by every instance at
`/compare.html`). Reviewed once a year; values a vendor's own page does not
state are marked "unconfirmed".

## Security model (summary)

```
master password ──Argon2id(salt, m=64 MiB, t=3, p=4)──► MK   (never leaves the client)
MK ──HKDF("cap/v1/auth")──► AK    sent at login; server stores SHA-256(AK ∥ pepper)
MK ──HKDF("cap/v1/kek") ──► KEK   wraps the vault key
VK   random 32 B          stored as AES-GCM(KEK, VK, aad="cap/v1/vk|<account>")
IK   random 32 B / item   stored as AES-GCM(VK,  IK, aad="cap/v1/ik|<item>")
body (JSON)               stored as AES-GCM(IK, body, aad="cap/v1/item|<item>|<revision>")
```

- Items belong to a **vault** (v0.6). Each account's personal vault uses the VK
  above; each account also has an X25519 key pair (private key wrapped by the
  VK) so shared vault keys can be sealed to members. The server refuses any
  read or write by a non-member.
- **Sharing** (v0.8): create a shared vault and add members by the contact
  code they give you. Before the vault key is sealed to them, both of you
  compare a six-group fingerprint of their key (web: Sharing). Removing a
  member makes a new vault key and re-wraps every item key, all at once.
- **Delete account** (web Security screen): asks for the master password and
  the email again, then removes everything the server keeps for the account
  in one step (items, files, aliases, passkeys, sessions, tokens, emergency
  access, plan rows). Shared vaults other people use stay with them; it is
  refused while you are the only owner of one.
- **Export** is always available (web Security screen, `cap export`): encrypted
  JSON by default, or JSON / CSV (Bitwarden columns) in clear after a warning.
  The master password is asked again; the file is built on the device.
- **Import** (web Security screen, `cap import FILE [--duplicates skip|replace|keep]`):
  Bitwarden (JSON, CSV), 1Password (1PUX, CSV), Chrome / Edge / Firefox /
  Safari (CSV) or a CAP SECURITY export. The file is parsed on the device and
  every item is encrypted before upload (`packages/core/src/importers.ts`).
  Items with the same URL and username as one already in the vault are
  skipped, replaced or kept as you choose. Payment cards and identities
  (Bitwarden JSON, 1Password 1PUX) come in as card and address items; rows
  that cannot be used (other item types, trash, empty rows) are listed with
  the reason.
- **TOTP two-step codes** (every plan, free): store an `otpauth://` link or a
  setup key in an item (web: paste it or "From QR image"; `cap add --totp`,
  `cap totp set`). Codes and seconds left show in the web vault, the extension
  popup ("Fill code" writes into the site's one-time-code field) and `cap totp`.
  SHA1/SHA256/SHA512, 6–8 digits, any period. The secret stays inside the
  encrypted item; codes are computed on the device (`packages/core/src/totp.ts`).
  The local MCP hands out the current code, never the secret.
- **Offline copy and home-screen app** (v0.17): the web vault can be added to
  a phone's home screen; a service worker keeps the page so it opens with no
  connection. Turned on per device (Security → "Offline copy on this device"),
  the device keeps the vault **still encrypted** (IndexedDB; the same
  ciphertext, wrapped keys and KDF parameters the server holds) and opens it
  **read only** with the master password, without any network call. A passkey
  cannot open it. Off by default; deleted when turned off. See
  `docs/THREAT_MODEL.md` C13 / A22.
- **Emergency access** (v0.7): name a trusted contact (another account on the
  same server) by the contact code they give you. Your device encrypts your VK
  to their key; they can request access, and get it when you approve or when
  the waiting period you chose (1–90 days, counted by the server) passes
  without your rejection. Web: Security → Emergency access.

- Every ciphertext is `version(1) ∥ nonce(12) ∥ ciphertext+tag`, base64url.
- AAD binds each blob to its account, item and revision, so the server cannot
  swap blobs between items or roll an item back silently.
- Changing the master password re-wraps VK only. KDF parameters can only be
  raised; the server rejects a downgrade, and the client refuses parameters
  below the floor (so a malicious server cannot weaken Argon2id).
- Unknown emails get a deterministic fake salt at prelogin (HMAC(pepper, email)),
  so accounts cannot be enumerated that way.
- Sessions: 256-bit random token, stored hashed, 12 h idle / 7 d absolute
  (a session bound to a device key that its device keeps: 90 d idle / 365 d
  absolute).
  Failed logins are rate-limited per (email, IP) and per IP.
- A recovery code (256 bits, shown once at registration) wraps the same VK.
  "Forgot your master password?" uses it to unwrap VK on the device, set a new
  password and issue a new code; the server only checks
  `SHA-256(HKDF(code, "cap/v1/recovery-auth") ∥ pepper)`, which cannot decrypt.
- Passkeys (WebAuthn PRF): the PRF output, which never leaves the browser, goes
  through HKDF("cap/v1/prf") and wraps the same VK. Authenticators without PRF
  cannot be added; if a registered passkey gives no PRF output it still signs
  in, and the vault asks for the master password.
- Item titles, usernames and URLs are inside the encrypted body. Search runs on
  the client.
- Only WebCrypto and hash-wasm are used for cryptography. No hand-rolled primitives.

What a stolen database gives an attacker: ciphertext, salts and peppered
hashes of a 256-bit derived key. What a stolen session token gives: ciphertext
only.

## Deploy to your own Cloudflare account

Requirements: Node 22.18+ (the CLI runs TypeScript directly), a Cloudflare account.

The repository's `.npmrc` hardens installs: no install scripts
(`ignore-scripts`; esbuild and workerd run from their per-OS optional
packages), exact versions only, and `min-release-age=7` (npm 11.21+ installs
nothing published less than 7 days ago). On an older npm, which ignores that
setting, use `npm ci`, or `npm install --before=<date 7 days ago>` when adding
a dependency.

```sh
npm ci
cd apps/server

npx wrangler login
npx wrangler d1 create cap-security
# copy the printed database_id into wrangler.jsonc (d1_databases[0].database_id)

npx wrangler d1 migrations apply DB --remote
node -e "console.log(require('crypto').randomBytes(32).toString('hex'))" | npx wrangler secret put PEPPER
npx wrangler deploy
```

All deployment-specific settings live in `apps/server/wrangler.jsonc` `vars`
(`APP_NAME`, `PUBLIC_ORIGIN`, `ALIAS_DOMAIN`, `CENTER_URL`, `SIGNUP`) plus the
secret `PEPPER` and the optional secret `ADMIN_TOKEN`. `apps/server/src/config.ts` is the only code that reads them.
To replace the pepper later, or give the authenticator-app seals their own key, see `PEPPER_NEXT` and
`TOTP_SEAL_KEY` in docs/THREAT_MODEL.md ("Replacing PEPPER").

**Keep the pepper.** Losing it locks every account out (logins can no longer be
verified). It is not needed to decrypt anything, so a backup of it alone is harmless.

After creating your own account, set `"SIGNUP": "closed"` and deploy again.

File attachments are stored encrypted in R2. Create the bucket once before the
first deploy (`npx wrangler r2 bucket create cap-security-files`), or remove the
`r2_buckets` block from `wrangler.jsonc` to turn attachments off. A self-hosted
instance has no limit on the number or size of attachments.

`npx wrangler d1 migrations apply DB --remote` applies every file in
`apps/server/migrations/`, including `0004_aliases.sql` on an existing
instance. Run it before deploying a version that needs it.

To also open your instance as a Tor onion service (a small relay in front of your Worker), see
[docs/onion.md](docs/onion.md), "On your own Worker".

### Invite-only signup

`SIGNUP` has three values: `open` (anyone can register), `closed` (nobody can)
and `invite` (registering needs a one-time invite code). Invite codes are made
by an admin through a small API that is switched on by the secret `ADMIN_TOKEN`
(at least 32 characters; without it every `/api/admin/*` path answers 404):

```sh
node -e "console.log(require('crypto').randomBytes(32).toString('base64url'))" | npx wrangler secret put ADMIN_TOKEN
# set "SIGNUP": "invite" in wrangler.jsonc, then
npx wrangler deploy
```

```sh
export CAP_ADMIN_TOKEN=...   # the value you stored above
export CAP_SERVER=https://your-worker.example.workers.dev

# create a code (shown once; only its SHA-256 is stored). ttl_seconds and note are optional.
curl -sS -X POST "$CAP_SERVER/api/admin/invites" \
  -H "authorization: Bearer $CAP_ADMIN_TOKEN" -H "content-type: application/json" \
  -d '{"ttl_seconds": 604800, "note": "for Alice"}'
# -> {"id":"...","code":"<43 characters>","note":"for Alice","created_at":...,"expires_at":...}

# list invites (never includes the codes): status is unused, used or expired
curl -sS "$CAP_SERVER/api/admin/invites" -H "authorization: Bearer $CAP_ADMIN_TOKEN"

# revoke an unused invite
curl -sS -X DELETE "$CAP_SERVER/api/admin/invites/<id>" -H "authorization: Bearer $CAP_ADMIN_TOKEN"

# delete an account and everything of it (as POST /api/account/delete does, without the
# master password; 409 while it is the only owner of a shared vault others use, or holds a paid domain)
curl -sS -X DELETE "$CAP_SERVER/api/admin/accounts/<account id>" -H "authorization: Bearer $CAP_ADMIN_TOKEN"
```

Codes are 256-bit random values, valid once, and consumed in the same database
transaction that creates the account (two people racing with one code get one
account). The person registers with `cap register <email> --invite <code>`.

### Company sign-in (SSO) and SCIM

A self-hosted server can let people sign in through the company's identity
provider with OpenID Connect (authorization code flow with PKCE, confidential client).
The provider only proves who the person is; the vault is still opened with their own
master password, which never reaches the provider or this server. An administrator of
the provider decides who may sign in, but cannot read anyone's vault.

Register a web application at the provider with the redirect URI
`<PUBLIC_ORIGIN>/api/sso/callback` and the scopes `openid email profile`, then:

```sh
# in wrangler.jsonc vars: "SSO_ISSUER": "https://login.example.com/...", "SSO_CLIENT_ID": "...", "PUBLIC_ORIGIN": "https://vault.example.com"
npx wrangler secret put SSO_CLIENT_SECRET
# optional: "SSO_REQUIRED": "1"  (no sign-in without the provider; passkey sign-in is closed)
# optional: "SIGNUP": "sso"      (only people the provider vouches for can create an account)
```

The issuer in the provider's metadata must equal `SSO_ISSUER`; ID tokens signed with
RS256 or ES256 are checked for signature, issuer, audience, expiry and nonce. Only the
`email` claim is used, and only when the token says `email_verified: true` (or `"true"`);
`preferred_username` and `upn` are never used — they are names a tenant user or
administrator can set, not addresses the provider checked. The browser comes back with a
single-use ticket valid for 10 minutes. On the command line, `cap login <email> --sso`
prints a link that shows a code to paste.

**Microsoft Entra ID** never sends `email_verified`. To use it: in the app registration,
under *Token configuration*, add the optional claim `email` to the ID token (the user's
mail attribute, set by the tenant's administrator), and set the var `"SSO_TRUST_EMAIL": "1"`.
With it, a token without `email_verified` is accepted (one that says `false` is still
refused, and a token without `email` still is). Turn it on only for a provider whose
`email` claim users cannot change themselves.

**Re-authentication and sessions** (ASVS V6.8.4・V7.1.3・V7.6.1). Every sign-in asks the
provider for `max_age=600` (`SSO_MAX_AGE_SECONDS` in `apps/server/src/sso.ts`): if the person's
session at the provider is older than 10 minutes, the provider asks them again. The ID token must
then carry `auth_time` no older than that (plus 60 s clock skew); a token without `auth_time` is
refused, because we cannot tell when the person last proved who they are (OIDC requires it with
`max_age`). `acr` and `amr` are not read: which factors the provider asks for is the company's
policy, and whatever they were, the vault is opened only with the master password and, when the
person turned one on, the vault's own second step.

The provider's session and the vault's session are separate. The provider is used only at sign-in;
the vault session that follows lasts at most 12 hours without use and 7 days in all
(`POLICY.sessionIdleMs` / `sessionAbsoluteMs` in `apps/server/src/config.ts`), and signing out of
the provider does not sign out of the vault (there is no back-channel logout). To end vault access
when someone leaves, use SCIM: setting the person inactive or deleting them deletes all their vault
sessions at once and blocks new sign-ins (`apps/server/src/routes/scim.ts`). Without SCIM, an
administrator ends them with `DELETE /api/admin/accounts/<id>` or the person signs out their
devices under Security → Signed-in devices.

SCIM 2.0 (`/api/scim/v2/Users`) is switched on by the secret `SCIM_TOKEN` (at least
32 characters; the provider sends it as a bearer token). While it is on, only people
the directory lists can create an account; setting a person inactive or deleting them
ends their sessions and stops them from signing in, and setting them active again lets
them back. Accounts made before SCIM was turned on are not changed.
`ttl_seconds` can be at most 30 days; without it the code expires after 7 days
(codes stored without an expiry by older versions lapse 30 days after they were made).
Wrong admin tokens are rate limited per IP like failed logins.

### KDF parameters

Accounts can raise their Argon2id cost, but only to values on a fixed public
ladder (`KDF_LADDER` in `packages/core/src/params.ts`). This lets the server
answer prelogin for unknown emails with parameters drawn from the same ladder,
so a prelogin answer does not reveal whether an account exists
(`apps/server/src/prelogin.ts`, `docs/THREAT_MODEL.md`).

## Email aliases and leak monitoring (optional)

Each site gets its own address such as `maple.otter.k3x9@alias.example.com`.
Mail to it is forwarded to you; if a site's alias starts receiving
*authenticated* mail from another company, the Aliases screen flags it as a
leak. The server stores the address, a commitment
`SHA-256(alias || site || nonce)` and per-sender-domain counts. It never learns
which site an alias is for, and never stores subjects or bodies.

The feature is off until `ALIAS_DOMAIN` is set (alias endpoints answer 404).
To turn it on:

1. Use a domain (or subdomain) on the same Cloudflare account, e.g.
   `alias.example.com`, and enable **Email Routing** for it in the dashboard
   (this adds the MX and SPF records).
2. **Destination addresses:** add the inbox each user wants mail forwarded to
   and click the verification link Cloudflare sends. **Email Routing only
   forwards to verified destination addresses.** Mail for an alias whose
   destination is not verified is rejected and shows as `failed`.
3. Route the domain's mail to this Worker. (The Worker's `email` handler
   rejects anything that is not one of its aliases.)
   - **Apex domain** (`example.org`): **Routing rules -> Catch-all address ->
     Action "Send to a Worker" ->** this Worker.
   - **Subdomain** (`alias.example.com`): Cloudflare has no catch-all for
     subdomains, so each alias needs its own rule. Set `ALIAS_ROUTE_ZONE_ID`
     (the zone's id) and `ALIAS_ROUTE_WORKER` (this Worker's name) in `vars`
     and the secret `ALIAS_ROUTE_TOKEN` (an API token with only **Zone ->
     Email Routing Rules: Edit** on that zone); the server then creates the
     rule when it creates an alias, and refuses the alias (502) if it cannot.
     `POST /api/admin/aliases/routes` adds rules for aliases made before.
     A zone holds a limited number of rules, so this suits small instances.
4. Set `"ALIAS_DOMAIN": "alias.example.com"` in `apps/server/wrangler.jsonc`
   `vars`, apply migrations (`0004_aliases.sql`, `0005_alias_route.sql`) and deploy.
5. In the web vault: **Aliases -> Forward to** (the verified address) -> pick an
   item -> **Create alias for item**. Use the alias as the email on that site.
6. **Keep forwarded mail out of spam.** The receiving provider sees mail from
   the original sender arriving through Cloudflare, and may file it as spam
   (Gmail does, even when SPF/DKIM/DMARC pass). In the destination mailbox add
   a filter on the alias domain, e.g. in Gmail: search options -> **To**
   `alias.example.com` -> **Create filter** -> **Never send it to Spam**.

### Relaying instead of forwarding (any inbox, for public servers)

Step 2 above needs every user's inbox verified in your Cloudflare dashboard,
which a server with open sign-up cannot ask for. With a relay the Worker
re-sends alias mail itself through **Cloudflare Email Sending**, so it reaches
any inbox:

1. Onboard a sending domain: `npx wrangler email sending enable mail.example.com`.
2. Add the binding to `apps/server/wrangler.jsonc`:
   `"send_email": [{ "name": "SEND" }]`, and set
   `"ALIAS_SENDER": "relay@mail.example.com"` in `vars`.
3. Apply `0018_alias_relay.sql` and deploy.

Because a relay can deliver anywhere, the server first proves the destination
is the user's own: saving **Forward to** mails a one-time link there (24 hours,
"Send the link again" at most once a minute). The link opens a page with a
button; only pressing it (a form POST, which mail scanners that follow links do
not do) confirms the address. Until then alias mail is rejected. Changing the
address drops the proof. Only the token's SHA-256 is stored.

Relayed mail is sent from `ALIAS_SENDER`. The original sender is shown in the
display name (`Shop (news@shop.example) via alias`) and kept as `Reply-To`, so
replies go to them. Their `DKIM-Signature`, `ARC-*`, `Received` and
`Authentication-Results` headers are removed (they would not verify for our
sender); the body is passed on byte for byte. Messages over 25 MiB are refused.

Sender checks: only the `Authentication-Results` header Cloudflare adds is
trusted, and the domain is taken from the `From:` header. A forged sender shows
as "unverified" and is never flagged; mail sent through a known email service
provider is judged by the From domain. Disabling an alias rejects its mail.

### Open sign-up, guarded (Turnstile and email confirmation)

With `SIGNUP=open` anyone can create an account. Two optional guards:

- **Cloudflare Turnstile.** Set `TURNSTILE_SITE_KEY` (vars) and
  `TURNSTILE_SECRET` (`wrangler secret put`). The register form then shows the
  check in a small page of its own (`/turnstile`, framed by this origin only),
  so the vault page still loads no third-party script. The token is checked
  with Cloudflare before anything else; each token works once.
- **Email confirmation.** Set `EMAIL_VERIFY=1` (and a relay or notice mail
  sender so the link can be mailed; apply `0019_email_verify.sql`). A new
  account gets a one-time link (24 hours, resend at most once a minute). The
  link opens a page with a button; only pressing it confirms. Until then the
  account can sign in and keep items, but cannot share, use aliases, emergency
  access or the paid features of a hosted edition. An account that never confirms is
  removed by the daily cron 7 days after sign-up, freeing the address.
  Accounts made with an invite or company sign-in count as confirmed, and so
  do accounts that existed before the migration.

## Remote MCP (AI agents, alias tools only)

The Worker serves MCP (Streamable HTTP) at `https://<your instance>/mcp` with
four tools: `create_alias`, `list_aliases`, `leak_report` and `vault_health`
(counts only). It **cannot** return or decrypt any password, note, title,
username or URL: the Worker never has the keys. For tools that use your vault
contents, use the local MCP below.

Create a token in the web vault under **Security -> AI agent access** (shown
once; the server keeps only its SHA-256). Revoke it there at any time.

```sh
claude mcp add --transport http cap-security https://vault.example.com/mcp \
  --header "Authorization: Bearer capmcp_..."
```

Aliases created by an agent are not linked to a site; link them to an item from
the Aliases screen.

## Web vault

`apps/web` is plain TypeScript bundled by esbuild into `apps/web/dist` and served
by the same Worker (Static Assets, `run_worker_first`), so every file gets the
strict CSP (`script-src 'self' 'wasm-unsafe-eval'`, no inline code, Trusted
Types), HSTS and `no-store`. The script and stylesheet carry SRI hashes, and the
build is deterministic: `apps/web/dist/build.json` lists the SHA-256 of each
file so you can compare a running instance with your own build.
`npm run deploy` (in `apps/server`) builds it first.

Which browser features the vault needs, and what it does when one is missing
(blocks, or opens with a warning), is in [docs/BROWSER.md](docs/BROWSER.md).

### Check a running instance against a signed release

Every release tag `vX.Y.Z` is built by `.github/workflows/release.yml` on
GitHub Actions, and its `build.json` is signed with Sigstore keyless signing:
the certificate names that workflow in this repository and the tag, and the
signature is recorded in the public transparency log (Rekor). There is no
signing key anyone could steal. The release carries `build.json`,
`build.json.sigstore.json` (signature, certificate and log entry),
`build.json.sig`, `build.json.pem`, and the same four for `build-hosted.json`:
what the hosted instance (vault.caplogue.com) served when the release was made.
The hosted instance adds its billing pages, so its hashes differ from the open
build; `build-hosted.json` lets you hold it to what it served then.
The hosted instance is redeployed between releases: after each deploy, a
prerelease `v<version>-hosted.<UTC time>` carries only `build-hosted.json` (and
its signature), signed by the same workflow from `main` and only when the
instance served byte for byte the operator's build of the deployed commit
(`apps/web/scripts/hosted-list.mjs`). The browser extension reads the lists of
the last ten releases.

1. Download the files of a release and check the signature
   ([cosign](https://docs.sigstore.dev/cosign/system_config/installation/) 2.4 or later):

   ```sh
   TAG=v1.2.3
   for f in build.json build.json.sigstore.json build-hosted.json build-hosted.json.sigstore.json; do
     curl -fsSLO "https://github.com/caplogue/cap-security/releases/download/$TAG/$f"
   done
   for f in build.json build-hosted.json; do
     cosign verify-blob "$f" --bundle "$f.sigstore.json" \
       --certificate-identity "https://github.com/caplogue/cap-security/.github/workflows/release.yml@refs/tags/$TAG" \
       --certificate-oidc-issuer https://token.actions.githubusercontent.com
   done
   ```

   `Verified OK` means GitHub's runner built and signed exactly this file from
   that tag of this repository.

2. Compare an instance with it. The script downloads the instance's
   `/build.json` and every file it lists, hashes them, and exits 0 only when all
   of them match:

   ```sh
   # your own instance, running the open build of that tag
   node apps/web/scripts/verify-release.mjs --release build.json --site https://vault.example.com
   # the hosted instance, against what it served at the release
   node apps/web/scripts/verify-release.mjs --release build-hosted.json --site https://vault.caplogue.com
   ```

   Exit 1 lists each file that differs; exit 2 means it could not check (a
   download failed). `--release v1.2.3` downloads the release file itself
   (`--hosted` for `build-hosted.json`), but check its signature first as in step 1.

You can also rebuild the tag yourself (`git checkout v1.2.3 && npm ci && npm run
build -w @cap/web`): the build is deterministic, so `apps/web/dist/build.json`
must equal the signed one.

All encryption happens in the browser through `packages/core`. Decrypted
items live in memory. Since 2026-12-30 the vault stays open on its device: it
locks only when you lock it, or after the time without activity you choose
under Security (never by default; 5, 15, 30, 60 or 240 minutes), and a reload
or a restart of the browser finds it open. For that the open session (never
the master password) is kept in IndexedDB, sealed under a non-extractable
AES-GCM key (`packages/core/src/quicklock.ts`, `apps/web/src/ui/quick.ts`,
`keeper.ts`). After a lock, a 4-digit passcode you set on that device opens it
again; the server counts the tries, and after five wrong ones in a row only
the master password does. Without a passcode a lock keeps nothing. An account
that opens only with a security key keeps nothing and still locks after 15
minutes. Anyone who can use your signed-in browser can use an open vault:
choose a lock time on a shared computer (`docs/THREAT_MODEL.md`, A7).

### Second step at sign-in (security keys, authenticator app, backup codes)

Signing in with the master password can ask for a second step (Security › Second step): a
security key (WebAuthn, v0.19), a 6-digit code from an authenticator app (TOTP, RFC 6238: SHA-1,
30 s, ±1 step, a code is never accepted twice) or one of 10 backup codes (shown once, stored only
as SHA-256, each used once). Turning one on or off and new backup codes ask for the master
password again. None of them takes part in encryption; the TOTP secret is sealed with `TOTP_SEAL_KEY`
(or, without it, a key derived from `PEPPER`). `POST /api/login` then answers `{ second_factor: { challenge_id, kinds,
options?, approve_url } }`, finished with `POST /api/login/2fa` (`credential`, or `kind` +
`code`). The CLI asks for the code in the terminal; the CLI and the extension can also send you to
`approve_url`, which takes the key or a code. Signing in with a passkey does not ask (it is
already two factors); the recovery-code reset removes every second step.

### Notices of a new way in

With mail set up (`ALIAS_SENDER` relay or `MAIL_API_KEY`), the owner gets one short mail (English
and Japanese) when a passkey or security key is added or removed, a remote MCP token is made, the
authenticator app is turned on or off, new backup codes are made, or someone signs in from a new
device (no session and no sign-in in the last 90 days from the same IP and User-Agent; the first
device of an account is not reported). It names the time, IP and device and links the vault. A
failed send never stops the operation; it is written to the audit log as `notice_fail`. Without
mail nothing is sent.

### Trash (v0.29)

Deleting an item moves it to the trash (`POST /api/items/:id/trash`). It stays
there, still encrypted, for 30 days and can be restored
(`POST /api/items/:id/restore`) or deleted for good; after 30 days the daily
cron wipes it like a delete. Moving an item in or out re-encrypts its body for
the new revision, because the body is bound to the revision. Clients that do not
ask with `?trash=1` see trashed items as deleted, and the offline copy never
holds them.

### Password history (v0.30)

When a login's password is changed in the web editor, the old one is kept in the
item body under `password_history` (newest first, up to 10), so it is encrypted
with the rest of the item and the server never sees it. The editor lists it under
the password field with Show, Copy and Use (Use puts an old password back; the
current one then moves to the history). "Clear history" removes it when the item
is saved. Bitwarden JSON imports bring `passwordHistory` along, and exports keep
it. The logic is in `packages/core/src/pwhistory.ts`.

### Favorites (v0.31)

A star on each row of the item list marks an item as a favorite
(`favorite: true` in the encrypted body). Favorites come first in the list, and
the "★ Favorites" button shows only them. The browser extension's search puts
favorites first too. Read-only vaults show the star but cannot change it.

### Folders (v0.32)

Each item can be filed in one folder (`folder` in the encrypted body, so the
server never sees folder names). The edit screen offers the folders already in
use; the item list has a folder filter (all, one folder, or no folder) and
search matches folder names. Bitwarden folders and favorites come along on
import, and CSV export fills Bitwarden's `folder` and `favorite` columns.

## CLI

```sh
cd apps/cli
export CAP_SERVER=https://your-worker.example.workers.dev
node src/cap.ts register you@example.com     # prints a recovery code once
node src/cap.ts register you@example.com --invite CODE   # on a SIGNUP=invite server
node src/cap.ts login you@example.com --sso              # on a server with company sign-in
node src/cap.ts login you@example.com
node src/cap.ts add GitHub --user you --url https://github.com --generate 24
node src/cap.ts ls
node src/cap.ts get GitHub --show
node src/cap.ts logout
```

The CLI saves only `{server, email, tor}` to `~/.cap/session.json`; the session
token and device keys go to the OS credential store (Windows Credential Manager,
macOS Keychain, Linux Secret Service — audit T-32). Without a credential store
`cap login` refuses instead of writing them to a file; tokens and device keys
written by older versions are moved there on the next command. The master
password is asked for on every command that decrypts, and keys exist only in
memory for that command. `CAP_PASSWORD` can supply the password for scripting;
avoid it on shared machines.

### Service accounts (`CAP_SERVICE_TOKEN`)

For CI and AI assistants, make a service account in the web vault (Security →
Service accounts): choose the shared vaults it may open, read only or can edit,
and how long the token works. The token is shown once.

```sh
export CAP_SERVICE_TOKEN=capsa_...        # no `cap login`, no master password
node src/cap.ts vaults                    # the vaults it was given, with its role
node src/cap.ts ls
node src/cap.ts get "Prod DB" --show
node src/cap.ts add "Deploy key" --password -    # into the first vault it may edit (or --vault ID)
node src/cap.ts edit "Deploy key" --generate 32  # the old password goes to the item's history
node src/cap.ts rm "Deploy key"
node src/cap.ts run -- ./deploy.sh        # cap:// references, as for a person
```

The token holds a secret the server never sees: the vaults are decrypted on the
machine that holds it, never by the server, and it never opens your personal
vault. Taking a vault away from it, or deleting it, gives that vault a new key.
The owner manages them from the CLI too (`cap service ls|create|grant|revoke|rm`).

### A program that never holds the secret (`cap relay`)

`cap run` gives the program the real values. For an AI agent, or anything that may print or send what
it holds, `cap relay` gives it stand-ins instead; a relay on `127.0.0.1` puts the real value into the
request headers, only toward the hosts you allow, and ends with the program:

```sh
node src/cap.ts relay --env "Agent keys" --allow api.example.com -- my-agent      # the agent calls $CAPRELAY_URL/api.example.com/…
```

What it gives the program and what the relay does not do: [docs/RELAY.md](docs/RELAY.md).

### Machine keys (`cap machine`, `CAP_MACHINE_TOKEN`)

A machine key lets one computer (or one cloud job) read one shared vault without
a master password — what a 1Password service account does for a single machine.
It is a service account that opens exactly one vault, read only: the server
refuses every write from it (403), and it cannot be given a second vault.

```sh
node src/cap.ts machine add <vault id> "office pc"   # signed in as the vault's owner; asks the password once
node src/cap.ts read cap://smtp/password              # from now on on this computer: no password
node src/cap.ts run -- ./deploy.sh                    # cap run and cap inject too
node src/cap.ts machine ls                            # vault, last used (when and from which IP)
node src/cap.ts machine export <id>                   # one line for CAP_MACHINE_TOKEN in a cloud job's secrets
node src/cap.ts machine rm <id>                       # revoked: its next request is 401; the vault gets a new key
```

`cap machine add` puts the key's token in the OS credential store and writes
`~/.cap/machine.json` with only the vault id and the machine id (no secret).
With that file, `cap read`, `cap run` and `cap inject` sign in with the machine
key; other commands stay yours. `CAP_MACHINE_TOKEN` (from `cap machine export`)
does the same where there is no credential store, for every command. The owner
also sees machine keys in the web vault (Security → Service accounts, marked
"machine key · read only") and can revoke them there.

### Through Tor (`--tor`)

```sh
node src/cap.ts login you@example.com --tor                       # clearnet server, reached through Tor
node src/cap.ts login you@example.com --server http://<56 letters>.onion   # the onion entrance (docs/onion.md)
CAP_TOR=1 CAP_TOR_SOCKS=127.0.0.1:9150 node src/cap.ts ls          # Tor Browser's port instead of tor's 9050
```

With `--tor` (or `CAP_TOR=1`) every request goes through the local Tor's SOCKS5 port
(`127.0.0.1:9050`, or `CAP_TOR_SOCKS=host:port`), and Tor resolves the server's name: it is never
looked up on this machine. A login through Tor is remembered in the session (`"tor": true`), so
later commands, `cap audit`'s leak lookup and the local MCP use Tor too; a `.onion` server always
does. `http://` is accepted for a v3 `.onion` (Tor encrypts to the onion service and its name is
its key) and still refused for any other host but localhost. If Tor cannot be reached the command
stops with "cannot reach Tor"; it never falls back to a direct connection.

## Browser extension

`apps/extension` is one Manifest V3 codebase built into three packages:

```sh
npm run build -w @cap/extension
# apps/extension/dist/chrome/                       load unpacked (chrome://extensions, Developer mode)
# apps/extension/dist/firefox/                      load as a temporary add-on (about:debugging → This Firefox)
# apps/extension/dist/safari/                       wrap in an Xcode project on a Mac (below)
# apps/extension/dist/cap-security-<target>-<v>.zip store upload packages
# apps/extension/dist/build.json                    SHA-256 of each zip (the build is deterministic)
```

Safari (v0.38) needs a Mac with Xcode 15 or later, because Safari extensions
ship inside a signed app:

```sh
npm run build -w @cap/extension
BUNDLE_ID=com.example.capsecurity sh apps/extension/scripts/safari-xcode.sh
# open apps/extension/dist/safari-xcode/CAP SECURITY/CAP SECURITY.xcodeproj,
# choose your team for signing, build and run; then enable it in
# Safari → Settings → Extensions
```

The Safari build differs from the others only where Safari has no API: it has
no `idle` permission (the time until the lock you chose is counted from the
last use of the extension, not from the last input on the Mac), and it clears the clipboard from the background page instead of an
offscreen document. It needs Safari 17 or later (X25519 in WebCrypto). macOS
only for now: the passkey approval opens its own window, which Safari on iOS
cannot do. Safari does not let you change the `Alt+Shift+L` shortcut.

First run: open the extension's options, enter your instance URL (https only;
`http://localhost` for local development) and your email, then press
**Save and allow access**. The browser asks for permission to reach that one
host; the extension has no access to any other site until you click it on a
page. Then open the popup and unlock with your master password.

What it does:

- Lists the items whose website has the **same registrable domain** as the
  current tab (`login.example.com` and `www.example.com` match `example.com`;
  `example.com.evil.test`, `examp1e.com` and two tenants of a shared host such
  as `*.github.io` do not). Search covers every item.
- **Fill** (button, or `Alt+Shift+L` when exactly one item matches) writes the
  username and password into **visible** fields of the one frame whose
  registrable domain matches the item. Never into a cross-site iframe, never
  over plain http (except localhost).
- **Fill when a sign-in page opens** (on by default with the icon in login
  fields; turn it off in the options): when a page of a saved login's own
  host shows a plain sign-in form and exactly one login fits (or the one you
  picked last), the username and password are written into the empty, visible
  fields without a click. Never on a sign-up or change-password form, never
  into a frame of another site, never over plain http, and never a card, an
  address or a one-time code.
- **Copy** username or password; the clipboard is emptied after 30 seconds.
- **Generate** a password and save a new item for the current site, optionally
  with a new per-site **email alias** (needs aliases enabled on the instance).

What it can and cannot see:

- Decrypted items live only in the background's memory. Storage holds the
  instance URL, the email and your settings. Since 2026-12-30 the vault stays
  open until you lock it, or until the time away from the computer you chose
  in the options (never by default; 5, 15, 30, 60 or 240 minutes), also when
  the browser stops the background or the computer restarts: the open session
  (never the master password) is kept in the extension's IndexedDB, sealed
  under a key that cannot be read out. A 4-digit passcode, set from the popup,
  opens a locked vault again (five wrong tries in a row, counted by the
  server, and only the master password does). The screen lock alone does not
  lock the vault. An account that opens only with a security key keeps
  nothing.
- It has no host permission except your instance. It reaches a web page only
  through `activeTab`, that is, after you click the popup or press the
  shortcut on that tab, and it injects nothing until you ask it to fill
  (unless you allowed the icon in login fields: then its script runs on https
  pages to show the icon, offer to save and fill a sign-in form when it opens).
- Web pages cannot talk to it: no `externally_connectable`, no messages are
  accepted from content scripts, and the background accepts a connection only
  from its own popup page.
- Passkey unlock is not available in the extension. A passkey is bound to the
  instance's domain, and an extension page runs on its own
  `chrome-extension://` / `moz-extension://` / `safari-web-extension://` origin, so the browser will not
  use the instance's passkey there. Use the master password.

### Checking the vault page's code (監査 T-13)

The web vault's script comes from the server each time it opens. When a tab of
your instance finishes loading, the extension downloads its `index.html` and
`app.js`, hashes them, and looks the hashes up in the signed releases it carries
(`src/release-hashes.json`, written at build time by
`node apps/extension/scripts/release-hashes.mjs <release dir> <tag>`, which first
checks each list's Sigstore signature). With "Vault code check" on in the
options it also reads the newest releases from GitHub (it asks for access to
`api.github.com` and GitHub's download hosts). When no release matches, the
toolbar button shows a red `!` and the popup says not to enter the master
password on that page. Nothing is blocked, and an instance that matches no
known release yet (no list) is not reported.

## Desktop app

`apps/desktop` is the web vault in its own window (Electron 45), for Windows,
macOS and Linux.

An app built from a signed release (`CAP_RELEASE_DIR=<release files and
trusted_root.json> npm run web -w @cap/desktop`) also carries the Sigstore bundle
of its `build.json`, and checks it at every start with no network
(`src/sigstore.mjs`: certificate chain to Sigstore's authority, the release
workflow of the repository, the signature, the transparency log's signed entry
timestamp). If it does not verify, the app does not start. A build of your own
without `CAP_RELEASE_DIR` carries no signature and starts as before.

```sh
npm run build -w @cap/web
npm rebuild electron-winstaller    # only for the Windows installer: .npmrc has ignore-scripts=true
cd apps/desktop
CAP_VAULT_ORIGIN=https://vault.example.com npm run dist -- --win   # or --mac / --linux
# release/  installer and portable build
npm run e2e                                                         # real app against wrangler dev
npm run e2e:lock                                                    # only the lock reload against a server with another build
```

`CAP_VAULT_ORIGIN` names your instance once, at build time; it is written into
the app as `web/origin.txt`. The source names no server.

- **It looks like software, not a web page.** Inside the app the vault's screens
  fill the window: a toolbar across the top and the item list edge to edge
  (`html.desktop` in `apps/web/src/style.css`, set by the app on every load).
- **No service worker in the app.** The code is inside the app already, and a
  worker's own requests could reach the server's copy instead; the app clears
  any old worker at start-up and refuses `/sw.js`.
- **It stays in the tray.** Closing the window hides it; the app stays in the
  notification area (the menu bar on a Mac). The vault stays open behind it,
  as in the web vault: it closes after the lock time chosen under Security
  (never by default), and by Lock now. An account that opens only with a
  security key keeps nothing on the device: for it, closing the window still
  reloads the page, which drops the keys. The tray menu has Open, Lock now
  (the page's own lock: the 4-digit passcode opens it again when one is set),
  "Start when I sign in to this computer", and Quit. **Ctrl+Alt+K** (⌘⌥K on a
  Mac) brings the window back from anywhere. Started at sign-in, the app stays
  hidden in the tray until you open it. The menu's words are in
  `src/words.mjs`, in the vault's languages.
- **Windows Hello / Touch ID.** A passkey added from the app is kept by the
  computer's own authenticator (Windows Hello, or Touch ID on a Mac), with PRF,
  so it opens the vault without the master password. The page remembers the
  last email used on the device (not a secret; deleting the account forgets
  it), and the button reads "Unlock with a passkey" as in the browser: the
  system window behind it offers this computer, a phone and a security key, so
  after a lock one click and a fingerprint, face, PIN or key open the vault.
  The test uses a virtual authenticator, never the computer's real one.

- **The vault's code is inside the app.** `index.html`, `app.js` and the rest are
  copied from `apps/web/dist` and checked against the SHA-256 list in
  `build.json` every time the app starts; a missing or changed file stops the
  app (exit 3). Requests for those files are answered from the app and never
  reach the network, so the code that handles your master password is the code
  you installed, not whatever the server sends today. API calls go to the
  server as usual.
- The window is sandboxed with context isolation and no Node.js, shows only
  your instance's origin, opens every other link in the system browser, never
  opens a second window, and allows only clipboard writes.
- Locking the computer or putting it to sleep does not close the vault (since
  2026-12-30): only the chosen lock time does, checked again when the computer
  wakes. For an account that opens only with a security key, they still reload
  the window, which wipes the keys from memory (the opt-in offline copy stays
  encrypted). Pulling the security key out locks the vault as before.
- One running copy: starting it again brings the open window forward.

### Linux (v0.39)

Linux builds and tests run in Docker from any computer, so nothing is
installed on yours:

```sh
bash apps/desktop/scripts/linux.sh test      # the e2e test on Linux under xvfb
CAP_VAULT_ORIGIN=https://vault.example.com bash apps/desktop/scripts/linux.sh build
# apps/desktop/release/linux/  cap-security-<version>-x86_64.AppImage, cap-security-<version>-amd64.deb
```

Set `CAP_MAINTAINER="Name <you@example.com>"` to name yourself as the .deb's
maintainer (the default is "CAP SECURITY").

The script uses the Playwright image (Ubuntu 24.04 with xvfb), runs the same
e2e test as on Windows, builds both packages, installs the .deb and starts
the installed app and the AppImage. The .deb installs to `/opt/CAP SECURITY`
with `/usr/bin/cap-security` and a menu entry; its sandbox helper is owned by
root and gets the setuid bit where the system does not let users make
namespaces (Ubuntu 24.04's AppArmor rule). An AppImage cannot carry a setuid
helper, so on such a system prefer the .deb. Without a desktop's passkey
provider the lock screen offers "Sign in with a passkey" (a security key);
the tray needs a desktop with a notification area (StatusNotifier, e.g. KDE
or GNOME with the AppIndicator extension).

Builds are not code-signed yet, so Windows SmartScreen and macOS Gatekeeper
warn on first start. macOS builds must be made on a Mac. The build tool
(electron-builder) pulls `tar` and `minimatch` versions that `npm audit`
reports; they run only while building, not in the app.

## Pinning your server (Android and iOS)

The mobile apps pin your instance (OWASP MASVS-NETWORK-2): they accept its
certificate only when the chain contains one of the public keys you give at
build time, so a proxy whose CA was installed on the phone cannot read the
traffic. Pin the root keys of every CA your host may issue from (not the
leaf, which changes at each renewal), at least two. `pins.txt` has one base64
SHA-256 per line; print them from the CA certificates with

```sh
node scripts/vault-pins.mjs /etc/ssl/certs/ISRG_Root_X1.pem /etc/ssl/certs/ISRG_Root_X2.pem > pins.txt
```

`CAP_VAULT_PINS` also takes the hashes comma-separated, or `none` to build
without pinning. Android stops enforcing the pins after
`CAP_VAULT_PIN_EXPIRES` (default: one year after the build), so an old app
never locks itself out; ship a new build before then.

## Android app

`apps/android` is the web vault in an Android app (plain Java and the system
WebView, no extra libraries; Android 13 and later).

```sh
npm run build -w @cap/web
cd apps/android
CAP_VAULT_ORIGIN=https://vault.example.com CAP_VAULT_PINS=@pins.txt node scripts/copy-web.mjs
gradle assembleRelease          # app/build/outputs/apk/release/ (unsigned: sign it with your own key)
node test/bundle-test.mjs       # the bundle check, with a JDK only
```

- **The vault's code is inside the app.** The same files as the desktop app,
  checked against `build.json` every time the app starts. The WebView loads
  your instance's origin, but requests for the vault's own files are answered
  from the app; only API calls reach the server.
- **Screenshots are blocked** (`FLAG_SECURE`): the screen cannot be captured or
  recorded, and the app is blank in the recent-apps view.
- **Turning the screen off or leaving the app does not close the vault** (since
  2026-12-30): it closes after the lock time chosen under Security (never by
  default) and by the Lock button, and the 4-digit passcode opens it again
  when one is set. An account that opens only with a security key keeps
  nothing on the phone: for it, the screen going off and leaving the app still
  reload the page, which drops the keys. The autofill picker, the save screen
  and a passkey request still close when they leave the screen. The email of
  the last sign-in is remembered.
- Links to other sites open in the browser; the app never leaves your origin
  and opens no second window. No service worker runs in the app.
- **It needs Android System WebView 133 or later** (X25519 in WebCrypto). On an
  older WebView the vault says so and asks you to update it from Google Play,
  instead of failing at "Create account". Browsers this old get the same
  message.

The end-to-end test (`test/android.mjs`) runs the real app on an Android
emulator against `wrangler dev` (through `adb reverse`): register, save,
lock on screen off, sign in again. Use an Android 16 (API 36.1) Google APIs
image: older images ship a WebView that is too old. On emulator 37.3 those
images restart the system again and again from the Pixel launcher; the test
disables the launcher on emulators only and waits until the system stays up.
Release signing, the Play listing and passkey autofill (Digital Asset Links)
are not done yet.

## iOS app

`apps/ios` is the web vault in an iOS app (Swift, UIKit and WKWebView, no extra
libraries; iOS 18 and later). Building it needs a Mac with Xcode and
[XcodeGen](https://github.com/yonaskolb/XcodeGen):

```sh
npm run build -w @cap/web
CAP_VAULT_ORIGIN=https://vault.example.com CAP_VAULT_PINS=@pins.txt node apps/ios/scripts/copy-web.mjs
cd apps/ios
swift test                      # the app's check of its own files (also runs on Linux)
xcodegen && open CAPSecurity.xcodeproj
```

- **The vault's code is inside the app, written into its page.** WKWebView
  cannot answer https requests itself, so `copy-web.mjs` writes `app.js` and
  `app.css` into the page (`vault.html`) and allows exactly those blocks by
  hash in its Content-Security-Policy. Every file is listed with its SHA-256 in
  `app.json` and checked each time the app starts (`Sources/CapBundle`); a
  missing or changed file stops the app. The page is shown under your
  instance's origin (`loadSimulatedRequest`), so only API calls reach the
  server.
- **Leaving the screen puts the vault behind Face ID** (going to the
  background or locking the phone); the vault itself stays open and closes
  after the lock time chosen under Security (never by default) or by the Lock
  button. For an account that opens only with a security key the page is
  still reloaded, which drops the keys. In the app switcher and
  while the screen is being recorded the vault is covered.
- Links to other sites open in Safari; the app never opens a second web view.
  No service worker runs in the app. Web Inspector works in debug builds only.
- Passkeys of your instance need associated domains: set `CAP_VAULT_HOST` and
  your team in `project.yml`, and set `APPLE_APP_IDS` on the server
  (`TEAMID.bundle.id`, comma-separated) so it serves
  `/.well-known/apple-app-site-association`. Unset, that file is a 404.

The page is tested in WebKit on any computer (`npm run e2e -w @cap/ios`:
Playwright's WebKit against `wrangler dev`, register, save, lock, sign in
again, and the server is never asked for the vault's code). A GitHub Actions
job (`.github/workflows/ios.yml`) runs `swift test` and builds the app for the
iOS Simulator on a Mac runner, unsigned. Signing, a team ID, testing on a
device and the App Store are not done yet.

## Support desk

Since v0.41 a signed-in user can open **Support** under the item list, write a
request (subject and message) and read the operator's answers in the same place.
A follow-up reopens the request; the user can close it. Each account can have at
most 5 open requests, and a request at most 100 messages.

Support text is **not end-to-end encrypted** (the operator has to read it), so the
screen tells people not to paste passwords or recovery codes, and that the operator
will never ask for the master password. Deleting the account deletes its requests.

The operator works through the admin API (bearer `ADMIN_TOKEN`):

```
GET  /api/admin/support?status=open|answered|closed|all   list (open: oldest first)
GET  /api/admin/support/:id                               one request with its messages
POST /api/admin/support/:id  {"body": "...", "close": false}   answer (and optionally close)
```

When the server can send mail, the user gets a short email that an answer is
waiting (never the text). To be told when a request comes in, set
`SUPPORT_NOTIFY_URL` (and optionally the secret `SUPPORT_NOTIFY_KEY`, sent as
`x-api-key`): the server POSTs `{"source", "content", "ticket"}` with the request
number only, never its text.

## AI assistants (local MCP)

`apps/mcp-local` is a local MCP server over stdio. It is the only component that
lets an AI touch decrypted data, and it runs on your machine, not on the server.

Install `cap` and `cap-mcp` with one command (Node.js 22 or later; git is not needed).
The web vault ("Connect an AI") shows the same line.

```sh
npm install -g https://github.com/caplogue/cap-security/releases/latest/download/cap-security-cli.tgz   # puts `cap` and `cap-mcp` on the PATH
```

The file is `cap-security-cli.tgz` of the latest release: `cap` and `cap-mcp` each bundled into
one file with `@cap/core` inside (`scripts/bundle-cli.mjs`). npm fetches only `@napi-rs/keyring`
(the OS credential store, a native module). Check it against `SHA256SUMS` or with
`gh attestation verify cap-security-cli.tgz --repo caplogue/cap-security` before installing if you
like. To install from this source instead: `npm ci && node scripts/bundle-cli.mjs dist-cli &&
npm install -g dist-cli/cap-security-cli.tgz`.

Log in once with the CLI (it saves only `{server, email, token}`), then register
the server in Claude Code:

```sh
cap login you@example.com
claude mcp add --transport stdio cap-security -- cap-mcp
```

Claude Desktop reads the same from `claude_desktop_config.json`:
`{"mcpServers": {"cap-security": {"command": "cap-mcp"}}}`. Without the global
install, `node <path>/apps/mcp-local/src/index.ts` is the same program.

Options after `cap-mcp`: `--no-open` (do not open the confirmation page in
the browser; the URL is still returned), `--wait SECONDS` (how long `unlock` /
`reveal` wait for you before returning the URL, default 45), `--secrets MODE`
(how secret values may leave the vault — you choose one of three:
`confirm` lists `reveal`, and every reveal needs your master password on the local page;
`clipboard` (the default) offers only `fill`, which copies a value to paste — the assistant never sees it;
`off` lets no value out at all: no `reveal`, no `fill`, no `generate_password`, and `add_item` never returns the password.
`--allow-reveal` is the older spelling of `--secrets confirm`; a service account is held at `clipboard` or `off`), `--tor` (reach the
server only through Tor, as `cap --tor`; also `CAP_TOR=1`, `CAP_TOR_SOCKS`, and
automatic for a session saved by `cap login --tor` or a `.onion` server — `status`
then shows `"via": "tor"`).

Tools. Every tool carries a title and the `readOnlyHint` / `destructiveHint` /
`openWorldHint` annotations; only `status`, `search` and `get_meta` are marked
read-only (a tool that hands out or copies a secret is not, although it changes
nothing in the vault).

| tool | returns |
|---|---|
| `status` | locked/unlocked, account, seconds until auto-lock, pending confirmations |
| `unlock` | asks **you** to unlock (see below); takes no password |
| `lock` | locks now |
| `search` | id, title, username, url, updated — metadata only, marked `untrusted_data` and cut at 200 characters |
| `get_meta` | title, username, url, updated, has_password, tags (as `item`, marked `untrusted_data`) |
| `generate_password` | a new random password (not stored) |
| `add_item` | after you approve its title, username and URL, creates an item with a password generated in the MCP process (or the `password` you pass); the password is returned only with `return_password: true` **and** `--allow-reveal`, never to a service account |
| `update_item` | after you approve that item and the fields that change, changes its title, username, URL, tags, notes or password (the old password goes to the history) |
| `delete_item` | after you approve, moves the item to the trash (you can put it back in the app for 30 days; the MCP never deletes for good) |
| `fill` | after you approve that exact item and field, copies password (or username / notes / totp) to the OS clipboard, clears it after 30 s (and on `lock`); returns only `copied` |
| `reveal` | **off by default** (not listed). With `cap-mcp --secrets confirm` (or `--allow-reveal`): a secret field (`{ value }` only), only after you approve that exact item with the master password, every time. Never with a service account |

With a service account, put its token in the MCP server's environment instead of
logging in: the assistant then opens only the vaults that token was given. Adding,
changing and `fill` show no confirmation page (your choice of vaults and role is
the approval). Two things are different on purpose: `reveal` is not available to a
service account, and `delete_item` still waits on the local page, where a person
pastes the service account token. Every fill, change and delete goes to
`~/.cap/audit.log`.

```sh
claude mcp add --transport stdio cap-security --env CAP_SERVICE_TOKEN=capsa_... -- cap-mcp
```

These choices (reveal off by default, no reveal for service accounts, deletes to
the trash and always confirmed) are constants in one file,
`apps/mcp-local/src/policy.ts`.

Security model:

- **The AI never handles the master password.** `unlock` opens a one-time page on
  `http://127.0.0.1:<random port>/c/<random 256-bit path>` (in your default browser,
  and the URL is also returned so the assistant can show it). You type the master
  password there. The decrypted vault key lives only in the MCP process's memory.
- **Or approve on your phone (#2697).** `unlock` and `fill` are also put on the server
  for your phone: open CAP SECURITY there (the app or the web vault), unlock it, and a
  card asks you to approve, with a 6-digit code that the assistant shows too. The
  master password stays on the phone: an unlock answer is the vault key sealed to a
  key this MCP made for that one request, and a fill answer is an HMAC only the vault
  key can make, so the server can neither read nor forge one. `--no-phone` turns it
  off. Design: [docs/PHONE_APPROVAL.md](docs/PHONE_APPROVAL.md).
- **Reveal is off unless you turn it on, and then needs the master password again, for that one item.** The approval page
  names the item and field. Knowing the URL is not enough to approve — an AI that
  fetches the page cannot answer it without your master password. Each approval
  is consumed by a single reveal. Every reveal (and every denial) is appended to
  `~/.cap/audit.log` with a timestamp, item id and field — never the value. The
  server has no endpoint for client-side reveal events yet, so this log is local only.
- **Metadata by default.** `search` and `get_meta` never include passwords, notes
  or TOTP; as a second line of defence, results of every tool except an approved
  `reveal` / explicitly requested generated password are scrubbed of any stored
  secret before they leave the process.
- **`ai: "never"`** in an item (or the tag `ai:never`) hides it from every tool:
  it is not listed, and asking for its id gives the same "item not found" as a
  missing item.
- **Auto-lock** after 15 minutes without vault use (`status` does not count),
  and on `lock`. Locking cancels pending confirmations.
- The page accepts only requests whose `Host` is exactly `127.0.0.1:<port>` and
  same-origin posts (DNS rebinding / cross-site protection), sends a strict CSP,
  expires after 5 minutes and closes after 5 wrong passwords.
- Nothing secret is written to stdout/stderr or to disk. The clipboard is written
  through `clip.exe` / `pbcopy` / `wl-copy`/`xclip`/`xsel` via stdin, never a
  command line, and no PowerShell is used.

## Tests

```sh
npm install
npm test            # core unit tests, server integration tests, local MCP, extension unit tests
npm run typecheck
```

- `packages/core`: round trips, AAD mismatch, tampering, wrong password, KDF
  floor and downgrade rules, password generator, recovery codes.
- `apps/server`: starts the Worker with `wrangler dev` and a temporary local D1,
  then drives the full flow with `packages/core` as the client: register → login →
  add items → sync → stale write (409) → change master password → login with the
  new password → items still decrypt → old password fails. Also checks security
  headers, If-Match and login rate limiting. A second Worker runs with
  `SIGNUP=invite` and `ADMIN_TOKEN`: admin auth, invite creation and listing
  (codes never listed), no/bad/used/expired/revoked codes → 403, a valid code →
  201, a duplicate email does not burn the code, and five concurrent uses of one
  code create exactly one account. Prelogin: registered accounts (default and
  raised KDF) and unknown emails get answers of identical shape and types, the
  unknown answer is byte-identical across calls, and the fake generator covers
  every ladder value.

- `apps/web` (`npm run e2e -w @cap/web`): Chromium via Playwright against the
  real Worker: register → recovery code → add/edit/delete → sign out → sign in
  → items decrypt; records every request and checks no master password or item
  field is ever sent; fast-forwards the clock to check the 15-minute lock;
  checks CSP/SRI headers and that there are no CSP violations.

- `apps/mcp-local`: the same local Worker; registers an account, adds items
  (including `ai: never` ones), then drives the MCP server in-process through the
  SDK's in-memory transport. Confirmations are answered by a hook that exists only
  as an explicit test-only constructor option (`testOnlyConfirm`) — there is no
  environment variable or tool argument for it. Checks that no non-reveal result
  ever contains a stored secret, `ai: never` items are invisible, denied reveals
  disclose nothing, approved reveals return the value and write an audit line,
  the idle lock works with an injected clock, and the real confirmation page
  (Host / Origin checks, wrong password, single use).

- Aliases (`apps/server/test/aliases.test.ts`, `apps/server/test/email.test.ts`,
  `packages/core/test/leak.test.ts`): off without `ALIAS_DOMAIN`; create, bind
  once, disable/enable, account isolation, the server never stores a site;
  mail delivered through wrangler's local email endpoint
  (`/cdn-cgi/handler/email`) with authenticated, third-party, forged and
  fake-header senders; unknown and disabled aliases rejected alike; the leak
  classifier (subdomains, ESPs, the full Public Suffix List incl. wildcard and
  exception rules). Remote MCP: tokens
  stored as hashes and revocable, Origin / protocol-version / auth checks,
  every tool, and no item data in any answer. The web e2e creates an alias for
  an item, checks the leak flag, and uses and revokes an MCP token.

- `apps/extension` (Vitest, no browser): registrable-domain matching and
  look-alike domains (suffix tricks, digit swaps, `user@host` URLs, punycode,
  shared-host tenants); fill-frame selection (cross-site iframes refused,
  same-site iframe chosen only when it has the form, top frame preferred,
  navigated pages and http refused); visible-field rules (hidden, transparent,
  off-page, covered, `aria-hidden`, disabled and honeypot fields never filled);
  sender validation (content scripts, other extensions, other extension pages,
  sub-frames and wrong origins rejected) and the message allowlist; the
  generated manifests (minimal permissions, no `externally_connectable`, no
  host permissions or content scripts, strict CSP). A fake browser runs the
  background itself: locking while an unlock, sync or save is in flight leaves
  the vault locked with nothing decrypted in memory. A second fake with only
  Safari's API (`browser`, no `idle`, no `offscreen`, a `safari-web-extension://`
  page) checks that the background loads, unlocks, and locks by the auto-lock
  alarm after 15 minutes.

- `apps/web/test/a11y.mjs` (Playwright, PC 1280 and phone 390): on every main
  screen focus lands inside the new screen (never on `<body>`), a polite status
  region names the screen (the app itself is not a live region), every control
  has an accessible name, and nothing scrolls sideways.

- `apps/desktop` (`npm run e2e -w @cap/desktop`): the packaged window against
  the local Worker. The same test also runs on Linux in Docker under xvfb
  (`bash apps/desktop/scripts/linux.sh test`), and the Linux build step
  installs the .deb and starts both the installed app and the AppImage.

Nothing in the tests talks to Cloudflare's API.

## License

| Part | License |
|---|---|
| `apps/server`, `apps/web` (what you run for others) | [AGPL-3.0-only](LICENSE) |
| `apps/cli`, `apps/extension`, `apps/mcp-local`, `packages/core` (what runs on the user's device) | [GPL-3.0-only](packages/core/LICENSE) |

Each directory carries its own `LICENSE`. If you run a modified server for
other people, the AGPL asks you to offer them its source.

Contributions are accepted under the [Contributor License Agreement](CLA.md);
see [CONTRIBUTING.md](CONTRIBUTING.md). Security reports go to the address in
[SECURITY.md](SECURITY.md), not to public issues.
