# The onion entrance

The web vault can also be opened as a Tor onion service. It is **another entrance to the same
instance**, not another server: the same accounts, the same ciphertext, the same code. What it adds is
that the vault never learns the visitor's IP address, and an onlooker on the visitor's network sees
only Tor.

```
Tor Browser ──Tor──> relay (tor + Caddy) ──HTTPS──> vault.caplogue.com (the Worker)
                      deploy/onion/
```

## What changes and what does not

- **End-to-end encryption is unchanged.** The relay sees the same thing Cloudflare sees: requests
  that carry ciphertext. It cannot read a vault.
- **The relay can change what it passes on.** A relay that rewrote `app.js` could steal master
  passwords, exactly like a hostile server (THREAT_MODEL A5). So the relay changes no body, and
  `scripts/onion-check.py` compares the page and every script over Tor with the clearnet copy.
- **One client.** The relay adds `X-Cap-Relay: <ONION_RELAY_KEY>`; the Worker then records every relayed
  request as the address `onion` (sessions, audit, rate limits) and never the relay's own address. The
  per-address limits of that one client are `ONION_LIMIT_FACTOR` (10) times higher, because every Tor
  user shares it. Per-email limits on sign-in are not raised.
- **Passkeys and security keys do not work in Tor Browser** (it turns WebAuthn off). Sign in with the
  master password; an account whose sign-in needs a security key gets the link to approve on another
  device, as the CLI does.
- **Sign-up** over Tor may fail the Turnstile check; open an account on the clearnet site first.

## The command line and the local MCP

`cap` and `cap-mcp` can use the same entrance, or reach the clearnet vault through Tor:

```sh
cap login you@example.com --server http://<56 letters>.onion     # Tor is used by itself for a .onion
cap login you@example.com --tor                                  # clearnet server, through Tor
CAP_TOR_SOCKS=127.0.0.1:9150 cap login you@example.com --tor     # Tor Browser's port (tor's own is 9050)
claude mcp add --transport stdio cap -- node <path>/apps/mcp-local/src/index.ts --tor
```

- Every request goes through the SOCKS5 port and **Tor resolves the name** (socks5h): neither the onion
  name nor the vault's host name is looked up on the machine.
- A login through Tor is kept in `~/.cap/session.json` (`"tor": true`): later commands, the leak
  lookup of `cap audit` and the local MCP keep using Tor.
- **No fallback.** If Tor is not running the command stops with "cannot reach Tor … Nothing was sent
  outside Tor". It never retries directly.
- `http://` is accepted only for a v3 `.onion` (and localhost); any other http server is still refused.
- The apps (Android, iOS, desktop) do not have this yet.

## Settings (apps/server/wrangler.jsonc)

| name | kind | meaning |
|---|---|---|
| `ONION_RELAY_KEY` | secret | 32+ random characters, the same as `CAP_RELAY_KEY` on the relay. Without it the onion entrance does not exist. |
| `ONION_ORIGIN` | var | `http://<56 letters>.onion`. Set only when the onion is published: the clearnet pages then send `Onion-Location` and Tor Browser offers the onion. Needs the key. |

## Setting up the relay

1. A small VM (Debian 12) with **no inbound port** but SSH from the operator, created with
   `deploy/onion/cloud-init.yaml`.
2. Make the hidden-service keys and keep a copy with the operator's secrets. mkp224o is not packaged in
   Debian 12: build it from https://github.com/cathugger/mkp224o on the relay itself (`gcc libc6-dev
   libsodium-dev make autoconf git`, `./autogen.sh && ./configure && make`, then `./mkp224o -n 1 -d out caplog`
   for a recognisable name), and purge the build tools and the source afterwards
   (`apt-get purge … && apt-get autoremove`). Copy `hs_ed25519_secret_key`, `hs_ed25519_public_key` and
   `hostname` to `/var/lib/tor/cap-vault/` (owner `debian-tor`, mode 600).
3. Copy `deploy/onion/torrc` to `/etc/tor/torrc` and `deploy/onion/Caddyfile` to `/etc/caddy/Caddyfile`.
   The drop-in from cloud-init replaces Debian's `caddy run --environ`, which would print the relay key to
   the journal; keep it. The Caddyfile's site is `http://:8080` bound to 127.0.0.1: a site named
   `127.0.0.1` would answer requests carrying the .onion Host with an empty 200.
   One onion carries every site: Tor ignores labels in front of the address, so Caddy routes on the Host
   header. `vault.<onion>` goes to `CAP_VAULT_HOST` (with the relay key); the bare `<onion>` and any other
   label go to `CAP_SITE_HOST`. The relay key is sent to the vault only.
   Links stay inside Tor: the relay sends the site `X-Cap-Onion: <the Host>`, and the public site's
   Worker (caplogue-site `src/onion.mjs`) then rewrites absolute links and redirects to
   `https://caplogue.com` / `https://vault.caplogue.com` into `http://<onion>` / `http://vault.<onion>`
   (canonical and OGP stay clearnet). The vault app works out the site's address from its own host
   (`apps/web/src/cloud/sitebar.ts`, `siteOrigin()`). A new service on the onion needs its label in the
   Caddyfile and in `LABELS` in `onion.mjs`.
4. `openssl rand -base64 48` → put `CAP_RELAY_KEY=<it>`, `CAP_VAULT_HOST=<the vault's host>` and
   `CAP_SITE_HOST=<the public site's host>` in `/etc/caddy/relay.env` and the same relay key in
   the Worker secret `ONION_RELAY_KEY`. On Windows give it with `npx wrangler secret bulk <file.json>`: a
   pipe into `secret put` changes the value.
5. `systemctl start caddy tor`, then `python scripts/onion-check.py http://<onion> https://<vault>` from a machine with Tor.
6. To publish, set `ONION_ORIGIN` (`http://vault.<onion>`) in `wrangler.jsonc` and deploy, and send
   `Onion-Location: http://<onion>/` from the public site.

## On your own Worker (self-hosted)

Nothing in `deploy/onion/` or `scripts/onion-check.py` names caplogue.com: the vault's host comes from
`CAP_VAULT_HOST`, so the same files give your own instance (README, "Deploy to your own Cloudflare
account") an onion entrance.

1. **The relay.** Any small VPS with Debian 12 will do (it needs no inbound port; allow SSH from you
   only in the provider's firewall). Start it with `deploy/onion/cloud-init.yaml`.
2. **The name.** Make the hidden-service keys on your own machine (`tor` makes random ones the first time
   it starts; `mkp224o <prefix>` finds a name that starts with a word you choose). Copy
   `hs_ed25519_secret_key`, `hs_ed25519_public_key` and `hostname` to `/var/lib/tor/cap-vault/` and
   keep a copy offline: whoever has the secret key can be your onion.
3. **tor and Caddy.** Copy `deploy/onion/torrc` to `/etc/tor/torrc` and `deploy/onion/Caddyfile` to
   `/etc/caddy/Caddyfile` unchanged.
4. **Your Worker's host.** In `/etc/caddy/relay.env` put
   `CAP_VAULT_HOST=<the host of your PUBLIC_ORIGIN, e.g. vault.example.com or cap-security.<you>.workers.dev>`,
   `CAP_SITE_HOST=<the same host, if you have no separate public site>`
   and `CAP_RELAY_KEY=<the output of openssl rand -base64 48>`. Users then open `http://vault.<your onion>`.
5. **The same key in the Worker.** In `apps/server`: `npx wrangler secret put ONION_RELAY_KEY` and paste
   the same value (no space, no line break: the Worker refuses to start with one). From now on the
   Worker counts relayed requests as the one client `onion`.
6. **Check.** `systemctl start caddy tor`, then from a machine with Tor
   `python scripts/onion-check.py http://<your onion> https://<your vault host>` (`CAP_TOR_SOCKS=127.0.0.1:9150`
   when Tor Browser is the Tor). Every line must say `same`.
7. **Announce it (optional).** Put `"ONION_ORIGIN": "http://vault.<your onion>"` in `vars` of
   `apps/server/wrangler.jsonc` and `npx wrangler deploy`: the pages then send `Onion-Location`. Setting
   it without the secret of step 5 stops the Worker with a message that says so.

`cap login --server http://<your onion>` and the local MCP then reach it through Tor (see above).

To take the entrance away: stop the relay and delete the secret `ONION_RELAY_KEY` (and `ONION_ORIGIN`).
