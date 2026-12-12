# Browser requirements (web vault)

What a browser must support to use the web vault (`apps/web`), and what the vault does
when something is missing. The desktop, Android and iOS apps embed a browser engine and
follow the same rules. This answers OWASP ASVS 5.0 V3.1.1 and V3.7.5; the check is
`browserCheck()` in `apps/web/src/ui/unsupported.ts`, run before the first screen.

## Required: the vault does not open

| Feature | Why | Checked by |
|---|---|---|
| Secure context (HTTPS; `localhost` for development) | Keys and session tokens must not cross the network in the clear; HSTS only applies over HTTPS; WebCrypto and the service worker need a secure context | `isSecureContext` |
| WebCrypto with X25519 (Chrome 133+, Safari 17+, Firefox 130+) | The vault's key pairs and sharing | `crypto.subtle.generateKey({name: "X25519"})` |
| WebAssembly | Argon2id of the master password (hash-wasm) | `WebAssembly.instantiate` |

If any is missing, the page shows **"This browser is too old for the vault"** (or
**"Open the vault over HTTPS"** when only HTTPS is missing), lists what is missing and
how to update (browser, Android System WebView, iOS). No sign-in or sign-up form is shown,
so no master password is typed into a browser that cannot protect it.

## Expected: the vault opens, with a warning

| Feature | Why | Checked by |
|---|---|---|
| Trusted Types (`require-trusted-types-for 'script'`) | Blocks DOM-based script injection even if a bug slipped past the no-`innerHTML` rule | `trustedTypes.createPolicy` |
| Content Security Policy level 3 | `script-src 'self' 'wasm-unsafe-eval'`, no inline code, `frame-ancestors 'none'` | `SecurityPolicyViolationEvent` |

If either is missing, a warning band stays above every screen: **"This browser lacks some
protections against malicious scripts"**, naming the missing one and asking to update.
The vault still opens because the zero-knowledge design does not depend on these (they are
a second line of defence); blocking would lock people out of their passwords.

## Sent by the server, not checked in the page

HSTS (`max-age=63072000; includeSubDomains`), `X-Content-Type-Options: nosniff`,
`Referrer-Policy: no-referrer`, `Cross-Origin-Opener-Policy`, `Permissions-Policy` and
`Cache-Control: no-store` (apps/server/src/index.ts). A browser cannot report from script
whether it honours these; every browser that passes the required checks above does.
The page and its script carry SRI hashes, and `build.json` lets anyone compare a running
instance with a signed release (README, "Web vault").
